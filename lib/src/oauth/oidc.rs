use async_trait::async_trait;
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, EndpointMaybeSet, EndpointNotSet,
    EndpointSet, IssuerUrl, Nonce, OAuth2TokenResponse, PkceCodeChallenge, PkceCodeVerifier,
    RedirectUrl, Scope, TokenResponse,
    core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata, CoreUserInfoClaims},
};

use super::{HttpClient, OAuthError, Provider, provider_error};
use crate::config::OAuthProviderConfig;

type Discovered = CoreClient<
    EndpointSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointNotSet,
    EndpointMaybeSet,
    EndpointMaybeSet,
>;

pub struct Oidc {
    issuer: String,
    client_id: ClientId,
    client_secret: ClientSecret,
    redirect_uri: String,
    http: HttpClient,
}

impl Oidc {
    pub fn new(
        config: &OAuthProviderConfig,
        issuer: &str,
        redirect_uri: &str,
        http: HttpClient,
    ) -> Self {
        Self {
            issuer: issuer.to_owned(),
            client_id: ClientId::new(config.client_id.clone()),
            client_secret: ClientSecret::new(config.client_secret.clone()),
            redirect_uri: redirect_uri.to_owned(),
            http,
        }
    }

    async fn discover(&self) -> Result<Discovered, OAuthError> {
        let issuer = IssuerUrl::new(self.issuer.clone()).map_err(provider_error)?;
        let redirect = RedirectUrl::new(self.redirect_uri.clone()).map_err(provider_error)?;
        let metadata = CoreProviderMetadata::discover_async(issuer, &self.http)
            .await
            .map_err(provider_error)?;
        Ok(CoreClient::from_provider_metadata(
            metadata,
            self.client_id.clone(),
            Some(self.client_secret.clone()),
        )
        .set_redirect_uri(redirect))
    }
}

#[async_trait]
impl Provider for Oidc {
    async fn authorize_url(
        &self,
        state: &str,
        nonce: &str,
        pkce: &PkceCodeChallenge,
    ) -> Result<String, OAuthError> {
        let (state, nonce) = (state.to_owned(), nonce.to_owned());
        let (url, _, _) = self
            .discover()
            .await?
            .authorize_url(
                CoreAuthenticationFlow::AuthorizationCode,
                move || CsrfToken::new(state),
                move || Nonce::new(nonce),
            )
            .add_scope(Scope::new("email".to_owned()))
            .set_pkce_challenge(pkce.clone())
            .url();
        Ok(url.into())
    }

    async fn verified_email(
        &self,
        code: &str,
        nonce: &str,
        pkce_verifier: &str,
    ) -> Result<String, OAuthError> {
        let client = self.discover().await?;
        let token = client
            .exchange_code(AuthorizationCode::new(code.to_owned()))
            .map_err(provider_error)?
            .set_pkce_verifier(PkceCodeVerifier::new(pkce_verifier.to_owned()))
            .request_async(&self.http)
            .await
            .map_err(provider_error)?;
        let id_token = token.id_token().ok_or(OAuthError::Unverified)?;
        let claims = id_token
            .claims(&client.id_token_verifier(), &Nonce::new(nonce.to_owned()))
            .map_err(provider_error)?;

        let (email, verified) = match claims.email() {
            Some(email) => (email.to_string(), claims.email_verified()),
            None => {
                let info: CoreUserInfoClaims = client
                    .user_info(token.access_token().clone(), Some(claims.subject().clone()))
                    .map_err(provider_error)?
                    .request_async(&self.http)
                    .await
                    .map_err(provider_error)?;
                let email = info.email().ok_or(OAuthError::Unverified)?;
                (email.to_string(), info.email_verified())
            }
        };
        match verified {
            Some(true) => Ok(email.to_lowercase()),
            _ => Err(OAuthError::Unverified),
        }
    }
}
