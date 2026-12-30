use async_trait::async_trait;
use openidconnect::{
    PkceCodeChallenge,
    reqwest::header::{ACCEPT, USER_AGENT},
};
use serde::Deserialize;
use url::Url;

use super::{HttpClient, OAuthError, Provider, provider_error};
use crate::config::OAuthProviderConfig;

const AUTHORIZE_URL: &str = "https://github.com/login/oauth/authorize";
const TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const EMAILS_URL: &str = "https://api.github.com/user/emails";

pub struct Github {
    client_id: String,
    client_secret: String,
    redirect_uri: String,
    http: HttpClient,
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
}

#[derive(Deserialize)]
struct Email {
    email: String,
    primary: bool,
    verified: bool,
}

impl Github {
    pub fn new(config: &OAuthProviderConfig, redirect_uri: &str, http: HttpClient) -> Self {
        Self {
            client_id: config.client_id.clone(),
            client_secret: config.client_secret.clone(),
            redirect_uri: redirect_uri.to_owned(),
            http,
        }
    }

    async fn json<T: serde::de::DeserializeOwned>(
        request: openidconnect::reqwest::RequestBuilder,
    ) -> Result<T, OAuthError> {
        let body = request
            .header(USER_AGENT, "lanshare")
            .send()
            .await
            .and_then(|response| response.error_for_status())
            .map_err(provider_error)?
            .bytes()
            .await
            .map_err(provider_error)?;
        serde_json::from_slice(&body).map_err(provider_error)
    }
}

fn primary_verified(emails: Vec<Email>) -> Option<String> {
    emails
        .into_iter()
        .find(|email| email.primary && email.verified)
        .map(|email| email.email.to_lowercase())
}

#[async_trait]
impl Provider for Github {
    async fn authorize_url(
        &self,
        state: &str,
        _nonce: &str,
        pkce: &PkceCodeChallenge,
    ) -> Result<String, OAuthError> {
        let url = Url::parse_with_params(
            AUTHORIZE_URL,
            [
                ("client_id", self.client_id.as_str()),
                ("redirect_uri", &self.redirect_uri),
                ("scope", "user:email"),
                ("state", state),
                ("code_challenge", pkce.as_str()),
                ("code_challenge_method", pkce.method().as_str()),
            ],
        )
        .map_err(provider_error)?;
        Ok(url.into())
    }

    async fn verified_email(
        &self,
        code: &str,
        _nonce: &str,
        pkce_verifier: &str,
    ) -> Result<String, OAuthError> {
        let token: Token = Self::json(
            self.http
                .post(TOKEN_URL)
                .header(ACCEPT, "application/json")
                .form(&[
                    ("client_id", self.client_id.as_str()),
                    ("client_secret", &self.client_secret),
                    ("code", code),
                    ("redirect_uri", &self.redirect_uri),
                    ("code_verifier", pkce_verifier),
                ]),
        )
        .await?;
        let emails = Self::json(
            self.http
                .get(EMAILS_URL)
                .bearer_auth(token.access_token)
                .header(ACCEPT, "application/vnd.github+json"),
        )
        .await?;
        primary_verified(emails).ok_or(OAuthError::Unverified)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_verified_primary_address_counts() {
        let email = |email: &str, primary, verified| Email {
            email: email.to_owned(),
            primary,
            verified,
        };
        assert_eq!(
            primary_verified(vec![
                email("alias@example.com", false, true),
                email("Me@Example.com", true, true),
            ]),
            Some("me@example.com".to_owned())
        );
        assert_eq!(
            primary_verified(vec![
                email("verified@example.com", false, true),
                email("primary@example.com", true, false),
            ]),
            None
        );
    }
}
