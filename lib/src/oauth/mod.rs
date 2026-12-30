mod github;
mod oidc;

use std::{collections::BTreeMap, fmt::Display, sync::Arc, time::Duration};

use async_trait::async_trait;
use openidconnect::{PkceCodeChallenge, reqwest};

use crate::config::{OAuthConfig, OAuthProviderKind};

pub use reqwest::Client as HttpClient;

#[async_trait]
pub trait Provider: Send + Sync {
    async fn authorize_url(
        &self,
        state: &str,
        nonce: &str,
        pkce: &PkceCodeChallenge,
    ) -> Result<String, OAuthError>;

    async fn verified_email(
        &self,
        code: &str,
        nonce: &str,
        pkce_verifier: &str,
    ) -> Result<String, OAuthError>;
}

pub type Providers = BTreeMap<String, Arc<dyn Provider>>;

#[derive(thiserror::Error, Debug)]
pub enum OAuthError {
    #[error("provider: {0}")]
    Provider(String),
    #[error("no verified email")]
    Unverified,
}

fn provider_error(error: impl Display) -> OAuthError {
    OAuthError::Provider(error.to_string())
}

pub fn http_client() -> Result<HttpClient, OAuthError> {
    HttpClient::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(provider_error)
}

pub fn build(config: &OAuthConfig, redirect_uri: &str, http: &HttpClient) -> Providers {
    config
        .iter()
        .map(|(id, provider)| {
            let built: Arc<dyn Provider> = match &provider.kind {
                OAuthProviderKind::Oidc { issuer } => Arc::new(oidc::Oidc::new(
                    provider,
                    issuer,
                    redirect_uri,
                    http.clone(),
                )),
                OAuthProviderKind::Github => {
                    Arc::new(github::Github::new(provider, redirect_uri, http.clone()))
                }
            };
            (id.clone(), built)
        })
        .collect()
}
