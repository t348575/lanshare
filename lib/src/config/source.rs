use std::time::Duration;

use http_body_util::{BodyExt, Empty};
use hyper::{
    Request, StatusCode, Uri,
    body::Bytes,
    header::{AUTHORIZATION, IF_NONE_MATCH},
};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};

use crate::authz::GatewayConfig;

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

pub struct HttpSource {
    url: Uri,
    token: String,
    client: Client<HttpConnector, Empty<Bytes>>,
}

#[derive(thiserror::Error, Debug)]
pub enum SourceError {
    #[error("request failed: {0}")]
    Request(#[from] hyper_util::client::legacy::Error),
    #[error("reading response: {0}")]
    Body(#[from] hyper::Error),
    #[error("building request: {0}")]
    Http(#[from] hyper::http::Error),
    #[error("control plane answered {0}")]
    Status(StatusCode),
    #[error("unreadable payload: {0}")]
    Payload(#[from] serde_json::Error),
    #[error("control plane did not answer within {FETCH_TIMEOUT:?}")]
    Timeout,
}

impl HttpSource {
    pub fn new(url: Uri, token: String) -> Self {
        Self {
            url,
            token,
            client: Client::builder(TokioExecutor::new()).build_http(),
        }
    }

    pub async fn fetch(&self, running: Option<u64>) -> Result<Option<GatewayConfig>, SourceError> {
        tokio::time::timeout(FETCH_TIMEOUT, self.fetch_now(running))
            .await
            .map_err(|_| SourceError::Timeout)?
    }

    async fn fetch_now(&self, running: Option<u64>) -> Result<Option<GatewayConfig>, SourceError> {
        let mut request =
            Request::get(&self.url).header(AUTHORIZATION, format!("Bearer {}", self.token));
        if let Some(version) = running {
            request = request.header(IF_NONE_MATCH, format!("\"{version}\""));
        }
        let response = self.client.request(request.body(Empty::new())?).await?;
        match response.status() {
            StatusCode::NOT_MODIFIED => Ok(None),
            StatusCode::OK => {
                let body = response.into_body().collect().await?.to_bytes();
                Ok(Some(serde_json::from_slice(&body)?))
            }
            status => Err(SourceError::Status(status)),
        }
    }
}
