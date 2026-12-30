use std::{io, sync::Arc, time::Duration};

use http_body_util::{BodyExt, Empty, Full};
use hyper::{
    Request, StatusCode, Uri,
    body::Bytes,
    client::conn::http1,
    header::{AUTHORIZATION, CONTENT_TYPE, HOST, IF_NONE_MATCH},
};
use hyper_util::rt::TokioIo;

use crate::{authz::GatewayConfig, transport::Transport};

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

pub struct HttpSource {
    host: String,
    port: u16,
    authority: String,
    path: String,
    token: String,
    transport: Arc<dyn Transport>,
}

#[derive(thiserror::Error, Debug)]
pub enum SourceError {
    #[error("config URL must be http://host[:port]/path; the mesh encrypts it")]
    Url,
    #[error("dialing the control plane: {0}")]
    Dial(#[from] io::Error),
    #[error("talking to the control plane: {0}")]
    Http(#[from] hyper::Error),
    #[error("building request: {0}")]
    Request(#[from] hyper::http::Error),
    #[error("control plane answered {0}")]
    Status(StatusCode),
    #[error("unreadable payload: {0}")]
    Payload(#[from] serde_json::Error),
    #[error("control plane did not answer within {FETCH_TIMEOUT:?}")]
    Timeout,
}

impl HttpSource {
    pub fn new(
        url: Uri,
        token: String,
        transport: Arc<dyn Transport>,
    ) -> Result<Self, SourceError> {
        let (Some("http"), Some(authority)) = (url.scheme_str(), url.authority()) else {
            return Err(SourceError::Url);
        };
        Ok(Self {
            host: authority.host().to_owned(),
            port: authority.port_u16().unwrap_or(80),
            authority: authority.to_string(),
            path: url
                .path_and_query()
                .map_or("/", |path| path.as_str())
                .to_owned(),
            token,
            transport,
        })
    }

    pub async fn fetch(&self, running: Option<u64>) -> Result<Option<GatewayConfig>, SourceError> {
        tokio::time::timeout(FETCH_TIMEOUT, self.fetch_now(running))
            .await
            .map_err(|_| SourceError::Timeout)?
    }

    pub async fn post(&self, json: Vec<u8>) -> Result<(), SourceError> {
        tokio::time::timeout(FETCH_TIMEOUT, async {
            let request = self
                .request(Request::post(&self.path))
                .header(CONTENT_TYPE, "application/json")
                .body(Full::new(Bytes::from(json)))?;
            let stream = self.transport.dial(&self.host, self.port).await?;
            let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
            tokio::spawn(connection);
            match sender.send_request(request).await?.status() {
                status if status.is_success() => Ok(()),
                status => Err(SourceError::Status(status)),
            }
        })
        .await
        .map_err(|_| SourceError::Timeout)?
    }

    fn request(&self, builder: hyper::http::request::Builder) -> hyper::http::request::Builder {
        builder
            .header(HOST, &self.authority)
            .header(AUTHORIZATION, format!("Bearer {}", self.token))
    }

    async fn fetch_now(&self, running: Option<u64>) -> Result<Option<GatewayConfig>, SourceError> {
        let stream = self.transport.dial(&self.host, self.port).await?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let mut request = self.request(Request::get(&self.path));
        if let Some(version) = running {
            request = request.header(IF_NONE_MATCH, format!("\"{version}\""));
        }
        let response = sender
            .send_request(request.body(Empty::<Bytes>::new())?)
            .await?;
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
