use std::{io, sync::Arc, time::Duration};

use http_body_util::{BodyExt, Empty, Full};
use hyper::{
    Request, StatusCode, Uri,
    body::Bytes,
    client::conn::http1,
    header::{AUTHORIZATION, CONTENT_TYPE, HOST, IF_NONE_MATCH},
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{InvalidDnsNameError, ServerName};
use tokio_rustls::TlsConnector;

use crate::{
    authz::GatewayConfig,
    transport::{BoxedStream, Transport, public_roots, tls_connector},
};

const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

pub struct HttpSource {
    host: String,
    port: u16,
    authority: String,
    path: String,
    token: String,
    transport: Arc<dyn Transport>,
    tls: Option<(TlsConnector, ServerName<'static>)>,
}

#[derive(thiserror::Error, Debug)]
pub enum SourceError {
    #[error("control plane URL must be http or https://host[:port]/path")]
    Url,
    #[error("control plane name: {0}")]
    Name(#[from] InvalidDnsNameError),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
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
        let authority = url.authority().ok_or(SourceError::Url)?;
        let (default_port, tls) = match url.scheme_str() {
            Some("http") => (80, None),
            Some("https") => {
                let name = ServerName::try_from(authority.host().to_owned())?;
                (443, Some((tls_connector(public_roots())?, name)))
            }
            _ => return Err(SourceError::Url),
        };
        Ok(Self {
            host: authority.host().to_owned(),
            port: authority.port_u16().unwrap_or(default_port),
            authority: authority.to_string(),
            path: url
                .path_and_query()
                .map_or("/", |path| path.as_str())
                .to_owned(),
            token,
            transport,
            tls,
        })
    }

    async fn dial(&self) -> io::Result<BoxedStream> {
        let stream = self.transport.dial(&self.host, self.port).await?;
        Ok(match &self.tls {
            Some((connector, name)) => Box::pin(connector.connect(name.clone(), stream).await?),
            None => stream,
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
            let stream = self.dial().await?;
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
        let stream = self.dial().await?;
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

#[cfg(test)]
mod tests {
    use rustls::{
        RootCertStore, ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::transport::{DirectTransport, crypto};

    async fn answers_304(name: &str) -> (u16, RootCertStore) {
        let cert = rcgen::generate_simple_self_signed(vec![name.to_owned()]).unwrap();
        let chain = CertificateDer::from_pem_slice(cert.cert.pem().as_bytes()).unwrap();
        let key =
            PrivateKeyDer::from_pem_slice(cert.signing_key.serialize_pem().as_bytes()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(chain.clone()).unwrap();
        let config = ServerConfig::builder_with_provider(crypto())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![chain], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut request = [0; 1024];
                let read = stream.read(&mut request).await.unwrap();
                assert!(request[..read].starts_with(b"GET /config "));
                stream
                    .write_all(b"HTTP/1.1 304 Not Modified\r\n\r\n")
                    .await
                    .unwrap();
            }
        });
        (port, roots)
    }

    fn source(port: u16, roots: Option<RootCertStore>) -> HttpSource {
        let url = format!("https://localhost:{port}/config").parse().unwrap();
        let mut source =
            HttpSource::new(url, "token".to_owned(), Arc::new(DirectTransport)).unwrap();
        if let (Some(roots), Some((connector, _))) = (roots, &mut source.tls) {
            *connector = tls_connector(roots).unwrap();
        }
        source
    }

    #[tokio::test]
    async fn https_needs_a_trusted_certificate_for_the_right_name() {
        let (port, roots) = answers_304("localhost").await;
        assert!(
            source(port, Some(roots))
                .fetch(Some(1))
                .await
                .unwrap()
                .is_none()
        );
        let untrusted = source(port, None).fetch(Some(1)).await;
        assert!(matches!(untrusted, Err(SourceError::Dial(_))));

        let (port, roots) = answers_304("elsewhere.test").await;
        let wrong_name = source(port, Some(roots)).fetch(Some(1)).await;
        assert!(matches!(wrong_name, Err(SourceError::Dial(_))));
    }

    #[test]
    fn other_schemes_are_refused() {
        for url in ["ftp://host/config", "/config"] {
            let made = HttpSource::new(
                url.parse().unwrap(),
                "token".to_owned(),
                Arc::new(DirectTransport),
            );
            assert!(matches!(made, Err(SourceError::Url)), "{url}");
        }
    }
}
