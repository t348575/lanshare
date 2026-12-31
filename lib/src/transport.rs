use std::{io, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use async_trait::async_trait;
use rustls::{
    ClientConfig, RootCertStore,
    crypto::{CryptoProvider, aws_lc_rs},
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;
use tokio_socks::tcp::Socks5Stream;

pub(crate) fn crypto() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

pub(crate) fn public_roots() -> RootCertStore {
    RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned())
}

pub(crate) fn tls_connector(roots: RootCertStore) -> Result<TlsConnector, rustls::Error> {
    let config = ClientConfig::builder_with_provider(crypto())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

pub trait Stream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Stream for T {}

pub type BoxedStream = Pin<Box<dyn Stream>>;

#[async_trait]
pub trait Transport: Send + Sync {
    async fn dial(&self, host: &str, port: u16) -> io::Result<BoxedStream>;
}

pub struct DirectTransport;

#[async_trait]
impl Transport for DirectTransport {
    async fn dial(&self, host: &str, port: u16) -> io::Result<BoxedStream> {
        Ok(Box::pin(TcpStream::connect((host, port)).await?))
    }
}

const PROBE_INTERVAL: Duration = Duration::from_secs(1);
const PROBE_FAILURES: u32 = 5;

pub struct Socks5Transport {
    pub proxy: SocketAddr,
}

impl Socks5Transport {
    pub async fn until_unreachable(&self) {
        let mut failures = 0;
        while failures < PROBE_FAILURES {
            tokio::time::sleep(PROBE_INTERVAL).await;
            failures = match TcpStream::connect(self.proxy).await {
                Ok(_) => 0,
                Err(_) => failures + 1,
            };
        }
    }
}

#[async_trait]
impl Transport for Socks5Transport {
    async fn dial(&self, host: &str, port: u16) -> io::Result<BoxedStream> {
        let stream = Socks5Stream::connect(self.proxy, (host, port))
            .await
            .map_err(io::Error::other)?;
        Ok(Box::pin(stream))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_vanished_proxy_is_noticed_and_a_live_one_is_not() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let socks = Socks5Transport {
            proxy: listener.local_addr().unwrap(),
        };
        let live = tokio::time::timeout(Duration::from_secs(30), socks.until_unreachable()).await;
        assert!(live.is_err());
        drop(listener);
        socks.until_unreachable().await;
    }
}
