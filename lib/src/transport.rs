use std::{io, net::SocketAddr, pin::Pin};

use async_trait::async_trait;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
};
use tokio_socks::tcp::Socks5Stream;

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

pub struct Socks5Transport {
    pub proxy: SocketAddr,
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
