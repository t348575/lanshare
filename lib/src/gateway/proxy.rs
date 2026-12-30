use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use http_body_util::{Either, Full};
use hyper::{
    HeaderMap, Request, Response, StatusCode, Uri,
    body::{Bytes, Incoming},
    client::conn::http1,
    header::{
        CONNECTION, COOKIE, FORWARDED, HOST, HeaderName, HeaderValue, InvalidHeaderValue,
        PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, SET_COOKIE, TE, TRAILER, TRANSFER_ENCODING,
        UPGRADE,
    },
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{InvalidDnsNameError, ServerName};

use super::{Body, Gateway, SESSION_COOKIE};
use crate::{authz::Backend, transport::BoxedStream};

const HOP_BY_HOP: [HeaderName; 8] = [
    CONNECTION,
    HeaderName::from_static("keep-alive"),
    PROXY_AUTHENTICATE,
    PROXY_AUTHORIZATION,
    TE,
    TRAILER,
    TRANSFER_ENCODING,
    UPGRADE,
];

#[derive(thiserror::Error, Debug)]
enum ProxyError {
    #[error("dial: {0}")]
    Io(#[from] io::Error),
    #[error("upstream: {0}")]
    Http(#[from] hyper::Error),
    #[error("backend name: {0}")]
    Name(#[from] InvalidDnsNameError),
    #[error("header: {0}")]
    Header(#[from] InvalidHeaderValue),
}

struct Active(Arc<AtomicUsize>);

impl Active {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self(count.clone())
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) async fn forward(
    gateway: &Gateway,
    backend: Backend,
    request: Request<Incoming>,
    peer: SocketAddr,
) -> Response<Body> {
    match proxy(gateway, &backend, request, peer).await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(%error, host = %backend.host, port = backend.port, "upstream failed");
            let mut response = Response::new(Either::Right(Full::new(Bytes::new())));
            *response.status_mut() = StatusCode::BAD_GATEWAY;
            response
        }
    }
}

async fn proxy(
    gateway: &Gateway,
    backend: &Backend,
    mut request: Request<Incoming>,
    peer: SocketAddr,
) -> Result<Response<Body>, ProxyError> {
    let authority = backend.host_override.as_deref().unwrap_or(&backend.host);
    let upgrading = request.headers().contains_key(UPGRADE);
    let guest_upgrade = upgrading.then(|| hyper::upgrade::on(&mut request));

    let (mut parts, body) = request.into_parts();
    parts.uri = parts
        .uri
        .path_and_query()
        .map_or_else(|| Uri::from_static("/"), |path| path.clone().into());
    let guest_host = parts.headers.remove(HOST);
    let headers = &mut parts.headers;
    strip_hop_by_hop(headers, upgrading);
    headers.remove(FORWARDED);
    let forwarded: Vec<HeaderName> = headers
        .keys()
        .filter(|name| name.as_str().starts_with("x-forwarded-"))
        .cloned()
        .collect();
    for name in forwarded {
        headers.remove(name);
    }
    strip_session_cookie(headers);
    headers.insert(HOST, HeaderValue::from_str(authority)?);
    headers.insert(
        "x-forwarded-for",
        HeaderValue::from_str(&peer.ip().to_string())?,
    );
    headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
    if let Some(host) = guest_host {
        headers.insert("x-forwarded-host", host);
    }

    let mut stream = gateway.transport.dial(&backend.host, backend.port).await?;
    if backend.tls {
        let name = ServerName::try_from(authority.to_owned())?;
        stream = Box::pin(gateway.connector.connect(name, stream).await?) as BoxedStream;
    }
    let (mut sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
    let active = Active::new(&gateway.active);
    tokio::spawn(async move {
        let _active = active;
        if let Err(error) = connection.with_upgrades().await {
            tracing::debug!(%error, "upstream connection ended");
        }
    });

    let mut response = sender
        .send_request(Request::from_parts(parts, body))
        .await?;
    let switching = response.status() == StatusCode::SWITCHING_PROTOCOLS;
    if switching && let Some(guest) = guest_upgrade {
        let upstream = hyper::upgrade::on(&mut response);
        let active = Active::new(&gateway.active);
        tokio::spawn(async move {
            let _active = active;
            let (Ok(guest), Ok(upstream)) = tokio::join!(guest, upstream) else {
                return;
            };
            let copied = tokio::io::copy_bidirectional(
                &mut TokioIo::new(guest),
                &mut TokioIo::new(upstream),
            )
            .await;
            if let Err(error) = copied {
                tracing::debug!(%error, "upgraded connection ended");
            }
        });
    }
    strip_hop_by_hop(response.headers_mut(), switching);
    filter_set_cookies(response.headers_mut());
    Ok(response.map(Either::Left))
}

fn strip_hop_by_hop(headers: &mut HeaderMap, upgrading: bool) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named.iter().chain(&HOP_BY_HOP) {
        if !(upgrading && (name == CONNECTION || name == UPGRADE)) {
            headers.remove(name);
        }
    }
}

fn strip_session_cookie(headers: &mut HeaderMap) {
    let kept: Vec<String> = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter(|pair| !pair.is_empty() && pair.split('=').next() != Some(SESSION_COOKIE))
        .map(str::to_owned)
        .collect();
    headers.remove(COOKIE);
    if !kept.is_empty()
        && let Ok(value) = HeaderValue::from_str(&kept.join("; "))
    {
        headers.insert(COOKIE, value);
    }
}

fn filter_set_cookies(headers: &mut HeaderMap) {
    let kept: Vec<HeaderValue> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter(|value| allowed_set_cookie(value))
        .cloned()
        .collect();
    headers.remove(SET_COOKIE);
    headers.extend(kept.into_iter().map(|value| (SET_COOKIE, value)));
}

fn allowed_set_cookie(value: &HeaderValue) -> bool {
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parts = value.split(';');
    let name = parts
        .next()
        .and_then(|pair| pair.split_once('='))
        .map(|(name, _)| name.trim());
    name.is_some_and(|name| name != SESSION_COOKIE)
        && !parts.any(|attribute| {
            attribute
                .split('=')
                .next()
                .is_some_and(|key| key.trim().eq_ignore_ascii_case("domain"))
        })
}
