use std::{
    collections::HashSet,
    io,
    net::SocketAddr,
    sync::{
        Arc, PoisonError,
        atomic::{AtomicUsize, Ordering},
    },
};

use hyper::{
    HeaderMap, Request, Response, StatusCode, Uri,
    body::Incoming,
    client::conn::http1,
    header::{
        CONNECTION, COOKIE, FORWARDED, HOST, HeaderName, HeaderValue, InvalidHeaderValue,
        PROXY_AUTHENTICATE, PROXY_AUTHORIZATION, SET_COOKIE, TE, TRAILER, TRANSFER_ENCODING,
        UPGRADE,
    },
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{InvalidDnsNameError, ServerName};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{Body, Gateway, SESSION_COOKIE, respond};
use crate::{authz::Backend, transport::BoxedStream};

const MAX_UPSTREAM_CONNECTIONS: usize = 256;
const CONFINED_PREFIX: &str = "lanshare_app_";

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

struct Active {
    count: Arc<AtomicUsize>,
    _permit: Arc<OwnedSemaphorePermit>,
}

impl Active {
    fn new(count: &Arc<AtomicUsize>, permit: &Arc<OwnedSemaphorePermit>) -> Self {
        count.fetch_add(1, Ordering::Relaxed);
        Self {
            count: count.clone(),
            _permit: permit.clone(),
        }
    }
}

impl Drop for Active {
    fn drop(&mut self) {
        self.count.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(super) async fn forward(
    gateway: &Gateway,
    backend: Backend,
    request: Request<Incoming>,
    peer: SocketAddr,
) -> Response<Body> {
    let limit = gateway
        .upstreams
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry((backend.host.clone(), backend.port))
        .or_insert_with(|| Arc::new(Semaphore::new(MAX_UPSTREAM_CONNECTIONS)))
        .clone();
    let Ok(permit) = limit.try_acquire_owned() else {
        tracing::warn!(host = %backend.host, port = backend.port, "upstream connection cap reached");
        return respond(
            StatusCode::SERVICE_UNAVAILABLE,
            "text/plain; charset=utf-8",
            "",
        );
    };
    match proxy(gateway, &backend, request, peer, Arc::new(permit)).await {
        Ok(response) => response,
        Err(error) => {
            tracing::warn!(%error, host = %backend.host, port = backend.port, "upstream failed");
            respond(StatusCode::BAD_GATEWAY, "text/plain; charset=utf-8", "")
        }
    }
}

async fn proxy(
    gateway: &Gateway,
    backend: &Backend,
    mut request: Request<Incoming>,
    peer: SocketAddr,
    permit: Arc<OwnedSemaphorePermit>,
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
    restore_app_cookies(headers);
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
    let active = Active::new(&gateway.active, &permit);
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
        let active = Active::new(&gateway.active, &permit);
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
    confine_set_cookies(response.headers_mut());
    Ok(response.map(http_body_util::Either::Left))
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

fn restore_app_cookies(headers: &mut HeaderMap) {
    let pairs: Vec<(String, String)> = headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .map(str::trim)
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let name = pair.split('=').next().unwrap_or_default().trim();
            (name.to_owned(), pair.to_owned())
        })
        .collect();
    let confined: HashSet<&str> = pairs
        .iter()
        .filter_map(|(name, _)| name.strip_prefix(CONFINED_PREFIX))
        .collect();
    let kept: Vec<&str> = pairs
        .iter()
        .filter(|(name, _)| !confined.contains(name.as_str()))
        .map(|(_, pair)| pair.strip_prefix(CONFINED_PREFIX).unwrap_or(pair))
        .filter(|pair| pair.split('=').next().map(str::trim) != Some(SESSION_COOKIE))
        .collect();
    headers.remove(COOKIE);
    if !kept.is_empty()
        && let Ok(value) = HeaderValue::from_str(&kept.join("; "))
    {
        headers.insert(COOKIE, value);
    }
}

fn confine_set_cookies(headers: &mut HeaderMap) {
    let kept: Vec<HeaderValue> = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(host_only_cookie)
        .collect();
    headers.remove(SET_COOKIE);
    headers.extend(kept.into_iter().map(|value| (SET_COOKIE, value)));
}

fn host_only_cookie(value: &HeaderValue) -> Option<HeaderValue> {
    let text = value.to_str().ok()?;
    let (pair, attributes) = text.split_once(';').unwrap_or((text, ""));
    let pair = pair.trim();
    let (name, _) = pair.split_once('=')?;
    if name.trim() == SESSION_COOKIE {
        return None;
    }
    let (domain, kept): (Vec<&str>, Vec<&str>) = attributes
        .split(';')
        .map(str::trim)
        .filter(|attribute| !attribute.is_empty())
        .partition(|attribute| {
            attribute
                .split('=')
                .next()
                .is_some_and(|key| key.trim().eq_ignore_ascii_case("domain"))
        });
    if domain.is_empty() {
        return Some(value.clone());
    }
    let renamed = format!("{CONFINED_PREFIX}{pair}");
    let cookie: Vec<&str> = std::iter::once(renamed.as_str()).chain(kept).collect();
    HeaderValue::from_str(&cookie.join("; ")).ok()
}
