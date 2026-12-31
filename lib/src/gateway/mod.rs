mod audit;
mod auth;
mod proxy;
mod reload;

use std::{
    collections::HashMap,
    convert::Infallible,
    fmt,
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
    sync::{
        Arc, Mutex,
        atomic::{AtomicI64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use chrono::Utc;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use http_body_util::{Either, Full};
use hyper::{
    HeaderMap, Request, Response, StatusCode, Uri,
    body::{Bytes, Incoming},
    header::{
        CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, HOST, HeaderValue, LOCATION,
        REFERRER_POLICY, X_FRAME_OPTIONS,
    },
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    crypto::{CryptoProvider, aws_lc_rs},
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, broadcast::Sender},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use url::form_urlencoded;

use crate::{
    authz::{self, Decision, GatewayConfig, Identity, TlsConfig, authorize},
    config::source::{HttpSource, SourceError},
    oauth::{self, HttpClient, OAuthError, Providers},
    session,
    store::{AuditDecision, AuditEntry},
    transport::Transport,
};

pub const SESSION_COOKIE: &str = "lanshare_session";

const BOOT_ATTEMPTS: u32 = 5;
const POLL_INTERVAL: Duration = Duration::from_secs(60);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADERS: usize = 100;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const AUTH_REQUESTS_PER_MINUTE: NonZeroU32 = match NonZeroU32::new(30) {
    Some(rate) => rate,
    None => NonZeroU32::MIN,
};
const PAGE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

pub type Body = Either<Incoming, Full<Bytes>>;

pub struct Gateway {
    state: ArcSwap<RuntimeState>,
    transport: Arc<dyn Transport>,
    source: HttpSource,
    connector: TlsConnector,
    http: HttpClient,
    active: Arc<AtomicUsize>,
    last_request: AtomicI64,
    audit: Sender<AuditEntry>,
    auth_requests: DefaultKeyedRateLimiter<IpAddr>,
    upstreams: Mutex<HashMap<(String, u16), Arc<Semaphore>>>,
}

struct RuntimeState {
    config: GatewayConfig,
    cert: Arc<CertifiedKey>,
    providers: Providers,
}

#[derive(thiserror::Error, Debug)]
pub enum GatewayError {
    #[error("config fetch: {0}")]
    Source(#[from] SourceError),
    #[error("certificate PEM: {0}")]
    Pem(#[from] rustls::pki_types::pem::Error),
    #[error("tls: {0}")]
    Tls(#[from] rustls::Error),
    #[error("oauth: {0}")]
    OAuth(#[from] OAuthError),
}

impl RuntimeState {
    fn new(config: GatewayConfig, http: &HttpClient) -> Result<Self, GatewayError> {
        let callback = format!(
            "https://{}.{}/oauth/callback",
            config.auth_subdomain, config.share_domain
        );
        Ok(Self {
            cert: certified_key(&config.tls)?,
            providers: oauth::build(&config.oauth, &callback, http),
            config,
        })
    }
}

impl Gateway {
    pub async fn start(
        config_url: Uri,
        audit_url: Uri,
        token: String,
        transport: Arc<dyn Transport>,
    ) -> Result<Arc<Self>, GatewayError> {
        let audit = audit::spawn(HttpSource::new(
            audit_url,
            token.clone(),
            transport.clone(),
        )?);
        let source = HttpSource::new(config_url, token, transport.clone())?;
        let mut attempt = 0;
        let config = loop {
            attempt += 1;
            match source.fetch(None).await {
                Ok(Some(config)) => break config,
                Ok(None) => return Err(SourceError::Status(StatusCode::NOT_MODIFIED).into()),
                Err(error) if attempt < BOOT_ATTEMPTS => {
                    tracing::warn!(%error, attempt, "boot config fetch failed; retrying");
                    tokio::time::sleep(Duration::from_secs(1 << attempt)).await;
                }
                Err(error) => return Err(error.into()),
            }
        };
        tracing::info!(version = config.version, "config loaded");
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let client = ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let http = oauth::http_client()?;
        Ok(Arc::new(Self {
            state: ArcSwap::from_pointee(RuntimeState::new(config, &http)?),
            transport,
            source,
            connector: TlsConnector::from(Arc::new(client)),
            http,
            active: Arc::default(),
            last_request: AtomicI64::default(),
            audit,
            auth_requests: RateLimiter::keyed(Quota::per_minute(AUTH_REQUESTS_PER_MINUTE)),
            upstreams: Mutex::default(),
        }))
    }

    pub async fn serve(self: Arc<Self>, listener: TcpListener) -> Result<(), GatewayError> {
        let mut tls = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(CertResolver(self.clone())));
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));

        let poller = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(POLL_INTERVAL).await;
                poller.auth_requests.retain_recent();
                poller.refresh().await;
            }
        });

        tracing::info!(addr = ?listener.local_addr().ok(), "gateway listening");
        loop {
            let (tcp, peer) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    tracing::warn!(%error, "accept failed");
                    continue;
                }
            };
            let acceptor = acceptor.clone();
            let gateway = self.clone();
            tokio::spawn(async move {
                let Ok(Ok(stream)) =
                    tokio::time::timeout(HEADER_READ_TIMEOUT, acceptor.accept(tcp)).await
                else {
                    return;
                };
                let service = service_fn(move |request| {
                    let gateway = gateway.clone();
                    async move { Ok::<_, Infallible>(gateway.handle(request, peer).await) }
                });
                let served = http1::Builder::new()
                    .timer(TokioTimer::new())
                    .header_read_timeout(HEADER_READ_TIMEOUT)
                    .max_headers(MAX_HEADERS)
                    .max_buf_size(MAX_HEADER_BYTES)
                    .serve_connection(TokioIo::new(stream), service)
                    .with_upgrades()
                    .await;
                if let Err(error) = served {
                    tracing::debug!(%error, "connection ended");
                }
            });
        }
    }

    pub async fn until_idle(&self, limit: Duration) {
        let tick = (limit / 10).clamp(Duration::from_millis(10), Duration::from_secs(5));
        let mut last_request = self.last_request.load(Ordering::Relaxed);
        let mut quiet_since = Instant::now();
        while quiet_since.elapsed() < limit {
            tokio::time::sleep(tick).await;
            let latest = self.last_request.load(Ordering::Relaxed);
            if latest != last_request || self.active.load(Ordering::Relaxed) > 0 {
                last_request = latest;
                quiet_since = Instant::now();
            }
        }
        tracing::info!(idle_secs = limit.as_secs(), "no guest activity; stopping");
    }

    pub async fn refresh(&self) {
        let running = self.state.load().config.version;
        let fetched = self
            .source
            .fetch(Some(running))
            .await
            .map_err(GatewayError::from);
        match fetched.and_then(|config| {
            config
                .map(|config| RuntimeState::new(config, &self.http))
                .transpose()
        }) {
            Ok(Some(state)) => {
                tracing::info!(version = state.config.version, "config reloaded");
                self.state.store(Arc::new(state));
            }
            Ok(None) => {}
            Err(error) => tracing::warn!(%error, "config refresh failed; keeping previous"),
        }
    }

    async fn handle(&self, request: Request<Incoming>, peer: SocketAddr) -> Response<Body> {
        let state = self.state.load_full();
        let config = &state.config;
        let now = Utc::now();
        let host = request
            .headers()
            .get(HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        if authz::subdomain(config, &host).as_deref() == Some(config.auth_subdomain.as_str()) {
            if self.auth_requests.check_key(&peer.ip()).is_err() {
                return not_found();
            }
            return auth::handle(&state, &request, now).await;
        }
        let identity = cookie(request.headers(), SESSION_COOKIE)
            .and_then(|cookie| session::verify(&config.session, cookie, now).ok())
            .map(|claims| Identity {
                email: claims.e,
                provider_id: claims.p,
            });

        let decision = authorize(config, &host, identity.as_ref(), now);
        let _ = self.audit.send(AuditEntry {
            at: now.timestamp(),
            email: identity.as_ref().map(|who| who.email.clone()),
            provider: identity.as_ref().map(|who| who.provider_id.clone()),
            host: Some(host.clone()),
            decision: match decision {
                Decision::Serve { .. } => AuditDecision::Serve,
                Decision::Login { .. } => AuditDecision::Login,
                Decision::NotFound => AuditDecision::NotFound,
            },
            source_ip: Some(peer.ip().to_string()),
            share_id: match &decision {
                Decision::Serve { share_id, .. } => Some(share_id.clone()),
                _ => None,
            },
        });
        match decision {
            Decision::Serve { backend, .. } => {
                self.last_request.store(now.timestamp(), Ordering::Relaxed);
                proxy::forward(self, backend, request, peer).await
            }
            Decision::Login { rd } => {
                let path = request
                    .uri()
                    .path_and_query()
                    .map_or("/", |path| path.as_str());
                let rd = format!("{}{path}", rd.trim_end_matches('/'));
                let location = format!(
                    "https://{}.{}/login?rd={}",
                    config.auth_subdomain,
                    config.share_domain,
                    form_urlencoded::byte_serialize(rd.as_bytes()).collect::<String>()
                );
                redirect(location)
            }
            Decision::NotFound => not_found(),
        }
    }
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .find_map(|pair| pair.trim().strip_prefix(name)?.strip_prefix('='))
}

fn not_found() -> Response<Body> {
    respond(
        StatusCode::NOT_FOUND,
        "text/plain; charset=utf-8",
        "not found\n",
    )
}

fn redirect(location: String) -> Response<Body> {
    let Ok(location) = HeaderValue::try_from(location) else {
        return not_found();
    };
    let mut response = respond(StatusCode::FOUND, "text/plain; charset=utf-8", "");
    response.headers_mut().insert(LOCATION, location);
    response
}

fn respond(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Response<Body> {
    let mut response = Response::new(Either::Right(Full::new(body.into())));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(PAGE_CSP));
    headers.insert(X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

fn certified_key(tls: &TlsConfig) -> Result<Arc<CertifiedKey>, GatewayError> {
    let chain =
        CertificateDer::pem_slice_iter(tls.cert_pem.as_bytes()).collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(tls.key_pem.as_bytes())?;
    Ok(Arc::new(CertifiedKey::from_der(chain, key, &provider())?))
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(aws_lc_rs::default_provider())
}

struct CertResolver(Arc<Gateway>);

impl fmt::Debug for CertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CertResolver")
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.state.load().cert.clone())
    }
}

#[cfg(test)]
mod tests;
