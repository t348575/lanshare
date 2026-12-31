mod admin;
mod assemble;
mod audit;
mod gateway;

use std::{
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwap;

use axum::{
    Json,
    extract::{Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use http_body_util::Empty;
use hyper::{Method, Uri, body::Bytes};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Notify};

pub use admin::{ServiceView, ShareView};
pub use assemble::assemble;
use assemble::{Addresses, dialable};

use crate::{
    authz::TlsConfig,
    config::{self, Config, immutable_fields_changed, watch::Watcher},
    infra::certs::{Acme, needs_renewal},
    store::{ShareFilter, Store, StoreError},
    write_private,
};

const PUSH_TIMEOUT: Duration = Duration::from_secs(5);
const LOOKUP_INTERVAL: Duration = Duration::from_secs(60);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const RENEWAL_CHECK: Duration = Duration::from_secs(12 * 60 * 60);

pub struct ControlPlane {
    config: ArcSwap<Config>,
    addresses: ArcSwap<Addresses>,
    changed: Notify,
    reloaded: Notify,
    store: Arc<Store>,
    tls: ArcSwap<TlsConfig>,
    last_gateway_fetch: AtomicI64,
    admin_token: Token,
    gateway_token: Token,
    token_dir: Option<PathBuf>,
}

type Token = Arc<ArcSwap<String>>;

pub struct Listeners {
    pub admin: SocketAddr,
    pub gateway: SocketAddr,
    pub audit: SocketAddr,
}

#[derive(thiserror::Error, Debug)]
pub enum ControlError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("{}: {source}", path.display())]
    Io { path: PathBuf, source: io::Error },
}

impl ControlPlane {
    pub fn new(config: Config, store: Store, tls: TlsConfig) -> Result<Self, StoreError> {
        let (admin, gateway) = store.api_tokens()?;
        Ok(Self {
            admin_token: Arc::new(ArcSwap::from_pointee(URL_SAFE_NO_PAD.encode(admin))),
            gateway_token: Arc::new(ArcSwap::from_pointee(URL_SAFE_NO_PAD.encode(gateway))),
            token_dir: None,
            config: ArcSwap::from_pointee(config),
            addresses: ArcSwap::default(),
            changed: Notify::new(),
            reloaded: Notify::new(),
            store: Arc::new(store),
            tls: ArcSwap::from_pointee(tls),
            last_gateway_fetch: AtomicI64::new(0),
        })
    }

    pub fn open(config: Config, state_dir: &Path, tls: TlsConfig) -> Result<Self, ControlError> {
        let mut control = Self::new(config, Store::open(&state_dir.join("lanshare.db"))?, tls)?;
        control.token_dir = Some(state_dir.to_owned());
        for (name, token) in [
            ("admin_token", &control.admin_token),
            ("gateway_token", &control.gateway_token),
        ] {
            control.save_token(name, &token.load())?;
        }
        Ok(control)
    }

    fn save_token(&self, name: &str, token: &str) -> Result<(), ControlError> {
        let Some(dir) = &self.token_dir else {
            return Ok(());
        };
        let path = dir.join(name);
        write_private(&path, token.as_bytes()).map_err(|source| ControlError::Io { path, source })
    }

    fn rotate_gateway_token(&self) -> Result<String, ControlError> {
        let token = URL_SAFE_NO_PAD.encode(self.store.rotate_gateway_token()?);
        self.save_token("gateway_token", &token)?;
        self.gateway_token.store(Arc::new(token.clone()));
        tracing::info!("gateway token rotated");
        Ok(token)
    }

    pub async fn serve(
        self,
        listeners: Listeners,
        config_path: &Path,
        gateway_reload: Option<Uri>,
        acme: Option<Acme>,
    ) -> io::Result<()> {
        let audit_queue = audit::spawn_writer(self.store.clone());
        let control = Arc::new(self);
        let watcher = Watcher::new(config_path).map_err(io::Error::other)?;
        let reloader = control.clone();
        tokio::spawn(watcher.run(move |path| reloader.reload(path)));
        if let Some(url) = gateway_reload {
            tokio::spawn(control.clone().push_reloads(url));
        }
        if let Some(acme) = acme {
            tokio::spawn(control.clone().renew_certificates(acme));
        }
        control.look_up_backends(look_up).await;
        tokio::spawn(control.clone().follow_backends());
        let admin = bind("admin", listeners.admin).await?;
        let gateway = bind("gateway config", listeners.gateway).await?;
        let audit = bind("audit ingest", listeners.audit).await?;
        tokio::try_join!(
            axum::serve(admin, admin::router(control.clone())).into_future(),
            axum::serve(gateway, gateway::router(control.clone())).into_future(),
            axum::serve(audit, audit::router(&control, audit_queue)).into_future(),
        )?;
        Ok(())
    }

    pub fn reload(&self, path: &Path) {
        let candidate = match config::load(path) {
            Ok(candidate) => candidate,
            Err(error) => {
                if let config::ConfigError::Invalid { errors, .. } = &error {
                    for problem in errors {
                        tracing::warn!(%problem, "invalid config");
                    }
                }
                return tracing::warn!(%error, "config reload rejected; keeping previous");
            }
        };
        let running = self.config.load_full();
        if *running == candidate {
            return;
        }
        if let Some(field) = immutable_fields_changed(&running, &candidate) {
            return tracing::warn!(
                field,
                "config reload rejected: changing this needs a restart"
            );
        }
        let names = |from: &Config, to: &Config| -> Vec<String> {
            from.services
                .keys()
                .filter(|name| !to.services.contains_key(*name))
                .cloned()
                .collect()
        };
        let (added, removed) = (names(&candidate, &running), names(&running, &candidate));
        let live = ShareFilter {
            email: None,
            live_at: Some(Utc::now().timestamp()),
        };
        for share in self.store.list(live).unwrap_or_default() {
            for service in share
                .services
                .iter()
                .filter(|name| !candidate.services.contains_key(*name))
            {
                tracing::warn!(
                    share = share.id,
                    service,
                    "live share names a service that no longer exists"
                );
            }
        }
        self.config.store(Arc::new(candidate));
        match self.store.bump_config_version() {
            Ok(version) => tracing::info!(version, ?added, ?removed, "config reloaded"),
            Err(error) => tracing::error!(%error, "config swapped but the version bump failed"),
        }
        self.changed.notify_one();
        self.reloaded.notify_one();
    }

    async fn follow_backends(self: Arc<Self>) {
        loop {
            tokio::select! {
                () = self.reloaded.notified() => {}
                () = tokio::time::sleep(LOOKUP_INTERVAL) => {}
            }
            self.look_up_backends(look_up).await;
        }
    }

    async fn look_up_backends(&self, look_up: impl AsyncFn(&str) -> io::Result<Vec<IpAddr>>) {
        let config = self.config.load_full();
        let known = self.addresses.load_full();
        let mut latest = Addresses::new();
        for service in config.services.values() {
            let host = &service.backend_host;
            if host.parse::<IpAddr>().is_ok() || latest.contains_key(host) {
                continue;
            }
            match look_up(host).await {
                Ok(mut found) => {
                    found.sort();
                    found.dedup();
                    latest.insert(host.clone(), found);
                }
                Err(error) => {
                    tracing::warn!(%error, host, "backend name did not resolve");
                    if let Some(previous) = known.get(host) {
                        latest.insert(host.clone(), previous.clone());
                    }
                }
            }
        }
        for (name, service) in &config.services {
            if latest.contains_key(&service.backend_host)
                && dialable(&config, &latest, service).is_none()
            {
                tracing::warn!(
                    service = name,
                    "backend name has no address in allowed_backends"
                );
            }
        }
        if latest == *known {
            return;
        }
        self.addresses.store(Arc::new(latest));
        if let Err(error) = self.store.bump_config_version() {
            tracing::error!(%error, "backend addresses changed but the version bump failed");
        }
        self.changed.notify_one();
    }

    async fn renew_certificates(self: Arc<Self>, acme: Acme) {
        loop {
            tokio::time::sleep(RENEWAL_CHECK).await;
            if !needs_renewal(&self.tls.load().cert_pem, Utc::now()) {
                continue;
            }
            match acme.issue().await {
                Ok(tls) => {
                    self.tls.store(Arc::new(tls));
                    if let Err(error) = self.store.bump_config_version() {
                        tracing::error!(%error, "certificate renewed but the version bump failed");
                    }
                    self.changed.notify_one();
                }
                Err(error) => tracing::warn!(%error, "certificate renewal failed; retrying later"),
            }
        }
    }

    fn gateway_fetched(&self) {
        self.last_gateway_fetch
            .store(Utc::now().timestamp(), Ordering::Relaxed);
    }

    async fn push_reloads(self: Arc<Self>, url: Uri) {
        let client = Client::builder(TokioExecutor::new()).build_http::<Empty<Bytes>>();
        loop {
            self.changed.notified().await;
            let mut request = hyper::Request::new(Empty::new());
            *request.method_mut() = Method::POST;
            *request.uri_mut() = url.clone();
            match tokio::time::timeout(PUSH_TIMEOUT, client.request(request)).await {
                Ok(Ok(response)) => tracing::debug!(status = %response.status(), "reload pushed"),
                Ok(Err(error)) => {
                    tracing::warn!(%error, "reload push failed; the gateway poll will catch up")
                }
                Err(_) => tracing::warn!("reload push timed out; the gateway poll will catch up"),
            }
        }
    }
}

async fn look_up(host: &str) -> io::Result<Vec<IpAddr>> {
    let found = tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((host, 0))).await??;
    Ok(found.map(|address| address.ip()).collect())
}

async fn push_after_mutation(
    State(control): State<Arc<ControlPlane>>,
    request: Request,
    next: Next,
) -> Response {
    let mutation = request.method() != Method::GET;
    let response = next.run(request).await;
    if mutation && response.status().is_success() {
        control.changed.notify_one();
    }
    response
}

async fn bind(name: &str, addr: SocketAddr) -> io::Result<TcpListener> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(listener = name, addr = %listener.local_addr()?, "listening");
    Ok(listener)
}

async fn require_token(State(token): State<Token>, request: Request, next: Next) -> Response {
    let presented = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if bool::from(presented.as_bytes().ct_eq(token.load().as_bytes())) {
        next.run(request).await
    } else {
        StatusCode::UNAUTHORIZED.into_response()
    }
}

enum ApiError {
    NotFound,
    Invalid(String),
    Internal,
}

impl From<StoreError> for ApiError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound => Self::NotFound,
            StoreError::NoMembers => Self::Invalid(error.to_string()),
            error => {
                tracing::error!(%error, "store failure");
                Self::Internal
            }
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::NotFound => (StatusCode::NOT_FOUND, "not found".to_owned()),
            Self::Invalid(message) => (StatusCode::BAD_REQUEST, message),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal error".to_owned(),
            ),
        };
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}

#[cfg(test)]
mod tests;
