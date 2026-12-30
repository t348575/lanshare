mod admin;
mod assemble;
mod audit;
mod gateway;

use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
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

pub use assemble::assemble;

use crate::{
    authz::TlsConfig,
    config::{self, Config, immutable_fields_changed, watch::Watcher},
    store::{ShareFilter, Store, StoreError},
};

const PUSH_TIMEOUT: Duration = Duration::from_secs(5);

pub struct ControlPlane {
    config: ArcSwap<Config>,
    changed: Notify,
    store: Arc<Store>,
    tls: TlsConfig,
    admin_token: Arc<str>,
    gateway_token: Arc<str>,
}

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
            admin_token: URL_SAFE_NO_PAD.encode(admin).into(),
            gateway_token: URL_SAFE_NO_PAD.encode(gateway).into(),
            config: ArcSwap::from_pointee(config),
            changed: Notify::new(),
            store: Arc::new(store),
            tls,
        })
    }

    pub fn open(
        config: Config,
        state_dir: &Path,
        tls_cert: &Path,
        tls_key: &Path,
    ) -> Result<Self, ControlError> {
        let io = |path: &Path| {
            let path = path.to_owned();
            move |source| ControlError::Io { path, source }
        };
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state_dir)
            .map_err(io(state_dir))?;
        let tls = TlsConfig {
            cert_pem: fs::read_to_string(tls_cert).map_err(io(tls_cert))?,
            key_pem: fs::read_to_string(tls_key).map_err(io(tls_key))?,
        };
        let control = Self::new(config, Store::open(&state_dir.join("lanshare.db"))?, tls)?;
        for (name, token) in [
            ("admin_token", &control.admin_token),
            ("gateway_token", &control.gateway_token),
        ] {
            let path = state_dir.join(name);
            OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)
                .and_then(|mut file| file.write_all(token.as_bytes()))
                .map_err(io(&path))?;
        }
        Ok(control)
    }

    pub async fn serve(
        self,
        listeners: Listeners,
        config_path: &Path,
        gateway_reload: Option<Uri>,
    ) -> io::Result<()> {
        let audit_queue = audit::spawn_writer(self.store.clone());
        let control = Arc::new(self);
        let watcher = Watcher::new(config_path).map_err(io::Error::other)?;
        let reloader = control.clone();
        tokio::spawn(watcher.run(move |path| reloader.reload(path)));
        if let Some(url) = gateway_reload {
            tokio::spawn(control.clone().push_reloads(url));
        }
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

async fn require_token(State(token): State<Arc<str>>, request: Request, next: Next) -> Response {
    let presented = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    if bool::from(presented.as_bytes().ct_eq(token.as_bytes())) {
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
