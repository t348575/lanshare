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
};

use axum::{
    Json,
    extract::{Request, State},
    http::{StatusCode, header::AUTHORIZATION},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;

pub use assemble::assemble;

use crate::{
    authz::TlsConfig,
    config::Config,
    store::{Store, StoreError},
};

pub struct ControlPlane {
    config: Config,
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
            config,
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

    pub async fn serve(self, listeners: Listeners) -> io::Result<()> {
        let audit_queue = audit::spawn_writer(self.store.clone());
        let control = Arc::new(self);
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
