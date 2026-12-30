use std::{io, sync::Arc, sync::atomic::Ordering};

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    routing::{get, post},
};
use chrono::DateTime;
use serde_json::{Value, json};
use tokio::net::TcpListener;

use super::Gateway;

impl Gateway {
    pub async fn serve_internal(self: Arc<Self>, listener: TcpListener) -> io::Result<()> {
        let addr = listener.local_addr()?;
        if !addr.ip().is_loopback() {
            return Err(io::Error::other(format!(
                "the internal listener must bind a loopback address, not {addr}"
            )));
        }
        tracing::info!(%addr, "internal listener");
        let router = Router::new()
            .route("/internal/reload", post(reload))
            .route("/internal/status", get(status))
            .with_state(self);
        axum::serve(listener, router).await
    }
}

async fn reload(State(gateway): State<Arc<Gateway>>) -> StatusCode {
    gateway.refresh().await;
    StatusCode::NO_CONTENT
}

async fn status(State(gateway): State<Arc<Gateway>>) -> Json<Value> {
    let last = gateway.last_request.load(Ordering::Relaxed);
    Json(json!({
        "last_request_at": (last > 0).then(|| DateTime::from_timestamp(last, 0)).flatten(),
        "active_connections": gateway.active.load(Ordering::Relaxed),
        "config_version": gateway.state.load().config.version,
    }))
}
