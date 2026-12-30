use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    middleware::from_fn_with_state,
    routing::post,
};
use tokio::sync::broadcast::{self, Sender, error::RecvError};

use super::{ControlPlane, require_token};
use crate::store::{AuditEntry, Store};

const MAX_BODY_BYTES: usize = 1 << 20;
const QUEUE_BATCHES: usize = 64;

type Batch = Arc<Vec<AuditEntry>>;

pub fn router(control: &ControlPlane, queue: Sender<Batch>) -> Router {
    Router::new()
        .route("/api/gateway/audit", post(ingest))
        .route_layer(from_fn_with_state(
            control.gateway_token.clone(),
            require_token,
        ))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(queue)
}

async fn ingest(
    State(queue): State<Sender<Batch>>,
    Json(batch): Json<Vec<AuditEntry>>,
) -> StatusCode {
    let _ = queue.send(Arc::new(batch));
    StatusCode::ACCEPTED
}

pub fn spawn_writer(store: Arc<Store>) -> Sender<Batch> {
    let (queue, mut batches) = broadcast::channel::<Batch>(QUEUE_BATCHES);
    tokio::task::spawn_blocking(move || {
        loop {
            match batches.blocking_recv() {
                Ok(batch) => {
                    for entry in batch.iter() {
                        if let Err(error) = store.record(entry) {
                            tracing::error!(%error, "audit write failed");
                        }
                    }
                }
                Err(RecvError::Lagged(dropped)) => {
                    tracing::warn!(dropped_batches = dropped, "audit queue full")
                }
                Err(RecvError::Closed) => break,
            }
        }
    });
    queue
}
