use std::{collections::HashMap, sync::Arc};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    middleware::from_fn_with_state,
    routing::post,
};
use tokio::sync::broadcast::{self, Sender, error::RecvError};

use super::{ControlPlane, require_token};
use crate::store::{AuditDecision, AuditEntry, Store};

const MAX_BODY_BYTES: usize = 1 << 20;
const QUEUE_BATCHES: usize = 64;
const PROBE_WINDOW_SECS: i64 = 600;
const PROBE_THRESHOLD: usize = 10;

type Batch = Arc<Vec<AuditEntry>>;

pub fn router(control: &ControlPlane) -> Router {
    Router::new()
        .route("/api/gateway/audit", post(ingest))
        .route_layer(from_fn_with_state(
            control.gateway_token.clone(),
            require_token,
        ))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(spawn_writer(control.store.clone()))
}

async fn ingest(
    State(queue): State<Sender<Batch>>,
    Json(batch): Json<Vec<AuditEntry>>,
) -> StatusCode {
    let _ = queue.send(Arc::new(batch));
    StatusCode::ACCEPTED
}

fn spawn_writer(store: Arc<Store>) -> Sender<Batch> {
    let (queue, mut batches) = broadcast::channel::<Batch>(QUEUE_BATCHES);
    tokio::task::spawn_blocking(move || {
        let mut misses = HashMap::new();
        loop {
            match batches.blocking_recv() {
                Ok(batch) => {
                    for entry in batch.iter() {
                        if let Err(error) = store.record(entry) {
                            tracing::error!(%error, "audit write failed");
                        }
                        if let Some(count) = probing(&mut misses, entry) {
                            tracing::warn!(
                                email = entry.email,
                                provider = entry.provider,
                                count,
                                window_secs = PROBE_WINDOW_SECS,
                                "signed-in guest keeps hitting hosts they were not given"
                            );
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

fn probing(misses: &mut HashMap<String, Vec<i64>>, entry: &AuditEntry) -> Option<usize> {
    let email = entry.email.as_ref()?;
    if entry.decision != AuditDecision::NotFound {
        return None;
    }
    let recent = misses.entry(email.to_ascii_lowercase()).or_default();
    recent.retain(|at| *at > entry.at - PROBE_WINDOW_SECS);
    recent.push(entry.at);
    (recent.len() == PROBE_THRESHOLD).then_some(recent.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probing_fires_once_per_burst_of_signed_in_misses() {
        let mut misses = HashMap::new();
        let miss = |at, email: Option<&str>, decision| AuditEntry {
            at,
            email: email.map(str::to_owned),
            provider: None,
            host: None,
            decision,
            source_ip: None,
            share_id: None,
        };
        let mut fired = Vec::new();
        for at in 0..12 {
            fired.extend(probing(
                &mut misses,
                &miss(at, Some("a@x.test"), AuditDecision::NotFound),
            ));
            assert_eq!(
                probing(&mut misses, &miss(at, None, AuditDecision::NotFound)),
                None
            );
            assert_eq!(
                probing(
                    &mut misses,
                    &miss(at, Some("b@x.test"), AuditDecision::Serve)
                ),
                None
            );
        }
        assert_eq!(fired, [PROBE_THRESHOLD]);
        assert_eq!(
            probing(
                &mut misses,
                &miss(2000, Some("A@x.test"), AuditDecision::NotFound)
            ),
            None
        );
        assert_eq!(misses["a@x.test"], [2000]);
    }
}
