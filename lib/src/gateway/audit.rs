use std::time::Duration;

use tokio::sync::broadcast::{self, Sender, error::RecvError};

use crate::{config::source::HttpSource, store::AuditEntry};

const BUFFERED: usize = 10_000;
const BATCH: usize = 256;
const FLUSH_EVERY: Duration = Duration::from_secs(2);

pub(super) fn spawn(sink: HttpSource) -> Sender<AuditEntry> {
    let (queue, mut entries) = broadcast::channel::<AuditEntry>(BUFFERED);
    tokio::spawn(async move {
        let mut batch = Vec::new();
        let mut flush = tokio::time::interval(FLUSH_EVERY);
        loop {
            tokio::select! {
                received = entries.recv() => match received {
                    Ok(entry) => {
                        batch.push(entry);
                        if batch.len() < BATCH {
                            continue;
                        }
                    }
                    Err(RecvError::Lagged(dropped)) => {
                        tracing::warn!(dropped, "audit buffer full; oldest decisions dropped");
                        continue;
                    }
                    Err(RecvError::Closed) => return,
                },
                _ = flush.tick() => {}
            }
            if batch.is_empty() {
                continue;
            }
            let sent = std::mem::take(&mut batch);
            let delivered = match serde_json::to_vec(&sent) {
                Ok(json) => sink.post(json).await.map_err(|error| error.to_string()),
                Err(error) => Err(error.to_string()),
            };
            if let Err(error) = delivered {
                tracing::warn!(%error, count = sent.len(), "audit delivery failed; logging the batch");
                for entry in &sent {
                    tracing::warn!(
                        at = entry.at,
                        email = entry.email,
                        provider = entry.provider,
                        host = entry.host,
                        decision = ?entry.decision,
                        source_ip = entry.source_ip,
                        share_id = entry.share_id,
                        "undelivered audit entry"
                    );
                }
            }
        }
    });
    queue
}
