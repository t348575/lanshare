use std::sync::Arc;

use axum::{
    Json, Router,
    extract::State,
    http::{
        HeaderMap, StatusCode,
        header::{ETAG, IF_NONE_MATCH},
    },
    middleware::from_fn_with_state,
    response::{IntoResponse, Response},
    routing::get,
};
use chrono::Utc;

use super::{ApiError, ControlPlane, assemble, audit, require_token};

pub fn router(control: Arc<ControlPlane>) -> Router {
    let audit = audit::router(&control);
    Router::new()
        .route("/api/gateway/config", get(config))
        .route_layer(from_fn_with_state(
            control.gateway_token.clone(),
            require_token,
        ))
        .with_state(control)
        .merge(audit)
}

async fn config(
    State(control): State<Arc<ControlPlane>>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    control.gateway_fetched();
    let etag = |version: u64| format!("\"{version}\"");
    let current = etag(control.store.config_version()?);
    if headers
        .get(IF_NONE_MATCH)
        .is_some_and(|value| value.as_bytes() == current.as_bytes())
    {
        return Ok((StatusCode::NOT_MODIFIED, [(ETAG, current)]).into_response());
    }
    let payload = assemble(
        &control.config.load(),
        &control.addresses.load(),
        &control.store,
        &control.tls.load(),
        Utc::now().timestamp(),
    )?;
    Ok(([(ETAG, etag(payload.version))], Json(payload)).into_response())
}
