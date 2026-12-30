use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
};

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    middleware::from_fn_with_state,
    routing::{get, post},
};
use chrono::Utc;
use serde::Deserialize;

use super::{ApiError, ControlPlane, push_after_mutation, require_token};
use crate::{
    config::{Config, Service},
    store::{AuditEntry, AuditFilter, NewShare, Share, ShareFilter, SharePatch},
};

type Control = State<Arc<ControlPlane>>;

pub fn router(control: Arc<ControlPlane>) -> Router {
    Router::new()
        .route("/api/shares", get(list).post(create))
        .route("/api/shares/{id}", get(show).patch(patch).delete(revoke))
        .route("/api/services", get(services))
        .route("/api/audit", get(audit))
        .route("/api/gateway", get(gateway))
        .route("/api/gateway/token", post(rotate_gateway_token))
        .route_layer(from_fn_with_state(control.clone(), push_after_mutation))
        .route_layer(from_fn_with_state(
            control.admin_token.clone(),
            require_token,
        ))
        .with_state(control)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListQuery {
    email: Option<String>,
    #[serde(default)]
    live: bool,
}

async fn list(
    State(control): Control,
    Query(query): Query<ListQuery>,
) -> Result<Json<Vec<Share>>, ApiError> {
    let filter = ShareFilter {
        email: query.email,
        live_at: query.live.then(|| Utc::now().timestamp()),
    };
    Ok(Json(control.store.list(filter)?))
}

async fn create(
    State(control): Control,
    Json(new): Json<NewShare>,
) -> Result<Json<Share>, ApiError> {
    known(
        &control.config.load(),
        &new.services,
        new.providers.as_deref(),
    )?;
    Ok(Json(control.store.create(new, Utc::now().timestamp())?))
}

async fn show(State(control): Control, Path(id): Path<String>) -> Result<Json<Share>, ApiError> {
    control.store.get(&id)?.map(Json).ok_or(ApiError::NotFound)
}

async fn patch(
    State(control): Control,
    Path(id): Path<String>,
    Json(patch): Json<SharePatch>,
) -> Result<Json<Share>, ApiError> {
    known(
        &control.config.load(),
        patch.services.as_deref().unwrap_or_default(),
        None,
    )?;
    let share = control.store.get(&id)?.ok_or(ApiError::NotFound)?;
    if let Some(email) = patch.remove_members.iter().find(|email| {
        !share
            .emails
            .iter()
            .any(|member| member.eq_ignore_ascii_case(email))
    }) {
        return Err(ApiError::Invalid(format!(
            "{email} is not a live member of {id}"
        )));
    }
    Ok(Json(control.store.patch(
        &id,
        patch,
        Utc::now().timestamp(),
    )?))
}

async fn revoke(State(control): Control, Path(id): Path<String>) -> Result<Json<Share>, ApiError> {
    Ok(Json(control.store.revoke(&id, Utc::now().timestamp())?))
}

async fn services(State(control): Control) -> Json<BTreeMap<String, Service>> {
    Json(control.config.load().services.clone())
}

async fn gateway(State(control): Control) -> Result<Json<serde_json::Value>, ApiError> {
    let fetched = control.last_gateway_fetch.load(Ordering::Relaxed);
    Ok(Json(serde_json::json!({
        "config_version": control.store.config_version()?,
        "last_fetch_at": (fetched > 0).then_some(fetched),
    })))
}

async fn rotate_gateway_token(
    State(control): Control,
) -> Result<Json<serde_json::Value>, ApiError> {
    let token = control.rotate_gateway_token().map_err(|error| {
        tracing::error!(%error, "gateway token rotation failed");
        ApiError::Internal
    })?;
    Ok(Json(serde_json::json!({ "token": token })))
}

async fn audit(
    State(control): Control,
    Query(filter): Query<AuditFilter>,
) -> Result<Json<Vec<AuditEntry>>, ApiError> {
    Ok(Json(control.store.query(filter)?))
}

fn known(cfg: &Config, services: &[String], providers: Option<&[String]>) -> Result<(), ApiError> {
    if let Some(service) = services
        .iter()
        .find(|name| !cfg.services.contains_key(*name))
    {
        return Err(ApiError::Invalid(format!("unknown service {service}")));
    }
    if let Some(provider) = providers
        .unwrap_or_default()
        .iter()
        .find(|id| !cfg.oauth.contains_key(*id))
    {
        return Err(ApiError::Invalid(format!("unknown provider {provider}")));
    }
    Ok(())
}
