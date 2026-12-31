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
use serde::{Deserialize, Serialize};
use url::Url;

use super::{ApiError, ControlPlane, push_after_mutation, require_token};
use crate::{
    config::{Config, Service},
    store::{AuditEntry, AuditFilter, NewShare, Share, ShareFilter, SharePatch},
};

type Control = State<Arc<ControlPlane>>;

#[derive(Serialize, Deserialize)]
pub struct ShareView {
    #[serde(flatten)]
    pub share: Share,
    pub urls: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
}

impl ShareView {
    fn new(cfg: &Config, share: Share) -> Self {
        let urls = share
            .services
            .iter()
            .filter(|name| cfg.services.contains_key(*name))
            .map(|name| service_url(cfg, name))
            .collect();
        let link = cfg
            .wake_url
            .as_ref()
            .map(|url| format!("{}/{}", url.trim_end_matches('/'), share.id));
        Self { share, urls, link }
    }
}

#[derive(Serialize, Deserialize)]
pub struct ServiceView {
    #[serde(flatten)]
    pub service: Service,
    pub url: String,
}

fn service_url(cfg: &Config, name: &str) -> String {
    format!("https://{name}.{}", cfg.share_domain)
}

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
) -> Result<Json<Vec<ShareView>>, ApiError> {
    let filter = ShareFilter {
        email: query.email,
        live_at: query.live.then(|| Utc::now().timestamp()),
    };
    let cfg = control.config.load();
    let shares = control.store.list(filter)?;
    Ok(Json(
        shares
            .into_iter()
            .map(|share| ShareView::new(&cfg, share))
            .collect(),
    ))
}

async fn create(
    State(control): Control,
    Json(mut new): Json<NewShare>,
) -> Result<Json<ShareView>, ApiError> {
    let cfg = control.config.load();
    known(&cfg, &new.services, new.providers.as_deref())?;
    new.landing_url = new
        .landing_url
        .filter(|url| !url.trim().is_empty())
        .map(|url| landing_page(&cfg, &new.services, &url))
        .transpose()?;
    let share = control.store.create(new, Utc::now().timestamp())?;
    Ok(Json(ShareView::new(&cfg, share)))
}

async fn show(
    State(control): Control,
    Path(id): Path<String>,
) -> Result<Json<ShareView>, ApiError> {
    let share = control.store.get(&id)?.ok_or(ApiError::NotFound)?;
    Ok(Json(ShareView::new(&control.config.load(), share)))
}

async fn patch(
    State(control): Control,
    Path(id): Path<String>,
    Json(mut patch): Json<SharePatch>,
) -> Result<Json<ShareView>, ApiError> {
    let cfg = control.config.load();
    known(&cfg, patch.services.as_deref().unwrap_or_default(), None)?;
    known(&cfg, &patch.add_services, None)?;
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
    let current = patch.services.as_ref().unwrap_or(&share.services);
    if let Some(service) = patch
        .remove_services
        .iter()
        .find(|name| !current.contains(name))
    {
        return Err(ApiError::Invalid(format!("{service} is not in {id}")));
    }
    let services: Vec<String> = current
        .iter()
        .filter(|name| !patch.remove_services.contains(name))
        .chain(&patch.add_services)
        .cloned()
        .collect();
    if let Some(url) = patch.landing_url.as_ref().or(share.landing_url.as_ref()) {
        patch.landing_url = Some(if url.trim().is_empty() {
            String::new()
        } else {
            landing_page(&cfg, &services, url)?
        });
    }
    let share = control.store.patch(&id, patch, Utc::now().timestamp())?;
    Ok(Json(ShareView::new(&cfg, share)))
}

async fn revoke(
    State(control): Control,
    Path(id): Path<String>,
) -> Result<Json<ShareView>, ApiError> {
    let share = control.store.revoke(&id, Utc::now().timestamp())?;
    Ok(Json(ShareView::new(&control.config.load(), share)))
}

async fn services(State(control): Control) -> Json<BTreeMap<String, ServiceView>> {
    let cfg = control.config.load();
    Json(
        cfg.services
            .iter()
            .map(|(name, service)| {
                let view = ServiceView {
                    service: service.clone(),
                    url: service_url(&cfg, name),
                };
                (name.clone(), view)
            })
            .collect(),
    )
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
        return Err(ApiError::Invalid(unknown(
            "service",
            service,
            cfg.services.keys(),
        )));
    }
    if let Some(provider) = providers
        .unwrap_or_default()
        .iter()
        .find(|id| !cfg.oauth.contains_key(*id))
    {
        return Err(ApiError::Invalid(unknown(
            "provider",
            provider,
            cfg.oauth.keys(),
        )));
    }
    Ok(())
}

fn landing_page(cfg: &Config, services: &[String], url: &str) -> Result<String, ApiError> {
    Url::parse(url.trim())
        .ok()
        .filter(|page| {
            page.scheme() == "https"
                && page.port().is_none()
                && page.username().is_empty()
                && page.password().is_none()
                && services
                    .iter()
                    .any(|name| page.origin().ascii_serialization() == service_url(cfg, name))
        })
        .map(String::from)
        .ok_or_else(|| {
            let origins: Vec<String> = services.iter().map(|name| service_url(cfg, name)).collect();
            ApiError::Invalid(format!(
                "the page to open must be at {}",
                origins.join(" or ")
            ))
        })
}

fn unknown<'a>(kind: &str, name: &str, configured: impl Iterator<Item = &'a String>) -> String {
    let configured: Vec<&str> = configured.map(String::as_str).collect();
    format!(
        "unknown {kind} {name}; configured: {}",
        configured.join(", ")
    )
}
