use std::{collections::BTreeMap, net::IpAddr};

use chrono::{DateTime, Utc};

use crate::{
    authz::{GatewayConfig, Share, TlsConfig},
    config::{Config, Service},
    store::{ShareFilter, Store, StoreError},
};

pub type Addresses = BTreeMap<String, Vec<IpAddr>>;

pub fn assemble(
    cfg: &Config,
    addresses: &Addresses,
    store: &Store,
    tls: &TlsConfig,
    now: i64,
) -> Result<GatewayConfig, StoreError> {
    let version = store.config_version()?;
    let shares = store
        .list(ShareFilter::default())?
        .into_iter()
        .filter(|share| share.valid_until > now)
        .map(|share| Share {
            valid_from: instant(share.valid_from),
            valid_until: instant(share.valid_until),
            id: share.id,
            emails: share.emails,
            services: share.services,
            providers: share.providers,
        })
        .collect();

    Ok(GatewayConfig {
        version,
        share_domain: cfg.share_domain.clone(),
        auth_subdomain: cfg.auth_subdomain.clone(),
        services: cfg
            .services
            .iter()
            .filter_map(|(name, service)| Some((name.clone(), dialable(cfg, addresses, service)?)))
            .collect(),
        shares,
        session: store.session_key()?,
        oauth: cfg.oauth.clone(),
        tls: tls.clone(),
    })
}

pub fn dialable(cfg: &Config, addresses: &Addresses, service: &Service) -> Option<Service> {
    if service.backend_host.parse::<IpAddr>().is_ok() {
        return Some(service.clone());
    }
    let address = addresses
        .get(&service.backend_host)?
        .iter()
        .find(|address| cfg.allows_backend(**address))?;
    Some(Service {
        backend_host: address.to_string(),
        host_override: service
            .host_override
            .clone()
            .or_else(|| Some(service.backend_host.clone())),
        ..service.clone()
    })
}

fn instant(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).unwrap_or(if secs < 0 {
        DateTime::<Utc>::MIN_UTC
    } else {
        DateTime::<Utc>::MAX_UTC
    })
}
