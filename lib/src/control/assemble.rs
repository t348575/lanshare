use chrono::{DateTime, Utc};

use crate::{
    authz::{GatewayConfig, Share, TlsConfig},
    config::Config,
    store::{ShareFilter, Store, StoreError},
};

pub fn assemble(
    cfg: &Config,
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
        services: cfg.services.clone(),
        shares,
        session: store.session_key()?,
        oauth: cfg.oauth.clone(),
        tls: tls.clone(),
    })
}

fn instant(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, 0).unwrap_or(if secs < 0 {
        DateTime::<Utc>::MIN_UTC
    } else {
        DateTime::<Utc>::MAX_UTC
    })
}
