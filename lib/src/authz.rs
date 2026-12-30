use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::config::{OAuthConfig, Service};
use crate::session::SessionKey;

#[derive(Serialize, Deserialize)]
pub struct GatewayConfig {
    pub version: u64,
    pub share_domain: String,
    pub auth_subdomain: String,
    pub services: BTreeMap<String, Service>,
    pub shares: Vec<Share>,
    pub session: SessionKey,
    pub oauth: OAuthConfig,
    pub tls: TlsConfig,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct TlsConfig {
    pub cert_pem: String,
    pub key_pem: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub id: String,
    pub emails: Vec<String>,
    pub services: Vec<String>,
    pub providers: Option<Vec<String>>,
    pub valid_from: DateTime<Utc>,
    pub valid_until: DateTime<Utc>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backend {
    pub host: String,
    pub port: u16,
    pub tls: bool,
    pub host_override: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub email: String,
    pub provider_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    Serve { backend: Backend, share_id: String },
    Login { rd: String },
    NotFound,
}

pub fn authorize(
    cfg: &GatewayConfig,
    host: &str,
    identity: Option<&Identity>,
    now: DateTime<Utc>,
) -> Decision {
    let Some(identity) = identity else {
        return Decision::Login {
            rd: format!("https://{host}/"),
        };
    };

    let Some((name, service)) = service_for_host(cfg, host) else {
        return Decision::NotFound;
    };
    match cfg
        .shares
        .iter()
        .find(|share| grants(share, identity, name, now))
    {
        Some(share) => Decision::Serve {
            share_id: share.id.clone(),
            backend: Backend {
                host: service.backend_host.clone(),
                port: service.backend_port,
                tls: service.tls,
                host_override: service.host_override.clone(),
            },
        },
        None => Decision::NotFound,
    }
}

fn grants(share: &Share, identity: &Identity, service: &str, now: DateTime<Utc>) -> bool {
    share
        .emails
        .iter()
        .any(|email| email.eq_ignore_ascii_case(&identity.email))
        && share
            .providers
            .as_ref()
            .is_none_or(|providers| providers.contains(&identity.provider_id))
        && share.services.iter().any(|name| name == service)
        && share.valid_from <= now
        && now < share.valid_until
}

pub fn landing(
    cfg: &GatewayConfig,
    rd: &str,
    identity: &Identity,
    now: DateTime<Utc>,
) -> Option<String> {
    let reachable = |name: &str| {
        cfg.shares
            .iter()
            .any(|share| grants(share, identity, name, now))
    };
    Url::parse(rd)
        .ok()
        .filter(|url| url.scheme() == "https")
        .filter(|url| {
            url.host_str()
                .and_then(|host| service_for_host(cfg, host))
                .is_some_and(|(name, _)| reachable(name))
        })
        .map(Into::into)
        .or_else(|| {
            cfg.services
                .keys()
                .find(|name| reachable(name))
                .map(|name| format!("https://{name}.{}/", cfg.share_domain))
        })
}

pub fn subdomain(cfg: &GatewayConfig, host: &str) -> Option<String> {
    let host = match host.rsplit_once(':') {
        Some((name, port)) => port.parse::<u16>().ok().map(|_| name)?,
        None => host,
    };
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let share_domain = cfg
        .share_domain
        .strip_suffix('.')
        .unwrap_or(&cfg.share_domain);
    Some(
        host.strip_suffix(share_domain)?
            .strip_suffix('.')?
            .to_owned(),
    )
}

fn service_for_host<'a>(cfg: &'a GatewayConfig, host: &str) -> Option<(&'a str, &'a Service)> {
    cfg.services
        .get_key_value(subdomain(cfg, host)?.as_str())
        .map(|(name, service)| (name.as_str(), service))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{self, Claims};

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn service(host: &str) -> Service {
        Service {
            backend_host: "10.0.0.1".to_owned(),
            backend_port: 443,
            tls: true,
            host_override: Some(host.to_owned()),
        }
    }

    fn share() -> Share {
        Share {
            id: "k3ph2wqx".to_owned(),
            emails: vec![
                "someone@example.com".to_owned(),
                "other@example.com".to_owned(),
            ],
            services: vec!["docs".to_owned()],
            providers: Some(vec!["google".to_owned()]),
            valid_from: at("2026-08-11T09:00:00Z"),
            valid_until: at("2026-08-11T17:00:00Z"),
        }
    }

    fn config(shares: Vec<Share>) -> GatewayConfig {
        GatewayConfig {
            version: 1,
            share_domain: "share.example.net".to_owned(),
            auth_subdomain: "auth".to_owned(),
            services: BTreeMap::from([
                ("docs".to_owned(), service("docs.internal.example")),
                ("photos".to_owned(), service("photos.internal.example")),
            ]),
            shares,
            session: SessionKey {
                key: [7; 32],
                version: 1,
            },
            oauth: OAuthConfig::new(),
            tls: TlsConfig {
                cert_pem: String::new(),
                key_pem: String::new(),
            },
        }
    }

    fn who(email: &str, provider: &str) -> Identity {
        Identity {
            email: email.to_owned(),
            provider_id: provider.to_owned(),
        }
    }

    fn docs() -> Decision {
        Decision::Serve {
            backend: Backend {
                host: "10.0.0.1".to_owned(),
                port: 443,
                tls: true,
                host_override: Some("docs.internal.example".to_owned()),
            },
            share_id: "k3ph2wqx".to_owned(),
        }
    }

    const DOCS: &str = "docs.share.example.net";
    const NOON: &str = "2026-08-11T12:00:00Z";

    type Case = (
        &'static str,
        Vec<Share>,
        &'static str,
        Option<Identity>,
        &'static str,
        Decision,
    );

    #[test]
    fn authorize_table() {
        let other_email = Share {
            emails: vec!["stranger@example.com".to_owned()],
            ..share()
        };
        let photos_only = Share {
            services: vec!["photos".to_owned()],
            ..share()
        };
        let member = who("someone@example.com", "google");

        let cases: Vec<Case> = vec![
            (
                "no session, nonsense host",
                vec![share()],
                "nope.invalid",
                None,
                NOON,
                Decision::Login {
                    rd: "https://nope.invalid/".to_owned(),
                },
            ),
            (
                "session, unknown host",
                vec![share()],
                "nope.share.example.net",
                Some(member.clone()),
                NOON,
                Decision::NotFound,
            ),
            (
                "no share lists this email",
                vec![],
                DOCS,
                Some(member.clone()),
                NOON,
                Decision::NotFound,
            ),
            (
                "share exists, email not a member",
                vec![other_email],
                DOCS,
                Some(member.clone()),
                NOON,
                Decision::NotFound,
            ),
            (
                "email is one of several members",
                vec![share()],
                DOCS,
                Some(who("other@example.com", "google")),
                NOON,
                docs(),
            ),
            (
                "provider omitted by the share",
                vec![share()],
                DOCS,
                Some(who("someone@example.com", "github")),
                NOON,
                Decision::NotFound,
            ),
            (
                "share omits this service",
                vec![photos_only],
                DOCS,
                Some(member.clone()),
                NOON,
                Decision::NotFound,
            ),
            (
                "before valid_from",
                vec![share()],
                DOCS,
                Some(member.clone()),
                "2026-08-11T08:59:59Z",
                Decision::NotFound,
            ),
            (
                "exactly valid_from",
                vec![share()],
                DOCS,
                Some(member.clone()),
                "2026-08-11T09:00:00Z",
                docs(),
            ),
            (
                "exactly valid_until",
                vec![share()],
                DOCS,
                Some(member.clone()),
                "2026-08-11T17:00:00Z",
                Decision::NotFound,
            ),
            (
                "unrestricted providers",
                vec![Share {
                    providers: None,
                    ..share()
                }],
                DOCS,
                Some(who("someone@example.com", "github")),
                NOON,
                docs(),
            ),
            (
                "email differs only in case",
                vec![share()],
                DOCS,
                Some(who("SomeOne@Example.COM", "google")),
                NOON,
                docs(),
            ),
            (
                "gmail-style normalisation is not applied",
                vec![share()],
                DOCS,
                Some(who("some.one+x@example.com", "google")),
                NOON,
                Decision::NotFound,
            ),
            (
                "a non-matching share does not hide a matching one",
                vec![
                    Share {
                        providers: Some(vec!["work".to_owned()]),
                        ..share()
                    },
                    share(),
                ],
                DOCS,
                Some(member.clone()),
                NOON,
                docs(),
            ),
        ];

        for (name, shares, host, identity, now, expected) in cases {
            let cfg = config(shares);
            assert_eq!(
                authorize(&cfg, host, identity.as_ref(), at(now)),
                expected,
                "{name}"
            );
        }
    }

    #[test]
    fn host_parsing() {
        let cfg = config(vec![]);
        let cases = [
            ("docs.share.example.net", Some("docs")),
            ("docs.share.example.net:443", Some("docs")),
            ("docs.share.example.net.", Some("docs")),
            ("Docs.Share.Example.NET", Some("docs")),
            ("a.docs.share.example.net", None),
            ("share.example.net", None),
            ("auth.share.example.net", None),
            ("docsshare.example.net", None),
            ("docs.share.example.net..", None),
            ("docs.share.example.net:x", None),
            ("docs.share.example.net/x", None),
            ("user@docs.share.example.net", None),
            ("docs .share.example.net", None),
        ];
        for (host, expected) in cases {
            assert_eq!(
                service_for_host(&cfg, host).map(|(name, _)| name),
                expected,
                "{host:?}"
            );
        }
    }

    #[test]
    fn revoking_a_share_denies_the_same_cookie_and_recreating_restores_it() {
        let key = SessionKey {
            key: [7; 32],
            version: 1,
        };
        let now = at(NOON);
        let cookie = session::sign(
            &key,
            &Claims {
                e: "someone@example.com".to_owned(),
                p: "google".to_owned(),
                iat: now.timestamp(),
                exp: now.timestamp() + session::SESSION_TTL_SECS,
            },
        );
        let decide = |cfg: &GatewayConfig| {
            let claims = session::verify(&cfg.session, &cookie, now).unwrap();
            let identity = Identity {
                email: claims.e,
                provider_id: claims.p,
            };
            authorize(cfg, DOCS, Some(&identity), now)
        };

        assert_eq!(decide(&config(vec![share()])), docs());
        assert_eq!(decide(&config(vec![])), Decision::NotFound);
        assert_eq!(decide(&config(vec![share()])), docs());
    }

    #[test]
    fn landing_keeps_a_reachable_rd_and_otherwise_falls_back() {
        let cfg = config(vec![share()]);
        let guest = who("someone@example.com", "google");
        let now = at(NOON);
        let cases = [
            (
                "https://docs.share.example.net/a?b=c",
                Some("https://docs.share.example.net/a?b=c"),
            ),
            (
                "https://photos.share.example.net/",
                Some("https://docs.share.example.net/"),
            ),
            (
                "http://docs.share.example.net/",
                Some("https://docs.share.example.net/"),
            ),
            (
                "https://evil.example.com/",
                Some("https://docs.share.example.net/"),
            ),
            ("", Some("https://docs.share.example.net/")),
        ];
        for (rd, expected) in cases {
            assert_eq!(
                landing(&cfg, rd, &guest, now).as_deref(),
                expected,
                "{rd:?}"
            );
        }
        let stranger = who("stranger@example.com", "google");
        assert_eq!(
            landing(&cfg, "https://docs.share.example.net/", &stranger, now),
            None
        );
    }
}
