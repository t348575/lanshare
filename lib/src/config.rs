pub mod source;
pub mod watch;

use std::{
    collections::BTreeMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub share_domain: String,
    #[serde(default = "default_auth_subdomain")]
    pub auth_subdomain: String,
    #[serde(default = "default_gateway_subdomain")]
    pub gateway_subdomain: String,
    #[serde(default)]
    pub allowed_backends: Vec<ipnet::IpNet>,
    #[serde(default)]
    pub internal_domains: Vec<String>,
    #[serde(default)]
    pub wake_url: Option<String>,
    pub control_plane: ControlPlane,
    #[serde(default)]
    pub services: BTreeMap<String, Service>,
    pub oauth: OAuthConfig,
}

fn default_auth_subdomain() -> String {
    "auth".to_owned()
}

fn default_gateway_subdomain() -> String {
    "gw".to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlPlane {
    pub url: String,
    pub audit_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub backend_host: String,
    pub backend_port: u16,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub host_override: Option<String>,
}

pub type OAuthConfig = BTreeMap<String, OAuthProviderConfig>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OAuthProviderConfig {
    pub display_name: String,
    pub client_id: String,
    pub client_secret: String,
    #[serde(flatten)]
    pub kind: OAuthProviderKind,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OAuthProviderKind {
    Oidc { issuer: String },
    Github,
}

#[derive(thiserror::Error, Debug)]
pub enum ConfigError {
    #[error("cannot read {}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("{}:{line}:{col}: {message}", path.display())]
    Parse {
        path: PathBuf,
        line: usize,
        col: usize,
        message: String,
    },

    #[error("{}: {count} validation problems", path.display(), count = errors.len())]
    Invalid {
        path: PathBuf,
        errors: Vec<ValidationError>,
    },
}

pub fn load(path: &Path) -> Result<Config, ConfigError> {
    let contents = fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_owned(),
        source,
    })?;

    let config = toml::from_str(&contents).map_err(|error| {
        let (line, col) = line_col(&contents, error.span().map_or(0, |span| span.start));
        ConfigError::Parse {
            path: path.to_owned(),
            line,
            col,
            message: [error.message()]
                .into_iter()
                .find(|message| {
                    message.starts_with("missing field") || message.starts_with("unknown field")
                })
                .map_or_else(|| "invalid TOML".to_owned(), str::to_owned),
        }
    })?;

    validate(&config).map_err(|errors| ConfigError::Invalid {
        path: path.to_owned(),
        errors,
    })?;

    tracing::debug!(
        path = %path.display(),
        services = config.services.len(),
        providers = config.oauth.len(),
        "config loaded"
    );

    Ok(config)
}

#[derive(thiserror::Error, Debug)]
#[error("{field}: {message}")]
pub struct ValidationError {
    pub field: String,
    pub message: String,
}

pub fn validate(cfg: &Config) -> Result<(), Vec<ValidationError>> {
    let mut errors = Vec::new();

    if !valid_hostname(&cfg.share_domain) {
        invalid(
            &mut errors,
            "share_domain",
            "must be a lowercase DNS hostname",
        );
    }

    for (index, internal) in cfg.internal_domains.iter().enumerate() {
        if !valid_hostname(internal) {
            invalid(
                &mut errors,
                format!("internal_domains[{index}]"),
                "must be a lowercase DNS hostname",
            );
        }
    }

    let share_domain = trim_root_dot(&cfg.share_domain);
    let beneath_internal = cfg.internal_domains.iter().any(|internal| {
        let internal = trim_root_dot(internal);
        share_domain == internal || share_domain.ends_with(&format!(".{internal}"))
    });
    if beneath_internal {
        invalid(
            &mut errors,
            "share_domain",
            "must not equal or be beneath an internal domain",
        );
    }

    if !valid_dns_label(&cfg.auth_subdomain) {
        invalid(
            &mut errors,
            "auth_subdomain",
            "must be a lowercase DNS label",
        );
    }
    if !valid_dns_label(&cfg.gateway_subdomain) {
        invalid(
            &mut errors,
            "gateway_subdomain",
            "must be a lowercase DNS label",
        );
    }
    if cfg.auth_subdomain == cfg.gateway_subdomain {
        invalid(
            &mut errors,
            "gateway_subdomain",
            "must differ from auth_subdomain",
        );
    }

    validate_url(
        &mut errors,
        "control_plane.url",
        &cfg.control_plane.url,
        &["http", "https"],
    );
    validate_url(
        &mut errors,
        "control_plane.audit_url",
        &cfg.control_plane.audit_url,
        &["http"],
    );

    if let Some(wake_url) = &cfg.wake_url {
        validate_url(&mut errors, "wake_url", wake_url, &["https"]);
        let beneath_shares = Url::parse(wake_url).is_ok_and(|url| {
            url.host_str().map(trim_root_dot).is_some_and(|host| {
                host == share_domain || host.ends_with(&format!(".{share_domain}"))
            })
        });
        if beneath_shares {
            invalid(
                &mut errors,
                "wake_url",
                "must be outside share_domain, whose session cookie it would receive",
            );
        }
    }

    for (name, service) in &cfg.services {
        let field = format!("services.{name}");
        if !valid_dns_label(name) {
            invalid(&mut errors, &field, "name must be a lowercase DNS label");
        }

        if name == &cfg.auth_subdomain {
            invalid(&mut errors, &field, "name is reserved by auth_subdomain");
        } else if name == &cfg.gateway_subdomain {
            invalid(&mut errors, &field, "name is reserved by gateway_subdomain");
        }

        if service.backend_port == 0 {
            invalid(
                &mut errors,
                format!("{field}.backend_port"),
                "must not be 0",
            );
        }

        match service.backend_host.parse::<IpAddr>() {
            Ok(ip) => {
                if !cfg.allowed_backends.is_empty()
                    && !cfg
                        .allowed_backends
                        .iter()
                        .any(|network| network.contains(&ip))
                {
                    invalid(
                        &mut errors,
                        format!("{field}.backend_host"),
                        "is outside allowed_backends",
                    );
                }
            }
            Err(_) if !valid_hostname(&service.backend_host) => invalid(
                &mut errors,
                format!("{field}.backend_host"),
                "must be an IP address or lowercase DNS hostname",
            ),
            Err(_) if !cfg.allowed_backends.is_empty() => invalid(
                &mut errors,
                format!("{field}.backend_host"),
                "hostnames cannot be checked against allowed_backends; use an IP address",
            ),
            Err(_) => {}
        }

        if let Some(host) = &service.host_override
            && !valid_hostname(host)
        {
            invalid(
                &mut errors,
                format!("{field}.host_override"),
                "must be a lowercase DNS hostname",
            );
        }
    }

    if cfg.oauth.is_empty() {
        invalid(&mut errors, "oauth", "at least one provider is required");
    }

    for (id, provider) in &cfg.oauth {
        let field = format!("oauth.{id}");
        if !valid_provider_id(id) {
            invalid(
                &mut errors,
                &field,
                "id must match [a-z0-9][a-z0-9_-]{0,31}",
            );
        }
        if let OAuthProviderKind::Oidc { issuer } = &provider.kind {
            validate_url(&mut errors, format!("{field}.issuer"), issuer, &["https"]);
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub fn immutable_fields_changed(running: &Config, candidate: &Config) -> Option<&'static str> {
    if running.share_domain != candidate.share_domain {
        return Some("share_domain");
    }
    if running.auth_subdomain != candidate.auth_subdomain {
        return Some("auth_subdomain");
    }
    if running.gateway_subdomain != candidate.gateway_subdomain {
        return Some("gateway_subdomain");
    }
    None
}

fn invalid(
    errors: &mut Vec<ValidationError>,
    field: impl Into<String>,
    message: impl Into<String>,
) {
    errors.push(ValidationError {
        field: field.into(),
        message: message.into(),
    });
}

fn trim_root_dot(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

fn valid_dns_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
        && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

fn valid_hostname(host: &str) -> bool {
    let host = trim_root_dot(host);
    !host.is_empty() && host.len() <= 253 && host.split('.').all(valid_dns_label)
}

fn valid_provider_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 32
        && bytes
            .first()
            .is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && bytes.iter().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(*byte, b'_' | b'-')
        })
}

fn validate_url(
    errors: &mut Vec<ValidationError>,
    field: impl Into<String>,
    value: &str,
    schemes: &[&str],
) {
    let field = field.into();
    let valid = Url::parse(value).is_ok_and(|url| {
        schemes.contains(&url.scheme())
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
    });
    if !valid {
        invalid(
            errors,
            field,
            format!(
                "must be an absolute {} URL without credentials, query, or fragment",
                schemes.join(" or ")
            ),
        );
    }
}

fn line_col(input: &str, offset: usize) -> (usize, usize) {
    let offset = offset.min(input.len());
    let before = &input.as_bytes()[..offset];
    let line = before.iter().filter(|byte| **byte == b'\n').count() + 1;
    let col = before
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map_or(before.len() + 1, |position| before.len() - position);
    (line, col)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"
share_domain = "share.example.net"

[control_plane]
url = "http://control.example.net:8080"
audit_url = "http://control.example.net:8081"

[oauth.google]
type = "oidc"
display_name = "Google"
issuer = "https://accounts.google.com"
client_id = "client"
client_secret = "secret"
"#;

    fn service() -> Service {
        Service {
            backend_host: "10.0.0.1".to_owned(),
            backend_port: 443,
            tls: true,
            host_override: None,
        }
    }

    fn valid_config() -> Config {
        Config {
            share_domain: "share.example.net".to_owned(),
            auth_subdomain: "auth".to_owned(),
            gateway_subdomain: "gw".to_owned(),
            allowed_backends: vec!["10.0.0.0/8".parse().expect("valid network")],
            internal_domains: vec!["internal.example.net".to_owned()],
            wake_url: None,
            control_plane: ControlPlane {
                url: "http://control.internal.example.net:9443".to_owned(),
                audit_url: "http://control.internal.example.net:9444".to_owned(),
            },
            services: BTreeMap::from([("docs".to_owned(), service())]),
            oauth: BTreeMap::from([(
                "google".to_owned(),
                OAuthProviderConfig {
                    display_name: "Google".to_owned(),
                    client_id: "client".to_owned(),
                    client_secret: "secret".to_owned(),
                    kind: OAuthProviderKind::Oidc {
                        issuer: "https://accounts.google.com".to_owned(),
                    },
                },
            )]),
        }
    }

    fn flagged_fields(cfg: &Config) -> Vec<String> {
        validate(cfg)
            .err()
            .unwrap_or_default()
            .into_iter()
            .map(|error| error.field)
            .collect()
    }

    #[track_caller]
    fn assert_flags(cfg: &Config, field: &str) {
        let flagged = flagged_fields(cfg);
        assert!(
            flagged.iter().any(|candidate| candidate == field),
            "expected {field} to be flagged, got {flagged:?}"
        );
    }

    #[track_caller]
    fn assert_valid(cfg: &Config) {
        assert_eq!(flagged_fields(cfg), Vec::<String>::new());
    }

    #[test]
    fn the_baseline_fixture_is_valid() {
        assert_valid(&valid_config());
    }

    #[test]
    fn rejects_non_hostname_share_domain() {
        let mut cfg = valid_config();
        cfg.share_domain = "Share.Example.Net".to_owned();
        assert_flags(&cfg, "share_domain");
    }

    #[test]
    fn rejects_share_domain_beneath_an_internal_domain() {
        let mut cfg = valid_config();
        cfg.share_domain = "private.internal.example.net".to_owned();
        assert_flags(&cfg, "share_domain");
    }

    #[test]
    fn rejects_share_domain_equal_to_an_internal_domain() {
        let mut cfg = valid_config();
        cfg.share_domain = "internal.example.net".to_owned();
        assert_flags(&cfg, "share_domain");
    }

    #[test]
    fn rejects_non_hostname_internal_domain() {
        let mut cfg = valid_config();
        cfg.internal_domains = vec!["not a hostname".to_owned()];
        assert_flags(&cfg, "internal_domains[0]");
    }

    #[test]
    fn subdomain_labels_default_to_auth_and_gw() {
        let omitted: Config = toml::from_str(MINIMAL).expect("valid TOML");
        assert_eq!(omitted.auth_subdomain, "auth");
        assert_eq!(omitted.gateway_subdomain, "gw");

        let explicit: Config = toml::from_str(&format!(
            "auth_subdomain = \"auth\"\ngateway_subdomain = \"gw\"\n{MINIMAL}"
        ))
        .expect("valid TOML");

        assert_eq!(omitted, explicit);
    }

    #[test]
    fn rejects_non_label_subdomains() {
        let mut cfg = valid_config();
        cfg.auth_subdomain = "not.a.label".to_owned();
        assert_flags(&cfg, "auth_subdomain");

        let mut cfg = valid_config();
        cfg.gateway_subdomain = "-leading-hyphen".to_owned();
        assert_flags(&cfg, "gateway_subdomain");
    }

    #[test]
    fn rejects_identical_subdomains() {
        let mut cfg = valid_config();
        cfg.auth_subdomain = "edge".to_owned();
        cfg.gateway_subdomain = "edge".to_owned();
        assert_flags(&cfg, "gateway_subdomain");
    }

    #[test]
    fn rejects_non_label_service_name() {
        let mut cfg = valid_config();
        cfg.services.insert("My Photos".to_owned(), service());
        assert_flags(&cfg, "services.My Photos");
    }

    #[test]
    fn reserved_names_follow_renamed_labels() {
        let mut cfg = valid_config();
        cfg.auth_subdomain = "signin".to_owned();
        cfg.gateway_subdomain = "edge".to_owned();

        cfg.services.insert("auth".to_owned(), service());
        cfg.services.insert("gw".to_owned(), service());
        assert_valid(&cfg);

        cfg.services.insert("signin".to_owned(), service());
        assert_flags(&cfg, "services.signin");

        cfg.services.remove("signin");
        cfg.services.insert("edge".to_owned(), service());
        assert_flags(&cfg, "services.edge");
    }

    #[test]
    fn rejects_zero_backend_port() {
        let mut cfg = valid_config();
        cfg.services
            .get_mut("docs")
            .expect("docs service")
            .backend_port = 0;
        assert_flags(&cfg, "services.docs.backend_port");
    }

    #[test]
    fn rejects_unparseable_backend_host() {
        let mut cfg = valid_config();
        cfg.services
            .get_mut("docs")
            .expect("docs service")
            .backend_host = "not a host".to_owned();
        assert_flags(&cfg, "services.docs.backend_host");
    }

    #[test]
    fn rejects_backend_outside_allowed_backends() {
        let mut cfg = valid_config();
        cfg.services
            .get_mut("docs")
            .expect("docs service")
            .backend_host = "192.168.1.5".to_owned();
        assert_flags(&cfg, "services.docs.backend_host");
    }

    #[test]
    fn rejects_hostname_backend_when_allowed_backends_is_set() {
        let mut cfg = valid_config();
        cfg.services
            .get_mut("docs")
            .expect("docs service")
            .backend_host = "docs.internal.example.net".to_owned();
        assert_flags(&cfg, "services.docs.backend_host");
    }

    #[test]
    fn accepts_hostname_backend_when_allowed_backends_is_empty() {
        let mut cfg = valid_config();
        cfg.allowed_backends.clear();
        cfg.services
            .get_mut("docs")
            .expect("docs service")
            .backend_host = "docs.internal.example.net".to_owned();
        assert_valid(&cfg);
    }

    #[test]
    fn rejects_non_hostname_host_override() {
        let mut cfg = valid_config();
        cfg.services
            .get_mut("docs")
            .expect("docs service")
            .host_override = Some("Not A Host".to_owned());
        assert_flags(&cfg, "services.docs.host_override");
    }

    #[test]
    fn accepts_an_empty_services_table() {
        let mut cfg = valid_config();
        cfg.services.clear();
        assert_valid(&cfg);
    }

    #[test]
    fn rejects_control_plane_url_with_credentials_or_query() {
        let mut cfg = valid_config();
        cfg.control_plane.url = "http://user:pw@control.example.net?debug=1".to_owned();
        assert_flags(&cfg, "control_plane.url");
    }

    #[test]
    fn rejects_empty_oauth_table() {
        let mut cfg = valid_config();
        cfg.oauth.clear();
        assert_flags(&cfg, "oauth");
    }

    #[test]
    fn rejects_unstable_provider_id() {
        let mut cfg = valid_config();
        let provider = cfg.oauth["google"].clone();
        cfg.oauth.insert("Bad Provider".to_owned(), provider);
        assert_flags(&cfg, "oauth.Bad Provider");
    }

    #[test]
    fn rejects_non_https_or_dirty_issuer() {
        let mut cfg = valid_config();
        cfg.oauth.get_mut("google").expect("google provider").kind = OAuthProviderKind::Oidc {
            issuer: "http://issuer.example.net?unsafe=true".to_owned(),
        };
        assert_flags(&cfg, "oauth.google.issuer");
    }

    #[test]
    fn rejects_unknown_field() {
        let misspelled = format!("auth_subdomian = \"signin\"\n{MINIMAL}");
        assert!(toml::from_str::<Config>(&misspelled).is_err());
    }

    #[test]
    fn validation_collects_every_problem_at_once() {
        let mut cfg = valid_config();
        cfg.share_domain = "private.internal.example.net".to_owned();
        cfg.services.insert(
            "auth".to_owned(),
            Service {
                backend_host: "192.168.1.1".to_owned(),
                backend_port: 0,
                tls: false,
                host_override: None,
            },
        );

        let flagged = flagged_fields(&cfg);
        for expected in [
            "share_domain",
            "services.auth",
            "services.auth.backend_port",
            "services.auth.backend_host",
        ] {
            assert!(
                flagged.iter().any(|field| field == expected),
                "expected {expected} in {flagged:?}"
            );
        }
    }

    #[test]
    fn parse_errors_do_not_leak_secrets() {
        let secret = "do-not-print-this";
        let path = std::env::temp_dir().join(format!(
            "lanshare-config-{}-{}.toml",
            std::process::id(),
            std::thread::current().name().unwrap_or("test")
        ));
        fs::write(
            &path,
            format!("[oauth.bad]\nclient_secret = {secret}\ninvalid = ["),
        )
        .expect("write test config");

        let message = load(&path).expect_err("TOML must be rejected").to_string();
        assert!(!message.contains(secret));

        let mistyped = MINIMAL.replace(r#"client_secret = "secret""#, "client_secret = 31337");
        fs::write(&path, mistyped).expect("write test config");
        let message = load(&path).expect_err("TOML must be rejected").to_string();
        assert!(!message.contains("31337"), "{message}");

        let missing = MINIMAL.replace("audit_url", "# audit_url");
        fs::write(&path, missing).expect("write test config");
        let message = load(&path).expect_err("TOML must be rejected").to_string();
        let _ = fs::remove_file(&path);
        assert!(message.contains("missing field `audit_url`"), "{message}");
    }

    #[test]
    fn immutable_fields_detect_each_startup_only_change() {
        let running = valid_config();

        let mut candidate = running.clone();
        candidate.share_domain = "other.example.net".to_owned();
        assert_eq!(
            immutable_fields_changed(&running, &candidate),
            Some("share_domain")
        );

        let mut candidate = running.clone();
        candidate.auth_subdomain = "signin".to_owned();
        assert_eq!(
            immutable_fields_changed(&running, &candidate),
            Some("auth_subdomain")
        );

        let mut candidate = running.clone();
        candidate.gateway_subdomain = "edge".to_owned();
        assert_eq!(
            immutable_fields_changed(&running, &candidate),
            Some("gateway_subdomain")
        );
    }

    #[test]
    fn immutable_fields_ignore_services_and_oauth() {
        let running = valid_config();

        let mut candidate = running.clone();
        candidate.services.clear();
        assert_eq!(immutable_fields_changed(&running, &candidate), None);

        let mut candidate = running.clone();
        candidate.oauth.clear();
        candidate.allowed_backends.clear();
        candidate.internal_domains.clear();
        assert_eq!(immutable_fields_changed(&running, &candidate), None);
    }

    #[test]
    fn wake_url_must_not_receive_session_cookies() {
        let mut cfg = valid_config();
        for good in ["https://go.example.net", "https://example.net/open"] {
            cfg.wake_url = Some(good.to_owned());
            assert_valid(&cfg);
        }
        for bad in [
            "https://share.example.net",
            "https://go.SHARE.example.net/x",
            "https://go.share.example.net.",
            "http://go.example.net",
            "go.example.net",
        ] {
            cfg.wake_url = Some(bad.to_owned());
            assert_flags(&cfg, "wake_url");
        }
    }
}
