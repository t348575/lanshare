use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
};

use chrono::{DateTime, TimeDelta, Utc};
use clap::{Parser, Subcommand};
use color_eyre::eyre::{OptionExt, Result, WrapErr, bail};
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request,
    body::Bytes,
    header::{AUTHORIZATION, CONTENT_TYPE},
};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use lanshare::{
    authz::TlsConfig,
    config::{self, Config, ConfigError},
    control::{ControlPlane, Listeners},
    create_private_dir,
    gateway::Gateway,
    infra::{
        self,
        certs::{Acme, LETS_ENCRYPT},
    },
    store::{NewShare, SharePatch},
    transport::{DirectTransport, Socks5Transport, Transport},
};
use serde_json::Value;
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};
use tracing_subscriber::EnvFilter;
use url::Url;

#[derive(Parser)]
#[command(version, about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Config {
        #[command(subcommand)]
        cmd: ConfigSubcommand,
    },
    #[command(about = "Run the control-plane daemon")]
    Control {
        #[arg(long)]
        config: PathBuf,
        #[arg(
            long,
            help = "Database and token directory [default: ~/.config/lanshare]"
        )]
        state_dir: Option<PathBuf>,
        #[arg(
            long,
            requires = "tls_key",
            help = "Serve this certificate [default: obtain one over ACME using LANSHARE_DNS_TOKEN]"
        )]
        tls_cert: Option<PathBuf>,
        #[arg(long, requires = "tls_cert")]
        tls_key: Option<PathBuf>,
        #[arg(long, default_value = LETS_ENCRYPT)]
        acme_directory: String,
        #[arg(long, default_value = "127.0.0.1:8443")]
        admin_listen: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:9443")]
        gateway_listen: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:9444")]
        audit_listen: SocketAddr,
        #[arg(
            long,
            help = "Gateway /internal/reload URL to push changes to [default: rely on its poll]"
        )]
        gateway_reload_url: Option<hyper::Uri>,
    },
    #[command(about = "Run the public gateway; token from LANSHARE_GATEWAY_TOKEN")]
    Serve {
        #[arg(
            long,
            env = "LANSHARE_CONFIG_URL",
            default_value = "http://127.0.0.1:9443/api/gateway/config"
        )]
        config_url: hyper::Uri,
        #[arg(
            long,
            env = "LANSHARE_AUDIT_URL",
            default_value = "http://127.0.0.1:9444/api/gateway/audit"
        )]
        audit_url: hyper::Uri,
        #[arg(long, default_value = "0.0.0.0:443")]
        listen: SocketAddr,
        #[arg(
            long,
            default_value = "127.0.0.1:8080",
            help = "Loopback-only reload and status listener"
        )]
        internal_listen: SocketAddr,
        #[arg(
            long,
            help = "Dial backends through this SOCKS5 proxy [default: direct]"
        )]
        socks5: Option<SocketAddr>,
    },
    #[command(about = "Manage shares through the admin API")]
    Share {
        #[arg(
            long,
            env = "LANSHARE_ADMIN_URL",
            default_value = "http://127.0.0.1:8443"
        )]
        admin_url: Url,
        #[command(subcommand)]
        cmd: ShareCommand,
    },
}

#[derive(Subcommand)]
enum ConfigSubcommand {
    #[command(about = "Parse and validate a lanshare config file")]
    Check { file: PathBuf },
}

#[derive(Subcommand)]
enum ShareCommand {
    Create {
        #[arg(long = "email", required = true)]
        emails: Vec<String>,
        #[arg(long = "service", required = true)]
        services: Vec<String>,
        #[arg(
            long = "provider",
            help = "Restrict to these provider ids [default: any]"
        )]
        providers: Vec<String>,
        #[arg(long, value_parser = when, help = "Start: RFC 3339, or from now like 2h [default: now]")]
        from: Option<DateTime<Utc>>,
        #[arg(long, value_parser = when, help = "End, exclusive: RFC 3339, or from now like 30m, 12h, 7d, 2w")]
        until: DateTime<Utc>,
        #[arg(long)]
        note: Option<String>,
    },
    List {
        #[arg(long)]
        email: Option<String>,
        #[arg(long, help = "Only shares inside their time window now")]
        live: bool,
    },
    Patch {
        id: String,
        #[arg(long = "add-member")]
        add_members: Vec<String>,
        #[arg(long = "remove-member")]
        remove_members: Vec<String>,
        #[arg(long = "service", help = "Replace the service list")]
        services: Vec<String>,
        #[arg(long, value_parser = when)]
        from: Option<DateTime<Utc>>,
        #[arg(long, value_parser = when)]
        until: Option<DateTime<Utc>>,
        #[arg(long)]
        note: Option<String>,
    },
    Revoke {
        id: String,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = color_eyre::install();

    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .try_init();

    match Cli::parse().command {
        Commands::Config {
            cmd: ConfigSubcommand::Check { file },
        } => {
            let cfg = load_config(&file)?;
            println!("✓ {} services, {}", cfg.services.len(), cfg.share_domain);
            Ok(())
        }
        Commands::Control {
            config,
            state_dir,
            tls_cert,
            tls_key,
            acme_directory,
            admin_listen,
            gateway_listen,
            audit_listen,
            gateway_reload_url,
        } => {
            let state_dir = state_dir.map_or_else(default_state_dir, Ok)?;
            create_private_dir(&state_dir)
                .wrap_err_with(|| format!("cannot create {}", state_dir.display()))?;
            let cfg = load_config(&config)?;
            let (tls, acme) = match tls_cert.zip(tls_key) {
                Some((cert, key)) => (
                    TlsConfig {
                        cert_pem: read(&cert)?,
                        key_pem: read(&key)?,
                    },
                    None,
                ),
                None => {
                    let acme = Acme::new(
                        infra::dns_provider(dns_token()?),
                        &cfg.share_domain,
                        &acme_directory,
                        &state_dir,
                    );
                    (acme.current(Utc::now()).await?, Some(acme))
                }
            };
            let control = ControlPlane::open(cfg, &state_dir, tls)?;
            let served = control.serve(
                Listeners {
                    admin: admin_listen,
                    gateway: gateway_listen,
                    audit: audit_listen,
                },
                &config,
                gateway_reload_url,
                acme,
            );
            tokio::select! {
                served = served => served?,
                stopped = shutdown() => stopped?,
            }
            Ok(())
        }
        Commands::Serve {
            config_url,
            audit_url,
            listen,
            internal_listen,
            socks5,
        } => {
            let token =
                env::var("LANSHARE_GATEWAY_TOKEN").wrap_err("LANSHARE_GATEWAY_TOKEN is unset")?;
            let socks = socks5.map(|proxy| Arc::new(Socks5Transport { proxy }));
            let transport: Arc<dyn Transport> = match &socks {
                Some(socks) => socks.clone(),
                None => Arc::new(DirectTransport),
            };
            let gateway = Gateway::start(config_url, audit_url, token, transport).await?;
            let proxy_gone = async {
                match &socks {
                    Some(socks) => socks.until_unreachable().await,
                    None => std::future::pending().await,
                }
            };
            let internal = tokio::spawn(
                gateway
                    .clone()
                    .serve_internal(TcpListener::bind(internal_listen).await?),
            );
            tokio::select! {
                served = gateway.serve(TcpListener::bind(listen).await?) => served?,
                internal = internal => internal??,
                () = proxy_gone => bail!("the SOCKS5 proxy stopped accepting connections"),
                stopped = shutdown() => stopped?,
            }
            Ok(())
        }
        Commands::Share { admin_url, cmd } => share(admin_url, cmd).await,
    }
}

fn when(value: &str) -> Result<DateTime<Utc>, String> {
    if let Ok(at) = value.parse() {
        return Ok(at);
    }
    let split = value.len().saturating_sub(1);
    let (Some(amount), Some(unit)) = (value.get(..split), value.get(split..)) else {
        return Err(format!("{value}: expected RFC 3339 or a duration like 7d"));
    };
    let amount: i64 = amount
        .parse()
        .map_err(|_| format!("{value}: expected RFC 3339 or a duration like 7d"))?;
    let step = match unit {
        "m" => TimeDelta::try_minutes(amount),
        "h" => TimeDelta::try_hours(amount),
        "d" => TimeDelta::try_days(amount),
        "w" => TimeDelta::try_weeks(amount),
        _ => None,
    };
    step.and_then(|step| Utc::now().checked_add_signed(step))
        .ok_or_else(|| format!("{value}: expected a duration in m, h, d or w"))
}

fn dns_token() -> Result<String> {
    env::var("LANSHARE_DNS_TOKEN").wrap_err("LANSHARE_DNS_TOKEN is unset")
}

fn read(path: &Path) -> Result<String> {
    fs::read_to_string(path).wrap_err_with(|| format!("cannot read {}", path.display()))
}

async fn shutdown() -> Result<()> {
    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        _ = terminate.recv() => {}
        interrupted = tokio::signal::ctrl_c() => interrupted?,
    }
    Ok(())
}

fn load_config(file: &Path) -> Result<Config> {
    match config::load(file) {
        Ok(cfg) => Ok(cfg),
        Err(ConfigError::Invalid { path, errors }) => {
            for error in &errors {
                eprintln!("✗ {error}");
            }
            eprintln!(
                "{} problem{} in {}",
                errors.len(),
                if errors.len() == 1 { "" } else { "s" },
                path.display()
            );
            std::process::exit(1)
        }
        Err(error) => Err(error.into()),
    }
}

async fn share(mut url: Url, cmd: ShareCommand) -> Result<()> {
    let (method, body) = match cmd {
        ShareCommand::Create {
            emails,
            services,
            providers,
            from,
            until,
            note,
        } => {
            url.set_path("/api/shares");
            let new = NewShare {
                emails,
                services,
                providers: (!providers.is_empty()).then_some(providers),
                valid_from: from.unwrap_or_else(Utc::now).timestamp(),
                valid_until: until.timestamp(),
                note,
                created_by: None,
            };
            (Method::POST, serde_json::to_string(&new)?)
        }
        ShareCommand::List { email, live } => {
            url.set_path("/api/shares");
            if let Some(email) = email {
                url.query_pairs_mut().append_pair("email", &email);
            }
            if live {
                url.query_pairs_mut().append_pair("live", "true");
            }
            (Method::GET, String::new())
        }
        ShareCommand::Patch {
            id,
            add_members,
            remove_members,
            services,
            from,
            until,
            note,
        } => {
            url.set_path(&format!("/api/shares/{id}"));
            let patch = SharePatch {
                add_members,
                remove_members,
                services: (!services.is_empty()).then_some(services),
                valid_from: from.map(|at| at.timestamp()),
                valid_until: until.map(|at| at.timestamp()),
                note,
            };
            (Method::PATCH, serde_json::to_string(&patch)?)
        }
        ShareCommand::Revoke { id } => {
            url.set_path(&format!("/api/shares/{id}"));
            (Method::DELETE, String::new())
        }
    };
    let response = admin(method, url, body).await?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

async fn admin(method: Method, url: Url, body: String) -> Result<Value> {
    let token = admin_token()?;
    let request = Request::builder()
        .method(method)
        .uri(url.as_str())
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(body)))?;
    let response = Client::builder(TokioExecutor::new())
        .build_http()
        .request(request)
        .await
        .wrap_err_with(|| format!("cannot reach {url}"))?;
    let status = response.status();
    let bytes = response.into_body().collect().await?.to_bytes();
    if !status.is_success() {
        bail!("{status}: {}", String::from_utf8_lossy(&bytes));
    }
    Ok(serde_json::from_slice(&bytes)?)
}

fn admin_token() -> Result<String> {
    if let Ok(token) = env::var("LANSHARE_ADMIN_TOKEN") {
        return Ok(token);
    }
    let path = default_state_dir()?.join("admin_token");
    let token = fs::read_to_string(&path).wrap_err_with(|| {
        format!(
            "LANSHARE_ADMIN_TOKEN is unset and {} is unreadable",
            path.display()
        )
    })?;
    Ok(token.trim().to_owned())
}

fn default_state_dir() -> Result<PathBuf> {
    env::home_dir()
        .map(|home| home.join(".config/lanshare"))
        .ok_or_eyre("no home directory")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn when_accepts_timestamps_and_durations_from_now() {
        let at = "2027-01-15T00:00:00Z";
        assert_eq!(when(at).unwrap(), at.parse::<DateTime<Utc>>().unwrap());
        let week = when("7d").unwrap() - Utc::now();
        assert!((TimeDelta::days(7) - week).num_seconds().abs() <= 1);
        for bad in ["7", "d", "7y", "-", "", "é"] {
            assert!(when(bad).is_err(), "{bad}");
        }
    }
}
