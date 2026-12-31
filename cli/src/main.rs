mod render;

use std::{
    collections::BTreeMap,
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

use chrono::{DateTime, NaiveTime, TimeDelta, Utc};
use clap::{ArgGroup, Args, Parser, Subcommand};
use color_eyre::eyre::{OptionExt, Result, WrapErr, bail};
use http_body_util::{BodyExt, Full};
use hyper::{
    Method, Request, StatusCode,
    body::Bytes,
    header::{AUTHORIZATION, CONTENT_TYPE},
};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use lanshare::{
    authz::TlsConfig,
    config::{self, Config, ConfigError},
    control::{ControlPlane, Listeners, ServiceView, ShareView},
    create_private_dir,
    gateway::Gateway,
    infra::{
        self,
        certs::{Acme, LETS_ENCRYPT},
    },
    store::{AuditEntry, NewShare, SharePatch},
    transport::{DirectTransport, Socks5Transport, Transport},
};
use serde::de::DeserializeOwned;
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
            default_value = "http://127.0.0.1:9443/api/gateway/audit"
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
        #[arg(
            long,
            env = "LANSHARE_IDLE_EXIT",
            value_parser = idle_limit,
            help = "Exit after this long without a guest, like 15m [default: never]"
        )]
        idle_exit: Option<Duration>,
    },
    #[command(about = "Manage shares through the admin API")]
    Share {
        #[command(flatten)]
        api: Api,
        #[command(subcommand)]
        cmd: ShareCommand,
    },
    #[command(about = "Show the services that can be shared")]
    Service {
        #[command(flatten)]
        api: Api,
        #[command(subcommand)]
        cmd: ServiceCommand,
    },
    #[command(about = "Show who reached, or was refused, what")]
    Audit {
        #[command(flatten)]
        api: Api,
        #[arg(short, long)]
        email: Option<String>,
        #[arg(long, value_parser = ago, default_value = "24h", help = "RFC 3339, HH:MM today (UTC), or an age like 30m, 12h, 7d")]
        since: DateTime<Utc>,
        #[arg(long, value_parser = ["serve", "login", "notfound"])]
        decision: Option<String>,
    },
}

#[derive(Args)]
struct Api {
    #[arg(
        long,
        global = true,
        env = "LANSHARE_ADMIN_URL",
        default_value = "http://127.0.0.1:8443"
    )]
    admin_url: Url,
    #[arg(long, global = true, help = "Print the API response as JSON")]
    json: bool,
}

#[derive(Subcommand)]
enum ServiceCommand {
    #[command(visible_alias = "ls", about = "List services and their public URLs")]
    List,
}

#[derive(Subcommand)]
enum ConfigSubcommand {
    #[command(about = "Parse and validate a lanshare config file")]
    Check { file: PathBuf },
}

#[derive(Subcommand)]
enum ShareCommand {
    #[command(
        visible_alias = "add",
        about = "Give people access to services for a while",
        after_help = "Example:\n  lanshare share create -e mum@example.com -s docs,photos -u 7d"
    )]
    Create {
        #[arg(
            short,
            long = "email",
            required = true,
            value_delimiter = ',',
            help = "Who gets access; repeat or separate with commas"
        )]
        emails: Vec<String>,
        #[arg(
            short,
            long = "service",
            required = true,
            value_delimiter = ',',
            help = "What they can reach; repeat or separate with commas"
        )]
        services: Vec<String>,
        #[arg(
            short,
            long = "provider",
            value_delimiter = ',',
            help = "Restrict to these login provider ids [default: any]"
        )]
        providers: Vec<String>,
        #[arg(long, value_parser = when, help = "Start: RFC 3339, HH:MM today (UTC), or from now like 2h [default: now]")]
        from: Option<DateTime<Utc>>,
        #[arg(short, long, value_parser = when, help = "End, exclusive: RFC 3339, HH:MM today (UTC), or from now like 30m, 12h, 7d, 2w")]
        until: DateTime<Utc>,
        #[arg(short, long)]
        note: Option<String>,
        #[arg(
            long = "open",
            value_name = "URL",
            help = "Page the link opens, at one of the services [default: the front page]"
        )]
        landing_url: Option<String>,
    },
    #[command(visible_alias = "ls", about = "List current and upcoming shares")]
    List {
        #[arg(short, long, help = "Only shares this person is in")]
        email: Option<String>,
        #[arg(long, help = "Only shares inside their time window now")]
        live: bool,
        #[arg(short, long, conflicts_with = "live", help = "Include expired shares")]
        all: bool,
    },
    #[command(about = "Show one share")]
    Show { id: String },
    #[command(
        visible_alias = "edit",
        about = "Change a share's people, services, times, page or note",
        group = ArgGroup::new("change").required(true).multiple(true).args([
            "add_emails", "remove_emails", "add_services", "remove_services", "from", "until", "note", "landing_url",
        ]),
        after_help = "Example:\n  lanshare share patch k3ph2wqx --add-email dad@example.com --remove-service photos"
    )]
    Patch {
        id: String,
        #[arg(long = "add-email", value_delimiter = ',')]
        add_emails: Vec<String>,
        #[arg(long = "remove-email", value_delimiter = ',')]
        remove_emails: Vec<String>,
        #[arg(long = "add-service", value_delimiter = ',')]
        add_services: Vec<String>,
        #[arg(long = "remove-service", value_delimiter = ',')]
        remove_services: Vec<String>,
        #[arg(long, value_parser = when, help = "New start; same formats as create")]
        from: Option<DateTime<Utc>>,
        #[arg(short, long, value_parser = when, help = "New end; same formats as create")]
        until: Option<DateTime<Utc>>,
        #[arg(short, long)]
        note: Option<String>,
        #[arg(
            long = "open",
            value_name = "URL",
            help = "Page the link opens; empty to go back to the front page"
        )]
        landing_url: Option<String>,
    },
    #[command(visible_alias = "rm", about = "End a share now; its record is kept")]
    Revoke { id: String },
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = color_eyre::install();

    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .try_init();

    match run(Cli::parse().command).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("✗ {error:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Commands) -> Result<()> {
    match command {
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
            idle_exit,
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
            let idle = async {
                match idle_exit {
                    Some(limit) => gateway.until_idle(limit).await,
                    None => std::future::pending().await,
                }
            };
            let internal = tokio::spawn(
                gateway
                    .clone()
                    .serve_internal(TcpListener::bind(internal_listen).await?),
            );
            tokio::select! {
                served = gateway.clone().serve(TcpListener::bind(listen).await?) => served?,
                internal = internal => internal??,
                () = proxy_gone => bail!("the SOCKS5 proxy stopped accepting connections"),
                () = idle => {}
                stopped = shutdown() => stopped?,
            }
            Ok(())
        }
        Commands::Share { api, cmd } => share(api, cmd).await,
        Commands::Service {
            api,
            cmd: ServiceCommand::List,
        } => {
            let response = api
                .call(Method::GET, "/api/services", &[], String::new())
                .await?;
            api.print(response, |services: BTreeMap<String, ServiceView>| {
                render::services(&services)
            })
        }
        Commands::Audit {
            api,
            email,
            since,
            decision,
        } => {
            let since = since.timestamp().to_string();
            let mut query = vec![("since", since.as_str())];
            query.extend(email.as_deref().map(|email| ("email", email)));
            query.extend(decision.as_deref().map(|decision| ("decision", decision)));
            let response = api
                .call(Method::GET, "/api/audit", &query, String::new())
                .await?;
            api.print(response, |entries: Vec<AuditEntry>| render::audit(&entries))
        }
    }
}

fn when(value: &str) -> Result<DateTime<Utc>, String> {
    point(value, 1)
}

fn ago(value: &str) -> Result<DateTime<Utc>, String> {
    point(value, -1)
}

fn step(value: &str) -> Option<TimeDelta> {
    let (amount, unit) = value
        .char_indices()
        .next_back()
        .map(|(split, _)| value.split_at(split))
        .unwrap_or_default();
    amount
        .parse::<u32>()
        .ok()
        .map(i64::from)
        .and_then(|amount| match unit {
            "m" => TimeDelta::try_minutes(amount),
            "h" => TimeDelta::try_hours(amount),
            "d" => TimeDelta::try_days(amount),
            "w" => TimeDelta::try_weeks(amount),
            _ => None,
        })
}

fn idle_limit(value: &str) -> Result<Duration, String> {
    step(value)
        .and_then(|step| step.to_std().ok())
        .filter(|limit| !limit.is_zero())
        .ok_or_else(|| format!("{value}: expected a duration like 15m or 1h"))
}

fn point(value: &str, direction: i32) -> Result<DateTime<Utc>, String> {
    if let Ok(at) = value.parse() {
        return Ok(at);
    }
    if let Ok(time) = NaiveTime::parse_from_str(value, "%H:%M") {
        return Ok(Utc::now().date_naive().and_time(time).and_utc());
    }
    let step = step(value);
    step.and_then(|step| Utc::now().checked_add_signed(step * direction))
        .ok_or_else(|| "expected RFC 3339, HH:MM, or a duration like 30m, 12h, 7d, 2w".to_owned())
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

impl Api {
    async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, &str)],
        body: String,
    ) -> Result<Value> {
        let mut url = self.admin_url.clone();
        url.set_path(path);
        if !query.is_empty() {
            url.query_pairs_mut().extend_pairs(query);
        }
        admin(method, url, body).await
    }

    fn print<T: DeserializeOwned>(
        &self,
        response: Value,
        render: impl FnOnce(T) -> String,
    ) -> Result<()> {
        if self.json {
            println!("{}", serde_json::to_string_pretty(&response)?);
        } else {
            print!("{}", render(serde_json::from_value(response)?));
        }
        Ok(())
    }
}

async fn share(api: Api, cmd: ShareCommand) -> Result<()> {
    let now = Utc::now().timestamp();
    match cmd {
        ShareCommand::Create {
            emails,
            services,
            providers,
            from,
            until,
            note,
            landing_url,
        } => {
            let new = NewShare {
                emails,
                services,
                providers: (!providers.is_empty()).then_some(providers),
                valid_from: from.map_or(now, |at| at.timestamp()),
                valid_until: until.timestamp(),
                note,
                landing_url,
                created_by: None,
            };
            let body = serde_json::to_string(&new)?;
            let response = api.call(Method::POST, "/api/shares", &[], body).await?;
            api.print(response, |view: ShareView| render::share(&view, now))
        }
        ShareCommand::List { email, live, all } => {
            let mut query = Vec::new();
            query.extend(email.as_deref().map(|email| ("email", email)));
            query.extend(live.then_some(("live", "true")));
            let response = api
                .call(Method::GET, "/api/shares", &query, String::new())
                .await?;
            api.print(response, |views: Vec<ShareView>| {
                render::share_list(&views, all, now)
            })
        }
        ShareCommand::Show { id } => {
            let response = one(&api, Method::GET, &id, String::new()).await?;
            api.print(response, |view: ShareView| render::share(&view, now))
        }
        ShareCommand::Patch {
            id,
            add_emails,
            remove_emails,
            add_services,
            remove_services,
            from,
            until,
            note,
            landing_url,
        } => {
            let patch = SharePatch {
                add_members: add_emails,
                remove_members: remove_emails,
                services: None,
                add_services,
                remove_services,
                valid_from: from.map(|at| at.timestamp()),
                valid_until: until.map(|at| at.timestamp()),
                note,
                landing_url,
            };
            let body = serde_json::to_string(&patch)?;
            let response = one(&api, Method::PATCH, &id, body).await?;
            api.print(response, |view: ShareView| {
                render::share(&view, now) + &render::changes(&patch)
            })
        }
        ShareCommand::Revoke { id } => {
            let response = one(&api, Method::DELETE, &id, String::new()).await?;
            api.print(response, |view: ShareView| render::revoked(&view.share))
        }
    }
}

async fn one(api: &Api, method: Method, id: &str, body: String) -> Result<Value> {
    api.call(method, &format!("/api/shares/{id}"), &[], body)
        .await
        .wrap_err_with(|| format!("share {id}"))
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
        .wrap_err_with(|| {
            format!(
                "cannot reach the control plane at {}; is `lanshare control` running?",
                url.origin().ascii_serialization()
            )
        })?;
    let status = response.status();
    let bytes = response.into_body().collect().await?.to_bytes();
    if !status.is_success() {
        if status == StatusCode::UNAUTHORIZED {
            bail!("the control plane rejected the admin token");
        }
        let reason = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|body| body["error"].as_str().map(str::to_owned));
        bail!(reason.unwrap_or_else(|| format!("{status}: {}", String::from_utf8_lossy(&bytes))));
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
    fn idle_limit_refuses_zero_and_timestamps() {
        assert_eq!(idle_limit("15m"), Ok(Duration::from_secs(900)));
        for bad in ["0m", "-5m", "15", "", "17:00", "2027-01-15T00:00:00Z"] {
            assert!(idle_limit(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn when_accepts_timestamps_and_durations_from_now() {
        let at = "2027-01-15T00:00:00Z";
        assert_eq!(when(at).unwrap(), at.parse::<DateTime<Utc>>().unwrap());
        let week = when("7d").unwrap() - Utc::now();
        assert!((TimeDelta::days(7) - week).num_seconds().abs() <= 1);
        assert_eq!(
            when("09:30").unwrap(),
            Utc::now()
                .date_naive()
                .and_hms_opt(9, 30, 0)
                .unwrap()
                .and_utc()
        );
        assert!(ago("1h").unwrap() < Utc::now());
        for bad in ["7", "d", "7y", "-", "", "é", "-7d", "25:00"] {
            assert!(when(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_command_line_is_well_formed() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
        assert!(Cli::try_parse_from(["lanshare", "share", "patch", "abc"]).is_err());
        assert!(Cli::try_parse_from(["lanshare", "share", "ls", "--json"]).is_ok());
    }
}
