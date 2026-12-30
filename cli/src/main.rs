use std::{
    env, fs,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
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
    config::{self, Config, ConfigError},
    control::{ControlPlane, Listeners},
    store::{NewShare, SharePatch},
};
use serde_json::Value;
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
        #[arg(long)]
        tls_cert: PathBuf,
        #[arg(long)]
        tls_key: PathBuf,
        #[arg(long, default_value = "127.0.0.1:8443")]
        admin_listen: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:9443")]
        gateway_listen: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:9444")]
        audit_listen: SocketAddr,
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
        #[arg(long, help = "RFC 3339 start [default: now]")]
        from: Option<DateTime<Utc>>,
        #[arg(long, help = "RFC 3339 end, exclusive")]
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
        #[arg(long)]
        from: Option<DateTime<Utc>>,
        #[arg(long)]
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
            admin_listen,
            gateway_listen,
            audit_listen,
        } => {
            let state_dir = state_dir.map_or_else(default_state_dir, Ok)?;
            let control =
                ControlPlane::open(load_config(&config)?, &state_dir, &tls_cert, &tls_key)?;
            control
                .serve(Listeners {
                    admin: admin_listen,
                    gateway: gateway_listen,
                    audit: audit_listen,
                })
                .await?;
            Ok(())
        }
        Commands::Share { admin_url, cmd } => share(admin_url, cmd).await,
    }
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
    let token = admin_token()?;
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
    println!(
        "{}",
        serde_json::to_string_pretty(&serde_json::from_slice::<Value>(&bytes)?)?
    );
    Ok(())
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
