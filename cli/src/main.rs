use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use color_eyre::eyre::Result;
use lanshare::config::{self, ConfigError};
use tracing_subscriber::EnvFilter;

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
}

#[derive(Subcommand)]
enum ConfigSubcommand {
    #[command(about = "Parse and validate a lanshare config file")]
    Check { file: PathBuf },
}

fn main() -> Result<()> {
    let _ = color_eyre::install();

    let _ = tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .try_init();

    run(Cli::parse())
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Config { cmd } => match cmd {
            ConfigSubcommand::Check { file } => config_check(&file),
        },
    }
}

fn config_check(file: &Path) -> Result<()> {
    match config::load(file) {
        Ok(cfg) => {
            println!("✓ {} services, {}", cfg.services.len(), cfg.share_domain);
            Ok(())
        }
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
