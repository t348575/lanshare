mod cloudflare;

use std::net::Ipv4Addr;

use async_trait::async_trait;

pub use cloudflare::Cloudflare;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    A(Ipv4Addr),
    Txt(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    A,
    Txt,
}

impl Record {
    pub fn kind(&self) -> RecordKind {
        match self {
            Self::A(_) => RecordKind::A,
            Self::Txt(_) => RecordKind::Txt,
        }
    }

    fn content(&self) -> String {
        match self {
            Self::A(ip) => ip.to_string(),
            Self::Txt(text) => text.clone(),
        }
    }
}

impl RecordKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Txt => "TXT",
        }
    }
}

#[derive(thiserror::Error, Debug)]
pub enum DnsError {
    #[error("dns api: {0}")]
    Http(#[from] reqwest::Error),
    #[error("dns api refused: {0}")]
    Api(String),
    #[error("no zone holds {0}")]
    NoZone(String),
}

#[async_trait]
pub trait DnsProvider: Send + Sync {
    async fn set(&self, name: &str, record: Record) -> Result<(), DnsError>;
    async fn get(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError>;
    async fn clear(&self, name: &str, kind: RecordKind) -> Result<(), DnsError>;
}
