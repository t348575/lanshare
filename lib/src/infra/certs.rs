use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use chrono::{DateTime, TimeDelta, Utc};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, NewAccount, NewOrder, Order,
    OrderStatus, RetryPolicy,
};
use rustls::crypto::aws_lc_rs;
use x509_parser::extensions::GeneralName;

use super::dns::{DnsError, DnsProvider, Record, RecordKind};
use crate::{authz::TlsConfig, write_private};

pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
const RENEW_BEFORE: TimeDelta = TimeDelta::days(30);

pub struct Acme {
    dns: Arc<dyn DnsProvider>,
    domain: String,
    directory: String,
    state_dir: PathBuf,
}

#[derive(thiserror::Error, Debug)]
pub enum CertError {
    #[error("acme: {0}")]
    Acme(#[from] instant_acme::Error),
    #[error(transparent)]
    Dns(#[from] DnsError),
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("stored acme account is unreadable: {0}")]
    Account(#[from] serde_json::Error),
    #[error("the acme server offered no dns-01 challenge")]
    NoDnsChallenge,
    #[error("acme order ended as {0:?}")]
    Order(OrderStatus),
}

fn needs_renewal(cert_pem: &str, domain: &str, now: DateTime<Utc>) -> bool {
    let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()) else {
        return true;
    };
    let Ok(cert) = pem.parse_x509() else {
        return true;
    };
    let wildcard = format!("*.{domain}");
    let covers_domain = cert
        .subject_alternative_name()
        .ok()
        .flatten()
        .is_some_and(|names| {
            names
                .value
                .general_names
                .iter()
                .any(|name| matches!(name, GeneralName::DNSName(name) if *name == wildcard))
        });
    !covers_domain
        || cert.validity().not_after.timestamp() - now.timestamp() < RENEW_BEFORE.num_seconds()
}

impl Acme {
    pub fn new(dns: Arc<dyn DnsProvider>, domain: &str, directory: &str, state_dir: &Path) -> Self {
        let _ = aws_lc_rs::default_provider().install_default();
        Self {
            dns,
            domain: domain.to_owned(),
            directory: directory.to_owned(),
            state_dir: state_dir.to_owned(),
        }
    }

    pub async fn current(&self, now: DateTime<Utc>) -> Result<TlsConfig, CertError> {
        let saved = fs::read_to_string(self.path("tls_cert.pem"))
            .and_then(|cert_pem| Ok((cert_pem, fs::read_to_string(self.path("tls_key.pem"))?)));
        match saved {
            Ok((cert_pem, key_pem)) if !self.renewal_due(&cert_pem, now) => {
                Ok(TlsConfig { cert_pem, key_pem })
            }
            _ => self.issue().await,
        }
    }

    pub fn renewal_due(&self, cert_pem: &str, now: DateTime<Utc>) -> bool {
        needs_renewal(cert_pem, &self.domain, now)
    }

    pub async fn issue(&self) -> Result<TlsConfig, CertError> {
        tracing::info!(domain = self.domain, "requesting the wildcard certificate");
        let account = self.account().await?;
        let identifiers = [Identifier::Dns(format!("*.{}", self.domain))];
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
        let challenge_name = format!("_acme-challenge.{}", self.domain);
        let result = self.complete(&mut order, &challenge_name).await;
        if let Err(error) = self.dns.clear(&challenge_name, RecordKind::Txt).await {
            tracing::warn!(%error, "could not remove the acme challenge record");
        }
        let tls = result?;
        self.write("tls_cert.pem", tls.cert_pem.as_bytes())?;
        self.write("tls_key.pem", tls.key_pem.as_bytes())?;
        tracing::info!(domain = self.domain, "wildcard certificate issued");
        Ok(tls)
    }

    async fn complete(
        &self,
        order: &mut Order,
        challenge_name: &str,
    ) -> Result<TlsConfig, CertError> {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization?;
            if authorization.status == AuthorizationStatus::Valid {
                continue;
            }
            let mut challenge = authorization
                .challenge(ChallengeType::Dns01)
                .ok_or(CertError::NoDnsChallenge)?;
            let value = challenge.key_authorization().dns_value();
            self.dns.set(challenge_name, Record::Txt(value)).await?;
            challenge.set_ready().await?;
        }
        match order.poll_ready(&RetryPolicy::default()).await? {
            OrderStatus::Ready => {}
            status => return Err(CertError::Order(status)),
        }
        let key_pem = order.finalize().await?;
        let cert_pem = order.poll_certificate(&RetryPolicy::default()).await?;
        Ok(TlsConfig { cert_pem, key_pem })
    }

    async fn account(&self) -> Result<Account, CertError> {
        let path = self.path("acme_account.json");
        if let Ok(saved) = fs::read(&path) {
            let credentials = serde_json::from_slice(&saved)?;
            return Ok(Account::builder()?.from_credentials(credentials).await?);
        }
        let new = NewAccount {
            contact: &[],
            terms_of_service_agreed: true,
            only_return_existing: false,
        };
        let (account, credentials) = Account::builder()?
            .create(&new, self.directory.clone(), None)
            .await?;
        self.write("acme_account.json", &serde_json::to_vec(&credentials)?)?;
        Ok(account)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.state_dir.join(name)
    }

    fn write(&self, name: &str, contents: &[u8]) -> Result<(), CertError> {
        let path = self.path(name);
        write_private(&path, contents).map_err(|source| CertError::Io { path, source })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::infra::dns::Cloudflare;

    #[tokio::test]
    async fn an_unreachable_acme_server_is_an_error_not_a_panic() {
        let acme = Acme::new(
            Arc::new(Cloudflare::new(String::new())),
            "share.test",
            "https://127.0.0.1:1/directory",
            Path::new("/nonexistent"),
        );
        assert!(matches!(acme.issue().await, Err(CertError::Acme(_))));
    }

    #[test]
    fn renewal_is_due_near_expiry_or_for_another_domain() {
        let mut params = rcgen::CertificateParams::new(vec!["*.share.test".to_owned()]).unwrap();
        params.not_after = rcgen::date_time_ymd(2027, 3, 1);
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();

        let at = |date: &str| format!("{date}T00:00:00Z").parse().unwrap();
        assert!(!needs_renewal(&pem, "share.test", at("2027-01-01")));
        assert!(needs_renewal(&pem, "share.test", at("2027-02-15")));
        assert!(needs_renewal(&pem, "internal.test", at("2027-01-01")));
        assert!(needs_renewal(
            "not a certificate",
            "share.test",
            at("2027-01-01")
        ));
    }
}
