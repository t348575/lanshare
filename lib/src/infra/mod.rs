pub mod certs;
pub mod dns;

use std::sync::Arc;

use dns::DnsProvider;

pub fn dns_provider(token: String) -> Arc<dyn DnsProvider> {
    Arc::new(dns::Cloudflare::new(token))
}
