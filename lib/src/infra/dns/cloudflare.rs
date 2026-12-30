use std::time::Duration;

use async_trait::async_trait;
use reqwest::{Client, RequestBuilder};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::json;

use super::{DnsError, DnsProvider, Record, RecordKind};

const API: &str = "https://api.cloudflare.com/client/v4";
const TTL: u32 = 60;
const TXT_PROPAGATION: Duration = Duration::from_secs(20);

pub struct Cloudflare {
    http: Client,
    token: String,
    api: String,
}

#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<Message>,
    result: Option<T>,
}

#[derive(Deserialize)]
struct Message {
    message: String,
}

#[derive(Deserialize)]
struct Id {
    id: String,
}

#[derive(Deserialize)]
struct Existing {
    id: String,
    content: String,
}

impl Cloudflare {
    pub fn new(token: String) -> Self {
        Self::with_api(token, API.to_owned())
    }

    fn with_api(token: String, api: String) -> Self {
        Self {
            http: Client::new(),
            token,
            api,
        }
    }

    async fn call<T: DeserializeOwned>(&self, request: RequestBuilder) -> Result<T, DnsError> {
        let envelope: Envelope<T> = request
            .bearer_auth(&self.token)
            .send()
            .await?
            .json()
            .await?;
        match (envelope.success, envelope.result) {
            (true, Some(result)) => Ok(result),
            _ => Err(DnsError::Api(
                envelope
                    .errors
                    .into_iter()
                    .map(|error| error.message)
                    .collect::<Vec<_>>()
                    .join("; "),
            )),
        }
    }

    async fn zone(&self, name: &str) -> Result<String, DnsError> {
        let mut candidate = name;
        while let Some((_, parent)) = candidate.split_once('.') {
            let zones: Vec<Id> = self
                .call(
                    self.http
                        .get(format!("{}/zones", self.api))
                        .query(&[("name", candidate)]),
                )
                .await?;
            if let Some(zone) = zones.into_iter().next() {
                return Ok(zone.id);
            }
            candidate = parent;
        }
        Err(DnsError::NoZone(name.to_owned()))
    }

    async fn existing(
        &self,
        zone: &str,
        name: &str,
        kind: RecordKind,
    ) -> Result<Vec<Existing>, DnsError> {
        let url = format!("{}/zones/{zone}/dns_records", self.api);
        self.call(
            self.http
                .get(url)
                .query(&[("type", kind.as_str()), ("name", name)]),
        )
        .await
    }

    async fn delete(&self, zone: &str, id: &str) -> Result<(), DnsError> {
        let url = format!("{}/zones/{zone}/dns_records/{id}", self.api);
        self.call::<Id>(self.http.delete(url)).await.map(drop)
    }
}

#[async_trait]
impl DnsProvider for Cloudflare {
    async fn set(&self, name: &str, record: Record) -> Result<(), DnsError> {
        let zone = self.zone(name).await?;
        let body = json!({
            "type": record.kind().as_str(),
            "name": name,
            "content": record.content(),
            "ttl": TTL,
            "proxied": false,
        });
        let records = format!("{}/zones/{zone}/dns_records", self.api);
        let existing = self.existing(&zone, name, record.kind()).await?;
        match existing.split_first() {
            Some((first, stale)) => {
                let url = format!("{records}/{}", first.id);
                self.call::<Id>(self.http.put(url).json(&body)).await?;
                for record in stale {
                    self.delete(&zone, &record.id).await?;
                }
            }
            None => {
                self.call::<Id>(self.http.post(records).json(&body)).await?;
            }
        }
        if record.kind() == RecordKind::Txt {
            tokio::time::sleep(TXT_PROPAGATION).await;
        }
        Ok(())
    }

    async fn get(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError> {
        let zone = self.zone(name).await?;
        let existing = self.existing(&zone, name, kind).await?;
        Ok(existing.into_iter().map(|record| record.content).collect())
    }

    async fn clear(&self, name: &str, kind: RecordKind) -> Result<(), DnsError> {
        let zone = self.zone(name).await?;
        for record in self.existing(&zone, name, kind).await? {
            self.delete(&zone, &record.id).await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        net::Ipv4Addr,
        sync::{Arc, Mutex},
    };

    use axum::{
        Json, Router,
        extract::{Path, Query, State},
        routing::{get, put},
    };
    use serde_json::Value;

    use super::*;

    type Records = Arc<Mutex<Vec<(String, String, String, String)>>>;

    fn ok(result: Value) -> Json<Value> {
        Json(json!({ "success": true, "errors": [], "result": result }))
    }

    async fn mock(records: Records) -> Cloudflare {
        let zones = |Query(query): Query<HashMap<String, String>>| async move {
            ok(if query["name"] == "share.test" {
                json!([{ "id": "z1" }])
            } else {
                json!([])
            })
        };
        let list = |State(records): State<Records>,
                    Query(query): Query<HashMap<String, String>>| async move {
            let matching: Vec<Value> = records
                .lock()
                .unwrap()
                .iter()
                .filter(|(_, kind, name, _)| *kind == query["type"] && *name == query["name"])
                .map(|(id, _, _, content)| json!({ "id": id, "content": content }))
                .collect();
            ok(json!(matching))
        };
        let create = |State(records): State<Records>, Json(body): Json<Value>| async move {
            let mut records = records.lock().unwrap();
            let id = format!("r{}", records.len() + 10);
            records.push((
                id.clone(),
                body["type"].as_str().unwrap().into(),
                body["name"].as_str().unwrap().into(),
                body["content"].as_str().unwrap().into(),
            ));
            ok(json!({ "id": id }))
        };
        let update = |State(records): State<Records>,
                      Path((_, id)): Path<(String, String)>,
                      Json(body): Json<Value>| async move {
            for record in records
                .lock()
                .unwrap()
                .iter_mut()
                .filter(|record| record.0 == id)
            {
                record.3 = body["content"].as_str().unwrap().into();
            }
            ok(json!({ "id": id }))
        };
        let delete = |State(records): State<Records>, Path((_, id)): Path<(String, String)>| async move {
            records.lock().unwrap().retain(|record| record.0 != id);
            ok(json!({ "id": id }))
        };
        let app = Router::new()
            .route("/zones", get(zones))
            .route("/zones/{zone}/dns_records", get(list).post(create))
            .route("/zones/{zone}/dns_records/{id}", put(update).delete(delete))
            .with_state(records);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        Cloudflare::with_api("token".to_owned(), api)
    }

    #[tokio::test]
    async fn set_replaces_stale_records_and_clear_removes_them() {
        let stale = |id: &str, ip: &str| (id.into(), "A".into(), "gw.share.test".into(), ip.into());
        let records: Records = Arc::new(Mutex::new(vec![
            stale("r1", "192.0.2.1"),
            stale("r2", "192.0.2.2"),
            (
                "r3".into(),
                "TXT".into(),
                "gw.share.test".into(),
                "keep".into(),
            ),
        ]));
        let dns = mock(records.clone()).await;
        let name = "gw.share.test";

        dns.set(name, Record::A(Ipv4Addr::new(203, 0, 113, 7)))
            .await
            .unwrap();
        assert_eq!(dns.get(name, RecordKind::A).await.unwrap(), ["203.0.113.7"]);

        dns.clear(name, RecordKind::A).await.unwrap();
        assert!(dns.get(name, RecordKind::A).await.unwrap().is_empty());
        dns.set(name, Record::A(Ipv4Addr::new(203, 0, 113, 8)))
            .await
            .unwrap();
        assert_eq!(dns.get(name, RecordKind::A).await.unwrap(), ["203.0.113.8"]);
        assert_eq!(dns.get(name, RecordKind::Txt).await.unwrap(), ["keep"]);
    }

    #[tokio::test]
    async fn a_name_outside_every_zone_is_an_error() {
        let dns = mock(Records::default()).await;
        let result = dns.get("gw.elsewhere.test", RecordKind::A).await;
        assert!(matches!(result, Err(DnsError::NoZone(_))));
    }
}
