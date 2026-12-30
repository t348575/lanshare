use rusqlite::{
    params,
    types::{FromSql, FromSqlError, FromSqlResult, ValueRef},
};

use serde::{Deserialize, Serialize};

use super::{Store, StoreError};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditDecision {
    Serve,
    Login,
    NotFound,
}

impl AuditDecision {
    fn as_str(self) -> &'static str {
        match self {
            Self::Serve => "serve",
            Self::Login => "login",
            Self::NotFound => "notfound",
        }
    }
}

impl FromSql for AuditDecision {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value.as_str()? {
            "serve" => Ok(Self::Serve),
            "login" => Ok(Self::Login),
            "notfound" => Ok(Self::NotFound),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    pub at: i64,
    pub email: Option<String>,
    pub provider: Option<String>,
    pub host: Option<String>,
    pub decision: AuditDecision,
    pub source_ip: Option<String>,
    pub share_id: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuditFilter {
    pub email: Option<String>,
    pub since: Option<i64>,
    pub decision: Option<AuditDecision>,
}

impl Store {
    pub fn record(&self, entry: &AuditEntry) -> Result<(), StoreError> {
        self.conn().execute(
            "INSERT INTO audit (at, email, provider, host, decision, source_ip, share_id)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                entry.at,
                entry.email,
                entry.provider,
                entry.host,
                entry.decision.as_str(),
                entry.source_ip,
                entry.share_id
            ],
        )?;
        Ok(())
    }

    pub fn query(&self, filter: AuditFilter) -> Result<Vec<AuditEntry>, StoreError> {
        let conn = self.conn();
        let entries = conn
            .prepare(
                "SELECT at, email, provider, host, decision, source_ip, share_id FROM audit
                 WHERE (?1 IS NULL OR email = ?1)
                   AND (?2 IS NULL OR at >= ?2)
                   AND (?3 IS NULL OR decision = ?3)
                 ORDER BY at, id",
            )?
            .query_map(
                params![
                    filter.email,
                    filter.since,
                    filter.decision.map(AuditDecision::as_str)
                ],
                |row| {
                    Ok(AuditEntry {
                        at: row.get(0)?,
                        email: row.get(1)?,
                        provider: row.get(2)?,
                        host: row.get(3)?,
                        decision: row.get(4)?,
                        source_ip: row.get(5)?,
                        share_id: row.get(6)?,
                    })
                },
            )?
            .collect::<Result<_, _>>()?;
        Ok(entries)
    }
}
