use rusqlite::{
    Connection, ToSql, params,
    types::{FromSql, FromSqlError, FromSqlResult, ToSqlOutput, ValueRef},
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use super::{Store, StoreError, meta::bump_config_version, random};

const ID_ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Share {
    pub id: String,
    pub emails: Vec<String>,
    pub services: Vec<String>,
    pub providers: Option<Vec<String>>,
    pub valid_from: i64,
    pub valid_until: i64,
    pub created_at: i64,
    pub created_by: Option<String>,
    pub note: Option<String>,
    pub landing_url: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewShare {
    pub emails: Vec<String>,
    pub services: Vec<String>,
    pub providers: Option<Vec<String>>,
    pub valid_from: i64,
    pub valid_until: i64,
    pub note: Option<String>,
    pub landing_url: Option<String>,
    pub created_by: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SharePatch {
    pub add_members: Vec<String>,
    pub remove_members: Vec<String>,
    pub services: Option<Vec<String>>,
    pub add_services: Vec<String>,
    pub remove_services: Vec<String>,
    pub valid_from: Option<i64>,
    pub valid_until: Option<i64>,
    pub note: Option<String>,
    pub landing_url: Option<String>,
}

#[derive(Default)]
pub struct ShareFilter {
    pub email: Option<String>,
    pub live_at: Option<i64>,
}

impl Store {
    pub fn create(&self, new: NewShare, now: i64) -> Result<Share, StoreError> {
        if new.emails.is_empty() {
            return Err(StoreError::NoMembers);
        }
        let id = new_id()?;
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO shares
               (id, services, providers, valid_from, valid_until, created_at, created_by, note,
                landing_url)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                id,
                Json(&new.services),
                new.providers.as_ref().map(Json),
                new.valid_from,
                new.valid_until,
                now,
                new.created_by,
                new.note,
                new.landing_url
            ],
        )?;
        add_members(&tx, &id, &new.emails, now)?;
        bump_config_version(&tx)?;
        let share = select(&tx, Some(&id), &ShareFilter::default())?.pop();
        tx.commit()?;
        share.ok_or(StoreError::NotFound)
    }

    pub fn get(&self, id: &str) -> Result<Option<Share>, StoreError> {
        Ok(select(&self.conn(), Some(id), &ShareFilter::default())?.pop())
    }

    pub fn list(&self, filter: ShareFilter) -> Result<Vec<Share>, StoreError> {
        select(&self.conn(), None, &filter)
    }

    pub fn patch(&self, id: &str, patch: SharePatch, now: i64) -> Result<Share, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE shares SET
               services    = COALESCE(?2, services),
               valid_from  = COALESCE(?3, valid_from),
               valid_until = COALESCE(?4, valid_until),
               note        = COALESCE(?5, note),
               landing_url = NULLIF(COALESCE(?6, landing_url), '')
             WHERE id = ?1 AND revoked_at IS NULL",
            params![
                id,
                patch.services.as_ref().map(Json),
                patch.valid_from,
                patch.valid_until,
                patch.note,
                patch.landing_url
            ],
        )?;
        if changed == 0 {
            return Err(StoreError::NotFound);
        }
        if !patch.add_services.is_empty() || !patch.remove_services.is_empty() {
            let Json(mut services): Json<Vec<String>> =
                tx.query_row("SELECT services FROM shares WHERE id = ?1", [id], |row| {
                    row.get(0)
                })?;
            services.retain(|name| !patch.remove_services.contains(name));
            for name in patch.add_services {
                if !services.contains(&name) {
                    services.push(name);
                }
            }
            tx.execute(
                "UPDATE shares SET services = ?2 WHERE id = ?1",
                params![id, Json(&services)],
            )?;
        }
        for email in &patch.remove_members {
            tx.execute(
                "UPDATE share_members SET removed_at = ?3
                 WHERE share_id = ?1 AND email = ?2 AND removed_at IS NULL",
                params![id, email, now],
            )?;
        }
        add_members(&tx, id, &patch.add_members, now)?;
        bump_config_version(&tx)?;
        let share = select(&tx, Some(id), &ShareFilter::default())?.pop();
        tx.commit()?;
        share.ok_or(StoreError::NotFound)
    }

    pub fn revoke(&self, id: &str, at: i64) -> Result<Share, StoreError> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let share = select(&tx, Some(id), &ShareFilter::default())?
            .pop()
            .ok_or(StoreError::NotFound)?;
        tx.execute(
            "UPDATE shares SET revoked_at = ?2 WHERE id = ?1",
            params![id, at],
        )?;
        bump_config_version(&tx)?;
        tx.commit()?;
        Ok(share)
    }
}

fn add_members(conn: &Connection, id: &str, emails: &[String], now: i64) -> Result<(), StoreError> {
    for email in emails {
        conn.execute(
            "INSERT INTO share_members (share_id, email, added_at)
             SELECT ?1, ?2, ?3
             WHERE NOT EXISTS (SELECT 1 FROM live_members WHERE share_id = ?1 AND email = ?2)",
            params![id, email, now],
        )?;
    }
    Ok(())
}

fn select(
    conn: &Connection,
    id: Option<&str>,
    filter: &ShareFilter,
) -> Result<Vec<Share>, StoreError> {
    let shares = conn
        .prepare(
            "SELECT id, services, providers, valid_from, valid_until, created_at, created_by, note,
                    (SELECT json_group_array(email) FROM
                      (SELECT email FROM live_members WHERE share_id = s.id ORDER BY added_at, email)),
                    landing_url
             FROM live_shares s
             WHERE (?1 IS NULL OR s.id = ?1)
               AND (?2 IS NULL OR EXISTS
                     (SELECT 1 FROM live_members m WHERE m.share_id = s.id AND m.email = ?2))
               AND (?3 IS NULL OR (s.valid_from <= ?3 AND ?3 < s.valid_until))
             ORDER BY s.created_at, s.id",
        )?
        .query_map(params![id, filter.email, filter.live_at], |row| {
            Ok(Share {
                id: row.get(0)?,
                services: row.get::<_, Json<_>>(1)?.0,
                providers: row.get::<_, Option<Json<_>>>(2)?.map(|json| json.0),
                valid_from: row.get(3)?,
                valid_until: row.get(4)?,
                created_at: row.get(5)?,
                created_by: row.get(6)?,
                note: row.get(7)?,
                emails: row.get::<_, Json<_>>(8)?.0,
                landing_url: row.get(9)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(shares)
}

fn new_id() -> Result<String, StoreError> {
    Ok(random::<8>()?
        .iter()
        .map(|byte| char::from(ID_ALPHABET[usize::from(byte % 32)]))
        .collect())
}

struct Json<T>(T);

impl<T: Serialize> ToSql for Json<T> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        serde_json::to_string(&self.0)
            .map(ToSqlOutput::from)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(e.into()))
    }
}

impl<T: DeserializeOwned> FromSql for Json<T> {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        serde_json::from_str(value.as_str()?)
            .map(Json)
            .map_err(|e| FromSqlError::Other(e.into()))
    }
}
