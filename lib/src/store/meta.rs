use rusqlite::Connection;

use super::{Store, StoreError, random};
use crate::session::SessionKey;

impl Store {
    pub fn session_key(&self) -> Result<SessionKey, StoreError> {
        read_session_key(&self.conn())
    }

    pub fn rotate_session_key(&self) -> Result<SessionKey, StoreError> {
        let key = random::<32>()?;
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "UPDATE meta SET value = ?1 WHERE key = 'session_key'",
            [&key[..]],
        )?;
        tx.execute(
            "UPDATE meta SET value = value + 1 WHERE key = 'session_key_version'",
            [],
        )?;
        let rotated = read_session_key(&tx)?;
        tx.commit()?;
        Ok(rotated)
    }

    pub fn api_tokens(&self) -> Result<([u8; 32], [u8; 32]), StoreError> {
        Ok(self.conn().query_row(
            "SELECT a.value, g.value FROM meta a, meta g
             WHERE a.key = 'admin_token' AND g.key = 'gateway_token'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?)
    }

    pub fn rotate_gateway_token(&self) -> Result<[u8; 32], StoreError> {
        let token = random::<32>()?;
        self.conn().execute(
            "UPDATE meta SET value = ?1 WHERE key = 'gateway_token'",
            [&token[..]],
        )?;
        Ok(token)
    }

    pub fn bump_config_version(&self) -> Result<u64, StoreError> {
        bump_config_version(&self.conn())
    }

    pub fn config_version(&self) -> Result<u64, StoreError> {
        Ok(self.conn().query_row(
            "SELECT value FROM meta WHERE key = 'config_version'",
            [],
            |row| row.get(0),
        )?)
    }
}

pub(super) fn bump_config_version(conn: &Connection) -> Result<u64, StoreError> {
    Ok(conn.query_row(
        "UPDATE meta SET value = value + 1 WHERE key = 'config_version' RETURNING value",
        [],
        |row| row.get(0),
    )?)
}

fn read_session_key(conn: &Connection) -> Result<SessionKey, StoreError> {
    Ok(conn.query_row(
        "SELECT k.value, v.value FROM meta k, meta v
         WHERE k.key = 'session_key' AND v.key = 'session_key_version'",
        [],
        |row| {
            Ok(SessionKey {
                key: row.get(0)?,
                version: row.get(1)?,
            })
        },
    )?)
}
