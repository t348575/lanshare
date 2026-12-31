mod audit;
mod meta;
mod shares;

use std::{
    path::Path,
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

use rusqlite::{Connection, ErrorCode, TransactionBehavior};
use rusqlite_migration::{M, Migrations};

pub use audit::{AuditDecision, AuditEntry, AuditFilter};
pub use shares::{NewShare, Share, ShareFilter, SharePatch};

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const MIGRATION_LIST: &[M] = &[
    M::up(include_str!("migrations/01-initial.sql")),
    M::up(include_str!("migrations/02-landing-url.sql")),
];
const MIGRATIONS: Migrations = Migrations::from_slice(MIGRATION_LIST);

pub struct Store {
    conn: Mutex<Connection>,
}

#[derive(thiserror::Error, Debug)]
pub enum StoreError {
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("migration: {0}")]
    Migration(#[from] rusqlite_migration::Error),
    #[error("no system randomness: {0}")]
    Random(#[from] getrandom::Error),
    #[error("share not found")]
    NotFound,
    #[error("a share needs at least one member")]
    NoMembers,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let mut conn = Connection::open(path)?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let deadline = Instant::now() + BUSY_TIMEOUT;
        loop {
            match conn.execute_batch("PRAGMA journal_mode = WAL") {
                Err(e)
                    if e.sqlite_error_code() == Some(ErrorCode::DatabaseBusy)
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(20));
                }
                result => break result?,
            }
        }
        conn.execute_batch("PRAGMA foreign_keys = ON")?;
        conn.set_transaction_behavior(TransactionBehavior::Immediate);
        if MIGRATIONS.to_latest(&mut conn).is_err() {
            MIGRATIONS.to_latest(&mut conn)?;
        }
        conn.execute(
            "INSERT OR IGNORE INTO meta (key, value) VALUES
               ('session_key', ?1), ('session_key_version', 1), ('config_version', 0),
               ('admin_token', ?2), ('gateway_token', ?3)",
            [&random::<32>()?, &random::<32>()?, &random::<32>()?],
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn random<const N: usize>() -> Result<[u8; N], StoreError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    fn memory() -> Store {
        Store::open(Path::new(":memory:")).unwrap()
    }

    fn temp_db(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("lanshare-{}-{name}.db", std::process::id()));
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
        }
        path
    }

    fn new_share(emails: &[&str]) -> NewShare {
        NewShare {
            emails: emails.iter().map(|e| e.to_string()).collect(),
            services: vec!["docs".to_owned()],
            providers: None,
            valid_from: 100,
            valid_until: 200,
            note: None,
            landing_url: None,
            created_by: None,
        }
    }

    fn raw_count(store: &Store, sql: &str, id: &str) -> i64 {
        store.conn().query_row(sql, [id], |r| r.get(0)).unwrap()
    }

    #[test]
    fn create_and_get() {
        let store = memory();
        let share = store
            .create(new_share(&["A@Example.com", "a@example.com"]), 50)
            .unwrap();
        assert_eq!(share.id.len(), 8);
        assert!(
            share
                .id
                .bytes()
                .all(|b| b"abcdefghijklmnopqrstuvwxyz234567".contains(&b))
        );
        assert_eq!(share.emails, ["A@Example.com"]);
        let by_other_case = ShareFilter {
            email: Some("a@EXAMPLE.com".to_owned()),
            live_at: None,
        };
        assert_eq!(store.list(by_other_case).unwrap(), [share]);
    }

    #[test]
    fn a_share_needs_a_member() {
        assert!(matches!(
            memory().create(new_share(&[]), 50),
            Err(StoreError::NoMembers)
        ));
    }

    #[test]
    fn revoke_is_a_soft_delete() {
        let store = memory();
        let id = store.create(new_share(&["a@example.com"]), 50).unwrap().id;
        store.revoke(&id, 60).unwrap();

        assert_eq!(
            raw_count(
                &store,
                "SELECT count(*) FROM shares WHERE id = ?1 AND revoked_at = 60",
                &id
            ),
            1
        );
        assert_eq!(store.get(&id).unwrap(), None);
        assert!(matches!(store.revoke(&id, 70), Err(StoreError::NotFound)));
        assert!(matches!(
            store.patch(&id, SharePatch::default(), 70),
            Err(StoreError::NotFound)
        ));
    }

    #[test]
    fn removing_and_readding_a_member_keeps_both_stints() {
        let store = memory();
        let id = store
            .create(new_share(&["a@example.com", "b@example.com"]), 50)
            .unwrap()
            .id;
        let by = |email: &str| ShareFilter {
            email: Some(email.to_owned()),
            live_at: None,
        };

        let remove = SharePatch {
            remove_members: vec!["a@example.com".to_owned()],
            ..SharePatch::default()
        };
        let share = store.patch(&id, remove, 60).unwrap();
        assert_eq!(share.emails, ["b@example.com"]);
        assert!(store.list(by("a@example.com")).unwrap().is_empty());
        assert_eq!(store.list(by("b@example.com")).unwrap().len(), 1);

        let readd = SharePatch {
            add_members: vec!["a@example.com".to_owned()],
            ..SharePatch::default()
        };
        store.patch(&id, readd, 70).unwrap();
        assert_eq!(store.list(by("a@example.com")).unwrap().len(), 1);
        assert_eq!(
            raw_count(
                &store,
                "SELECT count(*) FROM share_members WHERE share_id = ?1 AND email = 'a@example.com'",
                &id
            ),
            2
        );
    }

    #[test]
    fn patch_changes_only_what_it_names() {
        let store = memory();
        let before = store.create(new_share(&["a@example.com"]), 50).unwrap();
        let patch = SharePatch {
            services: Some(vec!["photos".to_owned()]),
            valid_until: Some(150),
            ..SharePatch::default()
        };
        let after = store.patch(&before.id, patch, 60).unwrap();
        assert_eq!(
            after,
            Share {
                services: vec!["photos".to_owned()],
                valid_until: 150,
                ..before
            }
        );
    }

    #[test]
    fn patch_adds_and_removes_services_without_touching_the_rest() {
        let store = memory();
        let id = store.create(new_share(&["a@example.com"]), 50).unwrap().id;
        let patch = |add: &[&str], remove: &[&str]| {
            let patch = SharePatch {
                add_services: add.iter().map(|s| s.to_string()).collect(),
                remove_services: remove.iter().map(|s| s.to_string()).collect(),
                ..SharePatch::default()
            };
            store.patch(&id, patch, 60).unwrap().services
        };
        assert_eq!(patch(&["photos", "docs"], &[]), ["docs", "photos"]);
        assert_eq!(patch(&["wiki"], &["docs"]), ["photos", "wiki"]);
    }

    #[test]
    fn a_landing_url_is_kept_until_it_is_cleared() {
        let store = memory();
        let url = "https://docs.share.test/s/1".to_owned();
        let new = NewShare {
            landing_url: Some(url.clone()),
            ..new_share(&["a@example.com"])
        };
        let id = store.create(new, 50).unwrap().id;
        let patch = |landing_url: Option<&str>| {
            let patch = SharePatch {
                landing_url: landing_url.map(str::to_owned),
                ..SharePatch::default()
            };
            store.patch(&id, patch, 60).unwrap().landing_url
        };
        assert_eq!(patch(None), Some(url));
        assert_eq!(patch(Some("")), None);
        assert_eq!(patch(None), None);
    }

    #[test]
    fn live_at_filters_by_window() {
        let store = memory();
        store.create(new_share(&["a@example.com"]), 50).unwrap();
        let at = |t| ShareFilter {
            email: None,
            live_at: Some(t),
        };
        assert_eq!(store.list(at(99)).unwrap().len(), 0);
        assert_eq!(store.list(at(100)).unwrap().len(), 1);
        assert_eq!(store.list(at(200)).unwrap().len(), 0);
    }

    #[test]
    fn session_key_survives_restart_and_not_deletion() {
        let path = temp_db("restart");
        let first = Store::open(&path).unwrap().session_key().unwrap();
        let again = Store::open(&path).unwrap().session_key().unwrap();
        assert_eq!(first.key, again.key);

        let fresh = Store::open(&temp_db("restart"))
            .unwrap()
            .session_key()
            .unwrap();
        assert_ne!(first.key, fresh.key);
    }

    #[test]
    fn concurrent_first_opens_agree_on_the_key() {
        let path = temp_db("race");
        let keys: Vec<[u8; 32]> = (0..4)
            .map(|_| {
                let path = path.clone();
                thread::spawn(move || Store::open(&path).unwrap().session_key().unwrap().key)
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|handle| handle.join().unwrap())
            .collect();
        assert!(keys.iter().all(|key| *key == keys[0]));
    }

    #[test]
    fn rotation_changes_key_and_bumps_version() {
        let store = memory();
        let before = store.session_key().unwrap();
        let after = store.rotate_session_key().unwrap();
        assert_ne!(before.key, after.key);
        assert_eq!(after.version, before.version + 1);
        assert_eq!(store.session_key().unwrap().key, after.key);
    }

    #[test]
    fn every_mutation_bumps_the_config_version() {
        let store = memory();
        assert_eq!(store.config_version().unwrap(), 0);
        let id = store.create(new_share(&["a@example.com"]), 50).unwrap().id;
        assert_eq!(store.config_version().unwrap(), 1);
        store.patch(&id, SharePatch::default(), 60).unwrap();
        assert_eq!(store.config_version().unwrap(), 2);
        store.revoke(&id, 70).unwrap();
        assert_eq!(store.config_version().unwrap(), 3);
    }

    #[test]
    fn audit_query_filters() {
        let store = memory();
        let entry = |at, email: &str, decision| AuditEntry {
            at,
            email: Some(email.to_owned()),
            provider: Some("google".to_owned()),
            host: Some("docs.share.example.net".to_owned()),
            decision,
            source_ip: None,
            share_id: None,
        };
        store
            .record(&entry(10, "a@example.com", AuditDecision::Serve))
            .unwrap();
        store
            .record(&entry(20, "a@example.com", AuditDecision::NotFound))
            .unwrap();
        store
            .record(&entry(30, "b@example.com", AuditDecision::NotFound))
            .unwrap();

        let found = store
            .query(AuditFilter {
                email: Some("a@example.com".to_owned()),
                since: Some(15),
                decision: Some(AuditDecision::NotFound),
            })
            .unwrap();
        assert_eq!(found, [entry(20, "a@example.com", AuditDecision::NotFound)]);
        assert_eq!(store.query(AuditFilter::default()).unwrap().len(), 3);
    }
}
