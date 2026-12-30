CREATE TABLE shares (
  id           TEXT PRIMARY KEY,
  services     TEXT NOT NULL,
  providers    TEXT,
  valid_from   INTEGER NOT NULL,
  valid_until  INTEGER NOT NULL,
  created_at   INTEGER NOT NULL,
  created_by   TEXT,
  revoked_at   INTEGER,
  note         TEXT
);

CREATE TABLE share_members (
  share_id     TEXT NOT NULL REFERENCES shares(id),
  email        TEXT NOT NULL COLLATE NOCASE,
  added_at     INTEGER NOT NULL,
  removed_at   INTEGER,
  PRIMARY KEY (share_id, email, added_at)
);
CREATE INDEX share_members_live ON share_members(email) WHERE removed_at IS NULL;

CREATE VIEW live_shares AS SELECT * FROM shares WHERE revoked_at IS NULL;
CREATE VIEW live_members AS SELECT * FROM share_members WHERE removed_at IS NULL;

CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value BLOB NOT NULL
);

CREATE TABLE audit (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,
  email      TEXT,
  provider   TEXT,
  host       TEXT,
  decision   TEXT NOT NULL,
  source_ip  TEXT,
  share_id   TEXT
);
CREATE INDEX audit_at    ON audit(at);
CREATE INDEX audit_email ON audit(email, at);
