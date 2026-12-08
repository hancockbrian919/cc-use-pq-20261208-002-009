// 中心值守台账在既有 901  schema 上追加的失联授权与恢复合并表。
// 全部使用 CREATE TABLE IF NOT EXISTS，对新库与旧版 901 库都安全。
export const outageSchema = `
  CREATE TABLE IF NOT EXISTS site_grants (
    grant_id TEXT PRIMARY KEY,
    route TEXT NOT NULL,
    zone TEXT NOT NULL,
    site_key TEXT NOT NULL,
    day INTEGER NOT NULL,
    bytes INTEGER NOT NULL CHECK(bytes>0),
    policy_version INTEGER NOT NULL,
    policy_hash TEXT NOT NULL,
    hash TEXT NOT NULL,
    body TEXT NOT NULL,
    doc TEXT NOT NULL,
    issued_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    first_seen INTEGER NOT NULL,
    last_merge INTEGER
  ) STRICT;
  CREATE INDEX IF NOT EXISTS site_grants_line ON site_grants(route, day);
  CREATE INDEX IF NOT EXISTS site_grants_site ON site_grants(site_key);

  CREATE TABLE IF NOT EXISTS site_records (
    grant_id TEXT NOT NULL,
    id TEXT NOT NULL,
    zone TEXT NOT NULL,
    route TEXT NOT NULL,
    version INTEGER NOT NULL,
    bytes INTEGER NOT NULL CHECK(bytes>0),
    charged INTEGER NOT NULL CHECK(charged>=0 AND charged<=bytes),
    state TEXT NOT NULL,
    observation TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    permit_hash TEXT,
    tip_ordinal INTEGER NOT NULL,
    evidence_hash TEXT NOT NULL,
    bundle TEXT NOT NULL,
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (grant_id, id)
  ) STRICT;
  CREATE INDEX IF NOT EXISTS site_records_grant ON site_records(grant_id);
  CREATE INDEX IF NOT EXISTS site_records_id ON site_records(id);

  CREATE TABLE IF NOT EXISTS site_bundles (
    hash TEXT PRIMARY KEY,
    site_key TEXT NOT NULL,
    ordinal INTEGER NOT NULL,
    root TEXT NOT NULL,
    as_of INTEGER NOT NULL,
    received_at INTEGER NOT NULL,
    summary TEXT NOT NULL,
    bundle TEXT NOT NULL
  ) STRICT;
`;

// 独立现场值守数据库（user_version=903）的完整 schema。
export const siteSchema = `
  CREATE TABLE site (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    site_key TEXT NOT NULL,
    center_key TEXT NOT NULL,
    written_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE grants (
    grant_id TEXT PRIMARY KEY,
    hash TEXT NOT NULL,
    body TEXT NOT NULL,
    doc TEXT NOT NULL,
    received_at INTEGER NOT NULL
  ) STRICT;
  CREATE TABLE requests (
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    version INTEGER NOT NULL,
    route TEXT NOT NULL,
    grant_id TEXT NOT NULL REFERENCES grants(grant_id),
    zone TEXT NOT NULL,
    budget_day INTEGER NOT NULL,
    bytes INTEGER NOT NULL CHECK(bytes>0),
    payload_hash TEXT NOT NULL,
    payload TEXT NOT NULL,
    created INTEGER NOT NULL,
    expires INTEGER NOT NULL,
    charged INTEGER NOT NULL CHECK(charged>=0 AND charged<=bytes),
    state TEXT NOT NULL CHECK(state IN ('reserved','departed','delivered','absent','uncertain','cancelled','expired')),
    departure TEXT,
    result TEXT
  ) STRICT;
  CREATE INDEX requests_grant_day ON requests(grant_id, budget_day);
  CREATE INDEX requests_state ON requests(state, expires, id);
  CREATE TABLE events (
    ordinal INTEGER PRIMARY KEY,
    request_id TEXT REFERENCES requests(id),
    time INTEGER NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL,
    predecessor TEXT NOT NULL,
    hash TEXT NOT NULL
  ) STRICT;
  CREATE INDEX events_request ON events(request_id, ordinal);
`;
