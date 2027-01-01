-- IPGuard SQLite schema（由 sudoapi PostgreSQL migrations 243–266 精簡並擴充三層調度與批量同步）

CREATE TABLE IF NOT EXISTS ip_candidates (
  address           TEXT PRIMARY KEY,
  country_code      TEXT NOT NULL DEFAULT '',
  batch             TEXT NOT NULL DEFAULT '',
  replacement_for   TEXT,
  endpoint          TEXT NOT NULL DEFAULT '',      -- AES-GCM 加密的 {address, endpoint}
  revision          INTEGER NOT NULL DEFAULT 1,
  fingerprint       TEXT NOT NULL DEFAULT '',
  label             TEXT NOT NULL DEFAULT '',
  supplier          TEXT NOT NULL DEFAULT '',
  external_id       TEXT NOT NULL DEFAULT '',
  business_line     TEXT NOT NULL DEFAULT '',
  share_when_passed INTEGER NOT NULL DEFAULT 0,
  bridged_relay     INTEGER NOT NULL DEFAULT 0,
  updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_batches (
  id              TEXT PRIMARY KEY,
  idempotency_key TEXT NOT NULL UNIQUE,
  request_hash    TEXT NOT NULL,
  import_hash     TEXT,
  skipped         TEXT NOT NULL DEFAULT '',         -- JSON：因衝突未排隊的地址與原因
  created_by      TEXT NOT NULL DEFAULT '',
  created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_sync_batches (
  id              TEXT PRIMARY KEY,
  idempotency_key TEXT NOT NULL UNIQUE,
  request_hash    TEXT NOT NULL,
  response_json   TEXT NOT NULL,
  created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ip_runs (
  id                     TEXT PRIMARY KEY,
  batch_id               TEXT NOT NULL,
  address                TEXT NOT NULL,
  revision               INTEGER NOT NULL,
  fingerprint            TEXT NOT NULL,
  profile                TEXT NOT NULL,
  tier                   TEXT NOT NULL DEFAULT '',
  business_line          TEXT NOT NULL DEFAULT '',
  candidate              TEXT NOT NULL,             -- JSON Candidate snapshot
  status                 TEXT NOT NULL DEFAULT 'queued'
                         CHECK(status IN ('queued','running','completed','cancelled')),
  verdict                TEXT NOT NULL DEFAULT 'pending'
                         CHECK(verdict IN ('pending','pass','fail','review')),
  lease_hash             TEXT,
  lease_until            TEXT,
  attempts               INTEGER NOT NULL DEFAULT 0,
  created_at             TEXT NOT NULL,
  started_at             TEXT,
  finished_at            TEXT,
  result                 TEXT,                      -- JSON Result
  shared_exit_registered INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS ip_runs_active
  ON ip_runs(created_at, id) WHERE status IN ('queued','running');
CREATE INDEX IF NOT EXISTS ip_runs_running
  ON ip_runs(lease_until) WHERE status = 'running';
CREATE INDEX IF NOT EXISTS ip_runs_address_created
  ON ip_runs(address, created_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ip_runs_created
  ON ip_runs(created_at DESC, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS ip_runs_one_active_tier
  ON ip_runs(address, tier) WHERE status IN ('queued','running');

CREATE INDEX IF NOT EXISTS ip_runs_status
  ON ip_runs(status);

-- 外部情報源用量：所有 worker 共用，重啟後延續
CREATE TABLE IF NOT EXISTS ip_provider_quota (
  provider       TEXT PRIMARY KEY,
  minute         INTEGER NOT NULL DEFAULT 0,
  minute_count   INTEGER NOT NULL DEFAULT 0,
  day            TEXT NOT NULL DEFAULT '',
  day_count      INTEGER NOT NULL DEFAULT 0,
  cooldown_until TEXT NOT NULL DEFAULT ''
);

-- 定時巡檢狀態：重啟後延續下次執行時間與 /24 抽樣輪次
CREATE TABLE IF NOT EXISTS ip_schedules (
  tier        TEXT PRIMARY KEY,
  next_run_at TEXT,
  round       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ip_batch_runs (
  batch_id TEXT NOT NULL,
  run_id   TEXT NOT NULL,
  PRIMARY KEY (batch_id, run_id)
);

CREATE TABLE IF NOT EXISTS ip_artifacts (
  run_id  TEXT NOT NULL,
  name    TEXT NOT NULL,
  sha256  TEXT NOT NULL,
  content BLOB NOT NULL,
  PRIMARY KEY (run_id, name)
);

CREATE TABLE IF NOT EXISTS ip_decisions (
  id         TEXT PRIMARY KEY,
  run_id     TEXT NOT NULL UNIQUE,
  address    TEXT NOT NULL,
  decision   TEXT NOT NULL CHECK(decision IN ('accepted','rejected')),
  actor_id   TEXT NOT NULL,
  note       TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
