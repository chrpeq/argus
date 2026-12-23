-- 0001-baseline — Argus schema version 1, the store before the migration runner existed (adopted,
-- not re-executed, on stores that predate the runner), including the legacy whole-file vector
-- table file_vec. Never edit an applied migration: its SHA-256 is recorded in every store's
-- schema_migration ledger and a mismatch is refused. Add a new numbered migration instead.

-- Two-truth model: `files` is a rebuildable projection of disk (disk always wins);
-- `events` is the canonical activity ledger (single writer, append-only).
-- The store is per-machine state, never replicated.


-- meta: schema version + system identity (sanity / future migrations)
CREATE TABLE IF NOT EXISTS meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT OR IGNORE INTO meta(key, value) VALUES
  ('schema_version', '1'),
  ('system', 'argus');

-- files: one-way projection of what exists on disk. Rebuildable; if wrong, drop & reindex.
-- Written ONLY by the indexer and watcher. The reconciler corrects it against disk on a timer.
CREATE TABLE IF NOT EXISTS files (
  id         INTEGER PRIMARY KEY,
  path       TEXT NOT NULL UNIQUE,
  hash       TEXT,                -- content hash; authoritative reconcile signal
  size       INTEGER,
  mtime      INTEGER,             -- unix epoch seconds
  type       TEXT,                -- extension / mime / classification
  indexed_at INTEGER NOT NULL     -- unix epoch seconds
);
CREATE INDEX IF NOT EXISTS idx_files_hash  ON files(hash);
CREATE INDEX IF NOT EXISTS idx_files_mtime ON files(mtime);

-- events: the activity ledger. Canonical by definition (nothing else writes these).
-- Written by the capture path (the thin CLI and hooks). `source` + `confidence` are MANDATORY
-- (trust model).
CREATE TABLE IF NOT EXISTS events (
  id         INTEGER PRIMARY KEY,
  ts         INTEGER NOT NULL,            -- unix epoch seconds
  kind       TEXT    NOT NULL,            -- typed: ai.session, cmd.run, decision, ...
  source     TEXT    NOT NULL,            -- who wrote the row (e.g. agent id, hook name)
  confidence TEXT    NOT NULL,            -- high | medium | low | ai  (AI rows flagged)
  payload    TEXT,                        -- JSON; promote a hot field to a column only when proven
  ref        TEXT                         -- optional link: file path, file id, task path, etc.
);
CREATE INDEX IF NOT EXISTS idx_events_ts   ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_kind ON events(kind);

-- files_fts: FTS5 over extracted file text, populated by the indexer.
-- Standalone (not external-content) for simplicity; file_id links back to files.
CREATE VIRTUAL TABLE IF NOT EXISTS files_fts USING fts5(
  file_id UNINDEXED,
  path,
  body,
  tokenize = 'porter unicode61'
);

-- file_vec: whole-file embeddings (created by Db::ensure_vec before this runner existed)
CREATE TABLE IF NOT EXISTS file_vec (file_id INTEGER PRIMARY KEY REFERENCES files(id) ON DELETE CASCADE, embedding BLOB NOT NULL);
