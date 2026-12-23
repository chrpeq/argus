-- 0002-ledger-v2 — Argus schema version 2: the migration runner's ledger, generated event columns
-- with their indexes (including the unique event_uid that makes capture idempotent), extraction
-- provenance on files, and the chunk / chunk_vec / chunk_fts projection. Applied only by
-- `argus migrate`, inside one transaction with the runner's ledger rows. Never edit an applied
-- migration; add a new one.

-- Runner ledger. Version 1 is recorded `adopted` on stores that predate the runner.
CREATE TABLE schema_migration (
  version     INTEGER PRIMARY KEY CHECK (version > 0),
  name        TEXT    NOT NULL,
  checksum    TEXT    NOT NULL,
  applied_at  INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  mode        TEXT    NOT NULL CHECK (mode in ('applied', 'adopted'))
);

-- Hot event fields: VIRTUAL generated columns over the single payload truth, so a filter or
-- index never disagrees with the stored JSON.
ALTER TABLE events ADD COLUMN scope TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN json_extract(payload, '$.scope') END) VIRTUAL;
ALTER TABLE events ADD COLUMN session TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN json_extract(payload, '$.session') END) VIRTUAL;
ALTER TABLE events ADD COLUMN actor_class TEXT GENERATED ALWAYS AS (CASE WHEN substr(source,1,3) = 'ai:' THEN 'ai' WHEN source = 'hook:claude' AND kind = 'ai.turn' THEN 'human' WHEN (substr(source,1,5) = 'hook:' AND source <> 'hook:zsh') THEN 'ai' WHEN substr(source,1,6) = 'human:' OR source = 'hook:zsh' THEN 'human' WHEN substr(source,1,7) = 'system:' THEN 'system' WHEN substr(source,1,8) = 'adapter:' THEN 'system' WHEN json_valid(payload) AND json_extract(payload, '$.actor_class') IS NOT NULL THEN json_extract(payload, '$.actor_class') ELSE 'unknown' END) VIRTUAL;
ALTER TABLE events ADD COLUMN status TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) AND json_type(payload, '$.status') = 'text' THEN json_extract(payload, '$.status') WHEN kind = 'cmd.fail' THEN 'fail' WHEN json_valid(payload) AND json_type(payload, '$.exit') = 'integer' THEN CASE WHEN json_extract(payload, '$.exit') = 0 THEN 'ok' ELSE 'fail' END END) VIRTUAL;
ALTER TABLE events ADD COLUMN duration_ms INTEGER GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN CASE WHEN json_type(payload, '$.duration_ms') IN ('integer', 'real') THEN CAST(json_extract(payload, '$.duration_ms') AS INTEGER) WHEN json_type(payload, '$.ms') IN ('integer', 'real') THEN CAST(json_extract(payload, '$.ms') AS INTEGER) END END) VIRTUAL;
ALTER TABLE events ADD COLUMN correlation TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN coalesce(json_extract(payload, '$.correlation'), json_extract(payload, '$.eventHash')) END) VIRTUAL;
ALTER TABLE events ADD COLUMN event_uid TEXT GENERATED ALWAYS AS (CASE WHEN json_valid(payload) THEN coalesce(CASE WHEN substr(source,1,3) = 'ai:' THEN source || ':' || json_extract(payload, '$.event_uid') END, json_extract(payload, '$.event_uid'), CASE WHEN substr(source,1,8) = 'adapter:' THEN source || ':' || json_extract(payload, '$.eventHash') END) END) VIRTUAL;

CREATE INDEX idx_events_session     ON events(session, id)     WHERE session IS NOT NULL;
CREATE INDEX idx_events_scope       ON events(scope, id)       WHERE scope IS NOT NULL;
CREATE INDEX idx_events_source      ON events(source, id);
CREATE INDEX idx_events_ref         ON events(ref)             WHERE ref IS NOT NULL;
CREATE INDEX idx_events_actor_class ON events(actor_class, id);
CREATE INDEX idx_events_status      ON events(status, id)      WHERE status IS NOT NULL;
CREATE INDEX idx_events_correlation ON events(correlation)     WHERE correlation IS NOT NULL;
CREATE UNIQUE INDEX ux_events_event_uid ON events(event_uid)   WHERE event_uid IS NOT NULL;

-- Extraction provenance: null until the file is next indexed; vocabulary enforced by argus-core.
ALTER TABLE files ADD COLUMN extractor TEXT;
ALTER TABLE files ADD COLUMN extractor_version INTEGER;
ALTER TABLE files ADD COLUMN extract_status TEXT;
ALTER TABLE files ADD COLUMN extract_error TEXT;

-- Chunk projection: rebuildable; filled by the indexer, not by this migration.
CREATE TABLE chunk (
  id                INTEGER PRIMARY KEY,
  file_id           INTEGER NOT NULL REFERENCES files(id) ON DELETE CASCADE,
  ord               INTEGER NOT NULL CHECK (ord >= 0),
  start_byte        INTEGER NOT NULL,
  end_byte          INTEGER NOT NULL,
  heading           TEXT    NOT NULL DEFAULT '',
  text              TEXT    NOT NULL,
  text_hash         TEXT    NOT NULL CHECK (length(text_hash) = 64),
  chunker_version   INTEGER NOT NULL,
  extractor_version INTEGER NOT NULL,
  UNIQUE (file_id, ord),
  CHECK (start_byte >= 0 and end_byte >= start_byte)
);
CREATE INDEX idx_chunk_text_hash ON chunk(text_hash);

CREATE TABLE chunk_vec (
  chunk_id  INTEGER NOT NULL REFERENCES chunk(id) ON DELETE CASCADE,
  model     TEXT    NOT NULL,
  embedding BLOB    NOT NULL CHECK (length(embedding) > 0 and length(embedding) % 4 = 0),
  PRIMARY KEY (chunk_id, model)
);

CREATE VIRTUAL TABLE chunk_fts USING fts5(heading, text, content='chunk', content_rowid='id', tokenize='porter unicode61', prefix='2 3');
CREATE TRIGGER chunk_ai AFTER INSERT ON chunk BEGIN INSERT INTO chunk_fts(rowid, heading, text) VALUES (new.id, new.heading, new.text); END;
CREATE TRIGGER chunk_ad AFTER DELETE ON chunk BEGIN INSERT INTO chunk_fts(chunk_fts, rowid, heading, text) VALUES ('delete', old.id, old.heading, old.text); END;
CREATE TRIGGER chunk_au AFTER UPDATE ON chunk BEGIN INSERT INTO chunk_fts(chunk_fts, rowid, heading, text) VALUES ('delete', old.id, old.heading, old.text); INSERT INTO chunk_fts(rowid, heading, text) VALUES (new.id, new.heading, new.text); END;

UPDATE meta SET value = '2' WHERE key = 'schema_version';
