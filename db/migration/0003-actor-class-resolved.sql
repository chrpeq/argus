-- 0003-actor-class-resolved — Argus schema version 3: actor_class_resolved classifies every hook
-- source other than zsh as AI and a hook prompt as human; actor_class is kept for version-2
-- readers. A virtual generated column, so the canonical events table is not rebuilt or rewritten.

ALTER TABLE events ADD COLUMN actor_class_resolved TEXT GENERATED ALWAYS AS (
  CASE
    WHEN substr(source,1,3) = 'ai:' THEN 'ai'
    WHEN substr(source,1,5) = 'hook:' AND kind = 'ai.turn' THEN 'human'
    WHEN substr(source,1,5) = 'hook:' AND source <> 'hook:zsh' THEN 'ai'
    WHEN substr(source,1,6) = 'human:' OR source = 'hook:zsh' THEN 'human'
    WHEN substr(source,1,7) = 'system:' OR substr(source,1,8) = 'adapter:' THEN 'system'
    WHEN json_valid(payload) AND json_type(payload, '$.actor_class') = 'text' THEN json_extract(payload, '$.actor_class')
    ELSE 'unknown'
  END
) VIRTUAL;

CREATE INDEX idx_events_actor_class_resolved ON events(actor_class_resolved, id);

UPDATE meta SET value = '3' WHERE key = 'schema_version';
