//! Version 1 of Argus's read-only adapter contract. Every surface uses these
//! validated queries and serializable page envelopes; no adapter builds SQL.
use rusqlite::{params_from_iter, types::Value as SqlValue, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;
use std::time::UNIX_EPOCH;

use crate::{
    db::Db,
    error::{Error, Result},
    index, ledger,
};

pub const VERSION: u32 = 1;
pub const MAX_LIMIT: i64 = 100;
pub const MAX_OFFSET: i64 = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventQuery {
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
    pub kind: Option<String>,
    pub kinds: Option<Vec<String>>,
    pub source: Option<String>,
    pub scope: Option<String>,
    pub session: Option<String>,
    pub status: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
    pub payload_deep: Option<i64>,
    pub text: Option<String>,
}

pub fn default_limit() -> i64 {
    20
}

impl Default for EventQuery {
    fn default() -> Self {
        Self {
            limit: default_limit(),
            offset: 0,
            kind: None,
            kinds: None,
            source: None,
            scope: None,
            session: None,
            status: None,
            since: None,
            until: None,
            payload_deep: None,
            text: None,
        }
    }
}

impl EventQuery {
    pub fn validate(&self) -> Result<()> {
        validate_page(self.limit, self.offset)?;
        for (name, value) in [
            ("kind", &self.kind),
            ("text", &self.text),
            ("source", &self.source),
            ("scope", &self.scope),
            ("session", &self.session),
            ("status", &self.status),
        ] {
            if let Some(s) = value {
                if s.is_empty() || s.len() > 256 || s.chars().any(char::is_control) {
                    return Err(Error::Invalid(format!(
                        "{name} must be 1–256 printable bytes"
                    )));
                }
            }
        }
        if self.kind.is_some() && self.kinds.is_some() {
            return Err(Error::Invalid("kind and kinds cannot be combined".into()));
        }
        if let Some(kinds) = &self.kinds {
            if kinds.is_empty()
                || kinds.len() > 16
                || kinds.iter().any(|s| {
                    s.is_empty()
                        || s.len() > 256
                        || s.chars().any(char::is_control)
                        || s.contains(',')
                })
            {
                return Err(Error::Invalid(
                    "kinds must contain 1–16 comma-free values of 1–256 printable bytes".into(),
                ));
            }
        }
        if self.since.zip(self.until).is_some_and(|(a, b)| a > b) {
            return Err(Error::Invalid("since must be <= until".into()));
        }
        Ok(())
    }
}

pub fn validate_page(limit: i64, offset: i64) -> Result<()> {
    if !(1..=MAX_LIMIT).contains(&limit) || !(0..=MAX_OFFSET).contains(&offset) {
        return Err(Error::Invalid(format!(
            "limit must be 1..={MAX_LIMIT} and offset 0..={MAX_OFFSET}"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Page<T> {
    pub version: u32,
    pub items: Vec<T>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EventView {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub source: String,
    pub confidence: String,
    pub payload: Option<Value>,
    #[serde(rename = "ref")]
    pub reference: Option<String>,
    pub is_ai: bool,
}

pub fn events(db: &Db, query: &EventQuery) -> Result<Page<EventView>> {
    query.validate()?;
    let mut where_parts = Vec::<String>::new();
    let mut values = Vec::<SqlValue>::new();
    if let Some(s) = &query.kind {
        where_parts.push("(kind = ? OR kind LIKE ? ESCAPE '\\')".into());
        values.push(s.clone().into());
        values.push(format!("{}.%", escape_like(s)).into());
    }
    if let Some(kinds) = &query.kinds {
        let mut parts = Vec::with_capacity(kinds.len());
        for kind in kinds {
            parts.push("(kind = ? OR kind LIKE ? ESCAPE '\\')");
            values.push(kind.clone().into());
            values.push(format!("{}.%", escape_like(kind)).into());
        }
        where_parts.push(format!("({})", parts.join(" OR ")));
    }
    if let Some(deep) = query.payload_deep {
        where_parts.push("(CASE WHEN json_valid(payload) THEN json_extract(payload, '$.deep') ELSE NULL END) = ?".into());
        values.push(deep.into());
    }
    if let Some(s) = &query.text {
        where_parts.push("instr(lower(coalesce(payload, '')), lower(?)) > 0".into());
        values.push(s.clone().into());
    }
    for (column, val) in [
        ("source", &query.source),
        ("scope", &query.scope),
        ("session", &query.session),
        ("status", &query.status),
    ] {
        if let Some(s) = val {
            where_parts.push(format!("{column} = ?"));
            values.push(s.clone().into());
        }
    }
    if let Some(ts) = query.since {
        where_parts.push("ts >= ?".into());
        values.push(ts.into());
    }
    if let Some(ts) = query.until {
        where_parts.push("ts <= ?".into());
        values.push(ts.into());
    }
    let where_sql = if where_parts.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", where_parts.join(" AND "))
    };
    let total = db.conn.query_row(
        &format!("SELECT count(*) FROM events{where_sql}"),
        params_from_iter(values.iter()),
        |r| r.get(0),
    )?;
    let mut page_values = values;
    page_values.push(query.limit.into());
    page_values.push(query.offset.into());
    let mut stmt = db.conn.prepare(&format!("SELECT id,ts,kind,source,confidence,payload,ref FROM events{where_sql} ORDER BY ts DESC,id DESC LIMIT ? OFFSET ?"))?;
    let items = stmt
        .query_map(params_from_iter(page_values.iter()), |r| {
            let payload: Option<String> = r.get(5)?;
            let source: String = r.get(3)?;
            let kind: String = r.get(2)?;
            Ok(EventView {
                id: r.get(0)?,
                ts: r.get(1)?,
                is_ai: resolved_ai(&source, &kind),
                kind,
                source,
                confidence: r.get(4)?,
                payload: payload.and_then(|p| serde_json::from_str(&p).ok()),
                reference: r.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(Page {
        version: VERSION,
        items,
        total,
        limit: query.limit,
        offset: query.offset,
    })
}

fn escape_like(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('%', "\\%")
        .replace('_', "\\_")
}

pub fn event(db: &Db, id: i64) -> Result<Option<EventView>> {
    if id <= 0 {
        return Err(Error::Invalid("event id must be positive".into()));
    }
    let Some(e) = ledger::get(db, id)? else {
        return Ok(None);
    };
    let is_ai = resolved_ai(&e.source, &e.kind);
    Ok(Some(EventView {
        id: e.id,
        ts: e.ts,
        kind: e.kind,
        is_ai,
        source: e.source,
        confidence: e.confidence,
        payload: e.payload.and_then(|p| serde_json::from_str(&p).ok()),
        reference: e.link,
    }))
}

fn resolved_ai(source: &str, kind: &str) -> bool {
    source.starts_with("ai:")
        || (source.starts_with("hook:") && source != "hook:zsh" && kind != "ai.turn")
}

pub fn event_value(item: Option<EventView>) -> Value {
    json!({"version":VERSION,"item":item})
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SourceView {
    pub file_id: i64,
    pub path: String,
    pub hash: Option<String>,
    pub size: Option<i64>,
    pub mtime: Option<i64>,
    pub indexed_at: i64,
    pub extractor: Option<String>,
    pub extract_status: Option<String>,
    pub chunk_count: i64,
}

/// Projection evidence only. Never reads or serves source-file bytes.
pub fn source(db: &Db, id: i64) -> Result<Option<SourceView>> {
    if id <= 0 {
        return Err(Error::Invalid("file id must be positive".into()));
    }
    let item = db
        .conn
        .query_row(
            "SELECT f.id,f.path,f.hash,f.size,f.mtime,f.indexed_at,f.extractor,f.extract_status, \
             (SELECT count(*) FROM chunk c WHERE c.file_id=f.id) FROM files f WHERE f.id=?1",
            [id],
            |r| {
                Ok(SourceView {
                    file_id: r.get(0)?,
                    path: r.get(1)?,
                    hash: r.get(2)?,
                    size: r.get(3)?,
                    mtime: r.get(4)?,
                    indexed_at: r.get(5)?,
                    extractor: r.get(6)?,
                    extract_status: r.get(7)?,
                    chunk_count: r.get(8)?,
                })
            },
        )
        .optional()?;
    Ok(item)
}
pub fn source_value(item: Option<SourceView>) -> Value {
    json!({"version":VERSION,"item":item})
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DuplicateView {
    pub hash: String,
    pub paths: Vec<String>,
}

pub fn duplicates(db: &Db, limit: i64, offset: i64) -> Result<Page<DuplicateView>> {
    validate_page(limit, offset)?;
    let groups = index::duplicates(db)?;
    let total = groups.len() as i64;
    let items = groups
        .into_iter()
        .skip(offset as usize)
        .take(limit as usize)
        .map(|(hash, paths)| DuplicateView { hash, paths })
        .collect();
    Ok(Page {
        version: VERSION,
        items,
        total,
        limit,
        offset,
    })
}

pub fn capabilities() -> Value {
    json!({
        "version": VERSION,
        "read": ["events", "event", "source", "find", "duplicates", "health", "capabilities"],
        "write": {"cli": "human guarded", "mcp": "evidence and proposals only", "http": "none"},
        "limits": {
            "page_size": MAX_LIMIT,
            "offset": MAX_OFFSET,
            "query_bytes": 1024,
            "find_candidates_per_backend": 1000
        },
        "backends": {"lexical": "sqlite-fts5", "vector": "local optional", "fusion": "hybrid"}
    })
}

pub fn find_value(page: crate::retrieval::FindPage) -> Value {
    json!({"version":VERSION,"items":page.hits,"total":page.total,"limit":page.limit,
        "offset":page.offset,"degraded":page.vector_degraded})
}

pub fn health(db: &Db) -> Result<Value> {
    let schema = db.schema_version()?;
    let events = ledger::count(db)?;
    let files = ledger::file_count(db)?;
    let chunks: i64 = db
        .conn
        .query_row("SELECT count(*) FROM chunk", [], |r| r.get(0))?;
    let vectors: i64 = db
        .conn
        .query_row("SELECT count(*) FROM chunk_vec", [], |r| r.get(0))?;
    // The vector PK starts with chunk_id, so DISTINCT walks its covering index.
    // Counting missing rows with a correlated probe grows with every chunk and
    // held a health worker for hundreds of milliseconds on the full corpus.
    // DISTINCT preserves the meaning when more than one model has a vector.
    let represented: i64 =
        db.conn
            .query_row("SELECT count(DISTINCT chunk_id) FROM chunk_vec", [], |r| {
                r.get(0)
            })?;
    let pending = chunks - represented;
    let last_indexed_at: Option<i64> =
        db.conn
            .query_row("SELECT max(indexed_at) FROM files", [], |r| r.get(0))?;
    // A full quick_check took 6.3 seconds on the current ledger. The daily
    // deep runner performs it once and writes a dated result; an HTTP health
    // request must never stall every worker to rescan the whole store.
    let (integrity, integrity_checked_at) = integrity_observation(db)?;
    // The source index covers counts; fetching max(ts) in the same aggregate
    // forces a table lookup for every event. One latest-id lookup per source
    // gives a bounded, honest last-recorded timestamp instead.
    let mut source_stmt = db.conn.prepare(
        "SELECT source,count(*) FROM events GROUP BY source ORDER BY count(*) DESC,source LIMIT 50",
    )?;
    let source_counts = source_stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let mut sources = Vec::with_capacity(source_counts.len());
    for (source, count) in source_counts {
        let last_seen_at: i64 = db.conn.query_row(
            "SELECT ts FROM events WHERE source=?1 ORDER BY id DESC LIMIT 1",
            [&source],
            |r| r.get(0),
        )?;
        sources.push(json!({"source":source,"events":count,"last_seen_at":last_seen_at}));
    }
    // Keep the configured capture channels visible even before their first event.
    // Historical rows prove observation, not that a hook is currently running.
    let mut capture_sources = Vec::new();
    for source in crate::config::get()
        .health
        .capture_sources
        .iter()
        .map(String::as_str)
    {
        let count: i64 = db.conn.query_row(
            "SELECT count(*) FROM events WHERE source=?1",
            [source],
            |r| r.get(0),
        )?;
        let last_seen_at: Option<i64> = if count > 0 {
            Some(db.conn.query_row(
                "SELECT ts FROM events WHERE source=?1 ORDER BY id DESC LIMIT 1",
                [source],
                |r| r.get(0),
            )?)
        } else {
            None
        };
        capture_sources.push(json!({
            "source": source,
            "expected": true,
            "state": if count > 0 { "observed" } else { "not_observed" },
            "events": count,
            "last_seen_at": last_seen_at
        }));
    }
    let last_successful_sync_at = if runtime_store_is_canonical(db) {
        std::fs::read(crate::config::get().state(crate::sync::SUCCESS_FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .and_then(|record| record["completed_at"].as_i64())
    } else {
        None
    };
    let oldest_event_at: Option<i64> =
        db.conn
            .query_row("SELECT min(ts) FROM events", [], |r| r.get(0))?;
    let newest_event_at: Option<i64> =
        db.conn
            .query_row("SELECT max(ts) FROM events", [], |r| r.get(0))?;
    let runtime = runtime_health(db);
    let now = std::time::SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let runtime_degraded = runtime_is_degraded(&runtime, last_successful_sync_at, now);
    let degraded = integrity != "ok" || pending > 0 || runtime_degraded;
    let status = if integrity == "failed" {
        "error"
    } else if degraded {
        "degraded"
    } else {
        "ok"
    };
    Ok(json!({
        "version": VERSION,
        "status": status,
        "components": {
            "ledger": {
                "events": events,
                "integrity": integrity,
                "integrity_checked_at": integrity_checked_at,
                "oldest_event_at": oldest_event_at,
                "newest_event_at": newest_event_at,
                "sources": sources,
                "capture_sources": capture_sources
            },
            "projection": {
                "files": files,
                "chunks": chunks,
                "last_indexed_at": last_indexed_at,
                "last_successful_sync_at": last_successful_sync_at
            },
            "vector": {
                "chunks": vectors,
                "pending": pending,
                "state": if pending > 0 { "pending" } else { "ready" }
            },
            "schema": {"version": schema},
            "runtime": runtime
        },
        "capabilities": capabilities()
    }))
}

fn runtime_is_degraded(runtime: &Value, last_successful_sync_at: Option<i64>, now: u64) -> bool {
    if runtime["state"] == "degraded" {
        return true;
    }
    if runtime["state"] != "observed" {
        return false;
    }
    let sync_stale = last_successful_sync_at
        .is_none_or(|at| at < 0 || at as u64 > now + 60 || now.saturating_sub(at as u64) > 30 * 60);
    let backup_stale = runtime["backup"]["latest_modified_at"]
        .as_u64()
        .is_none_or(|at| at > now + 60 || now.saturating_sub(at) > 48 * 3600);
    sync_stale
        || backup_stale
        || runtime["backup"]["latest_present"] == false
        || runtime["model"]["cache_present"] == false
        || runtime["units"]["state"] != "observed"
        || runtime["units"]["items"].as_array().is_none_or(|items| {
            let expected = &crate::config::get().health.units;
            items.len() != expected.len()
                || items.iter().any(|item| {
                    let id = item["id"].as_str().unwrap_or("");
                    match expected.iter().find(|(unit, _)| unit == id) {
                        Some((_, state)) if state == "active" => item["active"] != "active",
                        Some(_) => item["result"] != "success",
                        None => true,
                    }
                })
        })
}

fn integrity_observation(db: &Db) -> Result<(String, Option<u64>)> {
    let path: String = db
        .conn
        .query_row("PRAGMA database_list", [], |r| r.get(2))?;
    if !is_canonical_path(&path) {
        // Small disposable fixtures get a direct integrity observation. Large
        // alternate stores must not make a health request rescan gigabytes and
        // pin an HTTP worker; report unknown and point to the explicit full
        // check instead. In-memory stores have no filesystem metadata.
        if std::fs::metadata(&path).is_ok_and(|m| m.len() > 64 * 1024 * 1024) {
            return Ok(("unknown".into(), None));
        }
        let result: String = db
            .conn
            .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))?;
        return Ok((result, None));
    }
    let bytes = match std::fs::read(crate::config::get().state(crate::sync::INTEGRITY_FILE)) {
        Ok(bytes) => bytes,
        Err(_) => return Ok(("unknown".into(), None)),
    };
    let record: Value = match serde_json::from_slice(&bytes) {
        Ok(record) => record,
        Err(_) => return Ok(("unknown".into(), None)),
    };
    let checked_at = record["checked_at"].as_u64();
    let result = record["result"].as_str();
    if let (Some(checked_at), Some(result)) = (checked_at, result) {
        if result == "failed" {
            return Ok(("failed".into(), Some(checked_at)));
        }
        if result == "ok" {
            let now = std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            if now.saturating_sub(checked_at) <= 48 * 3600 {
                return Ok(("ok".into(), Some(checked_at)));
            }
            return Ok(("stale".into(), Some(checked_at)));
        }
    }
    Ok(("unknown".into(), checked_at))
}

/// True when `path` is the configured canonical store: only that store's runtime (runner
/// observations, unit states, permissions) is reported, so a disposable copy never borrows them.
fn is_canonical_path(path: &str) -> bool {
    !path.is_empty() && std::path::Path::new(path) == crate::config::get().db
}

fn runtime_store_is_canonical(db: &Db) -> bool {
    db.conn
        .query_row("PRAGMA database_list", [], |r| r.get::<_, String>(2))
        .is_ok_and(|path| is_canonical_path(&path))
}

fn runtime_health(db: &Db) -> Value {
    let path: String = match db.conn.query_row("PRAGMA database_list", [], |r| r.get(2)) {
        Ok(path) => path,
        Err(_) => return json!({"state":"unavailable","reason":"store path could not be read"}),
    };
    if !is_canonical_path(&path) {
        return json!({"state":"not_applicable","reason":"disposable or in-memory store"});
    }
    let config = crate::config::get();
    let store = std::fs::metadata(&path).ok();
    let directory = std::path::Path::new(&path)
        .parent()
        .and_then(|d| std::fs::metadata(d).ok());
    // Private means owned by the account running Argus and closed to group and others.
    // SAFETY: geteuid takes no arguments, cannot fail and touches no memory.
    let owner = unsafe { libc::geteuid() };
    let private = |m: &std::fs::Metadata| m.uid() == owner && m.permissions().mode() & 0o077 == 0;
    let private_store = store.as_ref().is_some_and(private);
    let private_directory = directory.as_ref().is_some_and(private);
    let backup = std::fs::metadata(crate::backup::backup_dir().join("latest.sqlite3")).ok();
    let backup_modified_at = backup
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    // A path-only observation, so health also compiles without the optional embedding engine.
    let model_cache = config.model_dir.join("onnx/model.onnx").is_file();
    json!({
        "state": if private_store && private_directory {"observed"} else {"degraded"},
        "permissions": {"store_private":private_store,"directory_private":private_directory,
            "store_mode":store.as_ref().map(|m|m.permissions().mode() & 0o777),
            "directory_mode":directory.as_ref().map(|m|m.permissions().mode() & 0o777)},
        "model":{"cache_present":model_cache,"state":if model_cache {"present_unverified"} else {"missing"}},
        "backup":{"latest_present":backup.is_some(),"latest_modified_at":backup_modified_at,
            "verification":"not_rechecked_by_health","verify_command":"argus backup verify"},
        "units":systemd_units(),
        "recovery":{"integrity":"argus check --full --preserve",
            "capture":"argus spool --drain",
            "index":"argus index --help; argus embed --help",
            "backup":"argus backup list; argus backup restore-check --help"}
    })
}

fn systemd_units() -> Value {
    let names: Vec<&str> = crate::config::get()
        .health
        .units
        .iter()
        .map(|(unit, _)| unit.as_str())
        .collect();
    if names.is_empty() {
        return json!({"state":"observed","items":[]});
    }
    let result = Command::new("systemctl")
        .args(["show", "--no-pager", "--property=Id,ActiveState,Result"])
        .args(names)
        .output();
    let Ok(output) = result else {
        return json!({"state":"unavailable","reason":"systemctl could not start"});
    };
    if !output.status.success() {
        return json!({"state":"unavailable","reason":"systemctl show failed"});
    }
    let mut units = Vec::<Value>::new();
    for block in String::from_utf8_lossy(&output.stdout).split("\n\n") {
        let mut id = None;
        let mut active = None;
        let mut result = None;
        for line in block.lines() {
            if let Some(value) = line.strip_prefix("Id=") {
                id = Some(value.to_owned());
            }
            if let Some(value) = line.strip_prefix("ActiveState=") {
                active = Some(value.to_owned());
            }
            if let Some(value) = line.strip_prefix("Result=") {
                result = Some(value.to_owned());
            }
        }
        if let Some(id) = id {
            units.push(json!({"id":id,"active":active,"result":result}));
        }
    }
    json!({"state":"observed","items":units})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Confidence, EventInput};
    #[test]
    fn filtered_pagination_is_stable() {
        let db = Db::open_memory().unwrap();
        for (kind, source) in [
            ("ai.turn", "hook:claude"),
            ("ai.tool", "hook:claude"),
            ("cmd.run", "hook:zsh"),
        ] {
            ledger::append(
                &db,
                &EventInput {
                    ts: 10,
                    kind: kind.into(),
                    source: source.into(),
                    confidence: Confidence::High,
                    payload: None,
                    link: None,
                },
            )
            .unwrap();
        }
        let q = EventQuery {
            kind: Some("ai".into()),
            limit: 1,
            ..Default::default()
        };
        let p1 = events(&db, &q).unwrap();
        let p2 = events(&db, &EventQuery { offset: 1, ..q }).unwrap();
        assert_eq!(p1.total, 2);
        assert_eq!(p1.items[0].id, 2);
        assert_eq!(p2.items[0].id, 1);
    }
    #[test]
    fn event_time_order_and_hook_actor_class_are_consistent() {
        let db = Db::open_memory().unwrap();
        for (ts, kind, source) in [
            (20, "ai.turn", "hook:codex"),
            (10, "ai.tool", "hook:codex"),
            (20, "ai.tool", "hook:codex"),
        ] {
            ledger::append(
                &db,
                &EventInput {
                    ts,
                    kind: kind.into(),
                    source: source.into(),
                    confidence: Confidence::High,
                    payload: None,
                    link: None,
                },
            )
            .unwrap();
        }
        let page = events(&db, &EventQuery::default()).unwrap();
        assert_eq!(
            page.items.iter().map(|e| e.id).collect::<Vec<_>>(),
            vec![3, 1, 2]
        );
        assert_eq!(
            page.items.iter().map(|e| e.is_ai).collect::<Vec<_>>(),
            vec![true, false, true]
        );
        assert!(!event(&db, 1).unwrap().unwrap().is_ai);
    }
    #[test]
    fn health_names_configured_capture_channels_before_observation() {
        let db = Db::open_memory().unwrap();
        let value = health(&db).unwrap();
        let rows = value["components"]["ledger"]["capture_sources"]
            .as_array()
            .unwrap();
        assert_eq!(rows.len(), 3);
        assert!(rows.iter().all(|row| row["state"] == "not_observed"));
        assert!(value["components"]["projection"]["last_successful_sync_at"].is_null());
    }
    #[test]
    fn canonical_health_degrades_on_stale_evidence_or_failed_runner() {
        let now = 1_000_000_u64;
        let mut runtime = json!({
            "state":"observed",
            "backup":{"latest_present":true,"latest_modified_at":now-60},
            "model":{"cache_present":true},
            "units":{"state":"observed","items":[
                {"id":"argus-sync.timer","active":"active","result":"success"},
                {"id":"argus-deep.timer","active":"active","result":"success"},
                {"id":"argus-sync.service","active":"inactive","result":"success"},
                {"id":"argus-deep.service","active":"inactive","result":"success"},
                {"id":"argus-http.service","active":"active","result":"success"}
            ]}
        });
        assert!(!runtime_is_degraded(&runtime, Some((now - 60) as i64), now));
        assert!(runtime_is_degraded(&runtime, None, now));
        assert!(runtime_is_degraded(
            &runtime,
            Some((now - 1801) as i64),
            now
        ));
        runtime["backup"]["latest_modified_at"] = json!(now - 49 * 3600);
        assert!(runtime_is_degraded(&runtime, Some(now as i64), now));
        runtime["backup"]["latest_modified_at"] = json!(now);
        runtime["units"]["items"][2]["result"] = json!("exit-code");
        assert!(runtime_is_degraded(&runtime, Some(now as i64), now));
    }
    #[test]
    fn bounds_and_empty() {
        let db = Db::open_memory().unwrap();
        assert!(events(&db, &EventQuery::default())
            .unwrap()
            .items
            .is_empty());
        assert!(events(
            &db,
            &EventQuery {
                limit: 101,
                ..Default::default()
            }
        )
        .is_err());
        assert!(events(
            &db,
            &EventQuery {
                since: Some(5),
                until: Some(4),
                ..Default::default()
            }
        )
        .is_err());
    }
    #[test]
    fn event_query_extended_filters_are_bound_and_stably_paged() {
        let db = Db::open_memory().unwrap();
        for (ts, kind, payload) in [
            (10, "ai.turn", r#"{"deep":2,"message":"alpha_%"}"#),
            (20, "cmd.run", r#"{"deep":3,"message":"beta"}"#),
            (20, "ai.tool", r#"{"deep":2,"message":"ALPHA_%"}"#),
        ] {
            db.conn.execute(
                "INSERT INTO events(ts,kind,source,confidence,payload) VALUES (?1,?2,'test','high',?3)",
                rusqlite::params![ts, kind, payload],
            ).unwrap();
        }
        let q = EventQuery {
            kinds: Some(vec!["ai".into(), "cmd.run".into()]),
            payload_deep: Some(2),
            text: Some("alpha_%".into()),
            limit: 1,
            ..Default::default()
        };
        let first = events(&db, &q).unwrap();
        assert_eq!(first.total, 2);
        assert_eq!(first.items[0].ts, 20);
        let second = events(
            &db,
            &EventQuery {
                offset: 1,
                ..q.clone()
            },
        )
        .unwrap();
        assert_eq!(second.items[0].ts, 10);
        assert!(events(
            &db,
            &EventQuery {
                kind: Some("ai".into()),
                ..q.clone()
            }
        )
        .is_err());
        assert!(events(
            &db,
            &EventQuery {
                kinds: Some(vec!["".into()]),
                ..q.clone()
            }
        )
        .is_err());
        assert!(events(
            &db,
            &EventQuery {
                kinds: Some(vec!["ai,cmd".into()]),
                ..q.clone()
            }
        )
        .is_err());
        assert!(events(
            &db,
            &EventQuery {
                text: Some("\n".into()),
                ..q
            }
        )
        .is_err());
    }
}
