//! The activity ledger — append-only writes and reads over the `events` table.
//! Append is a single atomic INSERT; `source` + `confidence` are mandatory.

use rusqlite::Row;

use crate::db::Db;
use crate::error::Result;
use crate::types::{Event, EventInput};

const COLS: &str = "id, ts, kind, source, confidence, payload, ref";

fn map_event(row: &Row) -> rusqlite::Result<Event> {
    Ok(Event {
        id: row.get(0)?,
        ts: row.get(1)?,
        kind: row.get(2)?,
        source: row.get(3)?,
        confidence: row.get(4)?,
        payload: row.get(5)?,
        link: row.get(6)?,
    })
}

/// Validate, redact and append one event. Returns the new row id.
/// Privacy before persistence: the payload and ref pass `privacy` first, so no ingest
/// path can store a representative secret shape or an unbounded field.
pub fn append(db: &Db, ev: &EventInput) -> Result<i64> {
    ev.validate()?;
    let payload = match &ev.payload {
        Some(p) => Some(crate::privacy::sanitize_payload(p)?.0),
        None => None,
    };
    let link = match &ev.link {
        Some(l) => Some(crate::privacy::sanitize_ref(l)?),
        None => None,
    };
    db.conn.execute(
        "INSERT INTO events (ts, kind, source, confidence, payload, ref) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            ev.ts,
            ev.kind.trim(),
            ev.source.trim(),
            ev.confidence.as_str(),
            payload,
            link,
        ],
    )?;
    Ok(db.conn.last_insert_rowid())
}

/// Most-recent events, newest first. `kind` matches exactly or as a `kind.*` parent.
pub fn recent(db: &Db, limit: i64, kind: Option<&str>) -> Result<Vec<Event>> {
    let rows = match kind {
        Some(k) => {
            let like = format!("{k}.%");
            let mut stmt = db.conn.prepare(&format!(
                "SELECT {COLS} FROM events WHERE kind = ?1 OR kind LIKE ?2 \
                 ORDER BY id DESC LIMIT ?3"
            ))?;
            let out = stmt
                .query_map(rusqlite::params![k, like, limit], map_event)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            out
        }
        None => {
            let mut stmt = db.conn.prepare(&format!(
                "SELECT {COLS} FROM events ORDER BY id DESC LIMIT ?1"
            ))?;
            let out = stmt
                .query_map(rusqlite::params![limit], map_event)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            out
        }
    };
    Ok(rows)
}

pub fn get(db: &Db, id: i64) -> Result<Option<Event>> {
    let mut stmt = db
        .conn
        .prepare(&format!("SELECT {COLS} FROM events WHERE id = ?1"))?;
    let mut it = stmt.query_map([id], map_event)?;
    match it.next() {
        Some(r) => Ok(Some(r?)),
        None => Ok(None),
    }
}

/// Delete one event, returning the removed row (for the audit trail) or None.
/// This is a canonical/risky write — callers must apply the guard first.
pub fn delete(db: &Db, id: i64) -> Result<Option<Event>> {
    let existing = get(db, id)?;
    if existing.is_some() {
        db.conn.execute("DELETE FROM events WHERE id = ?1", [id])?;
    }
    Ok(existing)
}

pub fn count(db: &Db) -> Result<i64> {
    Ok(db
        .conn
        .query_row("SELECT count(*) FROM events", [], |r| r.get(0))?)
}

pub fn file_count(db: &Db) -> Result<i64> {
    Ok(db
        .conn
        .query_row("SELECT count(*) FROM files", [], |r| r.get(0))?)
}

pub fn counts_by_kind(db: &Db) -> Result<Vec<(String, i64)>> {
    let mut stmt = db
        .conn
        .prepare("SELECT kind, count(*) FROM events GROUP BY kind ORDER BY count(*) DESC, kind")?;
    let rows = stmt
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}
