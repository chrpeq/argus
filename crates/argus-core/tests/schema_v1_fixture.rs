//! The schema-version-1 migration fixture (`test/fixture/schema-v1.sql`) loads, matches the
//! documented v1 shape, and survives `Db::open` byte-for-byte. Every later migration test starts
//! from this file.

use std::path::PathBuf;

use argus_core::{index, retrieval, Db};
use rusqlite::Connection;

const FIXTURE: &str = include_str!("../../../test/fixture/schema-v1.sql");

type Row = (
    i64,
    i64,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
);

/// Removes a fixture database and its WAL companions when the test ends, pass or fail.
struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.0.display()));
        }
    }
}

fn build(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "argus-v1-fixture-{tag}-{}.sqlite3",
        std::process::id()
    ));
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", p.display()));
    }
    let c = Connection::open(&p).unwrap();
    c.execute_batch(FIXTURE).unwrap();
    p
}

fn events(c: &Connection) -> Vec<Row> {
    let mut s = c
        .prepare("SELECT id, ts, kind, source, confidence, payload, ref FROM events ORDER BY id")
        .unwrap();
    let rows = s
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        })
        .unwrap()
        .collect::<rusqlite::Result<Vec<Row>>>()
        .unwrap();
    rows
}

fn schema_sql(c: &Connection) -> Vec<(String, String)> {
    let mut s = c
        .prepare("SELECT name, coalesce(sql,'') FROM sqlite_master ORDER BY name")
        .unwrap();
    let rows = s
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    rows
}

#[test]
fn fixture_has_the_documented_v1_shape() {
    let p = build("shape");
    let _cleanup = Cleanup(p.clone());
    let c = Connection::open(&p).unwrap();
    let one = |q: &str| c.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap();
    assert_eq!(one("SELECT count(*) FROM events"), 30);
    assert_eq!(one("SELECT count(DISTINCT kind) FROM events"), 13);
    assert_eq!(one("SELECT count(DISTINCT source) FROM events"), 8);
    assert_eq!(one("SELECT count(*) FROM events WHERE payload IS NULL"), 1);
    assert_eq!(
        one("SELECT count(*) FROM events WHERE payload IS NOT NULL AND NOT json_valid(payload)"),
        0
    );
    assert!(one("SELECT max(length(payload)) FROM events") > 10_000);
    // one backdated row: ts earlier than the row before it, so ts order is not id order
    assert_eq!(
        one("SELECT count(*) FROM events a JOIN events b ON b.id = a.id - 1 WHERE a.ts < b.ts"),
        1
    );
    // one duplicate delivery: two rows identical in every column but id
    assert_eq!(
        one("SELECT count(*) FROM events a JOIN events b ON b.id > a.id AND a.ts = b.ts AND a.kind = b.kind \
             AND a.source = b.source AND a.payload = b.payload"),
        1
    );
    assert_eq!(one("SELECT count(*) FROM files"), 8);
    assert_eq!(one("SELECT count(*) FROM files_fts"), 6);
    assert_eq!(one("SELECT count(*) FROM file_vec"), 5);
    assert_eq!(
        one("SELECT length(embedding) FROM file_vec WHERE file_id = 1"),
        384 * 4
    );
    let version: String = c
        .query_row(
            "SELECT value FROM meta WHERE key='schema_version'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(version, "1");
    assert_eq!(one("PRAGMA user_version"), 0);
}

#[test]
fn opening_with_the_current_core_changes_nothing() {
    let p = build("open");
    let _cleanup = Cleanup(p.clone());
    let (before_schema, before_events) = {
        let c = Connection::open(&p).unwrap();
        (schema_sql(&c), events(&c))
    };
    let db = Db::open(&p).unwrap();
    assert_eq!(
        schema_sql(&db.conn),
        before_schema,
        "bootstrap must not alter a v1 store"
    );
    assert_eq!(
        events(&db.conn),
        before_events,
        "every v1 event row must be unchanged"
    );
    let hits = retrieval::search(&db, "checklist", 10).unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].path, "/fixture/docs/std/task.md");
    let dupes = index::duplicates(&db).unwrap();
    assert_eq!(dupes.len(), 1);
    assert_eq!(dupes[0].1.len(), 2);
}

#[test]
fn projection_rows_cascade_and_events_do_not() {
    let p = build("cascade");
    let _cleanup = Cleanup(p.clone());
    let db = Db::open(&p).unwrap();
    let before = events(&db.conn);
    db.conn
        .execute("DELETE FROM files WHERE id = 1", [])
        .unwrap();
    let vec_left: i64 = db
        .conn
        .query_row("SELECT count(*) FROM file_vec WHERE file_id = 1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(
        vec_left, 0,
        "file_vec follows files through ON DELETE CASCADE"
    );
    assert_eq!(
        events(&db.conn),
        before,
        "projection changes never touch the ledger"
    );
}
