//! Store maintenance and failure handling: explicit WAL checkpoint, integrity
//! check with evidence preservation, and the storage facts health reporting needs.
//!
//! Failure policy: nothing here repairs, rewrites or deletes a store. A failing store is preserved
//! as evidence — `check --preserve` takes an online backup, which `crate::backup` renames
//! `.failed` when an invariant fails — and recovery is a human restore of a verified backup
//! (README, "Ledger invariants and recovery"). Interrupted migrations roll back by
//! construction (`crate::migrate`, one transaction); a store newer than the binary is refused on
//! open (`crate::db`).

use serde::Serialize;

use crate::db::Db;
use crate::error::Result;

/// `PRAGMA wal_checkpoint` modes the CLI exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointMode {
    /// Copy what can be copied without waiting; never blocks writers.
    Passive,
    /// Wait for readers, copy everything, then truncate the WAL file to zero bytes.
    Truncate,
}

#[derive(Debug, Clone, Serialize)]
pub struct Checkpoint {
    pub mode: &'static str,
    /// True when a reader or writer prevented a complete checkpoint.
    pub busy: bool,
    pub wal_frames: i64,
    pub checkpointed_frames: i64,
}

pub fn checkpoint(db: &Db, mode: CheckpointMode) -> Result<Checkpoint> {
    let (name, sql) = match mode {
        CheckpointMode::Passive => ("passive", "PRAGMA wal_checkpoint(PASSIVE)"),
        CheckpointMode::Truncate => ("truncate", "PRAGMA wal_checkpoint(TRUNCATE)"),
    };
    let (busy, log, done): (i64, i64, i64) = db
        .conn
        .query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(Checkpoint {
        mode: name,
        busy: busy != 0,
        wal_frames: log,
        checkpointed_frames: done,
    })
}

/// The result of an integrity check.
#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub path: String,
    pub check: &'static str,
    pub result: Vec<String>,
    pub foreign_key_violations: i64,
    pub invalid_json_payloads: i64,
    pub schema_version: i64,
    pub journal_mode: String,
    pub page_size: i64,
    pub page_count: i64,
    pub freelist_count: i64,
    pub store_bytes: Option<u64>,
    pub wal_bytes: Option<u64>,
    pub ok: bool,
    /// Plain-language findings, each naming its recovery step.
    pub findings: Vec<String>,
}

fn one(db: &Db, sql: &str) -> Result<i64> {
    Ok(db.conn.query_row(sql, [], |r| r.get(0))?)
}

/// Read-only integrity check. `full` runs `integrity_check` instead of `quick_check`.
pub fn check(db: &Db, path: &std::path::Path, full: bool) -> Result<Check> {
    let name = if full {
        "integrity_check"
    } else {
        "quick_check"
    };
    let mut stmt = db.conn.prepare(&format!("PRAGMA {name}"))?;
    let result: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .take(20)
        .collect::<rusqlite::Result<_>>()?;
    let mut fk = db.conn.prepare("PRAGMA foreign_key_check")?;
    let foreign_key_violations = fk.query_map([], |_| Ok(()))?.count() as i64;
    let invalid_json_payloads = one(
        db,
        "SELECT count(*) FROM events WHERE payload IS NOT NULL AND NOT json_valid(payload)",
    )?;
    let journal_mode: String = db.conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let mut findings = Vec::new();
    if result != ["ok"] {
        findings.push(format!(
            "{name} reported {} problem line(s): stop writers, preserve the store with `argus check --preserve`, \
             then restore a verified backup",
            result.len()
        ));
    }
    if foreign_key_violations > 0 {
        findings.push(format!(
            "{foreign_key_violations} foreign-key violation(s) in the projection: a writer ran without \
             foreign_keys=ON; `argus reconcile --full` rebuilds the affected rows"
        ));
    }
    if invalid_json_payloads > 0 {
        findings.push(format!(
            "{invalid_json_payloads} event payload(s) are not valid JSON: preserve and investigate \
             the writer"
        ));
    }
    let schema_version = crate::migrate::current_version(&db.conn)?;
    if schema_version < crate::migrate::latest() {
        findings.push(format!(
            "schema version {schema_version} is behind this binary's {}: run `argus migrate`",
            crate::migrate::latest()
        ));
    }
    Ok(Check {
        path: path.display().to_string(),
        check: name,
        ok: findings.is_empty(),
        result,
        foreign_key_violations,
        invalid_json_payloads,
        schema_version,
        journal_mode,
        page_size: one(db, "PRAGMA page_size")?,
        page_count: one(db, "PRAGMA page_count")?,
        freelist_count: one(db, "PRAGMA freelist_count")?,
        store_bytes: std::fs::metadata(path).ok().map(|m| m.len()),
        wal_bytes: std::fs::metadata(std::path::PathBuf::from(wal))
            .ok()
            .map(|m| m.len()),
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ledger, Confidence, Error, EventInput};
    use std::path::PathBuf;

    fn scratch(tag: &str) -> PathBuf {
        let mut d = std::env::temp_dir();
        d.push(format!("argus-maintain-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn ev(n: i64) -> EventInput {
        EventInput {
            ts: n,
            kind: "note".into(),
            source: "human:test".into(),
            confidence: Confidence::Low,
            payload: Some(format!(r#"{{"n":{n},"pad":"{}"}}"#, "x".repeat(2000))),
            link: None,
        }
    }

    #[test]
    fn checkpoint_truncates_and_check_passes_on_a_healthy_store() {
        let d = scratch("ckpt");
        let p = d.join("a.sqlite3");
        let db = Db::create(&p).unwrap();
        for i in 0..50 {
            ledger::append(&db, &ev(i)).unwrap();
        }
        let c = checkpoint(&db, CheckpointMode::Truncate).unwrap();
        assert!(!c.busy);
        assert_eq!(std::fs::metadata(d.join("a.sqlite3-wal")).unwrap().len(), 0);
        let r = check(&db, &p, true).unwrap();
        assert!(r.ok, "{:?}", r.findings);
        assert_eq!(r.journal_mode, "wal");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn busy_disk_full_and_read_only_are_classified_and_write_nothing() {
        let d = scratch("errors");
        let p = d.join("a.sqlite3");
        let db = Db::create(&p).unwrap();
        ledger::append(&db, &ev(1)).unwrap();
        // busy: another connection holds the write lock past a short timeout
        let holder = rusqlite::Connection::open(&p).unwrap();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        let w = Db::open(&p).unwrap();
        w.conn
            .busy_timeout(std::time::Duration::from_millis(50))
            .unwrap();
        let e = ledger::append(&w, &ev(2)).unwrap_err();
        assert!(matches!(e, Error::Busy(_)) && e.exit_code() == 75, "{e}");
        holder.execute_batch("ROLLBACK").unwrap();
        // disk full: cap the database size, then grow it
        let full = Db::open(&p).unwrap();
        let pages: i64 = full
            .conn
            .query_row("PRAGMA page_count", [], |r| r.get(0))
            .unwrap();
        full.conn
            .query_row(&format!("PRAGMA max_page_count = {pages}"), [], |_| Ok(()))
            .unwrap();
        let mut last = None;
        for i in 10..200 {
            if let Err(e) = ledger::append(&full, &ev(i)) {
                last = Some(e);
                break;
            }
        }
        let e = last.expect("the capped store must fill");
        assert!(matches!(e, Error::Storage(_)) && e.exit_code() == 74, "{e}");
        // read-only: a read-only handle refuses a write as a storage error, not a crash
        let ro = Db::open_readonly(&p).unwrap();
        let e = ledger::append(&ro, &ev(3)).unwrap_err();
        assert!(matches!(e, Error::Storage(_)), "{e}");
        // nothing partial: every stored row is a complete event and the store is intact
        let ok = Db::open(&p).unwrap();
        let r = check(&ok, &p, true).unwrap();
        assert!(r.ok, "{:?}", r.findings);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_corrupt_store_is_reported_and_preserved_as_failed_evidence() {
        use std::io::{Seek, SeekFrom, Write};
        let d = scratch("corrupt");
        let p = d.join("a.sqlite3");
        {
            let db = Db::create(&p).unwrap();
            for i in 0..300 {
                ledger::append(&db, &ev(i)).unwrap();
            }
            checkpoint(&db, CheckpointMode::Truncate).unwrap();
        }
        // overwrite the middle of the file with garbage (the header and schema pages survive)
        let len = std::fs::metadata(&p).unwrap().len();
        let mut f = std::fs::OpenOptions::new().write(true).open(&p).unwrap();
        f.seek(SeekFrom::Start(len / 2)).unwrap();
        f.write_all(&vec![0xA5u8; 8192]).unwrap();
        drop(f);
        let outcome = Db::open(&p).and_then(|db| check(&db, &p, true));
        match outcome {
            Ok(r) => assert!(!r.ok && !r.findings.is_empty(), "{r:?}"),
            Err(e) => assert!(matches!(e, Error::Corrupt(_)), "{e}"),
        }
        // preservation: a backup of a failing store is kept, renamed .failed, with a manifest saying
        // why, and is never offered as good
        let m =
            crate::backup::backup(&p, &d.join("bk")).expect("a failing store is still preserved");
        assert!(
            !m.ok && m.backup.ends_with(".failed") && !m.failures.is_empty(),
            "{m:?}"
        );
        assert!(std::path::Path::new(&m.backup).exists());
        let mut mp = std::path::PathBuf::from(&m.backup).into_os_string();
        mp.push(".manifest.json");
        assert!(std::path::PathBuf::from(mp).exists());
        assert_eq!(
            std::fs::read_dir(d.join("bk")).unwrap().count(),
            2,
            "no unlabelled copy is left"
        );
        assert!(p.exists(), "the failing store itself is never removed");
        std::fs::remove_dir_all(&d).unwrap();
    }
}
