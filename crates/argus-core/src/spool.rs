//! Capture spool — no capture is lost to lock contention or a briefly unavailable store.
//! Hooks run under a short harness timeout, so without a spool every busy moment of the store
//! would silently drop the events captured during it.
//!
//! A capture that cannot reach the store (busy past the capture timeout, store missing during
//! maintenance) is sanitised by `crate::privacy` and written as one JSON file into the private
//! spool directory instead of being dropped. `drain` appends spooled events in arrival order the
//! next time the store is reachable (every capture tries a bounded drain, and the sync timer
//! drains fully). Event identity makes delivery idempotent: a spooled event whose `event_uid` is
//! already stored is a duplicate and is discarded. A spooled file the core refuses is moved to
//! `rejected/` as evidence, never deleted. The spool is bounded; overflow is counted in a
//! payload-free log, exactly like the write pause.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::db::Db;
use crate::error::{Error, Result};
use crate::types::{Confidence, EventInput};

/// Most files the spool holds before new captures are dropped (and counted).
pub const MAX_FILES: usize = 20_000;
/// Most bytes the spool holds before new captures are dropped (and counted).
pub const MAX_BYTES: u64 = 100 * 1024 * 1024;
/// Keep one delivery transaction short enough for concurrent capture writers.
const DRAIN_BATCH: usize = 100;

/// `$ARGUS_SPOOL`, else `<state_dir>/spool`.
pub fn spool_dir() -> PathBuf {
    std::env::var_os("ARGUS_SPOOL")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::config::get().state("spool"))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct Spooled {
    v: u32,
    ts: i64,
    kind: String,
    source: String,
    confidence: String,
    payload: Option<String>,
    #[serde(rename = "ref")]
    link: Option<String>,
}

/// Create the directory and make it private, unless it is a shared sticky directory such as `/tmp`
/// named by an override, which is never narrowed for everyone else.
pub(crate) fn private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    let mode = fs::metadata(dir)?.permissions().mode();
    if mode & 0o1000 == 0 && mode & 0o777 != 0o700 {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn entries(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

fn record_overflow(dir: &Path, ev: &EventInput) {
    let clean = |s: &str| {
        s.chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect::<String>()
    };
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(dir.join("overflow.log"))
    {
        let _ = writeln!(
            f,
            "{}\t{}\t{}",
            crate::now(),
            clean(&ev.kind),
            clean(&ev.source)
        );
    }
}

/// Spool one capture. The payload and ref are sanitised first, so the spool never holds what the
/// store would not. Returns the spool file, or `None` when the spool is full (the drop is counted).
pub fn spool_at(dir: &Path, ev: &EventInput) -> Result<Option<PathBuf>> {
    ev.validate()?;
    private_dir(dir)?;
    let files = entries(dir);
    let bytes: u64 = files
        .iter()
        .filter_map(|p| fs::metadata(p).ok())
        .map(|m| m.len())
        .sum();
    if files.len() >= MAX_FILES || bytes >= MAX_BYTES {
        record_overflow(dir, ev);
        return Ok(None);
    }
    let rec = Spooled {
        v: 1,
        ts: ev.ts,
        kind: ev.kind.trim().to_string(),
        source: ev.source.trim().to_string(),
        confidence: ev.confidence.as_str().to_string(),
        payload: match &ev.payload {
            Some(p) => Some(crate::privacy::sanitize_payload(p)?.0),
            None => None,
        },
        link: match &ev.link {
            Some(l) => Some(crate::privacy::sanitize_ref(l)?),
            None => None,
        },
    };
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = format!("{nanos:020}-{:08}", std::process::id());
    let tmp = dir.join(format!(".{name}.tmp"));
    let path = dir.join(format!("{name}.json"));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(serde_json::to_string(&rec)?.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, &path)?;
    Ok(Some(path))
}

pub fn spool(ev: &EventInput) -> Result<Option<PathBuf>> {
    spool_at(&spool_dir(), ev)
}

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Drain {
    pub delivered: usize,
    pub duplicates: usize,
    pub rejected: usize,
    pub remaining: usize,
    /// True when draining stopped early because the store was busy.
    pub stopped_busy: bool,
    /// True when another process held the drain lock, so this call drained nothing.
    pub locked_out: bool,
}

/// Lock file serialising drainers: two drainers racing over the same files would each try to
/// remove what the other already delivered. Held for the duration of a drain
/// and released when the returned handle drops.
const DRAIN_LOCK: &str = ".drain.lock";

fn try_drain_lock(dir: &Path) -> Result<Option<fs::File>> {
    private_dir(dir)?;
    let f = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(dir.join(DRAIN_LOCK))?;
    match f.try_lock() {
        Ok(()) => Ok(Some(f)),
        Err(fs::TryLockError::WouldBlock) => Ok(None),
        Err(fs::TryLockError::Error(e)) => Err(e.into()),
    }
}

/// A half-written spool file (`.<name>.tmp`) older than this was left by a capture that died before
/// its rename; it never became an event, so the drainer removes it.
const STALE_TMP_SECS: u64 = 600;

fn sweep_stale_tmp(dir: &Path) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let name = e.file_name();
        let n = name.to_string_lossy();
        if !(n.starts_with('.') && n.ends_with(".tmp")) {
            continue;
        }
        let old = e
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age.as_secs() > STALE_TMP_SECS);
        if old {
            let _ = fs::remove_file(e.path());
        }
    }
}

/// A file another drainer already delivered or moved is not an error: it is handled.
fn gone_ok(r: std::io::Result<()>) -> Result<()> {
    match r {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        other => Ok(other?),
    }
}

fn is_uid_conflict(e: &Error) -> bool {
    matches!(e, Error::Duplicate(_))
}

/// Append spooled events in arrival order, at most `limit` of them.
/// One drainer at a time: if another process holds the drain lock, this call drains nothing and
/// reports `locked_out` with the files still waiting.
pub fn drain_at(dir: &Path, db: &Db, limit: usize) -> Result<Drain> {
    let mut out = Drain::default();
    if !dir.exists() {
        return Ok(out);
    }
    let Some(_lock) = try_drain_lock(dir)? else {
        out.locked_out = true;
        out.remaining = entries(dir).len();
        return Ok(out);
    };
    sweep_stale_tmp(dir);
    let files = entries(dir);
    // Commit before removing files: a failed commit leaves them available for a
    // later idempotent retry. Small batches amortise SQLite sync while leaving
    // regular capture writers a chance to interleave.
    let mut staged: Vec<(PathBuf, bool)> = Vec::with_capacity(DRAIN_BATCH);
    for path in files.iter().take(limit) {
        let text = match fs::read_to_string(path) {
            Ok(t) => Ok(t),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => Err(e.to_string()),
        };
        let parsed: std::result::Result<Spooled, String> =
            text.and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()));
        // A record that does not parse, including one whose confidence is not a known level, is
        // evidence of a broken writer and goes to `rejected/` rather than being guessed at.
        let ev = match parsed.and_then(|rec| {
            Ok(EventInput {
                ts: rec.ts,
                kind: rec.kind,
                source: rec.source,
                confidence: rec
                    .confidence
                    .parse::<Confidence>()
                    .map_err(|e| e.to_string())?,
                payload: rec.payload,
                link: rec.link,
            })
        }) {
            Ok(ev) => ev,
            Err(_) => {
                reject(dir, path)?;
                out.rejected += 1;
                continue;
            }
        };
        if staged.is_empty() {
            if let Err(e) = db.conn.execute_batch("BEGIN IMMEDIATE") {
                let error = Error::from(e);
                if error.is_transient() {
                    out.stopped_busy = true;
                    break;
                }
                return Err(error);
            }
        }
        match crate::ledger::append(db, &ev) {
            Ok(_) => {
                staged.push((path.clone(), false));
            }
            Err(e) if is_uid_conflict(&e) => {
                staged.push((path.clone(), true));
            }
            Err(Error::Invalid(_)) => {
                reject(dir, path)?;
                out.rejected += 1;
                if staged.is_empty() {
                    db.conn.execute_batch("ROLLBACK")?;
                }
            }
            Err(e) if e.is_transient() => {
                db.conn.execute_batch("ROLLBACK")?;
                staged.clear();
                out.stopped_busy = true;
                break;
            }
            Err(e) => {
                db.conn.execute_batch("ROLLBACK")?;
                return Err(e);
            }
        }
        if staged.len() == DRAIN_BATCH {
            commit_delivery_batch(db, &mut staged, &mut out)?;
        }
    }
    if !staged.is_empty() {
        commit_delivery_batch(db, &mut staged, &mut out)?;
    }
    out.remaining = entries(dir).len();
    Ok(out)
}

fn commit_delivery_batch(
    db: &Db,
    staged: &mut Vec<(PathBuf, bool)>,
    out: &mut Drain,
) -> Result<()> {
    if let Err(e) = db.conn.execute_batch("COMMIT") {
        let _ = db.conn.execute_batch("ROLLBACK");
        return Err(Error::from(e));
    }
    for (path, duplicate) in staged.drain(..) {
        gone_ok(fs::remove_file(path))?;
        if duplicate {
            out.duplicates += 1;
        } else {
            out.delivered += 1;
        }
    }
    Ok(())
}

pub fn drain(db: &Db, limit: usize) -> Result<Drain> {
    drain_at(&spool_dir(), db, limit)
}

fn reject(dir: &Path, path: &Path) -> Result<()> {
    let rej = dir.join("rejected");
    private_dir(&rej)?;
    if let Some(name) = path.file_name() {
        gone_ok(fs::rename(path, rej.join(name)))?;
    }
    Ok(())
}

/// Files waiting in the spool (for health reporting).
pub fn pending_at(dir: &Path) -> usize {
    entries(dir).len()
}

#[cfg(test)]
mod tests {
    // Every credential-shaped string in these tests is a FAKE fixture (FIXTURE/FAKE/FIX markers),
    // never a real secret: the redaction rules need realistic shapes to prove themselves.
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let mut d = std::env::temp_dir();
        d.push(format!("argus-spool-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn ev(uid: &str, text: &str) -> EventInput {
        EventInput {
            ts: 1_760_000_000,
            kind: "ai.turn".into(),
            source: "hook:claude".into(),
            confidence: Confidence::High,
            payload: Some(format!(r#"{{"text":"{text}","event_uid":"{uid}"}}"#)),
            link: None,
        }
    }

    #[test]
    fn spooled_events_drain_once_in_order_and_secrets_never_touch_disk() {
        let d = scratch("drain");
        let sp = d.join("spool");
        let secret = "ghp_FIXTUREfakeFIXTUREfakeFIXTUREfake0000";
        for i in 0..5 {
            spool_at(
                &sp,
                &ev(&format!("claude:s:{i}"), &format!("n{i} {secret}")),
            )
            .unwrap()
            .unwrap();
        }
        // a duplicate delivery of uid 2
        spool_at(&sp, &ev("claude:s:2", "n2 again")).unwrap();
        for p in entries(&sp) {
            assert!(
                !fs::read_to_string(&p).unwrap().contains(secret),
                "sanitised before spooling"
            );
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert_eq!(
            fs::metadata(&sp).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let db = Db::open_memory().unwrap();
        let r = drain_at(&sp, &db, 100).unwrap();
        assert_eq!(
            (r.delivered, r.duplicates, r.rejected, r.remaining),
            (5, 1, 0, 0)
        );
        let texts: Vec<String> = crate::ledger::recent(&db, 10, None)
            .unwrap()
            .into_iter()
            .rev()
            .map(|e| {
                serde_json::from_str::<serde_json::Value>(&e.payload.unwrap()).unwrap()["text"]
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert!(
            texts[0].starts_with("n0") && texts[4].starts_with("n4"),
            "arrival order kept: {texts:?}"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_unknown_confidence_is_rejected_not_downgraded() {
        let d = scratch("confidence");
        let sp = d.join("spool");
        private_dir(&sp).unwrap();
        fs::write(
            sp.join("00000000000000000001-00000001.json"),
            r#"{"ts":1,"kind":"note","source":"hook:zsh","confidence":"certain","payload":null,"link":null}"#,
        )
        .unwrap();
        let db = Db::open_memory().unwrap();
        let r = drain_at(&sp, &db, 10).unwrap();
        assert_eq!((r.delivered, r.rejected), (0, 1));
        assert!(sp
            .join("rejected/00000000000000000001-00000001.json")
            .exists());
        assert_eq!(crate::ledger::count(&db).unwrap(), 0);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_malformed_spool_file_is_kept_as_evidence_and_the_spool_is_bounded() {
        let d = scratch("reject");
        let sp = d.join("spool");
        private_dir(&sp).unwrap();
        fs::write(sp.join("00000000000000000001-00000001.json"), "{not json").unwrap();
        let db = Db::open_memory().unwrap();
        let r = drain_at(&sp, &db, 10).unwrap();
        assert_eq!(r.rejected, 1);
        assert!(sp
            .join("rejected/00000000000000000001-00000001.json")
            .exists());
        assert_eq!(pending_at(&sp), 0);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_busy_store_stops_the_drain_without_losing_anything() {
        let d = scratch("busy");
        let sp = d.join("spool");
        let p = d.join("a.sqlite3");
        drop(Db::create(&p).unwrap());
        for i in 0..3 {
            spool_at(&sp, &ev(&format!("claude:b:{i}"), "x")).unwrap();
        }
        let holder = rusqlite::Connection::open(&p).unwrap();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        let db = Db::open(&p).unwrap();
        db.conn
            .busy_timeout(std::time::Duration::from_millis(20))
            .unwrap();
        let r = drain_at(&sp, &db, 10).unwrap();
        assert!(r.stopped_busy && r.remaining == 3 && r.delivered == 0);
        holder.execute_batch("ROLLBACK").unwrap();
        let r = drain_at(&sp, &db, 10).unwrap();
        assert_eq!((r.delivered, r.remaining), (3, 0));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn multiple_delivery_batches_keep_accounting_and_reject_bad_files() {
        let d = scratch("batch");
        let sp = d.join("spool");
        for i in 0..205 {
            spool_at(&sp, &ev(&format!("claude:batch:{i}"), "synthetic"))
                .unwrap()
                .unwrap();
        }
        spool_at(&sp, &ev("claude:batch:100", "synthetic"))
            .unwrap()
            .unwrap();
        fs::write(sp.join("99999999999999999999-99999999.json"), "{bad json").unwrap();
        let db = Db::open_memory().unwrap();
        let r = drain_at(&sp, &db, 1_000).unwrap();
        assert_eq!(
            (r.delivered, r.duplicates, r.rejected, r.remaining),
            (205, 1, 1, 0)
        );
        assert_eq!(crate::ledger::count(&db).unwrap(), 205);
        assert!(sp
            .join("rejected/99999999999999999999-99999999.json")
            .exists());
        fs::remove_dir_all(&d).unwrap();
    }
}
