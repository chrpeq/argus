//! The scheduled runner behind `argus sync` (every 15 minutes) and `argus sync --deep` (daily).
//!
//! One pass keeps the projection current without ever touching the ledger's history: deliver
//! spooled captures, index the configured corpus roots, re-redact stored bodies when the privacy
//! rules changed, embed new chunks, and refresh the ANN sidecar. The deep pass also prunes rows a
//! corpus rule no longer admits, re-hashes every row against disk, checkpoints the write-ahead
//! log and runs a full integrity check whose dated result `health` reads, so a health request
//! never rescans the store itself.
//!
//! Every line written to `<log_dir>/sync.log` holds counts and states only, never a path, query
//! or payload. A run that completes writes `<state_dir>/sync-success.json`; both observation
//! files are replaced atomically, so a reader never sees half a record and a killed run keeps the
//! previous observation.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::json;

use crate::db::Db;
use crate::error::{Error, Result};
use crate::index::{IndexReport, PruneReport};
use crate::types::{Confidence, EventInput};

/// Completion record of the last successful run, read by `health`.
pub const SUCCESS_FILE: &str = "sync-success.json";
/// Dated result of the last deep integrity check, read by `health`.
pub const INTEGRITY_FILE: &str = "integrity-status.json";
/// Lock shared by every runner on one state directory.
pub const LOCK_FILE: &str = "sync.lock";
/// How long a shallow run waits for another runner before giving up (it runs again soon).
pub const SHALLOW_WAIT: Duration = Duration::from_secs(120);
/// How long the daily deep run waits for a shallow run to finish rather than skipping a day.
pub const DEEP_WAIT: Duration = Duration::from_secs(1800);

/// Exit status of a run whose integrity check failed (EX_DATAERR).
pub const EXIT_INTEGRITY: i32 = 65;
/// Exit status of a run that stopped at an index bound or refused a root (EX_TEMPFAIL).
pub const EXIT_PARTIAL: i32 = 75;

/// What one run did.
#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub mode: &'static str,
    pub roots: usize,
    pub drained: crate::spool::Drain,
    pub index: Option<IndexReport>,
    pub prune: Option<PruneReport>,
    pub redacted: usize,
    /// Chunks embedded this run, or `None` when the model is not installed.
    pub embedded: Option<usize>,
    /// `current`, `built`, `uninitialized`, `disabled` or `failed`.
    pub ann: &'static str,
    pub reconciled: Option<crate::reconcile::Report>,
    /// `ok` or `failed` on a deep run.
    pub integrity: Option<&'static str>,
    /// Non-integrity findings of the deep check, such as a schema behind this binary.
    pub findings: Vec<String>,
    pub elapsed_ms: u128,
}

impl Report {
    /// The process exit status this run maps to.
    pub fn exit_code(&self) -> i32 {
        if self.integrity == Some("failed") {
            EXIT_INTEGRITY
        } else if self.partial() {
            EXIT_PARTIAL
        } else {
            0
        }
    }

    fn partial(&self) -> bool {
        self.index
            .as_ref()
            .is_some_and(|r| r.partial.is_some() || !r.refused_roots.is_empty())
    }
}

/// Append one payload-free line to the sync log. Best effort: logging never fails a run.
pub fn log(line: &str) {
    let dir = crate::config::get().log_dir.clone();
    if crate::spool::private_dir(&dir).is_err() {
        return;
    }
    let text = format!("{} {}\n", crate::now(), line.replace(['\n', '\r'], " "));
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(dir.join("sync.log"))
    {
        let _ = f.write_all(text.as_bytes());
    }
}

/// Replace `name` in the state directory atomically with `value`.
pub fn write_observation(state_dir: &Path, name: &str, value: &serde_json::Value) -> Result<()> {
    crate::spool::private_dir(state_dir)?;
    let tmp = state_dir.join(format!(".{name}.{}.tmp", std::process::id()));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(format!("{value}\n").as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, state_dir.join(name))?;
    Ok(())
}

/// An exclusive advisory lock on `<state_dir>/sync.lock`, released when dropped.
pub struct RunLock {
    _file: fs::File,
}

/// Take the runner lock, waiting up to `wait`. Another runner holding it past the wait is
/// [`Error::Busy`], so overlapping timers queue instead of racing over one store.
pub fn lock(state_dir: &Path, wait: Duration) -> Result<RunLock> {
    crate::spool::private_dir(state_dir)?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(state_dir.join(LOCK_FILE))?;
    let start = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(RunLock { _file: file }),
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(e)) => return Err(Error::Io(e)),
        }
        if start.elapsed() >= wait {
            return Err(Error::Busy(format!(
                "another sync run held {} for {}s",
                state_dir.join(LOCK_FILE).display(),
                wait.as_secs()
            )));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Index `roots` (pruning first when asked) and leave ledger evidence of a prune, a refused root
/// or a partial run. Shared by `argus index` and the runner.
pub fn index_recorded(
    db: &Db,
    roots: &[PathBuf],
    prune: bool,
) -> Result<(IndexReport, Option<PruneReport>)> {
    let pruned = if prune {
        Some(crate::index::prune(db, Some(roots))?)
    } else {
        None
    };
    let rep = match crate::index::index_roots(db, roots) {
        Ok(r) => r,
        Err(e) => {
            record_failure(db, "index.run", &e);
            return Err(e);
        }
    };
    let removed: usize = pruned
        .as_ref()
        .map_or(0, |p| p.removed.values().sum::<usize>() + p.text_dropped_k8);
    if removed > 0 || rep.partial.is_some() || !rep.refused_roots.is_empty() {
        let _ = crate::ledger::append(
            db,
            &system_event(
                "index.run",
                "system:argus-index",
                &json!({
                    "prune": pruned, "indexed": rep.indexed, "reindexed": rep.reindexed,
                    "skipped": rep.skipped, "refused_roots": rep.refused_roots, "partial": rep.partial,
                }),
            ),
        );
    }
    Ok((rep, pruned))
}

/// Reconcile the projection against disk and record the run in the ledger.
pub fn reconcile_recorded(db: &Db, full: bool) -> Result<crate::reconcile::Report> {
    let r = crate::reconcile::reconcile(db, full)?;
    let _ = crate::ledger::append(
        db,
        &system_event(
            "reconcile.run",
            "system:reconcile",
            &json!({
                "full": full, "checked": r.checked, "updated": r.updated,
                "touched": r.touched, "removed": r.removed, "unchanged": r.unchanged,
                "unreadable": r.unreadable,
            }),
        ),
    );
    Ok(r)
}

/// A failed index run or rebuild leaves payload-free ledger evidence with its error class.
pub fn record_failure(db: &Db, kind: &str, e: &Error) {
    let _ = crate::ledger::append(
        db,
        &system_event(
            kind,
            "system:argus-index",
            &json!({ "failed": crate::capture::class(e) }),
        ),
    );
}

fn system_event(kind: &str, source: &str, payload: &serde_json::Value) -> EventInput {
    EventInput {
        ts: crate::now(),
        kind: kind.into(),
        source: source.into(),
        confidence: Confidence::High,
        payload: Some(payload.to_string()),
        link: None,
    }
}

/// One runner pass over the store at `store` under the configured corpus roots.
#[cfg(feature = "embed")]
pub fn run(store: &Path, deep: bool) -> Result<Report> {
    let config = crate::config::get();
    let started = Instant::now();
    let mode = if deep { "deep" } else { "sync" };
    let _lock = lock(
        &config.state_dir,
        if deep { DEEP_WAIT } else { SHALLOW_WAIT },
    )?;
    let db = Db::open(store)?;
    let mut rep = Report {
        mode,
        roots: config.corpus.roots.len(),
        ..Default::default()
    };

    rep.drained = crate::spool::drain(&db, 100_000)?;
    if rep.drained.rejected + rep.drained.remaining > 0 || rep.drained.stopped_busy {
        log(&format!(
            "spool drain delivered={} duplicates={} rejected={} remaining={} busy={}",
            rep.drained.delivered,
            rep.drained.duplicates,
            rep.drained.rejected,
            rep.drained.remaining,
            rep.drained.stopped_busy
        ));
    }

    if config.corpus.roots.is_empty() {
        log("index skipped: no corpus.roots configured");
    } else {
        // Only the daily run prunes, so a root that is briefly missing never costs its rows
        // and vectors between two shallow runs.
        let (index, prune) = index_recorded(&db, &config.corpus.roots, deep)?;
        if index.partial.is_some() || !index.refused_roots.is_empty() {
            log(&format!(
                "index partial={} refused_roots={} indexed={}",
                index.partial.as_deref().unwrap_or("none"),
                index.refused_roots.len(),
                index.indexed
            ));
        }
        rep.index = Some(index);
        rep.prune = prune;
    }

    // Re-redaction comes before embedding, so a rewritten body is re-embedded in the same run.
    rep.redacted = crate::index::redact_projection(&db, false)?.rewritten;

    while crate::chunk::sync_pending(&db, 1_000)? == 1_000 {}
    rep.embedded = if crate::embed::pending_count(&db, false)? == 0 {
        Some(0)
    } else {
        match crate::embed::Embedder::new() {
            Ok(embedder) => Some(crate::embed::embed_pending(&db, &embedder, false)?),
            Err(Error::ModelUnavailable(why)) => {
                log(&format!("embed skipped: model unavailable ({why})"));
                None
            }
            Err(e) => return Err(e),
        }
    };

    // A missing or stale sidecar only slows search to the exact scan, so it is logged, not fatal.
    rep.ann = match crate::ann::configured_dir() {
        None => "disabled",
        Some(dir) => match crate::ann::refresh(&db, &dir) {
            Ok(r) => {
                if r.state == "uninitialized" {
                    log("ann refresh skipped: store has no vector revision (run argus ann-init)");
                }
                r.state
            }
            Err(e) => {
                log(&format!(
                    "ann refresh failed ({}); search uses the exact vector scan",
                    crate::capture::class(&e)
                ));
                "failed"
            }
        },
    };

    if deep {
        rep.reconciled = Some(reconcile_recorded(&db, true)?);
        // PASSIVE never waits for a dashboard reader; an incomplete checkpoint retries next run.
        let cp = crate::maintain::checkpoint(&db, crate::maintain::CheckpointMode::Passive)?;
        if cp.busy || cp.wal_frames > cp.checkpointed_frames {
            log(&format!(
                "deep checkpoint incomplete busy={} wal_frames={} checkpointed_frames={}",
                cp.busy, cp.wal_frames, cp.checkpointed_frames
            ));
        }
        let check = crate::maintain::check(&db, store, true)?;
        // Integrity is the engine's own verdict plus the data invariants; a schema behind the
        // binary is a finding to act on, not damage, so it never marks the store failed.
        let intact = check.result == ["ok"]
            && check.foreign_key_violations == 0
            && check.invalid_json_payloads == 0;
        rep.findings = check
            .findings
            .iter()
            .filter(|f| f.starts_with("schema version"))
            .cloned()
            .collect();
        for f in &rep.findings {
            log(&format!("deep check finding: {f}"));
        }
        let result = if intact { "ok" } else { "failed" };
        rep.integrity = Some(result);
        write_observation(
            &config.state_dir,
            INTEGRITY_FILE,
            &json!({"checked_at": crate::now(), "result": result}),
        )?;
        if !intact {
            log("deep sync integrity check failed");
        }
    }

    // Ledger a sync only when work happened, so an idle machine adds no rows.
    if rep.embedded.unwrap_or(0) > 0 || deep {
        let _ = crate::ledger::append(
            &db,
            &system_event(
                "index.sync",
                "system:argus-sync",
                &json!({
                    "indexed": rep.index.as_ref().map_or(0, |r| r.indexed),
                    "embedded": rep.embedded.unwrap_or(0),
                    "deep": deep,
                }),
            ),
        );
    }
    rep.elapsed_ms = started.elapsed().as_millis();
    if rep.exit_code() == 0 {
        write_observation(
            &config.state_dir,
            SUCCESS_FILE,
            &json!({"completed_at": crate::now(), "mode": mode}),
        )?;
    } else if rep.partial() {
        log("sync incomplete: index reported partial or refused roots");
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("argus-sync-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_second_runner_waits_then_reports_busy() {
        let d = scratch("lock");
        let held = lock(&d, Duration::from_millis(10)).unwrap();
        let err = lock(&d, Duration::from_millis(300))
            .err()
            .expect("lock is held");
        assert!(matches!(err, Error::Busy(_)), "{err}");
        drop(held);
        assert!(lock(&d, Duration::from_millis(10)).is_ok());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn observations_replace_atomically_and_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("obs");
        write_observation(&d, SUCCESS_FILE, &json!({"completed_at": 1})).unwrap();
        write_observation(&d, SUCCESS_FILE, &json!({"completed_at": 2})).unwrap();
        let v: serde_json::Value =
            serde_json::from_slice(&fs::read(d.join(SUCCESS_FILE)).unwrap()).unwrap();
        assert_eq!(v["completed_at"], 2);
        let mode = fs::metadata(d.join(SUCCESS_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        let leftovers = fs::read_dir(&d)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .count();
        assert_eq!(leftovers, 0);
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn exit_codes_follow_integrity_then_partial() {
        let mut r = Report::default();
        assert_eq!(r.exit_code(), 0);
        r.index = Some(IndexReport {
            partial: Some("K12:files".into()),
            ..Default::default()
        });
        assert_eq!(r.exit_code(), EXIT_PARTIAL);
        r.integrity = Some("failed");
        assert_eq!(r.exit_code(), EXIT_INTEGRITY);
    }

    #[test]
    fn index_recorded_leaves_evidence_only_for_refusals() {
        let db = Db::open_memory().unwrap();
        let d = scratch("index");
        fs::write(d.join("a.md"), "alpha").unwrap();
        let (rep, _) = index_recorded(&db, std::slice::from_ref(&d), false).unwrap();
        assert_eq!(rep.indexed, 1);
        let events = |db: &Db| crate::ledger::count(db).unwrap();
        assert_eq!(events(&db), 0, "a clean run adds no ledger row");
        index_recorded(&db, &[d.join("absent")], false).unwrap();
        assert_eq!(events(&db), 1, "a refused root is ledger evidence");
        fs::remove_dir_all(&d).unwrap();
    }
}
