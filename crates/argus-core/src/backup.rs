//! Online backup, verification, isolated restore check and the ledger invariants (README,
//! "Ledger invariants and recovery").
//!
//! A backup is a SQLite online-backup copy of the live store in small steps, so hook writers keep
//! their lock windows short, written as one self-contained file (rollback journal, no `-wal` or
//! `-shm`) mode 0600 into the 0700 backup directory, with a manifest beside it: SHA-256 of the
//! file, a full `integrity_check`, and the ledger invariants including digest D1. Every invariant
//! must hold outright; a failing copy is renamed `.failed` so nothing can mistake it for evidence.
//! The manifest is plain JSON with a SHA-256 that `sha256sum` reproduces, so an independent script
//! can verify a backup without this binary. A restore check copies a backup into a fresh private
//! directory, verifies it, and proves the live store still holds every backed-up event — it never
//! writes the live store.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};
use crate::sha256::Sha256;

/// Default backup directory: `<state_dir>/bk`.
pub fn backup_dir() -> PathBuf {
    crate::config::get().state("bk")
}

/// Private temporary directory for restore checks: `<state_dir>/tmp`.
pub fn tmp_dir() -> PathBuf {
    crate::config::get().state("tmp")
}

fn ro(path: &Path) -> Result<Connection> {
    let c = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    c.busy_timeout(Duration::from_secs(30))?;
    Ok(c)
}

/// Create (or tighten) a private directory, mode 0700.
pub fn private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Timestamp `yyyymmdd-hhmmss` at the configured `utc_offset`, so backup file names sort by time.
pub fn stamp() -> String {
    crate::time_bound::format_stamp(crate::now())
}

/// RFC 3339 at the configured `utc_offset`, for the manifest's `created` field.
fn iso_now() -> String {
    crate::time_bound::format_rfc3339(crate::now())
}

/// Canonical digest D1: SHA-256 over JSON Lines of `[id, ts, kind, source, confidence, payload,
/// ref]`, ordered by id, compact, non-ASCII unescaped. The layout is fixed so an independent
/// script (`sqlite3` + `sha256sum`) reproduces the digest without this binary.
pub fn event_digest(conn: &Connection, upto: Option<i64>) -> Result<(String, i64)> {
    let sql = match upto {
        Some(_) => "SELECT id, ts, kind, source, confidence, payload, ref FROM events WHERE id <= ?1 ORDER BY id",
        None => "SELECT id, ts, kind, source, confidence, payload, ref FROM events ORDER BY id",
    };
    let mut stmt = conn.prepare(sql)?;
    let mut rows = match upto {
        Some(n) => stmt.query([n])?,
        None => stmt.query([])?,
    };
    let mut h = Sha256::new();
    let mut n = 0i64;
    while let Some(r) = rows.next()? {
        let line = serde_json::json!([
            r.get::<_, i64>(0)?,
            r.get::<_, i64>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
        ]);
        h.update(line.to_string().as_bytes());
        h.update(b"\n");
        n += 1;
    }
    Ok((h.finalize_hex(), n))
}

fn one(conn: &Connection, sql: &str) -> Result<Option<i64>> {
    Ok(conn.query_row(sql, [], |r| r.get::<_, Option<i64>>(0))?)
}

fn has(conn: &Connection, name: &str) -> Result<bool> {
    Ok(one(
        conn,
        &format!("SELECT count(*) FROM sqlite_master WHERE name = '{name}'"),
    )?
    .unwrap_or(0)
        > 0)
}

/// The ledger invariants of a store: event count and id range, digest D1 over every event row,
/// payloads valid JSON, required fields present, engine integrity, foreign keys, schema version
/// and projection counts.
pub fn invariants(conn: &Connection, full_integrity: bool, upto: Option<i64>) -> Result<Value> {
    let (digest, rows) = event_digest(conn, upto)?;
    let check = if full_integrity {
        "integrity_check"
    } else {
        "quick_check"
    };
    let mut stmt = conn.prepare(&format!("PRAGMA {check}"))?;
    let result: Vec<String> = stmt
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    let mut fk = conn.prepare("PRAGMA foreign_key_check")?;
    let fk_violations = fk.query_map([], |_| Ok(()))?.count() as i64;
    let schema_version = if has(conn, "meta")? {
        conn.query_row(
            "SELECT value FROM meta WHERE key='schema_version'",
            [],
            |r| r.get::<_, String>(0),
        )
        .ok()
    } else {
        None
    };
    let files = if has(conn, "files")? {
        one(conn, "SELECT count(*) FROM files")?
    } else {
        None
    };
    let file_vec = if has(conn, "file_vec")? {
        one(conn, "SELECT count(*) FROM file_vec")?
    } else {
        None
    };
    let mut inv = serde_json::json!({
        "events": one(conn, "SELECT count(*) FROM events")?,
        "min_id": one(conn, "SELECT min(id) FROM events")?,
        "max_id": one(conn, "SELECT max(id) FROM events")?,
        "digest_d1": digest,
        "digest_rows": rows,
        "digest_upto": upto,
        "invalid_json_payloads": one(conn, "SELECT count(*) FROM events WHERE payload IS NOT NULL AND NOT json_valid(payload)")?,
        "empty_required_fields": one(conn, "SELECT count(*) FROM events WHERE trim(kind)='' OR trim(source)='' OR confidence NOT IN ('high','medium','low')")?,
        "audit_events": one(conn, "SELECT count(*) FROM events WHERE kind='audit'")?,
        "integrity_ok": result == ["ok"],
        "foreign_key_violations": fk_violations,
        "schema_version": schema_version,
        "user_version": one(conn, "PRAGMA user_version")?,
        "files": files,
        "file_vec": file_vec,
    });
    inv[check] = serde_json::json!(result.iter().take(5).collect::<Vec<_>>());
    if has(conn, "files_fts")? {
        inv["files_fts"] = serde_json::json!(one(conn, "SELECT count(*) FROM files_fts")?);
        inv["fts_orphans"] = serde_json::json!(one(
            conn,
            "SELECT count(*) FROM files_fts f WHERE NOT EXISTS (SELECT 1 FROM files x WHERE x.id=f.file_id)"
        )?);
    }
    if has(conn, "file_vec")? {
        inv["vec_orphans"] = serde_json::json!(one(
            conn,
            "SELECT count(*) FROM file_vec v WHERE NOT EXISTS (SELECT 1 FROM files x WHERE x.id=v.file_id)"
        )?);
    }
    if has(conn, crate::migrate::LEDGER)? {
        inv["migration_ledger"] =
            serde_json::json!(one(conn, "SELECT count(*) FROM schema_migration")?);
    }
    Ok(inv)
}

/// Names of the invariants that fail outright. Never "equal to a manifest that recorded a failure".
pub fn invariant_failures(inv: &Value) -> Vec<String> {
    let mut bad = Vec::new();
    if inv.get("integrity_ok") != Some(&Value::Bool(true)) {
        bad.push("integrity".to_string());
    }
    for key in [
        "invalid_json_payloads",
        "empty_required_fields",
        "fts_orphans",
        "vec_orphans",
        "foreign_key_violations",
    ] {
        if inv.get(key).and_then(Value::as_i64).unwrap_or(0) != 0 {
            bad.push(key.to_string());
        }
    }
    bad
}

/// Copy `src` to a new file `dst` with the SQLite online-backup API. Refuses to overwrite.
pub fn online_copy(src: &Path, dst: &Path) -> Result<f64> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dst)
        .map_err(|e| {
            Error::Invalid(format!(
                "refusing to overwrite or create {}: {e}",
                dst.display()
            ))
        })?;
    let from = ro(src)?;
    let mut to = Connection::open(dst)?;
    let t0 = Instant::now();
    {
        let b = rusqlite::backup::Backup::new(&from, &mut to)?;
        b.run_to_completion(4096, Duration::from_millis(5), None)?;
    }
    // One self-contained file: rollback journal, so no -wal/-shm companion travels with it.
    to.query_row("PRAGMA journal_mode=DELETE", [], |_| Ok(()))?;
    drop(to);
    fs::set_permissions(dst, fs::Permissions::from_mode(0o600))?;
    Ok((t0.elapsed().as_secs_f64() * 100.0).round() / 100.0)
}

fn write_new(path: &Path, text: &str) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Error::Invalid(format!("cannot create {}: {e}", path.display())))?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    Ok(())
}

fn manifest_path(backup: &Path) -> PathBuf {
    let mut s = backup.as_os_str().to_owned();
    s.push(".manifest.json");
    PathBuf::from(s)
}

/// A backup manifest (`kind: argus-ledger-backup`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Manifest {
    pub kind: String,
    pub created: String,
    pub source: String,
    pub backup: String,
    pub bytes: u64,
    pub sha256: String,
    pub copy_seconds: f64,
    pub verify_seconds: f64,
    pub invariants: Value,
    pub ok: bool,
    pub failures: Vec<String>,
}

pub fn load_manifest(backup: &Path) -> Result<Manifest> {
    let p = manifest_path(backup);
    let text = fs::read_to_string(&p)
        .map_err(|e| Error::Invalid(format!("no manifest {}: {e}", p.display())))?;
    Ok(serde_json::from_str(&text)?)
}

/// Back up `src` into `dir` as `argus-<stamp>.sqlite3` plus its manifest.
pub fn backup(src: &Path, dir: &Path) -> Result<Manifest> {
    private_dir(dir)?;
    let mut dst = dir.join(format!("argus-{}.sqlite3", stamp()));
    let mut n = 1;
    while dst.exists() || manifest_path(&dst).exists() {
        dst = dir.join(format!("argus-{}-{n}.sqlite3", stamp()));
        n += 1;
    }
    // Any failure after the copy started keeps the copy, renamed `.failed`, with a manifest that
    // says why: a corrupt store is preserved as evidence, never left as an unlabelled file that
    // could later pass for a good backup.
    let (copy_seconds, copy_error) = match online_copy(src, &dst) {
        Ok(secs) => (secs, None),
        Err(e) if dst.exists() => (
            0.0,
            Some(format!("copy failed: {}", crate::capture::class(&e))),
        ),
        Err(e) => return Err(e),
    };
    let t0 = Instant::now();
    let (inv, mut failures) = match copy_error {
        Some(reason) => (Value::Null, vec![reason]),
        None => match ro(&dst).and_then(|c| invariants(&c, true, None)) {
            Ok(inv) => {
                let f = invariant_failures(&inv);
                (inv, f)
            }
            Err(e) => (
                Value::Null,
                vec![format!(
                    "invariants unreadable: {}",
                    crate::capture::class(&e)
                )],
            ),
        },
    };
    if !failures.is_empty() {
        let mut failed = dst.as_os_str().to_owned();
        failed.push(".failed");
        let failed = PathBuf::from(failed);
        fs::rename(&dst, &failed)?;
        dst = failed;
    }
    let sha256 = crate::sha256::file_hex(&dst).unwrap_or_else(|e| {
        failures.push(format!("checksum unreadable: {e}"));
        String::new()
    });
    let m = Manifest {
        kind: "argus-ledger-backup".into(),
        created: iso_now(),
        source: src.display().to_string(),
        backup: dst.display().to_string(),
        bytes: fs::metadata(&dst).map(|m| m.len()).unwrap_or(0),
        sha256,
        copy_seconds,
        verify_seconds: (t0.elapsed().as_secs_f64() * 100.0).round() / 100.0,
        invariants: inv,
        ok: failures.is_empty(),
        failures,
    };
    write_new(&manifest_path(&dst), &serde_json::to_string_pretty(&m)?)?;
    Ok(m)
}

const COMPARED: [&str; 5] = [
    "events",
    "max_id",
    "digest_d1",
    "integrity_ok",
    "schema_version",
];

/// Recompute checksum and invariants of a backup and compare them with its manifest.
pub fn verify(backup: &Path) -> Result<Value> {
    let m = load_manifest(backup)?;
    let sha = crate::sha256::file_hex(backup)?;
    let inv = invariants(&ro(backup)?, true, None)?;
    let failures = invariant_failures(&inv);
    let matches: serde_json::Map<String, Value> = COMPARED
        .iter()
        .map(|k| {
            (
                k.to_string(),
                Value::Bool(inv.get(*k) == m.invariants.get(*k)),
            )
        })
        .collect();
    let ok = m.ok
        && sha == m.sha256
        && matches.values().all(|v| v == &Value::Bool(true))
        && failures.is_empty();
    Ok(serde_json::json!({
        "backup": backup.display().to_string(), "manifest_ok": m.ok, "sha256_match": sha == m.sha256,
        "invariants_match": matches, "invariant_failures": failures, "ok": ok,
    }))
}

/// Restore `backup` into a fresh private directory under `tmp_dir`, verify the copy against its
/// manifest, and prove `live` still holds every backed-up event. The copy is removed unless `keep`.
pub fn restore_check(backup: &Path, tmp_dir: &Path, live: &Path, keep: bool) -> Result<Value> {
    let m = load_manifest(backup)?;
    if !m.ok {
        return Err(Error::Invalid(
            "the manifest records a failed backup; it is not restorable evidence".into(),
        ));
    }
    if crate::sha256::file_hex(backup)? != m.sha256 {
        return Err(Error::Invalid(
            "backup checksum differs from its manifest".into(),
        ));
    }
    private_dir(tmp_dir)?;
    let work = tmp_dir.join(format!("restore-{}-{}", stamp(), std::process::id()));
    private_dir(&work)?;
    let target = work.join("argus.sqlite3");
    let result = (|| -> Result<Value> {
        let t0 = Instant::now();
        online_copy(backup, &target)?;
        let inv = invariants(&ro(&target)?, true, None)?;
        let restore_seconds = (t0.elapsed().as_secs_f64() * 100.0).round() / 100.0;
        let max_id = m.invariants.get("max_id").and_then(Value::as_i64);
        let lc = ro(live)?;
        let (live_digest, live_rows) = event_digest(&lc, max_id)?;
        let (live_events, live_max): (i64, Option<i64>) =
            lc.query_row("SELECT count(*), max(id) FROM events", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
        let keys = ["events", "max_id", "digest_d1", "integrity_ok"];
        let matches: serde_json::Map<String, Value> = keys
            .iter()
            .map(|k| {
                (
                    k.to_string(),
                    Value::Bool(inv.get(*k) == m.invariants.get(*k)),
                )
            })
            .collect();
        let holds = Some(live_digest.as_str())
            == m.invariants.get("digest_d1").and_then(Value::as_str)
            && Some(live_rows) == m.invariants.get("events").and_then(Value::as_i64);
        let failures = invariant_failures(&inv);
        let ok = matches.values().all(|v| v == &Value::Bool(true)) && holds && failures.is_empty();
        Ok(serde_json::json!({
            "backup": backup.display().to_string(), "restored_to": target.display().to_string(),
            "restore_seconds": restore_seconds, "restored_matches_manifest": matches,
            "live_holds_every_backed_up_event": holds, "live_events_now": live_events,
            "live_max_id_now": live_max, "invariant_failures": failures, "kept": keep, "ok": ok,
        }))
    })();
    if !keep {
        let _ = fs::remove_dir_all(&work);
    }
    result
}

/// Backups in `dir`, newest first: (backup path, manifest) for every readable manifest.
pub fn list(dir: &Path) -> Result<Vec<(PathBuf, Manifest)>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if let Some(stem) = name.strip_suffix(".manifest.json") {
            let backup = dir.join(stem);
            if let Ok(m) = load_manifest(&backup) {
                out.push((backup, m));
            }
        }
    }
    // Newest first by modification time (a name sort misorders same-second `-N` suffixes).
    let mtime = |p: &Path| fs::metadata(p).and_then(|m| m.modified()).ok();
    out.sort_by(|a, b| mtime(&b.0).cmp(&mtime(&a.0)).then_with(|| b.0.cmp(&a.0)));
    Ok(out)
}

/// File name of the stable link to the newest verified backup, so an external backup job can copy
/// one fixed path and always get a verified store.
pub const LATEST: &str = "latest.sqlite3";

/// Point `<dir>/latest.sqlite3` and its manifest at a verified backup, as hard links replaced
/// atomically (never a copy, never a half-updated pair: the manifest link is written last).
pub fn publish_latest(dir: &Path, m: &Manifest) -> Result<()> {
    if !m.ok {
        return Err(Error::Invalid(
            "only a verified backup is published as latest".into(),
        ));
    }
    let src = Path::new(&m.backup);
    let pairs = [
        (src.to_path_buf(), dir.join(LATEST)),
        (manifest_path(src), manifest_path(&dir.join(LATEST))),
    ];
    for (from, to) in pairs {
        let tmp = dir.join(format!(
            ".{}.tmp-{}",
            to.file_name().and_then(|n| n.to_str()).unwrap_or("latest"),
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);
        fs::hard_link(&from, &tmp)?;
        fs::rename(&tmp, &to)?;
    }
    Ok(())
}

/// One backup that retention would remove, with the facts its deletion audit event records.
#[derive(Debug, Clone, Serialize)]
pub struct PruneCandidate {
    pub backup: String,
    pub manifest: String,
    pub bytes: u64,
    pub mtime_epoch: i64,
    pub sha256: String,
    pub events: Option<i64>,
    pub max_id: Option<i64>,
}

/// Verified backups beyond the newest `keep`, oldest last. `latest` and anything whose manifest
/// failed are never candidates: failed copies are evidence for diagnosis, kept until a human acts.
pub fn prune_candidates(dir: &Path, keep: usize) -> Result<(Vec<PruneCandidate>, Vec<String>)> {
    use std::os::unix::fs::MetadataExt;
    let all: Vec<(PathBuf, Manifest)> = list(dir)?
        .into_iter()
        .filter(|(p, m)| m.ok && p.file_name().and_then(|n| n.to_str()) != Some(LATEST))
        .collect();
    let retained: Vec<String> = all
        .iter()
        .take(keep)
        .map(|(p, _)| p.display().to_string())
        .collect();
    let mut out = Vec::new();
    for (p, m) in all.into_iter().skip(keep) {
        let meta = fs::metadata(&p)?;
        out.push(PruneCandidate {
            backup: p.display().to_string(),
            manifest: manifest_path(&p).display().to_string(),
            bytes: meta.len(),
            mtime_epoch: meta.mtime(),
            sha256: m.sha256.clone(),
            events: m.invariants.get("events").and_then(Value::as_i64),
            max_id: m.invariants.get("max_id").and_then(Value::as_i64),
        });
    }
    Ok((out, retained))
}

/// Remove one prune candidate after re-checking that it is still the file its manifest describes.
pub fn remove_candidate(c: &PruneCandidate) -> Result<()> {
    if crate::sha256::file_hex(Path::new(&c.backup))? != c.sha256 {
        return Err(Error::Invalid(format!(
            "{} no longer matches its manifest; not removed",
            c.backup
        )));
    }
    fs::remove_file(&c.backup)?;
    fs::remove_file(&c.manifest)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ledger, Confidence, Db, EventInput};

    fn scratch(tag: &str) -> PathBuf {
        let mut d = std::env::temp_dir();
        d.push(format!("argus-backup-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn store(dir: &Path) -> PathBuf {
        let p = dir.join("live.sqlite3");
        let db = Db::create(&p).unwrap();
        for i in 0..50 {
            ledger::append(
                &db,
                &EventInput {
                    ts: 1_700_000_000 + i,
                    kind: "note".into(),
                    source: "human:test".into(),
                    confidence: Confidence::High,
                    payload: Some(format!(r#"{{"n":{i},"text":"ünïcode – \u0007 bell"}}"#)),
                    link: None,
                },
            )
            .unwrap();
        }
        p
    }

    #[test]
    fn backup_verify_and_restore_check_round_trip() {
        let d = scratch("roundtrip");
        let live = store(&d);
        let m = backup(&live, &d.join("bk")).unwrap();
        assert!(m.ok, "{:?}", m.failures);
        assert_eq!(m.invariants["events"], 50);
        let mode = fs::metadata(&m.backup).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(
            !Path::new(&format!("{}-wal", m.backup)).exists(),
            "self-contained file"
        );
        assert_eq!(verify(Path::new(&m.backup)).unwrap()["ok"], true);
        // the live store grows; the restore check still proves every backed-up event is there
        let db = Db::open(&live).unwrap();
        ledger::append(
            &db,
            &EventInput {
                ts: 1,
                kind: "note".into(),
                source: "human:test".into(),
                confidence: Confidence::Low,
                payload: None,
                link: None,
            },
        )
        .unwrap();
        let r = restore_check(Path::new(&m.backup), &d.join("tmp"), &live, false).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["live_events_now"], 51);
        assert_eq!(
            fs::read_dir(d.join("tmp")).unwrap().count(),
            0,
            "isolated copy removed"
        );
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn tampered_backup_and_altered_live_history_are_detected() {
        let d = scratch("tamper");
        let live = store(&d);
        let m = backup(&live, &d.join("bk")).unwrap();
        {
            let c = Connection::open(&m.backup).unwrap();
            c.execute("UPDATE events SET payload = '{}' WHERE id = 3", [])
                .unwrap();
        }
        assert_eq!(verify(Path::new(&m.backup)).unwrap()["ok"], false);
        let d2 = scratch("tamper-live");
        let live2 = store(&d2);
        let m2 = backup(&live2, &d2.join("bk")).unwrap();
        Connection::open(&live2)
            .unwrap()
            .execute("DELETE FROM events WHERE id = 7", [])
            .unwrap();
        let r = restore_check(Path::new(&m2.backup), &d2.join("tmp"), &live2, false).unwrap();
        assert_eq!(r["live_holds_every_backed_up_event"], false);
        assert_eq!(r["ok"], false);
        fs::remove_dir_all(&d).unwrap();
        fs::remove_dir_all(&d2).unwrap();
    }

    #[test]
    fn never_overwrites_and_failed_manifest_is_not_restorable() {
        let d = scratch("noover");
        let live = store(&d);
        let target = d.join("exists.sqlite3");
        fs::write(&target, b"keep").unwrap();
        assert!(online_copy(&live, &target).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        let m = backup(&live, &d.join("bk")).unwrap();
        let mp = manifest_path(Path::new(&m.backup));
        let mut v: Value = serde_json::from_str(&fs::read_to_string(&mp).unwrap()).unwrap();
        v["ok"] = Value::Bool(false);
        fs::write(&mp, v.to_string()).unwrap();
        assert!(restore_check(Path::new(&m.backup), &d.join("tmp"), &live, false).is_err());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn latest_link_and_retention_candidates() {
        let d = scratch("retention");
        let live = store(&d);
        let bk = d.join("bk");
        let mut made = Vec::new();
        for _ in 0..3 {
            let m = backup(&live, &bk).unwrap();
            publish_latest(&bk, &m).unwrap();
            made.push(m);
        }
        assert_eq!(
            fs::read(bk.join(LATEST)).unwrap(),
            fs::read(&made[2].backup).unwrap()
        );
        assert_eq!(
            verify(&bk.join(LATEST)).unwrap()["ok"],
            true,
            "latest verifies through its own manifest name"
        );
        let (cands, kept) = prune_candidates(&bk, 1).unwrap();
        assert_eq!(cands.len(), 2);
        assert_eq!(kept, vec![made[2].backup.clone()]);
        for c in &cands {
            remove_candidate(c).unwrap();
        }
        assert!(Path::new(&made[2].backup).exists() && bk.join(LATEST).exists());
        assert!(!Path::new(&made[0].backup).exists());
        fs::remove_dir_all(&d).unwrap();
    }
}
