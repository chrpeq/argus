//! Versioned schema migration runner.
//!
//! The schema is the ordered list of files in `db/migration/`, compiled into the binary. The
//! runner ledger `schema_migration` records each applied version with the SHA-256 of its file, so
//! an edited migration is refused rather than silently diverging. Three store states exist:
//!
//! - **empty** — no schema objects: every migration is applied (`argus migrate --init`);
//! - **pre-runner** — a version-1 store created before the runner existed: version 1 is recorded
//!   `adopted` once the store is proven structurally identical to the replay of `0001`, and later
//!   versions are applied;
//! - **versioned** — the ledger exists: the recorded versions are checked against the files and
//!   only later versions are applied.
//!
//! Everything a run writes — DDL, data, ledger rows and `PRAGMA user_version` — happens in one
//! `BEGIN IMMEDIATE` transaction, so a failure or a killed process leaves the store exactly at its
//! previous version (SQLite rolls an uncommitted transaction back on the next open). A second run
//! finds nothing pending and changes nothing. The runner never runs from a hook: only the human CLI
//! verb `argus migrate` calls it, after the backup gate in `crate::backup`.

use std::time::Instant;

use rusqlite::{Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;

use crate::error::{Error, Result};

/// The runner ledger table.
pub const LEDGER: &str = "schema_migration";

/// One migration file.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    pub version: i64,
    /// File stem, e.g. `0002-ledger-v2`.
    pub name: &'static str,
    pub sql: &'static str,
    /// Pre-conditions on the store before this migration runs: (label, SQL returning a count).
    /// Each count must be 0, otherwise the run is refused before anything is written.
    pub preconditions: &'static [(&'static str, &'static str)],
}

/// The `event_uid` generated expression of `0002`, evaluated over version-1 columns by the
/// pre-flight so a duplicate is caught before the unique index would fail. A unit test proves
/// this is the exact text the migration declares.
pub const EVENT_UID_EXPR: &str = "CASE WHEN json_valid(payload) THEN coalesce(CASE WHEN substr(source,1,3) = 'ai:' THEN source || ':' || json_extract(payload, '$.event_uid') END, json_extract(payload, '$.event_uid'), CASE WHEN substr(source,1,8) = 'adapter:' THEN source || ':' || json_extract(payload, '$.eventHash') END) END";

/// Every migration, in order. The files are the schema's single source of truth.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "0001-baseline",
        sql: include_str!("../../../db/migration/0001-baseline.sql"),
        preconditions: &[],
    },
    Migration {
        version: 2,
        name: "0002-ledger-v2",
        sql: include_str!("../../../db/migration/0002-ledger-v2.sql"),
        preconditions: &[
            (
                "invalid JSON payloads (the generated columns need json_valid)",
                "SELECT count(*) FROM events WHERE payload IS NOT NULL AND NOT json_valid(payload)",
            ),
            (
                "duplicate event_uid values (the unique index would fail)",
                "SELECT count(*) FROM (SELECT CASE WHEN json_valid(payload) THEN coalesce(CASE WHEN substr(source,1,3) = 'ai:' THEN source || ':' || json_extract(payload, '$.event_uid') END, json_extract(payload, '$.event_uid'), CASE WHEN substr(source,1,8) = 'adapter:' THEN source || ':' || json_extract(payload, '$.eventHash') END) END AS u FROM events WHERE u IS NOT NULL GROUP BY u HAVING count(*) > 1)",
            ),
            (
                "duplicate adapter eventHash values",
                "SELECT count(*) FROM (SELECT 1 FROM events WHERE substr(source,1,8) = 'adapter:' AND json_valid(payload) AND json_extract(payload, '$.eventHash') IS NOT NULL GROUP BY source, json_extract(payload, '$.eventHash') HAVING count(*) > 1)",
            ),
        ],
    },
    Migration {
        version: 3,
        name: "0003-actor-class-resolved",
        sql: include_str!("../../../db/migration/0003-actor-class-resolved.sql"),
        preconditions: &[],
    },
];

/// The schema version this binary is built for.
pub fn latest() -> i64 {
    MIGRATIONS.last().map(|m| m.version).unwrap_or(0)
}

/// SHA-256 of a migration file's bytes, as recorded in the ledger.
pub fn checksum(m: &Migration) -> String {
    crate::sha256::digest_hex(m.sql.as_bytes())
}

/// One ledger row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Applied {
    pub version: i64,
    pub name: String,
    pub checksum: String,
    pub applied_at: i64,
    pub duration_ms: i64,
    pub mode: String,
}

/// What the store is, as far as the runner is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// No schema objects at all.
    Empty,
    /// Schema objects exist but no ledger: a store from before the runner.
    PreRunner,
    /// The ledger exists, with these rows in version order.
    Versioned(Vec<Applied>),
}

fn has_table(conn: &Connection, name: &str) -> Result<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1",
            [name],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

pub fn state(conn: &Connection) -> Result<State> {
    let objects: i64 = conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'",
        [],
        |r| r.get(0),
    )?;
    if objects == 0 {
        return Ok(State::Empty);
    }
    if !has_table(conn, LEDGER)? {
        return Ok(State::PreRunner);
    }
    let mut stmt = conn.prepare(&format!(
        "SELECT version, name, checksum, applied_at, duration_ms, mode FROM {LEDGER} ORDER BY version"
    ))?;
    let rows = stmt
        .query_map([], |r| {
            Ok(Applied {
                version: r.get(0)?,
                name: r.get(1)?,
                checksum: r.get(2)?,
                applied_at: r.get(3)?,
                duration_ms: r.get(4)?,
                mode: r.get(5)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(State::Versioned(rows))
}

/// The schema version of a store: 0 when empty, 1 for a pre-runner store, else the highest
/// recorded version.
pub fn version_of(state: &State) -> i64 {
    match state {
        State::Empty => 0,
        State::PreRunner => 1,
        State::Versioned(rows) => rows.iter().map(|r| r.version).max().unwrap_or(0),
    }
}

pub fn current_version(conn: &Connection) -> Result<i64> {
    Ok(version_of(&state(conn)?))
}

/// Comment- and whitespace-insensitive form of a `CREATE` statement. Two stores whose objects
/// normalise identically have the same tables, columns, constraints, indexes, triggers and
/// virtual-table declarations.
pub fn normalize_sql(sql: &str) -> String {
    let mut no_comments = String::with_capacity(sql.len());
    for line in sql.lines() {
        let cut = line.find("--").map(|i| &line[..i]).unwrap_or(line);
        no_comments.push_str(cut);
        no_comments.push(' ');
    }
    let collapsed = no_comments.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::with_capacity(collapsed.len());
    let chars: Vec<char> = collapsed.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if c == ' ' {
            let prev = if i > 0 { chars[i - 1] } else { ' ' };
            let next = chars.get(i + 1).copied().unwrap_or(' ');
            if matches!(prev, '(' | ',' | ')') || matches!(next, '(' | ',' | ')') {
                continue;
            }
        }
        out.push(c);
    }
    out
}

/// The structural fingerprint of a store: every schema object with its normalised SQL, sorted.
/// The runner ledger itself is excluded when `exclude_ledger` is set (a pre-runner comparison).
pub fn structure(conn: &Connection, exclude_ledger: bool) -> Result<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT type, name, tbl_name, coalesce(sql, '') FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'",
    )?;
    let mut rows: Vec<String> = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .filter(|(_, name, tbl, _)| !(exclude_ledger && (name == LEDGER || tbl == LEDGER)))
        .map(|(t, n, tb, s)| format!("{t}\t{n}\t{tb}\t{}", normalize_sql(&s)))
        .collect();
    rows.sort();
    Ok(rows)
}

/// The structure that replaying migrations 1..=`upto` produces, from an in-memory store.
pub fn replay_structure(
    migrations: &[Migration],
    upto: i64,
    exclude_ledger: bool,
) -> Result<Vec<String>> {
    let mem = Connection::open_in_memory()?;
    for m in migrations.iter().filter(|m| m.version <= upto) {
        mem.execute_batch(m.sql)?;
    }
    structure(&mem, exclude_ledger)
}

/// Pre-flight findings. `ok` is true only when nothing blocks a migration.
#[derive(Debug, Clone, Serialize)]
pub struct Preflight {
    pub state: String,
    pub version: i64,
    pub target: i64,
    pub pending: Vec<String>,
    pub quick_check: String,
    pub structure_matches: bool,
    /// Objects that differ from the replay, `+` only in the store, `-` only in the replay.
    pub structure_diff: Vec<String>,
    pub checksum_mismatches: Vec<String>,
    pub precondition_failures: Vec<String>,
    pub problems: Vec<String>,
    pub ok: bool,
}

fn diff(store: &[String], replay: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for s in store {
        if !replay.contains(s) {
            out.push(format!("+ {}", s.replace('\t', " ")));
        }
    }
    for r in replay {
        if !store.contains(r) {
            out.push(format!("- {}", r.replace('\t', " ")));
        }
    }
    out
}

/// Read-only checks before a migration. Nothing is written.
pub fn preflight(conn: &Connection, migrations: &[Migration]) -> Result<Preflight> {
    let st = state(conn)?;
    let version = version_of(&st);
    let target = migrations.last().map(|m| m.version).unwrap_or(0);
    let mut problems = Vec::new();
    let quick_check: String = conn.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if quick_check != "ok" {
        problems.push(format!("quick_check: {quick_check}"));
    }
    let mut checksum_mismatches = Vec::new();
    let (structure_matches, structure_diff) = match &st {
        State::Empty => (true, Vec::new()),
        State::PreRunner => {
            let d = diff(
                &structure(conn, true)?,
                &replay_structure(migrations, 1, true)?,
            );
            (d.is_empty(), d)
        }
        State::Versioned(rows) => {
            for row in rows {
                match migrations.iter().find(|m| m.version == row.version) {
                    Some(m) if checksum(m) == row.checksum && m.name == row.name => {}
                    Some(m) => checksum_mismatches.push(format!(
                        "version {} ({}): ledger checksum {} differs from the file's {}",
                        row.version,
                        row.name,
                        row.checksum,
                        checksum(m)
                    )),
                    None => checksum_mismatches.push(format!(
                        "version {} ({}) is recorded but this binary has no such migration",
                        row.version, row.name
                    )),
                }
            }
            let d = diff(
                &structure(conn, false)?,
                &replay_structure(migrations, version, false)?,
            );
            (d.is_empty(), d)
        }
    };
    if !structure_matches {
        problems.push(format!(
            "the store's structure differs from the replay of migrations 1..={version} ({} object(s))",
            structure_diff.len()
        ));
    }
    problems.extend(checksum_mismatches.iter().cloned());
    if version > target {
        problems.push(format!(
            "the store is at version {version}, newer than this binary's {target}"
        ));
    }
    if let State::Versioned(_) = &st {
        let uv: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if uv != version {
            problems.push(format!(
                "PRAGMA user_version is {uv} but the ledger records version {version}; the store was changed outside the runner"
            ));
        }
    }
    let pending: Vec<&Migration> = migrations.iter().filter(|m| m.version > version).collect();
    let mut precondition_failures = Vec::new();
    if !matches!(st, State::Empty) {
        for m in &pending {
            for (label, sql) in m.preconditions {
                let n: i64 = conn.query_row(sql, [], |r| r.get(0))?;
                if n != 0 {
                    precondition_failures.push(format!("{}: {label}: {n}", m.name));
                }
            }
        }
    }
    problems.extend(precondition_failures.iter().cloned());
    Ok(Preflight {
        state: match &st {
            State::Empty => "empty".into(),
            State::PreRunner => "pre-runner".into(),
            State::Versioned(_) => "versioned".into(),
        },
        version,
        target,
        pending: pending.iter().map(|m| m.name.to_string()).collect(),
        quick_check,
        structure_matches,
        structure_diff,
        checksum_mismatches,
        precondition_failures,
        ok: problems.is_empty(),
        problems,
    })
}

/// Points inside a run at which a test can inject a failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    /// After a migration's SQL has executed, before the ledger rows and the commit.
    AfterMigration(i64),
    /// After every ledger row and `user_version`, immediately before `COMMIT`.
    BeforeCommit,
}

/// Outcome of a run.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub from_version: i64,
    pub to_version: i64,
    pub applied: Vec<Applied>,
    pub changed: bool,
}

/// Apply every pending migration in one transaction. `now` stamps the ledger rows; `hook` is
/// called at each [`Stage`] and may return an error to abort (fault-injection tests only).
pub fn migrate_with(
    conn: &mut Connection,
    migrations: &[Migration],
    now: i64,
    hook: &mut dyn FnMut(Stage) -> Result<()>,
) -> Result<Report> {
    let pre = preflight(conn, migrations)?;
    if !pre.ok {
        return Err(Error::Invalid(format!(
            "migration refused: {}",
            pre.problems.join("; ")
        )));
    }
    let from_version = pre.version;
    let pending: Vec<Migration> = migrations
        .iter()
        .copied()
        .filter(|m| m.version > from_version)
        .collect();
    if pending.is_empty() {
        return Ok(Report {
            from_version,
            to_version: from_version,
            applied: Vec::new(),
            changed: false,
        });
    }
    let adopt = pre.state == "pre-runner";
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Re-check the state inside the write lock: another runner may have finished meanwhile.
    if version_of(&state(&tx)?) != from_version {
        return Err(Error::Invalid(
            "the store changed version while the migration waited for its lock".into(),
        ));
    }
    let mut rows = Vec::new();
    if adopt {
        let base = migrations
            .iter()
            .find(|m| m.version == 1)
            .ok_or_else(|| Error::Invalid("no version-1 migration to adopt".into()))?;
        rows.push(Applied {
            version: 1,
            name: base.name.into(),
            checksum: checksum(base),
            applied_at: now,
            duration_ms: 0,
            mode: "adopted".into(),
        });
    }
    for m in &pending {
        let t0 = Instant::now();
        tx.execute_batch(m.sql)?;
        hook(Stage::AfterMigration(m.version))?;
        rows.push(Applied {
            version: m.version,
            name: m.name.into(),
            checksum: checksum(m),
            applied_at: now,
            duration_ms: t0.elapsed().as_millis() as i64,
            mode: "applied".into(),
        });
    }
    if !has_table(&tx, LEDGER)? {
        return Err(Error::Invalid(format!(
            "no applied migration created the ledger table {LEDGER}"
        )));
    }
    for r in &rows {
        tx.execute(
            &format!(
                "INSERT INTO {LEDGER} (version, name, checksum, applied_at, duration_ms, mode) VALUES (?1,?2,?3,?4,?5,?6)"
            ),
            rusqlite::params![r.version, r.name, r.checksum, r.applied_at, r.duration_ms, r.mode],
        )?;
    }
    let to_version = pending.last().map(|m| m.version).unwrap_or(from_version);
    tx.execute_batch(&format!("PRAGMA user_version = {to_version}"))?;
    hook(Stage::BeforeCommit)?;
    tx.commit()?;
    Ok(Report {
        from_version,
        to_version,
        applied: rows,
        changed: true,
    })
}

/// Apply every pending migration of this binary.
pub fn migrate(conn: &mut Connection, now: i64) -> Result<Report> {
    migrate_with(conn, MIGRATIONS, now, &mut |_| Ok(()))
}

/// Options for [`migrate_live`].
#[derive(Debug, Clone)]
pub struct LiveOptions {
    pub backup_dir: std::path::PathBuf,
    pub tmp_dir: std::path::PathBuf,
    pub pause_marker: std::path::PathBuf,
    pub drain: std::time::Duration,
}

impl Default for LiveOptions {
    fn default() -> Self {
        LiveOptions {
            backup_dir: crate::backup::backup_dir(),
            tmp_dir: crate::backup::tmp_dir(),
            pause_marker: crate::pause::pause_path(),
            drain: std::time::Duration::from_secs(6),
        }
    }
}

fn refuse_stale_writers() -> Result<()> {
    let stale = crate::pause::stale_writers();
    if !stale.is_empty() {
        let list: Vec<String> = stale
            .iter()
            .map(|w| format!("{} ({})", w.pid, w.exe))
            .collect();
        return Err(Error::Invalid(format!(
            "writers that predate the write pause are running and would not stop: {}; end or restart them first \
             (for an argus-mcp server, restart its AI session)",
            list.join(", ")
        )));
    }
    Ok(())
}

/// The guarded procedure for a store in use:
/// pre-flight; refuse pre-pause writers; backup-before-migrate with an executed restore check;
/// write pause and drain; the migration transaction; post-migration invariants; pause lifted.
/// Returns a JSON report. Nothing is written to the store unless every gate before it passed.
pub fn migrate_live(store: &std::path::Path, opts: &LiveOptions) -> Result<serde_json::Value> {
    let mut db = crate::Db::open(store)?;
    let pre = preflight(&db.conn, MIGRATIONS)?;
    if !pre.ok {
        return Err(Error::Invalid(format!(
            "migration refused by pre-flight: {}",
            pre.problems.join("; ")
        )));
    }
    if pre.pending.is_empty() {
        return Ok(
            serde_json::json!({ "store": store.display().to_string(), "version": pre.version, "changed": false }),
        );
    }
    refuse_stale_writers()?;
    let manifest = crate::backup::backup(store, &opts.backup_dir)?;
    if !manifest.ok {
        return Err(Error::Invalid(format!(
            "backup-before-migrate failed its invariants: {:?}",
            manifest.failures
        )));
    }
    let restore = crate::backup::restore_check(
        std::path::Path::new(&manifest.backup),
        &opts.tmp_dir,
        store,
        false,
    )?;
    if restore["ok"] != serde_json::Value::Bool(true) {
        return Err(Error::Invalid(format!(
            "restore check of the pre-migration backup failed: {restore}"
        )));
    }
    let guard = crate::pause::PauseGuard::acquire_at(&opts.pause_marker).map_err(|e| {
        Error::Invalid(format!(
            "cannot set the write pause {}: {e} (is another maintenance run active?)",
            opts.pause_marker.display()
        ))
    })?;
    std::thread::sleep(opts.drain);
    refuse_stale_writers()?;
    let (n, c): (i64, i64) = db.conn.query_row(
        "SELECT coalesce(max(id),0), count(*) FROM events",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (d1_at_pause, _) = crate::backup::event_digest(&db.conn, Some(n))?;
    let size_before = std::fs::metadata(store)?.len();
    let report = migrate(&mut db.conn, crate::now())?;
    let post = crate::backup::invariants(&db.conn, true, Some(n))?;
    let failures = crate::backup::invariant_failures(&post);
    let backup_max = manifest
        .invariants
        .get("max_id")
        .and_then(serde_json::Value::as_i64);
    let (d1_backup_range, _) = crate::backup::event_digest(&db.conn, backup_max)?;
    let checks = serde_json::json!({
        "events_at_pause": c,
        "max_id_at_pause": n,
        "d1_through_pause_unchanged": post.get("digest_d1").and_then(serde_json::Value::as_str) == Some(d1_at_pause.as_str()),
        "d1_through_backup_equals_manifest": manifest.invariants.get("digest_d1").and_then(serde_json::Value::as_str) == Some(d1_backup_range.as_str()),
        "events_now": post.get("events"),
        "invariant_failures": failures,
        "user_version": post.get("user_version"),
        "schema_version": post.get("schema_version"),
    });
    let ok = failures.is_empty()
        && checks["d1_through_pause_unchanged"] == serde_json::Value::Bool(true)
        && checks["d1_through_backup_equals_manifest"] == serde_json::Value::Bool(true);
    let dropped = guard.dropped();
    // A store that failed its post-migration checks stays paused: writers must not resume on it.
    // The operator restores the pre-migration backup or investigates, then removes the marker.
    let pause_kept = !ok;
    if pause_kept {
        std::mem::forget(guard);
    } else {
        drop(guard);
    }
    let size_after = std::fs::metadata(store)?.len();
    Ok(serde_json::json!({
        "store": store.display().to_string(),
        "backup": manifest.backup,
        "backup_sha256": manifest.sha256,
        "restore_check": restore["ok"],
        "migration": report,
        "post_checks": checks,
        "dropped_during_pause": dropped,
        "pause_kept": pause_kept,
        "recovery": if pause_kept {
            format!("the store failed its post-migration checks and stays paused ({}); restore {} \
                     (`argus backup restore-check`, then copy it into place), then remove the marker", opts.pause_marker.display(), manifest.backup)
        } else {
            String::new()
        },
        "store_bytes_before": size_before,
        "store_bytes_after": size_after,
        "ok": ok,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migration_files_are_ordered_and_contiguous() {
        for (i, m) in MIGRATIONS.iter().enumerate() {
            assert_eq!(m.version, i as i64 + 1);
            assert!(
                m.name.starts_with(&format!("{:04}-", m.version)),
                "{}",
                m.name
            );
        }
    }

    #[test]
    fn uid_precondition_uses_the_declared_expression() {
        let v2 = MIGRATIONS.iter().find(|m| m.version == 2).unwrap();
        assert!(v2.sql.contains(&format!(
            "event_uid TEXT GENERATED ALWAYS AS ({EVENT_UID_EXPR}) VIRTUAL"
        )));
        assert!(v2
            .preconditions
            .iter()
            .any(|(_, q)| q.contains(EVENT_UID_EXPR)));
    }

    #[test]
    fn normalisation_ignores_comments_and_spacing_only() {
        let a = "CREATE TABLE t (\n  a INTEGER, -- note\n  b TEXT\n)";
        let b = "CREATE TABLE t(a INTEGER,b TEXT)";
        assert_eq!(normalize_sql(a), normalize_sql(b));
        assert_ne!(
            normalize_sql("CREATE TABLE t(a INTEGER)"),
            normalize_sql("CREATE TABLE t(a TEXT)")
        );
    }

    #[test]
    fn fresh_store_gets_every_migration_and_a_repeat_is_a_no_op() {
        let mut c = Connection::open_in_memory().unwrap();
        let r = migrate(&mut c, 100).unwrap();
        assert_eq!((r.from_version, r.to_version), (0, latest()));
        assert!(r.applied.iter().all(|a| a.mode == "applied"));
        let again = migrate(&mut c, 200).unwrap();
        assert!(!again.changed);
        let uv: i64 = c
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(uv, latest());
        let sv: String = c
            .query_row(
                "SELECT value FROM meta WHERE key='schema_version'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(sv, latest().to_string());
        assert!(preflight(&c, MIGRATIONS).unwrap().ok);
    }

    #[test]
    fn pre_runner_store_is_adopted_then_upgraded() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(MIGRATIONS[0].sql).unwrap();
        assert_eq!(state(&c).unwrap(), State::PreRunner);
        let r = migrate(&mut c, 7).unwrap();
        assert_eq!(r.applied[0].mode, "adopted");
        assert_eq!(r.applied[0].version, 1);
        assert_eq!(current_version(&c).unwrap(), latest());
    }

    #[test]
    fn pre_runner_store_that_differs_from_the_baseline_is_refused() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(MIGRATIONS[0].sql).unwrap();
        c.execute_batch("CREATE INDEX stray ON events(source)")
            .unwrap();
        let p = preflight(&c, MIGRATIONS).unwrap();
        assert!(!p.ok && !p.structure_matches);
        assert!(p.structure_diff.iter().any(|d| d.contains("stray")));
        assert!(migrate(&mut c, 1).is_err());
        assert_eq!(state(&c).unwrap(), State::PreRunner, "nothing written");
    }

    #[test]
    fn an_edited_migration_is_refused() {
        let mut c = Connection::open_in_memory().unwrap();
        migrate(&mut c, 1).unwrap();
        c.execute(
            &format!("UPDATE {LEDGER} SET checksum = 'x' WHERE version = 1"),
            [],
        )
        .unwrap();
        let p = preflight(&c, MIGRATIONS).unwrap();
        assert!(!p.ok);
        assert_eq!(p.checksum_mismatches.len(), 1);
    }

    #[test]
    fn a_failure_anywhere_leaves_the_previous_version_untouched() {
        for stage in [Stage::AfterMigration(2), Stage::BeforeCommit] {
            let mut c = Connection::open_in_memory().unwrap();
            c.execute_batch(MIGRATIONS[0].sql).unwrap();
            let before = structure(&c, false).unwrap();
            let err = migrate_with(&mut c, MIGRATIONS, 1, &mut |s| {
                if s == stage {
                    Err(Error::Invalid("injected".into()))
                } else {
                    Ok(())
                }
            });
            assert!(err.is_err());
            assert_eq!(
                structure(&c, false).unwrap(),
                before,
                "{stage:?}: structure rolled back"
            );
            assert_eq!(state(&c).unwrap(), State::PreRunner);
            let uv: i64 = c
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(uv, 0);
        }
    }

    #[test]
    fn duplicate_uids_refuse_before_anything_is_written() {
        let mut c = Connection::open_in_memory().unwrap();
        c.execute_batch(MIGRATIONS[0].sql).unwrap();
        for _ in 0..2 {
            c.execute(
                "INSERT INTO events(ts,kind,source,confidence,payload) VALUES (1,'note','hook:x','high','{\"event_uid\":\"u1\"}')",
                [],
            )
            .unwrap();
        }
        // An ai: row with the same uid is namespaced, so it does not collide with a trusted one.
        c.execute(
            "INSERT INTO events(ts,kind,source,confidence,payload) VALUES (1,'note','ai:mcp','low','{\"event_uid\":\"u2\"}')",
            [],
        )
        .unwrap();
        c.execute(
            "INSERT INTO events(ts,kind,source,confidence,payload) VALUES (1,'note','hook:x','high','{\"event_uid\":\"u2\"}')",
            [],
        )
        .unwrap();
        let p = preflight(&c, MIGRATIONS).unwrap();
        assert_eq!(
            p.precondition_failures.len(),
            1,
            "{:?}",
            p.precondition_failures
        );
        assert!(
            p.precondition_failures[0].contains(": 1"),
            "only u1 collides"
        );
        assert!(migrate(&mut c, 1).is_err());
    }

    #[test]
    fn newer_store_than_binary_is_refused() {
        let mut c = Connection::open_in_memory().unwrap();
        migrate(&mut c, 1).unwrap();
        let p = preflight(&c, &MIGRATIONS[..1]).unwrap();
        assert!(!p.ok);
    }

    fn live_opts(dir: &std::path::Path) -> LiveOptions {
        LiveOptions {
            backup_dir: dir.join("bk"),
            tmp_dir: dir.join("tmp"),
            pause_marker: dir.join("write.pause"),
            drain: std::time::Duration::from_millis(10),
        }
    }

    #[test]
    fn live_procedure_backs_up_migrates_and_releases_the_pause() {
        let mut d = std::env::temp_dir();
        d.push(format!("argus-migrate-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let store = d.join("a.sqlite3");
        Connection::open(&store)
            .unwrap()
            .execute_batch(MIGRATIONS[0].sql)
            .unwrap();
        let opts = live_opts(&d);
        let r = migrate_live(&store, &opts).unwrap();
        assert_eq!(r["ok"], true, "{r}");
        assert_eq!(r["restore_check"], true);
        assert_eq!(r["pause_kept"], false);
        assert!(
            !opts.pause_marker.exists(),
            "pause released after a passing run"
        );
        assert!(std::path::Path::new(r["backup"].as_str().unwrap()).exists());
        // a second run changes nothing and takes no backup
        let again = migrate_live(&store, &opts).unwrap();
        assert_eq!(again["changed"], false);
        // a held pause refuses the run before any write
        let c = Connection::open(&store).unwrap();
        c.execute_batch("DROP TABLE schema_migration; PRAGMA user_version = 0")
            .unwrap();
        drop(c);
        std::fs::write(&opts.pause_marker, "").unwrap();
        let err = migrate_live(&store, &opts);
        assert!(
            err.is_err(),
            "refused: pre-flight finds the structure changed, or the pause is held"
        );
        std::fs::remove_dir_all(&d).unwrap();
    }
}
