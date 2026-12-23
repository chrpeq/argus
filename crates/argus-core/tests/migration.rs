//! Schema migration from the version-1 fixture.
//!
//! Starts from `test/fixture/schema-v1.sql`, the synthetic store with every v1 edge case, and
//! proves: a clean upgrade with zero event change and the hot fields derived exactly as the
//! payload says; a repeat run that changes nothing; a process killed in the middle of the migration
//! transaction leaving the store exactly at version 1; and a fresh `--init` store equal in
//! structure to the upgraded one.

use std::path::{Path, PathBuf};
use std::process::Command;

use argus_core::{backup, migrate, Db};
use rusqlite::Connection;

const FIXTURE: &str = include_str!("../../../test/fixture/schema-v1.sql");

struct Cleanup(PathBuf);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> (PathBuf, Cleanup) {
    let mut d = std::env::temp_dir();
    d.push(format!("argus-migration-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    (d.clone(), Cleanup(d))
}

fn fixture_store(dir: &Path) -> PathBuf {
    let p = dir.join("argus.sqlite3");
    Connection::open(&p)
        .unwrap()
        .execute_batch(FIXTURE)
        .unwrap();
    p
}

fn d1(p: &Path) -> (String, i64) {
    backup::event_digest(&Connection::open(p).unwrap(), None).unwrap()
}

#[test]
fn v1_fixture_upgrades_with_zero_event_change_and_correct_hot_fields() {
    let (dir, _c) = scratch("upgrade");
    let p = fixture_store(&dir);
    let before = d1(&p);
    let pre = migrate::preflight(&Connection::open(&p).unwrap(), migrate::MIGRATIONS).unwrap();
    assert!(pre.ok, "{:?}", pre.problems);
    assert_eq!(pre.state, "pre-runner");
    let mut db = Db::open(&p).unwrap();
    let r = migrate::migrate(&mut db.conn, 1_760_000_000).unwrap();
    assert_eq!((r.from_version, r.to_version), (1, 3));
    assert_eq!(
        r.applied
            .iter()
            .map(|a| a.mode.as_str())
            .collect::<Vec<_>>(),
        ["adopted", "applied", "applied"]
    );
    assert_eq!(
        d1(&p),
        before,
        "every event row is byte-identical after the upgrade"
    );

    let c = &db.conn;
    let one = |q: &str| c.query_row(q, [], |r| r.get::<_, i64>(0)).unwrap();
    // generated values equal independent SQL over the payload
    assert_eq!(
        one("SELECT count(*) FROM events WHERE session IS NOT NULL"),
        one("SELECT count(*) FROM events WHERE json_valid(payload) AND json_extract(payload,'$.session') IS NOT NULL")
    );
    assert_eq!(
        one("SELECT count(*) FROM events WHERE scope IS NOT NULL"),
        one("SELECT count(*) FROM events WHERE json_valid(payload) AND json_extract(payload,'$.scope') IS NOT NULL")
    );
    assert_eq!(
        one("SELECT count(*) FROM events WHERE substr(source,1,3)='ai:' AND actor_class <> 'ai'"),
        0
    );
    assert_eq!(
        one("SELECT count(*) FROM events WHERE source='hook:zsh' AND actor_class <> 'human'"),
        0
    );
    assert_eq!(
        one("SELECT count(*) FROM events WHERE actor_class IS NULL"),
        0
    );
    assert_eq!(
        one("SELECT count(*) FROM events WHERE status IS NOT NULL"),
        one("SELECT count(*) FROM events WHERE (json_valid(payload) AND json_type(payload,'$.status')='text') \
             OR kind='cmd.fail' OR (json_valid(payload) AND json_type(payload,'$.exit')='integer')")
    );
    assert_eq!(
        one("SELECT count(*) FROM events WHERE duration_ms IS NOT NULL"),
        one("SELECT count(*) FROM events WHERE json_valid(payload) AND (json_type(payload,'$.duration_ms') IN ('integer','real') \
             OR json_type(payload,'$.ms') IN ('integer','real'))")
    );
    let integrity: String = c
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    assert_eq!(one("SELECT count(*) FROM pragma_foreign_key_check"), 0);
    assert_eq!(one("PRAGMA user_version"), 3);
    // the session timeline uses its partial index
    let plan: String = c
        .query_row("EXPLAIN QUERY PLAN SELECT id FROM events WHERE session = 'x' ORDER BY id DESC LIMIT 20", [], |r| r.get(3))
        .unwrap();
    assert!(plan.contains("idx_events_session"), "{plan}");

    // repeat run: nothing pending, nothing changed
    let again = migrate::migrate(&mut db.conn, 1_760_000_001).unwrap();
    assert!(!again.changed);
    assert_eq!(d1(&p), before);
}

#[test]
fn v3_classifies_all_hook_prompts_without_trusting_ai_payloads() {
    let db = Db::open_memory().unwrap();
    for (source, kind, payload, want) in [
        ("hook:codex", "ai.turn", "{}", "human"),
        ("hook:claude", "ai.turn", "{}", "human"),
        ("hook:future", "ai.turn", "{}", "human"),
        ("hook:future", "ai.tool", "{}", "ai"),
        ("ai:mcp", "ai.turn", r#"{"actor_class":"human"}"#, "ai"),
    ] {
        db.conn
            .execute(
                "INSERT INTO events(ts,kind,source,confidence,payload) VALUES (1,?1,?2,'high',?3)",
                rusqlite::params![kind, source, payload],
            )
            .unwrap();
        let got: String = db
            .conn
            .query_row(
                "SELECT actor_class_resolved FROM events ORDER BY id DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(got, want, "{source} {kind}");
    }
}

#[test]
fn fresh_init_and_upgraded_fixture_have_the_same_structure() {
    let (dir, _c) = scratch("fresh");
    let up = fixture_store(&dir);
    migrate::migrate(&mut Connection::open(&up).unwrap(), 1).unwrap();
    let fresh = dir.join("fresh.sqlite3");
    let db = Db::create(&fresh).unwrap();
    assert_eq!(
        migrate::structure(&db.conn, false).unwrap(),
        migrate::structure(&Connection::open(&up).unwrap(), false).unwrap()
    );
    assert!(Db::create(&fresh).is_err(), "create never overwrites");
    assert!(
        Db::open(dir.join("absent.sqlite3")).is_err(),
        "a missing store is not recreated"
    );
    assert!(!dir.join("absent.sqlite3").exists());
}

#[test]
fn duplicate_adapter_delivery_is_refused_after_upgrade() {
    let (dir, _c) = scratch("uid");
    let p = fixture_store(&dir);
    let mut c = Connection::open(&p).unwrap();
    migrate::migrate(&mut c, 1).unwrap();
    let payload =
        r#"{"eventHash":"c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0"}"#;
    let ins = "INSERT INTO events(ts,kind,source,confidence,payload) VALUES (1,'tracker.transition','adapter:tracker','high',?1)";
    c.execute(ins, [payload]).unwrap();
    let err = c.execute(ins, [payload]).unwrap_err().to_string();
    assert!(
        err.contains("UNIQUE constraint failed: events.event_uid"),
        "{err}"
    );
    // an AI row cannot occupy that key
    c.execute(
        "INSERT INTO events(ts,kind,source,confidence,payload) VALUES (1,'note','ai:mcp','low',?1)",
        [r#"{"event_uid":"adapter:tracker:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#],
    )
    .unwrap();
    c.execute(
        ins,
        [r#"{"eventHash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#],
    )
    .unwrap();
}

/// Child half of the kill test: run the migration and abort the process mid-transaction.
#[test]
fn kill_child() {
    let Some(path) = std::env::var_os("ARGUS_MIGRATION_KILL_CHILD") else {
        return;
    };
    let mut c = Connection::open(path).unwrap();
    let _ = migrate::migrate_with(&mut c, migrate::MIGRATIONS, 1, &mut |s| {
        if s == migrate::Stage::BeforeCommit {
            std::process::abort();
        }
        Ok(())
    });
    unreachable!("the hook aborts the process");
}

#[test]
fn a_process_killed_inside_the_migration_leaves_version_1_intact() {
    let (dir, _c) = scratch("kill");
    let p = fixture_store(&dir);
    Connection::open(&p)
        .unwrap()
        .execute_batch("PRAGMA journal_mode=WAL")
        .unwrap();
    let before_d1 = d1(&p);
    let before_structure = migrate::structure(&Connection::open(&p).unwrap(), false).unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "kill_child", "--nocapture", "--test-threads=1"])
        .env("ARGUS_MIGRATION_KILL_CHILD", &p)
        .status()
        .unwrap();
    assert!(!status.success(), "the child must have been killed");
    let c = Connection::open(&p).unwrap();
    let integrity: String = c
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .unwrap();
    assert_eq!(integrity, "ok");
    assert_eq!(
        migrate::state(&c).unwrap(),
        migrate::State::PreRunner,
        "no ledger committed"
    );
    assert_eq!(
        migrate::structure(&c, false).unwrap(),
        before_structure,
        "no DDL committed"
    );
    assert_eq!(d1(&p), before_d1);
    drop(c);
    // and a clean re-run succeeds
    let r = migrate::migrate(&mut Connection::open(&p).unwrap(), 2).unwrap();
    assert_eq!(r.to_version, 3);
}

#[test]
fn a_store_newer_than_this_binary_is_never_written() {
    let (dir, _c) = scratch("newer");
    let p = dir.join("new.sqlite3");
    drop(Db::create(&p).unwrap());
    Connection::open(&p)
        .unwrap()
        .execute_batch("PRAGMA user_version = 99")
        .unwrap();
    let e = Db::open(&p).err().expect("refused");
    assert!(matches!(e, argus_core::Error::Unavailable(_)), "{e}");
    assert_eq!(e.exit_code(), 69);
    let pre = migrate::preflight(&Connection::open(&p).unwrap(), migrate::MIGRATIONS).unwrap();
    assert!(!pre.ok, "migrate refuses too");
}
