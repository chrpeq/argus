//! Configuration, the scheduled runner and the model-absent path through the real binary: an
//! invalid configuration is a named error before any verb acts; `argus sync` indexes the
//! configured roots, records its success for `health`, and degrades to lexical-only when the
//! embedding model is not installed; `search --hybrid` refuses with a named error without the
//! model while plain `search` and `find` still answer; a malformed hook input leaves a
//! payload-free refusal record, spooled while the store is missing. Every path is disposable.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        // `argus sync` seals the ANN index it builds when the process may (root, or
        // CAP_LINUX_IMMUTABLE); clear the flag first so the directory can be removed.
        let _ = Command::new("chattr")
            .arg("-R")
            .arg("-i")
            .arg(&self.0)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> (PathBuf, Scratch) {
    let d = std::env::temp_dir().join(format!("argus-cfg-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    (d.clone(), Scratch(d))
}

/// A configuration whose every path lies in `dir`, with `roots` as the corpus.
fn write_config(dir: &Path, roots: &[&Path]) -> PathBuf {
    let config = serde_json::json!({
        "version": 1,
        "state_dir": dir.join("state"),
        "cache_dir": dir.join("cache"),
        "log_dir": dir.join("log"),
        "capture_policy": dir.join("capture.json"),
        "corpus": {"roots": roots},
        "health": {"units": {}, "capture_sources": ["hook:claude"]},
    });
    let p = dir.join("argus.json");
    fs::write(&p, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    p
}

fn argus(config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_argus"))
        .args(args)
        .env("ARGUS_CONFIG", config)
        .env_remove("ARGUS_DB")
        .env_remove("ARGUS_STATE_DIR")
        .env_remove("ARGUS_MODEL_DIR")
        .output()
        .unwrap()
}

fn json(o: &Output) -> serde_json::Value {
    assert!(
        o.status.success(),
        "exit {:?}: {}",
        o.status.code(),
        String::from_utf8_lossy(&o.stderr)
    );
    serde_json::from_slice(&o.stdout).unwrap()
}

#[test]
fn an_invalid_configuration_stops_every_verb_with_a_named_error() {
    let (dir, _s) = scratch("bad");
    let config = dir.join("argus.json");
    fs::write(&config, r#"{"version":1,"stat_dir":"/x"}"#).unwrap();
    for args in [
        &["config"][..],
        &["stats"],
        &["sync"],
        &["migrate", "--init"],
    ] {
        let o = argus(&config, args);
        assert_eq!(o.status.code(), Some(78), "{args:?} is EX_CONFIG");
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(
            err.contains("config:") && err.contains(&config.display().to_string()),
            "{err}"
        );
        assert_eq!(err.matches("config:").count(), 1, "one prefix: {err}");
        assert_eq!(
            err.matches("fix the file named here").count(),
            1,
            "one hint: {err}"
        );
    }
    // capture never fails the harness, even on a broken configuration
    let mut child = Command::new(env!("CARGO_BIN_EXE_argus"))
        .args(["capture", "claude", "--event", "SessionStart"])
        .env("ARGUS_CONFIG", &config)
        .env("ARGUS_CAPTURE_LOG", dir.join("capture.log"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"session_id":"s1","cwd":"/srv"}"#)
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert!(o.status.success() && o.stdout.is_empty() && o.stderr.is_empty());
    let log = fs::read_to_string(dir.join("capture.log")).unwrap();
    assert!(log.contains("outcome=refused: config"), "{log}");
}

#[test]
fn the_configuration_in_force_is_printed_with_derived_paths() {
    let (dir, _s) = scratch("show");
    let config = write_config(&dir, &[]);
    let c = json(&argus(&config, &["config"]));
    assert_eq!(c["source"], config.display().to_string());
    assert_eq!(
        c["db"],
        dir.join("state/argus.sqlite3").display().to_string()
    );
    assert_eq!(
        c["model_dir"],
        dir.join("cache/models/bge-small-en-v1.5")
            .display()
            .to_string()
    );
}

#[test]
fn sync_indexes_the_roots_degrades_without_the_model_and_feeds_health() {
    let (dir, _s) = scratch("sync");
    let corpus = dir.join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(
        corpus.join("backup.md"),
        "# Backups\nRestore a verified copy.",
    )
    .unwrap();
    fs::write(
        corpus.join("timers.md"),
        "# Timers\nThe sync timer runs often.",
    )
    .unwrap();
    let config = write_config(&dir, &[&corpus]);
    json(&argus(&config, &["migrate", "--init"]));
    json(&argus(&config, &["ann-init"]));

    let report = json(&argus(&config, &["--json", "sync"]));
    assert_eq!(report["mode"], "sync");
    assert_eq!(report["index"]["indexed"], 2, "{report}");
    assert!(
        report["embedded"].is_null(),
        "model absent: no vectors, no failure: {report}"
    );
    let log = fs::read_to_string(dir.join("log/sync.log")).unwrap();
    assert!(log.contains("embed skipped: model unavailable"), "{log}");
    assert!(dir.join("state/sync-success.json").is_file());

    let health = json(&argus(&config, &["health"]));
    assert!(
        health["components"]["projection"]["last_successful_sync_at"].is_i64(),
        "the canonical store reads the runner's success record: {health}"
    );
    assert_eq!(health["components"]["vector"]["state"], "pending");

    let deep = json(&argus(&config, &["--json", "sync", "--deep"]));
    assert_eq!(deep["integrity"], "ok", "{deep}");
    assert_eq!(deep["reconciled"]["checked"], 2);
    let integrity: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("state/integrity-status.json")).unwrap())
            .unwrap();
    assert_eq!(integrity["result"], "ok");
    let health = json(&argus(&config, &["health"]));
    assert_eq!(health["components"]["ledger"]["integrity"], "ok");
}

#[test]
fn hybrid_search_needs_the_model_and_lexical_search_still_answers() {
    let (dir, _s) = scratch("model");
    let corpus = dir.join("corpus");
    fs::create_dir_all(&corpus).unwrap();
    fs::write(
        corpus.join("restore.md"),
        "# Restore\nRestore the ledger from a backup.",
    )
    .unwrap();
    let config = write_config(&dir, &[&corpus]);
    json(&argus(&config, &["migrate", "--init"]));
    json(&argus(
        &config,
        &["--json", "index", corpus.to_str().unwrap()],
    ));

    let o = argus(&config, &["--json", "search", "--hybrid", "restore ledger"]);
    assert_eq!(o.status.code(), Some(69), "EX_UNAVAILABLE");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("model unavailable") && err.contains("onnx/model.onnx"),
        "{err}"
    );
    assert!(o.stdout.is_empty());

    let hits = json(&argus(&config, &["--json", "search", "restore ledger"]));
    assert_eq!(hits.as_array().unwrap().len(), 1);
    assert!(hits[0]["path"].as_str().unwrap().ends_with("restore.md"));

    let page = json(&argus(&config, &["--json", "find", "restore ledger"]));
    assert_eq!(page["degraded"], true);
    assert_eq!(page["total"], 1);

    let o = argus(&config, &["embed"]);
    assert_eq!(o.status.code(), Some(69));
    assert!(String::from_utf8_lossy(&o.stderr).contains("model unavailable"));
}

#[test]
fn a_malformed_hook_input_is_spooled_as_a_payload_free_refusal() {
    let (dir, _s) = scratch("refusal");
    let config = write_config(&dir, &[]);
    let capture = |input: &[u8]| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_argus"))
            .args(["capture", "codex", "--event", "PostToolUse"])
            .env("ARGUS_CONFIG", &config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        let o = child.wait_with_output().unwrap();
        assert!(o.status.success() && o.stdout.is_empty() && o.stderr.is_empty());
    };
    // the store does not exist yet: the refusal waits in the spool, never the raw input
    capture(b"\xff\xfe secret-ish {{{ not json");
    let spool: Vec<PathBuf> = fs::read_dir(dir.join("state/spool"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    assert_eq!(spool.len(), 1);
    let text = fs::read_to_string(&spool[0]).unwrap();
    assert!(
        text.contains("capture.refused") && !text.contains("secret-ish"),
        "{text}"
    );

    json(&argus(&config, &["migrate", "--init"]));
    let drained = json(&argus(&config, &["--json", "spool", "--drain"]));
    assert_eq!(drained["delivered"], 1);
    let page = json(&argus(&config, &["--json", "events", "--kind", "capture"]));
    assert_eq!(page["total"], 1);
    assert_eq!(page["items"][0]["kind"], "capture.refused");
    assert_eq!(page["items"][0]["source"], "hook:codex");
}
