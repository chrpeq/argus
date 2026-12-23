//! `argus capture` — the hook adapters' verb: every
//! supported event normalises into the capture contract, the verb never fails the harness or
//! writes to its stdout, a contended or missing store spools instead of losing the event, and a
//! duplicate delivery is stored once.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> (PathBuf, Scratch) {
    let mut d = std::env::temp_dir();
    d.push(format!("argus-cli-hook-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    (d.clone(), Scratch(d))
}

fn cmd(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_argus"));
    c.arg("--db")
        .arg(dir.join("argus.sqlite3"))
        .env("ARGUS_PAUSE", dir.join("write.pause"))
        .env("ARGUS_CAPTURE_POLICY", dir.join("capture.json"))
        .env("ARGUS_SPOOL", dir.join("spool"))
        .env("ARGUS_CAPTURE_LOG", dir.join("capture.log"))
        .env("ARGUS_CONFIG", CONFIG)
        .env("ARGUS_STATE_DIR", dir)
        .env("ARGUS_LOG_DIR", dir.join("log"))
        .env("ARGUS_CACHE_DIR", dir.join("cache"));
    c
}

/// The shared test configuration; every other path points into the disposable directory.
const CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test/fixture/config.json"
);

fn capture(dir: &Path, harness: &str, event: &str, json: &str) -> Output {
    let mut child = cmd(dir)
        .args(["capture", harness, "--event", event])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(json.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn events(dir: &Path) -> Vec<serde_json::Value> {
    let o = cmd(dir)
        .args(["--json", "tail", "-n", "1000"])
        .output()
        .unwrap();
    serde_json::from_slice(&o.stdout).unwrap()
}

fn init(dir: &Path) {
    assert!(cmd(dir)
        .args(["migrate", "--init"])
        .output()
        .unwrap()
        .status
        .success());
}

#[test]
fn every_supported_claude_event_is_captured_silently() {
    let (dir, _s) = scratch("claude");
    init(&dir);
    let base = r#""session_id":"0123456789abcdef","cwd":"/srv/projects/argus","prompt_id":"p1""#;
    let cases = [
        ("SessionStart", format!(r#"{{{base},"source":"startup"}}"#)),
        (
            "UserPromptSubmit",
            format!(r#"{{{base},"prompt":"hello"}}"#),
        ),
        (
            "PostToolUse",
            format!(
                r#"{{{base},"tool_name":"Bash","tool_use_id":"t1","tool_input":{{"command":"ls"}},"tool_response":{{"stdout":"x"}}}}"#
            ),
        ),
        (
            "PostToolUseFailure",
            format!(
                r#"{{{base},"tool_name":"Bash","tool_use_id":"t2","tool_input":{{"command":"false"}},"error":"exit 1","exit_code":1}}"#
            ),
        ),
        (
            "PostToolUse",
            format!(
                r#"{{{base},"tool_name":"Read","tool_use_id":"t3","tool_input":{{"file_path":"/etc/hosts"}},"tool_response":{{}}}}"#
            ),
        ),
        (
            "SubagentStart",
            format!(r#"{{{base},"agent_id":"a1","agent_type":"Explore"}}"#),
        ),
        (
            "SubagentStop",
            format!(r#"{{{base},"agent_id":"a1","agent_type":"Explore"}}"#),
        ),
        ("PreCompact", format!(r#"{{{base},"trigger":"auto"}}"#)),
        ("Stop", format!(r#"{{{base},"stop_hook_active":false}}"#)),
        ("SessionEnd", format!(r#"{{{base},"reason":"other"}}"#)),
    ];
    for (event, json) in &cases {
        let o = capture(&dir, "claude", event, json);
        assert!(o.status.success(), "{event}");
        assert!(
            o.stdout.is_empty(),
            "{event}: stdout reaches the model on prompt and session events"
        );
    }
    let rows = events(&dir);
    assert_eq!(rows.len(), cases.len());
    let kinds: Vec<&str> = rows
        .iter()
        .rev()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            "ai.session",
            "ai.turn",
            "cmd.run",
            "cmd.fail",
            "ai.tool",
            "ai.subagent",
            "ai.subagent",
            "ai.compact",
            "ai.stop",
            "ai.session"
        ]
    );
    let fail: serde_json::Value = serde_json::from_str(
        rows.iter().find(|r| r["kind"] == "cmd.fail").unwrap()["payload"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        (fail["status"].as_str(), fail["exit"].as_i64()),
        (Some("fail"), Some(1))
    );
    assert!(rows.iter().all(|r| r["source"] == "hook:claude"));
    // a pre-tool event is deliberately not captured, and garbage never fails the harness
    assert!(capture(
        &dir,
        "claude",
        "PreToolUse",
        &format!(r#"{{{base},"tool_name":"Bash"}}"#)
    )
    .status
    .success());
    let o = capture(&dir, "claude", "PostToolUse", "{not json");
    assert!(o.status.success() && o.stdout.is_empty());
    let o = capture(&dir, "mystery", "PostToolUse", "{}");
    assert!(o.status.success());
    // the unparseable input leaves one payload-free refusal record; an unknown harness, which
    // has no source to record under, only a log line
    let rows = events(&dir);
    assert_eq!(rows.len(), cases.len() + 1);
    assert_eq!(rows[0]["kind"], "capture.refused");
    let refused: serde_json::Value =
        serde_json::from_str(rows[0]["payload"].as_str().unwrap()).unwrap();
    assert_eq!(
        (
            refused["reason"].as_str(),
            refused["hook_event"].as_str(),
            refused["input_bytes"].as_i64()
        ),
        (Some("not-json"), Some("PostToolUse"), Some(9))
    );
    assert!(!rows[0]["payload"].as_str().unwrap().contains("not json"));
    let log = std::fs::read_to_string(dir.join("capture.log")).unwrap();
    assert!(log.contains("refused: hook input is not JSON") && log.contains("unknown harness"));
}

#[test]
fn duplicate_delivery_is_stored_once() {
    let (dir, _s) = scratch("dup");
    init(&dir);
    let json = r#"{"session_id":"c1","cwd":"/","tool_name":"shell","call_id":"call_1","tool_input":{"command":["bash","-lc","ls"]},"tool_response":{"exit_code":0}}"#;
    for _ in 0..3 {
        assert!(capture(&dir, "codex", "PostToolUse", json).status.success());
    }
    assert_eq!(events(&dir).len(), 1);
}

#[test]
fn a_busy_or_missing_store_spools_and_the_spool_drains_in_order() {
    let (dir, _s) = scratch("spool");
    // missing store: the event waits in the spool and no store is created
    let z = |n: i64| {
        cmd(&dir)
            .args([
                "capture",
                "zsh",
                "--event",
                "command",
                "--cmd",
                &format!("echo {n}"),
                "--cwd",
                "/srv/ops",
                "--exit",
                "0",
                "--seq",
                &n.to_string(),
                "--session",
                "zsh-1",
            ])
            .output()
            .unwrap()
    };
    assert!(z(1).status.success());
    assert!(!dir.join("argus.sqlite3").exists());
    assert_eq!(std::fs::read_dir(dir.join("spool")).unwrap().count(), 1);
    init(&dir);
    // busy store: a writer holds the lock past the capture timeout
    let holder = std::process::Command::new("python3")
        .args(["-c", &format!("import sqlite3,time;c=sqlite3.connect('{}');c.execute('BEGIN IMMEDIATE');time.sleep(3)", dir.join("argus.sqlite3").display())])
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(400));
    let t0 = std::time::Instant::now();
    assert!(z(2).status.success());
    assert!(
        t0.elapsed() < std::time::Duration::from_millis(2_900),
        "the capture gives up well inside the hook timeout"
    );
    let mut holder = holder;
    holder.wait().unwrap();
    // next capture drains the spool first, so arrival order is kept
    assert!(z(3).status.success());
    let cmds: Vec<String> = events(&dir)
        .iter()
        .rev()
        .map(|r| {
            serde_json::from_str::<serde_json::Value>(r["payload"].as_str().unwrap()).unwrap()
                ["cmd"]
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    assert_eq!(cmds, ["echo 1", "echo 2", "echo 3"]);
    let o = cmd(&dir).args(["spool"]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("\"pending\": 0"));
    let log = std::fs::read_to_string(dir.join("capture.log")).unwrap();
    assert!(log.matches("outcome=spooled").count() >= 2);
}

#[test]
fn concurrent_drainers_never_lose_an_event() {
    // a backlog, then many simultaneous captures and a timer drain racing
    // over the same spool files; every event must end up stored exactly once.
    let (dir, _s) = scratch("race");
    let z = |n: usize| {
        cmd(&dir)
            .args([
                "capture",
                "zsh",
                "--event",
                "command",
                "--cmd",
                &format!("echo {n}"),
                "--cwd",
                "/srv/ops",
                "--exit",
                "0",
                "--seq",
                &n.to_string(),
                "--session",
                "zsh-race",
            ])
            .spawn()
            .unwrap()
    };
    for n in 0..30 {
        assert!(z(n).wait().unwrap().success()); // no store yet: all 30 spool
    }
    init(&dir);
    for _round in 0..3 {
        let mut kids: Vec<std::process::Child> = Vec::new();
        let base = 100 + 100 * _round;
        for n in base..base + 12 {
            kids.push(z(n));
        }
        kids.push(
            cmd(&dir)
                .args(["spool", "--drain"])
                .stdout(std::process::Stdio::null())
                .spawn()
                .unwrap(),
        );
        for mut k in kids {
            assert!(k.wait().unwrap().success());
        }
    }
    assert!(cmd(&dir)
        .args(["spool", "--drain"])
        .output()
        .unwrap()
        .status
        .success());
    assert_eq!(
        events(&dir).len(),
        30 + 36,
        "every backlog and racing event stored once"
    );
    let log = std::fs::read_to_string(dir.join("capture.log")).unwrap_or_default();
    assert!(
        !log.contains("refused"),
        "no capture refused while drainers raced: {log}"
    );
    assert!(!dir.join("spool/rejected").exists(), "nothing rejected");
}

const MIB: usize = 1024 * 1024;
/// Response content that must never reach the ledger, spool or diagnostic log.
const MARKER: &str = "ZZRESPONSEMARKERZZ";

/// A Claude `PostToolUse` Bash input of exactly `total` bytes, the bulk in `tool_response`.
fn big_input(total: usize, id: &str) -> Vec<u8> {
    let head = format!(
        r#"{{"session_id":"big-1","cwd":"/srv/ops","tool_name":"Bash","tool_use_id":"{id}","tool_input":{{"command":"cat big.log"}},"tool_response":{{"stdout":"{MARKER}"#
    );
    let tail = r#"","stderr":"","interrupted":false}}"#;
    let pad = total - head.len() - tail.len();
    let mut v = Vec::with_capacity(total);
    v.extend_from_slice(head.as_bytes());
    v.resize(head.len() + pad, b'x');
    v.extend_from_slice(tail.as_bytes());
    assert_eq!(v.len(), total);
    v
}

/// Capture `input`, tolerating the reader closing its pipe early (a refused input is read only
/// to the limit plus one byte). Returns the output and the elapsed time.
fn capture_bytes(dir: &Path, input: &[u8]) -> (Output, std::time::Duration) {
    let t0 = std::time::Instant::now();
    let mut child = cmd(dir)
        .args(["capture", "claude", "--event", "PostToolUse"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    match stdin.write_all(input) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        Err(e) => panic!("{e}"),
    }
    drop(stdin);
    let o = child.wait_with_output().unwrap();
    (o, t0.elapsed())
}

/// Every byte under `dir` — store, WAL, spool and diagnostics — is free of the marker.
fn assert_marker_absent(dir: &Path) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let b = std::fs::read(&p).unwrap();
                assert!(
                    !b.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
                    "response content in {}",
                    p.display()
                );
            }
        }
    }
}

#[test]
fn large_hook_input_is_stored_up_to_64_mib_and_refused_above() {
    let (dir, _s) = scratch("large");
    init(&dir);
    let sizes = [
        (2 * MIB, "toolu_2m"),
        (63 * MIB, "toolu_63m"),
        (64 * MIB, "toolu_64m"),
    ];
    for (size, id) in sizes {
        let (o, took) = capture_bytes(&dir, &big_input(size, id));
        assert!(
            o.status.success() && o.stdout.is_empty() && o.stderr.is_empty(),
            "{id}"
        );
        eprintln!("{id}: {size} bytes captured in {took:?} (debug build)");
    }
    let rows = events(&dir);
    assert_eq!(rows.len(), 3, "each admitted input stores one event");
    for r in &rows {
        let p: serde_json::Value = serde_json::from_str(r["payload"].as_str().unwrap()).unwrap();
        assert_eq!(
            (r["kind"].as_str(), p["cmd"].as_str(), p["status"].as_str()),
            (Some("cmd.run"), Some("cat big.log"), Some("ok"))
        );
        assert!(
            r["payload"].as_str().unwrap().len() < 4096,
            "payload stays bounded"
        );
    }

    // one byte over the limit: refused, silent, exit zero, none of the input stored, a lower
    // bound logged and a payload-free refusal record in the ledger
    let over = 64 * MIB + 1;
    let (o, _) = capture_bytes(&dir, &big_input(over, "toolu_over"));
    assert!(o.status.success() && o.stdout.is_empty() && o.stderr.is_empty());
    let (o, _) = capture_bytes(&dir, &big_input(65 * MIB, "toolu_65m"));
    assert!(o.status.success() && o.stdout.is_empty() && o.stderr.is_empty());
    let rows = events(&dir);
    assert_eq!(rows.len(), 5, "two refusal records beside the three events");
    for r in &rows[..2] {
        assert_eq!(r["kind"], "capture.refused");
        let p: serde_json::Value = serde_json::from_str(r["payload"].as_str().unwrap()).unwrap();
        assert_eq!(p["reason"], "over-limit");
        assert_eq!(p["input_bytes"], 64 * MIB as u64 + 1);
        assert!(r["payload"].as_str().unwrap().len() < 512);
    }
    let log = std::fs::read_to_string(dir.join("capture.log")).unwrap();
    let refusals: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("refused: hook input over limit"))
        .collect();
    assert_eq!(refusals.len(), 2, "{log}");
    for l in &refusals {
        // the reader stops at limit + 1, so the logged figure is a lower bound, not the size
        assert!(
            l.contains(&format!("input_bytes_at_least={}", 64 * MIB + 1))
                && l.contains(&format!("limit_bytes={}", 64 * MIB)),
            "{l}"
        );
    }
    let (o, _) = capture_bytes(&dir, b"{not json");
    assert!(o.status.success());
    let log = std::fs::read_to_string(dir.join("capture.log")).unwrap();
    assert!(
        log.contains("refused: hook input is not JSON input_bytes=9 limit_bytes=67108864"),
        "{log}"
    );
    assert_marker_absent(&dir);

    // a missing store spools the large event; the spool holds the bounded event only
    let (sdir, _t) = scratch("large-spool");
    let (o, _) = capture_bytes(&sdir, &big_input(63 * MIB, "toolu_spool"));
    assert!(o.status.success() && o.stdout.is_empty());
    assert!(!sdir.join("argus.sqlite3").exists());
    let spooled: Vec<_> = std::fs::read_dir(sdir.join("spool"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .collect();
    assert_eq!(spooled.len(), 1);
    assert!(std::fs::metadata(&spooled[0]).unwrap().len() < 8192);
    let log = std::fs::read_to_string(sdir.join("capture.log")).unwrap();
    assert!(log.contains("outcome=spooled"), "{log}");
    assert_marker_absent(&sdir);
}
