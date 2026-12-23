//! Representative secrets never reach the store through the CLI capture verbs — the path the
//! Claude and zsh hooks use — and the capture controls (write
//! pause, owner policy, no implicit store creation) behave as documented. Every secret is synthetic.
//!
//! Every credential-shaped string here is a FAKE fixture (FIXTURE/FAKE/FIX markers).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Provider token shapes: recognised wherever they appear, including free prose.
const SHAPED: &[&str] = &[
    "sk-ant-api03-FIXTUREfakeFIXTUREfakeFIXTUREfake0000",
    "ghp_FIXTUREfakeFIXTUREfakeFIXTUREfake0000",
    "AKIAFIXTUREFAKE00000",
    "xoxb-0000000000-FIXTUREfake",
];
/// Shapeless secrets: indistinguishable from ordinary words in prose, so they are caught only in
/// a credential-bearing context (assignment, flag, bearer header, URL userinfo, secret-named JSON
/// field). The README states this limit ("Privacy before persistence").
const SHAPELESS: &[&str] = &["FIXTUREfakeKEY000000000000000000000000000", "FIXTUREpass99"];

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> (PathBuf, Scratch) {
    let mut d = std::env::temp_dir();
    d.push(format!("argus-cli-capture-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    (d.clone(), Scratch(d))
}

fn argus(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_argus"))
        .arg("--db")
        .arg(dir.join("argus.sqlite3"))
        .args(args)
        .env("ARGUS_PAUSE", dir.join("write.pause"))
        .env("ARGUS_CAPTURE_POLICY", dir.join("capture.json"))
        .env("ARGUS_CONFIG", CONFIG)
        .env("ARGUS_STATE_DIR", dir)
        .env("ARGUS_LOG_DIR", dir.join("log"))
        .env("ARGUS_CACHE_DIR", dir.join("cache"))
        .output()
        .unwrap()
}

/// The shared test configuration; every other path points into the disposable directory, so no
/// run can reach a real spool, log or model cache.
const CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test/fixture/config.json"
);

fn init(dir: &Path) {
    let o = argus(dir, &["migrate", "--init"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// Every stored payload and ref, read through the CLI's own JSON tail.
fn stored(dir: &Path) -> String {
    let o = argus(dir, &["--json", "tail", "-n", "1000"]);
    assert!(o.status.success());
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn every_capture_verb_redacts_before_persistence() {
    let (dir, _s) = scratch("verbs");
    init(&dir);
    let mut n = 0;
    for secret in SHAPED {
        let payload =
            format!(r#"{{"cmd":"echo {secret}","desc":"key {secret}","scope":"fixture"}}"#);
        assert!(argus(
            &dir,
            &[
                "log",
                "--kind",
                "cmd.run",
                "--source",
                "hook:claude",
                "--confidence",
                "high",
                "--payload",
                &payload
            ]
        )
        .status
        .success());
        assert!(argus(
            &dir,
            &[
                "cmd",
                "--source",
                "hook:zsh",
                "--cmd",
                &format!("deploy {secret}"),
                "--exit",
                "1"
            ]
        )
        .status
        .success());
        assert!(argus(
            &dir,
            &[
                "turn",
                "--source",
                "hook:claude",
                "--text",
                &format!("my key is {secret}")
            ]
        )
        .status
        .success());
        assert!(argus(
            &dir,
            &[
                "decision",
                "--source",
                "human:fixture",
                "--text",
                &format!("rotate {secret}"),
                "--why",
                secret
            ]
        )
        .status
        .success());
        assert!(argus(
            &dir,
            &[
                "log",
                "--kind",
                "note",
                "--source",
                "ai:fixture",
                "--confidence",
                "low",
                "--payload",
                &format!("plain text {secret}"),
                "--ref",
                &format!("see {secret}")
            ]
        )
        .status
        .success());
        n += 5;
    }
    for secret in SHAPELESS {
        let payload = format!(r#"{{"cmd":"export API_TOKEN={secret}","password":"{secret}"}}"#);
        assert!(argus(
            &dir,
            &[
                "log",
                "--kind",
                "cmd.run",
                "--source",
                "hook:claude",
                "--confidence",
                "high",
                "--payload",
                &payload
            ]
        )
        .status
        .success());
        assert!(argus(
            &dir,
            &[
                "cmd",
                "--source",
                "hook:zsh",
                "--cmd",
                &format!("curl -H 'Authorization: Bearer {secret}' -u admin:{secret} x"),
                "--exit",
                "0"
            ]
        )
        .status
        .success());
        assert!(argus(
            &dir,
            &[
                "turn",
                "--source",
                "hook:claude",
                "--text",
                &format!("mysql --password={secret} db")
            ]
        )
        .status
        .success());
        assert!(argus(
            &dir,
            &[
                "log",
                "--kind",
                "note",
                "--source",
                "ai:fixture",
                "--confidence",
                "low",
                "--ref",
                &format!("https://u:{secret}@example.invalid/x")
            ]
        )
        .status
        .success());
        n += 4;
    }
    let all = stored(&dir);
    assert!(all.contains("[REDACTED:"), "redaction markers present");
    for secret in SHAPED.iter().chain(SHAPELESS) {
        assert!(!all.contains(secret), "{secret} reached the store");
    }
    let count: serde_json::Value =
        serde_json::from_slice(&argus(&dir, &["--json", "stats"]).stdout).unwrap();
    assert_eq!(count["events"], n);
}

#[test]
fn oversized_and_malformed_identity_is_refused_without_storing() {
    let (dir, _s) = scratch("bounds");
    init(&dir);
    let huge = format!(
        r#"[{}]"#,
        vec![format!("\"{}\"", "y".repeat(7000)); 12].join(",")
    );
    let o = argus(
        &dir,
        &[
            "log",
            "--kind",
            "note",
            "--source",
            "hook:claude",
            "--confidence",
            "low",
            "--payload",
            &huge,
        ],
    );
    assert_eq!(o.status.code(), Some(2), "invalid input exits 2");
    let o = argus(
        &dir,
        &[
            "log",
            "--kind",
            "Bad Kind",
            "--source",
            "hook:claude",
            "--confidence",
            "low",
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    let o = argus(
        &dir,
        &[
            "log",
            "--kind",
            "note",
            "--source",
            "no-class",
            "--confidence",
            "low",
        ],
    );
    assert_eq!(o.status.code(), Some(2));
    let count: serde_json::Value =
        serde_json::from_slice(&argus(&dir, &["--json", "stats"]).stdout).unwrap();
    assert_eq!(count["events"], 0);
}

#[test]
fn pause_drops_fail_soft_with_a_payload_free_log() {
    let (dir, _s) = scratch("pause");
    init(&dir);
    std::fs::write(dir.join("write.pause"), "").unwrap();
    let secret = SHAPED[0];
    let o = argus(
        &dir,
        &[
            "log",
            "--kind",
            "cmd.run",
            "--source",
            "hook:claude",
            "--confidence",
            "high",
            "--payload",
            &format!(r#"{{"cmd":"{secret}"}}"#),
        ],
    );
    assert!(o.status.success(), "capture verbs never fail the caller");
    let o = argus(&dir, &["index", dir.to_str().unwrap()]);
    assert_eq!(
        o.status.code(),
        Some(75),
        "maintenance verbs refuse while paused"
    );
    let o = argus(
        &dir,
        &["propose", "--source", "ai:claude", "--op", "file.delete"],
    );
    assert!(o.status.success(), "a proposal is dropped fail-soft too");
    let log = std::fs::read_to_string(dir.join("write.pause.dropped")).unwrap();
    assert_eq!(log.lines().count(), 2);
    assert!(log.contains("\tcmd.run\thook:claude") && !log.contains(secret));
    assert!(log.contains("\tproposal\tai:claude"));
    std::fs::remove_file(dir.join("write.pause")).unwrap();
    let count: serde_json::Value =
        serde_json::from_slice(&argus(&dir, &["--json", "stats"]).stdout).unwrap();
    assert_eq!(count["events"], 0);
}

#[test]
fn owner_policy_switches_sources_scopes_and_prompt_text() {
    let (dir, _s) = scratch("policy");
    init(&dir);
    std::fs::write(
        dir.join("capture.json"),
        r#"{"version":1,"disabled_sources":["hook:zsh"],"exclude_scopes":["/srv/private"],"prompt_text":"omit"}"#,
    )
    .unwrap();
    let o = argus(
        &dir,
        &[
            "--json",
            "log",
            "--kind",
            "cmd.run",
            "--source",
            "hook:zsh",
            "--confidence",
            "high",
            "--payload",
            r#"{"cmd":"ls"}"#,
        ],
    );
    assert!(String::from_utf8_lossy(&o.stdout).contains("source disabled"));
    let o = argus(
        &dir,
        &[
            "--json",
            "log",
            "--kind",
            "cmd.run",
            "--source",
            "hook:claude",
            "--confidence",
            "high",
            "--payload",
            r#"{"cmd":"ls","cwd":"/srv/private/x"}"#,
        ],
    );
    assert!(String::from_utf8_lossy(&o.stdout).contains("scope excluded"));
    assert!(argus(
        &dir,
        &["turn", "--source", "hook:claude", "--text", "private plans"]
    )
    .status
    .success());
    let all = stored(&dir);
    assert!(!all.contains("private plans") && all.contains("[OMITTED:capture-policy]"));
    std::fs::write(dir.join("capture.json"), r#"{"version":1,"enabeld":false}"#).unwrap();
    let o = argus(
        &dir,
        &[
            "log",
            "--kind",
            "note",
            "--source",
            "hook:claude",
            "--confidence",
            "low",
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(2),
        "a malformed policy is an error, never a silent default"
    );
}

#[test]
fn a_missing_store_is_never_created_by_a_capture() {
    let (dir, _s) = scratch("missing");
    let o = argus(
        &dir,
        &[
            "log",
            "--kind",
            "note",
            "--source",
            "hook:claude",
            "--confidence",
            "low",
        ],
    );
    assert_eq!(o.status.code(), Some(69), "EX_UNAVAILABLE");
    assert!(String::from_utf8_lossy(&o.stderr).contains("no Argus store"));
    assert!(
        !dir.join("argus.sqlite3").exists(),
        "no empty ledger is started in place of a missing one"
    );
}
