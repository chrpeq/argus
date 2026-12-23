//! Every fixture in `test/fixture/capture/` normalises as it declares: success, failure,
//! interrupt, missing optional fields, duplicate delivery and unsupported events for Claude,
//! Codex and zsh, then stores through the ledger with duplicates refused.

use argus_core::contract::{normalize, Harness};
use argus_core::{ledger, Db};
use serde_json::Value;

const FIXTURES: &[&str] = &[
    include_str!("../../../test/fixture/capture/claude.json"),
    include_str!("../../../test/fixture/capture/codex.json"),
    include_str!("../../../test/fixture/capture/zsh.json"),
];

#[test]
fn every_capture_fixture_meets_its_expectation_and_stores_once() {
    // Project roots for the expected scopes come from the shared test configuration. The
    // variable is process-wide, which is safe here: this binary holds one test and nothing has
    // read the configuration yet.
    std::env::set_var(
        "ARGUS_CONFIG",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../test/fixture/config.json"
        ),
    );
    let db = Db::open_memory().unwrap();
    let mut stored = 0;
    let mut duplicates = 0;
    let mut checked = 0;
    for text in FIXTURES {
        let f: Value = serde_json::from_str(text).unwrap();
        let harness = Harness::parse(f["harness"].as_str().unwrap()).unwrap();
        for case in f["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let exp = &case["expect"];
            let got = normalize(
                harness,
                case["event"].as_str().unwrap(),
                &case["input"],
                1_760_000_000,
            );
            checked += 1;
            if exp["error"] == Value::Bool(true) {
                assert!(got.is_err(), "{name}: expected refusal");
                continue;
            }
            let got = got.unwrap_or_else(|e| panic!("{name}: {e}"));
            if exp["kind"].is_null() {
                assert!(got.is_none(), "{name}: expected not captured");
                continue;
            }
            let ev = got.unwrap_or_else(|| panic!("{name}: expected an event"));
            assert_eq!(ev.kind, exp["kind"].as_str().unwrap(), "{name}");
            assert_eq!(
                ev.source,
                format!("hook:{}", f["harness"].as_str().unwrap()),
                "{name}"
            );
            let p: Value = serde_json::from_str(ev.payload.as_deref().unwrap()).unwrap();
            assert_eq!(p["capture"], 1, "{name}");
            for key in ["lifecycle", "scope", "agent", "cmd"] {
                if let Some(v) = exp.get(key) {
                    assert_eq!(&p[key], v, "{name}: {key}");
                }
            }
            if let Some(v) = exp.get("status") {
                assert_eq!(
                    p.get("status").unwrap_or(&Value::Null),
                    v,
                    "{name}: status is reported, never invented"
                );
            }
            if let Some(v) = exp.get("exit") {
                assert_eq!(&p["exit"], v, "{name}: exit");
            }
            if let Some(v) = exp.get("ref") {
                assert_eq!(ev.link.as_deref(), v.as_str(), "{name}: ref");
            }
            let uid = p["event_uid"].as_str().unwrap();
            if let Some(s) = exp.get("uid_suffix").and_then(Value::as_str) {
                assert!(uid.ends_with(s), "{name}: {uid}");
            }
            if let Some(s) = exp.get("uid_prefix").and_then(Value::as_str) {
                assert!(uid.starts_with(s), "{name}: {uid}");
            }
            if let Some(s) = exp.get("absent").and_then(Value::as_str) {
                assert!(
                    !ev.payload.as_deref().unwrap().contains(s),
                    "{name}: private field stored"
                );
            }
            match ledger::append(&db, &ev) {
                Ok(_) => stored += 1,
                Err(e) if e.to_string().contains("event_uid") => duplicates += 1,
                Err(e) => panic!("{name}: {e}"),
            }
        }
    }
    assert_eq!(checked, 41);
    assert_eq!(
        duplicates, 1,
        "the Codex duplicate delivery is refused once"
    );
    assert_eq!(stored, ledger::count(&db).unwrap());
}
