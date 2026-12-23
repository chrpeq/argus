//! Explicit capture controls — the owner's policy for what the capture adapters may record.
//!
//! The policy is a JSON file, by default `/etc/argus/capture.json` (keep it mode 0600); the
//! configuration key `capture_policy` or `$ARGUS_CAPTURE_POLICY` names another. With no file,
//! everything is captured. It is applied to capture appends — the hook capture verb, the CLI
//! event verbs and MCP `log` — before the store is opened. System, audit and proposal writes are
//! never filtered: they are the ledger's own evidence.
//!
//! ```json
//! {"version": 1, "enabled": true, "disabled_sources": ["hook:zsh"],
//!  "exclude_scopes": ["/srv/private"], "prompt_text": "omit"}
//! ```

use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::Value;

use crate::error::{Error, Result};

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    /// Master switch for every capture adapter.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Sources whose events are not captured, e.g. `hook:zsh`.
    #[serde(default)]
    pub disabled_sources: Vec<String>,
    /// Path prefixes: an event whose payload `scope` or `cwd` lies under one is not captured.
    #[serde(default)]
    pub exclude_scopes: Vec<String>,
    /// `keep` (default) or `omit`: whether the text of an `ai.turn` prompt is stored.
    #[serde(default = "keep")]
    pub prompt_text: String,
}

fn yes() -> bool {
    true
}

fn keep() -> String {
    "keep".into()
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            version: 1,
            enabled: true,
            disabled_sources: vec![],
            exclude_scopes: vec![],
            prompt_text: keep(),
        }
    }
}

/// What the policy decided for one capture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Admit {
    /// Store this payload (possibly with fields omitted).
    Store(Option<String>),
    /// Do not store; the reason names the rule, never the content.
    Drop(&'static str),
}

/// The policy file in force (`crate::config`, key `capture_policy`).
pub fn policy_path() -> PathBuf {
    crate::config::get().capture_policy.clone()
}

/// Load the policy. A missing file is the default policy; a malformed one is an error, so a
/// typo never silently re-enables capture the owner meant to switch off.
pub fn load_from(path: &Path) -> Result<Policy> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let p: Policy = serde_json::from_str(&text)
                .map_err(|e| Error::Invalid(format!("capture policy {}: {e}", path.display())))?;
            if p.version != 1 {
                return Err(Error::Invalid(format!(
                    "capture policy version {} is not supported",
                    p.version
                )));
            }
            if p.prompt_text != "keep" && p.prompt_text != "omit" {
                return Err(Error::Invalid(
                    "capture policy prompt_text must be keep or omit".into(),
                ));
            }
            Ok(p)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Policy::default()),
        Err(e) => Err(Error::Io(e)),
    }
}

pub fn load() -> Result<Policy> {
    load_from(&policy_path())
}

fn under(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    !prefix.is_empty() && (path == prefix || path.starts_with(&format!("{prefix}/")))
}

impl Policy {
    /// Decide one capture. `payload` is the JSON text the adapter would store.
    pub fn admit(&self, kind: &str, source: &str, payload: Option<&str>) -> Admit {
        if !self.enabled {
            return Admit::Drop("capture disabled");
        }
        if self.disabled_sources.iter().any(|s| s == source) {
            return Admit::Drop("source disabled");
        }
        let parsed: Option<Value> = payload.and_then(|p| serde_json::from_str(p).ok());
        if let Some(Value::Object(map)) = &parsed {
            for field in ["scope", "cwd"] {
                if let Some(Value::String(v)) = map.get(field) {
                    if self.exclude_scopes.iter().any(|p| under(v, p) || v == p) {
                        return Admit::Drop("scope excluded");
                    }
                }
            }
        }
        if kind == "ai.turn" && self.prompt_text == "omit" {
            if let Some(Value::Object(mut map)) = parsed {
                if map.contains_key("text") {
                    map.insert(
                        "text".into(),
                        Value::String("[OMITTED:capture-policy]".into()),
                    );
                    return Admit::Store(Some(Value::Object(map).to_string()));
                }
            }
        }
        Admit::Store(payload.map(str::to_string))
    }
}

/// What a capture append did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Captured {
    /// Stored under this event id.
    Stored(i64),
    /// Not stored; the rule that dropped it (never the content).
    Dropped(&'static str),
    /// Not stored because the store is paused for maintenance; the drop is in the pause log.
    Paused,
}

/// The one capture path every adapter uses (CLI event verbs, the Claude and zsh hooks through
/// the CLI, MCP `log`): write pause, then the owner's capture policy, then privacy-checked append.
/// `open` is called only when the event is admitted, so a paused or dropped capture never opens
/// the store.
pub fn append_with<F>(policy: &Policy, ev: &mut crate::EventInput, open: F) -> Result<Captured>
where
    F: FnOnce() -> Result<crate::Db>,
{
    if crate::pause::is_paused() {
        crate::pause::record_dropped(&ev.kind, &ev.source);
        return Ok(Captured::Paused);
    }
    match policy.admit(&ev.kind, &ev.source, ev.payload.as_deref()) {
        Admit::Drop(rule) => Ok(Captured::Dropped(rule)),
        Admit::Store(payload) => {
            ev.payload = payload;
            let db = open()?;
            Ok(Captured::Stored(crate::ledger::append(&db, ev)?))
        }
    }
}

/// [`append_with`] under the policy at [`policy_path`].
pub fn append<F>(ev: &mut crate::EventInput, open: F) -> Result<Captured>
where
    F: FnOnce() -> Result<crate::Db>,
{
    append_with(&load()?, ev, open)
}

/// What one hook capture did, for diagnostics. Never carries payload content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookOutcome {
    Stored(i64),
    /// Not captured by design (an event the contract leaves out).
    Ignored,
    Dropped(&'static str),
    Paused,
    /// The store was not reachable; the event is in the spool.
    Spooled,
    /// The spool was full; the drop is counted in its overflow log.
    Overflow,
    /// Refused by validation (a malformed hook input); the error class only.
    Refused(String),
    /// Already stored: a second delivery of the same `event_uid` (logged, so a collision is visible).
    Duplicate,
}

/// Busy timeout for capture appends: short, so a contended store spools the event well inside the
/// harness hook timeout instead of the harness killing the hook mid-wait and losing the event.
pub const CAPTURE_BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(1_500);
/// Spooled events delivered per capture, before the new one, so order is kept and no hook pays
/// for a large backlog (the sync timer drains the rest).
pub const DRAIN_PER_CAPTURE: usize = 20;

/// The one hook capture path: normalise (`crate::contract`), then [`deliver`]. A raw input the
/// contract refuses becomes a payload-free [`refuse`] record instead. The raw input is taken by
/// value and freed as soon as it is normalised, so a large tool response is not held through the
/// store attempt.
pub fn hook(
    harness: crate::contract::Harness,
    event: &str,
    raw: Value,
    store: &Path,
    spool_dir: &Path,
) -> HookOutcome {
    let normalized = crate::contract::normalize(harness, event, &raw, crate::now());
    drop(raw);
    match normalized {
        Ok(Some(ev)) => deliver(ev, store, spool_dir),
        Ok(None) => HookOutcome::Ignored,
        Err(e) => {
            let _ = refuse(harness, event, Refusal::Invalid, None, store, spool_dir);
            HookOutcome::Refused(class(&e))
        }
    }
}

/// Write pause → owner policy → drain a little of the spool → privacy-checked append, spooling on
/// a busy or missing store. Fail-soft: every outcome is a value, and the caller exits 0 whatever
/// happens.
pub fn deliver(mut ev: crate::EventInput, store: &Path, spool_dir: &Path) -> HookOutcome {
    // An invalid configuration comes first: until it loads, no path derived from it (pause
    // marker, spool, store) can be trusted, so nothing is touched.
    if let Err(e) = crate::config::load() {
        return HookOutcome::Refused(class(&e));
    }
    if crate::pause::is_paused() {
        crate::pause::record_dropped(&ev.kind, &ev.source);
        return HookOutcome::Paused;
    }
    let policy = match load() {
        Ok(p) => p,
        Err(e) => return HookOutcome::Refused(class(&e)),
    };
    match policy.admit(&ev.kind, &ev.source, ev.payload.as_deref()) {
        Admit::Drop(rule) => return HookOutcome::Dropped(rule),
        Admit::Store(payload) => ev.payload = payload,
    }
    let attempt = (|| -> Result<i64> {
        let db = crate::Db::open(store)?;
        db.conn.busy_timeout(CAPTURE_BUSY_TIMEOUT)?;
        // Older spooled events go first. If the store is still busy, the new event joins the queue
        // behind them instead of overtaking them (and the capture never waits twice).
        // A drain that fails, or finds another drainer holding the lock, never refuses this event:
        // it joins the queue behind the backlog instead.
        let drained = crate::spool::drain_at(spool_dir, &db, DRAIN_PER_CAPTURE)
            .map_err(|e| Error::Busy(format!("spool drain: {}", class(&e))))?;
        if drained.stopped_busy || drained.locked_out || drained.remaining > 0 {
            return Err(Error::Busy("spool backlog ahead of this capture".into()));
        }
        crate::ledger::append(&db, &ev)
    })();
    match attempt {
        Ok(id) => HookOutcome::Stored(id),
        Err(Error::Duplicate(_)) => HookOutcome::Duplicate,
        Err(e @ (Error::Busy(_) | Error::Unavailable(_) | Error::Storage(_))) => {
            match crate::spool::spool_at(spool_dir, &ev) {
                Ok(Some(_)) => HookOutcome::Spooled,
                Ok(None) => HookOutcome::Overflow,
                Err(_) => HookOutcome::Refused(class(&e)),
            }
        }
        Err(e) => HookOutcome::Refused(class(&e)),
    }
}

/// Why a hook input could not become an event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The input was not JSON.
    NotJson,
    /// The input exceeded the read bound; its byte count is a lower bound.
    OverLimit,
    /// Valid JSON the capture contract refuses (an unsupported event or a missing field).
    Invalid,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::NotJson => "not-json",
            Refusal::OverLimit => "over-limit",
            Refusal::Invalid => "invalid",
        }
    }
}

/// Record that a capture was lost, as a `capture.refused` event delivered like any other capture
/// (stored, or spooled while the store is unreachable). The payload holds only the harness, a
/// sanitised event name, the reason and a byte count — never any of the refused input, which
/// was not validated and so cannot be redacted reliably.
pub fn refuse(
    harness: crate::contract::Harness,
    event: &str,
    reason: Refusal,
    input_bytes: Option<u64>,
    store: &Path,
    spool_dir: &Path,
) -> HookOutcome {
    let name: String = event
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .take(64)
        .collect();
    let h = harness.name();
    let payload = serde_json::json!({
        "capture": crate::contract::CONTRACT_VERSION,
        "harness": h,
        "lifecycle": "refused",
        "hook_event": name,
        "reason": reason.as_str(),
        "input_bytes": input_bytes,
        "event_uid": format!("{h}:refused:{}", crate::contract::capture_nanos()),
    });
    deliver(
        crate::EventInput {
            ts: crate::now(),
            kind: "capture.refused".into(),
            source: harness.source().into(),
            confidence: crate::Confidence::High,
            payload: Some(payload.to_string()),
            link: None,
        },
        store,
        spool_dir,
    )
}

/// Payload-free error class for diagnostics.
pub fn class(e: &Error) -> String {
    match e {
        Error::Invalid(m) => format!("invalid: {}", m.chars().take(120).collect::<String>()),
        Error::Busy(_) => "busy".into(),
        Error::Duplicate(_) => "duplicate".into(),
        Error::Unavailable(_) => "unavailable".into(),
        Error::Storage(_) => "storage".into(),
        Error::Corrupt(_) => "corrupt".into(),
        Error::Sqlite(_) => "sqlite".into(),
        Error::Io(_) => "io".into(),
        Error::Json(_) => "json".into(),
        Error::Config(_) => "config".into(),
        Error::ModelUnavailable(_) => "model-unavailable".into(),
    }
}

#[cfg(test)]
mod tests {
    // Every credential-shaped string in these tests is a FAKE fixture (FIXTURE/FAKE/FIX markers),
    // never a real secret: the redaction rules need realistic shapes to prove themselves.
    use super::*;

    fn policy(json: &str) -> Policy {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn default_and_missing_file_capture_everything() {
        let p = load_from(Path::new("/nonexistent/argus/capture.json")).unwrap();
        assert_eq!(p, Policy::default());
        assert_eq!(
            p.admit("cmd.run", "hook:zsh", Some(r#"{"cmd":"ls"}"#)),
            Admit::Store(Some(r#"{"cmd":"ls"}"#.into()))
        );
    }

    #[test]
    fn switches_sources_scopes_and_prompt_text() {
        let off = policy(r#"{"version":1,"enabled":false}"#);
        assert_eq!(
            off.admit("cmd.run", "hook:zsh", None),
            Admit::Drop("capture disabled")
        );
        let p = policy(
            r#"{"version":1,"disabled_sources":["hook:zsh"],"exclude_scopes":["/srv/private/"],"prompt_text":"omit"}"#,
        );
        assert_eq!(
            p.admit("cmd.run", "hook:zsh", None),
            Admit::Drop("source disabled")
        );
        assert_eq!(
            p.admit(
                "cmd.run",
                "hook:claude",
                Some(r#"{"cwd":"/srv/private/x"}"#)
            ),
            Admit::Drop("scope excluded")
        );
        assert_eq!(
            p.admit(
                "cmd.run",
                "hook:claude",
                Some(r#"{"scope":"/srv/private"}"#)
            ),
            Admit::Drop("scope excluded")
        );
        assert!(matches!(
            p.admit(
                "cmd.run",
                "hook:claude",
                Some(r#"{"cwd":"/srv/privateer"}"#)
            ),
            Admit::Store(_)
        ));
        match p.admit(
            "ai.turn",
            "hook:claude",
            Some(r#"{"text":"secret plans","scope":"argus"}"#),
        ) {
            Admit::Store(Some(s)) => {
                assert!(!s.contains("secret plans"));
                assert!(s.contains("[OMITTED:capture-policy]") && s.contains("argus"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn malformed_policy_is_an_error_not_a_silent_default() {
        let mut d = std::env::temp_dir();
        d.push(format!("argus-capture-policy-{}.json", std::process::id()));
        std::fs::write(&d, r#"{"version":1,"enabeld":false}"#).unwrap();
        assert!(load_from(&d).is_err(), "unknown field refused");
        std::fs::write(&d, r#"{"version":2}"#).unwrap();
        assert!(load_from(&d).is_err(), "unsupported version refused");
        std::fs::write(&d, r#"{"version":1,"prompt_text":"maybe"}"#).unwrap();
        assert!(load_from(&d).is_err());
        std::fs::remove_file(&d).unwrap();
    }

    #[test]
    fn the_mcp_capture_path_stores_admitted_and_never_opens_for_dropped() {
        // MCP `log` stamps ai:mcp and calls `append`; this is that path without the transport.
        let mut ev = crate::EventInput {
            ts: 1,
            kind: "note".into(),
            source: "ai:mcp".into(),
            confidence: crate::Confidence::Low,
            payload: Some(r#"{"text":"hello"}"#.into()),
            link: None,
        };
        let out = append_with(&Policy::default(), &mut ev, crate::Db::open_memory).unwrap();
        assert!(matches!(out, Captured::Stored(_)), "{out:?}");
        let off = policy(r#"{"version":1,"disabled_sources":["ai:mcp"]}"#);
        let dropped = append_with(&off, &mut ev, || {
            panic!("a dropped capture never opens the store")
        })
        .unwrap();
        assert_eq!(dropped, Captured::Dropped("source disabled"));
    }

    #[test]
    fn stored_mcp_payload_holds_no_secret() {
        let db = crate::Db::open_memory().unwrap();
        let secret = "sk-ant-api03-FIXTUREfakeFIXTUREfakeFIXTUREfake0000";
        let ev = crate::EventInput {
            ts: 1,
            kind: "note".into(),
            source: "ai:mcp".into(),
            confidence: crate::Confidence::Low,
            payload: Some(format!(r#"{{"text":"key {secret}","api_key":"plain"}}"#)),
            link: None,
        };
        let id = crate::ledger::append(&db, &ev).unwrap();
        let stored = crate::ledger::get(&db, id)
            .unwrap()
            .unwrap()
            .payload
            .unwrap();
        assert!(
            !stored.contains(secret) && !stored.contains("plain"),
            "{stored}"
        );
    }
}
