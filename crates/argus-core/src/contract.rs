//! The normalized capture contract, version 1.
//!
//! Every capture source — the Claude Code hooks, the Codex plugin hooks and the zsh shell hook —
//! hands its raw hook input to `argus capture <harness> --event <name>`, and this module turns it
//! into one ledger event with one payload shape. Adapters therefore stay thin: the harness
//! configuration only names the event; validation, normalisation, bounds, redaction (through
//! `crate::ledger::append`) and identity live here. The README's "Capture contract" section
//! lists the hook events each harness sends.
//!
//! Payload fields (absent when unknown, never invented):
//!
//! | field | meaning |
//! |---|---|
//! | `capture` | contract version, `1` |
//! | `harness` | `claude`, `codex` or `zsh` |
//! | `lifecycle` | `session.start`, `session.end`, `prompt`, `tool`, `command`, `stop`, `subagent.start`, `subagent.stop`, `compact`, `notification`, `interrupt` |
//! | `event_uid` | `<harness>:<session id>:<lifecycle>:<tool call id, or capture time in ns>` — idempotency key |
//! | `session`, `session_id` | first 8 characters (the legacy index key) and the full harness session id |
//! | `scope`, `cwd` | project (`<project root>/<p>` → `<p>`, roots from `scope.project_roots`) or directory; working directory |
//! | `status`, `exit`, `duration_ms` | outcome when the harness reports one: `ok`, `fail`, `interrupted`, `denied` |
//! | `correlation`, `turn` | a tool call or sub-agent id; the harness prompt id that groups one turn |
//! | `tool`, `detail`, `cmd`, `desc`, `text`, `reason`, `trigger`, `agent` | event detail, bounded |
//! | `event` | legacy `start`/`end` on session events, kept for version-1 readers |

use serde_json::{json, Map, Value};

use crate::error::{Error, Result};
use crate::types::{Confidence, EventInput};

pub const CONTRACT_VERSION: i64 = 1;
pub const PROMPT_MAX: usize = 500;
pub const CMD_MAX: usize = 1000;
pub const DETAIL_MAX: usize = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Harness {
    Claude,
    Codex,
    Zsh,
}

impl Harness {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "claude" => Ok(Harness::Claude),
            "codex" => Ok(Harness::Codex),
            "zsh" => Ok(Harness::Zsh),
            other => Err(Error::Invalid(format!(
                "unsupported capture harness {other:?} (claude, codex, zsh)"
            ))),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Harness::Claude => "claude",
            Harness::Codex => "codex",
            Harness::Zsh => "zsh",
        }
    }
    pub fn source(self) -> &'static str {
        match self {
            Harness::Claude => "hook:claude",
            Harness::Codex => "hook:codex",
            Harness::Zsh => "hook:zsh",
        }
    }
}

/// Tool name → the one input field worth recalling, and whether that field is a linkable ref.
fn salient(tool: &str) -> Option<(&'static str, bool)> {
    Some(match tool {
        "Edit" | "Write" | "Read" | "MultiEdit" => ("file_path", true),
        "NotebookEdit" => ("notebook_path", true),
        "Glob" | "Grep" => ("pattern", false),
        "WebFetch" => ("url", true),
        "WebSearch" | "ToolSearch" => ("query", false),
        "Skill" => ("skill", false),
        "Agent" | "Task" => ("description", false),
        // Codex tool inputs
        "apply_patch" => ("path", true),
        "view_image" => ("path", true),
        _ => return None,
    })
}

fn shell_tool(tool: &str) -> bool {
    matches!(
        tool,
        "Bash" | "shell" | "exec_command" | "local_shell" | "container.exec" | "unified_exec"
    )
}

/// Redact, then cut to `max` characters: redacting first means a cut can never leave the visible
/// head of a secret that the whole-string rules would have recognised.
fn bounded(s: &str, max: usize) -> String {
    let (s, _) = crate::privacy::redact_text(s.trim());
    if s.chars().count() <= max {
        s
    } else {
        s.chars().take(max).collect()
    }
}

fn get_str<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|k| v.get(*k).and_then(Value::as_str))
        .filter(|s| !s.is_empty())
}

fn get_i64(v: &Value, keys: &[&str]) -> Option<i64> {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_i64))
}

/// The scope of a working directory under the configured project roots.
pub fn scope_of(cwd: &str) -> Option<String> {
    scope_in(&crate::config::get().project_roots, cwd)
}

/// `<root>/<p>/…` → `<p>` for the first matching root (each ends with `/`); anything else is the
/// directory itself, so a scope filter still narrows to one place.
pub fn scope_in(roots: &[String], cwd: &str) -> Option<String> {
    for root in roots {
        if let Some(rest) = cwd.strip_prefix(root.as_str()) {
            if let Some(seg) = rest.split('/').next().filter(|s| !s.is_empty()) {
                return Some(seg.to_string());
            }
        }
    }
    (!cwd.is_empty()).then(|| cwd.to_string())
}

pub(crate) fn capture_nanos() -> u128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// The raw shell command a tool call ran, from Claude (`command`) or Codex (`command` as a string
/// or an argv array, `cmd`).
fn shell_quote(s: &str) -> String {
    let plain = !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c));
    if plain {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', r"'\''"))
    }
}

fn shell_command(input: &Value) -> Option<String> {
    match input.get("command").or_else(|| input.get("cmd")) {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Array(a)) => {
            let parts: Vec<&str> = a.iter().filter_map(Value::as_str).collect();
            // `bash -lc "<script>"` → the script: a shell binary, a `-c` flag (with or without
            // `-l`/`-i`) and the script as the last element
            let shell = parts
                .first()
                .is_some_and(|p| p.rsplit('/').next().is_some_and(|b| b.ends_with("sh")));
            if shell
                && parts.len() >= 3
                && matches!(
                    parts[parts.len() - 2],
                    "-c" | "-lc" | "-ic" | "-lic" | "-ilc"
                )
            {
                Some(parts[parts.len() - 1].to_string())
            } else {
                // shell-quote each element that needs it, so `["openssl","-pass","pass:x y"]` reads as
                // one quoted value and the quoted-value redaction rules see all of it
                Some(
                    parts
                        .iter()
                        .map(|p| shell_quote(p))
                        .collect::<Vec<_>>()
                        .join(" "),
                )
            }
        }
        _ => None,
    }
}

/// Outcome of a tool call from its response, when the harness reports one.
fn tool_outcome(resp: &Value) -> (Option<&'static str>, Option<i64>) {
    let exit = get_i64(
        resp,
        &["exit_code", "exitCode", "exit_status", "returncode"],
    )
    .or_else(|| {
        resp.get("metadata")
            .and_then(|m| get_i64(m, &["exit_code"]))
    });
    if resp.get("interrupted").and_then(Value::as_bool) == Some(true) {
        return (Some("interrupted"), exit);
    }
    if resp.get("is_error").and_then(Value::as_bool) == Some(true)
        || resp.get("success").and_then(Value::as_bool) == Some(false)
    {
        return (Some("fail"), exit);
    }
    match exit {
        Some(0) => (Some("ok"), exit),
        Some(_) => (Some("fail"), exit),
        None => (None, None),
    }
}

/// The exit status in Claude's failure text `Exit code <N>`, where `<N>` is all digits and ends the
/// text or a word. Anything else — a sign, a suffix, a double space, an overflow — is no report.
fn exit_from_error(err: &str) -> Option<i64> {
    let n = err
        .strip_prefix("Exit code ")?
        .split(char::is_whitespace)
        .next()?;
    if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok()
}

/// Normalise one raw hook input. `None` means the event is deliberately not captured (for
/// example a pre-tool event, whose post-tool counterpart carries the outcome).
pub fn normalize(
    harness: Harness,
    event: &str,
    raw: &Value,
    ts: i64,
) -> Result<Option<EventInput>> {
    let cwd = get_str(raw, &["cwd"]).unwrap_or("").to_string();
    let session_id =
        get_str(raw, &["session_id", "sessionId", "conversation_id"]).map(str::to_string);
    let mut p = Map::new();
    p.insert("capture".into(), json!(CONTRACT_VERSION));
    p.insert("harness".into(), json!(harness.name()));
    if let Some(sid) = &session_id {
        p.insert(
            "session".into(),
            json!(sid.chars().take(8).collect::<String>()),
        );
        p.insert("session_id".into(), json!(sid));
    }
    if let Some(scope) = scope_of(&cwd) {
        p.insert("scope".into(), json!(scope));
    }
    if !cwd.is_empty() {
        p.insert("cwd".into(), json!(cwd));
    }
    // `agent` is always the agent type; the agent id is the sub-agent events' `correlation`, so a
    // stop event without a type never puts the id here
    if let Some(a) = get_str(raw, &["agent_type"]) {
        p.insert("agent".into(), json!(bounded(a, 128)));
    }
    if let Some(ms) = get_i64(raw, &["duration_ms"]) {
        p.insert("duration_ms".into(), json!(ms));
    }
    // The harness's turn identity groups every event of one prompt.
    let turn = get_str(raw, &["prompt_id", "turn_id"]).map(str::to_string);
    if let Some(t) = &turn {
        p.insert("turn".into(), json!(bounded(t, 128)));
    }
    let mut link = None;
    // A harness-assigned identity makes a duplicate delivery idempotent. Without one the capture
    // time is used, so two genuinely separate events can never be mistaken for one.
    let mut discriminator: Option<String> = None;
    let (kind, lifecycle, confidence) = match (harness, event) {
        (Harness::Zsh, "command") => {
            let cmd = get_str(raw, &["cmd"])
                .ok_or_else(|| Error::Invalid("zsh capture needs cmd".into()))?;
            p.insert("cmd".into(), json!(bounded(cmd, CMD_MAX)));
            if let Some(code) = get_i64(raw, &["exit"]) {
                p.insert("exit".into(), json!(code));
                // 130 is SIGINT (Ctrl-C): the user interrupted it. Any other non-zero status, such
                // as 255 from a remote shell or a signal death, is a failure.
                p.insert(
                    "status".into(),
                    json!(if code == 0 {
                        "ok"
                    } else if code == 130 {
                        "interrupted"
                    } else {
                        "fail"
                    }),
                );
            }
            if let Some(ms) = get_i64(raw, &["duration_ms"]) {
                p.insert("duration_ms".into(), json!(ms));
            }
            if let Some(seq) = get_i64(raw, &["seq"]) {
                discriminator = Some(seq.to_string());
            }
            let failed = get_i64(raw, &["exit"]).is_some_and(|c| c != 0);
            (
                if failed { "cmd.fail" } else { "cmd.run" },
                "command",
                Confidence::High,
            )
        }
        (Harness::Zsh, other) => {
            return Err(Error::Invalid(format!("unsupported zsh event {other:?}")))
        }
        (_, "SessionStart") => {
            p.insert("event".into(), json!("start"));
            if let Some(src) = get_str(raw, &["source"]) {
                p.insert("reason".into(), json!(bounded(src, 40)));
            }
            ("ai.session", "session.start", Confidence::High)
        }
        (_, "SessionEnd") => {
            p.insert("event".into(), json!("end"));
            if let Some(r) = get_str(raw, &["reason"]) {
                p.insert("reason".into(), json!(bounded(r, 40)));
            }
            ("ai.session", "session.end", Confidence::High)
        }
        (_, "UserPromptSubmit") => {
            let text = get_str(raw, &["prompt", "user_prompt"]).unwrap_or("");
            if text.trim().is_empty() {
                return Ok(None);
            }
            p.insert("text".into(), json!(bounded(text, PROMPT_MAX)));
            discriminator = turn.clone();
            ("ai.turn", "prompt", Confidence::High)
        }
        (_, "PreToolUse") => return Ok(None),
        (_, "PostToolUse") | (_, "PostToolUseFailure") => {
            let tool = get_str(raw, &["tool_name", "toolName"])
                .unwrap_or("")
                .to_string();
            // Borrowed, never cloned: a response can be tens of MiB of tool output, and only its
            // outcome fields are read; none of its content enters the event.
            let input = raw.get("tool_input").unwrap_or(&Value::Null);
            let resp = raw
                .get("tool_response")
                .or_else(|| raw.get("tool_output"))
                .unwrap_or(&Value::Null);
            if let Some(id) = get_str(raw, &["tool_use_id", "call_id", "tool_call_id"]) {
                p.insert("correlation".into(), json!(id));
                discriminator = Some(id.to_string());
            }
            let (mut status, mut exit) = tool_outcome(resp);
            if event == "PostToolUseFailure" {
                status = Some(
                    if raw.get("is_interrupt").and_then(Value::as_bool) == Some(true) {
                        "interrupted"
                    } else {
                        "fail"
                    },
                );
                exit = get_i64(raw, &["exit_code"]).or(exit);
                if let Some(err) = get_str(raw, &["error"]) {
                    // Claude reports a failed shell's exit status only in this text
                    if harness == Harness::Claude && exit.is_none() {
                        exit = exit_from_error(err);
                    }
                    p.insert("error".into(), json!(bounded(err, DETAIL_MAX)));
                }
            } else if harness == Harness::Claude && status.is_none() {
                // Claude fires `PostToolUse` only after a tool succeeds and `PostToolUseFailure`
                // after it fails, so the hook type is Claude's own report. Codex
                // gives no such guarantee: its outcome stays unset unless the response reports one.
                status = Some("ok");
            }
            if let Some(s) = status {
                p.insert("status".into(), json!(s));
            }
            if let Some(e) = exit {
                p.insert("exit".into(), json!(e));
            }
            if shell_tool(&tool) {
                let cmd = shell_command(input).unwrap_or_default();
                if cmd.trim().is_empty() {
                    return Ok(None);
                }
                p.insert("tool".into(), json!(tool));
                p.insert("cmd".into(), json!(bounded(&cmd, CMD_MAX)));
                if let Some(d) = get_str(input, &["description", "justification"]) {
                    p.insert("desc".into(), json!(bounded(d, DETAIL_MAX)));
                }
                let failed = matches!(status, Some("fail") | Some("interrupted"));
                (
                    if failed { "cmd.fail" } else { "cmd.run" },
                    "tool",
                    Confidence::High,
                )
            } else if tool.is_empty() {
                return Ok(None);
            } else {
                p.insert("tool".into(), json!(bounded(&tool, 128)));
                if let Some((key, is_ref)) = salient(&tool) {
                    if let Some(d) = input.get(key).and_then(Value::as_str) {
                        p.insert("detail".into(), json!(bounded(d, DETAIL_MAX)));
                        if is_ref {
                            link = Some(bounded(d, 4096));
                        }
                    }
                }
                ("ai.tool", "tool", Confidence::Low)
            }
        }
        (_, "Stop") => {
            if raw.get("stop_hook_active").and_then(Value::as_bool) == Some(true) {
                p.insert("reason".into(), json!("stop-hook-active"));
            } else {
                discriminator = turn.clone();
            }
            ("ai.stop", "stop", Confidence::High)
        }
        (_, "SubagentStart") | (_, "SubagentStop") => {
            if let Some(id) = get_str(raw, &["agent_id"]) {
                p.insert("correlation".into(), json!(id));
                discriminator = Some(format!("{event}:{id}"));
            }
            let lc = if event == "SubagentStart" {
                "subagent.start"
            } else {
                "subagent.stop"
            };
            ("ai.subagent", lc, Confidence::High)
        }
        (_, "PreCompact") | (_, "PostCompact") => {
            if let Some(t) = get_str(raw, &["trigger"]) {
                p.insert("trigger".into(), json!(bounded(t, 40)));
            }
            p.insert(
                "event".into(),
                json!(if event == "PreCompact" { "pre" } else { "post" }),
            );
            ("ai.compact", "compact", Confidence::High)
        }
        (_, "Interrupt") => {
            p.insert("status".into(), json!("interrupted"));
            discriminator = turn.clone();
            ("ai.interrupt", "interrupt", Confidence::High)
        }
        (_, "Notification") => {
            if let Some(t) = get_str(raw, &["notification_type", "type"]) {
                p.insert("reason".into(), json!(bounded(t, 60)));
            }
            ("ai.notify", "notification", Confidence::Low)
        }
        (_, other) => {
            return Err(Error::Invalid(format!(
                "unsupported {} hook event {other:?}",
                harness.name()
            )))
        }
    };
    p.insert("lifecycle".into(), json!(lifecycle));
    let sid = session_id.clone().unwrap_or_else(|| "-".into());
    let disc = discriminator.unwrap_or_else(|| format!("t{}", capture_nanos()));
    p.insert(
        "event_uid".into(),
        json!(format!("{}:{sid}:{lifecycle}:{disc}", harness.name())),
    );
    Ok(Some(EventInput {
        ts,
        kind: kind.into(),
        source: harness.source().into(),
        confidence,
        payload: Some(Value::Object(p).to_string()),
        link,
    }))
}

#[cfg(test)]
mod tests {
    // Every credential-shaped string in these tests is a FAKE fixture (FIXTURE/FAKE/FIX markers),
    // never a real secret: the redaction rules need realistic shapes to prove themselves.
    use super::*;

    fn payload(e: &EventInput) -> Value {
        serde_json::from_str(e.payload.as_deref().unwrap()).unwrap()
    }

    #[test]
    fn claude_session_prompt_and_tools_normalise() {
        let s = json!({"session_id":"abcdef0123456789","cwd":"/srv/projects/argus/crates","source":"startup"});
        let e = normalize(Harness::Claude, "SessionStart", &s, 1)
            .unwrap()
            .unwrap();
        let p = payload(&e);
        assert_eq!(
            (e.kind.as_str(), e.source.as_str()),
            ("ai.session", "hook:claude")
        );
        assert_eq!(
            (
                p["event"].as_str(),
                p["session"].as_str(),
                p["scope"].as_str()
            ),
            (Some("start"), Some("abcdef01"), Some("argus"))
        );
        assert_eq!(p["lifecycle"], "session.start");
        assert!(p["event_uid"]
            .as_str()
            .unwrap()
            .starts_with("claude:abcdef0123456789:session.start:"));

        let t = json!({"session_id":"s1","cwd":"/","prompt":"x".repeat(900)});
        let e = normalize(Harness::Claude, "UserPromptSubmit", &t, 1)
            .unwrap()
            .unwrap();
        assert_eq!(
            payload(&e)["text"].as_str().unwrap().chars().count(),
            PROMPT_MAX
        );

        // a secret straddling the cut is redacted whole before the cut
        let cut = json!({"session_id":"s1","cwd":"/","prompt":format!("{} sk-proj-FIXstraddle0123456789abcdef", "y".repeat(475))});
        let e = normalize(Harness::Claude, "UserPromptSubmit", &cut, 1)
            .unwrap()
            .unwrap();
        let text = payload(&e)["text"].as_str().unwrap().to_string();
        assert!(
            !text.contains("FIXstr") && !text.contains("sk-proj-FIX"),
            "{text}"
        );

        let b = json!({"session_id":"s1","cwd":"/x","tool_name":"Bash","tool_use_id":"toolu_1",
            "tool_input":{"command":"ls -la","description":"list"},"tool_response":{"stdout":"","interrupted":true}});
        let e = normalize(Harness::Claude, "PostToolUse", &b, 1)
            .unwrap()
            .unwrap();
        let p = payload(&e);
        assert_eq!(
            (
                e.kind.as_str(),
                p["status"].as_str(),
                p["correlation"].as_str()
            ),
            ("cmd.fail", Some("interrupted"), Some("toolu_1"))
        );
        assert_eq!(p["event_uid"], "claude:s1:tool:toolu_1");

        let r = json!({"session_id":"s1","cwd":"/x","tool_name":"Read","tool_input":{"file_path":"/etc/hosts"},"tool_response":{}});
        let e = normalize(Harness::Claude, "PostToolUse", &r, 1)
            .unwrap()
            .unwrap();
        assert_eq!(
            (e.kind.as_str(), e.link.as_deref()),
            ("ai.tool", Some("/etc/hosts"))
        );
        assert_eq!(
            payload(&e)["status"],
            "ok",
            "Claude's PostToolUse is its report of success"
        );

        assert!(normalize(Harness::Claude, "PreToolUse", &r, 1)
            .unwrap()
            .is_none());
        assert!(normalize(Harness::Claude, "Bogus", &r, 1).is_err());
    }

    /// (kind, status, exit) of one normalised post-tool event.
    fn outcome(h: Harness, event: &str, raw: Value) -> (String, Option<String>, Option<i64>) {
        let e = normalize(h, event, &raw, 1).unwrap().unwrap();
        let p = payload(&e);
        (
            e.kind,
            p["status"].as_str().map(str::to_string),
            p["exit"].as_i64(),
        )
    }

    fn o(
        kind: &str,
        status: Option<&str>,
        exit: Option<i64>,
    ) -> (String, Option<String>, Option<i64>) {
        (kind.to_string(), status.map(str::to_string), exit)
    }

    #[test]
    fn claude_outcome_comes_from_hook_type_and_failure_text() {
        let bash = |resp: Value| {
            json!({"session_id":"s1","tool_name":"Bash","tool_use_id":"t",
            "tool_input":{"command":"true"},"tool_response":resp})
        };
        let fail = |extra: Value| {
            let mut v = json!({"session_id":"s1","tool_name":"Bash","tool_use_id":"t",
                "tool_input":{"command":"false"}});
            v.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            v
        };
        let c = Harness::Claude;
        // success fallback: shell and non-shell, with and without a response
        assert_eq!(
            outcome(
                c,
                "PostToolUse",
                bash(json!({"stdout":"","stderr":"","interrupted":false}))
            ),
            o("cmd.run", Some("ok"), None)
        );
        assert_eq!(
            outcome(
                c,
                "PostToolUse",
                json!({"session_id":"s1","tool_name":"Glob","tool_input":{}})
            ),
            o("ai.tool", Some("ok"), None)
        );
        // explicit response outcomes keep precedence over the fallback
        assert_eq!(
            outcome(c, "PostToolUse", bash(json!({"interrupted":true}))),
            o("cmd.fail", Some("interrupted"), None)
        );
        assert_eq!(
            outcome(c, "PostToolUse", bash(json!({"is_error":true}))),
            o("cmd.fail", Some("fail"), None)
        );
        assert_eq!(
            outcome(c, "PostToolUse", bash(json!({"success":false}))),
            o("cmd.fail", Some("fail"), None)
        );
        assert_eq!(
            outcome(c, "PostToolUse", bash(json!({"exit_code":2}))),
            o("cmd.fail", Some("fail"), Some(2))
        );
        assert_eq!(
            outcome(c, "PostToolUse", bash(json!({"exit_code":0}))),
            o("cmd.run", Some("ok"), Some(0))
        );
        // failure text carries the exit when no integer is reported (observed in live Claude hooks)
        assert_eq!(
            outcome(
                c,
                "PostToolUseFailure",
                fail(json!({"error":"Exit code 1"}))
            ),
            o("cmd.fail", Some("fail"), Some(1))
        );
        assert_eq!(
            outcome(
                c,
                "PostToolUseFailure",
                fail(json!({"error":"Exit code 3\nstderr text"}))
            ),
            o("cmd.fail", Some("fail"), Some(3))
        );
        // an integer at the top level or in the response wins over the text
        assert_eq!(
            outcome(
                c,
                "PostToolUseFailure",
                fail(json!({"error":"Exit code 3","exit_code":5}))
            ),
            o("cmd.fail", Some("fail"), Some(5))
        );
        assert_eq!(
            outcome(
                c,
                "PostToolUseFailure",
                fail(json!({"error":"Exit code 3","tool_response":{"exit_code":7}}))
            ),
            o("cmd.fail", Some("fail"), Some(7))
        );
        // missing, malformed or overflowing text leaves the exit absent; the failure stands
        for err in [
            None,
            Some("Command failed"),
            Some("Exit code"),
            Some("Exit code "),
            Some("Exit code abc"),
            Some("Exit code 12abc"),
            Some("Exit code -1"),
            Some("Exit code +1"),
            Some("Exit code  1"),
            Some("exit code 1"),
            Some("Exit code 99999999999999999999"),
        ] {
            let extra = err.map_or(json!({}), |e| json!({"error": e}));
            assert_eq!(
                outcome(c, "PostToolUseFailure", fail(extra)),
                o("cmd.fail", Some("fail"), None),
                "{err:?}"
            );
        }
        assert_eq!(
            outcome(
                c,
                "PostToolUseFailure",
                fail(json!({"error":"Exit code 130","is_interrupt":true}))
            ),
            o("cmd.fail", Some("interrupted"), Some(130))
        );

        // Codex is unchanged: a response without an outcome stays unset, and its failure text is
        // not parsed
        let x = Harness::Codex;
        for resp in [json!({}), json!("probe\n"), json!(""), Value::Null] {
            assert_eq!(
                outcome(x, "PostToolUse", bash(resp.clone())),
                o("cmd.run", None, None),
                "{resp}"
            );
        }
        assert_eq!(
            outcome(
                x,
                "PostToolUse",
                json!({"session_id":"c1","tool_name":"Read","tool_input":{}})
            ),
            o("ai.tool", None, None)
        );
        assert_eq!(
            outcome(
                x,
                "PostToolUseFailure",
                fail(json!({"error":"Exit code 3"}))
            ),
            o("cmd.fail", Some("fail"), None)
        );
    }

    #[test]
    fn scope_comes_from_the_first_matching_project_root() {
        let roots = vec!["/srv/projects/".to_string(), "/data/src/".to_string()];
        assert_eq!(
            scope_in(&roots, "/srv/projects/argus/crates").as_deref(),
            Some("argus")
        );
        assert_eq!(scope_in(&roots, "/data/src/site").as_deref(), Some("site"));
        assert_eq!(
            scope_in(&roots, "/srv/projects/").as_deref(),
            Some("/srv/projects/")
        );
        assert_eq!(
            scope_in(&roots, "/srv/other").as_deref(),
            Some("/srv/other")
        );
        assert_eq!(
            scope_in(&[], "/srv/projects/argus").as_deref(),
            Some("/srv/projects/argus")
        );
        assert_eq!(scope_in(&roots, ""), None);
    }

    #[test]
    fn lifecycle_events_map_to_their_kinds() {
        let base = json!({"session_id":"s9","cwd":"/srv/ops","trigger":"auto","agent_type":"Explore","agent_id":"ag1"});
        for (ev, kind, lc) in [
            ("Stop", "ai.stop", "stop"),
            ("SubagentStart", "ai.subagent", "subagent.start"),
            ("SubagentStop", "ai.subagent", "subagent.stop"),
            ("PreCompact", "ai.compact", "compact"),
            ("Notification", "ai.notify", "notification"),
            ("Interrupt", "ai.interrupt", "interrupt"),
            ("SessionEnd", "ai.session", "session.end"),
        ] {
            let e = normalize(Harness::Codex, ev, &base, 1).unwrap().unwrap();
            assert_eq!(e.kind, kind, "{ev}");
            assert_eq!(e.source, "hook:codex");
            assert_eq!(payload(&e)["lifecycle"], lc, "{ev}");
        }
    }

    #[test]
    fn only_a_shell_with_a_c_flag_is_unwrapped_to_its_script() {
        let cmd = |argv: Value| shell_command(&json!({ "command": argv }));
        assert_eq!(cmd(json!(["bash", "-lc", "make"])).as_deref(), Some("make"));
        assert_eq!(
            cmd(json!(["/bin/sh", "-c", "ls -l"])).as_deref(),
            Some("ls -l")
        );
        // a `c` inside another flag, or a non-shell program, keeps the whole command
        assert_eq!(
            cmd(json!(["grep", "-c", "x", "f.txt"])).as_deref(),
            Some("grep -c x f.txt")
        );
        assert_eq!(
            cmd(json!(["grep", "-c", "x"])).as_deref(),
            Some("grep -c x")
        );
        assert_eq!(
            cmd(json!(["cp", "-rc", "src"])).as_deref(),
            Some("cp -rc src")
        );
    }

    #[test]
    fn codex_shell_argv_and_zsh_commands_normalise() {
        let c = json!({"session_id":"c1","cwd":"/srv/projects/webapp","tool_name":"shell","call_id":"call_9",
            "tool_input":{"command":["bash","-lc","cargo test"]},"tool_response":{"exit_code":101}});
        let e = normalize(Harness::Codex, "PostToolUse", &c, 1)
            .unwrap()
            .unwrap();
        let p = payload(&e);
        assert_eq!(
            (
                e.kind.as_str(),
                p["cmd"].as_str(),
                p["exit"].as_i64(),
                p["status"].as_str()
            ),
            ("cmd.fail", Some("cargo test"), Some(101), Some("fail"))
        );
        // a joined argv keeps a spaced value as one quoted word, so its redaction covers all of it
        let a = json!({"session_id":"c1","cwd":"/","tool_name":"shell","call_id":"call_10",
            "tool_input":{"command":["openssl","enc","-pass","pass:FIXargv two","-k","FIXk two","-in","a b.txt"]},"tool_response":{}});
        let cmd = payload(
            &normalize(Harness::Codex, "PostToolUse", &a, 1)
                .unwrap()
                .unwrap(),
        )["cmd"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(!cmd.contains("FIX") && !cmd.contains("two"), "{cmd}");
        assert!(
            cmd.contains("'a b.txt'"),
            "ordinary arguments keep their quoting: {cmd}"
        );
        let z = json!({"cmd":"make","cwd":"/srv/projects/argus","exit":0,"duration_ms":1234,"seq":7,"session_id":"zsh-42-1"});
        let e = normalize(Harness::Zsh, "command", &z, 1).unwrap().unwrap();
        let p = payload(&e);
        assert_eq!(
            (
                e.kind.as_str(),
                p["status"].as_str(),
                p["duration_ms"].as_i64(),
                p["scope"].as_str()
            ),
            ("cmd.run", Some("ok"), Some(1234), Some("argus"))
        );
        assert_eq!(p["event_uid"], "zsh:zsh-42-1:command:7");
        let z = json!({"cmd":"sleep 9","cwd":"/","exit":130});
        assert_eq!(
            payload(&normalize(Harness::Zsh, "command", &z, 1).unwrap().unwrap())["status"],
            "interrupted"
        );
    }
}
