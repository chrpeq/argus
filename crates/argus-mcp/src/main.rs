//! argus MCP adapter — exposes the trusted core over MCP (rmcp/stdio).
//!
//! Thin and replaceable: every request is untrusted and is validated by `argus-core`,
//! never here. Tools are the version-1 read contract (`events`, `event`, `source`, `find`,
//! `duplicates`, `health`, `capabilities`), the legacy reads (`tail`, `search`, `semantic`,
//! `stats`), append-as-evidence (`log`, stamped with the untrusted `ai:mcp` source) and
//! `propose` (AI risky-op proposals — evidence, never executed). There is deliberately NO
//! delete/mutate tool: the guard forbids AI from confirming risky writes, so destructive ops
//! stay on the human CLI path.

use std::sync::OnceLock;

use argus_core::{
    capture, embed, guard, ledger, now, pause, read_contract, retrieval, time_bound, Confidence,
    Db, EventInput,
};
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, Content, ServerCapabilities, ServerInfo},
    tool, tool_handler, tool_router,
    transport::stdio,
    ServerHandler, ServiceExt,
};
use schemars::JsonSchema;
use serde::Deserialize;

/// Source stamped on every event arriving over MCP — untrusted by construction.
const MCP_SOURCE: &str = "ai:mcp";

fn default_limit() -> i64 {
    20
}

#[derive(Deserialize, JsonSchema)]
struct TailArgs {
    /// Max events to return (newest first).
    #[serde(default = "default_limit")]
    limit: i64,
    /// Filter by kind; also matches `kind.*` children.
    #[serde(default)]
    kind: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct EventsArgs {
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    kinds: Option<Vec<String>>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    status: Option<String>,
    /// Inclusive start: epoch seconds (number or string), "YYYY-MM-DD[ HH:MM[:SS]]" at the configured UTC offset, or RFC 3339 with an offset ("2026-11-09T17:30:00+10:00"). A date alone is midnight.
    #[serde(default)]
    since: Option<TimeBound>,
    /// Inclusive end, in the same forms. A date alone is midnight starting that day, not its end; a whole day ends at "YYYY-MM-DD 23:59:59".
    #[serde(default)]
    until: Option<TimeBound>,
    #[serde(default)]
    payload_deep: Option<i64>,
    #[serde(default)]
    text: Option<String>,
}

/// One `events` bound: epoch seconds as a JSON number, as before, or a string in any form the
/// shared core parser accepts (`argus_core::time_bound`).
#[derive(Deserialize, JsonSchema)]
#[serde(untagged)]
enum TimeBound {
    Seconds(i64),
    Text(String),
}

impl TimeBound {
    fn seconds(b: Option<Self>) -> argus_core::error::Result<Option<i64>> {
        b.map(|b| match b {
            TimeBound::Seconds(n) => Ok(n),
            TimeBound::Text(s) => time_bound::parse_bound(&s),
        })
        .transpose()
    }
}

#[derive(Deserialize, JsonSchema)]
struct EventArgs {
    id: i64,
}

#[derive(Deserialize, JsonSchema)]
struct PageArgs {
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
}

#[derive(Deserialize, JsonSchema)]
struct FindArgs {
    /// 1-1024 bytes: words (adjacent means AND), quoted phrases, terminal prefixes (argus*), uppercase AND/OR/NOT, NEAR or NEAR/1..50 (bare means 10). Malformed queries are Invalid.
    query: String,
    #[serde(default = "default_limit")]
    limit: i64,
    #[serde(default)]
    offset: i64,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    session: Option<String>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    since: Option<i64>,
    #[serde(default)]
    until: Option<i64>,
}

#[derive(Deserialize, JsonSchema)]
struct SearchArgs {
    /// Safe 1-1024-byte text query: words (adjacent means AND), quoted phrases, terminal prefixes (argus*), uppercase AND/OR/NOT, NEAR or NEAR/1..50 (bare means 10). Malformed queries are Invalid.
    query: String,
    #[serde(default = "default_limit")]
    limit: i64,
}

#[derive(Deserialize, JsonSchema)]
struct LogArgs {
    /// Event kind, e.g. `ai.turn`, `decision`, `note`.
    kind: String,
    /// Optional JSON payload.
    #[serde(default)]
    payload: Option<serde_json::Value>,
    /// Trust level: high|medium|low (default low — MCP input is untrusted).
    #[serde(default)]
    confidence: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
struct SemanticArgs {
    /// Natural-language query — finds files *about* this, not just keyword matches.
    query: String,
    #[serde(default = "default_limit")]
    limit: i64,
}

#[derive(Deserialize, JsonSchema)]
struct ProposeArgs {
    /// Operation tag, e.g. `file.delete`, `event.delete`, `publish`.
    op: String,
    /// Optional JSON detail.
    #[serde(default)]
    detail: Option<serde_json::Value>,
}

#[derive(Clone)]
#[allow(dead_code)] // tool_router is read by the generated #[tool_handler] code
pub struct Argus {
    tool_router: ToolRouter<Self>,
}

impl Argus {
    pub fn new() -> Self {
        Self {
            tool_router: Self::tool_router(),
        }
    }
}

impl Default for Argus {
    fn default() -> Self {
        Self::new()
    }
}

fn err(msg: impl Into<String>) -> CallToolResult {
    CallToolResult::error(vec![Content::text(msg.into())])
}

fn ok_json<T: serde::Serialize>(v: &T) -> CallToolResult {
    match serde_json::to_string_pretty(v) {
        Ok(s) => CallToolResult::success(vec![Content::text(s)]),
        Err(e) => err(format!("encode error: {e}")),
    }
}

fn event_json(e: &argus_core::Event) -> serde_json::Value {
    serde_json::json!({
        "id": e.id, "ts": e.ts, "kind": e.kind, "source": e.source,
        "confidence": e.confidence, "payload": e.payload, "ref": e.link,
    })
}

/// Lazily-loaded shared embedder — the model loads on the first `semantic` call.
fn embedder() -> std::result::Result<&'static embed::Embedder, CallToolResult> {
    static EMBEDDER: OnceLock<embed::Embedder> = OnceLock::new();
    if let Some(e) = EMBEDDER.get() {
        return Ok(e);
    }
    match embed::Embedder::new() {
        Ok(e) => {
            let _ = EMBEDDER.set(e);
            Ok(EMBEDDER.get().expect("embedder set"))
        }
        Err(e) => Err(err(e.to_string())),
    }
}

#[tool_router]
impl Argus {
    /// Versioned, filtered activity page with total and stable timestamp/ID ordering.
    #[tool(
        description = "Version 1 activity page, newest timestamp then ID. Filters: kind or OR kinds (1–16), source, scope, session, status, integer payload_deep, case-insensitive literal payload text, and inclusive since/until bounds as epoch seconds, YYYY-MM-DD[ HH:MM[:SS]] at the configured UTC offset (a date alone is midnight) or RFC 3339 with an offset; limit 1–100, offset 0–100000.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn events(&self, Parameters(a): Parameters<EventsArgs>) -> CallToolResult {
        let db = match Db::open_default_readonly() {
            Ok(d) => d,
            Err(e) => return err(e.to_string()),
        };
        let (since, until) = match (TimeBound::seconds(a.since), TimeBound::seconds(a.until)) {
            (Ok(s), Ok(u)) => (s, u),
            (Err(e), _) | (_, Err(e)) => return err(e.to_string()),
        };
        let q = read_contract::EventQuery {
            limit: a.limit,
            offset: a.offset,
            kind: a.kind,
            kinds: a.kinds,
            source: a.source,
            scope: a.scope,
            session: a.session,
            status: a.status,
            since,
            until,
            payload_deep: a.payload_deep,
            text: a.text,
        };
        match read_contract::events(&db, &q) {
            Ok(v) => ok_json(&v),
            Err(e) => err(e.to_string()),
        }
    }

    /// One activity event by ID.
    #[tool(
        description = "Read one ledger event by positive ID. Returns null when absent.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn event(&self, Parameters(a): Parameters<EventArgs>) -> CallToolResult {
        let db = match Db::open_default_readonly() {
            Ok(d) => d,
            Err(e) => return err(e.to_string()),
        };
        match read_contract::event(&db, a.id) {
            Ok(v) => ok_json(&read_contract::event_value(v)),
            Err(e) => err(e.to_string()),
        }
    }

    /// Indexed source metadata and projection provenance by file ID.
    #[tool(
        description = "Read one indexed source's metadata and projection state by positive file ID; never serves file bytes.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn source(&self, Parameters(a): Parameters<EventArgs>) -> CallToolResult {
        let db = match Db::open_default_readonly() {
            Ok(d) => d,
            Err(e) => return err(e.to_string()),
        };
        match read_contract::source(&db, a.id) {
            Ok(v) => ok_json(&read_contract::source_value(v)),
            Err(e) => err(e.to_string()),
        }
    }

    /// Hybrid file retrieval with exact filters and ranking evidence.
    #[tool(
        description = "Version 1 hybrid retrieval over indexed source chunks. Query accepts words (adjacent means AND), quoted phrases, terminal prefixes (argus*), uppercase AND/OR/NOT, and NEAR or NEAR/1..50 (bare NEAR is 10); 1-1024 bytes, malformed queries return Invalid. Returns a bounded page, lexical/vector rank and explanation. Vector unavailability is reported as degraded.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn find(&self, Parameters(a): Parameters<FindArgs>) -> CallToolResult {
        if let Err(e) = read_contract::validate_page(a.limit, a.offset) {
            return err(e.to_string());
        }
        let db = match Db::open_default_readonly() {
            Ok(d) => d,
            Err(e) => return err(e.to_string()),
        };
        let q = retrieval::FindQuery {
            text: a.query,
            limit: a.limit,
            offset: a.offset,
            scope: a.scope,
            session: a.session,
            source: a.source,
            kind: a.kind,
            status: a.status,
            since: a.since,
            until: a.until,
        };
        let emb = embedder().ok();
        match retrieval::find(&db, &q, emb) {
            Ok(v) => ok_json(&read_contract::find_value(v)),
            Err(e) => err(e.to_string()),
        }
    }

    /// Duplicate file groups.
    #[tool(
        description = "Version 1 content duplicate groups, paginated by hash order.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn duplicates(&self, Parameters(a): Parameters<PageArgs>) -> CallToolResult {
        let db = match Db::open_default_readonly() {
            Ok(d) => d,
            Err(e) => return err(e.to_string()),
        };
        match read_contract::duplicates(&db, a.limit, a.offset) {
            Ok(v) => ok_json(&v),
            Err(e) => err(e.to_string()),
        }
    }

    /// Store, projection and vector health.
    #[tool(
        description = "Version 1 Argus ledger, schema, projection and vector health with degraded state and capabilities.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn health(&self) -> CallToolResult {
        let db = match Db::open_default_readonly() {
            Ok(d) => d,
            Err(e) => return err(e.to_string()),
        };
        match read_contract::health(&db) {
            Ok(v) => ok_json(&v),
            Err(e) => err(e.to_string()),
        }
    }

    /// Read/write surface capabilities and limits.
    #[tool(
        description = "Version 1 supported read operations, write authority, backends and request limits.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn capabilities(&self) -> CallToolResult {
        ok_json(&read_contract::capabilities())
    }

    /// Recent ledger events, newest first.
    #[tool(
        description = "List recent activity-ledger events (newest first). Optional `kind` filter matches the kind and its `kind.*` children.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn tail(&self, Parameters(a): Parameters<TailArgs>) -> CallToolResult {
        let db = match Db::open_default_readonly() {
            Ok(d) => d,
            Err(e) => return err(format!("db: {e}")),
        };
        match ledger::recent(&db, a.limit, a.kind.as_deref()) {
            Ok(rows) => ok_json(&rows.iter().map(event_json).collect::<Vec<_>>()),
            Err(e) => err(e.to_string()),
        }
    }

    /// Full-text search over indexed file contents.
    #[tool(
        description = "Full-text search over indexed file contents. Query accepts words (adjacent means AND), quoted phrases, terminal prefixes (argus*), uppercase AND/OR/NOT, and NEAR or NEAR/1..50 (bare NEAR is 10); 1-1024 bytes, malformed queries return Invalid. Returns matching paths and snippets; stale sources are marked and their snippets hidden.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn search(&self, Parameters(a): Parameters<SearchArgs>) -> CallToolResult {
        let db = match Db::open_default_readonly() {
            Ok(d) => d,
            Err(e) => return err(format!("db: {e}")),
        };
        match retrieval::search(&db, &a.query, a.limit) {
            Ok(hits) => ok_json(
                &hits
                    .iter()
                    .map(|h| serde_json::json!({ "file_id": h.file_id, "path": h.path, "snippet": h.snippet, "stale": h.stale }))
                    .collect::<Vec<_>>(),
            ),
            Err(e) => err(e.to_string()),
        }
    }

    /// Semantic (vector) search over indexed file contents.
    #[tool(
        description = "Semantic (vector) search over indexed file contents, scored by each file's best chunk — find files about a concept, not just keyword matches. Complements `search` (which is lexical/FTS5). Needs the local embedding model; without it the error says so.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn semantic(&self, Parameters(a): Parameters<SemanticArgs>) -> CallToolResult {
        let db = match Db::open_default_readonly() {
            Ok(d) => d,
            Err(e) => return err(format!("db: {e}")),
        };
        let emb = match embedder() {
            Ok(e) => e,
            Err(r) => return r,
        };
        match embed::vector_search(&db, emb, &a.query, a.limit) {
            Ok(hits) => ok_json(
                &hits
                    .iter()
                    .map(|h| serde_json::json!({ "file_id": h.file_id, "path": h.path, "score": h.score }))
                    .collect::<Vec<_>>(),
            ),
            Err(e) => err(e.to_string()),
        }
    }

    /// Ledger summary.
    #[tool(
        description = "Ledger summary: total events, indexed files, and counts by kind.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn stats(&self) -> CallToolResult {
        let db = match Db::open_default_readonly() {
            Ok(d) => d,
            Err(e) => return err(format!("db: {e}")),
        };
        let counts = (|| -> argus_core::Result<_> {
            Ok((
                ledger::count(&db)?,
                ledger::file_count(&db)?,
                ledger::counts_by_kind(&db)?,
            ))
        })();
        let (events, files, by_kind) = match counts {
            Ok(c) => c,
            Err(e) => return err(format!("stats: {e}")),
        };
        let by_kind: serde_json::Map<String, serde_json::Value> = by_kind
            .into_iter()
            .map(|(k, n)| (k, serde_json::json!(n)))
            .collect();
        ok_json(&serde_json::json!({ "events": events, "files": files, "by_kind": by_kind }))
    }

    /// Append an event to the ledger (evidence). Source is stamped untrusted.
    #[tool(
        description = "Append an event to the activity ledger. The source is stamped `ai:mcp` (untrusted, AI-flagged); this is evidence capture, not an authoritative action.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn log(&self, Parameters(a): Parameters<LogArgs>) -> CallToolResult {
        let confidence = match a
            .confidence
            .as_deref()
            .unwrap_or("low")
            .parse::<Confidence>()
        {
            Ok(c) => c,
            Err(e) => return err(e.to_string()),
        };
        let mut ev = EventInput {
            ts: now(),
            kind: a.kind,
            source: MCP_SOURCE.into(),
            confidence,
            payload: a.payload.map(|v| v.to_string()),
            link: None,
        };
        match capture::append(&mut ev, Db::open_default) {
            Ok(capture::Captured::Stored(id)) => ok_json(&serde_json::json!({ "id": id })),
            Ok(capture::Captured::Dropped(rule)) => {
                ok_json(&serde_json::json!({ "id": null, "dropped": rule }))
            }
            Ok(capture::Captured::Paused) => {
                err("argus store paused for maintenance; event not recorded")
            }
            Err(argus_core::Error::Duplicate(_)) => {
                ok_json(&serde_json::json!({ "id": null, "duplicate": true }))
            }
            Err(e) => err(e.to_string()),
        }
    }

    /// Record an AI proposal for a risky op — evidence only, never executed.
    #[tool(
        description = "Propose a risky/canonical operation (e.g. file.delete). Recorded as a `proposal` event for human review — argus never executes it from MCP.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            open_world_hint = false
        )
    )]
    async fn propose(&self, Parameters(a): Parameters<ProposeArgs>) -> CallToolResult {
        if pause::is_paused() {
            pause::record_dropped("proposal", MCP_SOURCE);
            return err("argus store paused for maintenance; proposal not recorded");
        }
        let db = match Db::open_default() {
            Ok(d) => d,
            Err(e) => return err(format!("db: {e}")),
        };
        let op = guard::OpKind::from_tag(&a.op);
        let detail = a.detail.unwrap_or(serde_json::Value::Null);
        match guard::record_proposal(&db, MCP_SOURCE, &op, detail) {
            Ok(id) => ok_json(&serde_json::json!({ "id": id, "status": "proposed" })),
            Err(e) => err(e.to_string()),
        }
    }
}

#[tool_handler]
impl ServerHandler for Argus {
    fn get_info(&self) -> ServerInfo {
        let mut info = ServerInfo::default();
        info.server_info = {
            let mut imp = rmcp::model::Implementation::default();
            imp.name = "argus".into();
            imp.version = env!("CARGO_PKG_VERSION").into();
            imp
        };
        info.instructions = Some(
            "argus control plane. Use `events`, `event`, `source`, `find`, `duplicates`, `health` and `capabilities` for version-1 read contracts. Legacy `tail`, `search`, `semantic` and `stats` remain. `log` appends untrusted evidence and `propose` records a proposal; neither executes a risky operation. All input is untrusted and destructive writes require a human via the CLI."
                .into(),
        );
        info.capabilities = ServerCapabilities::builder().enable_tools().build();
        info
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Any argument is a query about the binary; the MCP server takes none.
    if let Some(arg) = std::env::args().nth(1) {
        match arg.as_str() {
            "-V" | "--version" => println!("argus-mcp {}", env!("CARGO_PKG_VERSION")),
            "-h" | "--help" => println!(
                "argus-mcp {}: Argus MCP server over stdio. Run with no arguments.",
                env!("CARGO_PKG_VERSION")
            ),
            other => {
                eprintln!("argus-mcp: unexpected argument {other:?}; try --help");
                std::process::exit(2);
            }
        }
        return Ok(());
    }
    if let Err(e) = argus_core::config::load() {
        eprintln!("argus-mcp: {e}");
        std::process::exit(e.exit_code());
    }
    let service = Argus::new().serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}
