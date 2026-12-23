//! argus-http — read-only HTTP adapter: embedded dashboard + JSON API.
//!
//! Binds 127.0.0.1:7433 (or $ARGUS_HTTP_ADDR). GET-only, no write surface.
//! Loopback-only by design, with no authentication layer: it serves a single-operator
//! workstation, so the boundary is the loopback bind, the `Host` allow-list below, GET-only
//! methods and the service unit's address deny-list, not a login.

use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    mpsc::{sync_channel, TrySendError},
    Arc, Mutex, OnceLock,
};
use std::time::{Duration, Instant};

use argus_core::{embed, index, ledger, read_contract, retrieval, sha256::Sha256, Db, Event};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use tiny_http::{Header, Method, Request, Response, Server};

const DASHBOARD: &str = include_str!("dashboard.html");
const DEFAULT_ADDR: &str = "127.0.0.1:7433";
const WORKERS: usize = 4;
const QUEUE_DEPTH: usize = 32;
const REQUEST_DEADLINE: Duration = Duration::from_secs(10);
static STOPPING: AtomicBool = AtomicBool::new(false);
static CLOCK_START: OnceLock<Instant> = OnceLock::new();
/// `Host` values this server answers: its loopback names with the bound port.
static ALLOWED_HOSTS: OnceLock<Vec<String>> = OnceLock::new();

/// Loopback host names for `port`, lower-case. Port 80 may also be written bare.
fn loopback_hosts(port: u16) -> Vec<String> {
    let mut hosts: Vec<String> = ["127.0.0.1", "localhost", "[::1]"]
        .iter()
        .map(|h| format!("{h}:{port}"))
        .collect();
    if port == 80 {
        hosts.extend(["127.0.0.1", "localhost", "[::1]"].map(String::from));
    }
    hosts
}

/// A page on another site can reach a loopback port through DNS rebinding, and the
/// browser then sends that site's name as `Host`. Answering only our own loopback
/// names keeps such pages from reading Argus data; the operator's own browser, CLI and
/// tools address the server by these names and see no change.
fn host_allowed(req: &Request, allowed: &[String]) -> bool {
    req.headers()
        .iter()
        .find(|h| h.field.equiv("Host"))
        .is_some_and(|h| {
            let host = h.value.as_str().trim().to_ascii_lowercase();
            allowed.contains(&host)
        })
}

fn monotonic_ms() -> u64 {
    CLOCK_START.get_or_init(Instant::now).elapsed().as_millis() as u64 + 1
}

fn emergency_exit() -> ! {
    // A blocked model call or socket write cannot be safely killed in a Rust
    // thread. This adapter has no write authority; fail the process closed and
    // let systemd restart it rather than pin every worker indefinitely.
    const MESSAGE: &[u8] = b"argus-http request/stop deadline exceeded; restarting\n";
    unsafe {
        libc::write(libc::STDERR_FILENO, MESSAGE.as_ptr().cast(), MESSAGE.len());
        libc::_exit(124)
    }
}

extern "C" fn stop_signal(_: libc::c_int) {
    STOPPING.store(true, Ordering::Relaxed);
}

// Lazy embedder: init on first /api/semantic call. Stored as Result so a failed
// init is cached (no repeated model-load attempts on every request).
static EMBEDDER: OnceLock<Result<embed::Embedder, String>> = OnceLock::new();

fn get_embedder() -> Result<&'static embed::Embedder, String> {
    EMBEDDER
        .get_or_init(|| embed::Embedder::new().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(String::clone)
}

fn main() {
    // Any argument is a query about the binary, never a reason to start serving.
    if let Some(arg) = std::env::args().nth(1) {
        match arg.as_str() {
            "-V" | "--version" => println!("argus-http {}", env!("CARGO_PKG_VERSION")),
            "-h" | "--help" => println!(
                "argus-http {}: read-only loopback dashboard and JSON API.\n\
                 Run with no arguments. Environment: ARGUS_HTTP_ADDR (default {DEFAULT_ADDR}), \
                 ARGUS_CONFIG, ARGUS_DB, ARGUS_ANN_DIR (empty disables the ANN sidecar).",
                env!("CARGO_PKG_VERSION")
            ),
            other => {
                eprintln!("argus-http: unexpected argument {other:?}; try --help");
                std::process::exit(2);
            }
        }
        return;
    }
    if let Err(e) = argus_core::config::load() {
        eprintln!("argus-http: {e}");
        std::process::exit(e.exit_code());
    }
    let addr = std::env::var("ARGUS_HTTP_ADDR").unwrap_or_else(|_| DEFAULT_ADDR.to_string());
    let socket = match addr.parse::<SocketAddr>() {
        Ok(s) if s.ip().is_loopback() => s,
        _ => {
            eprintln!("argus-http: ARGUS_HTTP_ADDR must be a loopback IP:port, got {addr:?}");
            std::process::exit(78); // EX_CONFIG
        }
    };
    let server = match Server::http(&addr) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("argus-http: cannot bind {addr}: {e}");
            std::process::exit(69); // EX_UNAVAILABLE
        }
    };
    let _ = ALLOWED_HOSTS.set(loopback_hosts(socket.port()));
    eprintln!("argus-http listening on http://{addr}");

    // Each worker owns a read-only SQLite connection. A bounded queue rejects
    // overload before it can consume unbounded memory or block the accept loop.
    let (tx, rx) = sync_channel::<Request>(QUEUE_DEPTH);
    let rx = Arc::new(Mutex::new(rx));
    // The fifth slot tracks the accept loop's 503 socket writes.
    let active = Arc::new((0..=WORKERS).map(|_| AtomicU64::new(0)).collect::<Vec<_>>());
    let mut workers = Vec::with_capacity(WORKERS);
    for id in 0..WORKERS {
        let db = Db::open_default_readonly().expect("open Argus read-only DB");
        let rx = Arc::clone(&rx);
        let active = Arc::clone(&active);
        workers.push(
            std::thread::Builder::new()
                .name(format!("argus-http-{id}"))
                .spawn(move || loop {
                    let next = rx.lock().unwrap().recv();
                    let Ok(req) = next else { break };
                    active[id].store(monotonic_ms(), Ordering::Release);
                    handle(req, &db);
                    active[id].store(0, Ordering::Release);
                })
                .expect("spawn HTTP worker"),
        );
    }
    // A hard wall-clock bound includes model inference and network writes,
    // neither of which SQLite's progress handler can interrupt. A timed-out
    // read aborts the entire read-only process so every client gets a bounded
    // connection failure and the service restarts cleanly.
    let watched = Arc::clone(&active);
    std::thread::Builder::new()
        .name("argus-http-watchdog".into())
        .spawn(move || loop {
            std::thread::sleep(Duration::from_millis(50));
            let now = monotonic_ms();
            if watched.iter().any(|slot| {
                let start = slot.load(Ordering::Acquire);
                start != 0 && now.saturating_sub(start) > REQUEST_DEADLINE.as_millis() as u64
            }) {
                emergency_exit();
            }
        })
        .expect("spawn HTTP watchdog");
    // The signal handler changes only an atomic flag. Polling lets the accept
    // loop stop, close the queue and let in-flight read requests finish.
    unsafe {
        libc::signal(
            libc::SIGTERM,
            stop_signal as *const () as libc::sighandler_t,
        );
        libc::signal(libc::SIGINT, stop_signal as *const () as libc::sighandler_t);
    }
    while !STOPPING.load(Ordering::Relaxed) {
        match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(req)) => {
                active[WORKERS].store(monotonic_ms(), Ordering::Release);
                match tx.try_send(req) {
                    Ok(()) => {}
                    Err(TrySendError::Full(req)) => send(
                        req,
                        503,
                        json!({"version":1,"error":{"code":"busy","message":"request queue is full"}}),
                    ),
                    Err(TrySendError::Disconnected(req)) => send(
                        req,
                        503,
                        json!({"version":1,"error":{"code":"unavailable","message":"request workers stopped"}}),
                    ),
                }
                active[WORKERS].store(0, Ordering::Release);
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("HTTP accept failed: {e}");
                break;
            }
        }
    }
    drop(tx);
    let stop_started = Instant::now();
    while workers.iter().any(|worker| !worker.is_finished()) {
        if stop_started.elapsed() > REQUEST_DEADLINE {
            emergency_exit();
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    for worker in workers {
        let _ = worker.join();
    }
}

fn handle(req: Request, db: &Db) {
    if !host_allowed(&req, ALLOWED_HOSTS.get().map_or(&[][..], Vec::as_slice)) {
        return send(
            req,
            421,
            json!({"version":1,"error":{"code":"misdirected_request","message":"request Host is not this loopback server"}}),
        );
    }
    let url = req.url().to_string();
    if url.len() > 4096 {
        return send(
            req,
            414,
            json!({"version":1,"error":{"code":"uri_too_long","message":"request target too long"}}),
        );
    }
    let (path, query) = split_url(&url);
    if req.method() != &Method::Get {
        return if path.starts_with("/api/v1/") {
            send(
                req,
                405,
                json!({"version":1,"error":{"code":"method_not_allowed","message":"GET required"}}),
            )
        } else {
            send(req, 405, json!({"error": "method not allowed"}))
        };
    }

    match path {
        "/" | "/index.html" => {
            let r = Response::from_string(DASHBOARD)
                .with_header(hdr("Content-Type", "text/html; charset=utf-8"))
                .with_header(hdr("Content-Security-Policy", &dashboard_csp()))
                .with_header(hdr("Cache-Control", "no-store"))
                .with_header(hdr("X-Content-Type-Options", "nosniff"))
                .with_header(hdr("Referrer-Policy", "no-referrer"))
                .with_header(hdr("X-Frame-Options", "DENY"))
                .with_status_code(200u16);
            req.respond(r).ok();
        }

        "/api/tail" => handle_tail(req, db, query),
        "/api/search" => handle_search(req, db, query),
        "/api/semantic" => handle_semantic(req, db, query),
        "/api/stats" => handle_stats(req, db),
        "/api/freshness" => handle_freshness(req, db),
        "/api/dupes" => handle_dupes(req, db),
        "/api/v1/events" => handle_events_v1(req, db, query),
        "/api/v1/event" => handle_event_v1(req, db, query),
        "/api/v1/source" => handle_source_v1(req, db, query),
        "/api/v1/find" => handle_find_v1(req, db, query),
        "/api/v1/health" => match query_pairs(query, &[]) {
            Ok(_) => handle_health_v1(req, db),
            Err(error) => v1_error(req, error),
        },
        "/api/v1/capabilities" => match query_pairs(query, &[]) {
            Ok(_) => send(req, 200, read_contract::capabilities()),
            Err(error) => v1_error(req, error),
        },
        "/api/v1/duplicates" => handle_duplicates_v1(req, db, query),

        _ => send(req, 404, json!({"error": "not found"})),
    }
}

// ── Handlers ──────────────────────────────────────────────────────────────────

fn handle_tail(req: Request, db: &Db, query: &str) {
    let n = pint(query, "n").unwrap_or(100).clamp(1, 500);
    let kind = pstr(query, "kind");
    let source_filter = pstr(query, "source");

    match tail_data(db, n, kind.as_deref(), source_filter.as_deref()) {
        Ok(v) => send(req, 200, v),
        Err(e) => send(req, 500, json!({"error": e})),
    }
}

fn handle_search(req: Request, db: &Db, query: &str) {
    let q = match pstr(query, "q").filter(|s| !s.trim().is_empty()) {
        Some(q) => q,
        None => return send(req, 400, json!({"error": "q is required"})),
    };
    let n = pint(query, "n").unwrap_or(20).clamp(1, 100);

    match search_data(db, &q, n) {
        Ok(v) => send(req, 200, v),
        Err(e) => send(req, 400, json!({"error": e})),
    }
}

fn handle_semantic(req: Request, db: &Db, query: &str) {
    let q = match pstr(query, "q").filter(|s| !s.trim().is_empty()) {
        Some(q) => q,
        None => return send(req, 400, json!({"error": "q is required"})),
    };
    let n = pint(query, "n").unwrap_or(20).clamp(1, 100);

    let emb = match get_embedder() {
        Ok(e) => e,
        Err(e) => {
            return send(
                req,
                503,
                json!({"error": format!("embedder unavailable: {e}")}),
            )
        }
    };

    match semantic_data(db, emb, &q, n) {
        Ok(v) => send(req, 200, v),
        Err(e) => send(req, 500, json!({"error": e})),
    }
}

fn handle_stats(req: Request, db: &Db) {
    match stats_data(db) {
        Ok(v) => send(req, 200, v),
        Err(e) => send(req, 500, json!({"error": e})),
    }
}

fn handle_freshness(req: Request, db: &Db) {
    match freshness_data(db) {
        Ok(v) => send(req, 200, v),
        Err(e) => send(req, 500, json!({"error": e})),
    }
}

fn handle_dupes(req: Request, db: &Db) {
    match dupes_data(db) {
        Ok(v) => send(req, 200, v),
        Err(e) => send(req, 500, json!({"error": e})),
    }
}

fn query_pairs(
    raw: &str,
    allowed: &[&str],
) -> Result<std::collections::HashMap<String, String>, String> {
    let mut out = std::collections::HashMap::new();
    if raw.len() > 4096 {
        return Err("query too long".into());
    }
    for pair in raw.split('&').filter(|p| !p.is_empty()) {
        let (key, value) = pair.split_once('=').ok_or("malformed query pair")?;
        let key = urldecode_strict(key)?;
        let value = urldecode_strict(value)?;
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown query field: {key}"));
        }
        if value.len() > 1024 {
            return Err(format!("{key} too long"));
        }
        if out.insert(key.clone(), value).is_some() {
            return Err(format!("duplicate query field: {key}"));
        }
    }
    Ok(out)
}

fn urldecode_strict(raw: &str) -> Result<String, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| "invalid percent escape")?;
                out.push(u8::from_str_radix(hex, 16).map_err(|_| "invalid percent escape")?);
                i += 3;
            }
            b'%' => return Err("invalid percent escape".into()),
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "query is not UTF-8".into())
}

fn number(
    q: &std::collections::HashMap<String, String>,
    key: &str,
    default: i64,
) -> Result<i64, String> {
    q.get(key).map_or(Ok(default), |s| {
        s.parse().map_err(|_| format!("{key} must be an integer"))
    })
}
fn optional_number(
    q: &std::collections::HashMap<String, String>,
    key: &str,
) -> Result<Option<i64>, String> {
    q.get(key)
        .map(|s| s.parse().map_err(|_| format!("{key} must be an integer")))
        .transpose()
}

fn v1_error(req: Request, err: impl ToString) {
    send(
        req,
        400,
        json!({"version":1,"error":{"code":"invalid_request","message":err.to_string()}}),
    );
}
fn v1_failure(req: Request, err: argus_core::Error) {
    let (status, code) = match err {
        argus_core::Error::Invalid(_) => (400, "invalid_request"),
        argus_core::Error::Busy(_) => (503, "busy"),
        argus_core::Error::Unavailable(_) => (503, "unavailable"),
        _ => (500, "internal"),
    };
    send(
        req,
        status,
        json!({"version":1,"error":{"code":code,"message":err.to_string()}}),
    );
}

fn handle_events_v1(req: Request, db: &Db, raw: &str) {
    let q = match query_pairs(
        raw,
        &[
            "limit",
            "offset",
            "kind",
            "kinds",
            "source",
            "scope",
            "session",
            "status",
            "since",
            "until",
            "payload.deep",
            "text",
        ],
    ) {
        Ok(q) => q,
        Err(e) => return v1_error(req, e),
    };
    let parsed = (|| -> Result<read_contract::EventQuery, String> {
        Ok(read_contract::EventQuery {
            limit: number(&q, "limit", 20)?,
            offset: number(&q, "offset", 0)?,
            kind: q.get("kind").cloned(),
            kinds: q
                .get("kinds")
                .map(|s| s.split(',').map(str::to_owned).collect()),
            source: q.get("source").cloned(),
            scope: q.get("scope").cloned(),
            session: q.get("session").cloned(),
            status: q.get("status").cloned(),
            since: optional_number(&q, "since")?,
            until: optional_number(&q, "until")?,
            payload_deep: optional_number(&q, "payload.deep")?,
            text: q.get("text").cloned(),
        })
    })();
    let q = match parsed {
        Ok(q) => q,
        Err(e) => return v1_error(req, e),
    };
    match read_contract::events(db, &q) {
        Ok(p) => send(req, 200, json!(p)),
        Err(e) => v1_failure(req, e),
    }
}
fn handle_event_v1(req: Request, db: &Db, raw: &str) {
    let q = match query_pairs(raw, &["id"]) {
        Ok(q) => q,
        Err(e) => return v1_error(req, e),
    };
    let id = match number(&q, "id", 0) {
        Ok(id) => id,
        Err(e) => return v1_error(req, e),
    };
    match read_contract::event(db, id) {
        Ok(Some(event)) => send(req, 200, read_contract::event_value(Some(event))),
        Ok(None) => send(
            req,
            404,
            json!({"version":1,"error":{"code":"not_found","message":"event not found"}}),
        ),
        Err(e) => v1_failure(req, e),
    }
}
fn handle_source_v1(req: Request, db: &Db, raw: &str) {
    let q = match query_pairs(raw, &["id"]) {
        Ok(q) => q,
        Err(e) => return v1_error(req, e),
    };
    let id = match number(&q, "id", 0) {
        Ok(id) => id,
        Err(e) => return v1_error(req, e),
    };
    match read_contract::source(db, id) {
        Ok(Some(source)) => send(req, 200, read_contract::source_value(Some(source))),
        Ok(None) => send(
            req,
            404,
            json!({"version":1,"error":{"code":"not_found","message":"source not found"}}),
        ),
        Err(e) => v1_failure(req, e),
    }
}
fn handle_find_v1(req: Request, db: &Db, raw: &str) {
    let q = match query_pairs(
        raw,
        &[
            "q", "limit", "offset", "scope", "session", "source", "kind", "status", "since",
            "until",
        ],
    ) {
        Ok(q) => q,
        Err(e) => return v1_error(req, e),
    };
    let query = (|| -> Result<retrieval::FindQuery, String> {
        Ok(retrieval::FindQuery {
            text: q.get("q").cloned().unwrap_or_default(),
            limit: number(&q, "limit", 20)?,
            offset: number(&q, "offset", 0)?,
            scope: q.get("scope").cloned(),
            session: q.get("session").cloned(),
            source: q.get("source").cloned(),
            kind: q.get("kind").cloned(),
            status: q.get("status").cloned(),
            since: optional_number(&q, "since")?,
            until: optional_number(&q, "until")?,
        })
    })();
    let query = match query {
        Ok(q) => q,
        Err(e) => return v1_error(req, e),
    };
    let embedder = get_embedder().ok();
    match retrieval::find(db, &query, embedder) {
        Ok(page) => send(req, 200, read_contract::find_value(page)),
        Err(e) => v1_failure(req, e),
    }
}
fn handle_health_v1(req: Request, db: &Db) {
    match read_contract::health(db) {
        Ok(v) => send(req, 200, v),
        Err(e) => v1_failure(req, e),
    }
}
fn handle_duplicates_v1(req: Request, db: &Db, raw: &str) {
    let q = match query_pairs(raw, &["limit", "offset"]) {
        Ok(q) => q,
        Err(e) => return v1_error(req, e),
    };
    let limit = match number(&q, "limit", 20) {
        Ok(v) => v,
        Err(e) => return v1_error(req, e),
    };
    let offset = match number(&q, "offset", 0) {
        Ok(v) => v,
        Err(e) => return v1_error(req, e),
    };
    match read_contract::duplicates(db, limit, offset) {
        Ok(v) => send(req, 200, json!(v)),
        Err(e) => v1_failure(req, e),
    }
}

// ── Pure business-logic functions (tested independently) ──────────────────────

pub fn tail_data(
    db: &Db,
    n: i64,
    kind: Option<&str>,
    source: Option<&str>,
) -> Result<Value, String> {
    let mut events = ledger::recent(db, n, kind).map_err(|e| e.to_string())?;
    if let Some(src) = source {
        events.retain(|e| e.source.contains(src));
    }
    let arr: Vec<Value> = events.iter().map(ev_json).collect();
    let count = arr.len();
    Ok(json!({"events": arr, "count": count}))
}

pub fn search_data(db: &Db, q: &str, n: i64) -> Result<Value, String> {
    let hits = retrieval::search(db, q, n).map_err(|e| e.to_string())?;
    let arr: Vec<Value> = hits
        .iter()
        .map(|h| {
            json!({
                "file_id": h.file_id,
                "path": h.path,
                "snippet": h.snippet,
                "stale": h.stale,
            })
        })
        .collect();
    let count = arr.len();
    Ok(json!({"results": arr, "count": count}))
}

pub fn semantic_data(db: &Db, emb: &embed::Embedder, q: &str, n: i64) -> Result<Value, String> {
    let pending = embed::pending_count(db, false).map_err(|e| e.to_string())?;
    let hits = embed::vector_search(db, emb, q, n).map_err(|e| e.to_string())?;
    let arr: Vec<Value> = hits
        .iter()
        .map(|h| {
            json!({
                "file_id": h.file_id,
                "path": h.path,
                "score": h.score,
            })
        })
        .collect();
    let count = arr.len();
    Ok(json!({"results": arr, "count": count, "embed_pending": pending}))
}

pub fn stats_data(db: &Db) -> Result<Value, String> {
    let event_count = ledger::count(db).map_err(|e| e.to_string())?;
    let file_count = ledger::file_count(db).map_err(|e| e.to_string())?;
    let by_kind = ledger::counts_by_kind(db).map_err(|e| e.to_string())?;
    let by_kind_arr: Vec<Value> = by_kind
        .iter()
        .map(|(k, n)| json!({"kind": k, "count": n}))
        .collect();
    Ok(json!({
        "event_count": event_count,
        "file_count": file_count,
        "by_kind": by_kind_arr,
    }))
}

pub fn freshness_data(db: &Db) -> Result<Value, String> {
    let file_count = ledger::file_count(db).map_err(|e| e.to_string())?;
    let max_indexed_at: Option<i64> = db
        .conn
        .query_row("SELECT max(indexed_at) FROM files", [], |r| {
            r.get::<_, Option<i64>>(0)
        })
        .map_err(|e| e.to_string())?;
    // Schema 2 and later store chunk vectors only; `file_vec` is the schema-1 table.
    let vec_count: i64 = if db.schema_version().map_err(|e| e.to_string())? >= 2 {
        db.conn.query_row(
            "SELECT count(*) FROM chunk_vec WHERE model=?1",
            [embed::MODEL],
            |r| r.get(0),
        )
    } else {
        db.conn
            .query_row("SELECT count(*) FROM file_vec", [], |r| r.get(0))
    }
    .map_err(|e| e.to_string())?;
    let embed_pending = embed::pending_count(db, false).map_err(|e| e.to_string())?;
    Ok(json!({
        "file_count": file_count,
        "vec_count": vec_count,
        "max_indexed_at": max_indexed_at,
        "embed_pending": embed_pending,
    }))
}

pub fn dupes_data(db: &Db) -> Result<Value, String> {
    let groups = index::duplicates(db).map_err(|e| e.to_string())?;
    let arr: Vec<Value> = groups
        .iter()
        .map(|(hash, paths)| json!({"hash": hash, "paths": paths}))
        .collect();
    let count = arr.len();
    Ok(json!({"groups": arr, "count": count}))
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn ev_json(ev: &Event) -> Value {
    let payload: Value = ev
        .payload
        .as_deref()
        .and_then(|p| serde_json::from_str(p).ok())
        .unwrap_or(Value::Null);
    json!({
        "id": ev.id,
        "ts": ev.ts,
        "kind": ev.kind,
        "source": ev.source,
        "confidence": ev.confidence,
        "payload": payload,
        "link": ev.link,
        "is_ai": ev.is_ai(),
    })
}

fn send(req: Request, status: u16, body: Value) {
    let r = Response::from_string(body.to_string())
        .with_header(hdr("Content-Type", "application/json; charset=utf-8"))
        .with_header(hdr("Cache-Control", "no-store"))
        .with_header(hdr("X-Content-Type-Options", "nosniff"))
        .with_header(hdr("Referrer-Policy", "no-referrer"))
        .with_header(hdr("X-Frame-Options", "DENY"))
        .with_header(hdr(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
        ))
        .with_status_code(status);
    req.respond(r).ok();
}

fn inline_hashes(tag: &str) -> Vec<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut rest = DASHBOARD;
    let mut out = Vec::new();
    while let Some(start) = rest.find(&open) {
        let content = &rest[start + open.len()..];
        let Some(end) = content.find(&close) else {
            break;
        };
        let mut h = Sha256::new();
        h.update(&content.as_bytes()[..end]);
        out.push(format!("'sha256-{}'", STANDARD.encode(h.finalize())));
        rest = &content[end + close.len()..];
    }
    out
}
fn dashboard_csp() -> String {
    format!("default-src 'none'; script-src {}; style-src {}; connect-src 'self'; img-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        inline_hashes("script").join(" "),inline_hashes("style").join(" "))
}

fn hdr(name: &str, val: &str) -> Header {
    Header::from_bytes(name.as_bytes(), val.as_bytes()).unwrap()
}

fn split_url(url: &str) -> (&str, &str) {
    match url.find('?') {
        Some(i) => (&url[..i], &url[i + 1..]),
        None => (url, ""),
    }
}

fn pstr(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let mut it = pair.splitn(2, '=');
        if let (Some(k), Some(v)) = (it.next(), it.next()) {
            if urldecode(k) == key {
                return Some(urldecode(v));
            }
        }
    }
    None
}

fn pint(query: &str, key: &str) -> Option<i64> {
    pstr(query, key)?.parse().ok()
}

fn urldecode(s: &str) -> String {
    let s = s.replace('+', " ");
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("ZZ"),
                16,
            ) {
                out.push(hex);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use argus_core::{ledger, Confidence, Db, EventInput};

    #[test]
    fn only_own_loopback_names_and_port_are_answered() {
        let hosts = loopback_hosts(7433);
        for ok in ["127.0.0.1:7433", "localhost:7433", "[::1]:7433"] {
            assert!(hosts.iter().any(|h| h == ok), "{ok}");
        }
        for refused in [
            "evil.example:7433",
            "127.0.0.1",
            "localhost:80",
            "127.0.0.1:7434",
        ] {
            assert!(!hosts.iter().any(|h| h == refused), "{refused}");
        }
        assert!(loopback_hosts(80).iter().any(|h| h == "localhost"));
    }

    fn db() -> Db {
        Db::open_memory().unwrap()
    }

    fn ev(kind: &str, source: &str) -> EventInput {
        EventInput {
            ts: 1_700_000_000,
            kind: kind.into(),
            source: source.into(),
            confidence: Confidence::High,
            payload: None,
            link: None,
        }
    }

    /// Every value the dashboard's status filter offers matches an event the ledger stores with
    /// that outcome, so no option can only ever answer "No events match".
    #[test]
    fn dashboard_status_options_match_stored_outcomes() {
        let select = DASHBOARD
            .split(r#"<select id="filter-status">"#)
            .nth(1)
            .and_then(|rest| rest.split("</select>").next())
            .unwrap();
        let values: Vec<&str> = select
            .split(r#"<option value=""#)
            .skip(1)
            .filter_map(|o| o.split('"').next())
            .filter(|v| !v.is_empty())
            .collect();
        assert_eq!(values, ["ok", "fail", "interrupted"]);
        let db = db();
        for status in &values {
            let mut e = ev("cmd.run", "hook:claude");
            e.payload = Some(json!({ "status": status }).to_string());
            ledger::append(&db, &e).unwrap();
        }
        for status in values {
            let q = read_contract::EventQuery {
                status: Some(status.into()),
                ..Default::default()
            };
            let page = read_contract::events(&db, &q).unwrap();
            assert_eq!(page.total, 1, "status filter {status}");
        }
    }

    // ── tail ────────────────────────────────────────────────────────────────

    #[test]
    fn tail_empty_db() {
        let db = db();
        let v = tail_data(&db, 10, None, None).unwrap();
        assert_eq!(v["count"], 0);
        assert!(v["events"].as_array().unwrap().is_empty());
    }

    #[test]
    fn tail_returns_events_newest_first() {
        let db = db();
        ledger::append(&db, &ev("cmd.run", "hook:zsh")).unwrap();
        ledger::append(&db, &ev("ai.turn", "hook:claude")).unwrap();
        let v = tail_data(&db, 10, None, None).unwrap();
        let events = v["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["kind"], "ai.turn"); // newest first
    }

    #[test]
    fn tail_kind_filter() {
        let db = db();
        ledger::append(&db, &ev("ai.session", "hook:claude")).unwrap();
        ledger::append(&db, &ev("ai.turn", "hook:claude")).unwrap();
        ledger::append(&db, &ev("cmd.run", "hook:zsh")).unwrap();
        let v = tail_data(&db, 10, Some("ai"), None).unwrap();
        let events = v["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events
            .iter()
            .all(|e| e["kind"].as_str().unwrap().starts_with("ai")));
    }

    #[test]
    fn tail_source_filter() {
        let db = db();
        ledger::append(&db, &ev("cmd.run", "hook:zsh")).unwrap();
        ledger::append(&db, &ev("ai.turn", "hook:claude")).unwrap();
        let v = tail_data(&db, 10, None, Some("hook:zsh")).unwrap();
        let events = v["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["source"], "hook:zsh");
    }

    #[test]
    fn tail_limit_respected() {
        let db = db();
        for i in 0..10 {
            ledger::append(&db, &ev(&format!("note.{i}"), "human:operator")).unwrap();
        }
        let v = tail_data(&db, 3, None, None).unwrap();
        assert_eq!(v["count"], 3);
    }

    // ── search ───────────────────────────────────────────────────────────────

    #[test]
    fn search_empty_query_is_error() {
        let db = db();
        let err = search_data(&db, "", 10).unwrap_err();
        assert!(!err.is_empty());
    }

    #[test]
    fn search_bad_fts_query_is_error() {
        let db = db();
        // malformed FTS5 expression — argus-core maps this to Error::Invalid
        let result = search_data(&db, "AND OR", 10);
        assert!(result.is_err());
    }

    #[test]
    fn search_no_results_on_empty_index() {
        let db = db();
        let v = search_data(&db, "hello", 10).unwrap();
        assert_eq!(v["count"], 0);
        assert!(v["results"].as_array().unwrap().is_empty());
    }

    #[test]
    fn search_finds_indexed_text() {
        let db = db();
        db.conn
            .execute(
                "INSERT INTO files_fts(file_id, path, body) VALUES (1, '/x/spec.md', 'argus trusted ledger')",
                [],
            )
            .unwrap();
        let v = search_data(&db, "ledger", 10).unwrap();
        assert_eq!(v["count"], 1);
        assert_eq!(v["results"][0]["path"], "/x/spec.md");
    }

    // ── stats ────────────────────────────────────────────────────────────────

    #[test]
    fn stats_empty_db() {
        let db = db();
        let v = stats_data(&db).unwrap();
        assert_eq!(v["event_count"], 0);
        assert_eq!(v["file_count"], 0);
        assert!(v["by_kind"].as_array().unwrap().is_empty());
    }

    #[test]
    fn stats_counts_events_and_kinds() {
        let db = db();
        ledger::append(&db, &ev("cmd.run", "hook:zsh")).unwrap();
        ledger::append(&db, &ev("cmd.run", "hook:zsh")).unwrap();
        ledger::append(&db, &ev("ai.turn", "hook:claude")).unwrap();
        let v = stats_data(&db).unwrap();
        assert_eq!(v["event_count"], 3);
        let by_kind = v["by_kind"].as_array().unwrap();
        let cmd = by_kind.iter().find(|k| k["kind"] == "cmd.run").unwrap();
        assert_eq!(cmd["count"], 2);
    }

    // ── freshness ────────────────────────────────────────────────────────────

    #[test]
    fn freshness_empty_db() {
        let db = db();
        let v = freshness_data(&db).unwrap();
        assert_eq!(v["file_count"], 0);
        assert_eq!(v["vec_count"], 0);
        assert!(v["max_indexed_at"].is_null());
        assert_eq!(v["embed_pending"], 0);
    }

    // ── dupes ────────────────────────────────────────────────────────────────

    #[test]
    fn dupes_empty_db() {
        let db = db();
        let v = dupes_data(&db).unwrap();
        assert_eq!(v["count"], 0);
        assert!(v["groups"].as_array().unwrap().is_empty());
    }

    // ── url helpers ──────────────────────────────────────────────────────────

    #[test]
    fn pstr_parses_query() {
        assert_eq!(pstr("q=hello+world&n=5", "q"), Some("hello world".into()));
        assert_eq!(pstr("q=hello+world&n=5", "n"), Some("5".into()));
        assert_eq!(pstr("q=hello+world&n=5", "x"), None);
    }

    #[test]
    fn pstr_url_decodes() {
        assert_eq!(pstr("q=ai%3Aclaude", "q"), Some("ai:claude".into()));
    }

    #[test]
    fn pint_parses() {
        assert_eq!(pint("n=42", "n"), Some(42));
        assert_eq!(pint("n=abc", "n"), None);
    }
}
