//! argus — command-line adapter over argus-core.
//!
//! A thin, replaceable adapter: it parses arguments and formats output, but all
//! validation and storage authority lives in argus-core.

use std::io::{IsTerminal, Write};
use std::path::Path;

use argus_core::{
    ann, backup, capture, chunk, config, contract, db, diag, embed, guard, index, ledger, maintain,
    migrate, now, pause, read_contract, retrieval, spool, sync, Confidence, Db, Error, Event,
    EventInput,
};
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "argus",
    version,
    about = "Local activity ledger and searchable corpus for AI-assisted work"
)]
struct Cli {
    /// Store path (default: $ARGUS_DB, else the config file's `db`, else <state_dir>/argus.sqlite3)
    #[arg(long, global = true)]
    db: Option<String>,
    /// Machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Append a raw event
    Log {
        #[arg(long)]
        kind: String,
        /// Writer identity, e.g. ai:claude, human:operator, hook:zsh
        #[arg(long)]
        source: String,
        #[arg(long, value_enum)]
        confidence: ConfArg,
        /// JSON object/value, or a plain string (wrapped as a JSON string)
        #[arg(long)]
        payload: Option<String>,
        /// Optional link: path, file id, task path
        #[arg(long)]
        r#ref: Option<String>,
        /// Unix epoch seconds (default: now)
        #[arg(long)]
        ts: Option<i64>,
    },
    /// Record an AI session boundary (ai.session)
    Session {
        action: SessionAction,
        #[arg(long)]
        source: String,
        #[arg(long)]
        scope: Option<String>,
    },
    /// Record an AI turn (ai.turn)
    Turn {
        #[arg(long)]
        source: String,
        #[arg(long)]
        text: String,
        #[arg(long)]
        session: Option<i64>,
    },
    /// Record a decision (decision)
    Decision {
        #[arg(long)]
        source: String,
        #[arg(long)]
        text: String,
        #[arg(long)]
        why: Option<String>,
    },
    /// Record a command run (cmd.run / cmd.fail by exit code)
    Cmd {
        #[arg(long)]
        source: String,
        #[arg(long)]
        cmd: String,
        #[arg(long, default_value_t = 0)]
        exit: i64,
        #[arg(long)]
        ms: Option<i64>,
    },
    /// Show recent events
    Tail {
        #[arg(short = 'n', long, default_value_t = 20)]
        n: i64,
        /// Filter by kind (also matches kind.* children)
        #[arg(long)]
        kind: Option<String>,
    },
    /// Versioned, filtered activity page (newest timestamp, then ID)
    Events(EventsArgs),
    /// Read one activity event by its ledger id
    Event { id: i64 },
    /// Read indexed source metadata and projection evidence by file id
    Source { id: i64 },
    /// Paginated duplicate indexed-content groups
    Duplicates {
        #[arg(long, default_value_t = 20)]
        limit: i64,
        #[arg(long, default_value_t = 0)]
        offset: i64,
    },
    /// Versioned ledger, projection and retrieval health
    Health,
    /// Versioned read/write capability and request limits
    Capabilities,
    /// Hybrid retrieval over indexed sources (safe text query, optional filters)
    Find(FindArgs),
    /// Search indexed file text: full-text (FTS5) by default, or hybrid lexical + vector with
    /// --hybrid, which needs the local embedding model and fails with a named error without it
    Search {
        /// 1-1024 bytes: words (adjacent=AND), "phrases", terminal argus*, uppercase AND/OR/NOT, NEAR[/1..50] (bare=10); malformed queries are Invalid
        query: String,
        #[arg(short = 'n', long, default_value_t = 20)]
        n: i64,
        /// Fuse the lexical and vector legs (the `find` ranker); refuses when the model is absent
        #[arg(long)]
        hybrid: bool,
    },
    /// Ledger summary
    Stats,
    /// Delete an event — risky/canonical write (confirmation + audit)
    Rm {
        id: i64,
        /// Who is performing the deletion
        #[arg(long)]
        source: String,
        /// Skip the confirmation prompt
        #[arg(long)]
        yes: bool,
    },
    /// Record an AI proposal for a risky op — evidence only, NOT executed
    Propose {
        /// AI actor identity (must start with `ai:`)
        #[arg(long)]
        source: String,
        /// Operation tag, e.g. file.delete, event.delete, publish, send.external
        #[arg(long)]
        op: String,
        /// Optional JSON detail
        #[arg(long)]
        detail: Option<String>,
    },
    /// Index corpus roots into the file projection under the corpus rules: per-rule counts,
    /// bounded, never following links
    Index {
        /// Corpus roots (files or directories) to index
        #[arg(required = true)]
        paths: Vec<String>,
        /// First remove projection rows these roots or a contract rule no longer admit (K11)
        #[arg(long)]
        prune: bool,
    },
    /// Rebuild the whole file projection from the given roots (K13): drops every file, text and
    /// vector row, then re-indexes; vectors return on the next `embed`. Never touches the ledger
    Rebuild {
        /// Corpus roots to rebuild from
        #[arg(required = true)]
        paths: Vec<String>,
        /// Confirm: the projection is emptied first
        #[arg(long)]
        yes: bool,
    },
    /// Watch paths and keep the projection live (initial scan, then fs events)
    Watch {
        #[arg(required = true)]
        paths: Vec<String>,
    },
    /// List content-duplicate file groups (same hash, 2+ paths)
    Dupes,
    /// Reconcile the file projection against disk (disk wins; never writes disk)
    Reconcile {
        /// Re-hash every row, not just size/mtime candidates
        #[arg(long)]
        full: bool,
    },
    /// Remove projection rows that a corpus rule now refuses (rebuildable index only)
    PruneAuditProjections,
    /// One scheduled runner pass: drain the spool, index `corpus.roots`, re-redact, embed and
    /// refresh the ANN sidecar; --deep also prunes, reconciles, checkpoints and checks integrity.
    /// Exit 0 done, 65 integrity failed, 75 partial index or paused
    Sync {
        #[arg(long)]
        deep: bool,
    },
    /// Print the configuration in force (file, environment and defaults) as JSON
    Config,
    /// Re-apply the current redaction rules to stored file bodies (runs once per rules version)
    RedactProjections {
        /// Re-check every body even under the same rules version
        #[arg(long)]
        force: bool,
    },
    /// Compute embeddings for indexed chunks (needs the local model in `model_dir`)
    Embed {
        /// Re-embed everything, not just files lacking a vector
        #[arg(long)]
        all: bool,
    },
    /// Initialise the vector revision that binds an ANN sidecar to this store (once, after
    /// `migrate --init`; writes meta only)
    AnnInit,
    /// Build a private USearch sidecar from a consistent read-only vector snapshot
    AnnBuild {
        /// Existing private (0700) sidecar directory
        #[arg(long)]
        dir: String,
    },
    /// Build the sidecar for the current vector revision if missing, then remove
    /// superseded generations (run by `argus sync` after embedding)
    AnnRefresh {
        /// Private (0700) sidecar directory, created when absent (default: <state_dir>/ann)
        #[arg(long)]
        dir: Option<String>,
    },
    /// Semantic search over indexed files (vector similarity of each file's best chunk)
    Semantic {
        query: String,
        #[arg(short = 'n', long, default_value_t = 10)]
        n: i64,
    },
    /// Apply pending schema migrations — backup-gated, under the write pause — or create a store
    Migrate {
        /// Report the pre-flight and the pending migrations only; change nothing
        #[arg(long)]
        check: bool,
        /// Create a new store at the current schema (refuses if any file exists at the path)
        #[arg(long)]
        init: bool,
        /// Skip the confirmation prompt
        #[arg(long)]
        yes: bool,
        /// Directory for the pre-migration backup (default <state_dir>/bk)
        #[arg(long)]
        backup_dir: Option<String>,
        /// Seconds to let in-flight hook writes finish once the pause is set
        #[arg(long, default_value_t = 6)]
        drain: u64,
    },
    /// Online backups of the store: create, verify, restore-check, list
    Backup {
        #[command(subcommand)]
        action: BackupAction,
    },
    /// Integrity check of the store (read-only); exit 0 healthy, 65 corrupt, 1 other findings
    Check {
        /// Full integrity_check instead of quick_check
        #[arg(long)]
        full: bool,
        /// On a failing check, preserve the store as evidence (an online backup kept `.failed`)
        #[arg(long)]
        preserve: bool,
        /// Directory for the preserved copy (default <state_dir>/bk)
        #[arg(long)]
        dir: Option<String>,
    },
    /// Checkpoint the write-ahead log (PASSIVE by default; --truncate waits and empties it)
    Checkpoint {
        #[arg(long)]
        truncate: bool,
    },
    /// Capture one harness hook event from its raw JSON on stdin (the hook adapters' only verb).
    /// Always exits 0 and prints nothing: capture never disrupts the harness. Failures go to the
    /// payload-free capture log; an unreachable store spools the event.
    Capture {
        /// claude, codex or zsh
        harness: String,
        /// The harness event name (SessionStart, PostToolUse, … ; `command` for zsh)
        #[arg(long)]
        event: String,
        /// zsh: the command line (instead of JSON on stdin)
        #[arg(long)]
        cmd: Option<String>,
        /// zsh: working directory
        #[arg(long)]
        cwd: Option<String>,
        /// zsh: exit status
        #[arg(long)]
        exit: Option<i64>,
        /// zsh: elapsed milliseconds
        #[arg(long)]
        duration_ms: Option<i64>,
        /// zsh: per-shell command sequence number
        #[arg(long)]
        seq: Option<i64>,
        /// zsh: shell session identity
        #[arg(long)]
        session: Option<String>,
    },
    /// The capture spool: show how many events wait, or deliver them
    Spool {
        /// Deliver spooled events (up to --limit)
        #[arg(long)]
        drain: bool,
        #[arg(long, default_value_t = 100_000)]
        limit: usize,
    },
    /// Print the ledger invariants of the store (read-only)
    Invariants {
        /// Full integrity_check instead of quick_check
        #[arg(long)]
        full: bool,
        /// Limit digest D1 to ids up to N
        #[arg(long)]
        upto: Option<i64>,
    },
}

/// Filters and page of `events`.
#[derive(Args)]
struct EventsArgs {
    #[arg(long, default_value_t = 20)]
    limit: i64,
    #[arg(long, default_value_t = 0)]
    offset: i64,
    #[arg(long)]
    kind: Option<String>,
    /// Comma-separated kind families (OR); cannot be combined with --kind
    #[arg(long, value_delimiter = ',')]
    kinds: Option<Vec<String>>,
    #[arg(long)]
    source: Option<String>,
    #[arg(long)]
    scope: Option<String>,
    #[arg(long)]
    session: Option<String>,
    #[arg(long)]
    status: Option<String>,
    /// Inclusive start: epoch seconds, YYYY-MM-DD[ HH:MM[:SS]] (configured utc_offset), or RFC
    /// 3339 with an offset (2026-11-09T17:30:00+10:00). A date alone is midnight
    #[arg(long, value_parser = time_bound)]
    since: Option<i64>,
    /// Inclusive end, in the same forms. A date alone is midnight starting that day, not its
    /// end: a whole day is --until 'YYYY-MM-DD 23:59:59'
    #[arg(long, value_parser = time_bound)]
    until: Option<i64>,
    /// Match integer payload.deep
    #[arg(long)]
    payload_deep: Option<i64>,
    /// Case-insensitive literal substring in event payload
    #[arg(long)]
    text: Option<String>,
}

/// Query, filters and page of `find`.
#[derive(Args)]
struct FindArgs {
    /// 1-1024 bytes: words (adjacent=AND), "phrases", terminal argus*, uppercase AND/OR/NOT, NEAR[/1..50] (bare=10); malformed queries are Invalid
    query: String,
    #[arg(long, default_value_t = 20)]
    limit: i64,
    #[arg(long, default_value_t = 0)]
    offset: i64,
    #[arg(long)]
    scope: Option<String>,
    #[arg(long)]
    session: Option<String>,
    #[arg(long)]
    source: Option<String>,
    #[arg(long)]
    kind: Option<String>,
    #[arg(long)]
    status: Option<String>,
    #[arg(long)]
    since: Option<i64>,
    #[arg(long)]
    until: Option<i64>,
}

#[derive(Subcommand)]
enum BackupAction {
    /// Online backup of the store plus a manifest (SHA-256, integrity, invariants)
    Create {
        #[arg(long)]
        dir: Option<String>,
    },
    /// Recompute a backup's checksum and invariants and compare them with its manifest
    Verify { backup: String },
    /// Restore a backup into an isolated private copy, verify it, and prove the store holds every backed-up event
    RestoreCheck {
        backup: String,
        /// Keep the restored copy instead of removing it
        #[arg(long)]
        keep: bool,
    },
    /// List backups with their manifest state, newest first
    List {
        #[arg(long)]
        dir: Option<String>,
    },
    /// Retention: list (default) or remove verified backups beyond the newest N — human-only,
    /// each removal recorded as an `audit` event with its path, size, mtime and checksum
    Prune {
        /// Verified backups to keep (at least 1; `latest` is always one of them)
        #[arg(long)]
        keep: usize,
        /// Who is performing the removal (a human source; AI sources are refused)
        #[arg(long)]
        source: Option<String>,
        /// Remove the listed candidates (without it, only list them)
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        dir: Option<String>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum ConfArg {
    High,
    Medium,
    Low,
}

impl From<ConfArg> for Confidence {
    fn from(c: ConfArg) -> Self {
        match c {
            ConfArg::High => Confidence::High,
            ConfArg::Medium => Confidence::Medium,
            ConfArg::Low => Confidence::Low,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum SessionAction {
    Start,
    End,
}

impl SessionAction {
    fn as_str(self) -> &'static str {
        match self {
            SessionAction::Start => "start",
            SessionAction::End => "end",
        }
    }
}

fn main() {
    let cli = Cli::parse();
    std::process::exit(match run(&cli) {
        Ok(code) => code,
        Err(Error::Invalid(msg)) => {
            eprintln!("argus: {msg}");
            2
        }
        Err(e) => {
            eprintln!("argus: {e}");
            e.exit_code()
        }
    });
}

fn open(cli: &Cli) -> argus_core::Result<Db> {
    match &cli.db {
        Some(p) => Db::open(p),
        None => Db::open_default(),
    }
}

/// Wrap a CLI string as a JSON payload: pass valid JSON through, else encode as a JSON string.
fn as_payload(raw: Option<String>) -> Option<String> {
    raw.map(|s| {
        if serde_json::from_str::<serde_json::Value>(&s).is_ok() {
            s
        } else {
            serde_json::Value::String(s).to_string()
        }
    })
}

/// Exit code for a write refused while the store is paused for maintenance (EX_TEMPFAIL).
const EXIT_PAUSED: i32 = 75;

/// How a verb touches the store. The one classification every routing decision uses.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    /// Never opens the store for writing; runs during a maintenance pause.
    Read,
    /// Appends one event and handles the pause itself: the event is dropped fail-soft into the
    /// payload-free drop log (exit 0), so hooks, shells and agents are never disrupted.
    Append,
    /// A projection or maintenance write; refused with `EXIT_PAUSED` during a pause.
    Write,
}

impl Command {
    fn access(&self) -> Access {
        match self {
            Command::Log { .. }
            | Command::Session { .. }
            | Command::Turn { .. }
            | Command::Decision { .. }
            | Command::Cmd { .. }
            | Command::Propose { .. } => Access::Append,
            Command::Rm { .. }
            | Command::Index { .. }
            | Command::Rebuild { .. }
            | Command::Watch { .. }
            | Command::Reconcile { .. }
            | Command::PruneAuditProjections
            | Command::RedactProjections { .. }
            | Command::Checkpoint { .. }
            | Command::Spool { drain: true, .. }
            | Command::Sync { .. }
            | Command::Embed { .. }
            | Command::AnnInit
            | Command::Migrate { check: false, .. }
            | Command::Backup {
                action: BackupAction::Prune { yes: true, .. },
            } => Access::Write,
            Command::Tail { .. }
            | Command::Events(_)
            | Command::Event { .. }
            | Command::Source { .. }
            | Command::Duplicates { .. }
            | Command::Health
            | Command::Capabilities
            | Command::Find(_)
            | Command::Search { .. }
            | Command::Stats
            | Command::Dupes
            | Command::Semantic { .. }
            | Command::AnnBuild { .. }
            | Command::AnnRefresh { .. }
            | Command::Migrate { check: true, .. }
            | Command::Backup { .. }
            | Command::Invariants { .. }
            | Command::Capture { .. }
            | Command::Spool { drain: false, .. }
            | Command::Config
            | Command::Check { .. } => Access::Read,
        }
    }
}

/// Open the store the way the verb needs it.
fn store(cli: &Cli) -> argus_core::Result<Db> {
    match (cli.cmd.access(), &cli.db) {
        (Access::Read, Some(p)) => Db::open_readonly(p),
        (Access::Read, None) => Db::open_default_readonly(),
        (Access::Append | Access::Write, _) => open(cli),
    }
}

/// A high-confidence event from one of the recording verbs, stamped now.
fn event(kind: &str, source: &str, payload: &serde_json::Value) -> EventInput {
    EventInput {
        ts: now(),
        kind: kind.into(),
        source: source.into(),
        confidence: Confidence::High,
        payload: Some(payload.to_string()),
        link: None,
    }
}

/// One core path for every recording verb: write pause, capture policy, then the
/// privacy-checked append. The store is opened only when the event is admitted.
fn append(cli: &Cli, mut ev: EventInput) -> argus_core::Result<i32> {
    let outcome = capture::append(&mut ev, || open(cli))?;
    emit_capture(cli, &outcome);
    Ok(0)
}

/// Route one verb. Every verb is listed once; the handlers below are grouped by what they do.
fn run(cli: &Cli) -> argus_core::Result<i32> {
    // An invalid configuration stops every verb before it acts, with the file named. Capture is
    // the exception: it must never disrupt the harness, so it records the refusal in its own log.
    if !matches!(cli.cmd, Command::Capture { .. }) {
        config::load()?;
    }
    if cli.cmd.access() == Access::Write && pause::is_paused() {
        eprintln!(
            "argus: store paused for maintenance ({}); try again later",
            pause::pause_path().display()
        );
        return Ok(EXIT_PAUSED);
    }
    match &cli.cmd {
        // recording
        Command::Log {
            kind,
            source,
            confidence,
            payload,
            r#ref,
            ts,
        } => append(
            cli,
            EventInput {
                ts: ts.unwrap_or_else(now),
                kind: kind.clone(),
                source: source.clone(),
                confidence: (*confidence).into(),
                payload: as_payload(payload.clone()),
                link: r#ref.clone(),
            },
        ),
        Command::Session {
            action,
            source,
            scope,
        } => append(
            cli,
            event(
                "ai.session",
                source,
                &serde_json::json!({ "event": action.as_str(), "scope": scope }),
            ),
        ),
        Command::Turn {
            source,
            text,
            session,
        } => append(
            cli,
            event(
                "ai.turn",
                source,
                &serde_json::json!({ "text": text, "session": session }),
            ),
        ),
        Command::Decision { source, text, why } => append(
            cli,
            event(
                "decision",
                source,
                &serde_json::json!({ "text": text, "why": why }),
            ),
        ),
        Command::Cmd {
            source,
            cmd,
            exit,
            ms,
        } => append(
            cli,
            event(
                if *exit == 0 { "cmd.run" } else { "cmd.fail" },
                source,
                &serde_json::json!({ "cmd": cmd, "exit": exit, "ms": ms }),
            ),
        ),
        Command::Capture {
            harness,
            event,
            cmd,
            cwd,
            exit,
            duration_ms,
            seq,
            session,
        } => {
            run_capture(
                cli,
                harness,
                event,
                cmd,
                cwd,
                *exit,
                *duration_ms,
                *seq,
                session,
            );
            Ok(0)
        }
        Command::Propose { source, op, detail } => {
            if pause::is_paused() {
                pause::record_dropped("proposal", source);
                eprintln!("argus: store paused for maintenance; proposal event not recorded");
                return Ok(0);
            }
            run_propose(cli, &store(cli)?, source, op, detail.as_deref())
        }
        Command::Rm { id, source, yes } => run_rm(&store(cli)?, *id, source, *yes),
        // reading
        Command::Tail { n, kind } => run_tail(cli, &store(cli)?, *n, kind.as_deref()),
        Command::Events(a) => run_events(cli, &store(cli)?, a),
        Command::Event { id } => {
            let e = read_contract::event(&store(cli)?, *id)?
                .ok_or_else(|| Error::Invalid(format!("event {id} not found")))?;
            print_json(&read_contract::event_value(Some(e)));
            Ok(0)
        }
        Command::Source { id } => {
            let item = read_contract::source(&store(cli)?, *id)?
                .ok_or_else(|| Error::Invalid(format!("source {id} not found")))?;
            print_json(&read_contract::source_value(Some(item)));
            Ok(0)
        }
        Command::Duplicates { limit, offset } => {
            let page = read_contract::duplicates(&store(cli)?, *limit, *offset)?;
            print_json(&serde_json::to_value(&page)?);
            Ok(0)
        }
        Command::Health => {
            print_json(&read_contract::health(&store(cli)?)?);
            Ok(0)
        }
        Command::Capabilities => {
            print_json(&read_contract::capabilities());
            Ok(0)
        }
        Command::Find(a) => run_find(cli, &store(cli)?, a),
        Command::Search {
            query,
            n,
            hybrid: true,
        } => run_search_hybrid(cli, &store(cli)?, query, *n),
        Command::Search { query, n, .. } => run_search(cli, &store(cli)?, query, *n),
        Command::Semantic { query, n } => run_semantic(cli, &store(cli)?, query, *n),
        Command::Stats => run_stats(cli, &store(cli)?),
        Command::Dupes => run_dupes(cli, &store(cli)?),
        // projection
        Command::Index { paths, prune } => run_index(cli, &store(cli)?, paths, *prune),
        Command::Rebuild { paths, yes } => run_rebuild(&store(cli)?, paths, *yes),
        Command::Watch { paths } => watch(&store(cli)?, paths),
        Command::Reconcile { full } => run_reconcile(cli, &store(cli)?, *full),
        Command::RedactProjections { force } => {
            let r = index::redact_projection(&store(cli)?, *force)?;
            print_json(&serde_json::to_value(r)?);
            Ok(0)
        }
        Command::PruneAuditProjections => {
            let removed = index::prune_audit_artifacts(&store(cli)?)?;
            if cli.json {
                println!("{}", serde_json::json!({ "removed": removed }));
            } else {
                println!("pruned {removed} audit projection(s)");
            }
            Ok(0)
        }
        Command::Embed { all } => run_embed(cli, &store(cli)?, *all),
        Command::AnnInit => {
            let revision = ann::initialize_revision(&store(cli)?)?;
            print_json(&serde_json::json!({ "vector_revision": revision }));
            Ok(0)
        }
        Command::AnnBuild { dir } => {
            let vectors = ann::build(&store(cli)?, Path::new(dir))?;
            print_json(&serde_json::json!({ "vectors": vectors, "dir": dir }));
            Ok(0)
        }
        Command::AnnRefresh { dir } => {
            let dir = dir
                .as_ref()
                .map(std::path::PathBuf::from)
                .unwrap_or_else(ann::default_dir);
            let dir = dir.display().to_string();
            let r = ann::refresh(&store(cli)?, Path::new(&dir))?;
            print_json(
                &serde_json::json!({ "state": r.state, "vectors": r.vectors, "pruned": r.pruned, "dir": dir }),
            );
            Ok(0)
        }
        // operations
        Command::Sync { deep } => {
            let report = sync::run(&store_path(cli), *deep)?;
            let code = report.exit_code();
            print_json(&serde_json::to_value(&report)?);
            Ok(code)
        }
        Command::Config => {
            print_json(&config::get().to_json());
            Ok(0)
        }
        Command::Migrate {
            check,
            init,
            yes,
            backup_dir,
            drain,
        } => run_migrate(cli, *check, *init, *yes, backup_dir.as_deref(), *drain),
        Command::Backup { action } => run_backup(cli, action),
        Command::Check {
            full,
            preserve,
            dir,
        } => run_check(cli, *full, *preserve, dir.as_deref()),
        Command::Checkpoint { truncate } => {
            let mode = if *truncate {
                maintain::CheckpointMode::Truncate
            } else {
                maintain::CheckpointMode::Passive
            };
            let c = maintain::checkpoint(&store(cli)?, mode)?;
            print_json(&serde_json::to_value(&c)?);
            Ok(if c.busy { EXIT_PAUSED } else { 0 })
        }
        Command::Spool { drain: true, limit } => {
            let r = spool::drain(&store(cli)?, *limit)?;
            print_json(&serde_json::to_value(&r)?);
            Ok(if r.stopped_busy { EXIT_PAUSED } else { 0 })
        }
        Command::Spool { drain: false, .. } => {
            print_json(
                &serde_json::json!({ "dir": spool::spool_dir().display().to_string(),
                "pending": spool::pending_at(&spool::spool_dir()) }),
            );
            Ok(0)
        }
        Command::Invariants { full, upto } => {
            let c = Db::open_readonly(store_path(cli))?;
            print_json(&backup::invariants(&c.conn, *full, *upto)?);
            Ok(0)
        }
    }
}

fn run_propose(
    cli: &Cli,
    db: &Db,
    source: &str,
    op: &str,
    detail: Option<&str>,
) -> argus_core::Result<i32> {
    let opk = guard::OpKind::from_tag(op);
    let d = detail
        .map(|s| serde_json::from_str(s).unwrap_or(serde_json::Value::String(s.to_string())))
        .unwrap_or(serde_json::Value::Null);
    emit_id(cli, guard::record_proposal(db, source, &opk, d)?);
    Ok(0)
}

fn run_rm(db: &Db, id: i64, source: &str, yes: bool) -> argus_core::Result<i32> {
    let Some(ev) = ledger::get(db, id)? else {
        return Err(Error::Invalid(format!("no event with id {id}")));
    };
    let op = guard::OpKind::EventDelete;
    // Authority boundary: a risky write needs human confirmation; AI cannot confirm.
    if !guard::may_confirm(source) {
        return Err(Error::Invalid(format!(
            "AI actor `{source}` cannot confirm a risky write — use `argus propose` instead"
        )));
    }
    if !confirm(
        &format!("delete event {} ({} from {})?", ev.id, ev.kind, ev.source),
        yes,
    ) {
        eprintln!("aborted");
        return Ok(1);
    }
    let before = ledger::delete(db, id)?.as_ref().map(event_to_json);
    let aid = guard::record_audit(db, source, &op, before, None, Some(format!("event:{id}")))?;
    println!("deleted event {id} (audit {aid})");
    Ok(0)
}

fn run_tail(cli: &Cli, db: &Db, n: i64, kind: Option<&str>) -> argus_core::Result<i32> {
    let rows = ledger::recent(db, n, kind)?;
    if cli.json {
        let arr: Vec<_> = rows.iter().map(event_to_json).collect();
        println!("{}", serde_json::Value::Array(arr));
    } else {
        for e in rows.iter().rev() {
            let flag = if e.is_ai() { "AI" } else { "  " };
            let extra = e
                .payload
                .as_deref()
                .map(|p| format!("  {p}"))
                .unwrap_or_default();
            println!(
                "{:>5} {} {} {:<14} {:<22} [{}]{}",
                e.id,
                fmt_ts(e.ts),
                flag,
                e.kind,
                e.source,
                e.confidence,
                extra
            );
        }
    }
    Ok(0)
}

fn run_events(cli: &Cli, db: &Db, a: &EventsArgs) -> argus_core::Result<i32> {
    let q = read_contract::EventQuery {
        limit: a.limit,
        offset: a.offset,
        kind: a.kind.clone(),
        kinds: a.kinds.clone(),
        source: a.source.clone(),
        scope: a.scope.clone(),
        session: a.session.clone(),
        status: a.status.clone(),
        since: a.since,
        until: a.until,
        payload_deep: a.payload_deep,
        text: a.text.clone(),
    };
    let page = read_contract::events(db, &q)?;
    if cli.json {
        println!("{}", serde_json::to_string(&page)?);
    } else {
        for e in page.items {
            println!("{}  {}  {}  {}", e.id, fmt_ts(e.ts), e.kind, e.source);
        }
        println!(
            "total {} | offset {} | limit {}",
            page.total, page.offset, page.limit
        );
    }
    Ok(0)
}

fn run_find(cli: &Cli, db: &Db, a: &FindArgs) -> argus_core::Result<i32> {
    read_contract::validate_page(a.limit, a.offset)?;
    let q = retrieval::FindQuery {
        text: a.query.clone(),
        limit: a.limit,
        offset: a.offset,
        scope: a.scope.clone(),
        session: a.session.clone(),
        source: a.source.clone(),
        kind: a.kind.clone(),
        status: a.status.clone(),
        since: a.since,
        until: a.until,
    };
    let emb = embed::Embedder::new().ok();
    let page = retrieval::find(db, &q, emb.as_ref())?;
    if cli.json {
        println!("{}", read_contract::find_value(page));
    } else {
        for h in &page.hits {
            println!(
                "{}  {}\n    {}\n    {}",
                h.file_id, h.path, h.snippet, h.explanation
            );
        }
        println!(
            "total {} | offset {} | limit {}{}",
            page.total,
            a.offset,
            a.limit,
            if page.vector_degraded {
                " | vector degraded"
            } else {
                ""
            }
        );
    }
    Ok(0)
}

fn run_search_hybrid(cli: &Cli, db: &Db, query: &str, n: i64) -> argus_core::Result<i32> {
    read_contract::validate_page(n, 0)?;
    // Load the model first: without it this is a named error, never a silent
    // lexical-only answer presented as hybrid.
    let embedder = embed::Embedder::new()?;
    let q = retrieval::FindQuery {
        text: query.to_string(),
        limit: n,
        offset: 0,
        scope: None,
        session: None,
        source: None,
        kind: None,
        status: None,
        since: None,
        until: None,
    };
    let page = retrieval::find(db, &q, Some(&embedder))?;
    if cli.json {
        let arr: Vec<_> = page
            .hits
            .iter()
            .enumerate()
            .map(|(i, h)| {
                serde_json::json!({ "rank": i + 1, "file_id": h.file_id, "path": h.path,
                    "snippet": h.snippet, "lexical_rank": h.lexical_rank,
                    "vector_rank": h.vector_rank, "stale": h.stale,
                    "vector_degraded": page.vector_degraded })
            })
            .collect();
        println!("{}", serde_json::Value::Array(arr));
    } else {
        for (i, h) in page.hits.iter().enumerate() {
            println!("{:>3}  {}\n     {}", i + 1, h.path, h.explanation);
        }
    }
    Ok(0)
}

fn run_search(cli: &Cli, db: &Db, query: &str, n: i64) -> argus_core::Result<i32> {
    let hits = retrieval::search(db, query, n)?;
    if cli.json {
        let arr: Vec<_> = hits
            .iter()
            .map(|h| {
                serde_json::json!({ "file_id": h.file_id, "path": h.path, "snippet": h.snippet, "stale": h.stale })
            })
            .collect();
        println!("{}", serde_json::Value::Array(arr));
    } else {
        for h in &hits {
            println!("{:>6}  {}\n        {}", h.file_id, h.path, h.snippet);
        }
    }
    Ok(0)
}

fn run_semantic(cli: &Cli, db: &Db, query: &str, n: i64) -> argus_core::Result<i32> {
    let embedder = embed::Embedder::new()?;
    let hits = embed::vector_search(db, &embedder, query, n)?;
    if cli.json {
        let arr: Vec<_> = hits
            .iter()
            .map(|h| serde_json::json!({ "file_id": h.file_id, "path": h.path, "score": h.score }))
            .collect();
        println!("{}", serde_json::Value::Array(arr));
    } else {
        for h in &hits {
            println!("{:.3}  {}", h.score, h.path);
        }
    }
    Ok(0)
}

fn run_stats(cli: &Cli, db: &Db) -> argus_core::Result<i32> {
    let events = ledger::count(db)?;
    let files = ledger::file_count(db)?;
    let by_kind = ledger::counts_by_kind(db)?;
    if cli.json {
        let kinds: serde_json::Map<_, _> = by_kind
            .iter()
            .map(|(k, n)| (k.clone(), serde_json::json!(n)))
            .collect();
        println!(
            "{}",
            serde_json::json!({ "events": events, "files": files, "by_kind": kinds })
        );
    } else {
        println!("events: {events}");
        println!("files:  {files}");
        for (k, n) in by_kind {
            println!("  {n:>6}  {k}");
        }
    }
    Ok(0)
}

fn run_dupes(cli: &Cli, db: &Db) -> argus_core::Result<i32> {
    let groups = index::duplicates(db)?;
    if cli.json {
        let arr: Vec<_> = groups
            .iter()
            .map(|(h, ps)| serde_json::json!({ "hash": h, "paths": ps }))
            .collect();
        println!("{}", serde_json::Value::Array(arr));
    } else {
        for (h, ps) in &groups {
            println!("{}  ({} copies)", &h[..h.len().min(12)], ps.len());
            for p in ps {
                println!("    {p}");
            }
        }
    }
    Ok(0)
}

fn run_index(cli: &Cli, db: &Db, paths: &[String], prune: bool) -> argus_core::Result<i32> {
    let roots: Vec<std::path::PathBuf> = paths.iter().map(std::path::PathBuf::from).collect();
    // a prune, a refused root or a partial run is ledger evidence (K11)
    let (rep, pruned) = sync::index_recorded(db, &roots, prune)?;
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "indexed": rep.indexed, "reindexed": rep.reindexed, "entries": rep.entries,
                "skipped": rep.skipped, "refused_roots": rep.refused_roots, "partial": rep.partial,
                "prune": pruned,
            })
        );
    } else {
        println!(
            "indexed {} file(s), {} read; skipped {:?}{}",
            rep.indexed,
            rep.reindexed,
            rep.skipped,
            rep.partial
                .as_deref()
                .map(|p| format!("; PARTIAL ({p})"))
                .unwrap_or_default()
        );
    }
    if let Some(bound) = &rep.partial {
        return Err(argus_core::Error::Busy(format!(
            "index run ended early at bound {bound}"
        )));
    }
    Ok(0)
}

fn run_rebuild(db: &Db, paths: &[String], yes: bool) -> argus_core::Result<i32> {
    if !yes {
        return Err(argus_core::Error::Invalid(
            "rebuild empties the file projection first; pass --yes".into(),
        ));
    }
    let roots: Vec<std::path::PathBuf> = paths.iter().map(std::path::PathBuf::from).collect();
    let rep = match index::rebuild(db, &roots) {
        Ok(r) => r,
        Err(e) => {
            // the projection may now be empty: the ledger says so
            sync::record_failure(db, "index.rebuild", &e);
            return Err(e);
        }
    };
    let _ = ledger::append(
        db,
        &event(
            "index.rebuild",
            "system:argus-index",
            &serde_json::json!({
                "indexed": rep.indexed, "skipped": rep.skipped,
                "refused_roots": rep.refused_roots, "partial": rep.partial,
            }),
        ),
    );
    print_json(&serde_json::to_value(&rep)?);
    Ok(0)
}

fn run_reconcile(cli: &Cli, db: &Db, full: bool) -> argus_core::Result<i32> {
    // automation feeds the ledger
    let r = sync::reconcile_recorded(db, full)?;
    if cli.json {
        println!(
            "{}",
            serde_json::json!({
                "checked": r.checked, "updated": r.updated, "touched": r.touched,
                "removed": r.removed, "unchanged": r.unchanged, "unreadable": r.unreadable,
            })
        );
    } else {
        println!(
            "reconciled {} file(s): {} updated, {} touched, {} removed, {} unchanged, {} unreadable",
            r.checked, r.updated, r.touched, r.removed, r.unchanged, r.unreadable
        );
    }
    Ok(0)
}

fn run_embed(cli: &Cli, db: &Db, all: bool) -> argus_core::Result<i32> {
    while chunk::sync_pending(db, 1_000)? == 1_000 {}
    // Don't pay the model load when there's nothing to embed (15-min timer path).
    let n = if embed::pending_count(db, all)? == 0 {
        0
    } else {
        let embedder = embed::Embedder::new()?;
        embed::embed_pending(db, &embedder, all)?
    };
    if cli.json {
        println!("{}", serde_json::json!({ "embedded": n }));
    } else {
        println!("embedded {n} file(s)");
    }
    Ok(0)
}

/// `check`: read-only integrity check; exit 0 healthy, 65 corrupt, 1 other findings. With
/// `--preserve`, a failing store is kept as evidence by an online backup.
fn run_check(cli: &Cli, full: bool, preserve: bool, dir: Option<&str>) -> argus_core::Result<i32> {
    let path = store_path(cli);
    let bk = dir
        .map(std::path::PathBuf::from)
        .unwrap_or_else(backup::backup_dir);
    let r = match Db::open_readonly(&path) {
        Ok(db) => maintain::check(&db, &path, full),
        Err(e) => Err(e),
    };
    match r {
        Ok(r) => {
            let mut out = serde_json::to_value(&r)?;
            if !r.ok && preserve {
                out["preserved"] = serde_json::to_value(backup::backup(&path, &bk)?)?;
            }
            print_json(&out);
            Ok(if r.ok {
                0
            } else if r.result != ["ok"] {
                65
            } else {
                1
            })
        }
        Err(e @ Error::Corrupt(_)) if preserve => {
            eprintln!("argus: {e}");
            let m = backup::backup(&path, &bk);
            print_json(
                &serde_json::json!({ "preserved": m.map(|m| m.backup).map_err(|e| e.to_string()).ok() }),
            );
            Ok(65)
        }
        Err(e) => Err(e),
    }
}

/// `events --since`/`--until`: every form the shared core parser accepts.
fn time_bound(s: &str) -> std::result::Result<i64, String> {
    argus_core::time_bound::parse_bound(s).map_err(|e| e.to_string())
}

/// Most bytes of hook input read from stdin; a larger input is refused, not truncated mid-JSON.
/// 64 MiB, the corpus single-file bound (`argus_core::corpus::MAX_PROJECT_BYTES`): the raw input
/// carries the whole tool response, which the contract never stores, so a small cap would lose
/// events for output nobody keeps.
const CAPTURE_STDIN_MAX: u64 = 64 * 1024 * 1024;

#[allow(clippy::too_many_arguments)]
fn run_capture(
    cli: &Cli,
    harness: &str,
    event: &str,
    cmd: &Option<String>,
    cwd: &Option<String>,
    exit: Option<i64>,
    duration_ms: Option<i64>,
    seq: Option<i64>,
    session: &Option<String>,
) {
    use std::io::Read;
    let note =
        |outcome: &str| diag::note(&[("harness", harness), ("event", event), ("outcome", outcome)]);
    let limit = CAPTURE_STDIN_MAX.to_string();
    // Byte counts only, never content. Reading stops at the limit plus one byte, so a refused
    // input's true size is unknown: it is logged as a lower bound.
    let note_bytes = |outcome: &str, key: &str, n: u64| {
        diag::note(&[
            ("harness", harness),
            ("event", event),
            ("outcome", outcome),
            (key, &n.to_string()),
            ("limit_bytes", &limit),
        ])
    };
    let h = match contract::Harness::parse(harness) {
        Ok(h) => h,
        Err(_) => return note("refused: unknown harness"),
    };
    let raw: serde_json::Value = if cmd.is_some() {
        serde_json::json!({ "cmd": cmd, "cwd": cwd, "exit": exit, "duration_ms": duration_ms, "seq": seq,
            "session_id": session })
    } else {
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            return note("refused: no hook input");
        }
        let mut bytes = Vec::new();
        if stdin
            .lock()
            .take(CAPTURE_STDIN_MAX + 1)
            .read_to_end(&mut bytes)
            .is_err()
        {
            return note_bytes(
                "refused: no hook input",
                "input_bytes_at_least",
                bytes.len() as u64,
            );
        }
        let n = bytes.len() as u64;
        // A refused input still leaves a payload-free `capture.refused` event (or spool entry),
        // so the ledger shows that something was lost; none of the input is kept.
        let refuse = |reason| {
            capture::refuse(
                h,
                event,
                reason,
                Some(n),
                &store_path(cli),
                &spool::spool_dir(),
            )
        };
        if n > CAPTURE_STDIN_MAX {
            drop(bytes);
            refuse(capture::Refusal::OverLimit);
            return note_bytes("refused: hook input over limit", "input_bytes_at_least", n);
        }
        // the buffer is freed here, before the store attempt; only the parsed value goes on
        match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(_) => {
                drop(bytes);
                refuse(capture::Refusal::NotJson);
                return note_bytes("refused: hook input is not JSON", "input_bytes", n);
            }
        }
    };
    match capture::hook(h, event, raw, &store_path(cli), &spool::spool_dir()) {
        capture::HookOutcome::Stored(_)
        | capture::HookOutcome::Ignored
        | capture::HookOutcome::Dropped(_) => {}
        capture::HookOutcome::Paused => note("paused"),
        capture::HookOutcome::Duplicate => note("duplicate"),
        capture::HookOutcome::Spooled => note("spooled"),
        capture::HookOutcome::Overflow => note("spool full: dropped"),
        capture::HookOutcome::Refused(class) => note(&format!("refused: {class}")),
    }
}

fn store_path(cli: &Cli) -> std::path::PathBuf {
    cli.db
        .as_ref()
        .map(std::path::PathBuf::from)
        .unwrap_or_else(db::default_path)
}

fn print_json(v: &serde_json::Value) {
    println!(
        "{}",
        serde_json::to_string_pretty(v).unwrap_or_else(|_| v.to_string())
    );
}

fn run_migrate(
    cli: &Cli,
    check: bool,
    init: bool,
    yes: bool,
    backup_dir: Option<&str>,
    drain: u64,
) -> argus_core::Result<i32> {
    let path = store_path(cli);
    if init {
        let db = Db::create(&path)?;
        print_json(
            &serde_json::json!({ "created": path.display().to_string(), "version": db.schema_version()? }),
        );
        return Ok(0);
    }
    if check {
        let db = Db::open_readonly(&path)?;
        let p = migrate::preflight(&db.conn, migrate::MIGRATIONS)?;
        print_json(&serde_json::to_value(&p)?);
        return Ok(if p.ok { 0 } else { 1 });
    }
    if !confirm(
        &format!(
            "migrate {} to schema version {}?",
            path.display(),
            migrate::latest()
        ),
        yes,
    ) {
        eprintln!("aborted");
        return Ok(1);
    }
    let mut opts = migrate::LiveOptions {
        drain: std::time::Duration::from_secs(drain),
        ..Default::default()
    };
    if let Some(d) = backup_dir {
        opts.backup_dir = d.into();
    }
    let report = migrate::migrate_live(&path, &opts)?;
    print_json(&report);
    Ok(
        if report
            .get("ok")
            .map(|v| v == &serde_json::Value::Bool(false))
            .unwrap_or(false)
        {
            1
        } else {
            0
        },
    )
}

fn run_backup(cli: &Cli, action: &BackupAction) -> argus_core::Result<i32> {
    let dir = |d: &Option<String>| {
        d.as_ref()
            .map(std::path::PathBuf::from)
            .unwrap_or_else(backup::backup_dir)
    };
    match action {
        BackupAction::Create { dir: d } => {
            let m = backup::backup(&store_path(cli), &dir(d))?;
            if m.ok {
                backup::publish_latest(&dir(d), &m)?;
            }
            print_json(&serde_json::to_value(&m)?);
            Ok(if m.ok { 0 } else { 1 })
        }
        BackupAction::Prune {
            keep,
            source,
            yes,
            dir: d,
        } => {
            if *keep < 1 {
                return Err(Error::Invalid("--keep must be at least 1".into()));
            }
            let (cands, kept) = backup::prune_candidates(&dir(d), *keep)?;
            if !*yes {
                print_json(
                    &serde_json::json!({ "remove": cands, "retain": kept, "removed": false }),
                );
                return Ok(0);
            }
            let Some(src) = source else {
                return Err(Error::Invalid(
                    "--yes needs --source <human:name>: removal is a risky write".into(),
                ));
            };
            if !guard::may_confirm(src) {
                return Err(Error::Invalid(format!(
                    "AI actor `{src}` cannot remove backups — use `argus propose`"
                )));
            }
            let db = open(cli)?;
            let mut removed = Vec::new();
            for c in &cands {
                backup::remove_candidate(c)?;
                let before = serde_json::to_value(c)?;
                guard::record_audit(
                    &db,
                    src,
                    &guard::OpKind::FileDelete,
                    Some(before),
                    None,
                    Some(c.backup.clone()),
                )?;
                removed.push(c.backup.clone());
            }
            print_json(&serde_json::json!({ "removed": removed, "retain": kept }));
            Ok(0)
        }
        BackupAction::Verify { backup: b } => {
            let r = backup::verify(Path::new(b))?;
            print_json(&r);
            Ok(if r["ok"] == serde_json::Value::Bool(true) {
                0
            } else {
                1
            })
        }
        BackupAction::RestoreCheck { backup: b, keep } => {
            let r =
                backup::restore_check(Path::new(b), &backup::tmp_dir(), &store_path(cli), *keep)?;
            print_json(&r);
            Ok(if r["ok"] == serde_json::Value::Bool(true) {
                0
            } else {
                1
            })
        }
        BackupAction::List { dir: d } => {
            let rows: Vec<serde_json::Value> = backup::list(&dir(d))?
                .into_iter()
                .map(|(p, m)| {
                    serde_json::json!({
                        "backup": p.display().to_string(), "created": m.created, "bytes": m.bytes,
                        "events": m.invariants.get("events"), "max_id": m.invariants.get("max_id"), "ok": m.ok,
                    })
                })
                .collect();
            print_json(&serde_json::Value::Array(rows));
            Ok(0)
        }
    }
}

/// Initial scan, then keep the projection live via filesystem events.
fn watch(db: &Db, paths: &[String]) -> argus_core::Result<i32> {
    use notify::{EventKind, RecursiveMode, Watcher};

    let mut total = 0usize;
    for p in paths {
        total += index::index_path(db, Path::new(p))?;
    }
    eprintln!(
        "argus: indexed {total} file(s); watching {} path(s) (ctrl-c to stop)",
        paths.len()
    );

    let (tx, rx) = std::sync::mpsc::channel();
    let mut watcher = notify::recommended_watcher(move |res| {
        let _ = tx.send(res);
    })
    .map_err(|e| Error::Invalid(format!("watch init: {e}")))?;
    for p in paths {
        watcher
            .watch(Path::new(p), RecursiveMode::Recursive)
            .map_err(|e| Error::Invalid(format!("watch {p}: {e}")))?;
    }

    for res in rx {
        let event = match res {
            Ok(e) => e,
            Err(e) => {
                eprintln!("argus: watch error: {e}");
                continue;
            }
        };
        match event.kind {
            EventKind::Create(_) | EventKind::Modify(_) => {
                for p in &event.paths {
                    if p.is_file() {
                        if let Err(e) = index::index_file(db, p) {
                            eprintln!("argus: index {}: {e}", p.display());
                        }
                    }
                }
            }
            EventKind::Remove(_) => {
                for p in &event.paths {
                    let _ = index::remove_file(db, p);
                }
            }
            _ => {}
        }
    }
    Ok(0)
}

fn event_to_json(e: &Event) -> serde_json::Value {
    serde_json::json!({
        "id": e.id, "ts": e.ts, "kind": e.kind, "source": e.source,
        "confidence": e.confidence, "payload": e.payload, "ref": e.link,
    })
}

fn emit_capture(cli: &Cli, outcome: &capture::Captured) {
    match *outcome {
        capture::Captured::Stored(id) => emit_id(cli, id),
        capture::Captured::Dropped(rule) => {
            if cli.json {
                println!("{}", serde_json::json!({ "id": null, "dropped": rule }));
            }
        }
        capture::Captured::Paused => {
            eprintln!("argus: store paused for maintenance; event not recorded");
            if cli.json {
                println!("{}", serde_json::json!({ "id": null, "dropped": "paused" }));
            }
        }
    }
}

fn emit_id(cli: &Cli, id: i64) {
    if cli.json {
        println!("{}", serde_json::json!({ "id": id }));
    } else {
        println!("{id}");
    }
}

fn confirm(prompt: &str, assume_yes: bool) -> bool {
    if assume_yes {
        return true;
    }
    if !std::io::stdin().is_terminal() {
        eprintln!("refusing risky write: not a tty and --yes not given");
        return false;
    }
    print!("{prompt} [y/N] ");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// `YYYY-MM-DD HH:MM:SSZ` for listings.
fn fmt_ts(epoch: i64) -> String {
    argus_core::time_bound::format_utc(epoch)
}
