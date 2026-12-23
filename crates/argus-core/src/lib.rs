//! argus-core — the trusted substrate.
//!
//! Adapters (CLI, MCP, HTTP) are thin and replaceable; this crate is the authority.
//! It owns the canonical ledger (append-only `events`), retrieval (FTS5 over the
//! `files` projection), and the validation boundary that treats all external /
//! AI-supplied input as untrusted.

#[cfg(feature = "embed")]
pub mod ann;
pub mod backup;
pub mod capture;
pub mod chunk;
pub mod config;
pub mod contract;
pub mod corpus;
pub mod db;
pub mod diag;
#[cfg(feature = "embed")]
pub mod embed;
pub mod error;
pub mod extract;
pub mod guard;
pub mod index;
pub mod ledger;
pub mod maintain;
pub mod migrate;
pub mod pause;
pub mod privacy;
pub mod read_contract;
pub mod reconcile;
pub mod retrieval;
pub mod sha256;
pub mod spool;
pub mod sync;
pub mod time_bound;
pub mod types;

pub use db::Db;
pub use error::{Error, Result};
pub use types::{is_ai_source, Confidence, Event, EventInput};

/// Current unix epoch seconds. Single source of "now" for the ledger.
pub fn now() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(kind: &str, source: &str, conf: Confidence) -> EventInput {
        EventInput {
            ts: now(),
            kind: kind.into(),
            source: source.into(),
            confidence: conf,
            payload: None,
            link: None,
        }
    }

    #[test]
    fn append_and_read_back() {
        let db = Db::open_memory().unwrap();
        let id = ledger::append(&db, &input("cmd.run", "hook:zsh", Confidence::High)).unwrap();
        assert_eq!(id, 1);
        let ev = ledger::get(&db, id).unwrap().unwrap();
        assert_eq!(ev.kind, "cmd.run");
        assert_eq!(ev.source, "hook:zsh");
        assert_eq!(ev.confidence, "high");
        assert!(!ev.is_ai());
        assert_eq!(ledger::count(&db).unwrap(), 1);
    }

    #[test]
    fn missing_source_is_rejected() {
        let db = Db::open_memory().unwrap();
        let err = ledger::append(&db, &input("x", "  ", Confidence::High)).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)));
        assert_eq!(ledger::count(&db).unwrap(), 0);
    }

    #[test]
    fn invalid_payload_json_is_rejected() {
        let db = Db::open_memory().unwrap();
        let mut ev = input("note", "human:operator", Confidence::Low);
        ev.payload = Some("{not json".into());
        assert!(matches!(
            ledger::append(&db, &ev).unwrap_err(),
            Error::Invalid(_)
        ));
        assert_eq!(ledger::count(&db).unwrap(), 0);
    }

    #[test]
    fn ai_source_flagged() {
        assert!(is_ai_source("ai:claude-opus-4.8"));
        assert!(is_ai_source("AI:Codex"));
        assert!(!is_ai_source("human:operator"));
        assert!(!is_ai_source("hook:zsh"));
    }

    #[test]
    fn recent_filters_by_kind_parent() {
        let db = Db::open_memory().unwrap();
        ledger::append(&db, &input("ai.session", "ai:claude", Confidence::High)).unwrap();
        ledger::append(&db, &input("ai.turn", "ai:claude", Confidence::High)).unwrap();
        ledger::append(&db, &input("cmd.run", "hook:zsh", Confidence::High)).unwrap();
        let ai = ledger::recent(&db, 10, Some("ai")).unwrap();
        assert_eq!(ai.len(), 2);
        assert!(ai.iter().all(|e| e.kind.starts_with("ai.")));
    }

    #[test]
    fn delete_returns_removed_row() {
        let db = Db::open_memory().unwrap();
        let id = ledger::append(&db, &input("note", "human:operator", Confidence::Low)).unwrap();
        let removed = ledger::delete(&db, id).unwrap().unwrap();
        assert_eq!(removed.id, id);
        assert!(ledger::get(&db, id).unwrap().is_none());
        assert!(ledger::delete(&db, 999).unwrap().is_none());
    }

    #[test]
    fn fts_search_finds_indexed_text() {
        let db = Db::open_memory().unwrap();
        db.conn
            .execute(
                "INSERT INTO files_fts(file_id, path, body) VALUES (1, '/x/spec.md', 'argus trusted core ledger')",
                [],
            )
            .unwrap();
        let hits = retrieval::search(&db, "ledger", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/x/spec.md");
        assert!(retrieval::search(&db, "absent", 10).unwrap().is_empty());
    }
}
