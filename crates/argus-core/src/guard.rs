//! The guard — the authority boundary for risky/canonical writes.
//!
//! Policy (per the trust model): every operation the guard knows about is destructive,
//! canonical or outbound, so every one requires **human** confirmation. AI actors (`ai:`
//! source) are never an authority — they cannot confirm a risky op; they may only record
//! a *proposal*, which is ledger evidence, not execution. Every performed risky op logs a
//! before/after `audit` event.

use serde_json::Value;

use crate::db::Db;
use crate::error::{Error, Result};
use crate::ledger;
use crate::types::{is_ai_source, Confidence, EventInput};

/// The operations the guard knows about; an unknown tag is carried as `Other` and treated the
/// same way, so nothing is admitted by being unnamed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpKind {
    EventDelete,
    EventEdit,
    LedgerEdit,
    FileOverwrite,
    FileDelete,
    BulkMove,
    PermissionChange,
    Publish,
    SendExternal,
    Other(String),
}

impl OpKind {
    pub fn as_tag(&self) -> &str {
        match self {
            OpKind::EventDelete => "event.delete",
            OpKind::EventEdit => "event.edit",
            OpKind::LedgerEdit => "ledger.edit",
            OpKind::FileOverwrite => "file.overwrite",
            OpKind::FileDelete => "file.delete",
            OpKind::BulkMove => "bulk.move",
            OpKind::PermissionChange => "permission.change",
            OpKind::Publish => "publish",
            OpKind::SendExternal => "send.external",
            OpKind::Other(s) => s,
        }
    }

    pub fn from_tag(s: &str) -> OpKind {
        match s {
            "event.delete" => OpKind::EventDelete,
            "event.edit" => OpKind::EventEdit,
            "ledger.edit" => OpKind::LedgerEdit,
            "file.overwrite" => OpKind::FileOverwrite,
            "file.delete" => OpKind::FileDelete,
            "bulk.move" => OpKind::BulkMove,
            "permission.change" => OpKind::PermissionChange,
            "publish" => OpKind::Publish,
            "send.external" => OpKind::SendExternal,
            other => OpKind::Other(other.to_string()),
        }
    }
}

/// Whether `actor_source` may *confirm* a risky op. AI is never an authority.
pub fn may_confirm(actor_source: &str) -> bool {
    !is_ai_source(actor_source)
}

/// Record a completed risky op's before/after state as an append-only `audit` event.
pub fn record_audit(
    db: &Db,
    actor_source: &str,
    op: &OpKind,
    before: Option<Value>,
    after: Option<Value>,
    link: Option<String>,
) -> Result<i64> {
    let payload = serde_json::json!({ "op": op.as_tag(), "before": before, "after": after });
    ledger::append(
        db,
        &EventInput {
            ts: crate::now(),
            kind: "audit".into(),
            source: actor_source.to_string(),
            confidence: Confidence::High,
            payload: Some(payload.to_string()),
            link,
        },
    )
}

/// Record an AI-proposed risky op as ledger *evidence* — it is NOT executed.
/// Enforces "AI proposals are evidence, not authority": source must be `ai:`.
pub fn record_proposal(db: &Db, ai_source: &str, op: &OpKind, detail: Value) -> Result<i64> {
    if !is_ai_source(ai_source) {
        return Err(Error::Invalid(
            "proposals are for AI actors (source must start with `ai:`)".into(),
        ));
    }
    let payload = serde_json::json!({ "op": op.as_tag(), "detail": detail, "status": "proposed" });
    ledger::append(
        db,
        &EventInput {
            ts: crate::now(),
            kind: "proposal".into(),
            source: ai_source.to_string(),
            confidence: Confidence::Low, // AI proposal — low trust; awaits human action
            payload: Some(payload.to_string()),
            link: None,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_round_trip_and_unknown_tags_are_kept() {
        for tag in ["event.delete", "file.delete", "publish", "send.external"] {
            assert_eq!(OpKind::from_tag(tag).as_tag(), tag);
        }
        assert_eq!(
            OpKind::from_tag("custom.op"),
            OpKind::Other("custom.op".into())
        );
    }

    #[test]
    fn ai_is_never_an_authority() {
        assert!(may_confirm("human:operator"));
        assert!(!may_confirm("ai:claude-opus-4.8"));
        assert!(!may_confirm("AI:Codex"));
    }

    #[test]
    fn audit_records_before_after() {
        let db = Db::open_memory().unwrap();
        let id = record_audit(
            &db,
            "human:operator",
            &OpKind::EventDelete,
            Some(serde_json::json!({"id": 7})),
            None,
            Some("event:7".into()),
        )
        .unwrap();
        let ev = ledger::get(&db, id).unwrap().unwrap();
        assert_eq!(ev.kind, "audit");
        assert!(ev.payload.unwrap().contains("event.delete"));
    }

    #[test]
    fn proposals_require_ai_source_and_only_record_evidence() {
        let db = Db::open_memory().unwrap();
        // human source rejected
        assert!(matches!(
            record_proposal(&db, "human:operator", &OpKind::FileDelete, Value::Null).unwrap_err(),
            Error::Invalid(_)
        ));
        // ai source accepted; recorded as evidence, nothing executed
        let id = record_proposal(
            &db,
            "ai:claude",
            &OpKind::FileDelete,
            serde_json::json!({"path": "/x"}),
        )
        .unwrap();
        let ev = ledger::get(&db, id).unwrap().unwrap();
        assert_eq!(ev.kind, "proposal");
        assert!(ev.is_ai());
        assert_eq!(ev.confidence, "low");
    }
}
