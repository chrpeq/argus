//! The typed event model. Validation happens here, at the untrusted boundary,
//! before anything touches the canonical ledger.

use std::fmt;
use std::str::FromStr;

use crate::error::Error;

/// Trust level carried by every event row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::High => "high",
            Confidence::Medium => "medium",
            Confidence::Low => "low",
        }
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Confidence {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "high" => Ok(Confidence::High),
            "medium" => Ok(Confidence::Medium),
            "low" => Ok(Confidence::Low),
            other => Err(Error::Invalid(format!(
                "confidence must be high|medium|low, got {other:?}"
            ))),
        }
    }
}

/// AI-authored rows are flagged by an `ai:` source prefix (e.g. `ai:claude-opus-4.8`).
pub fn is_ai_source(source: &str) -> bool {
    source.trim().to_ascii_lowercase().starts_with("ai:")
}

/// A validated event to append to the ledger.
#[derive(Debug, Clone)]
pub struct EventInput {
    pub ts: i64,
    pub kind: String,
    pub source: String,
    pub confidence: Confidence,
    /// Optional JSON document (validated as JSON if present).
    pub payload: Option<String>,
    /// Optional link: file path, file id, task path, etc. (the `ref` column).
    pub link: Option<String>,
}

impl EventInput {
    /// Enforce the trust model and required fields. Called before every append.
    pub fn validate(&self) -> Result<(), Error> {
        if self.kind.trim().is_empty() {
            return Err(Error::Invalid("kind is required".into()));
        }
        if self.source.trim().is_empty() {
            return Err(Error::Invalid("source is required (trust model)".into()));
        }
        crate::privacy::check_identity(self.kind.trim(), self.source.trim())?;
        if let Some(p) = &self.payload {
            serde_json::from_str::<serde_json::Value>(p)
                .map_err(|e| Error::Invalid(format!("payload must be valid JSON: {e}")))?;
        }
        Ok(())
    }

    pub fn is_ai(&self) -> bool {
        is_ai_source(&self.source)
    }
}

/// A row read back from the ledger.
#[derive(Debug, Clone)]
pub struct Event {
    pub id: i64,
    pub ts: i64,
    pub kind: String,
    pub source: String,
    pub confidence: String,
    pub payload: Option<String>,
    pub link: Option<String>,
}

impl Event {
    pub fn is_ai(&self) -> bool {
        is_ai_source(&self.source)
    }
}
