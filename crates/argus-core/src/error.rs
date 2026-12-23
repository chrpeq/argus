//! Error type for argus-core. Invalid inputs (the untrusted boundary) are distinct from storage
//! failures, and storage failures are classified so adapters can map each to the right protocol
//! response and exit code, and so every message names its recovery step instead of surfacing a
//! bare engine code.

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    /// The input violated the trust model / required fields. Caller error.
    #[error("invalid: {0}")]
    Invalid(String),

    /// Another connection held the write lock past the busy timeout. Transient: retry later.
    #[error("busy: {0} — another writer held the store past the busy timeout; retry, or check `argus check` if it persists")]
    Busy(String),

    /// The event's `event_uid` is already stored: an idempotent repeat delivery, nothing written.
    #[error("duplicate: {0} — this event is already stored; nothing was written")]
    Duplicate(String),

    /// The store is missing, unreadable or not a database file.
    #[error("unavailable: {0}")]
    Unavailable(String),

    /// The disk or filesystem refused: full, read-only, or an I/O error.
    #[error(
        "storage: {0} — check free space and mounts for the store's directory, then `argus check`"
    )]
    Storage(String),

    /// SQLite reported the database image as malformed.
    #[error("corrupt: {0} — stop writers, run `argus backup create` to preserve the failing store as evidence, then restore a verified backup (`argus backup list`, `argus backup restore-check`)")]
    Corrupt(String),

    /// The configuration file is malformed or names an impossible value.
    #[error("config: {0} — fix the file named here, or unset ARGUS_CONFIG to use the defaults")]
    Config(String),

    /// The local embedding model is not installed. Lexical retrieval still works.
    #[error("model unavailable: {0} — install it with `scripts/fetch-model.sh <model_dir>` (or set ARGUS_MODEL_DIR); lexical search (`argus search` without `--hybrid`) still answers, and `argus find` degrades to its lexical leg")]
    ModelUnavailable(String),

    #[error("sqlite: {0}")]
    Sqlite(rusqlite::Error),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

impl From<rusqlite::Error> for Error {
    fn from(e: rusqlite::Error) -> Self {
        use rusqlite::ErrorCode as C;
        if let rusqlite::Error::SqliteFailure(f, msg) = &e {
            let text = msg.clone().unwrap_or_else(|| f.to_string());
            return match f.code {
                C::DatabaseBusy | C::DatabaseLocked => Error::Busy(text),
                C::DiskFull | C::ReadOnly | C::SystemIoFailure | C::NoLargeFileSupport => {
                    Error::Storage(text)
                }
                C::DatabaseCorrupt => Error::Corrupt(text),
                C::NotADatabase | C::CannotOpen | C::PermissionDenied => Error::Unavailable(text),
                C::ConstraintViolation if text.contains("events.event_uid") => {
                    Error::Duplicate(text)
                }
                _ => Error::Sqlite(e),
            };
        }
        Error::Sqlite(e)
    }
}

impl Error {
    /// The process exit code for this error class (sysexits.h where one fits).
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Invalid(_) => 2,
            Error::Config(_) => 78,           // EX_CONFIG
            Error::ModelUnavailable(_) => 69, // EX_UNAVAILABLE
            Error::Duplicate(_) => 0,
            Error::Corrupt(_) => 65,     // EX_DATAERR
            Error::Unavailable(_) => 69, // EX_UNAVAILABLE
            Error::Storage(_) => 74,     // EX_IOERR
            Error::Busy(_) => 75,        // EX_TEMPFAIL
            Error::Sqlite(_) | Error::Io(_) | Error::Json(_) => 1,
        }
    }

    /// True when retrying later may succeed without any operator action.
    pub fn is_transient(&self) -> bool {
        matches!(self, Error::Busy(_))
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_failures_are_classified() {
        let f = |code: i32| {
            Error::from(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(code),
                Some("x".into()),
            ))
        };
        assert!(matches!(f(rusqlite::ffi::SQLITE_BUSY), Error::Busy(_)));
        assert!(matches!(f(rusqlite::ffi::SQLITE_FULL), Error::Storage(_)));
        assert!(matches!(
            f(rusqlite::ffi::SQLITE_READONLY),
            Error::Storage(_)
        ));
        assert!(matches!(
            f(rusqlite::ffi::SQLITE_CORRUPT),
            Error::Corrupt(_)
        ));
        assert!(matches!(
            f(rusqlite::ffi::SQLITE_NOTADB),
            Error::Unavailable(_)
        ));
        assert_eq!(f(rusqlite::ffi::SQLITE_BUSY).exit_code(), 75);
        assert!(f(rusqlite::ffi::SQLITE_BUSY).is_transient());
        assert_eq!(Error::Invalid("x".into()).exit_code(), 2);
        assert_eq!(Error::Config("x".into()).exit_code(), 78);
        assert_eq!(Error::ModelUnavailable("x".into()).exit_code(), 69);
    }
}
