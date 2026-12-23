//! Database handle. Opens an existing SQLite store (bundled engine, FTS5) and applies the
//! connection pragmas. It never creates or migrates a store: a missing store is an error,
//! because silently recreating an absent file empty would fork the ledger into two histories,
//! and the schema changes only through `argus migrate` (`crate::migrate`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};

use crate::error::{Error, Result};

/// How long a connection waits for a competing writer before reporting busy. Hooks run under a
/// 5-second harness timeout, so the core waits a little less and fails soft inside it.
pub const BUSY_TIMEOUT: Duration = Duration::from_millis(4_000);

pub struct Db {
    pub conn: Connection,
}

/// The canonical store path in force: `$ARGUS_DB`, else the configured `db`, else
/// `<state_dir>/argus.sqlite3` (`crate::config`).
pub fn default_path() -> PathBuf {
    crate::config::get().db.clone()
}

/// A store or directory that cannot be created: a path that already exists is the caller's
/// mistake (exit 2); anything else is the filesystem's answer (exit 74).
fn create_error(path: &Path, e: std::io::Error) -> Error {
    let text = format!("cannot create {}: {e}", path.display());
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        Error::Invalid(text)
    } else {
        Error::Io(e)
    }
}

impl Db {
    /// Open the canonical store ([`default_path`]).
    pub fn open_default() -> Result<Self> {
        Self::open(default_path())
    }

    /// Open an existing store read-write.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(Error::Unavailable(format!(
                "no Argus store at {} — create one with `argus migrate --init`, or restore a backup",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_URI,
        )?;
        let db = Self::configure(conn, true)?;
        // Never write into a store a newer binary has migrated: its structure is not ours to assume.
        let uv: i64 = db.conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if uv > crate::migrate::latest() {
            return Err(Error::Unavailable(format!(
                "the store at {} is at schema version {uv}, newer than this binary's {} — install the matching argus build",
                path.display(),
                crate::migrate::latest()
            )));
        }
        Ok(db)
    }

    /// Open an existing store read-only (queries, dashboards, diagnostics). Never takes a write lock.
    pub fn open_readonly<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            return Err(Error::Unavailable(format!(
                "no Argus store at {}",
                path.display()
            )));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY
                | OpenFlags::SQLITE_OPEN_NO_MUTEX
                | OpenFlags::SQLITE_OPEN_URI,
        )?;
        Self::configure(conn, false)
    }

    pub fn open_default_readonly() -> Result<Self> {
        Self::open_readonly(default_path())
    }

    /// Create a new, empty store at `path` and migrate it to the current schema. Refuses if any
    /// file already exists there. A missing directory is created mode 0700; an existing one is
    /// left as it is.
    pub fn create<P: AsRef<Path>>(path: P) -> Result<Self> {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
        let path = path.as_ref();
        if let Some(dir) = path
            .parent()
            .filter(|d| !d.as_os_str().is_empty() && !d.exists())
        {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| create_error(dir, e))?;
        }
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| create_error(path, e))?;
        let conn = Connection::open(path)?;
        let mut db = Self::configure(conn, true)?;
        crate::migrate::migrate(&mut db.conn, crate::now())?;
        Ok(db)
    }

    fn configure(conn: Connection, writable: bool) -> Result<Self> {
        // busy_timeout FIRST: setting WAL itself needs the write lock, and hook writers fire
        // constantly — without the timeout, open() races them and fails.
        conn.busy_timeout(BUSY_TIMEOUT)?;
        if writable {
            let mode: String = conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
            if !mode.eq_ignore_ascii_case("wal") {
                conn.execute_batch("PRAGMA journal_mode=WAL;")?;
            }
        }
        // Every writer of files/chunk/chunk_vec relies on the ON DELETE cascades.
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        Ok(Db { conn })
    }

    /// In-memory store at the current schema, for tests.
    pub fn open_memory() -> Result<Self> {
        let mut conn = Connection::open_in_memory()?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        crate::migrate::migrate(&mut conn, 0)?;
        Ok(Db { conn })
    }

    /// The store's schema version (0 empty, 1 pre-runner, else the highest ledger version).
    pub fn schema_version(&self) -> Result<i64> {
        crate::migrate::current_version(&self.conn)
    }

    /// Refuse a feature that needs schema `version` on an older store.
    pub fn require_version(&self, version: i64, feature: &str) -> Result<()> {
        let have = self.schema_version()?;
        if have < version {
            return Err(Error::Invalid(format!(
                "{feature} needs schema version {version}; the store is at version {have} — run `argus migrate`"
            )));
        }
        Ok(())
    }
}
