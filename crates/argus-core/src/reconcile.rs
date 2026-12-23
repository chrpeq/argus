//! The reconciler — keeps the `files` projection honest against disk.
//!
//! Disk is always the winner; this only ever writes the DB, never the filesystem.
//! Cheap pass: a size **or** mtime mismatch flags a candidate. Authoritative pass:
//! re-hash candidates (content equality is the truth — size+mtime has blind spots
//! like `touch -r` or equal-size edits). `full` re-hashes every row regardless.

use std::path::Path;
use std::time::UNIX_EPOCH;

use crate::db::Db;
use crate::error::{Error, Result};
use crate::index;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct Report {
    pub checked: usize,
    /// content changed → projection (incl. FTS body) re-indexed
    pub updated: usize,
    /// metadata drifted (e.g. touch) but content identical → size/mtime refreshed
    pub touched: usize,
    /// file no longer on disk → row dropped
    pub removed: usize,
    pub unchanged: usize,
    /// file present but unreadable at hash time (permissions, or vanished mid-run) → row kept
    /// as it is; the next run retries it, as the indexer does for its `io` skips
    pub unreadable: usize,
}

/// Reconcile every indexed row against disk. `full` forces a re-hash of all rows.
pub fn reconcile(db: &Db, full: bool) -> Result<Report> {
    index::align_fts(db)?;
    type FileState = (i64, String, Option<i64>, Option<i64>, Option<String>);
    let rows: Vec<FileState> = {
        let mut stmt = db
            .conn
            .prepare("SELECT id, path, size, mtime, hash FROM files")?;
        let v = stmt
            .query_map([], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        v
    };

    let mut rep = Report::default();
    for (id, path, size, mtime, hash) in rows {
        rep.checked += 1;
        let p = Path::new(&path);
        if index::excluded_audit_artifact(p) {
            index::remove_file(db, p)?;
            rep.removed += 1;
            continue;
        }
        let meta = match std::fs::metadata(p) {
            Ok(m) if m.is_file() => m,
            _ => {
                index::remove_file(db, p)?; // gone from disk → drop projection row
                rep.removed += 1;
                continue;
            }
        };
        let dsize = meta.len() as i64;
        let dmtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64);

        let is_candidate = full || Some(dsize) != size || dmtime != mtime;
        if !is_candidate {
            rep.unchanged += 1;
            continue;
        }

        // authoritative pass: hash decides
        let new_hash = match index::hash_path(p) {
            Ok(h) => h,
            Err(Error::Io(_)) => {
                rep.unreadable += 1;
                continue;
            }
            Err(e) => return Err(e),
        };
        if Some(&new_hash) != hash.as_ref() || stale_extractor(db, id)? {
            index::index_file(db, p)?; // content changed → full re-index (metadata + FTS)
            rep.updated += 1;
        } else if Some(dsize) != size || dmtime != mtime {
            // content identical, only size/mtime drifted (e.g. touch) → refresh metadata
            db.conn.execute(
                "UPDATE files SET size=?1, mtime=?2, indexed_at=?3 WHERE id=?4",
                rusqlite::params![dsize, dmtime, crate::now(), id],
            )?;
            rep.touched += 1;
        } else {
            // full re-hash confirmed identical content + metadata
            rep.unchanged += 1;
        }
    }
    Ok(rep)
}

fn stale_extractor(db: &Db, id: i64) -> Result<bool> {
    let v: Option<i64> = db.conn.query_row(
        "SELECT extractor_version FROM files WHERE id=?1",
        [id],
        |r| r.get(0),
    )?;
    Ok(v.is_none_or(|v| v < crate::extract::EXTRACTOR_VERSION))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// A scratch directory unique to this process and test, removed when dropped.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    impl std::ops::Deref for Scratch {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    fn scratch_dir(tag: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("argus-rec-test-{tag}-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        Scratch(d)
    }

    #[test]
    fn a_file_that_cannot_be_opened_is_counted_and_the_run_completes() {
        // a regular file swapped for a link: metadata follows it, the no-follow open refuses it,
        // which reproduces an open error for any user, root included
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("swapped");
        let swapped = dir.join("swapped.md");
        let other = dir.join("other.md");
        fs::write(&swapped, "first text").unwrap();
        fs::write(&other, "other text").unwrap();
        assert_eq!(index::index_path(&db, &dir).unwrap(), 2);
        fs::write(dir.join("elsewhere.txt"), "a different, longer body").unwrap();
        fs::remove_file(&swapped).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere.txt"), &swapped).unwrap();
        fs::write(&other, "other text, changed").unwrap();
        let rep = reconcile(&db, false).unwrap();
        assert_eq!(
            (rep.checked, rep.unreadable, rep.updated),
            (2, 1, 1),
            "{rep:?}"
        );
    }

    #[test]
    fn an_unreadable_file_is_counted_and_the_run_completes() {
        // root reads any file whatever its mode, so the case needs an ordinary user
        // SAFETY: geteuid takes no arguments, cannot fail and touches no memory.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: root reads a mode-000 file");
            return;
        }
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("unreadable");
        let locked = dir.join("locked.md");
        let other = dir.join("other.md");
        fs::write(&locked, "first text").unwrap();
        fs::write(&other, "other text").unwrap();
        assert_eq!(index::index_path(&db, &dir).unwrap(), 2);
        fs::write(&locked, "second text, longer").unwrap();
        fs::write(&other, "other text, changed").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let rep = reconcile(&db, false).unwrap();
        assert_eq!(
            (rep.checked, rep.unreadable, rep.updated),
            (2, 1, 1),
            "{rep:?}"
        );
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM files", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2,
            "the unreadable row stays for the next run"
        );
    }

    #[test]
    fn detects_change_delete_and_noop() {
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("basic");
        let keep = dir.join("keep.txt");
        let edit = dir.join("edit.txt");
        let gone = dir.join("gone.txt");
        fs::write(&keep, "stable content").unwrap();
        fs::write(&edit, "before content").unwrap();
        fs::write(&gone, "doomed").unwrap();
        assert_eq!(index::index_path(&db, &dir).unwrap(), 3);

        // mutate disk underneath the projection
        fs::write(&edit, "after content changed entirely").unwrap();
        fs::remove_file(&gone).unwrap();

        // a clean run (no disk change) finds nothing via full hash
        let rep = reconcile(&db, true).unwrap();
        assert_eq!(rep.removed, 1);
        assert_eq!(rep.updated, 1);
        assert_eq!(rep.checked, 3);

        // projection now reflects disk
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM files", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        // re-indexed content is searchable; gone file's text is dropped
        assert_eq!(
            crate::retrieval::search(&db, "entirely", 10).unwrap().len(),
            1
        );
        assert!(crate::retrieval::search(&db, "doomed", 10)
            .unwrap()
            .is_empty());

        // a second run with nothing changed is all-unchanged
        let rep2 = reconcile(&db, true).unwrap();
        assert_eq!(rep2.updated, 0);
        assert_eq!(rep2.removed, 0);
        assert_eq!(rep2.checked, 2);
    }

    #[test]
    fn drops_legacy_audit_artifact_even_while_file_exists() {
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("audit-policy");
        let audit = dir.join("ops/review/audit/run");
        fs::create_dir_all(&audit).unwrap();
        let artifact = audit.join("capture.json");
        fs::write(&artifact, "generated audit payload").unwrap();
        db.conn
            .execute(
                "INSERT INTO files(path, indexed_at) VALUES (?1, 1)",
                [artifact.to_string_lossy().as_ref()],
            )
            .unwrap();

        let rep = reconcile(&db, false).unwrap();
        assert_eq!(rep.removed, 1);
        assert!(artifact.exists());
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM files", [], |r| r.get::<_, i64>(0),)
                .unwrap(),
            0
        );
    }
}
