//! The file projection indexer: the only writer of `files`, `files_fts` and the chunk tables.
//!
//! Forward-only: indexing a file upserts its metadata into `files` (the rebuildable
//! projection — disk always wins) and, for text-like files, its content into the
//! `files_fts` FTS5 table. The live filesystem watcher (in the CLI adapter) calls
//! these functions on change events; the reconciler will re-hash to detect drift.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::OptionalExtension;

use crate::db::Db;
use crate::error::Result;
use crate::now;

// Which files are text, and how their text is read, is `crate::extract` (rules K5, K8, K10);
// which paths may be projected at all is `crate::corpus`.

/// Content hash (blake3 hex) of a file — the authoritative drift/dedup signal.
pub fn hash_path(path: &Path) -> Result<String> {
    let mut hasher = blake3::Hasher::new();
    let mut f = crate::extract::open_nofollow(path)?;
    std::io::copy(&mut f, &mut hasher)?;
    Ok(hasher.finalize().to_hex().to_string())
}

/// Generated evidence is retained on disk but excluded from the file projection; human-authored
/// Markdown in the same lanes remains searchable. This is any path a corpus rule refuses
/// (`crate::corpus::path_rule`), for example a non-Markdown file under a Markdown-only lane (K7).
pub fn excluded_audit_artifact(path: &Path) -> bool {
    crate::corpus::path_rule(path).is_some()
}

/// Meta key set once every `files_fts` row has `rowid = file_id`. From then on a file's text row
/// is found by primary key instead of scanning the unindexed `file_id` column of every body.
const FTS_ALIGNED: &str = "fts_rowid_aligned";

fn fts_aligned(db: &Db) -> Result<bool> {
    Ok(db
        .conn
        .query_row("SELECT value FROM meta WHERE key=?1", [FTS_ALIGNED], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
        .is_some_and(|v| v == "1"))
}

/// Make every FTS row's rowid equal its `file_id`, once (projection data only; no DDL).
/// Returns the rows moved. A duplicate text row for one file keeps the newest.
pub fn align_fts(db: &Db) -> Result<usize> {
    // Always checked, never trusted from the flag alone: an older binary (after a rollback) or any
    // other writer may have added misaligned rows since; the check is one scan of the text table.
    let misaligned: i64 = db.conn.query_row(
        "SELECT count(*) FROM files_fts WHERE rowid <> file_id",
        [],
        |r| r.get(0),
    )?;
    if misaligned == 0 && fts_aligned(db)? {
        return Ok(0);
    }
    // Every row of every file that has a misaligned row, newest (highest rowid) last, so the newest
    // text wins whether or not an aligned row already existed.
    let rows: Vec<(i64, i64, String, String)> = {
        let mut stmt = db.conn.prepare(
            "SELECT rowid, file_id, path, body FROM files_fts WHERE file_id IN \
             (SELECT file_id FROM files_fts WHERE rowid <> file_id) ORDER BY file_id, rowid",
        )?;
        let v = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        v
    };
    let tx = db.conn.unchecked_transaction()?;
    for (rowid, ..) in &rows {
        tx.execute("DELETE FROM files_fts WHERE rowid=?1", [rowid])?;
    }
    let mut moved = 0;
    for (_, file_id, path, body) in &rows {
        // INSERT OR REPLACE: a later duplicate for the same file wins, leaving one row per file
        tx.execute(
            "INSERT OR REPLACE INTO files_fts (rowid, file_id, path, body) VALUES (?1, ?1, ?2, ?3)",
            rusqlite::params![file_id, path, body],
        )?;
        moved += 1;
    }
    tx.execute(
        "INSERT INTO meta(key, value) VALUES (?1, '1') ON CONFLICT(key) DO UPDATE SET value = '1'",
        [FTS_ALIGNED],
    )?;
    tx.commit()?;
    Ok(moved)
}

fn fts_has(tx: &rusqlite::Connection, aligned: bool, id: i64) -> Result<bool> {
    let sql = if aligned {
        "SELECT count(*) FROM files_fts WHERE rowid=?1"
    } else {
        "SELECT count(*) FROM files_fts WHERE file_id=?1"
    };
    Ok(tx.query_row(sql, [id], |r| r.get::<_, i64>(0))? > 0)
}

fn fts_delete(tx: &rusqlite::Connection, aligned: bool, id: i64) -> Result<()> {
    if aligned {
        tx.execute("DELETE FROM files_fts WHERE rowid=?1", [id])?;
    } else {
        tx.execute("DELETE FROM files_fts WHERE file_id=?1", [id])?;
    }
    Ok(())
}

/// Index (insert or update) a single file's projection + text. Returns the file id,
/// or `None` if the path is not a regular file (gone, dir, symlink target missing).
pub fn index_file(db: &Db, path: &Path) -> Result<Option<i64>> {
    if crate::corpus::path_rule(path).is_some() {
        remove_file(db, path)?;
        return Ok(None);
    }
    // K4 on every path, not only in the walk: a link, or a path under a linked directory, could
    // carry the watcher or the reconciler outside the roots
    if !crate::corpus::resolves_to_itself(path) {
        remove_file(db, path)?;
        return Ok(None);
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(m) if m.is_file() => m,
        _ => return Ok(None),
    };
    if crate::corpus::size_rule(meta.len()).is_some() {
        remove_file(db, path)?;
        return Ok(None);
    }
    let aligned = fts_aligned(db)?;
    let size = meta.len() as i64;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    let hash = hash_path(path)?;
    let p = path.to_string_lossy().to_string();

    // Read prev state OUTSIDE the transaction: if the tx opened with a SELECT it
    // would take a read lock and the later INSERT's lock upgrade could abort with
    // SQLITE_BUSY (deadlock avoidance skips the busy handler) under concurrent hook
    // writers. Racing another indexer of the same path is harmless — same disk
    // content hashes identically.
    let prev: Option<(i64, Option<String>, Option<i64>)> = db
        .conn
        .query_row(
            "SELECT id, hash, extractor_version FROM files WHERE path=?1",
            [&p],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let tx = db.conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO files (path, hash, size, mtime, type, indexed_at) VALUES (?1,?2,?3,?4,?5,?6) \
         ON CONFLICT(path) DO UPDATE SET \
           hash=excluded.hash, size=excluded.size, mtime=excluded.mtime, \
           type=excluded.type, indexed_at=excluded.indexed_at",
        rusqlite::params![p, hash, size, mtime, ext, now()],
    )?;
    let id: i64 = tx.query_row("SELECT id FROM files WHERE path=?1", [&p], |r| r.get(0))?;

    let want_text = crate::extract::classify(path, size as u64).is_none();
    // Hash early-out: content unchanged, text projection consistent with the class, and the row
    // not stamped by an older extractor → metadata touch only. Keeps periodic full-corpus
    // re-scans cheap and preserves existing vectors. A row with no stamp, or an older one, is
    // always re-extracted; its vector survives only if the text is identical.
    let unchanged = match &prev {
        Some((pid, Some(ph), Some(ver)))
            if *ph == hash && *ver >= crate::extract::EXTRACTOR_VERSION =>
        {
            fts_has(&tx, aligned, *pid)? == want_text
        }
        _ => false,
    };
    if !unchanged {
        let old_body: Option<String> = if aligned {
            tx.query_row("SELECT body FROM files_fts WHERE rowid=?1", [id], |r| {
                r.get(0)
            })
            .optional()?
        } else {
            tx.query_row("SELECT body FROM files_fts WHERE file_id=?1", [id], |r| {
                r.get(0)
            })
            .optional()?
        };
        fts_delete(&tx, aligned, id)?;
        let ex = crate::extract::extract(path, size as u64);
        // Privacy before persistence: a secret written into a corpus file is not copied into the
        // search projection (the file itself is the secret standard's concern).
        let new_body: Option<String> = ex.text.as_deref().map(|t| crate::privacy::redact_text(t).0);
        if let Some(body) = &new_body {
            if aligned {
                tx.execute(
                    "INSERT INTO files_fts (rowid, file_id, path, body) VALUES (?1,?1,?2,?3)",
                    rusqlite::params![id, p, body],
                )?;
            } else {
                tx.execute(
                    "INSERT INTO files_fts (file_id, path, body) VALUES (?1,?2,?3)",
                    rusqlite::params![id, p, body],
                )?;
            }
        }
        tx.execute(
            "UPDATE files SET extractor=?2, extractor_version=?3, extract_status=?4, extract_error=?5 WHERE id=?1",
            rusqlite::params![
                id,
                crate::extract::EXTRACTOR,
                crate::extract::EXTRACTOR_VERSION,
                ex.status.as_str(),
                ex.status.detail()
            ],
        )?;
        // The vector embeds the stored text: it stays only when that text is byte-identical
        // (a restamp of an unchanged file), otherwise it is dropped for the next `embed` pass. A
        // rename or copy reuses another row's vector only when that row's stored text is identical
        // too, so a different extractor or redaction version can never attach a stale vector (K9).
        #[cfg(feature = "embed")]
        {
            if new_body.is_none() || new_body != old_body {
                tx.execute("DELETE FROM file_vec WHERE file_id=?1", [id])?;
            }
            // Invalidate ANN in this transaction, before the follow-up chunk
            // sync transaction removes/replaces any old chunk vectors.
            if new_body != old_body {
                crate::ann::bump_revision(&tx)?;
            }
            if let Some(body) = &new_body {
                tx.execute(
                    "INSERT OR IGNORE INTO file_vec (file_id, embedding) \
                     SELECT ?1, v.embedding FROM file_vec v JOIN files f ON f.id = v.file_id \
                     JOIN files_fts x ON x.rowid = f.id \
                     WHERE f.hash = ?2 AND f.id <> ?1 AND x.body = ?3 LIMIT 1",
                    rusqlite::params![id, hash, body],
                )?;
            }
        }
        #[cfg(not(feature = "embed"))]
        let _ = (&old_body, &new_body);
    }
    tx.commit()?;
    crate::chunk::sync_file(db, id)?;
    Ok(Some(id))
}

/// Drop a file from the projection (on a delete event).
pub fn remove_file(db: &Db, path: &Path) -> Result<bool> {
    let p = path.to_string_lossy().to_string();
    let id: Option<i64> = db
        .conn
        .query_row("SELECT id FROM files WHERE path=?1", [&p], |r| r.get(0))
        .optional()?;
    if let Some(id) = id {
        let aligned = fts_aligned(db)?;
        let tx = db.conn.unchecked_transaction()?;
        fts_delete(&tx, aligned, id)?;
        #[cfg(feature = "embed")]
        tx.execute("DELETE FROM file_vec WHERE file_id=?1", [id])?;
        tx.execute("DELETE FROM files WHERE id=?1", [id])?;
        #[cfg(feature = "embed")]
        crate::ann::bump_revision(&tx)?;
        tx.commit()?;
        return Ok(true);
    }
    Ok(false)
}

/// What a projection redaction pass did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct Redacted {
    pub checked: usize,
    pub rewritten: usize,
    pub rules_version: i64,
    /// False when the stored bodies were already checked under the current rules.
    pub ran: bool,
}

fn stored_rules_version(db: &Db) -> Result<i64> {
    Ok(db
        .conn
        .query_row(
            "SELECT value FROM meta WHERE key = 'redaction_version'",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|v| v.parse().ok())
        .unwrap_or(0))
}

/// Re-apply the current redaction rules to every stored file body, so text indexed before a rule
/// existed is cleaned too. Bodies are a rebuildable projection, so this rewrites only them (never an
/// event, never a file on disk); a rewritten file's vector is dropped and recomputed from the clean
/// text. Runs only when the rules version changed, unless `force`.
pub fn redact_projection(db: &Db, force: bool) -> Result<Redacted> {
    let version = crate::privacy::RULES_VERSION;
    if !force && stored_rules_version(db)? >= version {
        return Ok(Redacted {
            rules_version: version,
            ..Default::default()
        });
    }
    let mut out = Redacted {
        rules_version: version,
        ran: true,
        ..Default::default()
    };
    let rowids: Vec<i64> = {
        let mut stmt = db.conn.prepare("SELECT rowid FROM files_fts")?;
        let v = stmt
            .query_map([], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        v
    };
    for batch in rowids.chunks(200) {
        let mut changed: Vec<(i64, i64, String)> = Vec::new();
        for rowid in batch {
            let (file_id, body): (i64, String) = db.conn.query_row(
                "SELECT file_id, body FROM files_fts WHERE rowid = ?1",
                [rowid],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            out.checked += 1;
            let (clean, hits) = crate::privacy::redact_text(&body);
            // a rule may re-match its own marker (`--password=[REDACTED:flag]`); only a real change
            // is rewritten, so its vector is not dropped and re-embedded for nothing
            if hits > 0 && clean != body {
                changed.push((*rowid, file_id, clean));
            }
        }
        if changed.is_empty() {
            continue;
        }
        let tx = db.conn.unchecked_transaction()?;
        for (rowid, file_id, clean) in &changed {
            tx.execute(
                "UPDATE files_fts SET body = ?1 WHERE rowid = ?2",
                rusqlite::params![clean, rowid],
            )?;
            tx.execute("DELETE FROM chunk WHERE file_id = ?1", [file_id])?;
            #[cfg(feature = "embed")]
            tx.execute("DELETE FROM file_vec WHERE file_id = ?1", [file_id])?;
            #[cfg(not(feature = "embed"))]
            let _ = file_id;
        }
        #[cfg(feature = "embed")]
        crate::ann::bump_revision(&tx)?;
        tx.commit()?;
        out.rewritten += changed.len();
    }
    db.conn.execute(
        "INSERT INTO meta(key, value) VALUES ('redaction_version', ?1) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [version.to_string()],
    )?;
    Ok(out)
}

/// Drop already-indexed generated audit artifacts from the rebuildable file
/// projection. The original disk files and canonical `events` are untouched.
/// Safe to repeat: subsequent calls return zero.
pub fn prune_audit_artifacts(db: &Db) -> Result<usize> {
    Ok(prune(db, None)?.removed.values().sum())
}

fn delete_by_ids(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    column: &str,
    ids: &[i64],
) -> Result<usize> {
    if ids.is_empty() {
        return Ok(0);
    }
    let placeholders = vec!["?"; ids.len()].join(",");
    let sql = format!("DELETE FROM {table} WHERE {column} IN ({placeholders})");
    Ok(tx.execute(&sql, rusqlite::params_from_iter(ids.iter()))?)
}

/// Scan fast path: skip a file whose (size, mtime) matches its projection row —
/// no hash, no write. Content-equal-but-touched files fall through to the full
/// path (hash decides). A same-size + same-mtime edit is invisible here by design;
/// the reconciler's `--full` pass (which always hashes) is the authoritative net
/// for that case, which is why direct `index_file` never takes this shortcut.
fn unchanged_by_stat(db: &Db, path: &Path) -> Result<Option<i64>> {
    if excluded_audit_artifact(path) {
        return Ok(None);
    }
    let meta = match fs::metadata(path) {
        Ok(m) if m.is_file() => m,
        _ => return Ok(None),
    };
    let size = meta.len() as i64;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    let p = path.to_string_lossy().to_string();
    let row: Option<(i64, Option<i64>, Option<i64>)> = db
        .conn
        .query_row(
            "SELECT id, size, mtime FROM files WHERE path=?1 AND hash IS NOT NULL AND extractor_version >= ?2",
            rusqlite::params![&p, crate::extract::EXTRACTOR_VERSION],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    Ok(match row {
        Some((id, Some(psize), pmtime)) if psize == size && pmtime == mtime => Some(id),
        _ => None,
    })
}

/// What one indexing run did (corpus contract K11, K12). `skipped` counts refusals by rule:
/// `K2`, `K3` (skipped directory name or depth), `K4` (symbolic link), `K6`, `K7`, `K14`, and the
/// per-file outcomes `gone`, `busy` and `io`. `partial` names the bound that ended the run early.
#[derive(Debug, Default, Clone, serde::Serialize, PartialEq, Eq)]
pub struct IndexReport {
    pub roots: usize,
    pub refused_roots: Vec<(String, String)>,
    pub entries: usize,
    /// Admitted files present in the projection after the run (stat-unchanged or indexed).
    pub indexed: usize,
    /// Files actually (re)read this run.
    pub reindexed: usize,
    pub skipped: std::collections::BTreeMap<String, usize>,
    pub partial: Option<String>,
}

impl IndexReport {
    fn skip(&mut self, rule: &str) {
        *self.skipped.entry(rule.to_string()).or_default() += 1;
    }
}

/// Index every declared root under the corpus contract: refused roots are reported, the walk
/// never follows a link or passes `MAX_DEPTH`, and it stops as `partial` at the K12 bounds.
/// Each file is its own short transaction, so hook captures interleave instead of waiting.
pub fn index_roots(db: &Db, roots: &[PathBuf]) -> Result<IndexReport> {
    use crate::corpus;
    align_fts(db)?;
    let mut rep = IndexReport {
        roots: roots.len(),
        ..Default::default()
    };
    'roots: for root in roots {
        let root = match corpus::check_root(root) {
            Ok(r) => r,
            Err(rule) => {
                rep.refused_roots
                    .push((root.to_string_lossy().into_owned(), rule.to_string()));
                continue;
            }
        };
        let mut files: Vec<PathBuf> = Vec::new();
        let root_dev = {
            use std::os::unix::fs::MetadataExt;
            fs::metadata(&root).map(|m| m.dev()).ok()
        };
        if root.is_file() {
            files.push(root.clone());
        } else {
            let mut stack = vec![(root.clone(), 0usize)];
            while let Some((dir, depth)) = stack.pop() {
                let Ok(rd) = fs::read_dir(&dir) else {
                    rep.skip("walk-io");
                    continue;
                };
                for entry in rd.flatten() {
                    rep.entries += 1;
                    if rep.entries > corpus::MAX_ENTRIES {
                        rep.partial = Some("K12:entries".into());
                        break;
                    }
                    let Ok(ft) = entry.file_type() else {
                        rep.skip("walk-io");
                        continue;
                    };
                    let path = entry.path();
                    if ft.is_symlink() {
                        rep.skip("K4");
                    } else if ft.is_dir() {
                        let name = entry.file_name();
                        let other_device = {
                            use std::os::unix::fs::MetadataExt;
                            root_dev.is_some()
                                && fs::symlink_metadata(&path)
                                    .map(|m| Some(m.dev()) != root_dev)
                                    .unwrap_or(false)
                        };
                        if corpus::skipped_dir(&name.to_string_lossy()) {
                            rep.skip("K3");
                        } else if depth + 1 > corpus::MAX_DEPTH {
                            rep.skip("K3-depth");
                        } else if other_device {
                            // a mount inside a root is never walked
                            rep.skip("K2-mount");
                        } else if corpus::path_rule(&path) == Some("K2") {
                            rep.skip("K2");
                        } else {
                            stack.push((path, depth + 1));
                        }
                    } else if ft.is_file() {
                        match corpus::path_rule(&path) {
                            Some(rule) => rep.skip(rule),
                            None => files.push(path),
                        }
                    }
                }
                if rep.partial.is_some() {
                    break;
                }
            }
        }
        files.sort(); // deterministic order (K13)
        let mut seen: HashSet<String> = HashSet::new();
        for f in &files {
            seen.insert(f.to_string_lossy().into_owned());
            if rep.indexed >= corpus::MAX_FILES {
                rep.partial = Some("K12:files".into());
                break 'roots;
            }
            if let Ok(m) = fs::metadata(f) {
                if let Some(rule) = corpus::size_rule(m.len()) {
                    rep.skip(rule);
                    remove_file(db, f)?;
                    continue;
                }
            }
            if unchanged_by_stat(db, f)?.is_some() {
                rep.indexed += 1;
                continue;
            }
            match index_file(db, f) {
                Ok(Some(_)) => {
                    rep.indexed += 1;
                    rep.reindexed += 1;
                }
                Ok(None) => {
                    seen.remove(&f.to_string_lossy().into_owned());
                    rep.skip("gone");
                }
                Err(e) if e.is_transient() => rep.skip("busy"),
                Err(crate::error::Error::Io(_)) => rep.skip("io"),
                Err(e) => return Err(e),
            }
        }
        if rep.partial.is_some() {
            break;
        }
        // A complete walk of a directory root knows every admitted file under it: any other row
        // under the root is a deleted, moved or now-refused file, and leaves the projection now
        // rather than at the daily prune.
        if root.is_dir() {
            let prefix = format!("{}/", root.to_string_lossy());
            let upper = format!("{}0", root.to_string_lossy());
            let stale: Vec<(i64, String)> = {
                let mut st = db
                    .conn
                    .prepare("SELECT id, path FROM files WHERE path >= ?1 AND path < ?2")?;
                let v = st
                    .query_map(rusqlite::params![prefix, upper], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                v
            };
            let ids: Vec<i64> = stale
                .into_iter()
                .filter(|(_, p)| !seen.contains(p))
                .map(|(id, _)| id)
                .collect();
            if !ids.is_empty() {
                *rep.skipped.entry("stale-removed".into()).or_default() += ids.len();
                delete_rows(db, &ids, true)?;
            }
        }
    }
    Ok(rep)
}

/// Recursively index one directory (or a single file); returns the files now in the projection.
pub fn index_path(db: &Db, root: &Path) -> Result<usize> {
    Ok(index_roots(db, &[root.to_path_buf()])?.indexed)
}

/// What a prune removed, by contract rule (K11).
#[derive(Debug, Default, Clone, serde::Serialize, PartialEq, Eq)]
pub struct PruneReport {
    pub removed: std::collections::BTreeMap<String, usize>,
    /// Credential-type rows whose stored text and vector were dropped (K8); the row stays.
    pub text_dropped_k8: usize,
}

/// Remove every projection row a contract rule now refuses: a path rule (K2, K7, K14), the size
/// rule (K6), or, when `roots` is given, a path under none of the declared roots (K1). Rows of
/// credential-carrier types keep their metadata but lose any stored text and vector (K8).
/// Disk is never touched, and the ledger is never touched.
pub fn prune(db: &Db, roots: Option<&[PathBuf]>) -> Result<PruneReport> {
    align_fts(db)?;
    let rows: Vec<(i64, String, Option<i64>)> = {
        let mut stmt = db.conn.prepare("SELECT id, path, size FROM files")?;
        let v = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        v
    };
    let mut rep = PruneReport::default();
    let mut drop_ids = Vec::new();
    let mut k8_ids = Vec::new();
    for (id, path, size) in rows {
        let p = Path::new(&path);
        let rule = crate::corpus::path_rule(p)
            .or_else(|| crate::corpus::size_rule(size.unwrap_or(0).max(0) as u64))
            .or_else(|| {
                roots
                    .filter(|rs| !rs.iter().any(|r| p.starts_with(r)))
                    .map(|_| "K1")
            })
            .or_else(|| match fs::symlink_metadata(p) {
                Err(_) => Some("gone"),
                Ok(m) if !m.is_file() => Some("K4"),
                Ok(_) if !crate::corpus::resolves_to_itself(p) => Some("K4"),
                Ok(_) => None,
            });
        if let Some(rule) = rule {
            *rep.removed.entry(rule.to_string()).or_default() += 1;
            drop_ids.push(id);
        } else if crate::extract::credential_type(p) {
            k8_ids.push(id);
        }
    }
    delete_rows(db, &drop_ids, true)?;
    rep.text_dropped_k8 = delete_rows(db, &k8_ids, false)?;
    if !k8_ids.is_empty() {
        let tx = db.conn.unchecked_transaction()?;
        for id in &k8_ids {
            tx.execute(
                "UPDATE files SET extractor=?2, extractor_version=?3, extract_status='metadata', extract_error='credential-type' WHERE id=?1",
                rusqlite::params![id, crate::extract::EXTRACTOR, crate::extract::EXTRACTOR_VERSION],
            )?;
        }
        tx.commit()?;
    }
    Ok(rep)
}

/// Delete the text and vector of the given file ids, and, when `rows`, the `files` rows too.
/// Returns the number of ids that had a text row. One FTS scan, then deletes by rowid.
fn delete_rows(db: &Db, ids: &[i64], rows: bool) -> Result<usize> {
    if ids.is_empty() {
        return Ok(0);
    }
    let set: HashSet<i64> = ids.iter().copied().collect();
    let mut fts_rows: HashMap<i64, Vec<i64>> = HashMap::new();
    {
        let mut stmt = db.conn.prepare("SELECT rowid, file_id FROM files_fts")?;
        let it = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)))?;
        for row in it {
            let (rowid, file_id) = row?;
            if set.contains(&file_id) {
                fts_rows.entry(file_id).or_default().push(rowid);
            }
        }
    }
    let had_text = fts_rows.len();
    for chunk in ids.chunks(400) {
        let rowids: Vec<i64> = chunk
            .iter()
            .flat_map(|id| fts_rows.remove(id).unwrap_or_default())
            .collect();
        let tx = db.conn.unchecked_transaction()?;
        for c in rowids.chunks(400) {
            delete_by_ids(&tx, "files_fts", "rowid", c)?;
        }
        #[cfg(feature = "embed")]
        delete_by_ids(&tx, "file_vec", "file_id", chunk)?;
        if !rows {
            delete_by_ids(&tx, "chunk", "file_id", chunk)?;
        }
        if rows {
            delete_by_ids(&tx, "files", "id", chunk)?;
        }
        #[cfg(feature = "embed")]
        crate::ann::bump_revision(&tx)?;
        tx.commit()?;
    }
    Ok(had_text)
}

/// Rebuild the whole file projection from the declared roots (K13): every `files`, text, vector
/// and chunk row is dropped, then the roots are indexed afresh. The ledger is never touched.
/// Vectors are recomputed by the next `embed` pass.
pub fn rebuild(db: &Db, roots: &[PathBuf]) -> Result<IndexReport> {
    let tx = db.conn.unchecked_transaction()?;
    tx.execute("DELETE FROM files_fts", [])?;
    #[cfg(feature = "embed")]
    tx.execute("DELETE FROM file_vec", [])?;
    tx.execute("DELETE FROM files", [])?;
    #[cfg(feature = "embed")]
    crate::ann::bump_revision(&tx)?;
    tx.execute(
        "INSERT INTO meta(key, value) VALUES (?1, '1') ON CONFLICT(key) DO UPDATE SET value = '1'",
        [FTS_ALIGNED],
    )?;
    tx.commit()?;
    index_roots(db, roots)
}

/// Hash-duplicate groups: (hash, paths) where the same content lives at 2+ paths.
pub fn duplicates(db: &Db) -> Result<Vec<(String, Vec<String>)>> {
    let mut stmt = db.conn.prepare(
        "SELECT hash, group_concat(path, char(10)) FROM files \
         WHERE hash IS NOT NULL GROUP BY hash HAVING count(*) > 1 ORDER BY count(*) DESC",
    )?;
    let rows = stmt
        .query_map([], |r| {
            let hash: String = r.get(0)?;
            let paths: String = r.get(1)?;
            Ok((hash, paths.split('\n').map(|s| s.to_string()).collect()))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    // Every credential-shaped string in these tests is a FAKE fixture (FIXTURE/FAKE/FIX markers),
    // never a real secret: the redaction rules need realistic shapes to prove themselves.
    use super::*;
    use crate::retrieval;

    /// A scratch directory unique to this process and test, removed when dropped, pass or fail.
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

    impl AsRef<Path> for Scratch {
        fn as_ref(&self) -> &Path {
            &self.0
        }
    }

    fn scratch_dir(tag: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("argus-idx-test-{tag}-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        Scratch(d)
    }

    #[test]
    fn indexes_metadata_and_text() {
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("text");
        let file = dir.join("spec.md");
        fs::write(&file, "argus trusted core ledger and retrieval").unwrap();

        let id = index_file(&db, &file).unwrap().unwrap();
        let (path, hash, size): (String, String, i64) = db
            .conn
            .query_row(
                "SELECT path, hash, size FROM files WHERE id=?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap();
        assert_eq!(path, file.to_string_lossy());
        assert_eq!(hash.len(), 64); // blake3 hex
        assert!(size > 0);

        // text is searchable via FTS5
        let hits = retrieval::search(&db, "ledger", 10).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, file.to_string_lossy());
    }

    fn tree(tag: &str) -> Scratch {
        let d = scratch_dir(tag);
        fs::create_dir_all(d.join("p/ops/review/run")).unwrap();
        fs::create_dir_all(d.join("p/ops/info")).unwrap();
        fs::create_dir_all(d.join("p/ops/arc")).unwrap();
        fs::write(d.join("p/ops/info/a.md"), "alpha contract words").unwrap();
        fs::write(d.join("p/ops/info/b.txt"), "beta text").unwrap();
        fs::write(d.join("p/ops/review/r.md"), "review summary words").unwrap();
        fs::write(d.join("p/ops/review/run/out.json"), "{\"generated\":1}").unwrap();
        fs::write(d.join("p/ops/arc/old.md"), "archived").unwrap();
        std::os::unix::fs::symlink(d.join("p/ops/info/a.md"), d.join("p/ops/info/link.md"))
            .unwrap();
        let big = fs::File::create(d.join("p/ops/info/huge.bin")).unwrap();
        big.set_len(crate::corpus::MAX_PROJECT_BYTES + 1).unwrap(); // sparse: no real 64 MiB write
        d
    }

    #[test]
    fn index_roots_reports_each_contract_rule() {
        // corpus rules K3, K4, K6, K7, K11
        let db = Db::open_memory().unwrap();
        let d = tree("rules");
        let rep = index_roots(&db, &[d.join("p/ops"), d.join("absent")]).unwrap();
        assert_eq!(
            rep.indexed, 3,
            "a.md, b.txt and the Markdown review: {rep:?}"
        );
        assert_eq!(rep.skipped.get("K7"), Some(&1), "generated review evidence");
        assert_eq!(rep.skipped.get("K4"), Some(&1), "the link is not followed");
        assert_eq!(rep.skipped.get("K3"), Some(&1), "the arc/ lane");
        assert_eq!(rep.skipped.get("K6"), Some(&1), "the file over 64 MiB");
        assert_eq!(
            rep.refused_roots,
            vec![(
                d.join("absent").to_string_lossy().into_owned(),
                "missing".to_string()
            )]
        );
        assert!(rep.partial.is_none());
        let again = index_roots(&db, &[d.join("p/ops")]).unwrap();
        assert_eq!(
            (again.indexed, again.reindexed),
            (3, 0),
            "an unchanged tree reads nothing"
        );
    }

    #[test]
    fn prune_removes_rows_a_rule_now_refuses_and_drops_credential_text() {
        // corpus rules K1, K7, K8, K11
        let db = Db::open_memory().unwrap();
        let d = tree("prune");
        let other = d.join("elsewhere.md");
        fs::write(&other, "outside the roots").unwrap();
        index_file(&db, &other).unwrap().unwrap();
        // rows written before the rules existed: a review JSON and a credential file with text
        let legacy = d.join("p/ops/review/run/out.json");
        db.conn.execute("INSERT INTO files (path, hash, size, mtime, type, indexed_at) VALUES (?1, 'h', 1, 1, 'json', 1)", [legacy.to_string_lossy()]).unwrap();
        let env = d.join("p/ops/info/app.env");
        fs::write(&env, "TOKEN=FIXprunevalue").unwrap();
        db.conn.execute("INSERT INTO files (path, hash, size, mtime, type, indexed_at) VALUES (?1, 'e', 1, 1, 'env', 1)", [env.to_string_lossy()]).unwrap();
        let env_id: i64 = db
            .conn
            .query_row(
                "SELECT id FROM files WHERE path=?1",
                [env.to_string_lossy()],
                |r| r.get(0),
            )
            .unwrap();
        db.conn.execute("INSERT INTO files_fts (file_id, path, body) VALUES (?1, ?2, 'TOKEN=FIXprunevalue')", rusqlite::params![env_id, env.to_string_lossy()]).unwrap();
        // prune before any walk, so the K8 path is the prune's own (a walk would re-read the
        // changed file and drop its text itself)
        let rep = prune(&db, Some(&[d.join("p/ops")])).unwrap();
        assert_eq!(rep.removed.get("K1"), Some(&1), "{rep:?}");
        assert_eq!(rep.removed.get("K7"), Some(&1), "{rep:?}");
        assert_eq!(rep.text_dropped_k8, 1);
        let body: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM files_fts WHERE body LIKE '%FIXprune%'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(body, 0, "credential text gone from search");
        let status: String = db
            .conn
            .query_row(
                "SELECT extract_status FROM files WHERE id=?1",
                [env_id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(status, "metadata");
    }

    #[test]
    fn rebuild_is_deterministic() {
        // corpus rules K13
        let db = Db::open_memory().unwrap();
        let d = tree("rebuild");
        let snapshot = |db: &Db| -> Vec<(String, String, i64, String, String)> {
            let mut st = db.conn.prepare(
                "SELECT f.path, f.hash, f.size, coalesce(f.extract_status,''), coalesce(x.body,'') FROM files f \
                 LEFT JOIN files_fts x ON x.rowid = f.id ORDER BY f.path").unwrap();
            let v = st
                .query_map([], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap();
            v
        };
        rebuild(&db, &[d.join("p/ops")]).unwrap();
        let first = snapshot(&db);
        rebuild(&db, &[d.join("p/ops")]).unwrap();
        assert_eq!(
            snapshot(&db),
            first,
            "the same disk gives the same projection"
        );
        assert_eq!(first.len(), 3);
        assert!(
            first.iter().all(|r| !r.4.is_empty()),
            "every text row is aligned to its file id"
        );
    }

    #[test]
    fn legacy_fts_rows_are_aligned_once_and_stay_searchable() {
        let db = Db::open_memory().unwrap();
        db.conn.execute("INSERT INTO files (id, path, hash, size, mtime, type, indexed_at) VALUES (7, '/x/a.md', 'h', 1, 1, 'md', 1)", []).unwrap();
        db.conn.execute("INSERT INTO files (id, path, hash, size, mtime, type, indexed_at) VALUES (9, '/x/b.md', 'g', 1, 1, 'md', 1)", []).unwrap();
        db.conn.execute("INSERT INTO files_fts (rowid, file_id, path, body) VALUES (1, 9, '/x/b.md', 'gamma words')", []).unwrap();
        db.conn.execute("INSERT INTO files_fts (rowid, file_id, path, body) VALUES (2, 7, '/x/a.md', 'alpha words')", []).unwrap();
        assert_eq!(align_fts(&db).unwrap(), 2);
        assert_eq!(align_fts(&db).unwrap(), 0, "runs once");
        let mismatched: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM files_fts WHERE rowid <> file_id",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(mismatched, 0);
        assert_eq!(
            retrieval::search(&db, "alpha", 5).unwrap()[0].path,
            "/x/a.md"
        );
    }

    #[cfg(feature = "embed")]
    #[test]
    fn a_renamed_file_keeps_its_vector() {
        // corpus rules K9
        let db = Db::open_memory().unwrap();
        let d = scratch_dir("rename");
        let a = d.join("old.md");
        fs::write(&a, "renamed content words").unwrap();
        let id = index_file(&db, &a).unwrap().unwrap();
        db.conn
            .execute(
                "INSERT INTO file_vec (file_id, embedding) VALUES (?1, x'00010203')",
                [id],
            )
            .unwrap();
        let b = d.join("new.md");
        fs::rename(&a, &b).unwrap();
        let nid = index_file(&db, &b).unwrap().unwrap();
        let v: Vec<u8> = db
            .conn
            .query_row(
                "SELECT embedding FROM file_vec WHERE file_id=?1",
                [nid],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            v,
            vec![0, 1, 2, 3],
            "same bytes, same extractor: the vector is reused"
        );
    }

    #[test]
    fn a_link_never_admits_outside_text_on_any_path() {
        // an indexed file replaced by a link to a file outside the root
        let db = Db::open_memory().unwrap();
        let d = scratch_dir("gd1");
        fs::create_dir_all(d.join("root")).unwrap();
        let inside = d.join("root/note.md");
        fs::write(&inside, "inside words").unwrap();
        let outside = d.join("secret-outside.md");
        fs::write(&outside, "outsideonlyword").unwrap();
        index_roots(&db, &[d.join("root")]).unwrap();
        fs::remove_file(&inside).unwrap();
        std::os::unix::fs::symlink(&outside, &inside).unwrap();
        // the watcher path, reconcile and prune all refuse it
        assert_eq!(index_file(&db, &inside).unwrap(), None);
        crate::reconcile::reconcile(&db, true).unwrap();
        prune(&db, Some(&[d.join("root")])).unwrap();
        assert!(retrieval::search(&db, "outsideonlyword", 5)
            .unwrap()
            .is_empty());
        let n: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM files WHERE path=?1",
                [inside.to_string_lossy()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
        // a path under a linked directory is refused too
        std::os::unix::fs::symlink(d.join("root"), d.join("alias")).unwrap();
        fs::write(d.join("root/real.md"), "real").unwrap();
        assert_eq!(index_file(&db, &d.join("alias/real.md")).unwrap(), None);
    }

    #[test]
    fn an_older_extractor_stamp_is_re_extracted_by_every_path_and_keeps_an_unchanged_vector() {
        let db = Db::open_memory().unwrap();
        let d = scratch_dir("gd2");
        let f = d.join("a.md");
        fs::write(&f, "stable words").unwrap();
        let id = index_file(&db, &f).unwrap().unwrap();
        #[cfg(feature = "embed")]
        db.conn
            .execute(
                "INSERT INTO file_vec (file_id, embedding) VALUES (?1, x'0a0b')",
                [id],
            )
            .unwrap();
        // simulate a row from before the current extractor
        db.conn
            .execute(
                "UPDATE files SET extractor_version = NULL WHERE id=?1",
                [id],
            )
            .unwrap();
        let rep = index_roots(&db, std::slice::from_ref(&d.0)).unwrap();
        assert_eq!(
            rep.reindexed, 1,
            "an unstamped row is never skipped by the stat fast path: {rep:?}"
        );
        let v: Option<i64> = db
            .conn
            .query_row(
                "SELECT extractor_version FROM files WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(v, Some(crate::extract::EXTRACTOR_VERSION));
        #[cfg(feature = "embed")]
        {
            let n: i64 = db
                .conn
                .query_row(
                    "SELECT count(*) FROM file_vec WHERE file_id=?1",
                    [id],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "identical text keeps its vector");
        }
        // reconcile restamps too, even when the hash is unchanged
        db.conn
            .execute("UPDATE files SET extractor_version = 0 WHERE id=?1", [id])
            .unwrap();
        crate::reconcile::reconcile(&db, true).unwrap();
        let v: Option<i64> = db
            .conn
            .query_row(
                "SELECT extractor_version FROM files WHERE id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(v, Some(crate::extract::EXTRACTOR_VERSION));
    }

    #[test]
    fn a_misaligned_row_written_after_alignment_is_repaired_on_the_next_run() {
        // e.g. an older binary wrote while the flag said aligned
        let db = Db::open_memory().unwrap();
        let d = scratch_dir("gd5");
        let f = d.join("a.md");
        fs::write(&f, "first text").unwrap();
        index_roots(&db, std::slice::from_ref(&d.0)).unwrap();
        let id = db
            .conn
            .query_row(
                "SELECT id FROM files WHERE path=?1",
                [f.to_string_lossy()],
                |r| r.get::<_, i64>(0),
            )
            .unwrap();
        // an old writer replaces the text without rowid = file_id
        db.conn
            .execute("DELETE FROM files_fts WHERE rowid=?1", [id])
            .unwrap();
        db.conn.execute("INSERT INTO files_fts (rowid, file_id, path, body) VALUES (?1 + 1000, ?1, ?2, 'old writer text')", rusqlite::params![id, f.to_string_lossy()]).unwrap();
        assert_eq!(align_fts(&db).unwrap(), 1);
        fs::write(&f, "second text changed").unwrap();
        index_roots(&db, std::slice::from_ref(&d.0)).unwrap();
        assert!(
            retrieval::search(&db, "writer", 5).unwrap().is_empty(),
            "stale text gone"
        );
        assert_eq!(retrieval::search(&db, "changed", 5).unwrap().len(), 1);
    }

    #[test]
    fn a_file_vanishing_before_its_read_is_gone_not_an_error() {
        let db = Db::open_memory().unwrap();
        let d = scratch_dir("gd8");
        assert_eq!(index_file(&db, &d.join("never-was.md")).unwrap(), None);
    }

    #[test]
    fn extraction_provenance_is_recorded_and_credential_types_get_no_text() {
        // corpus rules K8, K10
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("prov");
        let md = dir.join("note.md");
        fs::write(&md, "provenance words").unwrap();
        let env = dir.join("app.env");
        fs::write(&env, "API_TOKEN=FIXenvvalue123").unwrap();
        let png = dir.join("shot.png");
        fs::write(&png, b"\x89PNG\r\n").unwrap();
        let row = |p: &Path| -> (String, i64, String, Option<String>, i64) {
            let id = index_file(&db, p).unwrap().unwrap();
            db.conn
                .query_row(
                    "SELECT extractor, extractor_version, extract_status, extract_error, \
                     (SELECT count(*) FROM files_fts WHERE file_id=files.id) FROM files WHERE id=?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
                )
                .unwrap()
        };
        assert_eq!(
            row(&md),
            (
                "text".into(),
                crate::extract::EXTRACTOR_VERSION,
                "text".into(),
                None,
                1
            )
        );
        assert_eq!(
            row(&env),
            (
                "text".into(),
                crate::extract::EXTRACTOR_VERSION,
                "metadata".into(),
                Some("credential-type".into()),
                0
            )
        );
        assert_eq!(
            row(&png),
            (
                "text".into(),
                crate::extract::EXTRACTOR_VERSION,
                "metadata".into(),
                Some("not-text".into()),
                0
            )
        );
        // a re-index of unchanged content keeps the stamp and touches nothing else
        assert_eq!(row(&md).4, 1);
    }

    #[test]
    fn reindex_updates_in_place_and_remove_drops_fts() {
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("update");
        let file = dir.join("note.txt");
        fs::write(&file, "first content alpha").unwrap();
        let id1 = index_file(&db, &file).unwrap().unwrap();

        fs::write(&file, "second content beta").unwrap();
        let id2 = index_file(&db, &file).unwrap().unwrap();
        assert_eq!(id1, id2); // upsert, not duplicate row
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM files", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            1
        );
        assert!(retrieval::search(&db, "alpha", 10).unwrap().is_empty()); // old body gone
        assert_eq!(retrieval::search(&db, "beta", 10).unwrap().len(), 1);

        assert!(remove_file(&db, &file).unwrap());
        assert!(retrieval::search(&db, "beta", 10).unwrap().is_empty());
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM files", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn unchanged_reindex_keeps_fts_and_updates_metadata_only() {
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("unchanged");
        let file = dir.join("doc.md");
        fs::write(&file, "stable content gamma").unwrap();
        let id = index_file(&db, &file).unwrap().unwrap();

        // re-index with identical content: same row, FTS still searchable
        let id2 = index_file(&db, &file).unwrap().unwrap();
        assert_eq!(id, id2);
        assert_eq!(retrieval::search(&db, "gamma", 10).unwrap().len(), 1);
        assert_eq!(
            db.conn
                .query_row(
                    "SELECT count(*) FROM files_fts WHERE file_id=?1",
                    [id],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
    }

    #[cfg(feature = "embed")]
    #[test]
    fn vector_kept_when_unchanged_dropped_on_change() {
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("vec-staleness");
        let file = dir.join("doc.md");
        fs::write(&file, "original body").unwrap();
        let id = index_file(&db, &file).unwrap().unwrap();
        db.conn
            .execute(
                "INSERT INTO file_vec(file_id, embedding) VALUES (?1, x'00000000')",
                [id],
            )
            .unwrap();

        // unchanged content → vector preserved
        index_file(&db, &file).unwrap().unwrap();
        let n: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM file_vec WHERE file_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 1);

        // changed content → stale vector invalidated
        fs::write(&file, "edited body").unwrap();
        index_file(&db, &file).unwrap().unwrap();
        let n: i64 = db
            .conn
            .query_row(
                "SELECT count(*) FROM file_vec WHERE file_id=?1",
                [id],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn scan_stat_fast_path_skips_unchanged_and_catches_edits() {
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("statfast");
        let file = dir.join("doc.md");
        fs::write(&file, "delta content one").unwrap();
        assert_eq!(index_path(&db, &dir).unwrap(), 1);
        let first: i64 = db
            .conn
            .query_row(
                "SELECT indexed_at FROM files WHERE path=?1",
                [file.to_string_lossy()],
                |r| r.get(0),
            )
            .unwrap();

        // unchanged stat → skipped entirely (indexed_at untouched), still counted
        assert_eq!(index_path(&db, &dir).unwrap(), 1);
        let second: i64 = db
            .conn
            .query_row(
                "SELECT indexed_at FROM files WHERE path=?1",
                [file.to_string_lossy()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(first, second);

        // size change falls through to the full path → FTS refreshed
        fs::write(&file, "delta content two, now longer").unwrap();
        assert_eq!(index_path(&db, &dir).unwrap(), 1);
        assert_eq!(retrieval::search(&db, "longer", 10).unwrap().len(), 1);
        assert!(retrieval::search(&db, "one", 10).unwrap().is_empty());
    }

    #[test]
    fn scan_skips_arc_and_tmp_lanes() {
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("skiplanes");
        fs::write(dir.join("keep.md"), "kept").unwrap();
        for skip in ["arc", "tmp", "__pycache__"] {
            fs::create_dir_all(dir.join(skip)).unwrap();
            fs::write(dir.join(skip).join("ignored.md"), "ignored").unwrap();
        }
        assert_eq!(index_path(&db, &dir).unwrap(), 1);
    }

    #[test]
    fn index_path_walks_and_detects_duplicates() {
        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("walk");
        fs::write(dir.join("a.txt"), "same bytes").unwrap();
        fs::write(dir.join("b.txt"), "same bytes").unwrap();
        fs::create_dir_all(dir.join("node_modules")).unwrap();
        fs::write(dir.join("node_modules/should_skip.txt"), "ignored").unwrap();

        let n = index_path(&db, &dir).unwrap();
        assert_eq!(n, 2); // node_modules skipped

        let dupes = duplicates(&db).unwrap();
        assert_eq!(dupes.len(), 1);
        assert_eq!(dupes[0].1.len(), 2);
    }

    #[test]
    fn audit_artifact_filter_matches_components_and_mixed_case_extensions() {
        assert!(excluded_audit_artifact(Path::new(
            "/x/ops/review/audit/run/capture.JSON"
        )));
        assert!(excluded_audit_artifact(Path::new(
            "/x/ops/review/audit/run/log"
        )));
        assert!(!excluded_audit_artifact(Path::new(
            "/x/ops/review/audit/run/notes.MD"
        )));
        // the rule covers the whole lane, not only an `audit/` directory inside it
        assert!(excluded_audit_artifact(Path::new(
            "/x/ops/review/auditor/run/log.json"
        )));
        assert!(excluded_audit_artifact(Path::new(
            "/x/ops/review/Audit/run/log.json"
        )));
        assert!(!excluded_audit_artifact(Path::new(
            "/x/ops/review/summary.md"
        )));
        assert!(
            !excluded_audit_artifact(Path::new("/x/ops/info/data.json")),
            "outside the review lane"
        );
    }

    #[test]
    fn audit_prune_preserves_markdown_disk_and_events_and_is_idempotent() {
        use crate::{ledger, Confidence, EventInput};

        let db = Db::open_memory().unwrap();
        let dir = scratch_dir("audit-prune");
        let audit = dir.join("ops/review/audit/run");
        fs::create_dir_all(&audit).unwrap();
        let artifact = audit.join("capture.JSON");
        let notes = audit.join("notes.MD");
        fs::write(&artifact, "generated artifact uniqueauditword").unwrap();
        fs::write(&notes, "human review keepword").unwrap();
        let ev_id = ledger::append(
            &db,
            &EventInput {
                ts: 1,
                kind: "decision".into(),
                source: "human:test".into(),
                confidence: Confidence::High,
                payload: Some("\"audit retention\"".into()),
                link: Some(artifact.to_string_lossy().into_owned()),
            },
        )
        .unwrap();

        // Simulate projections created before the exclusion was introduced.
        let old_id = db
            .conn
            .execute(
                "INSERT INTO files(path, indexed_at) VALUES (?1, 1)",
                [artifact.to_string_lossy().as_ref()],
            )
            .unwrap();
        assert_eq!(old_id, 1);
        let artifact_id: i64 = db
            .conn
            .query_row(
                "SELECT id FROM files WHERE path=?1",
                [artifact.to_string_lossy().as_ref()],
                |r| r.get(0),
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO files_fts(file_id, path, body) VALUES (?1, ?2, 'uniqueauditword')",
                rusqlite::params![artifact_id, artifact.to_string_lossy().as_ref()],
            )
            .unwrap();
        #[cfg(feature = "embed")]
        db.conn
            .execute(
                "INSERT INTO file_vec(file_id, embedding) VALUES (?1, x'00000000')",
                [artifact_id],
            )
            .unwrap();
        // a refused path loses its row on any index call, so the prune afterwards finds nothing
        // left; the prune stays idempotent
        assert!(index_file(&db, &artifact).unwrap().is_none());
        assert_eq!(index_path(&db, &artifact).unwrap(), 0);
        assert_eq!(index_path(&db, &dir).unwrap(), 1);
        assert_eq!(prune_audit_artifacts(&db).unwrap(), 0);
        assert_eq!(prune_audit_artifacts(&db).unwrap(), 0);
        assert!(artifact.exists());
        assert!(notes.exists());
        assert!(retrieval::search(&db, "uniqueauditword", 10)
            .unwrap()
            .is_empty());
        #[cfg(feature = "embed")]
        assert_eq!(
            db.conn
                .query_row(
                    "SELECT count(*) FROM file_vec WHERE file_id=?1",
                    [artifact_id],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap(),
            0
        );
        assert_eq!(retrieval::search(&db, "keepword", 10).unwrap().len(), 1);
        assert!(ledger::get(&db, ev_id).unwrap().is_some());
    }

    #[test]
    fn audit_prune_batches_many_rows_and_multiple_fts_rows_per_file() {
        let db = Db::open_memory().unwrap();
        let tx = db.conn.unchecked_transaction().unwrap();
        for i in 0..805 {
            let path = format!("/test/ops/review/audit/run/capture-{i}.json");
            tx.execute(
                "INSERT INTO files(path, indexed_at) VALUES (?1, 1)",
                [&path],
            )
            .unwrap();
            let id = tx.last_insert_rowid();
            if i % 2 == 0 {
                for _ in 0..2 {
                    tx.execute(
                        "INSERT INTO files_fts(file_id, path, body) VALUES (?1, ?2, 'generated')",
                        rusqlite::params![id, path],
                    )
                    .unwrap();
                }
            }
        }
        tx.commit().unwrap();
        assert_eq!(prune_audit_artifacts(&db).unwrap(), 805);
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM files", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM files_fts", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn bodies_indexed_before_a_rule_are_cleaned_once_and_vectors_dropped() {
        let db = Db::open_memory().unwrap();
        let secret = "ghp_FIXTUREfakeFIXTUREfakeFIXTUREfake0000";
        db.conn
            .execute(
                "INSERT INTO files(id, path, indexed_at) VALUES (1, '/x/old.md', 1)",
                [],
            )
            .unwrap();
        // a body stored unredacted, as an indexer without the privacy rules would have
        db.conn
            .execute(
                "INSERT INTO files_fts(file_id, path, body) VALUES (1, '/x/old.md', ?1)",
                [format!("token {secret} here")],
            )
            .unwrap();
        #[cfg(feature = "embed")]
        db.conn
            .execute(
                "INSERT INTO file_vec(file_id, embedding) VALUES (1, x'00000000')",
                [],
            )
            .unwrap();
        let r = redact_projection(&db, false).unwrap();
        assert!(r.ran && r.checked == 1 && r.rewritten == 1, "{r:?}");
        let body: String = db
            .conn
            .query_row("SELECT body FROM files_fts", [], |r| r.get(0))
            .unwrap();
        assert!(!body.contains(secret) && body.contains("[REDACTED:github-token]"));
        assert!(
            retrieval::search(&db, "here", 10).unwrap().len() == 1,
            "still searchable"
        );
        #[cfg(feature = "embed")]
        assert_eq!(
            db.conn
                .query_row("SELECT count(*) FROM file_vec", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
        let again = redact_projection(&db, false).unwrap();
        assert!(!again.ran, "nothing to do under the same rules version");
    }
}
