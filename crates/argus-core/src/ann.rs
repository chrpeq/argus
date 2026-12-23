//! Optional, rebuildable USearch projection of the canonical chunk vectors.
//! The store remains authoritative. Every failed validation uses the exact scan.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use usearch::{Index, IndexOptions, MetricKind, ScalarKind};

use crate::db::Db;
use crate::embed::{cosine_packed, ChunkVHit, DIM, MODEL};
use crate::error::{Error, Result};

const REVISION_KEY: &str = "vector_revision";
/// Default sidecar directory: `<state_dir>/ann`. `ARGUS_ANN_DIR` overrides it; an empty
/// `ARGUS_ANN_DIR` disables ANN and forces the exact vector scan (the rollback switch).
pub fn default_dir() -> PathBuf {
    crate::config::get().state("ann")
}
const SEARCH_EXPANSION: usize = 64;
/// Chunks fetched per requested file. `find` asks for its best files, and the exact
/// path ranks every file by its best chunk; one chunk per file would let a long
/// document whose best chunk sits just past the chunk cutoff vanish.
const CHUNK_OVERSAMPLE: usize = 4;
/// `FS_IMMUTABLE_FL` from `<linux/fs.h>`; the `libc` crate does not export it.
const IMMUTABLE_FLAG: libc::c_long = 0x10;

/// Call from the *same transaction* as every supported projection mutation.
/// A random revision avoids integer ABA after backup restore.
pub fn bump_revision(tx: &rusqlite::Connection) -> Result<()> {
    tx.execute(
        "INSERT INTO meta(key,value) VALUES (?1,lower(hex(randomblob(16)))) \
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        [REVISION_KEY],
    )?;
    Ok(())
}

/// Explicit initialisation of the vector revision. Run it once per store, while no other
/// projection writer runs, so the first sidecar binds to a revision nobody else is changing.
pub fn initialize_revision(db: &Db) -> Result<String> {
    let tx = db.conn.unchecked_transaction()?;
    bump_revision(&tx)?;
    let revision: String =
        tx.query_row("SELECT value FROM meta WHERE key=?1", [REVISION_KEY], |r| {
            r.get(0)
        })?;
    tx.commit()?;
    Ok(revision)
}

fn revision(db: &Db) -> Result<Option<String>> {
    Ok(db
        .conn
        .query_row("SELECT value FROM meta WHERE key=?1", [REVISION_KEY], |r| {
            r.get(0)
        })
        .optional()?)
}

fn db_path(db: &Db) -> Result<PathBuf> {
    let p: String = db.conn.query_row(
        "SELECT file FROM pragma_database_list WHERE name='main'",
        [],
        |r| r.get(0),
    )?;
    if p.is_empty() {
        return Err(Error::Unavailable("ANN needs an on-disk store".into()));
    }
    Ok(fs::canonicalize(p)?)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Manifest {
    version: u32,
    db_path: String,
    db_identity: FileIdentity,
    wal_identity: Option<FileIdentity>,
    revision: String,
    model: String,
    dimensions: usize,
    vectors: usize,
    index_file: String,
    index_identity: FileIdentity,
    index_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct FileIdentity {
    dev: u64,
    ino: u64,
    len: u64,
    ctime: i64,
    ctime_nsec: i64,
}

fn identity(path: &Path) -> Result<FileIdentity> {
    let m = fs::metadata(path)?;
    Ok(FileIdentity {
        dev: m.dev(),
        ino: m.ino(),
        len: m.len(),
        ctime: m.ctime(),
        ctime_nsec: m.ctime_nsec(),
    })
}

fn immutable_flags(path: &Path) -> Result<(File, libc::c_long)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let mut flags: libc::c_long = 0;
    // SAFETY: FS_IOC_GETFLAGS writes one c_long to a valid pointer, and the
    // descriptor remains open for this call.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_GETFLAGS, &mut flags) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((file, flags))
}

fn require_immutable(path: &Path) -> Result<()> {
    let (_, flags) = immutable_flags(path)?;
    if flags & IMMUTABLE_FLAG == 0 {
        return Err(Error::Invalid("ANN index is not immutable".into()));
    }
    Ok(())
}

fn set_immutable(path: &Path, enabled: bool) -> Result<()> {
    let (file, current) = immutable_flags(path)?;
    let mut flags = if enabled {
        current | IMMUTABLE_FLAG
    } else {
        current & !IMMUTABLE_FLAG
    };
    // SAFETY: FS_IOC_SETFLAGS reads one c_long from a valid pointer, and the
    // descriptor remains open for this call.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::FS_IOC_SETFLAGS, &mut flags) } < 0 {
        let e = std::io::Error::last_os_error();
        return Err(Error::Unavailable(format!(
            "cannot change the immutable flag of {}: {e} (needs CAP_LINUX_IMMUTABLE and a \
             filesystem with inode flags); search uses the exact vector scan",
            path.display()
        )));
    }
    if enabled {
        require_immutable(path)?;
    }
    Ok(())
}

/// The same database file: device and inode. Length, ctime and the WAL change on
/// every event append, so they cannot bind a sidecar to a live store; the random
/// `vector_revision`, bumped inside every projection mutation's transaction, pins
/// the vectors. A replaced database file has a new inode and invalidates the sidecar.
fn same_store(a: &FileIdentity, b: &FileIdentity) -> bool {
    a.dev == b.dev && a.ino == b.ino
}

fn wal_identity(path: &Path) -> Result<Option<FileIdentity>> {
    let mut name = path.as_os_str().to_owned();
    name.push("-wal");
    let wal = PathBuf::from(name);
    match identity(&wal) {
        Ok(id) if id.len == 0 => Ok(None),
        Ok(id) => Ok(Some(id)),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn validate_dir(dir: &Path) -> Result<()> {
    let m = fs::symlink_metadata(dir)?;
    if !m.is_dir() || m.file_type().is_symlink() || m.permissions().mode() & 0o077 != 0 {
        return Err(Error::Invalid(
            "ANN directory must be a private real directory (0700)".into(),
        ));
    }
    Ok(())
}

fn names(rev: &str) -> Result<(String, String)> {
    if rev.len() != 32 || !rev.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(Error::Invalid("invalid vector revision".into()));
    }
    Ok((
        format!("index-v2-{rev}.usearch"),
        format!("manifest-v2-{rev}.json"),
    ))
}

fn digest(path: &Path) -> Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

fn temp_path(dir: &Path, suffix: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    dir.join(format!(".building-{}-{nanos}.{suffix}", std::process::id()))
}

/// Build a new generation from one consistent SQLite read snapshot. This is an
/// offline maintenance operation, never executed by an HTTP request.
pub fn build(db: &Db, dir: &Path) -> Result<usize> {
    validate_dir(dir)?;
    let path = db_path(db)?;
    let db_before = identity(&path)?;
    let wal_before = wal_identity(&path)?;
    db.conn.execute_batch("BEGIN")?;
    let built = (|| -> Result<usize> {
        let rev = revision(db)?.ok_or_else(|| {
            Error::Unavailable(
                "vector revision is absent; run `argus ann-init` once on this store before \
                 building ANN"
                    .into(),
            )
        })?;
        let (index_name, manifest_name) = names(&rev)?;
        if dir.join(&manifest_name).exists() || dir.join(&index_name).exists() {
            return Err(Error::Invalid("ANN generation already exists".into()));
        }
        let opts = IndexOptions {
            dimensions: DIM,
            metric: MetricKind::Cos,
            quantization: ScalarKind::F16,
            connectivity: 16,
            expansion_add: 64,
            expansion_search: SEARCH_EXPANSION,
            ..IndexOptions::default()
        };
        let index = Index::new(&opts).map_err(|e| Error::Unavailable(format!("ANN init: {e}")))?;
        let count: i64 = db.conn.query_row(
            "SELECT count(*) FROM chunk_vec WHERE model=?1",
            [MODEL],
            |r| r.get(0),
        )?;
        index
            .reserve(count as usize)
            .map_err(|e| Error::Unavailable(format!("ANN reserve: {e}")))?;
        let mut st = db
            .conn
            .prepare("SELECT chunk_id,embedding FROM chunk_vec WHERE model=?1 ORDER BY chunk_id")?;
        let mut rows = st.query([MODEL])?;
        let mut inserted = 0usize;
        while let Some(row) = rows.next()? {
            let id: i64 = row.get(0)?;
            let blob: Vec<u8> = row.get(1)?;
            if id < 0 || blob.len() != DIM * 4 {
                return Err(Error::Invalid("invalid canonical vector shape".into()));
            }
            let vector: Vec<f32> = blob
                .chunks_exact(4)
                .map(|x| f32::from_le_bytes(x.try_into().unwrap()))
                .collect();
            if vector.iter().any(|x| !x.is_finite()) {
                return Err(Error::Invalid("nonfinite canonical vector".into()));
            }
            index
                .add(id as u64, &vector)
                .map_err(|e| Error::Unavailable(format!("ANN add: {e}")))?;
            inserted += 1;
        }
        drop(rows);
        drop(st);
        if inserted != count as usize {
            return Err(Error::Invalid("ANN vector count changed".into()));
        }
        let tmp_index = temp_path(dir, "usearch");
        index
            .save(
                tmp_index
                    .to_str()
                    .ok_or_else(|| Error::Invalid("non-UTF8 ANN path".into()))?,
            )
            .map_err(|e| Error::Unavailable(format!("ANN save: {e}")))?;
        fs::set_permissions(&tmp_index, fs::Permissions::from_mode(0o600))?;
        File::open(&tmp_index)?.sync_all()?;
        // The read transaction holds one SQLite snapshot for the revision and every
        // vector, so concurrent event appends cannot tear this generation. A
        // concurrent projection writer creates a newer revision, and this generation
        // is then ignored. Only a replaced database file is refused here.
        if !same_store(&identity(&path)?, &db_before) {
            return Err(Error::Unavailable(
                "SQLite database replaced during ANN build".into(),
            ));
        }
        let index_digest = digest(&tmp_index)?;
        fs::rename(&tmp_index, dir.join(&index_name))?;
        // From here on a failure must not leave the index without its manifest: that orphan would
        // make every later build of this revision refuse with "generation already exists", and
        // no prune would ever remove it. Undo the rename instead.
        let published = publish(dir, &index_name, &manifest_name, |index_identity| {
            Manifest {
                version: 2,
                db_path: path.to_string_lossy().into_owned(),
                db_identity: db_before.clone(),
                wal_identity: wal_before.clone(),
                revision: rev.clone(),
                model: MODEL.into(),
                dimensions: DIM,
                vectors: inserted,
                index_file: index_name.clone(),
                index_identity,
                index_digest: index_digest.clone(),
            }
        });
        if published.is_err() {
            let orphan = dir.join(&index_name);
            let _ = set_immutable(&orphan, false);
            let _ = fs::remove_file(&orphan);
        }
        published?;
        Ok(inserted)
    })();
    let _ = db.conn.execute_batch("ROLLBACK");
    built
}

/// Make the renamed index immutable, then write its manifest. An mmap view of a truncated inode
/// can SIGBUS before the exact fallback runs, so the published inode is made unwritable before
/// the manifest exposes it; setting the flag needs CAP_LINUX_IMMUTABLE.
fn publish<F>(dir: &Path, index_name: &str, manifest_name: &str, manifest: F) -> Result<()>
where
    F: FnOnce(FileIdentity) -> Manifest,
{
    set_immutable(&dir.join(index_name), true)?;
    File::open(dir)?.sync_all()?;
    let m = manifest(identity(&dir.join(index_name))?);
    let tmp_manifest = temp_path(dir, "json");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_manifest)?;
    file.write_all(&serde_json::to_vec(&m)?)?;
    file.sync_all()?;
    fs::rename(&tmp_manifest, dir.join(manifest_name))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

struct Cached {
    key: String,
    index: Index,
}
static CACHE: OnceLock<Mutex<Option<Cached>>> = OnceLock::new();

fn invalidate_cache() {
    if let Some(cache) = CACHE.get() {
        if let Ok(mut slot) = cache.lock() {
            *slot = None;
        }
    }
}

fn load_index(dir: &Path, manifest: &Manifest) -> Result<Index> {
    let path = dir.join(&manifest.index_file);
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.permissions().mode() & 0o077 != 0 {
        return Err(Error::Invalid(
            "ANN index is not a private regular file".into(),
        ));
    }
    require_immutable(&path)?;
    if digest(&path)? != manifest.index_digest {
        return Err(Error::Invalid("ANN index checksum mismatch".into()));
    }
    if identity(&path)? != manifest.index_identity {
        return Err(Error::Invalid("ANN index changed while validating".into()));
    }
    let index = Index::restore_view(
        path.to_str()
            .ok_or_else(|| Error::Invalid("non-UTF8 ANN path".into()))?,
    )
    .map_err(|e| Error::Unavailable(format!("ANN reopen: {e}")))?;
    if index.size() != manifest.vectors {
        return Err(Error::Invalid("ANN index count mismatch".into()));
    }
    index.change_expansion_search(SEARCH_EXPANSION);
    Ok(index)
}

/// Returns None when the projection is absent, stale, corrupt or disabled.
/// The caller must then run the exact SQLite leg.
pub fn search(db: &Db, query: &[f32], k: usize) -> Option<Vec<ChunkVHit>> {
    let dir = configured_dir()?;
    search_inner(db, query, k, &dir).ok()
}

/// The sidecar directory in effect, or `None` when ANN is disabled.
pub fn configured_dir() -> Option<PathBuf> {
    match std::env::var_os("ARGUS_ANN_DIR") {
        Some(v) if v.is_empty() => None,
        Some(v) => Some(PathBuf::from(v)),
        None => Some(default_dir()),
    }
}

/// Outcome of [`refresh`].
#[derive(Debug, Serialize)]
pub struct Refresh {
    /// `current`, `built` or `uninitialized` (no vector revision on this store).
    pub state: &'static str,
    pub vectors: Option<usize>,
    /// Superseded generations whose files were removed.
    pub pruned: usize,
}

/// Keep the sidecar in step with the store: build the generation for the current
/// vector revision when it is missing, then remove superseded generations. The
/// sidecar is a rebuildable cache; a removed generation still mapped by a running
/// reader stays valid until that reader drops it, because Linux keeps an unlinked
/// inode alive (truncation, not unlink, is the SIGBUS risk the immutable flag stops).
pub fn refresh(db: &Db, dir: &Path) -> Result<Refresh> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    validate_dir(dir)?;
    let Some(rev) = revision(db)? else {
        return Ok(Refresh {
            state: "uninitialized",
            vectors: None,
            pruned: 0,
        });
    };
    let (_, manifest_name) = names(&rev)?;
    let (state, vectors) = if dir.join(&manifest_name).exists() {
        ("current", None)
    } else {
        ("built", Some(build(db, dir)?))
    };
    // A concurrent projection writer may have advanced the revision during the build;
    // keep the generation just built as well, and let the next refresh replace it.
    let latest = revision(db)?;
    let mut pruned = 0;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let Some(gen_rev) = name
            .strip_prefix("manifest-v2-")
            .and_then(|r| r.strip_suffix(".json"))
        else {
            continue;
        };
        if gen_rev == rev || Some(gen_rev) == latest.as_deref() {
            continue;
        }
        let Ok((old_index, old_manifest)) = names(gen_rev) else {
            continue;
        };
        // Manifest first: without it the generation is never selected again.
        fs::remove_file(dir.join(&old_manifest))?;
        let old_index = dir.join(old_index);
        if old_index.exists() {
            set_immutable(&old_index, false)?;
            fs::remove_file(&old_index)?;
        }
        pruned += 1;
    }
    File::open(dir)?.sync_all()?;
    Ok(Refresh {
        state,
        vectors,
        pruned,
    })
}

fn search_inner(db: &Db, query: &[f32], k: usize, dir: &Path) -> Result<Vec<ChunkVHit>> {
    if query.len() != DIM || query.iter().any(|x| !x.is_finite()) {
        return Err(Error::Invalid("invalid ANN query".into()));
    }
    validate_dir(dir)?;
    let path = db_path(db)?;
    let stat = identity(&path)?;
    let rev = revision(db)?.ok_or_else(|| Error::Unavailable("ANN revision absent".into()))?;
    let (index_name, manifest_name) = names(&rev)?;
    let manifest_path = dir.join(manifest_name);
    let manifest_stat = fs::symlink_metadata(&manifest_path)?;
    if !manifest_stat.is_file()
        || manifest_stat.file_type().is_symlink()
        || manifest_stat.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Invalid(
            "ANN manifest is not private regular file".into(),
        ));
    }
    let manifest: Manifest = serde_json::from_slice(&fs::read(&manifest_path)?)?;
    let index_path = dir.join(&index_name);
    let index_meta = fs::symlink_metadata(&index_path)?;
    if !index_meta.is_file()
        || index_meta.file_type().is_symlink()
        || index_meta.permissions().mode() & 0o077 != 0
    {
        return Err(Error::Invalid(
            "ANN index is not a private regular file".into(),
        ));
    }
    if let Err(e) = require_immutable(&index_path) {
        invalidate_cache();
        return Err(e);
    }
    if manifest.version != 2
        || manifest.db_path != path.to_string_lossy()
        || !same_store(&manifest.db_identity, &stat)
        || manifest.revision != rev
        || manifest.model != MODEL
        || manifest.dimensions != DIM
        || manifest.index_file != index_name
        || identity(&index_path)? != manifest.index_identity
    {
        return Err(Error::Invalid(
            "ANN manifest does not match SQLite snapshot".into(),
        ));
    }
    let key = format!(
        "{}:{}:{}:{:?}",
        manifest_path.display(),
        manifest_stat.ino(),
        manifest.index_digest,
        manifest.index_identity
    );
    let candidate_count = (k * CHUNK_OVERSAMPLE).max(1000).min(manifest.vectors);
    // The immutable inode is checksum-verified when first mapped. Its flag,
    // identity and the canonical revision are rechecked on every search.
    let keys = (|| -> Result<Vec<u64>> {
        let mut slot = CACHE
            .get_or_init(|| Mutex::new(None))
            .lock()
            .map_err(|_| Error::Unavailable("ANN cache lock poisoned".into()))?;
        if slot.as_ref().is_none_or(|c| c.key != key) {
            *slot = Some(Cached {
                key,
                index: load_index(dir, &manifest)?,
            });
        }
        let index = &slot.as_ref().unwrap().index;
        let result = index
            .search(query, candidate_count)
            .map_err(|e| Error::Unavailable(format!("ANN search: {e}")))?;
        Ok(result.keys)
    })()?;
    let mut best: HashMap<i64, ChunkVHit> = HashMap::new();
    let query_norm = query.iter().map(|x| x * x).sum::<f32>().sqrt();
    for batch in keys.chunks(400) {
        let sql = format!(
            "SELECT c.id,c.file_id,f.path,v.embedding FROM chunk_vec v \
             JOIN chunk c ON c.id=v.chunk_id JOIN files f ON f.id=c.file_id \
             WHERE v.model=?1 AND c.id IN ({})",
            vec!["?"; batch.len()].join(",")
        );
        let mut params_vec: Vec<rusqlite::types::Value> = Vec::with_capacity(batch.len() + 1);
        params_vec.push(MODEL.to_owned().into());
        params_vec.extend(batch.iter().map(|id| (*id as i64).into()));
        let mut st = db.conn.prepare(&sql)?;
        let mut rows = st.query(rusqlite::params_from_iter(params_vec.iter()))?;
        while let Some(row) = rows.next()? {
            let blob: Vec<u8> = row.get(3)?;
            if blob.len() != DIM * 4 {
                continue;
            }
            let score = cosine_packed(query, query_norm, &blob);
            if !score.is_finite() {
                continue;
            }
            let hit = ChunkVHit {
                chunk_id: row.get(0)?,
                file_id: row.get(1)?,
                path: row.get(2)?,
                score,
            };
            let entry = best.entry(hit.file_id).or_insert_with(|| hit.clone());
            if hit.score > entry.score
                || (hit.score == entry.score && hit.chunk_id < entry.chunk_id)
            {
                *entry = hit;
            }
        }
    }
    // Catch a concurrent projection mutation or file replacement before returning
    // ANN hits. Every returned score was recomputed from the SQLite vector itself.
    if revision(db)?.as_deref() != Some(&rev)
        || !same_store(&identity(&path)?, &stat)
        || identity(&index_path)? != manifest.index_identity
    {
        return Err(Error::Unavailable(
            "ANN snapshot changed during query".into(),
        ));
    }
    let mut hits: Vec<_> = best.into_values().collect();
    hits.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then(a.path.cmp(&b.path))
            .then(a.chunk_id.cmp(&b.chunk_id))
    });
    hits.truncate(k);
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A private scratch directory for one test. Dropping it clears the immutable flag from
    /// every file it holds and removes it, pass or fail, so no sealed index is left behind.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            if let Ok(entries) = fs::read_dir(&self.0) {
                for entry in entries.flatten() {
                    let _ = set_immutable(&entry.path(), false);
                }
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn scratch() -> Scratch {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("argus-ann-{}-{nonce}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        Scratch(dir)
    }

    /// Whether this process may seal a file (`CAP_LINUX_IMMUTABLE` on a filesystem with inode
    /// flags), probed on a throwaway file inside `dir`.
    fn can_seal(dir: &Path) -> bool {
        let probe = dir.join("seal-probe");
        fs::write(&probe, b"probe").unwrap();
        let sealed = set_immutable(&probe, true).is_ok();
        let _ = set_immutable(&probe, false);
        let _ = fs::remove_file(&probe);
        sealed
    }

    struct Fixture {
        db: Db,
        path: PathBuf,
        dir: PathBuf,
        vector: Vec<f32>,
        _scratch: Scratch,
    }

    /// A store with one embedded chunk, its revision initialised. The index is built when the
    /// process can seal files; otherwise `None` after proving that the build refuses with the
    /// named error and leaves no half-published generation behind, and the caller returns (the
    /// sealed-index behaviour needs `CAP_LINUX_IMMUTABLE`, which `cargo test` as an ordinary
    /// user does not have).
    fn fixture() -> Option<Fixture> {
        let scratch = scratch();
        let dir = scratch.0.clone();
        let path = dir.join("store.sqlite3");
        let db = Db::create(&path).unwrap();
        db.conn
            .execute(
                "INSERT INTO files(id,path,indexed_at,extractor_version) VALUES (1,'/fixture.md',0,2)",
                [],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO files_fts(rowid,file_id,path,body) VALUES (1,1,'/fixture.md','argus test')",
                [],
            )
            .unwrap();
        crate::chunk::sync_file(&db, 1).unwrap();
        let chunk_id: i64 = db
            .conn
            .query_row("SELECT id FROM chunk WHERE file_id=1", [], |r| r.get(0))
            .unwrap();
        let mut vector = vec![0f32; DIM];
        vector[0] = 1.0;
        db.conn
            .execute(
                "INSERT INTO chunk_vec(chunk_id,model,embedding) VALUES (?1,?2,?3)",
                rusqlite::params![chunk_id, MODEL, crate::embed::pack(&vector)],
            )
            .unwrap();
        initialize_revision(&db).unwrap();
        if !can_seal(&dir) {
            let err = build(&db, &dir).unwrap_err();
            assert!(
                matches!(&err, Error::Unavailable(m) if m.contains("CAP_LINUX_IMMUTABLE")),
                "{err}"
            );
            let leftovers: Vec<_> = fs::read_dir(&dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("index-") || n.starts_with("manifest-"))
                .collect();
            assert!(
                leftovers.is_empty(),
                "orphaned generation files: {leftovers:?}"
            );
            eprintln!("skipped: sealing an ANN index needs CAP_LINUX_IMMUTABLE");
            return None;
        }
        assert_eq!(build(&db, &dir).unwrap(), 1);
        Some(Fixture {
            db,
            path,
            dir,
            vector,
            _scratch: scratch,
        })
    }

    #[test]
    fn missing_revision_change_and_corruption_use_exact_fallback() {
        let Some(Fixture {
            db,
            dir,
            vector,
            _scratch: _keep,
            ..
        }) = fixture()
        else {
            return;
        };
        assert_eq!(search_inner(&db, &vector, 1, &dir).unwrap().len(), 1);
        let empty = dir.join("empty");
        fs::create_dir(&empty).unwrap();
        fs::set_permissions(&empty, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(search_inner(&db, &vector, 1, &empty).is_err());
        let rev = revision(&db).unwrap().unwrap();
        let (index_name, _) = names(&rev).unwrap();
        let index_path = dir.join(index_name);
        require_immutable(&index_path).unwrap();
        assert_eq!(
            OpenOptions::new()
                .write(true)
                .truncate(true)
                .open(&index_path)
                .unwrap_err()
                .raw_os_error(),
            Some(libc::EPERM)
        );
        set_immutable(&index_path, false).unwrap();
        // Once the immutable guard is removed, even the cached mmap view must
        // reject the index before a subsequent in-place write can be searched.
        assert!(search_inner(&db, &vector, 1, &dir).is_err());
        let mut file = OpenOptions::new().write(true).open(&index_path).unwrap();
        file.write_all(b"broken").unwrap();
        file.sync_all().unwrap();
        set_immutable(&index_path, true).unwrap();
        // The observed clear invalidated the old mmap; a fresh load checks the
        // digest even if this same-length write shared a ctime tick.
        assert!(search_inner(&db, &vector, 1, &dir).is_err());
        let tx = db.conn.unchecked_transaction().unwrap();
        bump_revision(&tx).unwrap();
        tx.commit().unwrap();
        assert!(search_inner(&db, &vector, 1, &dir).is_err());
    }

    #[test]
    fn replaced_database_and_restored_old_revision_invalidate_sidecar() {
        let Some(Fixture {
            db,
            path,
            dir,
            vector,
            _scratch: _keep,
        }) = fixture()
        else {
            return;
        };
        assert_eq!(search_inner(&db, &vector, 1, &dir).unwrap().len(), 1);
        let replacement = dir.join("replacement.sqlite3");
        db.conn
            .execute("VACUUM INTO ?1", [replacement.to_string_lossy().as_ref()])
            .unwrap();
        drop(db);
        let retired = dir.join("retired.sqlite3");
        fs::rename(&path, &retired).unwrap();
        fs::rename(&replacement, &path).unwrap();
        let restored = Db::open_readonly(&path).unwrap();
        assert!(search_inner(&restored, &vector, 1, &dir).is_err());
    }

    #[test]
    fn atomic_index_replacement_invalidates_cached_view() {
        let Some(Fixture {
            db,
            dir,
            vector,
            _scratch: _keep,
            ..
        }) = fixture()
        else {
            return;
        };
        assert_eq!(search_inner(&db, &vector, 1, &dir).unwrap().len(), 1);
        let rev = revision(&db).unwrap().unwrap();
        let (index_name, _) = names(&rev).unwrap();
        let path = dir.join(index_name);
        let replacement = dir.join("replacement.usearch");
        fs::copy(&path, &replacement).unwrap();
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o600)).unwrap();
        set_immutable(&path, false).unwrap();
        assert!(search_inner(&db, &vector, 1, &dir).is_err());
        fs::rename(&replacement, &path).unwrap();
        set_immutable(&path, true).unwrap();
        assert!(search_inner(&db, &vector, 1, &dir).is_err());
    }

    #[test]
    fn in_place_restore_with_same_revision_keeps_matching_sidecar() {
        let Some(Fixture {
            db,
            path,
            dir,
            vector,
            _scratch: _keep,
        }) = fixture()
        else {
            return;
        };
        assert_eq!(search_inner(&db, &vector, 1, &dir).unwrap().len(), 1);
        let restored_image = dir.join("earlier-image.sqlite3");
        db.conn
            .execute(
                "VACUUM INTO ?1",
                [restored_image.to_string_lossy().as_ref()],
            )
            .unwrap();
        drop(db);
        let before = identity(&path).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::copy(&restored_image, &path).unwrap();
        let after = identity(&path).unwrap();
        assert_eq!(before.ino, after.ino);
        assert_ne!(before, after);
        let restored = Db::open_readonly(&path).unwrap();
        assert_eq!(search_inner(&restored, &vector, 1, &dir).unwrap().len(), 1);
    }

    #[test]
    fn refresh_builds_current_generation_and_prunes_superseded() {
        let Some(Fixture {
            db,
            dir,
            vector,
            _scratch: _keep,
            ..
        }) = fixture()
        else {
            return;
        };
        let first = refresh(&db, &dir).unwrap();
        assert_eq!((first.state, first.pruned), ("current", 0));
        let old_rev = revision(&db).unwrap().unwrap();
        let (old_index, _) = names(&old_rev).unwrap();
        initialize_revision(&db).unwrap();
        assert!(search_inner(&db, &vector, 1, &dir).is_err());
        let second = refresh(&db, &dir).unwrap();
        assert_eq!(
            (second.state, second.vectors, second.pruned),
            ("built", Some(1), 1)
        );
        assert!(!dir.join(old_index).exists());
        assert_eq!(search_inner(&db, &vector, 1, &dir).unwrap().len(), 1);
        let third = refresh(&db, &dir).unwrap();
        assert_eq!((third.state, third.pruned), ("current", 0));
    }

    #[test]
    fn event_appends_keep_sidecar_valid() {
        let Some(Fixture {
            db,
            path,
            dir,
            vector,
            _scratch: _keep,
        }) = fixture()
        else {
            return;
        };
        assert_eq!(search_inner(&db, &vector, 1, &dir).unwrap().len(), 1);
        let before = identity(&path).unwrap();
        // Non-projection writes (as event capture is) grow the WAL without a revision bump.
        for i in 0..50 {
            db.conn
                .execute(
                    "INSERT INTO meta(key,value) VALUES (?1,'x')",
                    [format!("append-probe-{i}")],
                )
                .unwrap();
        }
        assert!(same_store(&before, &identity(&path).unwrap()));
        assert_eq!(search_inner(&db, &vector, 1, &dir).unwrap().len(), 1);
    }

    #[test]
    fn chunk_replacement_and_parent_delete_advance_revision() {
        let Some(Fixture {
            db,
            dir,
            vector,
            _scratch: _keep,
            ..
        }) = fixture()
        else {
            return;
        };
        let first = revision(&db).unwrap().unwrap();
        db.conn
            .execute(
                "UPDATE files_fts SET body='replacement text' WHERE rowid=1",
                [],
            )
            .unwrap();
        crate::chunk::sync_file(&db, 1).unwrap();
        let second = revision(&db).unwrap().unwrap();
        assert_ne!(first, second);
        assert!(search_inner(&db, &vector, 1, &dir).is_err());
        crate::index::remove_file(&db, Path::new("/fixture.md")).unwrap();
        let third = revision(&db).unwrap().unwrap();
        assert_ne!(second, third);
        let remaining: i64 = db
            .conn
            .query_row("SELECT count(*) FROM chunk_vec", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, 0);
    }
}
