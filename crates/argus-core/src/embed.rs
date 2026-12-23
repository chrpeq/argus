//! Semantic retrieval — in-process embeddings (fastembed/ONNX) + packed-f32 vector storage.
//!
//! Opt-in (`embed` feature). The embedder is a swappable source of vectors: today the
//! `bge-small-en-v1.5` ONNX model run in-process by fastembed, loaded from local files only, so
//! no Argus process ever reaches the network and the hardened service units can deny it outright.
//! Vectors live in `chunk_vec` (schema 2 and later) as little-endian f32 BLOBs inside the same
//! store, which is what makes hybrid FTS5 + vector retrieval one SQLite read.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use fastembed::{
    InitOptionsUserDefined, Pooling, QuantizationMode, TextEmbedding, TokenizerFiles,
    UserDefinedEmbeddingModel,
};
use rusqlite::OptionalExtension;

use crate::db::Db;
use crate::error::{Error, Result};

/// Embedding dimension of the default model (bge-small-en-v1.5).
pub const DIM: usize = 384;
pub const MODEL: &str = "bge-small-en-v1.5";
pub const EMBED_BATCH: usize = 16;
/// BGE's documented short-query instruction; passage embeddings stay unchanged.
pub const QUERY_INSTRUCTION: &str = "Represent this sentence for searching relevant passages: ";

/// In-process text embedder. `Mutex` keeps it `Sync` for shared (e.g. MCP) use.
pub struct Embedder {
    inner: Mutex<TextEmbedding>,
}

/// The files of the model directory, relative to it. `scripts/fetch-model.sh` installs them from
/// a pinned upstream revision and checks each against `scripts/model.sha256`.
pub const MODEL_FILES: [&str; 5] = [
    "onnx/model.onnx",
    "tokenizer.json",
    "config.json",
    "special_tokens_map.json",
    "tokenizer_config.json",
];

/// The model directory in force (`crate::config`, key `model_dir`, or `$ARGUS_MODEL_DIR`).
pub fn model_dir() -> PathBuf {
    crate::config::get().model_dir.clone()
}

/// The model files missing from `dir`; empty when the model is installed.
pub fn missing_files(dir: &Path) -> Vec<&'static str> {
    MODEL_FILES
        .iter()
        .copied()
        .filter(|f| !dir.join(f).is_file())
        .collect()
}

impl Embedder {
    /// Load the model from the configured model directory.
    pub fn new() -> Result<Self> {
        Self::from_dir(&model_dir())
    }

    /// Load the model from local files only. A missing file is [`Error::ModelUnavailable`],
    /// decided before any model code runs, so an absent model never turns into a download
    /// attempt or a hang on a host without network.
    pub fn from_dir(dir: &Path) -> Result<Self> {
        let missing = missing_files(dir);
        if !missing.is_empty() {
            return Err(Error::ModelUnavailable(format!(
                "{} lacks {}",
                dir.display(),
                missing.join(", ")
            )));
        }
        let read = |f: &str| {
            std::fs::read(dir.join(f))
                .map_err(|e| Error::ModelUnavailable(format!("{}: {e}", dir.join(f).display())))
        };
        let tokenizer_files = TokenizerFiles {
            tokenizer_file: read("tokenizer.json")?,
            config_file: read("config.json")?,
            special_tokens_map_file: read("special_tokens_map.json")?,
            tokenizer_config_file: read("tokenizer_config.json")?,
        };
        // bge-small-en-v1.5 is a CLS-pooled, unquantised model; these are the settings fastembed
        // itself applies to it, so stored vectors match the published model exactly.
        let model = UserDefinedEmbeddingModel::new(read("onnx/model.onnx")?, tokenizer_files)
            .with_pooling(Pooling::Cls)
            .with_quantization(QuantizationMode::None);
        let inner = TextEmbedding::try_new_from_user_defined(model, InitOptionsUserDefined::new())
            .map_err(|e| Error::ModelUnavailable(format!("{}: {e}", dir.display())))?;
        Ok(Self {
            inner: Mutex::new(inner),
        })
    }

    pub fn embed(&self, texts: Vec<String>) -> Result<Vec<Vec<f32>>> {
        // A poisoned lock means an earlier embedding call panicked inside the runtime; the
        // model is unusable for this process, which is a service condition, not a caller error.
        let mut m = self
            .inner
            .lock()
            .map_err(|_| Error::ModelUnavailable("embedder lock poisoned".into()))?;
        m.embed(texts, None)
            .map_err(|e| Error::Unavailable(format!("embed: {e}")))
    }

    pub fn embed_one(&self, text: &str) -> Result<Vec<f32>> {
        Ok(self
            .embed(vec![text.to_string()])?
            .into_iter()
            .next()
            .unwrap_or_default())
    }

    pub fn embed_query(&self, query: &str) -> Result<Vec<f32>> {
        self.embed_one(&format!("{QUERY_INSTRUCTION}{query}"))
    }
}

/// Pack an f32 vector into little-endian bytes, the `chunk_vec.embedding` BLOB layout.
pub fn pack(v: &[f32]) -> Vec<u8> {
    let mut b = Vec::with_capacity(v.len() * 4);
    for f in v {
        b.extend_from_slice(&f.to_le_bytes());
    }
    b
}

/// How many indexed files currently need a vector (non-empty FTS body, no embedding —
/// or all of them when `recompute`). Lets callers skip loading the model entirely on
/// the common nothing-to-do path (e.g. the 15-min sync timer).
pub fn pending_count(db: &Db, recompute: bool) -> Result<i64> {
    if db.schema_version()? >= 2 {
        let sql = if recompute {
            "SELECT count(*) FROM chunk"
        } else {
            "SELECT count(*) FROM chunk c WHERE NOT EXISTS (SELECT 1 FROM chunk_vec v WHERE v.chunk_id=c.id AND v.model=?1)"
        };
        return Ok(db.conn.query_row(sql, [MODEL], |r| r.get(0))?);
    }
    let sql = if recompute {
        "SELECT count(*) FROM files_fts WHERE trim(body) != ''"
    } else {
        "SELECT count(*) FROM files_fts f WHERE trim(f.body) != '' \
         AND NOT EXISTS (SELECT 1 FROM file_vec v WHERE v.file_id = f.file_id)"
    };
    Ok(db.conn.query_row(sql, [], |r| r.get(0))?)
}

/// Embed indexed file text into `file_vec`. `recompute` clears all vectors first;
/// otherwise only files that have FTS text but no vector yet are embedded. Returns count.
pub fn embed_pending(db: &Db, embedder: &Embedder, recompute: bool) -> Result<usize> {
    if db.schema_version()? >= 2 {
        return embed_chunks(db, embedder, recompute);
    }
    if recompute {
        db.conn.execute("DELETE FROM file_vec", [])?;
    }
    let existing: HashSet<i64> = {
        let mut stmt = db.conn.prepare("SELECT file_id FROM file_vec")?;
        let v = stmt
            .query_map([], |r| r.get::<_, i64>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        v.into_iter().collect()
    };
    let pending: Vec<(i64, String)> = {
        let mut stmt = db.conn.prepare("SELECT file_id, body FROM files_fts")?;
        let v = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        v.into_iter()
            .filter(|(id, body)| !existing.contains(id) && !body.trim().is_empty())
            .collect()
    };
    if pending.is_empty() {
        return Ok(0);
    }
    let ids: Vec<i64> = pending.iter().map(|(id, _)| *id).collect();
    let bodies: Vec<String> = pending.iter().map(|(_, b)| b.clone()).collect();
    let vecs = embedder.embed(bodies)?;

    let tx = db.conn.unchecked_transaction()?;
    for (id, v) in ids.iter().zip(vecs.iter()) {
        tx.execute(
            "INSERT OR REPLACE INTO file_vec(file_id, embedding) VALUES (?1, ?2)",
            rusqlite::params![id, pack(v)],
        )?;
    }
    tx.commit()?;
    Ok(ids.len())
}

/// Bounded, resumable embedding. Each batch commits independently so capture writers interleave.
pub fn embed_chunks(db: &Db, embedder: &Embedder, recompute: bool) -> Result<usize> {
    db.require_version(2, "chunk embeddings")?;
    if recompute {
        let tx = db.conn.unchecked_transaction()?;
        if tx.execute("DELETE FROM chunk_vec WHERE model=?1", [MODEL])? > 0 {
            crate::ann::bump_revision(&tx)?;
        }
        tx.commit()?;
    }
    let mut done = 0;
    loop {
        let batch: Vec<(i64, String, String, String)> = {
            let mut st = db.conn.prepare(
                "SELECT c.id,c.heading,c.text,c.text_hash FROM chunk c \
                 WHERE NOT EXISTS (SELECT 1 FROM chunk_vec v WHERE v.chunk_id=c.id AND v.model=?1) \
                 ORDER BY c.id LIMIT ?2",
            )?;
            let rows = st
                .query_map(rusqlite::params![MODEL, EMBED_BATCH as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };
        if batch.is_empty() {
            break;
        }
        let mut inserts: Vec<(i64, String, String, Vec<u8>)> = Vec::new();
        let mut needs_model: Vec<(i64, String, String, String)> = Vec::new();
        for (id, heading, text, hash) in &batch {
            let reused: Option<Vec<u8>> = db
                .conn
                .query_row(
                    "SELECT v.embedding FROM chunk c JOIN chunk_vec v ON v.chunk_id=c.id \
                     WHERE c.text_hash=?1 AND c.heading=?2 AND c.text=?3 AND v.model=?4 LIMIT 1",
                    rusqlite::params![hash, heading, text, MODEL],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(blob) = reused {
                inserts.push((*id, heading.clone(), hash.clone(), blob));
            } else {
                needs_model.push((*id, heading.clone(), text.clone(), hash.clone()));
            }
        }
        let vectors = if needs_model.is_empty() {
            Vec::new()
        } else {
            embedder.embed(
                needs_model
                    .iter()
                    .map(|(_, heading, text, _)| {
                        if heading.is_empty() {
                            text.clone()
                        } else {
                            format!("{heading}\n{text}")
                        }
                    })
                    .collect(),
            )?
        };
        if vectors.len() != needs_model.len() {
            return Err(Error::Invalid(
                "embedding model returned a partial batch".into(),
            ));
        }
        let tx = db.conn.unchecked_transaction()?;
        for ((id, heading, _, hash), vector) in needs_model.iter().zip(vectors) {
            if vector.len() != DIM {
                return Err(Error::Invalid(
                    "embedding model returned the wrong dimension".into(),
                ));
            }
            inserts.push((*id, heading.clone(), hash.clone(), pack(&vector)));
        }
        let mut inserted = 0;
        for (id, heading, hash, blob) in inserts {
            // The chunk may have changed while ONNX ran. Keep a vector only if the
            // identity and heading still match the exact text that was embedded.
            inserted+=tx.execute("INSERT OR IGNORE INTO chunk_vec(chunk_id,model,embedding) SELECT id,?2,?3 FROM chunk WHERE id=?1 AND text_hash=?4 AND heading=?5",
                rusqlite::params![id,MODEL,blob,hash,heading])?;
        }
        if inserted > 0 {
            crate::ann::bump_revision(&tx)?;
        }
        tx.commit()?;
        done += inserted;
    }
    Ok(done)
}

#[derive(Debug, Clone)]
pub struct ChunkVHit {
    pub chunk_id: i64,
    pub file_id: i64,
    pub path: String,
    pub score: f32,
}

struct Ranked(ChunkVHit);
impl PartialEq for Ranked {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Ranked {}
impl PartialOrd for Ranked {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Ranked {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0
            .score
            .total_cmp(&other.0.score)
            .then_with(|| other.0.path.cmp(&self.0.path))
            .then_with(|| other.0.chunk_id.cmp(&self.0.chunk_id))
    }
}

/// Brute-force chunk scan keeps only the best `k` candidates in memory.
pub fn search_chunks_by_vector(db: &Db, query: &[f32], k: usize) -> Result<Vec<ChunkVHit>> {
    search_chunks_by_vector_where(db, query, k, |_, _| Ok(true))
}

/// Apply source filters before retaining the best candidates, so a matching source
/// cannot be pushed outside the candidate window by unrelated chunks.
pub fn search_chunks_by_vector_where<F>(
    db: &Db,
    query: &[f32],
    k: usize,
    mut allow: F,
) -> Result<Vec<ChunkVHit>>
where
    F: FnMut(i64, &str) -> Result<bool>,
{
    if query.len() != DIM || query.iter().any(|v| !v.is_finite()) {
        return Err(Error::Invalid(
            "query vector has invalid dimensions or values".into(),
        ));
    }
    let mut st = db.conn.prepare("SELECT c.id,c.file_id,f.path,v.embedding FROM chunk_vec v JOIN chunk c ON c.id=v.chunk_id JOIN files f ON f.id=c.file_id WHERE v.model=?1 ORDER BY c.id")?;
    let mut rows = st.query([MODEL])?;
    let mut best_by_file: HashMap<i64, ChunkVHit> = HashMap::new();
    let query_norm = query.iter().map(|v| v * v).sum::<f32>().sqrt();
    while let Some(row) = rows.next()? {
        let blob: Vec<u8> = row.get(3)?;
        if blob.len() != DIM * 4 {
            continue;
        }
        let hit = ChunkVHit {
            chunk_id: row.get(0)?,
            file_id: row.get(1)?,
            path: row.get(2)?,
            score: cosine_packed(query, query_norm, &blob),
        };
        if !hit.score.is_finite() {
            continue;
        }
        if !allow(hit.file_id, &hit.path)? {
            continue;
        }
        let best = best_by_file
            .entry(hit.file_id)
            .or_insert_with(|| hit.clone());
        if hit.score > best.score || (hit.score == best.score && hit.chunk_id < best.chunk_id) {
            *best = hit;
        }
    }
    let mut top: BinaryHeap<Reverse<Ranked>> = BinaryHeap::new();
    for hit in best_by_file.into_values() {
        if k == 0 {
            continue;
        }
        let ranked = Ranked(hit);
        if top.len() < k {
            top.push(Reverse(ranked));
        } else if top.peek().is_some_and(|worst| ranked > worst.0) {
            top.pop();
            top.push(Reverse(ranked));
        }
    }
    let mut top: Vec<ChunkVHit> = top.into_iter().map(|r| r.0 .0).collect();
    top.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then(a.path.cmp(&b.path))
            .then(a.chunk_id.cmp(&b.chunk_id))
    });
    Ok(top)
}

/// Unpack little-endian f32 bytes back into a vector.
pub fn unpack(b: &[u8]) -> Vec<f32> {
    b.chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect()
}

fn cosine(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0f32;
    let mut na = 0.0f32;
    let mut nb = 0.0f32;
    for i in 0..a.len().min(b.len()) {
        dot += a[i] * b[i];
        na += a[i] * a[i];
        nb += b[i] * b[i];
    }
    if na == 0.0 || nb == 0.0 {
        return 0.0;
    }
    dot / (na.sqrt() * nb.sqrt())
}

/// Score the SQLite BLOB directly; avoid allocating a 384-float vector per scanned chunk.
pub(crate) fn cosine_packed(query: &[f32], query_norm: f32, packed: &[u8]) -> f32 {
    let mut dot = 0.0f32;
    let mut norm = 0.0f32;
    for (q, bytes) in query.iter().zip(packed.chunks_exact(4)) {
        let value = f32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        dot += q * value;
        norm += value * value;
    }
    if query_norm == 0.0 || norm == 0.0 {
        0.0
    } else {
        dot / (query_norm * norm.sqrt())
    }
}

#[derive(Debug, Clone)]
pub struct VHit {
    pub file_id: i64,
    pub path: String,
    /// Cosine similarity in [-1, 1]; higher is closer.
    pub score: f32,
}

/// Nearest files to a query vector, scored by each file's best chunk. On a schema-1 store, which
/// has only whole-file vectors, the legacy `file_vec` scan answers instead.
pub fn search_files_by_vector(db: &Db, query: &[f32], k: i64) -> Result<Vec<VHit>> {
    let k = k.max(0) as usize;
    if db.schema_version()? < 2 {
        return search_by_vector(db, query, k as i64);
    }
    Ok(search_chunks_by_vector(db, query, k)?
        .into_iter()
        .map(|h| VHit {
            file_id: h.file_id,
            path: h.path,
            score: h.score,
        })
        .collect())
}

/// Brute-force cosine KNN over the schema-1 whole-file vectors in `file_vec` (no model needed).
pub fn search_by_vector(db: &Db, query: &[f32], k: i64) -> Result<Vec<VHit>> {
    let mut stmt = db.conn.prepare(
        "SELECT v.file_id, f.path, v.embedding FROM file_vec v JOIN files f ON f.id = v.file_id",
    )?;
    let mut hits: Vec<VHit> = stmt
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, Vec<u8>>(2)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?
        .into_iter()
        .map(|(file_id, path, blob)| VHit {
            file_id,
            path,
            score: cosine(query, &unpack(&blob)),
        })
        .collect();
    hits.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    hits.truncate(k.max(0) as usize);
    Ok(hits)
}

/// Embed `query` and return the k nearest indexed files by cosine similarity.
pub fn vector_search(db: &Db, embedder: &Embedder, query: &str, k: i64) -> Result<Vec<VHit>> {
    let q = embedder.embed_query(query)?;
    search_files_by_vector(db, &q, k)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packed_cosine_matches_unpacked_score() {
        let a = (0..DIM).map(|i| i as f32 / 37.0 - 2.0).collect::<Vec<_>>();
        let b = (0..DIM).map(|i| 1.0 - i as f32 / 51.0).collect::<Vec<_>>();
        let norm = a.iter().map(|v| v * v).sum::<f32>().sqrt();
        assert!((cosine_packed(&a, norm, &pack(&b)) - cosine(&a, &b)).abs() < 1e-5);
    }

    #[test]
    fn chunk_knn_aggregates_per_file() {
        let db = Db::open_memory().unwrap();
        db.conn
            .execute(
                "INSERT INTO files(id,path,indexed_at) VALUES (1,'/a',0),(2,'/b',0)",
                [],
            )
            .unwrap();
        for (id, file_id, ord) in [(1, 1, 0), (2, 1, 1), (3, 2, 0)] {
            db.conn.execute("INSERT INTO chunk(id,file_id,ord,start_byte,end_byte,heading,text,text_hash,chunker_version,extractor_version) VALUES (?1,?2,?3,0,1,'','x',?4,1,1)",
                rusqlite::params![id,file_id,ord,"a".repeat(64)]).unwrap();
        }
        let mut a = vec![0f32; DIM];
        a[0] = 1.0;
        let mut b = vec![0f32; DIM];
        b[1] = 1.0;
        for (id, v) in [(1, &a), (2, &a), (3, &b)] {
            db.conn
                .execute(
                    "INSERT INTO chunk_vec(chunk_id,model,embedding) VALUES (?1,?2,?3)",
                    rusqlite::params![id, MODEL, pack(v)],
                )
                .unwrap();
        }
        let hits = search_chunks_by_vector(&db, &a, 2).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].file_id, 1);
        assert_eq!(hits[1].file_id, 2);
    }

    #[test]
    fn filters_before_vector_candidate_limit() {
        let db = Db::open_memory().unwrap();
        let tx = db.conn.unchecked_transaction().unwrap();
        let mut query = vec![0f32; DIM];
        query[0] = 1.0;
        let mut distant = vec![0f32; DIM];
        distant[0] = 0.5;
        distant[1] = 0.8660254;
        for id in 1..=1001i64 {
            let path = if id == 1001 {
                "/target/only.md".to_string()
            } else {
                format!("/other/{id:04}.md")
            };
            tx.execute(
                "INSERT INTO files(id,path,indexed_at) VALUES (?1,?2,0)",
                rusqlite::params![id, path],
            )
            .unwrap();
            tx.execute("INSERT INTO chunk(id,file_id,ord,start_byte,end_byte,heading,text,text_hash,chunker_version,extractor_version) VALUES (?1,?1,0,0,1,'','x',?2,1,1)",rusqlite::params![id,"a".repeat(64)]).unwrap();
            tx.execute(
                "INSERT INTO chunk_vec(chunk_id,model,embedding) VALUES (?1,?2,?3)",
                rusqlite::params![id, MODEL, pack(if id == 1001 { &distant } else { &query })],
            )
            .unwrap();
        }
        tx.commit().unwrap();
        let hits = search_chunks_by_vector_where(&db, &query, 1000, |_, path| {
            Ok(path.starts_with("/target/"))
        })
        .unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].path, "/target/only.md");
    }

    #[test]
    fn semantic_reads_chunk_vectors_on_a_current_store() {
        // A schema-2+ store writes only chunk vectors; the file-level semantic read must see them.
        let db = Db::open_memory().unwrap();
        db.conn
            .execute(
                "INSERT INTO files(id,path,indexed_at) VALUES (1,'/a',0),(2,'/b',0)",
                [],
            )
            .unwrap();
        for (id, file_id) in [(1, 1), (2, 2)] {
            db.conn.execute("INSERT INTO chunk(id,file_id,ord,start_byte,end_byte,heading,text,text_hash,chunker_version,extractor_version) VALUES (?1,?2,0,0,1,'','x',?3,1,1)",
                rusqlite::params![id,file_id,"a".repeat(64)]).unwrap();
        }
        let mut a = vec![0f32; DIM];
        a[0] = 1.0;
        let mut b = vec![0f32; DIM];
        b[1] = 1.0;
        for (id, v) in [(1, &a), (2, &b)] {
            db.conn
                .execute(
                    "INSERT INTO chunk_vec(chunk_id,model,embedding) VALUES (?1,?2,?3)",
                    rusqlite::params![id, MODEL, pack(v)],
                )
                .unwrap();
        }
        let file_vec_rows: i64 = db
            .conn
            .query_row("SELECT count(*) FROM file_vec", [], |r| r.get(0))
            .unwrap();
        assert_eq!(file_vec_rows, 0);
        let hits = search_files_by_vector(&db, &b, 5).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].path, "/b");
        assert!(hits[0].score > hits[1].score);
    }

    #[test]
    fn an_absent_model_is_a_named_error_before_any_model_code_runs() {
        let dir = std::env::temp_dir().join(format!("argus-no-model-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("config.json"), "{}").unwrap();
        let err = Embedder::from_dir(&dir)
            .err()
            .expect("absent model refused");
        assert!(matches!(err, Error::ModelUnavailable(_)), "{err}");
        let text = err.to_string();
        assert!(
            text.contains("onnx/model.onnx") && !text.contains("config.json,"),
            "{text}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn cosine_knn_roundtrip_without_model() {
        let db = Db::open_memory().unwrap();
        db.conn
            .execute(
                "INSERT INTO files(id,path,indexed_at) VALUES (1,'/a',0),(2,'/b',0)",
                [],
            )
            .unwrap();
        let mut a = vec![0.0f32; DIM];
        a[0] = 1.0;
        let mut b = vec![0.0f32; DIM];
        b[1] = 1.0;
        db.conn
            .execute(
                "INSERT INTO file_vec(file_id, embedding) VALUES (1, ?1)",
                rusqlite::params![pack(&a)],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO file_vec(file_id, embedding) VALUES (2, ?1)",
                rusqlite::params![pack(&b)],
            )
            .unwrap();

        // a query leaning toward `a` ranks file 1 first
        let mut q = vec![0.0f32; DIM];
        q[0] = 0.9;
        q[1] = 0.1;
        let hits = search_by_vector(&db, &q, 2).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].file_id, 1);
        assert!(hits[0].score > hits[1].score);
        // pack/unpack roundtrip is exact
        assert_eq!(unpack(&pack(&a)), a);
    }
}
