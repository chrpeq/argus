//! Full-text retrieval over the file and chunk FTS5 projections.

use crate::db::Db;
use crate::error::Error;
use crate::error::Result;
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
#[cfg(feature = "embed")]
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct FileHit {
    pub file_id: i64,
    pub path: String,
    pub snippet: String,
    pub stale: bool,
}

/// Legacy FTS5 search over extracted file text, best matches first.
/// It shares the safe query parser with hybrid `find`, since CLI, MCP and HTTP
/// still expose this path for existing clients.
pub fn search(db: &Db, query: &str, limit: i64) -> Result<Vec<FileHit>> {
    if query.len() > 1024 || query.contains('\0') {
        return Err(Error::Invalid("search text must be 1–1024 bytes".into()));
    }
    if !(1..=100).contains(&limit) {
        return Err(Error::Invalid("search limit must be 1–100".into()));
    }
    let expression = safe_match(query)?;
    let mut stmt = db.conn.prepare(
        "SELECT file_id, path, snippet(files_fts, 2, '[', ']', '…', 12) \
         FROM files_fts WHERE files_fts MATCH ?1 ORDER BY rank LIMIT ?2",
    )?;
    let mut rows = stmt
        .query_map(rusqlite::params![expression, limit], |r| {
            Ok(FileHit {
                file_id: r.get(0)?,
                path: r.get(1)?,
                snippet: r.get(2)?,
                stale: false,
            })
        })
        .map_err(|e| match e {
            // FTS5 rejects malformed MATCH syntax — that's caller input, not our bug.
            rusqlite::Error::SqliteFailure(_, Some(ref msg)) if msg.contains("fts5") => {
                crate::error::Error::Invalid(format!("bad search query: {msg}"))
            }
            other => crate::error::Error::Sqlite(other),
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    drop(stmt);
    for hit in &mut rows {
        hit.stale = source_stale(db, hit.file_id, &hit.path)?;
        if hit.stale {
            hit.snippet = "[indexed source changed; snippet hidden until re-index]".into();
        }
    }
    Ok(rows)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindQuery {
    pub text: String,
    #[serde(default = "default_limit")]
    pub limit: i64,
    #[serde(default)]
    pub offset: i64,
    pub scope: Option<String>,
    pub session: Option<String>,
    pub source: Option<String>,
    pub kind: Option<String>,
    pub status: Option<String>,
    pub since: Option<i64>,
    pub until: Option<i64>,
}
fn default_limit() -> i64 {
    20
}

impl FindQuery {
    pub fn validate(&self) -> Result<()> {
        if self.text.trim().is_empty()
            || self.text.len() > 1024
            || self.text.chars().any(|c| c == '\0')
        {
            return Err(Error::Invalid("find text must be 1–1024 bytes".into()));
        }
        crate::read_contract::validate_page(self.limit, self.offset)?;
        for (name, value) in [
            ("scope", &self.scope),
            ("session", &self.session),
            ("source", &self.source),
            ("kind", &self.kind),
            ("status", &self.status),
        ] {
            if value
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 256 || v.chars().any(char::is_control))
            {
                return Err(Error::Invalid(format!(
                    "{name} must be 1–256 printable bytes"
                )));
            }
        }
        if self.since.zip(self.until).is_some_and(|(a, b)| a > b) {
            return Err(Error::Invalid("since must be <= until".into()));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FindHit {
    pub file_id: i64,
    pub path: String,
    pub copies: Vec<String>,
    /// Near-duplicate paths (most chunk texts shared) collapsed under this hit.
    #[serde(default)]
    pub similar: Vec<String>,
    pub chunk_id: Option<i64>,
    pub snippet: String,
    pub score: f64,
    pub explanation: String,
    pub lexical_rank: Option<usize>,
    pub vector_rank: Option<usize>,
    #[serde(default)]
    pub stale: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FindPage {
    pub hits: Vec<FindHit>,
    pub total: i64,
    pub limit: i64,
    pub offset: i64,
    pub vector_degraded: bool,
}

/// Quote untrusted words for FTS5, preserving phrases and terminal prefixes.
/// Upper-case AND, OR, NOT and NEAR[/distance] are the only accepted operators.
/// Ordinary punctuation is a word separator and cannot become FTS syntax.
pub fn safe_match(input: &str) -> Result<String> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut quoted = false;
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if !quoted && (c == '\'' || c == '’') && !word.is_empty() && chars.peek() == Some(&'s') {
            let mut after_s = chars.clone();
            after_s.next();
            if after_s
                .peek()
                .is_none_or(|next| !next.is_alphanumeric() && *next != '_')
            {
                chars.next();
                continue;
            }
        }
        if c == '"' {
            if quoted {
                if word.trim().is_empty() {
                    return Err(Error::Invalid("empty quoted phrase".into()));
                }
                tokens.push(format!("\"{}\"", word.trim().replace('"', "\"\"")));
                word.clear();
                quoted = false;
            } else {
                flush_word(&mut word, &mut tokens);
                quoted = true;
            }
        } else if quoted || c.is_alphanumeric() || c == '_' || c == '*' || c == '/' {
            word.push(c);
        } else {
            flush_word(&mut word, &mut tokens);
        }
    }
    if quoted {
        return Err(Error::Invalid("unterminated quoted phrase".into()));
    }
    flush_word(&mut word, &mut tokens);
    if tokens.is_empty() {
        return Err(Error::Invalid("query has no searchable words".into()));
    }
    let mut expression = String::new();
    let mut previous_atom = false;
    let mut pending_operator: Option<&str> = None;
    let mut i = 0;
    while i < tokens.len() {
        let token = &tokens[i];
        if matches!(token.as_str(), "AND" | "OR" | "NOT") {
            if !previous_atom || i + 1 == tokens.len() || pending_operator.is_some() {
                return Err(Error::Invalid("misplaced Boolean operator".into()));
            }
            pending_operator = Some(token);
            previous_atom = false;
            i += 1;
            continue;
        }
        if token == "NEAR" || token.starts_with("NEAR/") {
            let distance = token.strip_prefix("NEAR/").unwrap_or("10");
            let distance: u8 = distance
                .parse()
                .map_err(|_| Error::Invalid("NEAR distance must be 1–50".into()))?;
            if !(1..=50).contains(&distance) || !previous_atom || i + 1 == tokens.len() {
                return Err(Error::Invalid(
                    "misplaced NEAR or distance outside 1–50".into(),
                ));
            }
            let next = &tokens[i + 1];
            if matches!(next.as_str(), "AND" | "OR" | "NOT" | "NEAR") || next.starts_with("NEAR/") {
                return Err(Error::Invalid("NEAR requires two words or phrases".into()));
            }
            let last_start = [" AND ", " OR ", " NOT "]
                .iter()
                .filter_map(|op| expression.rfind(op).map(|at| at + op.len()))
                .max()
                .unwrap_or(0);
            let left = expression.split_off(last_start);
            expression.push_str(&format!("NEAR({left} {next}, {distance})"));
            i += 2;
            continue;
        }
        if previous_atom {
            expression.push_str(" AND ");
        } else if let Some(operator) = pending_operator.take() {
            expression.push(' ');
            expression.push_str(operator);
            expression.push(' ');
        }
        expression.push_str(token);
        previous_atom = true;
        i += 1;
    }
    if !previous_atom {
        return Err(Error::Invalid("query ends with an operator".into()));
    }
    Ok(expression)
}
fn flush_word(word: &mut String, terms: &mut Vec<String>) {
    if word.is_empty() {
        return;
    }
    if matches!(word.as_str(), "AND" | "OR" | "NOT" | "NEAR") || word.starts_with("NEAR/") {
        terms.push(word.clone());
        word.clear();
        return;
    }
    let s = word.trim_matches('*');
    if !s.is_empty() {
        let suffix = if word.ends_with('*') && s.len() >= 2 {
            "*"
        } else {
            ""
        };
        terms.push(format!("\"{}\"{suffix}", s.replace('"', "\"\"")));
    }
    word.clear();
}

#[cfg(feature = "embed")]
fn permitted(db: &Db, file_id: i64, path: &str, q: &FindQuery) -> Result<bool> {
    if q.scope.as_ref().is_some_and(|s| !path.starts_with(s)) {
        return Ok(false);
    }
    if q.since.is_some() || q.until.is_some() {
        let mtime: Option<i64> =
            db.conn
                .query_row("SELECT mtime FROM files WHERE id=?1", [file_id], |r| {
                    r.get(0)
                })?;
        if q.since.is_some_and(|v| mtime.unwrap_or(i64::MIN) < v)
            || q.until.is_some_and(|v| mtime.unwrap_or(i64::MAX) > v)
        {
            return Ok(false);
        }
    }
    if q.session.is_some() || q.source.is_some() || q.kind.is_some() || q.status.is_some() {
        let count: i64 = db.conn.query_row(
            "SELECT count(*) FROM events WHERE ref=?1 AND (?2 IS NULL OR session=?2) \
             AND (?3 IS NULL OR source=?3) AND (?4 IS NULL OR kind=?4) AND (?5 IS NULL OR status=?5)",
            rusqlite::params![path, q.session, q.source, q.kind, q.status],
            |r| r.get(0),
        )?;
        return Ok(count > 0);
    }
    Ok(true)
}

fn source_stale(db: &Db, file_id: i64, path: &str) -> Result<bool> {
    let fingerprint: Option<(Option<String>, Option<i64>)> = db
        .conn
        .query_row("SELECT hash,size FROM files WHERE id=?1", [file_id], |r| {
            Ok((r.get(0)?, r.get(1)?))
        })
        .optional()?;
    // An actual indexed file has both fields. Synthetic and migrated legacy
    // rows without a complete source fingerprint have no filesystem proof.
    let Some((Some(stored_hash), Some(stored_size))) = fingerprint else {
        return Ok(false);
    };
    // Bound source verification to the maximum extracted text size. Larger
    // metadata-only rows cannot be proven fresh within the read budget.
    if stored_size < 0 || stored_size as u64 > crate::extract::MAX_TEXT_BYTES {
        return Ok(true);
    }
    let path = std::path::Path::new(path);
    let current = (|| -> std::io::Result<Option<String>> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let file = crate::extract::open_nofollow(path)?;
        let before = file.metadata()?;
        if !before.is_file() || before.len() != stored_size as u64 {
            return Ok(None);
        }
        let mut hasher = blake3::Hasher::new();
        let read = std::io::copy(
            &mut file.take(crate::extract::MAX_TEXT_BYTES + 1),
            &mut hasher,
        )?;
        if read != stored_size as u64 {
            return Ok(None);
        }
        let after = std::fs::symlink_metadata(path)?;
        if !after.is_file()
            || after.len() != before.len()
            || after.dev() != before.dev()
            || after.ino() != before.ino()
            || after.modified()? != before.modified()?
        {
            return Ok(None);
        }
        Ok(Some(hasher.finalize().to_hex().to_string()))
    })();
    Ok(!matches!(current, Ok(Some(hash)) if hash == stored_hash))
}

#[cfg(test)]
mod stale_source_tests {
    use super::*;

    #[test]
    fn raced_fifo_and_oversize_replacements_do_not_block_or_hash_unbounded_content() {
        let dir = std::env::temp_dir().join(format!(
            "argus-stale-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("source.md");
        std::fs::write(&path, "# Source\noldterm\n").unwrap();
        let db = Db::open_memory().unwrap();
        crate::index::index_file(&db, &path).unwrap();
        assert!(!search(&db, "oldterm", 10).unwrap()[0].stale);

        std::fs::rename(&path, dir.join("retained-original.md")).unwrap();
        assert!(std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap()
            .success());
        let fifo_hit = &search(&db, "oldterm", 10).unwrap()[0];
        assert!(fifo_hit.stale);
        assert!(!fifo_hit.snippet.contains("oldterm"));

        std::fs::rename(&path, dir.join("retained-fifo.md")).unwrap();
        std::fs::File::create(&path)
            .unwrap()
            .set_len(crate::extract::MAX_TEXT_BYTES + 1)
            .unwrap();
        let oversized_hit = &search(&db, "oldterm", 10).unwrap()[0];
        assert!(oversized_hit.stale);
        assert!(!oversized_hit.snippet.contains("oldterm"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(feature = "embed")]
const FILTER_SQL: &str = "AND (?2 IS NULL OR substr(f.path,1,length(?2))=?2) \
AND (?3 IS NULL OR f.mtime>=?3) AND (?4 IS NULL OR f.mtime<=?4) \
AND ((?5 IS NULL AND ?6 IS NULL AND ?7 IS NULL AND ?8 IS NULL) OR EXISTS \
(SELECT 1 FROM events e WHERE e.ref=f.path AND (?5 IS NULL OR e.session=?5) \
AND (?6 IS NULL OR e.source=?6) AND (?7 IS NULL OR e.kind=?7) AND (?8 IS NULL OR e.status=?8)))";

// Fusion weights for `find` (ranker version 2), chosen by a parameter sweep on the author's own
// corpus against a fixed golden query set and an independently written held-out set; every term
// is general corpus structure, never a query- or path-specific rule. The sweep data is private,
// so these constants are documented, not reproducible from this repository.
#[cfg(feature = "embed")]
pub const RANKER_VERSION: u32 = 2;
// A small RRF constant preserves the highest-confidence result from each leg.
#[cfg(feature = "embed")]
const RRF_K: f64 = 2.0;
#[cfg(feature = "embed")]
const W_LEXICAL: f64 = 1.0;
#[cfg(feature = "embed")]
const W_ANY_TERM: f64 = 0.5;
#[cfg(feature = "embed")]
const W_VECTOR: f64 = 1.0;
#[cfg(feature = "embed")]
const W_COSINE: f64 = 1.0;
#[cfg(feature = "embed")]
const COSINE_FLOOR: f64 = 0.55;
#[cfg(feature = "embed")]
const W_NAME: f64 = 0.3;
#[cfg(feature = "embed")]
const W_TITLE: f64 = 0.3;
#[cfg(feature = "embed")]
const W_CLASS: f64 = 0.3;
#[cfg(feature = "embed")]
const W_NON_PROSE: f64 = 0.2;
/// Two files sharing at least this fraction of the smaller file's chunk texts are
/// near-duplicates (for example a review snapshot of a standard).
#[cfg(feature = "embed")]
const NEAR_DUPLICATE: f64 = 0.6;
/// Near-duplicate grouping covers the best-ranked groups only, bounding the work.
#[cfg(feature = "embed")]
const NEAR_DUPLICATE_WINDOW: usize = 200;
#[cfg(feature = "embed")]
const CHUNK_CANDIDATES: i64 = 2000;
#[cfg(feature = "embed")]
const FILE_CANDIDATES: i64 = 1000;
#[cfg(feature = "embed")]
const VECTOR_CANDIDATES: usize = 1000;
#[cfg(feature = "embed")]
const ANY_TERM_MAX: usize = 16;

const STOPWORDS: &[&str] = &[
    "the", "and", "for", "what", "where", "which", "how", "with", "from", "this", "that", "are",
    "was", "were", "does", "did", "about", "into", "its", "our", "can", "has", "had", "when",
    "who", "why", "than", "then", "them", "they", "there", "their", "should", "would", "could",
    "must", "may", "might", "will", "shall", "not", "only", "also", "any", "all", "each", "every",
    "some", "such", "very", "just", "been", "being", "have", "having", "one",
];

/// Content words of a query: lower-case word runs longer than two characters,
/// stopwords removed, first occurrence order.
pub fn content_terms(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for word in text.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        let w = word.to_lowercase();
        if w.chars().count() > 2 && !STOPWORDS.contains(&w.as_str()) && !out.contains(&w) {
            out.push(w);
        }
    }
    out
}

/// Document class from the configured path conventions (`crate::config::ClassRules`): a
/// standard or front door should outrank a scratch copy of the same words, and a finished record
/// should rank below the live document it was about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DocClass {
    /// Standards, policies, front doors, help and command references.
    Authority,
    /// Ordinary project or reference material.
    Ordinary,
    /// Completed or deferred task and fix records.
    Record,
    /// Review evidence, snapshots, session logs, archives and scratch copies.
    Snapshot,
}

impl DocClass {
    /// The class of `path` under the configured rules.
    pub fn of(path: &str) -> Self {
        Self::of_with(&crate::config::get().ranking, path)
    }

    pub fn of_with(rules: &crate::config::ClassRules, path: &str) -> Self {
        let parts: Vec<&str> = path.split('/').collect();
        let (dirs, name) = parts.split_at(parts.len().saturating_sub(1));
        let name = name.first().copied().unwrap_or("");
        let markdown = name.ends_with(".md");
        let snapshot_dir = dirs.iter().any(|d| {
            rules.snapshot_dirs.iter().any(|s| s == d)
                || rules
                    .snapshot_dir_suffixes
                    .iter()
                    .any(|s| d.ends_with(s.as_str()))
        });
        let marker = rules.snapshot_markers.iter().any(|marker| {
            path.match_indices(marker.as_str()).any(|(at, m)| {
                path[at + m.len()..]
                    .chars()
                    .next()
                    .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
            })
        });
        let scratch = markdown
            && rules
                .scratch_prefix
                .as_deref()
                .is_some_and(|p| !p.is_empty() && name.starts_with(p));
        if snapshot_dir || marker || scratch {
            return DocClass::Snapshot;
        }
        if rules.record_paths.iter().any(|p| path.contains(p.as_str())) {
            return DocClass::Record;
        }
        let parent = dirs.join("/");
        let command_reference = markdown
            && rules
                .authority_parents
                .iter()
                .any(|p| parent == *p || parent.ends_with(&format!("/{p}")));
        if rules
            .authority_paths
            .iter()
            .any(|p| path.contains(p.as_str()))
            || rules.authority_names.iter().any(|n| n == name)
            || command_reference
        {
            return DocClass::Authority;
        }
        DocClass::Ordinary
    }
    fn weight(self) -> f64 {
        match self {
            DocClass::Authority => 1.0,
            DocClass::Ordinary => 0.0,
            DocClass::Record => -0.5,
            DocClass::Snapshot => -1.0,
        }
    }
    fn label(self) -> &'static str {
        match self {
            DocClass::Authority => "standard/policy/front door",
            DocClass::Ordinary => "ordinary document",
            DocClass::Record => "completed task or fix record",
            DocClass::Snapshot => "review evidence or snapshot copy",
        }
    }
}

/// Files without a prose extension (`.md`, `.txt` or none) are code or data.
pub fn is_non_prose(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    match name.rfind('.') {
        None => false,
        Some(at) => !matches!(name[at..].to_lowercase().as_str(), ".md" | ".txt"),
    }
}

#[cfg(feature = "embed")]
/// File-name words with a leading `yymmdd-` or `yymmdd-hhmmss-` date removed.
fn name_words(path: &str) -> std::collections::HashSet<String> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let stem = match name.rfind('.') {
        Some(at) => &name[..at],
        None => name,
    };
    let stem = stem.to_lowercase();
    let bytes = stem.as_bytes();
    let digits = |from: usize, n: usize| {
        bytes.len() >= from + n && bytes[from..from + n].iter().all(u8::is_ascii_digit)
    };
    let mut rest = stem.as_str();
    if digits(0, 6) && bytes.get(6) == Some(&b'-') {
        rest = &stem[7..];
        if digits(7, 6) && bytes.get(13) == Some(&b'-') {
            rest = &stem[14..];
        }
    }
    rest.split(|c: char| !(c.is_ascii_lowercase() || c.is_ascii_digit()))
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(feature = "embed")]
fn coverage(words: &std::collections::HashSet<String>, terms: &[String]) -> f64 {
    if terms.is_empty() {
        return 0.0;
    }
    terms.iter().filter(|t| words.contains(*t)).count() as f64 / terms.len() as f64
}

#[cfg(feature = "embed")]
#[derive(Default, Clone)]
struct Signals {
    path: String,
    strict_chunk: Option<(usize, i64)>,
    strict_file: Option<usize>,
    any_chunk: Option<(usize, i64)>,
    any_file: Option<usize>,
    vector: Option<(usize, i64, f32)>,
}

#[cfg(feature = "embed")]
fn rr(rank: Option<usize>) -> f64 {
    rank.map_or(0.0, |r| 1.0 / (RRF_K + r as f64))
}

#[cfg(feature = "embed")]
fn file_title(db: &Db, file_id: i64) -> Result<String> {
    let heading: Option<String> = db
        .conn
        .query_row(
            "SELECT heading FROM chunk WHERE file_id=?1 AND ord<=2 AND heading!='' \
             ORDER BY ord LIMIT 1",
            [file_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(heading
        .map(|h| h.split(" / ").next().unwrap_or("").to_string())
        .unwrap_or_default())
}

#[cfg(feature = "embed")]
fn chunk_hashes(db: &Db, file_id: i64) -> Result<std::collections::HashSet<String>> {
    let mut st = db
        .conn
        .prepare_cached("SELECT text_hash FROM chunk WHERE file_id=?1")?;
    let rows = st.query_map([file_id], |r| r.get::<_, String>(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Run one FTS leg and record each file's first (best) rank.
#[cfg(feature = "embed")]
fn lexical_leg(
    db: &Db,
    q: &FindQuery,
    expression: &str,
    chunks: bool,
    signals: &mut HashMap<i64, Signals>,
    any_term: bool,
) -> Result<()> {
    let sql = if chunks {
        format!(
            "SELECT c.file_id,f.path,c.id FROM chunk_fts JOIN chunk c ON c.id=chunk_fts.rowid \
             JOIN files f ON f.id=c.file_id WHERE chunk_fts MATCH ?1 {FILTER_SQL} \
             ORDER BY bm25(chunk_fts,4.0,1.0),c.id LIMIT {CHUNK_CANDIDATES}"
        )
    } else {
        format!(
            "SELECT x.file_id,f.path,0 FROM files_fts x JOIN files f ON f.id=x.file_id \
             WHERE files_fts MATCH ?1 {FILTER_SQL} \
             ORDER BY bm25(files_fts,4.0,1.0),x.file_id LIMIT {FILE_CANDIDATES}"
        )
    };
    let mut st = db.conn.prepare(&sql)?;
    let rows = st.query_map(
        rusqlite::params![
            expression, q.scope, q.since, q.until, q.session, q.source, q.kind, q.status
        ],
        |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        },
    )?;
    let mut seen = std::collections::HashSet::new();
    for row in rows {
        let (file_id, path, chunk_id) = row?;
        if seen.contains(&file_id) || !permitted(db, file_id, &path, q)? {
            continue;
        }
        seen.insert(file_id);
        let rank = seen.len();
        let s = signals.entry(file_id).or_default();
        s.path = path;
        match (chunks, any_term) {
            (true, false) => s.strict_chunk = Some((rank, chunk_id)),
            (false, false) => s.strict_file = Some(rank),
            (true, true) => s.any_chunk = Some((rank, chunk_id)),
            (false, true) => s.any_file = Some(rank),
        }
    }
    Ok(())
}

#[cfg(feature = "embed")]
#[derive(Clone, Copy, PartialEq)]
enum SnippetFrom {
    Strict(i64),
    StrictFile,
    AnyTerm(i64),
    AnyTermFile,
    Vector(i64),
    None,
}

/// One scored file: the hit, where its snippet comes from, and its document class.
#[cfg(feature = "embed")]
type Scored = (FindHit, SnippetFrom, DocClass);

/// One file-level hybrid query (ranker version 2). Strict and any-term FTS5 legs
/// over chunks and whole files, plus the chunk vector leg, are each reduced to
/// per-file ranks and fused with weighted RRF; a cosine bonus, file-name and
/// title term coverage, the document class and a non-prose penalty adjust the
/// score. Content-identical files group as `copies`; near-duplicates among the
/// best groups collapse as `similar`. With no embedder the lexical legs remain
/// and the response marks vector degradation.
#[cfg(feature = "embed")]
pub fn find(db: &Db, q: &FindQuery, embedder: Option<&crate::embed::Embedder>) -> Result<FindPage> {
    q.validate()?;
    let expression = safe_match(&q.text)?;
    let terms = content_terms(&q.text);
    let any_expression = (!terms.is_empty()).then(|| {
        terms
            .iter()
            .take(ANY_TERM_MAX)
            .map(|t| format!("\"{}\"", t.replace('"', "\"\"")))
            .collect::<Vec<_>>()
            .join(" OR ")
    });
    let mut signals: HashMap<i64, Signals> = HashMap::new();
    lexical_leg(db, q, &expression, true, &mut signals, false)?;
    // The file index also tokenises paths: a backstop for filename-focused queries.
    lexical_leg(db, q, &expression, false, &mut signals, false)?;
    if let Some(any) = any_expression.as_deref() {
        lexical_leg(db, q, any, true, &mut signals, true)?;
        lexical_leg(db, q, any, false, &mut signals, true)?;
    }
    // The chunk_vec primary key permits one row per chunk/model and its foreign
    // key guarantees a parent chunk, so the count difference is the exact
    // number of chunks still awaiting this model. Avoid a correlated lookup
    // over every chunk on every find request.
    let (vectors, chunks): (i64, i64) = db.conn.query_row(
        "SELECT (SELECT count(*) FROM chunk_vec WHERE model=?1), (SELECT count(*) FROM chunk)",
        [crate::embed::MODEL],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let pending = chunks - vectors;
    let mut degraded = embedder.is_none() || vectors == 0 || pending > 0;
    let mut vector_backend = "exact scan";
    if let Some(model) = embedder {
        match vector_leg(db, q, model, &mut signals)? {
            Some(backend) => vector_backend = backend,
            None => degraded = true,
        }
    }
    let mut scored: Vec<Scored> = Vec::with_capacity(signals.len());
    for (file_id, s) in signals {
        scored.push(score_file(db, file_id, s, &terms, vector_backend)?);
    }
    let order = |a: &Scored, b: &Scored| {
        b.0.score
            .total_cmp(&a.0.score)
            .then(a.0.path.cmp(&b.0.path))
            .then(a.0.file_id.cmp(&b.0.file_id))
    };
    let mut ordered = group_identical(db, scored)?;
    ordered.sort_by(order);
    // Near-duplicate collapse over the best groups only; the rest keep their order after them.
    let window = ordered.len().min(NEAR_DUPLICATE_WINDOW);
    let tail = ordered.split_off(window);
    let mut ordered = collapse_near_duplicates(db, ordered)?;
    ordered.sort_by(order);
    ordered.extend(tail);
    let total = ordered.len() as i64;
    let mut page: Vec<Scored> = ordered
        .into_iter()
        .skip(q.offset as usize)
        .take(q.limit as usize)
        .collect();
    let any = any_expression.as_deref().unwrap_or("");
    for (hit, snippet_from, _) in &mut page {
        hit.similar.sort();
        hit.copies = admitted_copies(db, q, hit)?;
        hit.stale = source_stale(db, hit.file_id, &hit.path)?;
        if hit.stale {
            hit.snippet = "[source changed since indexing]".into();
            hit.explanation
                .push_str("; source changed since indexing, indexed text hidden");
            continue;
        }
        hit.snippet = snippet(db, hit.file_id, *snippet_from, &expression, any)?;
    }
    Ok(FindPage {
        hits: page.into_iter().map(|(hit, _, _)| hit).collect(),
        total,
        limit: q.limit,
        offset: q.offset,
        vector_degraded: degraded,
    })
}

/// Run the vector leg and record each file's best chunk rank. Returns the backend that
/// answered (`ANN sidecar` or `exact scan`), or `None` when the query could not be embedded.
#[cfg(feature = "embed")]
fn vector_leg(
    db: &Db,
    q: &FindQuery,
    model: &crate::embed::Embedder,
    signals: &mut HashMap<i64, Signals>,
) -> Result<Option<&'static str>> {
    let Ok(query_vector) = model.embed_query(&q.text) else {
        return Ok(None);
    };
    let mut permitted_cache = HashMap::<i64, bool>::new();
    let has_filters = q.scope.is_some()
        || q.session.is_some()
        || q.source.is_some()
        || q.kind.is_some()
        || q.status.is_some()
        || q.since.is_some()
        || q.until.is_some();
    // ANN is an optional projection for unfiltered reads. Filtered source
    // queries retain exact filter-before-limit behavior, including narrow
    // time and event scopes. A stale/missing/corrupt sidecar falls back exact.
    let ann_hits = if has_filters {
        None
    } else {
        crate::ann::search(db, &query_vector, VECTOR_CANDIDATES)
    };
    let backend = if ann_hits.is_some() {
        "ANN sidecar"
    } else {
        "exact scan"
    };
    let vhits = match ann_hits {
        Some(hits) => hits,
        None => crate::embed::search_chunks_by_vector_where(
            db,
            &query_vector,
            VECTOR_CANDIDATES,
            |id, path| {
                if let Some(ok) = permitted_cache.get(&id) {
                    return Ok(*ok);
                }
                let ok = permitted(db, id, path, q)?;
                permitted_cache.insert(id, ok);
                Ok(ok)
            },
        )?,
    };
    let mut vector_files = std::collections::HashSet::new();
    for v in vhits {
        if vector_files.contains(&v.file_id) || !permitted(db, v.file_id, &v.path, q)? {
            continue;
        }
        vector_files.insert(v.file_id);
        let s = signals.entry(v.file_id).or_default();
        s.path = v.path;
        s.vector = Some((vector_files.len(), v.chunk_id, v.score));
    }
    Ok(Some(backend))
}

/// Fuse one file's leg ranks and adjustments into a scored hit with its explanation.
#[cfg(feature = "embed")]
fn score_file(
    db: &Db,
    file_id: i64,
    s: Signals,
    terms: &[String],
    vector_backend: &str,
) -> Result<Scored> {
    let strict_rank = match (s.strict_chunk.map(|x| x.0), s.strict_file) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let any_rank = match (s.any_chunk.map(|x| x.0), s.any_file) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let lexical = W_LEXICAL * rr(strict_rank);
    let any_term = W_ANY_TERM * rr(any_rank);
    let vector = W_VECTOR * rr(s.vector.map(|v| v.0));
    let cosine = s.vector.map_or(0.0, |v| f64::from(v.2));
    let cosine_bonus = W_COSINE * (cosine - COSINE_FLOOR).max(0.0);
    let name = W_NAME * coverage(&name_words(&s.path), terms);
    let title_words: std::collections::HashSet<String> = content_terms(&file_title(db, file_id)?)
        .into_iter()
        .collect();
    let title = W_TITLE * coverage(&title_words, terms);
    let class = DocClass::of(&s.path);
    let class_term = W_CLASS * class.weight();
    let non_prose = if is_non_prose(&s.path) {
        W_NON_PROSE
    } else {
        0.0
    };
    let score = lexical + any_term + vector + cosine_bonus + name + title + class_term - non_prose;
    let mut parts = Vec::new();
    if let Some(r) = strict_rank {
        parts.push(format!("all-terms FTS5 BM25 rank {r} +{lexical:.3}"));
    }
    if let Some(r) = any_rank {
        parts.push(format!("any-term FTS5 rank {r} +{any_term:.3}"));
    }
    if let Some((r, _, c)) = s.vector {
        parts.push(format!(
            "vector rank {r} (cosine {c:.3}, {vector_backend}) +{vector:.3}"
        ));
        if cosine_bonus > 0.0 {
            parts.push(format!("cosine above {COSINE_FLOOR} +{cosine_bonus:.3}"));
        }
    }
    if name > 0.0 {
        parts.push(format!("query words in file name +{name:.3}"));
    }
    if title > 0.0 {
        parts.push(format!("query words in title +{title:.3}"));
    }
    if class_term != 0.0 {
        parts.push(format!("{} {class_term:+.3}", class.label()));
    }
    if non_prose > 0.0 {
        parts.push(format!("code or data file -{non_prose:.3}"));
    }
    let snippet_from = if let Some((_, c)) = s.strict_chunk {
        SnippetFrom::Strict(c)
    } else if s.strict_file.is_some() {
        SnippetFrom::StrictFile
    } else if let Some((_, c)) = s.any_chunk {
        SnippetFrom::AnyTerm(c)
    } else if s.any_file.is_some() {
        SnippetFrom::AnyTermFile
    } else if let Some((_, c, _)) = s.vector {
        SnippetFrom::Vector(c)
    } else {
        SnippetFrom::None
    };
    let chunk_id = match snippet_from {
        SnippetFrom::Strict(c) | SnippetFrom::AnyTerm(c) | SnippetFrom::Vector(c) => Some(c),
        _ => None,
    };
    Ok((
        FindHit {
            file_id,
            path: s.path,
            copies: Vec::new(),
            similar: Vec::new(),
            chunk_id,
            snippet: String::new(),
            score,
            explanation: format!(
                "score {score:.3} = {}; ranker v{RANKER_VERSION}, RRF k={RRF_K}",
                parts.join("; ")
            ),
            lexical_rank: strict_rank,
            vector_rank: s.vector.map(|v| v.0),
            stale: false,
        },
        snippet_from,
        class,
    ))
}

/// Content-identical paths represent one result: keep the best-scored (then first by path)
/// file of each content hash. The copies are listed later, for the returned page only.
#[cfg(feature = "embed")]
fn group_identical(db: &Db, scored: Vec<Scored>) -> Result<Vec<Scored>> {
    let mut groups: HashMap<String, Scored> = HashMap::new();
    for item in scored {
        let hash: Option<String> = db.conn.query_row(
            "SELECT hash FROM files WHERE id=?1",
            [item.0.file_id],
            |r| r.get(0),
        )?;
        let key = hash.unwrap_or_else(|| format!("file:{}", item.0.file_id));
        let group = groups.entry(key).or_insert_with(|| item.clone());
        // exact equality is the deliberate tie: the path then decides, so the order is stable
        if item.0.score > group.0.score
            || (item.0.score == group.0.score && item.0.path < group.0.path)
        {
            *group = item;
        }
    }
    Ok(groups.into_values().collect())
}

/// Near-duplicate collapse over ordered groups: a later file sharing most of its chunk texts
/// with a kept result joins it; the higher document class represents the group and keeps the
/// better score. Each file needs at least two chunks so a single shared boilerplate chunk
/// never merges unrelated files.
#[cfg(feature = "embed")]
fn collapse_near_duplicates(db: &Db, ordered: Vec<Scored>) -> Result<Vec<Scored>> {
    let mut kept: Vec<(Scored, std::collections::HashSet<String>)> = Vec::new();
    for item in ordered {
        let hashes = chunk_hashes(db, item.0.file_id)?;
        let near = (hashes.len() >= 2)
            .then(|| {
                kept.iter().position(|(_, other)| {
                    other.len() >= 2
                        && hashes.intersection(other).count() as f64
                            / hashes.len().min(other.len()) as f64
                            >= NEAR_DUPLICATE
                })
            })
            .flatten();
        match near {
            Some(at) => {
                let (rep, rep_hashes) = &mut kept[at];
                if item.2.weight() > rep.2.weight() {
                    let mut promoted = item.clone();
                    promoted.0.score = rep.0.score;
                    // The reported score is the group's; the explanation leads with
                    // that equation and keeps this file's own components after it.
                    promoted.0.explanation = format!(
                        "score {:.3} = score of the near-duplicate group this file represents \
                         (a higher document class than its leader); own {}",
                        rep.0.score, promoted.0.explanation
                    );
                    promoted.0.similar = std::mem::take(&mut rep.0.similar);
                    promoted.0.similar.push(rep.0.path.clone());
                    *rep = promoted;
                } else {
                    rep.0.similar.push(item.0.path.clone());
                }
                rep_hashes.extend(hashes);
            }
            None => kept.push((item, hashes)),
        }
    }
    Ok(kept.into_iter().map(|(item, _)| item).collect())
}

/// Every other admitted path with the same content as `hit`, ordered by path.
#[cfg(feature = "embed")]
fn admitted_copies(db: &Db, q: &FindQuery, hit: &FindHit) -> Result<Vec<String>> {
    let hash: Option<String> =
        db.conn
            .query_row("SELECT hash FROM files WHERE id=?1", [hit.file_id], |r| {
                r.get(0)
            })?;
    let mut copies = Vec::new();
    if let Some(hash) = hash {
        let mut st = db
            .conn
            .prepare("SELECT id,path FROM files WHERE hash=?1 ORDER BY path")?;
        let rows = st.query_map([hash], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
        })?;
        for row in rows {
            let (id, path) = row?;
            if path != hit.path && permitted(db, id, &path, q)? {
                copies.push(path);
            }
        }
    }
    Ok(copies)
}

/// The snippet for one hit, from the leg that ranked it: FTS5 highlights for a lexical leg
/// (strict expression, else the any-term one), the chunk's opening text for the vector leg.
#[cfg(feature = "embed")]
fn snippet(
    db: &Db,
    file_id: i64,
    from: SnippetFrom,
    expression: &str,
    any: &str,
) -> Result<String> {
    Ok(match from {
        SnippetFrom::Strict(chunk_id) | SnippetFrom::AnyTerm(chunk_id) => {
            let expr = if matches!(from, SnippetFrom::Strict(_)) {
                expression
            } else {
                any
            };
            db.conn.query_row(
                "SELECT snippet(chunk_fts,1,'[',']','…',18) FROM chunk_fts \
                 WHERE rowid=?1 AND chunk_fts MATCH ?2",
                rusqlite::params![chunk_id, expr],
                |r| r.get(0),
            )?
        }
        SnippetFrom::StrictFile | SnippetFrom::AnyTermFile => {
            let expr = if matches!(from, SnippetFrom::StrictFile) {
                expression
            } else {
                any
            };
            db.conn.query_row(
                "SELECT snippet(files_fts,2,'[',']','…',18) FROM files_fts \
                 WHERE rowid=?1 AND files_fts MATCH ?2",
                rusqlite::params![file_id, expr],
                |r| r.get(0),
            )?
        }
        SnippetFrom::Vector(chunk_id) => {
            let text: String =
                db.conn
                    .query_row("SELECT text FROM chunk WHERE id=?1", [chunk_id], |r| {
                        r.get(0)
                    })?;
            text.chars().take(240).collect()
        }
        SnippetFrom::None => String::new(),
    })
}

#[cfg(test)]
mod hybrid_tests {
    use super::*;

    #[test]
    fn ordinary_punctuation_and_phrase_are_safe() {
        assert_eq!(
            safe_match("high-stakes owner's note").unwrap(),
            "\"high\" AND \"stakes\" AND \"owner\" AND \"note\""
        );
        assert_eq!(safe_match("\"first second\"").unwrap(), "\"first second\"");
        assert_eq!(
            safe_match("first OR second").unwrap(),
            "\"first\" OR \"second\""
        );
        assert_eq!(
            safe_match("first NOT second").unwrap(),
            "\"first\" NOT \"second\""
        );
        assert_eq!(
            safe_match("first NEAR/5 second").unwrap(),
            "NEAR(\"first\" \"second\", 5)"
        );
        assert!(safe_match("first OR").is_err());
        assert!(safe_match("first NEAR/51 second").is_err());
        assert!(safe_match("\"unterminated").is_err());
        assert!(safe_match("--").is_err());
    }

    #[test]
    fn legacy_search_uses_safe_parser() {
        let db = Db::open_memory().unwrap();
        db.conn
            .execute(
                "INSERT INTO files(id,path,indexed_at) VALUES (1,'/fixture.md',0)",
                [],
            )
            .unwrap();
        db.conn.execute("INSERT INTO files_fts(rowid,file_id,path,body) VALUES (1,1,'/fixture.md','high stakes owner note first second')",[]).unwrap();
        assert_eq!(
            search(&db, "high-stakes owner's note", 10).unwrap().len(),
            1
        );
        assert_eq!(search(&db, "first NEAR/5 second", 10).unwrap().len(), 1);
        assert_eq!(search(&db, "first OR missing", 10).unwrap().len(), 1);
        assert!(search(&db, "first OR", 10).is_err());
    }

    #[test]
    fn arbitrary_query_punctuation_never_surfaces_sqlite_syntax() {
        let db = Db::open_memory().unwrap();
        db.conn
            .execute(
                "INSERT INTO files(id,path,indexed_at) VALUES (1,'/fixture.md',0)",
                [],
            )
            .unwrap();
        db.conn.execute("INSERT INTO files_fts(rowid,file_id,path,body) VALUES (1,1,'/fixture.md','alpha beta gamma')",[]).unwrap();
        let alphabet: Vec<char> = "abc AND OR NOT NEAR/5 *-():'\"/".chars().collect();
        let mut state = 0x4147_5553u64;
        for _ in 0..2_000 {
            let mut query = String::new();
            for _ in 0..32 {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                query.push(alphabet[(state as usize) % alphabet.len()]);
            }
            match search(&db, &query, 10) {
                Ok(_) | Err(Error::Invalid(_)) => {}
                Err(other) => panic!("unexpected query error: {other}"),
            }
        }
    }

    #[cfg(feature = "embed")]
    #[test]
    fn lexical_fallback_filters_and_stable_order() {
        let db = Db::open_memory().unwrap();
        for (id, path, text) in [
            (1, "/a/one.md", "# Atlas\nblue compass"),
            (2, "/b/two.md", "# Atlas\nblue compass"),
        ] {
            db.conn.execute("INSERT INTO files(id,path,hash,indexed_at,mtime,extractor_version) VALUES (?1,?2,?3,0,10,2)",rusqlite::params![id,path,format!("hash{id}")]).unwrap();
            db.conn
                .execute(
                    "INSERT INTO files_fts(rowid,file_id,path,body) VALUES (?1,?1,?2,?3)",
                    rusqlite::params![id, path, text],
                )
                .unwrap();
            crate::chunk::sync_file(&db, id).unwrap();
        }
        let q = FindQuery {
            text: "blue compass".into(),
            limit: 1,
            offset: 0,
            scope: None,
            session: None,
            source: None,
            kind: None,
            status: None,
            since: None,
            until: None,
        };
        let p = find(&db, &q, None).unwrap();
        assert_eq!(p.total, 2);
        assert!(p.vector_degraded);
        assert_eq!(p.hits[0].path, "/a/one.md");
        assert!(p.hits[0].snippet.contains("[blue]"));
        let p2 = find(
            &db,
            &FindQuery {
                offset: 1,
                ..q.clone()
            },
            None,
        )
        .unwrap();
        assert_eq!(p2.hits[0].path, "/b/two.md");
        let f = find(
            &db,
            &FindQuery {
                scope: Some("/b/".into()),
                ..q
            },
            None,
        )
        .unwrap();
        assert_eq!(f.total, 1);
    }

    #[cfg(feature = "embed")]
    #[test]
    fn file_fts_backstop_materializes_only_page_snippets() {
        let db = Db::open_memory().unwrap();
        db.conn
            .execute(
                "INSERT INTO files(id,path,indexed_at) VALUES (1,'/legacy.md',0)",
                [],
            )
            .unwrap();
        db.conn.execute("INSERT INTO files_fts(rowid,file_id,path,body) VALUES (1,1,'/legacy.md','uniquelegacyword')",[]).unwrap();
        let page = find(
            &db,
            &FindQuery {
                text: "uniquelegacyword".into(),
                limit: 10,
                offset: 0,
                scope: None,
                session: None,
                source: None,
                kind: None,
                status: None,
                since: None,
                until: None,
            },
            None,
        )
        .unwrap();
        assert_eq!(page.hits.len(), 1);
        assert!(page.hits[0].snippet.contains("[uniquelegacyword]"));
    }

    #[cfg(feature = "embed")]
    #[test]
    fn duplicate_content_is_grouped() {
        let db = Db::open_memory().unwrap();
        for (id, path) in [(1, "/a.md"), (2, "/b.md")] {
            db.conn
                .execute(
                    "INSERT INTO files(id,path,hash,indexed_at) VALUES (?1,?2,'same',0)",
                    rusqlite::params![id, path],
                )
                .unwrap();
            db.conn.execute("INSERT INTO files_fts(rowid,file_id,path,body) VALUES (?1,?1,?2,'common words')",rusqlite::params![id,path]).unwrap();
            crate::chunk::sync_file(&db, id).unwrap();
        }
        let q = FindQuery {
            text: "common words".into(),
            limit: 10,
            offset: 0,
            scope: None,
            session: None,
            source: None,
            kind: None,
            status: None,
            since: None,
            until: None,
        };
        let page = find(&db, &q, None).unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.hits[0].copies.len(), 1);
    }

    #[cfg(feature = "embed")]
    #[test]
    fn filters_before_lexical_candidate_limit() {
        let db = Db::open_memory().unwrap();
        let tx = db.conn.unchecked_transaction().unwrap();
        for id in 1..=1001i64 {
            let path = if id == 1001 {
                "/target/only.md".to_string()
            } else {
                format!("/other/{id:04}.md")
            };
            tx.execute(
                "INSERT INTO files(id,path,hash,mtime,indexed_at) VALUES (?1,?2,?3,10,0)",
                rusqlite::params![id, path, format!("hash{id}")],
            )
            .unwrap();
            tx.execute("INSERT INTO chunk(id,file_id,ord,start_byte,end_byte,heading,text,text_hash,chunker_version,extractor_version) VALUES (?1,?1,0,0,5,'','alpha',?2,1,1)",rusqlite::params![id,"a".repeat(64)]).unwrap();
        }
        tx.commit().unwrap();
        let q = FindQuery {
            text: "alpha".into(),
            limit: 10,
            offset: 0,
            scope: Some("/target/".into()),
            session: None,
            source: None,
            kind: None,
            status: None,
            since: None,
            until: None,
        };
        let page = find(&db, &q, None).unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.hits[0].path, "/target/only.md");
    }
}

#[cfg(test)]
mod class_tests {
    use super::DocClass;

    #[test]
    fn document_classes_follow_the_configured_conventions() {
        // the unit-test configuration (`crate::config::Config::fixture`)
        let c = DocClass::of;
        assert_eq!(c("/srv/p/ops/std/task.md"), DocClass::Authority);
        assert_eq!(c("/srv/p/README.md"), DocClass::Authority);
        assert_eq!(c("/srv/p/ops/cmd/backup.md"), DocClass::Authority);
        assert_eq!(c("/srv/p/ops/cmd/sub/backup.md"), DocClass::Ordinary);
        assert_eq!(c("/srv/p/tasks/done/old-task.md"), DocClass::Record);
        assert_eq!(c("/srv/p/review/round-1.md"), DocClass::Snapshot);
        assert_eq!(c("/srv/p/build-pre/notes.md"), DocClass::Snapshot);
        assert_eq!(c("/srv/p/notes/policy-before.md"), DocClass::Snapshot);
        assert_eq!(c("/srv/p/notes/policy-beforehand.md"), DocClass::Ordinary);
        assert_eq!(c("/srv/p/tmp-scratch.md"), DocClass::Snapshot);
        assert_eq!(c("/srv/p/notes/plan.md"), DocClass::Ordinary);
    }

    #[test]
    fn empty_rules_make_every_document_ordinary() {
        let none = crate::config::ClassRules::default();
        for p in [
            "/a/README.md",
            "/a/review/x.md",
            "/a/tmp.md",
            "/a/x-before.md",
        ] {
            assert_eq!(DocClass::of_with(&none, p), DocClass::Ordinary, "{p}");
        }
    }
}
