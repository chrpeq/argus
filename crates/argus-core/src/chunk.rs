//! Deterministic, rebuildable chunks of the redacted `files_fts` body.

use crate::{Db, Result};
use rusqlite::OptionalExtension;

pub const VERSION: i64 = 1;
pub const MAX_BYTES: usize = 1800;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Piece {
    pub start_byte: usize,
    pub end_byte: usize,
    pub heading: String,
    pub text: String,
}

/// Byte offsets refer to the stored, redacted UTF-8 body, not source file bytes.
pub fn split(body: &str) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut headings: Vec<String> = Vec::new();
    let mut start = 0usize;
    let mut cursor = 0usize;
    let mut heading = String::new();
    for line in body.split_inclusive('\n') {
        let trimmed = line.trim();
        let level = trimmed.bytes().take_while(|b| *b == b'#').count();
        let is_heading = (1..=6).contains(&level) && trimmed.as_bytes().get(level) == Some(&b' ');
        if is_heading {
            push_range(body, start, cursor, &heading, &mut out);
            headings.truncate(level - 1);
            while headings.len() < level - 1 {
                headings.push(String::new());
            }
            headings.push(trimmed[level..].trim().to_string());
            heading = headings
                .iter()
                .filter(|s| !s.is_empty())
                .cloned()
                .collect::<Vec<_>>()
                .join(" / ");
            start = cursor;
        }
        if cursor + line.len() - start > MAX_BYTES && cursor > start {
            push_range(body, start, cursor, &heading, &mut out);
            start = cursor;
        }
        cursor += line.len();
    }
    push_range(body, start, body.len(), &heading, &mut out);
    out
}

fn push_range(body: &str, mut start: usize, end: usize, heading: &str, out: &mut Vec<Piece>) {
    while start < end {
        let mut stop = (start + MAX_BYTES).min(end);
        while !body.is_char_boundary(stop) {
            stop -= 1;
        }
        if stop == start {
            break;
        }
        let text = &body[start..stop];
        if !text.trim().is_empty() {
            out.push(Piece {
                start_byte: start,
                end_byte: stop,
                heading: heading.into(),
                text: text.into(),
            });
        }
        start = stop;
    }
}

/// Sync one file after its text changes. Unchanged chunk text retains its id and vector.
pub fn sync_file(db: &Db, file_id: i64) -> Result<usize> {
    let row: Option<(String, i64)> = db
        .conn
        .query_row(
            "SELECT x.body, coalesce(f.extractor_version,0) FROM files_fts x \
             JOIN files f ON f.id=x.file_id WHERE x.file_id=?1",
            [file_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let pieces = row
        .as_ref()
        .map(|(body, _)| split(body))
        .unwrap_or_default();
    let extractor = row.as_ref().map(|(_, v)| *v).unwrap_or(0);
    let tx = db.conn.unchecked_transaction()?;
    let mut changed = false;
    for (ord, piece) in pieces.iter().enumerate() {
        let hash = blake3::hash(piece.text.as_bytes()).to_hex().to_string();
        tx.execute(
            "INSERT INTO chunk(file_id,ord,start_byte,end_byte,heading,text,text_hash, \
             chunker_version,extractor_version) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9) \
             ON CONFLICT(file_id,ord) DO UPDATE SET start_byte=excluded.start_byte, \
             end_byte=excluded.end_byte,heading=excluded.heading,text=excluded.text, \
             text_hash=excluded.text_hash,chunker_version=excluded.chunker_version, \
             extractor_version=excluded.extractor_version \
             WHERE chunk.text_hash<>excluded.text_hash OR chunk.heading<>excluded.heading \
             OR chunk.start_byte<>excluded.start_byte OR chunk.end_byte<>excluded.end_byte \
             OR chunk.chunker_version<>excluded.chunker_version \
             OR chunk.extractor_version<>excluded.extractor_version",
            rusqlite::params![
                file_id,
                ord as i64,
                piece.start_byte as i64,
                piece.end_byte as i64,
                piece.heading,
                piece.text,
                hash,
                VERSION,
                extractor
            ],
        )?;
        // A vector represents text plus heading context. An UPDATE trigger refreshed FTS;
        // the vector is dropped only when the row actually changed.
        if tx.changes() > 0 {
            changed = true;
            tx.execute(
                "DELETE FROM chunk_vec WHERE chunk_id=(SELECT id FROM chunk WHERE file_id=?1 AND ord=?2)",
                rusqlite::params![file_id, ord as i64],
            )?;
        }
    }
    if tx.execute(
        "DELETE FROM chunk WHERE file_id=?1 AND ord>=?2",
        rusqlite::params![file_id, pieces.len() as i64],
    )? > 0
    {
        changed = true;
    }
    #[cfg(feature = "embed")]
    if changed {
        crate::ann::bump_revision(&tx)?;
    }
    #[cfg(not(feature = "embed"))]
    let _ = changed;
    tx.commit()?;
    Ok(pieces.len())
}

/// Backfill or repair missing/outdated chunks in bounded batches. Safe to resume.
pub fn sync_pending(db: &Db, batch: usize) -> Result<usize> {
    let ids: Vec<i64> = {
        let mut stmt = db.conn.prepare(
            "SELECT x.file_id FROM files_fts x JOIN files f ON f.id=x.file_id WHERE x.body<>'' \
             AND (NOT EXISTS (SELECT 1 FROM chunk c WHERE c.file_id=x.file_id) \
             OR EXISTS (SELECT 1 FROM chunk c WHERE c.file_id=x.file_id \
             AND (c.chunker_version<>?1 OR c.extractor_version<>coalesce(f.extractor_version,0)))) \
             ORDER BY x.file_id LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(rusqlite::params![VERSION, batch as i64], |r| r.get(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        rows
    };
    for id in &ids {
        sync_file(db, *id)?;
    }
    Ok(ids.len())
}

/// Check both native text indexes. A failure is surfaced as a SQLite error.
pub fn fts_integrity(db: &Db) -> Result<()> {
    db.conn.execute(
        "INSERT INTO chunk_fts(chunk_fts) VALUES('integrity-check')",
        [],
    )?;
    db.conn.execute(
        "INSERT INTO files_fts(files_fts) VALUES('integrity-check')",
        [],
    )?;
    Ok(())
}

/// Explicit maintenance only; never run on every query or capture.
pub fn fts_optimize(db: &Db) -> Result<()> {
    db.conn
        .execute("INSERT INTO chunk_fts(chunk_fts) VALUES('optimize')", [])?;
    db.conn
        .execute("INSERT INTO files_fts(files_fts) VALUES('optimize')", [])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn offsets_and_headings() {
        let body = "# Héllo\nfirst\n## Child\nsecond\n";
        let pieces = split(body);
        assert_eq!(
            pieces.iter().map(|p| p.text.as_str()).collect::<String>(),
            body
        );
        for p in &pieces {
            assert_eq!(&body[p.start_byte..p.end_byte], p.text);
            assert!(p.text.len() <= MAX_BYTES);
        }
        assert!(pieces.iter().any(|p| p.heading == "Héllo / Child"));
    }

    #[cfg(feature = "embed")]
    #[test]
    fn changed_source_removes_stale_vector_and_fts_terms() {
        let db = Db::open_memory().unwrap();
        db.conn
            .execute(
                "INSERT INTO files(id,path,indexed_at,extractor_version) VALUES (1,'/fixture.md',0,2)",
                [],
            )
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO files_fts(rowid,file_id,path,body) VALUES (1,1,'/fixture.md','# Heading\noldtoken')",
                [],
            )
            .unwrap();
        sync_file(&db, 1).unwrap();
        let id: i64 = db
            .conn
            .query_row("SELECT id FROM chunk WHERE file_id=1", [], |r| r.get(0))
            .unwrap();
        db.conn
            .execute(
                "INSERT INTO chunk_vec(chunk_id,model,embedding) VALUES (?1,'test',x'0000803f')",
                [id],
            )
            .unwrap();
        // A no-op sync retains the vector and the stable identity.
        sync_file(&db, 1).unwrap();
        assert_eq!(
            db.conn
                .query_row(
                    "SELECT count(*) FROM chunk_vec WHERE chunk_id=?1",
                    [id],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        db.conn
            .execute("DELETE FROM files_fts WHERE rowid=1", [])
            .unwrap();
        db.conn.execute("INSERT INTO files_fts(rowid,file_id,path,body) VALUES (1,1,'/fixture.md','# Heading\nnewtoken')",[]).unwrap();
        sync_file(&db, 1).unwrap();
        assert_eq!(
            db.conn
                .query_row(
                    "SELECT count(*) FROM chunk_vec WHERE chunk_id=?1",
                    [id],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            db.conn
                .query_row(
                    "SELECT count(*) FROM chunk_fts WHERE chunk_fts MATCH 'oldtoken'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            0
        );
        assert_eq!(
            db.conn
                .query_row(
                    "SELECT count(*) FROM chunk_fts WHERE chunk_fts MATCH 'newtoken'",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            1
        );
        let make_query = |text: &str| crate::retrieval::FindQuery {
            text: text.into(),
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
        assert!(crate::retrieval::find(&db, &make_query("oldtoken"), None)
            .unwrap()
            .hits
            .is_empty());
        let page = crate::retrieval::find(&db, &make_query("newtoken"), None).unwrap();
        assert_eq!(page.hits.len(), 1);
        assert!(page.vector_degraded);
        fts_integrity(&db).unwrap();
    }
}
