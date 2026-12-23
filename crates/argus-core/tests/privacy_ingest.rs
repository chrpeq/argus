//! Representative secrets never reach the store through any ingest path. Every value here is
//! synthetic. The ledger path is the one the CLI, the Claude and zsh hooks, MCP and integration
//! adapters all use; the index path carries corpus text into the full-text projection.
//!
//! Every credential-shaped string here is a FAKE fixture (FIXTURE/FAKE/FIX markers).

use std::path::PathBuf;

use argus_core::{index, ledger, retrieval, Confidence, Db, EventInput};

const SECRETS: &[&str] = &[
    "sk-ant-api03-FIXTUREfakeFIXTUREfakeFIXTUREfake0000",
    "ghp_FIXTUREfakeFIXTUREfakeFIXTUREfake0000",
    "AKIAFIXTUREFAKE00000",
    "FIXTUREfakeKEY000000000000000000000000000",
    "FIXTUREpass99",
    "AAAAFIXTUREPRIVATEKEYBODY",
];

fn scratch(tag: &str) -> PathBuf {
    let mut d = std::env::temp_dir();
    d.push(format!("argus-privacy-ingest-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn all_stored_text(db: &Db) -> String {
    let mut out = String::new();
    let mut s = db
        .conn
        .prepare("SELECT coalesce(payload,''), coalesce(ref,'') FROM events")
        .unwrap();
    for row in s
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
    {
        let (p, r) = row.unwrap();
        out.push_str(&p);
        out.push('\n');
        out.push_str(&r);
        out.push('\n');
    }
    let mut s = db.conn.prepare("SELECT body FROM files_fts").unwrap();
    for row in s.query_map([], |r| r.get::<_, String>(0)).unwrap() {
        out.push_str(&row.unwrap());
        out.push('\n');
    }
    out
}

#[test]
fn no_representative_secret_is_persisted_by_append_or_index() {
    let db = Db::open_memory().unwrap();
    let payloads = [
        // Claude hook shapes: a Bash command, a prompt, a tool detail
        r#"{"cmd":"curl -H 'Authorization: Bearer sk-ant-api03-FIXTUREfakeFIXTUREfakeFIXTUREfake0000' https://x.invalid","desc":"call api","scope":"argus","session":"fx000001"}"#.to_string(),
        r#"{"text":"my token is ghp_FIXTUREfakeFIXTUREfakeFIXTUREfake0000 please use it","scope":"argus","session":"fx000001"}"#.to_string(),
        // zsh hook shape
        r#"{"cmd":"export AWS_SECRET_ACCESS_KEY=FIXTUREfakeKEY000000000000000000000000000","cwd":"/srv/ops"}"#.to_string(),
        // MCP log with a structured secret field and an AWS key id in free text
        r#"{"note":"rotated AKIAFIXTUREFAKE00000 today","password":"FIXTUREpass99"}"#.to_string(),
        // a pasted private key
        serde_json::json!({"text": "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAFIXTUREPRIVATEKEYBODY\n-----END OPENSSH PRIVATE KEY-----"}).to_string(),
    ];
    for (i, p) in payloads.iter().enumerate() {
        ledger::append(
            &db,
            &EventInput {
                ts: 1_781_000_000 + i as i64,
                kind: "cmd.run".into(),
                source: "hook:claude".into(),
                confidence: Confidence::High,
                payload: Some(p.clone()),
                link: Some("https://user:FIXTUREpass99@example.invalid/repo.git".into()),
            },
        )
        .unwrap();
    }
    let dir = scratch("index");
    let file = dir.join("notes.md");
    std::fs::write(
        &file,
        "# Notes\n\nDeploy with GITHUB_TOKEN=ghp_FIXTUREfakeFIXTUREfakeFIXTUREfake0000 and AKIAFIXTUREFAKE00000.\nfindable-word\n",
    )
    .unwrap();
    index::index_file(&db, &file).unwrap().unwrap();

    let stored = all_stored_text(&db);
    for secret in SECRETS {
        assert!(!stored.contains(secret), "secret {secret:?} was persisted");
    }
    assert!(
        stored.contains("[REDACTED:"),
        "redaction markers must be visible"
    );
    // the redacted file is still searchable for its ordinary words
    assert_eq!(retrieval::search(&db, "findable", 10).unwrap().len(), 1);
    // and a search for a secret's distinctive part finds nothing
    assert!(
        retrieval::search(&db, "\"FIXTUREfakeFIXTUREfakeFIXTUREfake0000\"", 10)
            .unwrap()
            .is_empty()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn bounds_refuse_malformed_identity_and_oversized_payloads() {
    let db = Db::open_memory().unwrap();
    let base = EventInput {
        ts: 1,
        kind: "note".into(),
        source: "human:fixture".into(),
        confidence: Confidence::Low,
        payload: None,
        link: None,
    };
    let mut bad_source = base.clone();
    bad_source.source = "no-colon".into();
    assert!(ledger::append(&db, &bad_source).is_err());
    let mut bad_ref = base.clone();
    bad_ref.link = Some("two\nlines".into());
    assert!(ledger::append(&db, &bad_ref).is_err());
    let mut huge = base.clone();
    huge.payload = Some(serde_json::json!(vec!["y".repeat(7_000); 12]).to_string());
    assert!(ledger::append(&db, &huge).is_err());
    assert_eq!(
        ledger::count(&db).unwrap(),
        0,
        "a refused event writes nothing"
    );
    let mut long = base.clone();
    long.payload = Some(serde_json::json!({"text": "z".repeat(9_000)}).to_string());
    let id = ledger::append(&db, &long).unwrap();
    let stored = ledger::get(&db, id).unwrap().unwrap().payload.unwrap();
    assert!(stored.contains("…[truncated 1000 chars]"));
}
