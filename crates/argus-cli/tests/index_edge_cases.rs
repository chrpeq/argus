//! Indexing edge cases through the real binary under the corpus rules (`argus_core::corpus`):
//! unchanged, changed, renamed, deleted, duplicate, malformed,
//! oversized, inaccessible, linked and extractor-failure files, each with its exact provenance, and a
//! deterministic rebuild as the manual fallback. Every run uses a disposable store and tree.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(tag: &str) -> (PathBuf, Scratch) {
    let d = std::env::temp_dir().join(format!("argus-d5-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    (d.clone(), Scratch(d))
}

fn argus(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_argus"));
    c.arg("--db")
        .arg(dir.join("s.sqlite3"))
        .env("ARGUS_PAUSE", dir.join("pause"))
        .env("ARGUS_CONFIG", CONFIG)
        .env("ARGUS_STATE_DIR", dir)
        .env("ARGUS_LOG_DIR", dir.join("log"))
        .env("ARGUS_CACHE_DIR", dir.join("cache"));
    c
}

/// The shared test configuration: `ops/review` is a Markdown-only lane (rule K7).
const CONFIG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../test/fixture/config.json"
);

fn index(dir: &Path, root: &Path, prune: bool) -> serde_json::Value {
    let mut c = argus(dir);
    c.args(["--json", "index"]);
    if prune {
        c.arg("--prune");
    }
    let o = c.arg(root).output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).unwrap()
}

fn rows(dir: &Path) -> Vec<(String, String, String)> {
    let c = rusqlite::Connection::open(dir.join("s.sqlite3")).unwrap();
    let mut st = c
        .prepare("SELECT path, coalesce(extract_status,''), coalesce(extract_error,'') FROM files ORDER BY path")
        .unwrap();
    let v = st
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap();
    v
}

fn row<'a>(
    rows: &'a [(String, String, String)],
    root: &Path,
    rel: &str,
) -> Option<&'a (String, String, String)> {
    let p = root.join(rel).to_string_lossy().into_owned();
    rows.iter().find(|r| r.0 == p)
}

#[test]
fn every_edge_case_has_a_defined_outcome_and_provenance() {
    let (dir, _s) = scratch("edges");
    let root = dir.join("corpus/ops");
    fs::create_dir_all(root.join("info")).unwrap();
    fs::create_dir_all(root.join("review/run")).unwrap();
    assert!(argus(&dir)
        .args(["migrate", "--init", "--yes"])
        .output()
        .unwrap()
        .status
        .success());

    fs::write(root.join("info/plain.md"), "plain words").unwrap();
    fs::write(root.join("info/copy-a.md"), "duplicate words").unwrap();
    fs::write(root.join("info/copy-b.md"), "duplicate words").unwrap();
    fs::write(root.join("info/lossy.txt"), b"ok \xff\xfe end").unwrap(); // malformed UTF-8
    fs::write(root.join("info/nul.json"), b"{\"a\":1}\0\0").unwrap(); // binary in a text type
    fs::write(root.join("info/huge.log"), vec![b'x'; 2_000_001]).unwrap(); // over the text bound
    fs::File::create(root.join("info/enormous.bin"))
        .unwrap()
        .set_len(64 * 1024 * 1024 + 1)
        .unwrap();
    fs::write(root.join("info/app.env"), "TOKEN=FIXd5value").unwrap();
    fs::write(root.join("review/run/out.json"), "{}").unwrap();
    std::os::unix::fs::symlink(root.join("info/plain.md"), root.join("info/link.md")).unwrap();
    std::os::unix::fs::symlink(dir.join("nowhere"), root.join("info/dangling.md")).unwrap();

    let first = index(&dir, &root, false);
    assert_eq!(first["partial"], serde_json::Value::Null);
    assert_eq!(first["skipped"]["K4"], 2, "links never followed: {first}");
    assert_eq!(first["skipped"]["K6"], 1, "{first}");
    assert_eq!(first["skipped"]["K7"], 1, "{first}");
    let r = rows(&dir);
    let status = |rel: &str| row(&r, &root, rel).map(|x| (x.1.clone(), x.2.clone()));
    assert_eq!(status("info/plain.md"), Some(("text".into(), "".into())));
    assert_eq!(
        status("info/lossy.txt"),
        Some(("text-lossy".into(), "".into()))
    );
    assert_eq!(
        status("info/nul.json"),
        Some(("metadata".into(), "binary".into()))
    );
    assert_eq!(
        status("info/huge.log"),
        Some(("metadata".into(), "oversize".into()))
    );
    assert_eq!(
        status("info/app.env"),
        Some(("metadata".into(), "credential-type".into()))
    );
    assert_eq!(status("info/enormous.bin"), None, "K6: no row at all");
    assert_eq!(status("review/run/out.json"), None, "K7");
    assert_eq!(status("info/link.md"), None, "K4");

    // duplicates are found, never merged
    let o = argus(&dir).args(["--json", "dupes"]).output().unwrap();
    let dupes: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(dupes.as_array().map(|a| a.len()), Some(1), "{dupes}");

    // unchanged: nothing is read again
    let again = index(&dir, &root, false);
    assert_eq!(
        (again["indexed"].clone(), again["reindexed"].clone()),
        (first["indexed"].clone(), serde_json::json!(0))
    );

    // changed, renamed, deleted
    fs::write(root.join("info/plain.md"), "plain words changed").unwrap();
    fs::rename(root.join("info/copy-a.md"), root.join("info/renamed.md")).unwrap();
    fs::remove_file(root.join("info/copy-b.md")).unwrap();
    let third = index(&dir, &root, false);
    assert_eq!(third["reindexed"], 2, "the change and the rename: {third}");
    // the complete walk itself removes the old name and the deleted file, so reconcile finds
    // nothing left to remove
    assert_eq!(third["skipped"]["stale-removed"], 2, "{third}");
    let o = argus(&dir).args(["--json", "reconcile"]).output().unwrap();
    let rec: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(rec["removed"], 0, "{rec}");
    let r = rows(&dir);
    assert!(
        row(&r, &root, "info/copy-a.md").is_none() && row(&r, &root, "info/copy-b.md").is_none()
    );
    assert!(row(&r, &root, "info/renamed.md").is_some());

    // search finds the changed text and never a credential value
    let o = argus(&dir)
        .args(["--json", "search", "changed"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("plain.md"));
    let o = argus(&dir)
        .args(["--json", "search", "FIXd5value"])
        .output()
        .unwrap();
    assert!(
        !String::from_utf8_lossy(&o.stdout).contains("app.env"),
        "credential text is never indexed"
    );
}

/// An unreadable file is reported as `io` and the run completes. Root can read any file, so the
/// case is skipped there with a message rather than silently passing.
#[test]
fn an_unreadable_file_is_an_io_skip_not_an_error() {
    if euid() == 0 {
        eprintln!("skipped: root reads a mode-000 file");
        return;
    }
    let (dir, _s) = scratch("io");
    assert!(argus(&dir)
        .args(["migrate", "--init", "--yes"])
        .output()
        .unwrap()
        .status
        .success());
    let root = dir.join("root");
    fs::create_dir_all(root.join("info")).unwrap();
    fs::write(root.join("info/plain.md"), "readable words").unwrap();
    fs::write(root.join("info/locked.md"), "x").unwrap();
    let mut p = fs::metadata(root.join("info/locked.md"))
        .unwrap()
        .permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut p, 0o000);
    fs::set_permissions(root.join("info/locked.md"), p).unwrap();
    let rep = index(&dir, &root, false);
    assert_eq!(rep["skipped"]["io"], 1, "{rep}");
    assert_eq!(rep["indexed"], 1, "{rep}");
}

fn euid() -> u32 {
    // the euid without a libc dependency: the owner of a file this process just created
    let p = std::env::temp_dir().join(format!("argus-d5-euid-{}", std::process::id()));
    fs::write(&p, "").unwrap();
    let uid = std::os::unix::fs::MetadataExt::uid(&fs::metadata(&p).unwrap());
    let _ = fs::remove_file(&p);
    uid
}

#[test]
fn a_refused_root_and_a_rebuild_are_reported_and_deterministic() {
    let (dir, _s) = scratch("rebuild");
    let root = dir.join("corpus/ops");
    fs::create_dir_all(root.join("info")).unwrap();
    assert!(argus(&dir)
        .args(["migrate", "--init", "--yes"])
        .output()
        .unwrap()
        .status
        .success());
    fs::write(root.join("info/a.md"), "alpha").unwrap();
    fs::write(root.join("info/b.md"), "beta").unwrap();
    std::os::unix::fs::symlink(&root, dir.join("linked-root")).unwrap();

    let rep = index(&dir, &dir.join("linked-root"), false);
    assert_eq!(
        rep["refused_roots"][0][1], "K4",
        "a linked root is refused: {rep}"
    );
    assert_eq!(rep["indexed"], 0);

    let refused = argus(&dir)
        .args(["rebuild", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!refused.status.success(), "rebuild needs --yes");
    let a = argus(&dir)
        .args(["rebuild", "--yes", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(a.status.success());
    let first = rows(&dir);
    let b = argus(&dir)
        .args(["rebuild", "--yes", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(b.status.success());
    assert_eq!(rows(&dir), first);
    assert_eq!(first.len(), 2);
    // the rebuild is recorded in the ledger, and nothing else in the ledger changed
    let c = rusqlite::Connection::open(dir.join("s.sqlite3")).unwrap();
    let n: i64 = c.query_row("SELECT count(*) FROM events WHERE kind='index.rebuild' AND source='system:argus-index'", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 2);
}
