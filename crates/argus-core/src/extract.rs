//! Deterministic, bounded text extraction for the corpus.
//!
//! One extractor, `text`, handles the authored text formats of rule K5. It reads at most
//! [`MAX_TEXT_BYTES`] + 1 bytes, refuses binary content, decodes UTF-8 (lossily, and says so),
//! and normalises line endings, so the same bytes always give the same text. Anything it does
//! not extract keeps a metadata row with a named reason. Credential-carrier types (rule K8) are
//! never read at all. Redaction is applied by the caller before persistence (`crate::privacy`).
//!
//! There is no parser here that could hang: input is a bounded read of a regular file. A panic
//! inside extraction is still contained and reported as a failure class, never propagated.

use std::fs::File;
use std::io::Read;
use std::path::Path;

/// Name written to `files.extractor`.
pub const EXTRACTOR: &str = "text";
/// Written to `files.extractor_version`; raising it re-extracts every row stamped with a lower
/// version on its next index pass.
/// 1: the first text extractor; 2: unchanged extraction, raised once so that bodies stored under
/// redaction rules 7 (whose card rule over-matched) are rebuilt from disk under rules 8. An
/// identical result keeps its vector.
pub const EXTRACTOR_VERSION: i64 = 2;
/// Largest file whose text is extracted (rule K5).
pub const MAX_TEXT_BYTES: u64 = 2_000_000;
/// Bytes inspected for a NUL to detect binary content.
const BINARY_PROBE: usize = 8_192;

/// Authored text, code and configuration (rule K5). `env` is deliberately absent (rule K8).
const TEXT_EXTS: &[&str] = &[
    "md", "txt", "rs", "toml", "json", "yaml", "yml", "js", "ts", "tsx", "jsx", "py", "sh", "zsh",
    "bash", "csv", "tsv", "log", "sql", "html", "htm", "css", "scss", "ini", "conf", "cfg", "xml",
    "rb", "go", "c", "h", "cpp", "hpp", "java", "kt", "swift", "lua",
];
/// Key and credential container extensions: metadata only, never read (rule K8).
const CREDENTIAL_EXTS: &[&str] = &["pem", "key", "p12", "pfx", "kdbx", "gpg", "asc", "env"];

/// Outcome of extracting one file, as written to `files.extract_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Text extracted; `lossy` when invalid UTF-8 was replaced.
    Text { lossy: bool },
    /// Metadata row only, for the named reason.
    Metadata(&'static str),
    /// Extraction failed; the payload-free error class.
    Failed(&'static str),
}

impl Status {
    /// The `extract_status` value: `text`, `text-lossy`, `metadata` or `failed`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Status::Text { lossy: false } => "text",
            Status::Text { lossy: true } => "text-lossy",
            Status::Metadata(_) => "metadata",
            Status::Failed(_) => "failed",
        }
    }

    /// The `extract_error` value: the reason or error class, if any.
    pub fn detail(&self) -> Option<&'static str> {
        match self {
            Status::Metadata(r) | Status::Failed(r) => Some(r),
            Status::Text { .. } => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extraction {
    pub status: Status,
    /// Normalised text when `status` is `Text`.
    pub text: Option<String>,
}

/// Open a file without following a final symlink (`O_NOFOLLOW`: a link swapped in after the path
/// was checked is never read) or blocking on a raced FIFO replacement (`O_NONBLOCK`).
pub fn open_nofollow(path: &Path) -> std::io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn ext_of(path: &Path) -> Option<String> {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
}

/// A credential-carrier file by type: `.env`, `.env.*`, or a key/container extension (rule K8).
pub fn credential_type(path: &Path) -> bool {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name == ".env"
        || name.starts_with(".env.")
        || ext_of(path).is_some_and(|e| CREDENTIAL_EXTS.contains(&e.as_str()))
}

/// Decide from the path and size alone whether a file's text is wanted. `None` means: read it.
pub fn classify(path: &Path, size: u64) -> Option<Status> {
    if credential_type(path) {
        return Some(Status::Metadata("credential-type"));
    }
    if !ext_of(path).is_some_and(|e| TEXT_EXTS.contains(&e.as_str())) {
        return Some(Status::Metadata("not-text"));
    }
    if size > MAX_TEXT_BYTES {
        return Some(Status::Metadata("oversize"));
    }
    None
}

/// Normalise decoded text: drop a UTF-8 byte-order mark; CRLF and lone CR become LF.
pub fn normalise(text: &str) -> String {
    let t = text.strip_prefix('\u{feff}').unwrap_or(text);
    if !t.contains('\r') {
        return t.to_string();
    }
    t.replace("\r\n", "\n").replace('\r', "\n")
}

fn extract_inner(path: &Path, size: u64) -> Extraction {
    if let Some(status) = classify(path, size) {
        return Extraction { status, text: None };
    }
    let mut bytes = Vec::with_capacity(size.min(MAX_TEXT_BYTES) as usize);
    let read = open_nofollow(path).and_then(|f| f.take(MAX_TEXT_BYTES + 1).read_to_end(&mut bytes));
    if read.is_err() {
        return Extraction {
            status: Status::Failed("io"),
            text: None,
        };
    }
    if bytes.len() as u64 > MAX_TEXT_BYTES {
        // grew past the bound since it was measured
        return Extraction {
            status: Status::Metadata("oversize"),
            text: None,
        };
    }
    if bytes[..bytes.len().min(BINARY_PROBE)].contains(&0) {
        return Extraction {
            status: Status::Metadata("binary"),
            text: None,
        };
    }
    let (text, lossy) = match String::from_utf8(bytes) {
        Ok(s) => (s, false),
        Err(e) => (String::from_utf8_lossy(e.as_bytes()).into_owned(), true),
    };
    Extraction {
        status: Status::Text { lossy },
        text: Some(normalise(&text)),
    }
}

/// Extract one regular file of the given size. Never panics and never reads more than
/// [`MAX_TEXT_BYTES`] + 1 bytes.
pub fn extract(path: &Path, size: u64) -> Extraction {
    contain(|| extract_inner(path, size))
}

/// Run an extractor so that a panic inside it becomes a `failed:panic` outcome.
fn contain(f: impl FnOnce() -> Extraction + std::panic::UnwindSafe) -> Extraction {
    std::panic::catch_unwind(f).unwrap_or(Extraction {
        status: Status::Failed("panic"),
        text: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("argus-extract-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn run(p: &Path) -> Extraction {
        extract(p, fs::metadata(p).unwrap().len())
    }

    #[test]
    fn text_is_normalised_deterministically() {
        let d = dir("norm");
        let p = d.join("a.md");
        fs::write(&p, b"\xef\xbb\xbf# T\r\nline\rend\n").unwrap();
        let e = run(&p);
        assert_eq!(e.status, Status::Text { lossy: false });
        assert_eq!(e.text.as_deref(), Some("# T\nline\nend\n"));
        assert_eq!(run(&p), e, "same bytes, same result");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn invalid_utf8_is_lossy_and_said_so() {
        let d = dir("lossy");
        let p = d.join("a.txt");
        fs::write(&p, b"ok \xff\xfe end").unwrap();
        let e = run(&p);
        assert_eq!(e.status, Status::Text { lossy: true });
        assert_eq!(e.status.as_str(), "text-lossy");
        assert!(e.text.unwrap().contains("ok"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn binary_oversize_unknown_and_credential_types_are_metadata_only() {
        let d = dir("meta");
        let bin = d.join("data.json");
        fs::write(&bin, b"{\"a\":1}\0\0\0").unwrap();
        assert_eq!(run(&bin).status, Status::Metadata("binary"));
        let big = d.join("big.log");
        fs::write(&big, vec![b'x'; MAX_TEXT_BYTES as usize + 1]).unwrap();
        assert_eq!(run(&big).status, Status::Metadata("oversize"));
        let png = d.join("shot.png");
        fs::write(&png, b"\x89PNG").unwrap();
        assert_eq!(run(&png).status, Status::Metadata("not-text"));
        for name in [
            ".env",
            ".env.local",
            "acceptance-user.env",
            "server.pem",
            "id.key",
            "vault.kdbx",
        ] {
            let p = d.join(name);
            fs::write(&p, b"SECRET=FIXnotread").unwrap();
            let e = run(&p);
            assert_eq!(e.status, Status::Metadata("credential-type"), "{name}");
            assert!(
                e.text.is_none(),
                "{name}: a credential carrier is never read"
            );
        }
        assert_eq!(extract(&d.join("missing.md"), 10).status.as_str(), "failed");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_panicking_extractor_is_contained() {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let e = contain(|| panic!("parser fault"));
        std::panic::set_hook(prev);
        assert_eq!(e.status, Status::Failed("panic"));
        assert!(e.text.is_none());
    }

    #[test]
    fn a_link_is_never_opened_for_reading() {
        let d = dir("nofollow");
        fs::write(d.join("real.md"), "real").unwrap();
        std::os::unix::fs::symlink(d.join("real.md"), d.join("link.md")).unwrap();
        assert!(open_nofollow(&d.join("real.md")).is_ok());
        assert!(open_nofollow(&d.join("link.md")).is_err());
        assert_eq!(extract(&d.join("link.md"), 4).status, Status::Failed("io"));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn status_strings_and_details() {
        assert_eq!(Status::Metadata("binary").as_str(), "metadata");
        assert_eq!(Status::Metadata("binary").detail(), Some("binary"));
        assert_eq!(Status::Failed("io").detail(), Some("io"));
        assert_eq!(Status::Text { lossy: false }.detail(), None);
    }
}
