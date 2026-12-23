//! Runtime configuration: one optional JSON file, environment overrides and compiled defaults.
//!
//! Precedence, highest first: a command-line flag (`--db`), an environment variable, the
//! configuration file, the compiled default. The file is `$ARGUS_CONFIG`, else
//! [`DEFAULT_CONFIG`]; a missing file means "all defaults", while a malformed one is a
//! [`Error::Config`] so a typo never silently widens what is captured or indexed.
//!
//! Every adapter calls [`load`] once at start-up and refuses to run on an invalid file; after
//! that, [`get`] is infallible. The whole file is optional and every key inside it is optional:
//!
//! ```json
//! {
//!   "version": 1,
//!   "state_dir": "/var/lib/argus",
//!   "cache_dir": "/var/cache/argus",
//!   "log_dir": "/var/log/argus",
//!   "db": "/var/lib/argus/argus.sqlite3",
//!   "capture_policy": "/etc/argus/capture.json",
//!   "model_dir": "/var/cache/argus/models/bge-small-en-v1.5",
//!   "utc_offset": "+00:00",
//!   "corpus": {
//!     "roots": ["/srv/notes"],
//!     "deny": ["/proc", "/sys", "/dev", "/run", "/boot"],
//!     "restricted": [{"prefix": "/srv/library", "admit": ["/srv/library/notes"], "markdown_only": true}],
//!     "markdown_only_lanes": ["ops/review"],
//!     "skip_dirs": [".git", "target", "node_modules", ".cache", ".venv", "__pycache__", "dist", ".next", "tmp"]
//!   },
//!   "ranking": {
//!     "authority": {"paths": ["/docs/policy/"], "names": ["README.md"], "parents": []},
//!     "record": {"paths": ["/tasks/done/"]},
//!     "snapshot": {"dirs": ["archive", "backup", "bk", ".bk"], "dir_suffixes": [], "markers": ["-before"], "scratch_prefix": "tmp"}
//!   },
//!   "scope": {"project_roots": ["/srv/projects"]},
//!   "health": {
//!     "units": {"argus-sync.timer": "active", "argus-deep.timer": "active",
//!               "argus-sync.service": "success", "argus-deep.service": "success",
//!               "argus-http.service": "active"},
//!     "capture_sources": ["hook:claude", "hook:codex", "hook:zsh"]
//!   }
//! }
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde::Deserialize;

use crate::error::{Error, Result};

/// Configuration file read when `$ARGUS_CONFIG` is unset.
pub const DEFAULT_CONFIG: &str = "/etc/argus/argus.json";
/// Store, spool, backups, pause marker, ANN sidecar and runner observations.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/argus";
/// Embedding model files.
pub const DEFAULT_CACHE_DIR: &str = "/var/cache/argus";
/// Payload-free capture and sync logs.
pub const DEFAULT_LOG_DIR: &str = "/var/log/argus";
/// The owner's capture switches (`crate::capture::Policy`).
pub const DEFAULT_CAPTURE_POLICY: &str = "/etc/argus/capture.json";
/// Directory name of the default embedding model below `<cache_dir>/models/`.
pub const MODEL_DIR_NAME: &str = "bge-small-en-v1.5";

/// One path prefix that is refused unless a listed sub-path admits it (rules K2 and K14).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Restricted {
    pub prefix: PathBuf,
    #[serde(default)]
    pub admit: Vec<PathBuf>,
    /// Admitted paths below the prefix must also be Markdown.
    #[serde(default)]
    pub markdown_only: bool,
}

/// What may enter the file projection (`crate::corpus`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorpusRules {
    /// Roots `argus sync` indexes; `argus index` takes its roots on the command line instead.
    pub roots: Vec<PathBuf>,
    /// Trees that are never roots and never walked into (K2).
    pub deny: Vec<PathBuf>,
    pub restricted: Vec<Restricted>,
    /// Consecutive directory names, matched anywhere in a path, under which only Markdown is
    /// projected: generated evidence stays on disk but out of search (K7).
    pub markdown_only_lanes: Vec<Vec<String>>,
    /// Directory names a recursive walk never enters (K3).
    pub skip_dirs: Vec<String>,
}

/// Path conventions that set a document's ranking class (`crate::retrieval::DocClass`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClassRules {
    /// Substrings of a path that mark a standard, policy or other authority document.
    pub authority_paths: Vec<String>,
    /// File names that are authority documents wherever they are (front doors, READMEs).
    pub authority_names: Vec<String>,
    /// A Markdown file directly inside a directory whose path ends with one of these.
    pub authority_parents: Vec<String>,
    /// Substrings of a path that mark a completed or deferred work record.
    pub record_paths: Vec<String>,
    /// Directory names that hold snapshots, archives, backups or scratch copies.
    pub snapshot_dirs: Vec<String>,
    pub snapshot_dir_suffixes: Vec<String>,
    /// Markers such as `-before` that name a snapshot copy when followed by a non-word character.
    pub snapshot_markers: Vec<String>,
    /// A Markdown file whose name starts with this is scratch.
    pub scratch_prefix: Option<String>,
}

/// What `health` expects of the runtime around the configured store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthExpect {
    /// Unit name and the state it must be in: `active` (a timer or service that runs) or
    /// `success` (a oneshot whose last run succeeded).
    pub units: Vec<(String, String)>,
    /// Capture sources listed in health even before their first event.
    pub capture_sources: Vec<String>,
}

/// The resolved configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The file that was read, if one existed.
    pub source: Option<PathBuf>,
    pub state_dir: PathBuf,
    pub cache_dir: PathBuf,
    pub log_dir: PathBuf,
    /// The canonical store: health reads runner observations and unit states only for it.
    pub db: PathBuf,
    pub capture_policy: PathBuf,
    pub model_dir: PathBuf,
    /// Offset applied to calendar time bounds written without one, in seconds east of UTC.
    pub utc_offset_secs: i64,
    pub corpus: CorpusRules,
    pub ranking: ClassRules,
    /// `<root>/<project>/…` gives an event the scope `<project>`.
    pub project_roots: Vec<String>,
    pub health: HealthExpect,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileCorpus {
    roots: Option<Vec<PathBuf>>,
    deny: Option<Vec<PathBuf>>,
    restricted: Option<Vec<Restricted>>,
    markdown_only_lanes: Option<Vec<String>>,
    skip_dirs: Option<Vec<String>>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileAuthority {
    #[serde(default)]
    paths: Vec<String>,
    names: Option<Vec<String>>,
    #[serde(default)]
    parents: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileRecord {
    #[serde(default)]
    paths: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileSnapshot {
    dirs: Option<Vec<String>>,
    #[serde(default)]
    dir_suffixes: Vec<String>,
    markers: Option<Vec<String>>,
    scratch_prefix: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileRanking {
    authority: Option<FileAuthority>,
    record: Option<FileRecord>,
    snapshot: Option<FileSnapshot>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileScope {
    #[serde(default)]
    project_roots: Vec<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileHealth {
    units: Option<BTreeMap<String, String>>,
    capture_sources: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    version: u32,
    state_dir: Option<PathBuf>,
    cache_dir: Option<PathBuf>,
    log_dir: Option<PathBuf>,
    db: Option<PathBuf>,
    capture_policy: Option<PathBuf>,
    model_dir: Option<PathBuf>,
    utc_offset: Option<String>,
    #[serde(default)]
    corpus: FileCorpus,
    #[serde(default)]
    ranking: FileRanking,
    #[serde(default)]
    scope: FileScope,
    #[serde(default)]
    health: FileHealth,
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn default_deny() -> Vec<PathBuf> {
    ["/proc", "/sys", "/dev", "/run", "/boot"]
        .iter()
        .map(PathBuf::from)
        .collect()
}

fn default_skip_dirs() -> Vec<String> {
    strings(&[
        ".git",
        "target",
        "node_modules",
        ".cache",
        ".venv",
        "__pycache__",
        "dist",
        ".next",
        "tmp",
    ])
}

fn default_units() -> Vec<(String, String)> {
    [
        ("argus-sync.timer", "active"),
        ("argus-deep.timer", "active"),
        ("argus-sync.service", "success"),
        ("argus-deep.service", "success"),
        ("argus-http.service", "active"),
    ]
    .iter()
    .map(|(u, s)| (u.to_string(), s.to_string()))
    .collect()
}

/// Parse `Z`, `+HH:MM` or `-HH:MM` into seconds east of UTC.
pub fn parse_offset(s: &str) -> Option<i64> {
    if s.eq_ignore_ascii_case("z") {
        return Some(0);
    }
    let b = s.as_bytes();
    if b.len() != 6 || b[3] != b':' || !matches!(b[0], b'+' | b'-') {
        return None;
    }
    let h: i64 = s[1..3].parse().ok()?;
    let m: i64 = s[4..6].parse().ok()?;
    if h > 23
        || m > 59
        || !s[1..3]
            .bytes()
            .chain(s[4..6].bytes())
            .all(|c| c.is_ascii_digit())
    {
        return None;
    }
    let secs = h * 3600 + m * 60;
    Some(if b[0] == b'-' { -secs } else { secs })
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn absolute(name: &str, p: &Path) -> std::result::Result<(), String> {
    if p.is_absolute() {
        Ok(())
    } else {
        Err(format!(
            "{name} must be an absolute path, got {}",
            p.display()
        ))
    }
}

impl Config {
    /// Resolve a configuration from an optional parsed file and the process environment.
    fn resolve(
        file: Option<FileConfig>,
        source: Option<PathBuf>,
    ) -> std::result::Result<Self, String> {
        Self::resolve_with(file, source, &|name| std::env::var_os(name))
    }

    /// Resolve with `env` standing in for the process environment, so the precedence can be
    /// tested without touching real variables.
    fn resolve_with(
        file: Option<FileConfig>,
        source: Option<PathBuf>,
        env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    ) -> std::result::Result<Self, String> {
        let env_path = |name: &str| env(name).filter(|v| !v.is_empty()).map(PathBuf::from);
        let f = match file {
            Some(f) if f.version != 1 => {
                return Err(format!(
                    "version {} is not supported (expected 1)",
                    f.version
                ))
            }
            Some(f) => f,
            None => FileConfig {
                version: 1,
                state_dir: None,
                cache_dir: None,
                log_dir: None,
                db: None,
                capture_policy: None,
                model_dir: None,
                utc_offset: None,
                corpus: FileCorpus::default(),
                ranking: FileRanking::default(),
                scope: FileScope::default(),
                health: FileHealth::default(),
            },
        };
        let state_dir = env_path("ARGUS_STATE_DIR")
            .or(f.state_dir)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR));
        let cache_dir = env_path("ARGUS_CACHE_DIR")
            .or(f.cache_dir)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CACHE_DIR));
        let log_dir = env_path("ARGUS_LOG_DIR")
            .or(f.log_dir)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_LOG_DIR));
        let db = env_path("ARGUS_DB")
            .or(f.db)
            .unwrap_or_else(|| state_dir.join("argus.sqlite3"));
        let capture_policy = env_path("ARGUS_CAPTURE_POLICY")
            .or(f.capture_policy)
            .unwrap_or_else(|| PathBuf::from(DEFAULT_CAPTURE_POLICY));
        let model_dir = env_path("ARGUS_MODEL_DIR")
            .or(f.model_dir)
            .unwrap_or_else(|| cache_dir.join("models").join(MODEL_DIR_NAME));
        for (name, p) in [
            ("state_dir", &state_dir),
            ("cache_dir", &cache_dir),
            ("log_dir", &log_dir),
            ("db", &db),
            ("capture_policy", &capture_policy),
            ("model_dir", &model_dir),
        ] {
            absolute(name, p)?;
        }
        let offset_text = env("ARGUS_UTC_OFFSET")
            .and_then(|v| v.into_string().ok())
            .filter(|v| !v.is_empty())
            .or(f.utc_offset)
            .unwrap_or_else(|| "+00:00".into());
        let utc_offset_secs = parse_offset(&offset_text)
            .ok_or_else(|| format!("utc_offset {offset_text:?} must be Z or ±HH:MM"))?;

        let corpus = CorpusRules {
            roots: f.corpus.roots.unwrap_or_default(),
            deny: f.corpus.deny.unwrap_or_else(default_deny),
            restricted: f.corpus.restricted.unwrap_or_default(),
            markdown_only_lanes: f
                .corpus
                .markdown_only_lanes
                .unwrap_or_default()
                .iter()
                .map(|lane| {
                    lane.split('/')
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                        .collect::<Vec<_>>()
                })
                .collect(),
            skip_dirs: f.corpus.skip_dirs.unwrap_or_else(default_skip_dirs),
        };
        for p in corpus.roots.iter().chain(&corpus.deny) {
            absolute("corpus path", p)?;
        }
        for r in &corpus.restricted {
            absolute("corpus.restricted prefix", &r.prefix)?;
            for a in &r.admit {
                absolute("corpus.restricted admit", a)?;
                if !a.starts_with(&r.prefix) {
                    return Err(format!(
                        "corpus.restricted admit {} is not under its prefix {}",
                        a.display(),
                        r.prefix.display()
                    ));
                }
            }
        }
        if corpus.markdown_only_lanes.iter().any(Vec::is_empty) {
            return Err(
                "corpus.markdown_only_lanes entries must name at least one directory".into(),
            );
        }

        let authority = f.ranking.authority.unwrap_or_default();
        let record = f.ranking.record.unwrap_or_default();
        let snapshot = f.ranking.snapshot.unwrap_or_default();
        let ranking = ClassRules {
            authority_paths: authority.paths,
            authority_names: authority.names.unwrap_or_else(|| strings(&["README.md"])),
            authority_parents: authority.parents,
            record_paths: record.paths,
            snapshot_dirs: snapshot
                .dirs
                .unwrap_or_else(|| strings(&["archive", "backup", "bk", ".bk"])),
            snapshot_dir_suffixes: snapshot.dir_suffixes,
            snapshot_markers: snapshot.markers.unwrap_or_else(|| strings(&["-before"])),
            scratch_prefix: snapshot.scratch_prefix.or_else(|| Some("tmp".into())),
        };

        let project_roots = f
            .scope
            .project_roots
            .into_iter()
            .map(|r| format!("{}/", r.trim_end_matches('/')))
            .collect::<Vec<_>>();
        if project_roots
            .iter()
            .any(|r| !r.starts_with('/') || r == "/")
        {
            return Err("scope.project_roots must be absolute directories other than /".into());
        }

        let units = match f.health.units {
            Some(map) => map.into_iter().collect::<Vec<_>>(),
            None => default_units(),
        };
        if let Some((u, s)) = units.iter().find(|(_, s)| s != "active" && s != "success") {
            return Err(format!(
                "health.units {u}: expected \"active\" or \"success\", got {s:?}"
            ));
        }
        let health = HealthExpect {
            units,
            capture_sources: f
                .health
                .capture_sources
                .unwrap_or_else(|| strings(&["hook:claude", "hook:codex", "hook:zsh"])),
        };

        Ok(Config {
            source,
            state_dir,
            cache_dir,
            log_dir,
            db,
            capture_policy,
            model_dir,
            utc_offset_secs,
            corpus,
            ranking,
            project_roots,
            health,
        })
    }

    /// The resolved configuration as JSON, for `argus config`.
    pub fn to_json(&self) -> serde_json::Value {
        let paths = |v: &[PathBuf]| {
            v.iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
        };
        serde_json::json!({
            "source": self.source.as_ref().map(|p| p.display().to_string()),
            "state_dir": self.state_dir.display().to_string(),
            "cache_dir": self.cache_dir.display().to_string(),
            "log_dir": self.log_dir.display().to_string(),
            "db": self.db.display().to_string(),
            "capture_policy": self.capture_policy.display().to_string(),
            "model_dir": self.model_dir.display().to_string(),
            "utc_offset_secs": self.utc_offset_secs,
            "corpus": {
                "roots": paths(&self.corpus.roots),
                "deny": paths(&self.corpus.deny),
                "restricted": self.corpus.restricted.iter().map(|r| serde_json::json!({
                    "prefix": r.prefix.display().to_string(),
                    "admit": paths(&r.admit),
                    "markdown_only": r.markdown_only,
                })).collect::<Vec<_>>(),
                "markdown_only_lanes": self.corpus.markdown_only_lanes.iter().map(|l| l.join("/")).collect::<Vec<_>>(),
                "skip_dirs": self.corpus.skip_dirs,
            },
            "ranking": {
                "authority": {"paths": self.ranking.authority_paths, "names": self.ranking.authority_names, "parents": self.ranking.authority_parents},
                "record": {"paths": self.ranking.record_paths},
                "snapshot": {"dirs": self.ranking.snapshot_dirs, "dir_suffixes": self.ranking.snapshot_dir_suffixes, "markers": self.ranking.snapshot_markers, "scratch_prefix": self.ranking.scratch_prefix},
            },
            "scope": {"project_roots": self.project_roots},
            "health": {
                "units": self.health.units.iter().map(|(u, s)| (u.clone(), serde_json::Value::String(s.clone()))).collect::<serde_json::Map<_, _>>(),
                "capture_sources": self.health.capture_sources,
            },
        })
    }

    /// A file or directory directly inside the state directory.
    pub fn state(&self, name: &str) -> PathBuf {
        self.state_dir.join(name)
    }

    /// Read the configuration at `path` (missing means defaults) and apply the environment.
    pub fn from_path(path: &Path) -> Result<Self> {
        let invalid = |why: String| Error::Config(format!("{}: {why}", path.display()));
        match std::fs::read_to_string(path) {
            Ok(text) => {
                let file: FileConfig =
                    serde_json::from_str(&text).map_err(|e| invalid(e.to_string()))?;
                Self::resolve(Some(file), Some(path.to_path_buf())).map_err(invalid)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                Self::resolve(None, None).map_err(invalid)
            }
            Err(e) => Err(invalid(e.to_string())),
        }
    }

    /// Defaults and environment only, as if no file existed.
    pub fn defaults() -> Self {
        Self::resolve(None, None).unwrap_or_else(|_| Self::compiled())
    }

    /// The compiled defaults with no environment applied.
    fn compiled() -> Self {
        let state_dir = PathBuf::from(DEFAULT_STATE_DIR);
        let cache_dir = PathBuf::from(DEFAULT_CACHE_DIR);
        Config {
            source: None,
            db: state_dir.join("argus.sqlite3"),
            model_dir: cache_dir.join("models").join(MODEL_DIR_NAME),
            state_dir,
            cache_dir,
            log_dir: PathBuf::from(DEFAULT_LOG_DIR),
            capture_policy: PathBuf::from(DEFAULT_CAPTURE_POLICY),
            utc_offset_secs: 0,
            corpus: CorpusRules {
                roots: vec![],
                deny: default_deny(),
                restricted: vec![],
                markdown_only_lanes: vec![],
                skip_dirs: default_skip_dirs(),
            },
            ranking: ClassRules {
                authority_names: strings(&["README.md"]),
                snapshot_dirs: strings(&["archive", "backup", "bk", ".bk"]),
                snapshot_markers: strings(&["-before"]),
                scratch_prefix: Some("tmp".into()),
                ..Default::default()
            },
            project_roots: vec![],
            health: HealthExpect {
                units: default_units(),
                capture_sources: strings(&["hook:claude", "hook:codex", "hook:zsh"]),
            },
        }
    }

    /// The fixed configuration the crate's unit tests run under: every corpus and ranking rule
    /// has at least one entry, so each rule is exercised without depending on the host.
    #[cfg(test)]
    pub fn fixture() -> Self {
        let mut c = Self::compiled();
        c.db = PathBuf::from("/nonexistent/argus-test/argus.sqlite3");
        c.state_dir = PathBuf::from("/nonexistent/argus-test");
        c.corpus.deny = ["/proc", "/sys", "/dev", "/run", "/boot", "/srv/private"]
            .iter()
            .map(PathBuf::from)
            .collect();
        c.corpus.restricted = vec![Restricted {
            prefix: PathBuf::from("/srv/library"),
            admit: vec![
                PathBuf::from("/srv/library/notes"),
                PathBuf::from("/srv/library/index.md"),
            ],
            markdown_only: true,
        }];
        c.corpus.markdown_only_lanes = vec![vec!["ops".into(), "review".into()]];
        c.corpus.skip_dirs.push("arc".into());
        c.ranking = ClassRules {
            authority_paths: strings(&["/ops/std/", "/ops/policy/"]),
            authority_names: strings(&["README.md", "index.md"]),
            authority_parents: strings(&["ops/cmd"]),
            record_paths: strings(&["/tasks/done/"]),
            snapshot_dirs: strings(&["review", "arc", "tmp", "bk", "archive"]),
            snapshot_dir_suffixes: strings(&["-pre"]),
            snapshot_markers: strings(&["-before"]),
            scratch_prefix: Some("tmp".into()),
        };
        c.project_roots = vec!["/srv/projects/".into()];
        c.utc_offset_secs = 10 * 3600;
        c
    }
}

static CONFIG: OnceLock<std::result::Result<Config, String>> = OnceLock::new();

/// The configuration file path in force.
pub fn config_path() -> PathBuf {
    env_path("ARGUS_CONFIG").unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG))
}

/// Load and cache the configuration for this process; an invalid file is an error every time.
pub fn load() -> Result<&'static Config> {
    let cached = CONFIG.get_or_init(|| {
        #[cfg(test)]
        {
            Ok(Config::fixture())
        }
        #[cfg(not(test))]
        {
            // keep the bare reason: `load` wraps it in `Error::Config` again, whose text adds the
            // `config:` prefix and the recovery hint once
            Config::from_path(&config_path()).map_err(|e| match e {
                Error::Config(reason) => reason,
                other => other.to_string(),
            })
        }
    });
    cached.as_ref().map_err(|m| Error::Config(m.clone()))
}

/// The configuration in force. Adapters call [`load`] first and stop on an invalid file, so the
/// fallback to defaults here is reached only by library callers that skipped that check.
pub fn get() -> &'static Config {
    static FALLBACK: OnceLock<Config> = OnceLock::new();
    load().unwrap_or_else(|_| FALLBACK.get_or_init(Config::defaults))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Resolve `json` under an empty environment, whatever the test process inherited.
    fn parse(json: &str) -> std::result::Result<Config, String> {
        let f: FileConfig = serde_json::from_str(json).map_err(|e| e.to_string())?;
        Config::resolve_with(Some(f), None, &|_| None)
    }

    #[test]
    fn environment_overrides_the_file() {
        let f: FileConfig =
            serde_json::from_str(r#"{"version":1,"state_dir":"/srv/argus","utc_offset":"+01:00"}"#)
                .unwrap();
        let env = |name: &str| -> Option<std::ffi::OsString> {
            match name {
                "ARGUS_DB" => Some("/elsewhere/store.sqlite3".into()),
                "ARGUS_UTC_OFFSET" => Some("-03:30".into()),
                _ => None,
            }
        };
        let c = Config::resolve_with(Some(f), None, &env).unwrap();
        assert_eq!(c.db, PathBuf::from("/elsewhere/store.sqlite3"));
        assert_eq!(c.state_dir, PathBuf::from("/srv/argus"));
        assert_eq!(c.utc_offset_secs, -(3 * 3600 + 30 * 60));
    }

    #[test]
    fn an_empty_file_is_the_documented_defaults() {
        let c = parse(r#"{"version":1}"#).unwrap();
        assert_eq!(c.db, PathBuf::from("/var/lib/argus/argus.sqlite3"));
        assert_eq!(c.corpus.deny, default_deny());
        assert_eq!(c.ranking.authority_names, vec!["README.md".to_string()]);
        assert_eq!(c.health.units.len(), 5);
        assert!(c.project_roots.is_empty());
        // a corpus that merely lives under /tmp is not demoted as scratch by the defaults
        use crate::retrieval::DocClass;
        assert_eq!(
            DocClass::of_with(&c.ranking, "/tmp/demo/notes/plan.md"),
            DocClass::Ordinary
        );
        assert_eq!(
            DocClass::of_with(&c.ranking, "/srv/notes/tmp-draft.md"),
            DocClass::Snapshot
        );
    }

    #[test]
    fn paths_derive_from_the_state_and_cache_directories() {
        let c =
            parse(r#"{"version":1,"state_dir":"/srv/argus","cache_dir":"/srv/cache"}"#).unwrap();
        assert_eq!(c.db, PathBuf::from("/srv/argus/argus.sqlite3"));
        assert_eq!(
            c.model_dir,
            PathBuf::from("/srv/cache/models/bge-small-en-v1.5")
        );
    }

    #[test]
    fn malformed_values_are_named_errors() {
        assert!(parse(r#"{"version":2}"#).unwrap_err().contains("version 2"));
        assert!(serde_json::from_str::<FileConfig>(r#"{"version":1,"stat_dir":"/x"}"#).is_err());
        assert!(parse(r#"{"version":1,"state_dir":"relative"}"#)
            .unwrap_err()
            .contains("absolute"));
        assert!(parse(r#"{"version":1,"utc_offset":"+25:00"}"#)
            .unwrap_err()
            .contains("utc_offset"));
        assert!(
            parse(r#"{"version":1,"corpus":{"restricted":[{"prefix":"/a","admit":["/b"]}]}}"#)
                .unwrap_err()
                .contains("not under its prefix")
        );
        assert!(
            parse(r#"{"version":1,"health":{"units":{"x.service":"running"}}}"#)
                .unwrap_err()
                .contains("x.service")
        );
        assert!(parse(r#"{"version":1,"scope":{"project_roots":["/"]}}"#).is_err());
    }

    #[test]
    fn a_missing_file_is_defaults_and_a_bad_file_names_its_path() {
        let missing = Config::from_path(Path::new("/nonexistent/argus.json")).unwrap();
        assert_eq!(missing.source, None);
        let p = std::env::temp_dir().join(format!("argus-config-{}.json", std::process::id()));
        std::fs::write(&p, "{\"version\":1,").unwrap();
        let err = Config::from_path(&p).unwrap_err();
        assert!(matches!(err, Error::Config(_)));
        assert!(err.to_string().contains(&p.display().to_string()));
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn offsets_parse_both_signs_and_refuse_garbage() {
        assert_eq!(parse_offset("Z"), Some(0));
        assert_eq!(parse_offset("+10:00"), Some(36_000));
        assert_eq!(parse_offset("-05:30"), Some(-19_800));
        assert_eq!(parse_offset("10:00"), None);
        assert_eq!(parse_offset("+1a:00"), None);
    }
}
