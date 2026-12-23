//! The corpus contract as code: one place answers "may this path be in the file projection?"
//! for the indexer, the reconciler, the prune and the rebuild, so the four can never disagree.
//! Every refusal names its rule, and runs report counts per rule:
//!
//! | rule | refuses |
//! |---|---|
//! | K2 | a path under a denied tree, or under a restricted prefix and not admitted |
//! | K3 | a skipped directory name (in a walk, or anywhere below a configured root), or a directory deeper than [`MAX_DEPTH`] |
//! | K4 | a symbolic link, or a path that does not resolve to itself |
//! | K6 | a file larger than [`MAX_PROJECT_BYTES`] |
//! | K7 | a non-Markdown file under a Markdown-only lane |
//! | K12 | the rest of a run past [`MAX_ENTRIES`] or [`MAX_FILES`] (reported as `partial`) |
//! | K14 | a non-Markdown file under a restricted prefix that admits Markdown only |
//!
//! The denied trees, restricted prefixes, lanes and skipped directory names are configuration
//! (`crate::config::CorpusRules`); the bounds are fixed here.

use std::path::{Component, Path, PathBuf};

use crate::config::CorpusRules;

/// Largest file that gets any projection row (rule K6).
pub const MAX_PROJECT_BYTES: u64 = 64 * 1024 * 1024;
/// Deepest directory level walked below a root (rule K3).
pub const MAX_DEPTH: usize = 16;
/// Most directory entries one run walks (rule K12).
pub const MAX_ENTRIES: usize = 600_000;
/// Most admitted files one run indexes (rule K12).
pub const MAX_FILES: usize = 50_000;

/// The rule that keeps a path out of the projection under the configured rules.
pub fn path_rule(path: &Path) -> Option<&'static str> {
    rule_for(&crate::config::get().corpus, path)
}

/// The rule that keeps a path out of the projection, judged from the path alone.
pub fn rule_for(rules: &CorpusRules, path: &Path) -> Option<&'static str> {
    if rules.deny.iter().any(|p| path.starts_with(p)) {
        return Some("K2");
    }
    if skipped_below_root(rules, path) {
        return Some("K3");
    }
    for r in &rules.restricted {
        if path.starts_with(&r.prefix) {
            if !r.admit.iter().any(|a| path.starts_with(a)) {
                return Some("K2");
            }
            if r.markdown_only && !is_markdown(path) {
                return Some("K14");
            }
        }
    }
    if !is_markdown(path) && in_markdown_only_lane(rules, path) {
        return Some("K7");
    }
    None
}

/// True when a directory name is one the walk never enters (rule K3).
pub fn skipped_dir(name: &str) -> bool {
    crate::config::get()
        .corpus
        .skip_dirs
        .iter()
        .any(|d| d == name)
}

/// True when a directory between the longest configured root containing `path` and the path
/// itself has a skipped name (rule K3). The walk never enters such a directory; this gives the
/// watcher, the reconciler and the prune the same answer for a path under a configured root,
/// so a `.git` or `node_modules` file never arrives through them. A path under no configured
/// root (an ad hoc `argus index` root) is judged by the walk alone.
fn skipped_below_root(rules: &CorpusRules, path: &Path) -> bool {
    let Some(root) = rules
        .roots
        .iter()
        .filter(|r| path.starts_with(r))
        .max_by_key(|r| r.as_os_str().len())
    else {
        return false;
    };
    let Some(parent) = path.parent() else {
        return false;
    };
    parent
        .strip_prefix(root)
        .map(|below| {
            below.components().any(|c| {
                let name = c.as_os_str().to_string_lossy();
                rules.skip_dirs.iter().any(|d| *d == name)
            })
        })
        .unwrap_or(false)
}

/// The rule that keeps a file of this size out of the projection.
pub fn size_rule(size: u64) -> Option<&'static str> {
    (size > MAX_PROJECT_BYTES).then_some("K6")
}

fn is_markdown(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("md"))
}

/// True for any path holding one of the configured lanes as consecutive directory names.
pub fn in_markdown_only_lane(rules: &CorpusRules, path: &Path) -> bool {
    let parts: Vec<Component> = path.components().collect();
    rules.markdown_only_lanes.iter().any(|lane| {
        parts.windows(lane.len()).any(|w| {
            w.iter()
                .zip(lane)
                .all(|(c, name)| c.as_os_str() == name.as_str())
        })
    })
}

/// True when the path resolves to itself: neither it nor any directory above it is a symbolic
/// link (rule K4, applied to every indexed path, not only during a walk).
pub fn resolves_to_itself(path: &Path) -> bool {
    std::fs::canonicalize(path)
        .map(|c| c == path)
        .unwrap_or(false)
}

/// Check a declared root before walking it (rules K2 and K4): it must exist, must not be a path
/// rule refusal, and must resolve to itself, so a linked root cannot carry the walk elsewhere.
pub fn check_root(root: &Path) -> Result<PathBuf, &'static str> {
    if let Some(r) = path_rule(root) {
        // a root that is itself an admitted Markdown-only directory passes K14 (it is not a file)
        if !(r == "K14" && root.is_dir()) {
            return Err(r);
        }
    }
    let canonical = std::fs::canonicalize(root).map_err(|_| "missing")?;
    if canonical != root {
        return Err("K4");
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_rules_name_their_contract_rule() {
        // the unit-test configuration (`crate::config::Config::fixture`)
        let p = |s: &str| path_rule(Path::new(s));
        assert_eq!(p("/srv/notes/x.md"), None);
        assert_eq!(
            p("/srv/p/ops/review/summary.md"),
            None,
            "Markdown reviews stay"
        );
        assert_eq!(p("/srv/p/ops/review/bench.json"), Some("K7"));
        assert_eq!(p("/srv/ops/review/audit/x/log.txt"), Some("K7"));
        assert_eq!(
            p("/srv/x/review/notes.json"),
            None,
            "a `review` directory outside the configured lane is ordinary"
        );
        assert_eq!(p("/srv/library/notes/i.md"), None);
        assert_eq!(p("/srv/library/notes/ledger.pdf"), Some("K14"));
        assert_eq!(p("/srv/library/index.md"), None);
        assert_eq!(p("/srv/library/book.md"), Some("K2"));
        assert_eq!(p("/srv/library/keys/api-key.md"), Some("K2"));
        assert_eq!(p("/srv/private/i.md"), Some("K2"));
        assert_eq!(p("/proc/self/status"), Some("K2"));
        assert_eq!(size_rule(MAX_PROJECT_BYTES), None);
        assert_eq!(size_rule(MAX_PROJECT_BYTES + 1), Some("K6"));
    }

    #[test]
    fn skipped_directories_under_a_configured_root_are_refused_on_every_path() {
        let mut rules = crate::config::Config::fixture().corpus;
        rules.roots = vec![PathBuf::from("/srv/notes")];
        let r = |rules: &CorpusRules, s: &str| rule_for(rules, Path::new(s));
        assert_eq!(r(&rules, "/srv/notes/.git/config"), Some("K3"));
        assert_eq!(r(&rules, "/srv/notes/a/node_modules/b/x.md"), Some("K3"));
        assert_eq!(r(&rules, "/srv/notes/plan.md"), None);
        assert_eq!(
            r(&rules, "/srv/notes/target.md"),
            None,
            "a file name is not a directory"
        );
        // the root itself may carry a skipped name: the operator named it
        rules.roots = vec![PathBuf::from("/srv/tmp")];
        assert_eq!(r(&rules, "/srv/tmp/notes.md"), None);
        // outside every configured root the walk alone decides
        assert_eq!(r(&rules, "/elsewhere/.git/x.md"), None);
    }

    #[test]
    fn rules_are_data_not_a_fixed_layout() {
        let mut rules = crate::config::Config::fixture().corpus;
        rules.deny.clear();
        rules.restricted.clear();
        rules.markdown_only_lanes = vec![vec!["evidence".into()]];
        assert_eq!(rule_for(&rules, Path::new("/srv/private/i.md")), None);
        assert_eq!(
            rule_for(&rules, Path::new("/a/evidence/run.json")),
            Some("K7")
        );
        assert_eq!(rule_for(&rules, Path::new("/a/evidence/run.md")), None);
        assert!(skipped_dir(".git") && skipped_dir("arc") && !skipped_dir("notes"));
    }

    #[test]
    fn roots_must_exist_be_admitted_and_resolve_to_themselves() {
        let d = std::env::temp_dir().join(format!("argus-corpus-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("real")).unwrap();
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        assert!(check_root(&d.join("real")).is_ok());
        assert_eq!(check_root(&d.join("link")), Err("K4"));
        assert_eq!(check_root(&d.join("absent")), Err("missing"));
        assert_eq!(check_root(Path::new("/proc/self")), Err("K2"));
        assert_eq!(check_root(Path::new("/srv/library/keys")), Err("K2"));
        let _ = std::fs::remove_dir_all(&d);
    }
}
