//! Write pause — a maintenance switch that keeps writers off the store while it is swapped,
//! restored or migrated.
//!
//! While the marker file exists, adapters must not open the store for writing. Event appends
//! are dropped fail-soft and each drop is counted in a payload-free drop log beside the marker,
//! so the loss window is exact and no private content is written anywhere. Maintenance verbs
//! refuse instead. Procedure: README, "Ledger invariants and recovery".

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// The marker path in force for this process: `$ARGUS_PAUSE`, else `<state_dir>/write.pause`.
pub fn pause_path() -> PathBuf {
    std::env::var_os("ARGUS_PAUSE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::config::get().state("write.pause"))
}

/// True while writes are paused.
pub fn is_paused() -> bool {
    is_paused_at(&pause_path())
}

pub fn is_paused_at(marker: &Path) -> bool {
    marker.exists()
}

/// Drop-log path for a marker: `<marker>.dropped`.
pub fn drop_log_for(marker: &Path) -> PathBuf {
    let mut s = marker.as_os_str().to_owned();
    s.push(".dropped");
    PathBuf::from(s)
}

/// Record one dropped write: epoch seconds, kind and source only — never the payload.
/// Best effort: a failure to record is itself silent, because the caller is fail-soft.
pub fn record_dropped(kind: &str, source: &str) {
    record_dropped_at(&pause_path(), kind, source)
}

pub fn record_dropped_at(marker: &Path, kind: &str, source: &str) {
    let clean = |s: &str| {
        s.chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect::<String>()
    };
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(drop_log_for(marker))
    {
        let _ = writeln!(f, "{}\t{}\t{}", crate::now(), clean(kind), clean(source));
    }
}

/// Token compiled into every Argus build that honours the write pause (the marker's file name).
pub const PAUSE_AWARE_TOKEN: &[u8] = b"write.pause";

/// A running Argus writer whose binary predates the write pause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleWriter {
    pub pid: u32,
    pub exe: String,
}

/// Running `argus` or `argus-mcp` processes whose binary does not contain the pause token. Such a
/// process ignores the pause and could commit during a migration or swap window, outside both the
/// carry-over and the drop log. Root sees every process. A process running this very binary
/// (same device and inode as `/proc/self/exe`) is pause-aware by construction and is not read.
pub fn stale_writers() -> Vec<StaleWriter> {
    use std::os::unix::fs::MetadataExt;
    let mut out = Vec::new();
    let Ok(dir) = std::fs::read_dir("/proc") else {
        return out;
    };
    let own = std::fs::metadata("/proc/self/exe")
        .ok()
        .map(|m| (m.dev(), m.ino()));
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let Ok(exe) = std::fs::read_link(format!("/proc/{pid}/exe")) else {
            continue;
        };
        let exe = exe.to_string_lossy().replace(" (deleted)", "");
        let base = exe.rsplit('/').next().unwrap_or("");
        if base != "argus" && base != "argus-mcp" {
            continue;
        }
        let exe_path = format!("/proc/{pid}/exe");
        let same_binary = own.is_some()
            && std::fs::metadata(&exe_path)
                .ok()
                .map(|m| (m.dev(), m.ino()))
                == own;
        // Another build is scanned for the token once; binaries are a few tens of megabytes.
        let aware = same_binary
            || std::fs::read(&exe_path)
                .map(|bytes| {
                    bytes
                        .windows(PAUSE_AWARE_TOKEN.len())
                        .any(|w| w == PAUSE_AWARE_TOKEN)
                })
                .unwrap_or(false);
        if !aware && pid != std::process::id() {
            out.push(StaleWriter { pid, exe });
        }
    }
    out
}

/// Holds the write pause for its lifetime: creates the marker and removes it on drop, so an
/// error path can never leave the store paused by this process.
pub struct PauseGuard {
    marker: PathBuf,
}

impl PauseGuard {
    /// Set the pause. Refuses if the marker already exists (someone else is maintaining the store).
    pub fn acquire() -> std::io::Result<Self> {
        Self::acquire_at(&pause_path())
    }

    pub fn acquire_at(marker: &Path) -> std::io::Result<Self> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(marker)?;
        Ok(PauseGuard {
            marker: marker.to_path_buf(),
        })
    }

    pub fn marker(&self) -> &Path {
        &self.marker
    }

    /// Writes dropped while this pause was held (lines in the drop log).
    pub fn dropped(&self) -> usize {
        std::fs::read_to_string(drop_log_for(&self.marker))
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }
}

impl Drop for PauseGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.marker);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let mut d = std::env::temp_dir();
        d.push(format!("argus-pause-test-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn marker_controls_the_pause_and_drops_are_payload_free() {
        let d = scratch("marker");
        let marker = d.join("write.pause");
        assert!(!is_paused_at(&marker));
        std::fs::write(&marker, "").unwrap();
        assert!(is_paused_at(&marker));
        record_dropped_at(&marker, "cmd.run", "hook:zsh");
        record_dropped_at(&marker, "ai.turn\nforged", "hook:claude");
        let log = std::fs::read_to_string(drop_log_for(&marker)).unwrap();
        let lines: Vec<_> = log.lines().collect();
        assert_eq!(lines.len(), 2, "control characters never split a record");
        assert!(lines[0].ends_with("\tcmd.run\thook:zsh"));
        assert!(lines[1].contains("ai.turnforged"));
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(drop_log_for(&marker))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn guard_refuses_a_held_pause_and_always_clears_its_own() {
        let d = scratch("guard");
        let marker = d.join("write.pause");
        {
            let g = PauseGuard::acquire_at(&marker).unwrap();
            assert!(is_paused_at(&marker));
            assert!(
                PauseGuard::acquire_at(&marker).is_err(),
                "second holder refused"
            );
            record_dropped_at(&marker, "cmd.run", "hook:zsh");
            assert_eq!(g.dropped(), 1);
        }
        assert!(!is_paused_at(&marker), "cleared on drop");
        let this_binary_is_aware = std::fs::read(std::env::current_exe().unwrap())
            .unwrap()
            .windows(PAUSE_AWARE_TOKEN.len())
            .any(|w| w == PAUSE_AWARE_TOKEN);
        assert!(this_binary_is_aware);
        std::fs::remove_dir_all(&d).unwrap();
    }
}
