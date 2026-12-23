//! Capture diagnostics — a bounded, payload-free log of capture failures.
//!
//! Capture never disrupts the harness, so a failure is reported here instead of on the
//! harness's terminal: one line per event, holding the time, harness, lifecycle, kind and error
//! class, never a payload, prompt, command or ref. The file is 0600 in a 0700 directory and is
//! rotated once at 1 MiB (`capture.log` → `capture.log.1`), so it cannot grow without bound.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

pub const MAX_BYTES: u64 = 1024 * 1024;

/// `$ARGUS_CAPTURE_LOG`, else `<log_dir>/capture.log`.
pub fn log_path() -> PathBuf {
    std::env::var_os("ARGUS_CAPTURE_LOG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| crate::config::get().log_dir.join("capture.log"))
}

fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(160).collect()
}

/// Append one diagnostic line to [`log_path`]. Best effort: a failure to log is itself silent.
pub fn note(fields: &[(&str, &str)]) {
    note_to(&log_path(), fields);
}

/// Append one diagnostic line to `path`, creating its private directory and rotating at
/// [`MAX_BYTES`].
pub fn note_to(path: &Path, fields: &[(&str, &str)]) {
    if let Some(dir) = path.parent() {
        let _ = crate::spool::private_dir(dir);
    }
    if fs::metadata(path)
        .map(|m| m.len() >= MAX_BYTES)
        .unwrap_or(false)
    {
        let mut old = path.as_os_str().to_owned();
        old.push(".1");
        let _ = fs::rename(path, PathBuf::from(old));
    }
    let line = fields
        .iter()
        .map(|(k, v)| format!("{k}={}", clean(v)))
        .collect::<Vec<_>>()
        .join(" ");
    if let Ok(mut f) = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
    {
        // one write call per line: O_APPEND keeps concurrent writers' lines whole (writeln! may
        // split a line into several writes, which interleave under load)
        let _ = f.write_all(format!("{} {line}\n", crate::now()).as_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn lines_are_bounded_control_free_and_rotated() {
        let mut d = std::env::temp_dir();
        d.push(format!("argus-diag-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let p = d.join("log/capture.log");
        let write = |fields: &[(&str, &str)]| note_to(&p, fields);
        write(&[("harness", "claude"), ("error", "busy\nforged line")]);
        let text = fs::read_to_string(&p).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains("error=busyforged line"));
        assert_eq!(
            fs::metadata(&p).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(p.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        fs::write(&p, vec![b'x'; MAX_BYTES as usize]).unwrap();
        write(&[("harness", "zsh")]);
        assert!(d.join("log/capture.log.1").exists());
        assert!(fs::metadata(&p).unwrap().len() < 200);
        fs::remove_dir_all(&d).unwrap();
    }
}
