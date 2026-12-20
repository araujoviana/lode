//! Persistent cursor state for `lode-wsl-helper`.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use lode_core::{LodeError, Result, atomic_write_file};
use lode_ipc::wsl::{WslWatchMode, validate_distro_name};
use serde::{Deserialize, Serialize};

const MAX_CURSOR_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperCursor {
    pub distro: String,
    pub cursor_seq: u64,
    pub last_full_scan_ms: i64,
    pub watch_mode: WslWatchMode,
}

impl HelperCursor {
    /// Loads a cursor JSON file if it exists, rejecting symlinks, non-regular
    /// files, and oversized payloads.
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let meta = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(LodeError::Io(e)),
        };
        if meta.file_type().is_symlink() {
            return Err(LodeError::Other(format!(
                "refusing symlink cursor file: {}",
                path.display()
            )));
        }
        if !meta.file_type().is_file() {
            return Err(LodeError::Other(format!(
                "cursor path is not a regular file: {}",
                path.display()
            )));
        }
        if meta.len() > MAX_CURSOR_BYTES {
            return Err(LodeError::Other(format!(
                "cursor file {} bytes exceeds {MAX_CURSOR_BYTES}",
                meta.len()
            )));
        }

        let file = File::open(path)?;
        let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
        file.take(MAX_CURSOR_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)?;
        if (bytes.len() as u64) > MAX_CURSOR_BYTES {
            return Err(LodeError::Other(format!(
                "cursor file exceeds {MAX_CURSOR_BYTES} bytes"
            )));
        }

        let cursor: Self = serde_json::from_slice(&bytes)
            .map_err(|e| LodeError::Other(format!("invalid cursor JSON: {e}")))?;
        validate_distro_name(&cursor.distro)?;
        Ok(Some(cursor))
    }

    /// Atomically persists the cursor file, refusing to overwrite a symlink.
    pub fn save(&self, path: &Path) -> Result<()> {
        validate_distro_name(&self.distro)?;
        if let Ok(meta) = fs::symlink_metadata(path)
            && meta.file_type().is_symlink()
        {
            return Err(LodeError::Other(format!(
                "refusing to write cursor through symlink: {}",
                path.display()
            )));
        }
        let encoded = serde_json::to_vec_pretty(self)
            .map_err(|e| LodeError::Other(format!("serialize cursor JSON: {e}")))?;
        atomic_write_file(path, |file| {
            file.write_all(&encoded)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_roundtrip_and_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cursor.json");

        assert_eq!(HelperCursor::load(&path).unwrap(), None);

        let cur = HelperCursor {
            distro: "Ubuntu-24.04".into(),
            cursor_seq: 42,
            last_full_scan_ms: 1_760_000_000_000,
            watch_mode: WslWatchMode::Inotify,
        };
        cur.save(&path).unwrap();
        assert_eq!(HelperCursor::load(&path).unwrap(), Some(cur));
    }

    #[cfg(unix)]
    #[test]
    fn cursor_rejects_symlinks() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("real.json");
        std::fs::write(&target, b"{}").unwrap();
        let link = dir.path().join("cursor.json");
        symlink(&target, &link).unwrap();

        assert!(HelperCursor::load(&link).is_err());
        let cur = HelperCursor {
            distro: "Ubuntu".into(),
            cursor_seq: 1,
            last_full_scan_ms: 0,
            watch_mode: WslWatchMode::WalkOnly,
        };
        assert!(cur.save(&link).is_err());
    }

    #[test]
    fn cursor_rejects_invalid_distro_and_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.json");
        let bad = HelperCursor {
            distro: "../escape".into(),
            cursor_seq: 1,
            last_full_scan_ms: 0,
            watch_mode: WslWatchMode::Inotify,
        };
        assert!(bad.save(&path).is_err());

        std::fs::write(&path, vec![b' '; (MAX_CURSOR_BYTES as usize) + 1]).unwrap();
        assert!(HelperCursor::load(&path).is_err());
    }
}
