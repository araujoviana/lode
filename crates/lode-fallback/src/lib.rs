use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use lode_core::{LodeError, Result, SkipReason, SkippedEntry, SourceId, SourceKind, VolumeRecord};

/// Maximum bytes read when checking for NUL bytes to classify a file as binary.
pub const BINARY_PROBE_BYTES: usize = 8 * 1024;

/// Default maximum file size for plain-text content indexing (16 MiB in M1).
pub const DEFAULT_MAX_TEXT_BYTES: u64 = 16 * 1024 * 1024;

/// Output of a non-following recursive directory walk.
#[derive(Debug, Default)]
pub struct WalkOutput {
    pub records: Vec<VolumeRecord>,
    pub skipped: Vec<SkippedEntry>,
}

/// Returns `true` if `bytes` likely represents a binary file (contains a NUL
/// byte in the first `BINARY_PROBE_BYTES` bytes).
#[inline]
pub fn is_likely_binary(bytes: &[u8]) -> bool {
    let probe = &bytes[..bytes.len().min(BINARY_PROBE_BYTES)];
    probe.contains(&0)
}

/// Reads up to `BINARY_PROBE_BYTES` from `path` (handling short reads) to check
/// if the file looks binary without reading the entire file.
pub fn file_is_likely_binary(path: &Path) -> std::io::Result<bool> {
    let mut f = File::open(path)?;
    read_binary_probe(&mut f)
}

fn read_binary_probe(f: &mut File) -> std::io::Result<bool> {
    let mut buf = [0u8; BINARY_PROBE_BYTES];
    let mut filled = 0usize;
    while filled < buf.len() {
        match f.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(is_likely_binary(&buf[..filled]))
}

/// Safely reads a UTF-8 text file with reparse rejection, early binary probe,
/// and a hard TOCTOU byte cap.
pub fn read_text_bounded(
    path: &Path,
    max_bytes: u64,
) -> std::result::Result<String, (SkipReason, Option<String>)> {
    let meta = fs::symlink_metadata(path).map_err(|e| {
        let reason = if e.kind() == std::io::ErrorKind::PermissionDenied {
            SkipReason::PermissionDenied
        } else {
            SkipReason::IoError
        };
        (reason, Some(e.to_string()))
    })?;
    if is_reparse_point(&meta) {
        return Err((SkipReason::SymlinkOrJunction, None));
    }
    if meta.len() > max_bytes {
        return Err((
            SkipReason::TooLarge,
            Some(format!("{} bytes > {} max", meta.len(), max_bytes)),
        ));
    }
    let mut file = File::open(path).map_err(|e| {
        let reason = if e.kind() == std::io::ErrorKind::PermissionDenied {
            SkipReason::PermissionDenied
        } else {
            SkipReason::IoError
        };
        (reason, Some(e.to_string()))
    })?;

    // Read the first probe window first so large binary files are rejected
    // without allocating the entire file into RAM.
    let mut probe = [0u8; BINARY_PROBE_BYTES];
    let mut filled = 0usize;
    while filled < probe.len() && (filled as u64) <= max_bytes {
        match file.read(&mut probe[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err((SkipReason::IoError, Some(e.to_string()))),
        }
    }
    if (filled as u64) > max_bytes {
        return Err((SkipReason::TooLarge, Some(format!("> {max_bytes} bytes"))));
    }
    if is_likely_binary(&probe[..filled]) {
        return Err((SkipReason::BinaryFile, None));
    }

    let mut bytes = Vec::with_capacity(filled);
    bytes.extend_from_slice(&probe[..filled]);
    let remaining_cap = max_bytes.saturating_sub(filled as u64).saturating_add(1);
    file.take(remaining_cap)
        .read_to_end(&mut bytes)
        .map_err(|e| (SkipReason::IoError, Some(e.to_string())))?;
    if (bytes.len() as u64) > max_bytes {
        return Err((SkipReason::TooLarge, Some(format!("> {max_bytes} bytes"))));
    }
    String::from_utf8(bytes).map_err(|_| {
        (
            SkipReason::UnsupportedFormat,
            Some("non-UTF-8 text (multi-encoding added in M3)".into()),
        )
    })
}

fn mtime_ms(meta: &fs::Metadata) -> i64 {
    match meta.modified() {
        Ok(time) => match time.duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
        },
        Err(_) => 0,
    }
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Walks `root` iteratively without following directory symlinks or Windows
/// junctions/reparse points, recording unreadable entries in `skipped`.
pub fn walk_folder(
    root: &Path,
    source_id: SourceId,
    source_kind: SourceKind,
) -> Result<WalkOutput> {
    let root_meta = fs::symlink_metadata(root).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            LodeError::Other(format!("root path does not exist: {}", root.display()))
        } else {
            LodeError::Io(e)
        }
    })?;

    let mut out = WalkOutput::default();
    let root_name = root
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| root.to_string_lossy().into_owned());

    let root_is_dir = root_meta.is_dir();
    out.records.push(VolumeRecord {
        path: root.to_path_buf(),
        parent_path: root.parent().map(Path::to_path_buf),
        name: root_name,
        size: if root_is_dir { 0 } else { root_meta.len() },
        mtime_ms: mtime_ms(&root_meta),
        is_dir: root_is_dir,
        is_reparse: is_reparse_point(&root_meta),
        source_id,
        source_kind,
    });

    if !root_is_dir {
        return Ok(out);
    }

    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                let reason = if e.kind() == std::io::ErrorKind::PermissionDenied {
                    SkipReason::PermissionDenied
                } else {
                    SkipReason::IoError
                };
                out.skipped.push(SkippedEntry {
                    path: dir,
                    reason,
                    detail: Some(e.to_string()),
                });
                continue;
            }
        };

        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    out.skipped.push(SkippedEntry {
                        path: dir.clone(),
                        reason: SkipReason::IoError,
                        detail: Some(e.to_string()),
                    });
                    continue;
                }
            };
            let path = entry.path();
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    let reason = if e.kind() == std::io::ErrorKind::PermissionDenied {
                        SkipReason::PermissionDenied
                    } else {
                        SkipReason::IoError
                    };
                    out.skipped.push(SkippedEntry {
                        path,
                        reason,
                        detail: Some(e.to_string()),
                    });
                    continue;
                }
            };

            let name = entry.file_name().to_string_lossy().into_owned();
            let reparse = is_reparse_point(&meta);
            let is_dir = meta.is_dir();

            out.records.push(VolumeRecord {
                path: path.clone(),
                parent_path: Some(dir.clone()),
                name,
                size: if is_dir { 0 } else { meta.len() },
                mtime_ms: mtime_ms(&meta),
                is_dir,
                is_reparse: reparse,
                source_id,
                source_kind,
            });

            if reparse {
                out.skipped.push(SkippedEntry {
                    path,
                    reason: SkipReason::SymlinkOrJunction,
                    detail: None,
                });
                continue;
            }

            if is_dir {
                stack.push(path);
            }
        }
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn binary_detection_handles_nul_and_text() {
        assert!(!is_likely_binary(b"hello world\nrust code"));
        assert!(!is_likely_binary(b""));
        assert!(is_likely_binary(b"abc\0def"));
        // NUL beyond the 8 KiB probe window is not scanned by the quick probe
        let mut buf = vec![b'a'; BINARY_PROBE_BYTES + 16];
        buf[BINARY_PROBE_BYTES + 5] = 0;
        assert!(!is_likely_binary(&buf));
    }

    #[test]
    fn walk_folder_collects_nested_files_and_dirs() {
        let dir = tempdir().unwrap();
        let sub = dir.path().join("src").join("nested");
        fs::create_dir_all(&sub).unwrap();
        fs::write(dir.path().join("README.md"), "hello").unwrap();
        fs::write(sub.join("main.rs"), "fn main() {}").unwrap();

        let out = walk_folder(dir.path(), SourceId(0), SourceKind::Folder).unwrap();
        assert!(out.skipped.is_empty());
        let names: Vec<&str> = out.records.iter().map(|r| r.name.as_str()).collect();
        assert!(names.contains(&"src"));
        assert!(names.contains(&"nested"));
        assert!(names.contains(&"README.md"));
        assert!(names.contains(&"main.rs"));
    }

    #[test]
    fn walk_folder_errors_on_missing_root() {
        let dir = tempdir().unwrap();
        let missing = dir.path().join("does-not-exist");
        assert!(walk_folder(&missing, SourceId(0), SourceKind::Folder).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn walk_folder_skips_symlink_directory_loop() {
        use std::os::unix::fs::symlink;
        let dir = tempdir().unwrap();
        let sub = dir.path().join("a");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("file.txt"), "data").unwrap();
        symlink(dir.path(), sub.join("loop")).unwrap();

        let out = walk_folder(dir.path(), SourceId(0), SourceKind::Folder).unwrap();
        assert!(
            out.skipped
                .iter()
                .any(|s| s.reason == SkipReason::SymlinkOrJunction)
        );
        // Should see file.txt exactly once (never descended into loop/)
        let file_hits = out.records.iter().filter(|r| r.name == "file.txt").count();
        assert_eq!(file_hits, 1);
    }

    #[test]
    fn file_binary_probe_reads_from_disk() {
        let dir = tempdir().unwrap();
        let txt = dir.path().join("ok.txt");
        let bin = dir.path().join("bad.bin");
        fs::write(&txt, "plain utf8 text").unwrap();
        fs::write(&bin, [0x7f, b'E', b'L', b'F', 0, 1, 2]).unwrap();
        assert!(!file_is_likely_binary(&txt).unwrap());
        assert!(file_is_likely_binary(&bin).unwrap());
    }
}
