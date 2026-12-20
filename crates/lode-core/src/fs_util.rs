//! Atomic persistence and private-directory helpers.

use std::fs::{self, File};
use std::path::Path;

use crate::error::{LodeError, Result};

/// Ensures `path` exists as a directory restricted to the current user where
/// supported by the platform.
///
/// On Unix this sets mode `0o700`. On Windows the directory is created normally
/// for now; explicit per-user DACL hardening under `%LOCALAPPDATA%` lands with
/// the `windows` crate in M6.
pub fn ensure_private_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() {
                return Err(LodeError::Other(format!(
                    "refusing symlink directory: {}",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(LodeError::Other(format!(
                    "expected directory, found file: {}",
                    path.display()
                )));
            }
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            return Ok(());
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
    }
    #[cfg(not(unix))]
    {
        #[cfg(windows)]
        if let Ok(meta) = fs::symlink_metadata(path) {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(LodeError::Other(format!(
                    "refusing symlink or junction directory: {}",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(LodeError::Other(format!(
                    "expected directory, found file: {}",
                    path.display()
                )));
            }
            return Ok(());
        }
        fs::create_dir_all(path)?;
    }
    Ok(())
}

/// Atomically writes `path` via a sibling temporary file + `sync_all` + rename.
///
/// If `write_fn` returns an error or panics, the temporary file is removed on
/// drop and any existing file at `path` remains untouched.
pub fn atomic_write_file<F>(path: &Path, write_fn: F) -> Result<()>
where
    F: FnOnce(&mut File) -> Result<()>,
{
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let mut tmp = tempfile::Builder::new()
        .prefix(".lode-tmp-")
        .tempfile_in(parent)?;
    write_fn(tmp.as_file_mut())?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| LodeError::Io(e.error))?;
    // Best-effort parent-directory fsync so the atomic rename survives power loss on Unix.
    #[cfg(unix)]
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}
