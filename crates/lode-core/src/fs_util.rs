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
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o700);
        fs::set_permissions(path, perms)?;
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
    Ok(())
}
