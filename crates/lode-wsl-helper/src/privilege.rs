//! Token file validation and Linux privilege dropping.

use std::fs;
use std::io::Read;
use std::path::Path;

use lode_core::{LodeError, Result};
use lode_ipc::wsl::validate_token;

const MAX_TOKEN_FILE_BYTES: u64 = 4 * 1024;

/// Reads a shared authentication token from `path`, enforcing regular-file,
/// non-symlink, owner-only (`0600` on Unix), root-ownership when started as
/// root, bounded-size (`<= 4 KiB`), and `lode_ipc::wsl::validate_token` checks.
pub fn read_token_file(path: &Path) -> Result<String> {
    #[cfg(not(target_os = "linux"))]
    {
        let pre_meta = fs::symlink_metadata(path)?;
        if pre_meta.file_type().is_symlink() {
            return Err(LodeError::Other(format!(
                "refusing symlink token file: {}",
                path.display()
            )));
        }
        if !pre_meta.file_type().is_file() {
            return Err(LodeError::Other(format!(
                "token path is not a regular file: {}",
                path.display()
            )));
        }
    }

    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(LodeError::Other(format!(
            "token path is not a regular file: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mode = meta.permissions().mode();
        if (mode & 0o077) != 0 {
            return Err(LodeError::Other(format!(
                "token file {} has overly permissive mode {:04o} (must be owner-only, e.g. 0600)",
                path.display(),
                mode & 0o777
            )));
        }
        #[cfg(target_os = "linux")]
        // SAFETY: `geteuid()` takes no arguments and has no preconditions.
        if unsafe { libc::geteuid() } == 0 && meta.uid() != 0 {
            return Err(LodeError::Other(format!(
                "token file {} must be owned by root (uid 0), found uid {}",
                path.display(),
                meta.uid()
            )));
        }
        #[cfg(not(target_os = "linux"))]
        let _ = meta.uid();
    }
    if meta.len() > MAX_TOKEN_FILE_BYTES {
        return Err(LodeError::Other(format!(
            "token file {} bytes exceeds {MAX_TOKEN_FILE_BYTES}",
            meta.len()
        )));
    }

    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(MAX_TOKEN_FILE_BYTES.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if (bytes.len() as u64) > MAX_TOKEN_FILE_BYTES {
        return Err(LodeError::Other(format!(
            "token file exceeds {MAX_TOKEN_FILE_BYTES} bytes"
        )));
    }

    let text = std::str::from_utf8(&bytes)
        .map_err(|e| LodeError::Other(format!("token file is not valid UTF-8: {e}")))?;
    let trimmed = text.trim();
    validate_token(trimmed)?;
    Ok(trimmed.to_owned())
}

/// Drops root privileges (supplementary groups, GID, UID) on Linux and fails
/// closed if `uid == 0 || gid == 0` or if real/effective/saved UID/GID do not
/// all match `(uid, gid)` afterwards.
#[cfg(target_os = "linux")]
pub fn drop_privileges(uid: u32, gid: u32) -> Result<()> {
    if uid == 0 || gid == 0 {
        return Err(LodeError::Other(
            "refusing to drop privileges to root (uid=0 or gid=0)".into(),
        ));
    }

    let (mut ruid, mut euid, mut suid) = (0u32, 0u32, 0u32);
    // SAFETY: Pointers point to valid stack `libc::uid_t` (`u32`) locals.
    if unsafe { libc::getresuid(&raw mut ruid, &raw mut euid, &raw mut suid) } != 0 {
        return Err(LodeError::Io(std::io::Error::last_os_error()));
    }

    if euid == 0 || ruid == 0 || suid == 0 {
        // SAFETY: Passing `size = 0` and `list = null` clears supplementary groups.
        if unsafe { libc::setgroups(0, std::ptr::null()) } != 0 {
            return Err(LodeError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `setresgid` sets real, effective, and saved GIDs using integer arguments.
        if unsafe { libc::setresgid(gid, gid, gid) } != 0 {
            return Err(LodeError::Io(std::io::Error::last_os_error()));
        }
        // SAFETY: `setresuid` sets real, effective, and saved UIDs using integer arguments.
        if unsafe { libc::setresuid(uid, uid, uid) } != 0 {
            return Err(LodeError::Io(std::io::Error::last_os_error()));
        }
    }

    let (mut actual_ruid, mut actual_euid, mut actual_suid) = (0u32, 0u32, 0u32);
    // SAFETY: Pointers point to valid stack `libc::uid_t` (`u32`) locals.
    if unsafe {
        libc::getresuid(
            &raw mut actual_ruid,
            &raw mut actual_euid,
            &raw mut actual_suid,
        )
    } != 0
    {
        return Err(LodeError::Io(std::io::Error::last_os_error()));
    }

    let (mut actual_rgid, mut actual_egid, mut actual_sgid) = (0u32, 0u32, 0u32);
    // SAFETY: Pointers point to valid stack `libc::gid_t` (`u32`) locals.
    if unsafe {
        libc::getresgid(
            &raw mut actual_rgid,
            &raw mut actual_egid,
            &raw mut actual_sgid,
        )
    } != 0
    {
        return Err(LodeError::Io(std::io::Error::last_os_error()));
    }

    if actual_ruid != uid
        || actual_euid != uid
        || actual_suid != uid
        || actual_rgid != gid
        || actual_egid != gid
        || actual_sgid != gid
    {
        return Err(LodeError::Other(format!(
            "privilege drop verification failed: expected uid={uid} gid={gid}, got uid=({actual_ruid},{actual_euid},{actual_suid}) gid=({actual_rgid},{actual_egid},{actual_sgid})"
        )));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const VALID_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

    #[cfg(unix)]
    #[test]
    fn token_file_permission_symlink_and_length_checks() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("token");
        std::fs::write(&token_path, format!("{VALID_TOKEN}\n")).unwrap();

        // 0644 must be rejected
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_token_file(&token_path).is_err());

        // 0640 must be rejected
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_token_file(&token_path).is_err());

        // 0600 must be accepted and trimmed
        std::fs::set_permissions(&token_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_token_file(&token_path).unwrap(), VALID_TOKEN);

        // Symlink must be rejected even if target is 0600
        let link = dir.path().join("token.link");
        symlink(&token_path, &link).unwrap();
        assert!(read_token_file(&link).is_err());

        // Short token must be rejected
        let short_path = dir.path().join("short");
        std::fs::write(&short_path, "too-short").unwrap();
        std::fs::set_permissions(&short_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_token_file(&short_path).is_err());

        // Oversized file (> 4 KiB) must be rejected
        let big_path = dir.path().join("big");
        std::fs::write(&big_path, vec![b'a'; (MAX_TOKEN_FILE_BYTES as usize) + 1]).unwrap();
        std::fs::set_permissions(&big_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_token_file(&big_path).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn drop_privileges_succeeds_for_current_unprivileged_ids_and_rejects_zero() {
        // SAFETY: `geteuid` and `getegid` have no preconditions.
        let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        assert!(drop_privileges(0, 0).is_err());
        assert!(drop_privileges(0, gid.max(1)).is_err());
        assert!(drop_privileges(uid.max(1), 0).is_err());
        if uid != 0 && gid != 0 {
            assert!(drop_privileges(uid, gid).is_ok());
            assert!(drop_privileges(uid.saturating_add(1), gid).is_err());
        }
    }
}
