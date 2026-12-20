//! Operating mode detection (Full vs Portable) and strict path confinement
//! for portable deployments.

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

use lode_core::{LodeError, Result};
use serde::{Deserialize, Serialize};

/// Marker file placed next to the executable to activate Portable mode.
pub const PORTABLE_MARKER_FILE: &str = ".lode-portable";
/// Subdirectory under `portable_root` holding portable application data.
pub const PORTABLE_DATA_SUBDIR: &str = "data";
/// Subdirectory under `data` holding portable index files.
pub const PORTABLE_INDEX_SUBDIR: &str = "indexes";

/// Deployment mode controlling index storage, service usage, and capabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperatingMode {
    #[default]
    Full,
    Portable,
}

/// Capabilities and active limitations derived from the detected [`OperatingMode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeCapabilities {
    pub mode: OperatingMode,
    pub ntfs_mft_available: bool,
    pub wsl_bridge_available: bool,
    pub fallback_scanner_active: bool,
    pub portable_root: Option<PathBuf>,
    pub index_dir: PathBuf,
    pub limitations: Vec<String>,
}

/// Returns the default per-user index directory for Full mode.
pub fn default_user_index_dir() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(local) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
            return PathBuf::from(local)
                .join("Lode")
                .join(PORTABLE_INDEX_SUBDIR);
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(xdg).join("lode").join(PORTABLE_INDEX_SUBDIR);
        }
        if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            return PathBuf::from(home)
                .join(".local")
                .join("share")
                .join("lode")
                .join(PORTABLE_INDEX_SUBDIR);
        }
    }
    PathBuf::from(".").join("lode-indexes")
}

/// Detects whether Lode should run in [`OperatingMode::Portable`] or
/// [`OperatingMode::Full`] based on `force_portable` or a regular (non-symlink)
/// `.lode-portable` marker file in `exe_dir`.
pub fn detect_operating_mode(
    exe_dir: &Path,
    force_portable: bool,
    ntfs_service_reachable: bool,
) -> ModeCapabilities {
    let marker_present = fs::symlink_metadata(exe_dir.join(PORTABLE_MARKER_FILE))
        .ok()
        .is_some_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());

    if force_portable || marker_present {
        let index_dir = exe_dir
            .join(PORTABLE_DATA_SUBDIR)
            .join(PORTABLE_INDEX_SUBDIR);
        return ModeCapabilities {
            mode: OperatingMode::Portable,
            ntfs_mft_available: false,
            wsl_bridge_available: false,
            fallback_scanner_active: true,
            portable_root: Some(exe_dir.to_path_buf()),
            index_dir,
            limitations: vec![
                "NTFS MFT service disabled in portable mode; using standard folder scanner (slower initial scan)"
                    .into(),
                "WSL2 helper bridge disabled in portable mode".into(),
                "All index and cache data confined to the portable application folder".into(),
            ],
        };
    }

    let mut limitations = Vec::new();
    if !ntfs_service_reachable {
        limitations.push(
            "NTFS MFT service unavailable; using standard folder scanner (slower initial scan)"
                .into(),
        );
    }

    ModeCapabilities {
        mode: OperatingMode::Full,
        ntfs_mft_available: ntfs_service_reachable,
        wsl_bridge_available: true,
        fallback_scanner_active: !ntfs_service_reachable,
        portable_root: None,
        index_dir: default_user_index_dir(),
        limitations,
    }
}

/// Validates and confines `target` inside `portable_root`, rejecting empty
/// paths, `..` traversal components, symlinks anywhere between `portable_root`
/// and `target`, and any path resolving outside `portable_root`.
pub fn validate_portable_path(portable_root: &Path, target: &Path) -> Result<PathBuf> {
    if target.as_os_str().is_empty() {
        return Err(LodeError::Other(
            "portable path must not be empty".to_string(),
        ));
    }
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(LodeError::Other(format!(
            "portable path must not contain '..': {}",
            target.display()
        )));
    }

    let root_meta = fs::symlink_metadata(portable_root)?;
    if root_meta.file_type().is_symlink() || !root_meta.file_type().is_dir() {
        return Err(LodeError::Other(format!(
            "portable_root must be a non-symlink directory: {}",
            portable_root.display()
        )));
    }
    let canon_root = fs::canonicalize(portable_root)?;

    let (canon_ancestor, trailing): (PathBuf, Vec<OsString>) = if target.is_absolute() {
        let mut clean = PathBuf::new();
        for comp in target.components() {
            if !matches!(comp, Component::CurDir) {
                clean.push(comp.as_os_str());
            }
        }
        let mut cur = clean;
        let mut rev_trailing = Vec::new();
        loop {
            match fs::symlink_metadata(&cur) {
                Ok(m) => {
                    if m.file_type().is_symlink() {
                        return Err(LodeError::Other(format!(
                            "symlink not allowed in portable path: {}",
                            cur.display()
                        )));
                    }
                    break;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    let Some(name) = cur.file_name().map(|s| s.to_os_string()) else {
                        return Err(LodeError::Other(format!(
                            "portable path outside portable_root: {}",
                            target.display()
                        )));
                    };
                    rev_trailing.push(name);
                    if !cur.pop() {
                        return Err(LodeError::Other(format!(
                            "portable path outside portable_root: {}",
                            target.display()
                        )));
                    }
                }
                Err(e) => return Err(LodeError::Io(e)),
            }
        }

        let canon_ancestor = fs::canonicalize(&cur)?;
        if !canon_ancestor.starts_with(&canon_root) {
            return Err(LodeError::Other(format!(
                "portable path escapes portable_root: {}",
                target.display()
            )));
        }

        // Verify no intermediate directory between `portable_root` and `cur` is a symlink.
        let mut anc = cur;
        loop {
            let meta = fs::symlink_metadata(&anc)?;
            if meta.file_type().is_symlink() {
                return Err(LodeError::Other(format!(
                    "symlink not allowed in portable path: {}",
                    anc.display()
                )));
            }
            if fs::canonicalize(&anc)? == canon_root {
                break;
            }
            if !anc.pop() {
                return Err(LodeError::Other(format!(
                    "portable path escapes portable_root: {}",
                    target.display()
                )));
            }
        }

        rev_trailing.reverse();
        (canon_ancestor, rev_trailing)
    } else {
        if !target
            .components()
            .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        {
            return Err(LodeError::Other(format!(
                "invalid relative portable path: {}",
                target.display()
            )));
        }
        let mut cur = portable_root.to_path_buf();
        let mut deepest_existing = portable_root.to_path_buf();
        let mut trailing = Vec::new();
        let mut found_missing = false;

        for comp in target.components() {
            let Component::Normal(seg) = comp else {
                continue;
            };
            if found_missing {
                trailing.push(seg.to_os_string());
                continue;
            }
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(m) => {
                    if m.file_type().is_symlink() {
                        return Err(LodeError::Other(format!(
                            "symlink not allowed in portable path: {}",
                            cur.display()
                        )));
                    }
                    deepest_existing = cur.clone();
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    found_missing = true;
                    trailing.push(seg.to_os_string());
                }
                Err(e) => return Err(LodeError::Io(e)),
            }
        }

        let canon_ancestor = fs::canonicalize(&deepest_existing)?;
        if !canon_ancestor.starts_with(&canon_root) {
            return Err(LodeError::Other(format!(
                "portable path escapes portable_root: {}",
                target.display()
            )));
        }
        (canon_ancestor, trailing)
    };

    let mut result = canon_ancestor;
    for seg in trailing {
        result.push(seg);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Engine, EngineConfig};

    #[test]
    fn full_mode_when_no_marker_and_not_forced() {
        let dir = tempfile::tempdir().unwrap();
        let caps = detect_operating_mode(dir.path(), false, true);
        assert_eq!(caps.mode, OperatingMode::Full);
        assert!(caps.ntfs_mft_available);
        assert!(caps.wsl_bridge_available);
        assert!(!caps.fallback_scanner_active);
        assert_eq!(caps.portable_root, None);
        assert!(caps.limitations.is_empty());

        let caps_no_svc = detect_operating_mode(dir.path(), false, false);
        assert_eq!(caps_no_svc.mode, OperatingMode::Full);
        assert!(!caps_no_svc.ntfs_mft_available);
        assert!(caps_no_svc.wsl_bridge_available);
        assert!(caps_no_svc.fallback_scanner_active);
        assert!(!caps_no_svc.limitations.is_empty());
    }

    #[test]
    fn portable_mode_via_marker_file_or_force_flag() {
        let dir = tempfile::tempdir().unwrap();
        let forced = detect_operating_mode(dir.path(), true, true);
        assert_eq!(forced.mode, OperatingMode::Portable);
        assert!(!forced.ntfs_mft_available);
        assert!(!forced.wsl_bridge_available);
        assert!(forced.fallback_scanner_active);
        assert_eq!(forced.portable_root, Some(dir.path().to_path_buf()));
        assert_eq!(
            forced.index_dir,
            dir.path()
                .join(PORTABLE_DATA_SUBDIR)
                .join(PORTABLE_INDEX_SUBDIR)
        );
        assert!(!forced.limitations.is_empty());

        // Regular marker file activates portable mode.
        fs::write(dir.path().join(PORTABLE_MARKER_FILE), b"").unwrap();
        let via_marker = detect_operating_mode(dir.path(), false, true);
        assert_eq!(via_marker.mode, OperatingMode::Portable);
        assert_eq!(via_marker.portable_root, Some(dir.path().to_path_buf()));
    }

    #[cfg(unix)]
    #[test]
    fn portable_marker_symlink_is_rejected() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let real_file = outside.path().join("marker");
        fs::write(&real_file, b"").unwrap();
        symlink(&real_file, dir.path().join(PORTABLE_MARKER_FILE)).unwrap();

        let caps = detect_operating_mode(dir.path(), false, true);
        assert_eq!(caps.mode, OperatingMode::Full);
        assert_eq!(caps.portable_root, None);
    }

    #[test]
    fn validate_portable_path_allows_normal_and_nested_nonexistent() {
        let root_dir = tempfile::tempdir().unwrap();
        let root = root_dir.path();
        fs::create_dir_all(root.join("data")).unwrap();

        let canon_root = fs::canonicalize(root).unwrap();

        let rel_existing = validate_portable_path(root, Path::new("data")).unwrap();
        assert_eq!(rel_existing, canon_root.join("data"));

        let rel_nested = validate_portable_path(root, Path::new("data/indexes/content")).unwrap();
        assert_eq!(
            rel_nested,
            canon_root.join("data").join("indexes").join("content")
        );

        let abs_nested = validate_portable_path(root, &root.join("data/indexes/new_seg")).unwrap();
        assert_eq!(
            abs_nested,
            canon_root.join("data").join("indexes").join("new_seg")
        );

        let self_root = validate_portable_path(root, Path::new(".")).unwrap();
        assert_eq!(self_root, canon_root);
    }

    #[test]
    fn validate_portable_path_rejects_empty_and_parent_dir() {
        let root_dir = tempfile::tempdir().unwrap();
        let root = root_dir.path();

        assert!(validate_portable_path(root, Path::new("")).is_err());
        assert!(validate_portable_path(root, Path::new("../escape")).is_err());
        assert!(validate_portable_path(root, Path::new("data/../../escape")).is_err());
        assert!(validate_portable_path(root, &root.join("data/../escape")).is_err());
    }

    #[test]
    fn validate_portable_path_rejects_absolute_outside() {
        let root_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        let root = root_dir.path();

        assert!(validate_portable_path(root, outside_dir.path()).is_err());
        assert!(validate_portable_path(root, &outside_dir.path().join("indexes")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn validate_portable_path_rejects_symlink_escape_and_symlink_root() {
        use std::os::unix::fs::symlink;

        let root_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();
        let root = root_dir.path();

        // Symlink inside portable_root pointing outside.
        let link_out = root.join("escape_link");
        symlink(outside_dir.path(), &link_out).unwrap();
        assert!(validate_portable_path(root, Path::new("escape_link")).is_err());
        assert!(validate_portable_path(root, Path::new("escape_link/indexes")).is_err());
        assert!(validate_portable_path(root, &link_out.join("indexes")).is_err());

        // Self-loop symlink inside portable_root.
        let loop_link = root.join("loop_link");
        symlink(root, &loop_link).unwrap();
        assert!(validate_portable_path(root, &loop_link.join("data")).is_err());

        // Dangling symlink inside portable_root.
        let dangling = root.join("dangling");
        symlink(outside_dir.path().join("nonexistent"), &dangling).unwrap();
        assert!(validate_portable_path(root, Path::new("dangling")).is_err());
        assert!(validate_portable_path(root, Path::new("dangling/sub")).is_err());

        // Symlink as portable_root itself must be rejected.
        let sym_root = outside_dir.path().join("sym_root");
        symlink(root, &sym_root).unwrap();
        assert!(validate_portable_path(&sym_root, Path::new("data")).is_err());
    }

    #[test]
    fn engine_enforces_portable_confinement_on_open_and_save() {
        let portable = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        let err = Engine::open_or_create(EngineConfig {
            index_dir: Some(outside.path().join("indexes")),
            mode: OperatingMode::Portable,
            portable_root: Some(portable.path().to_path_buf()),
            ..EngineConfig::default()
        });
        assert!(err.is_err());

        let caps = detect_operating_mode(portable.path(), true, false);
        let mut engine = Engine::open_or_create(EngineConfig {
            index_dir: Some(caps.index_dir.clone()),
            mode: caps.mode,
            portable_root: caps.portable_root.clone(),
            limitations: caps.limitations.clone(),
            ..EngineConfig::default()
        })
        .unwrap();
        engine.save().unwrap();
        assert!(caps.index_dir.join("lode_commit.json").exists());

        let st = engine.status(false);
        assert_eq!(st.mode, OperatingMode::Portable);
        assert!(!st.limitations.is_empty());
    }
}
