//! Non-following filesystem walker emitting `WslWireRecord`s.

use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use lode_core::{LodeError, Result};
use lode_fallback::{ExcludeScope, ExclusionRules};
use lode_ipc::wsl::WslWireRecord;
#[cfg(unix)]
use lode_ipc::wsl::validate_linux_path;

pub const DEFAULT_VIRTUAL_EXCLUDES: &[&str] = &["/proc", "/sys", "/dev", "/run", "/mnt", "/snap"];

#[derive(Debug, Clone)]
pub struct WalkConfig {
    pub roots: Vec<PathBuf>,
    pub exclusions: ExclusionRules,
    pub virtual_excludes: Vec<PathBuf>,
    pub max_text_bytes: u64,
    pub max_doc_bytes: u64,
}

fn meta_mtime_ms(meta: &fs::Metadata) -> i64 {
    match meta.modified() {
        Ok(time) => match time.duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
        },
        Err(_) => 0,
    }
}

fn record_from_meta(path: &Path, meta: &fs::Metadata) -> Result<WslWireRecord> {
    let linux_path = path.to_string_lossy().into_owned();
    #[cfg(unix)]
    validate_linux_path(&linux_path)?;

    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| linux_path.clone());

    let is_symlink = meta.file_type().is_symlink();
    let is_dir = !is_symlink && meta.is_dir();
    let size = if is_dir { 0 } else { meta.len() };
    let mtime_ms = meta_mtime_ms(meta);

    #[cfg(unix)]
    let (inode, dev) = {
        use std::os::unix::fs::MetadataExt;
        (meta.ino(), meta.dev())
    };
    #[cfg(not(unix))]
    let (inode, dev) = (0u64, 0u64);

    Ok(WslWireRecord {
        linux_path,
        name,
        size,
        mtime_ms,
        is_dir,
        is_symlink,
        inode,
        dev,
    })
}

/// Stats `path` without following symlinks and converts it into a [`WslWireRecord`].
/// Returns `Ok(None)` if the path does not exist.
pub fn stat_record(path: &Path) -> Result<Option<WslWireRecord>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(LodeError::Io(e)),
    };
    record_from_meta(path, &meta).map(Some)
}

fn is_virtual_excluded(path: &Path, active_virtual: &[&Path]) -> bool {
    active_virtual
        .iter()
        .any(|virt| path == *virt || path.starts_with(virt))
}

/// Walks `config.roots` iteratively without descending into symlinks,
/// skipping `virtual_excludes` (when the root is an ancestor of the virtual
/// mount) and paths matching `ExcludeScope::All`.
pub fn walk_roots(config: &WalkConfig) -> Result<Vec<WslWireRecord>> {
    let mut records = Vec::new();

    for root in &config.roots {
        let active_virtual: Vec<&Path> = config
            .virtual_excludes
            .iter()
            .map(PathBuf::as_path)
            .filter(|virt| virt.starts_with(root))
            .collect();

        if is_virtual_excluded(root, &active_virtual)
            || config.exclusions.match_path(root) == Some(ExcludeScope::All)
        {
            continue;
        }

        let root_meta = fs::symlink_metadata(root).map_err(|e| {
            if e.kind() == ErrorKind::NotFound {
                LodeError::Other(format!("root path does not exist: {}", root.display()))
            } else {
                LodeError::Io(e)
            }
        })?;
        let root_rec = record_from_meta(root, &root_meta)?;
        let root_is_dir = root_rec.is_dir;
        records.push(root_rec);

        if !root_is_dir {
            continue;
        }

        let mut stack = vec![root.clone()];
        while let Some(dir) = stack.pop() {
            let entries = match fs::read_dir(&dir) {
                Ok(rd) => rd,
                Err(_) => continue,
            };
            for entry_res in entries {
                let Ok(entry) = entry_res else {
                    continue;
                };
                let path = entry.path();
                if is_virtual_excluded(&path, &active_virtual)
                    || config.exclusions.match_path(&path) == Some(ExcludeScope::All)
                {
                    continue;
                }
                let Ok(meta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                let Ok(rec) = record_from_meta(&path, &meta) else {
                    continue;
                };
                let is_dir = rec.is_dir;
                records.push(rec);
                if is_dir {
                    stack.push(path);
                }
            }
        }
    }

    Ok(records)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn walk_respects_exclusions_virtual_excludes_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        std::fs::create_dir_all(root.join("src")).unwrap();
        std::fs::write(root.join("src/main.rs"), "fn main() {}\n").unwrap();

        std::fs::create_dir_all(root.join("ignored_dir")).unwrap();
        std::fs::write(root.join("ignored_dir/secret.txt"), "secret").unwrap();

        std::fs::create_dir_all(root.join("virt_proc/123")).unwrap();
        std::fs::write(root.join("virt_proc/123/stat"), "x").unwrap();

        #[cfg(unix)]
        {
            std::fs::create_dir_all(root.join("real_target")).unwrap();
            std::fs::write(root.join("real_target/inside.txt"), "inside").unwrap();
            std::os::unix::fs::symlink(root.join("real_target"), root.join("sym_dir")).unwrap();
        }

        let mut exclusions = ExclusionRules::empty();
        exclusions
            .add_rule("ignored_dir", ExcludeScope::All)
            .unwrap();

        let mut virtual_excludes: Vec<PathBuf> =
            DEFAULT_VIRTUAL_EXCLUDES.iter().map(PathBuf::from).collect();
        virtual_excludes.push(root.join("virt_proc"));

        let cfg = WalkConfig {
            roots: vec![root.to_path_buf()],
            exclusions,
            virtual_excludes,
            max_text_bytes: 1024 * 1024,
            max_doc_bytes: 1024 * 1024,
        };

        let records = walk_roots(&cfg).unwrap();
        let paths: Vec<&str> = records.iter().map(|r| r.linux_path.as_str()).collect();

        assert!(paths.iter().any(|p| p.ends_with("/src/main.rs")));
        assert!(!paths.iter().any(|p| p.contains("ignored_dir")));
        assert!(!paths.iter().any(|p| p.contains("virt_proc")));

        #[cfg(unix)]
        {
            let sym = records
                .iter()
                .find(|r| r.name == "sym_dir")
                .expect("symlink emitted");
            assert!(sym.is_symlink);
            assert!(!sym.is_dir);
            assert!(!paths.iter().any(|p| p.contains("sym_dir/inside.txt")));
            assert!(sym.inode > 0);
        }
    }

    #[test]
    fn walk_under_virtual_mount_ancestor_still_works() {
        let dir = tempfile::tempdir().unwrap();
        let mount_parent = dir.path().join("mnt");
        let sub_root = mount_parent.join("workspace");
        std::fs::create_dir_all(&sub_root).unwrap();
        std::fs::write(sub_root.join("doc.txt"), "hello").unwrap();

        // Root `/.../mnt/workspace` is inside virtual exclude `/.../mnt`,
        // so the explicit root itself must still walk normally.
        let cfg = WalkConfig {
            roots: vec![sub_root],
            exclusions: ExclusionRules::empty(),
            virtual_excludes: vec![mount_parent],
            max_text_bytes: 1024 * 1024,
            max_doc_bytes: 1024 * 1024,
        };
        let records = walk_roots(&cfg).unwrap();
        assert!(records.iter().any(|r| r.name == "doc.txt"));
    }

    #[test]
    fn stat_record_handles_missing_and_present_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample.txt");
        assert_eq!(stat_record(&file).unwrap(), None);

        std::fs::write(&file, "abcde").unwrap();
        let rec = stat_record(&file).unwrap().expect("record present");
        assert_eq!(rec.name, "sample.txt");
        assert_eq!(rec.size, 5);
        assert!(!rec.is_dir);
        assert!(!rec.is_symlink);
    }
}
