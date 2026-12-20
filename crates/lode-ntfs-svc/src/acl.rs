//! Pure-Rust top-down subtree ACL cache and filter.
//!
//! Fails closed: any error from `AclChecker::can_list_dir` denies visibility
//! and caches the denial so restricted directory names are never leaked.

use std::collections::HashMap;

use lode_core::{AclChecker, Result};

/// Caches directory listing permissions and prunes denied subtrees top-down.
#[derive(Debug)]
pub struct SubtreeAclFilter<A: AclChecker> {
    checker: A,
    dir_cache: HashMap<String, bool>,
    checked: u64,
    hits: u64,
    denied: u64,
}

impl<A: AclChecker> SubtreeAclFilter<A> {
    pub fn new(checker: A) -> Self {
        Self {
            checker,
            dir_cache: HashMap::new(),
            checked: 0,
            hits: 0,
            denied: 0,
        }
    }

    /// Returns `true` iff every ancestor directory (and `path` itself when
    /// `is_dir` is `true`) permits listing by the caller.
    ///
    /// Stops and caches `false` at the first denied directory, pruning the
    /// entire subtree. Any `Err` from `AclChecker::can_list_dir` fails closed
    /// and returns `Ok(false)`.
    pub fn can_see_path(&mut self, path: &str, is_dir: bool) -> Result<bool> {
        let ancestors = ancestors_top_down(path, is_dir);
        if ancestors.is_empty() {
            self.denied = self.denied.saturating_add(1);
            return Ok(false);
        }

        for dir in ancestors {
            self.checked = self.checked.saturating_add(1);
            if let Some(&allowed) = self.dir_cache.get(&dir) {
                self.hits = self.hits.saturating_add(1);
                if !allowed {
                    self.denied = self.denied.saturating_add(1);
                    return Ok(false);
                }
                continue;
            }

            // Fail closed on any ACL query error.
            let allowed = self.checker.can_list_dir(&dir).unwrap_or(false);
            self.dir_cache.insert(dir, allowed);
            if !allowed {
                self.denied = self.denied.saturating_add(1);
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Invalidates `dir_path` and all of its descendants from the cache,
    /// respecting directory boundaries so `C:\Sec` does not evict `C:\Secret`.
    pub fn invalidate_path(&mut self, dir_path: &str) {
        let target = normalize_dir_path(dir_path);
        if target.is_empty() {
            return;
        }
        let prefix = if target.ends_with('\\') {
            target.clone()
        } else {
            format!("{target}\\")
        };
        self.dir_cache
            .retain(|k, _| k != &target && !k.starts_with(&prefix));
    }

    pub fn checked(&self) -> u64 {
        self.checked
    }

    pub fn hits(&self) -> u64 {
        self.hits
    }

    pub fn denied(&self) -> u64 {
        self.denied
    }

    pub fn hit_rate(&self) -> f64 {
        if self.checked == 0 {
            0.0
        } else {
            self.hits as f64 / self.checked as f64
        }
    }

    pub fn cache_len(&self) -> usize {
        self.dir_cache.len()
    }
}

/// Normalizes a Windows-style directory path to lowercase with `\` separators
/// and no trailing backslash (except drive roots like `c:\`).
pub fn normalize_dir_path(path: &str) -> String {
    let mut s = path.replace('/', "\\").to_lowercase();
    while s.len() > 3 && s.ends_with('\\') {
        s.pop();
    }
    if s.len() == 2 && s.as_bytes()[1] == b':' {
        s.push('\\');
    }
    s
}

fn ancestors_top_down(path: &str, is_dir: bool) -> Vec<String> {
    let normalized = normalize_dir_path(path);
    if normalized.is_empty() {
        return Vec::new();
    }

    let bytes = normalized.as_bytes();
    let has_drive =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';

    let mut dirs = Vec::new();
    if has_drive {
        let root = normalized[..3].to_string();
        dirs.push(root);
        let rest = &normalized[3..];
        let segments: Vec<&str> = rest.split('\\').filter(|s| !s.is_empty()).collect();
        let take_len = if is_dir {
            segments.len()
        } else {
            segments.len().saturating_sub(1)
        };
        let mut current = normalized[..3].to_string();
        for (i, seg) in segments.into_iter().take(take_len).enumerate() {
            if i > 0 {
                current.push('\\');
            }
            current.push_str(seg);
            dirs.push(current.clone());
        }
    } else {
        let trimmed = normalized.trim_start_matches('\\');
        let segments: Vec<&str> = trimmed.split('\\').filter(|s| !s.is_empty()).collect();
        let take_len = if is_dir {
            segments.len()
        } else {
            segments.len().saturating_sub(1)
        };
        let mut current = String::new();
        for seg in segments.into_iter().take(take_len) {
            current.push('\\');
            current.push_str(seg);
            dirs.push(current.clone());
        }
        if dirs.is_empty() && is_dir && normalized == "\\" {
            dirs.push("\\".into());
        }
    }

    dirs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::Mutex;

    struct AccountAcl {
        denied_dirs: Mutex<HashSet<String>>,
        error_dirs: Mutex<HashSet<String>>,
        calls: Mutex<u64>,
    }

    impl AccountAcl {
        fn new(denied: &[&str]) -> Self {
            Self {
                denied_dirs: Mutex::new(denied.iter().map(|s| normalize_dir_path(s)).collect()),
                error_dirs: Mutex::new(HashSet::new()),
                calls: Mutex::new(0),
            }
        }

        fn calls(&self) -> u64 {
            *self.calls.lock().unwrap()
        }
    }

    impl AclChecker for &AccountAcl {
        fn can_list_dir(&self, dir_path: &str) -> Result<bool> {
            *self.calls.lock().unwrap() += 1;
            let norm = normalize_dir_path(dir_path);
            if self.error_dirs.lock().unwrap().contains(&norm) {
                return Err(lode_core::LodeError::Other("simulated ACL error".into()));
            }
            Ok(!self.denied_dirs.lock().unwrap().contains(&norm))
        }

        fn can_read_file(&self, _file_path: &str) -> Result<bool> {
            Ok(true)
        }
    }

    #[test]
    fn two_account_admin_vs_standard_and_subtree_pruning() {
        let paths = [
            (r"C:\Work\a.txt", false),
            (r"C:\Work\b.txt", false),
            (r"C:\Secret\top.txt", false),
            (r"C:\Secret\Deep\Sub\keys.pem", false),
        ];

        let admin_acl = AccountAcl::new(&[]);
        let mut admin = SubtreeAclFilter::new(&admin_acl);
        let admin_visible: Vec<_> = paths
            .iter()
            .filter(|(p, d)| admin.can_see_path(p, *d).unwrap())
            .map(|(p, _)| *p)
            .collect();
        assert_eq!(admin_visible.len(), 4);

        let user_acl = AccountAcl::new(&[r"C:\Secret"]);
        let mut user = SubtreeAclFilter::new(&user_acl);
        let user_visible: Vec<_> = paths
            .iter()
            .filter(|(p, d)| user.can_see_path(p, *d).unwrap())
            .map(|(p, _)| *p)
            .collect();
        assert_eq!(user_visible, vec![r"C:\Work\a.txt", r"C:\Work\b.txt"]);
        assert!(user_visible.iter().all(|p| !p.contains("Secret")));
        // Only C:\, C:\Work, and C:\Secret should have been queried (never Deep/Sub).
        assert_eq!(user_acl.calls(), 3);
    }

    #[test]
    fn cache_hit_rate_exceeds_ninety_percent_on_nested_tree() {
        let acl = AccountAcl::new(&[]);
        let mut filter = SubtreeAclFilter::new(&acl);
        for i in 0..200 {
            let p = format!(r"C:\Projects\Lode\src\file_{i}.rs");
            assert!(filter.can_see_path(&p, false).unwrap());
        }
        assert!(
            filter.hit_rate() > 0.90,
            "expected >90% hit rate, got {:.2}%",
            filter.hit_rate() * 100.0
        );
        assert_eq!(acl.calls(), 4);
    }

    #[test]
    fn boundary_safe_invalidation_and_fail_closed_errors() {
        let acl = AccountAcl::new(&[]);
        let mut filter = SubtreeAclFilter::new(&acl);

        assert!(filter.can_see_path(r"C:\Sec\a.txt", false).unwrap());
        assert!(filter.can_see_path(r"C:\Secret\b.txt", false).unwrap());
        let calls_before = acl.calls();

        // Revoke C:\Sec only; C:\Secret must stay cached and unaffected.
        acl.denied_dirs
            .lock()
            .unwrap()
            .insert(normalize_dir_path(r"C:\Sec"));
        filter.invalidate_path(r"C:\Sec");

        assert!(!filter.can_see_path(r"C:\Sec\a.txt", false).unwrap());
        assert!(filter.can_see_path(r"C:\Secret\b.txt", false).unwrap());
        assert_eq!(acl.calls(), calls_before + 1);

        // Re-grant C:\Sec and invalidate.
        acl.denied_dirs
            .lock()
            .unwrap()
            .remove(&normalize_dir_path(r"C:\Sec"));
        filter.invalidate_path(r"C:/SEC/");
        assert!(filter.can_see_path(r"C:\Sec\a.txt", false).unwrap());

        // ACL query error fails closed.
        acl.error_dirs
            .lock()
            .unwrap()
            .insert(normalize_dir_path(r"C:\Broken"));
        assert!(!filter.can_see_path(r"C:\Broken\file.txt", false).unwrap());
    }
}
