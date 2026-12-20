use std::borrow::Cow;
use std::path::Path;

use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use lode_core::{LodeError, Result};

/// Default directory/path component names excluded from content indexing only.
const DEFAULT_DESKTOP_CONTENT_ONLY: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    "$Recycle.Bin",
    "System Volume Information",
];

/// Controls whether a matching path is hidden completely or only skipped for content indexing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExcludeScope {
    /// Exclude from both name and content indexes (and do not descend into matching directories).
    All,
    /// Keep in the name index and descend into directories, skipping content indexing.
    ContentOnly,
}

/// A single exclusion rule pairing a glob or plain path-component pattern with a scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusionRule {
    pub pattern: String,
    pub scope: ExcludeScope,
}

/// Compiled set of path exclusion rules backed by `globset::GlobSet`.
#[derive(Debug, Clone)]
pub struct ExclusionRules {
    rules: Vec<ExclusionRule>,
    all_set: GlobSet,
    content_only_set: GlobSet,
}

impl Default for ExclusionRules {
    fn default() -> Self {
        Self::empty()
    }
}

impl ExclusionRules {
    /// Returns the configured exclusion rules in insertion order.
    pub fn rules(&self) -> &[ExclusionRule] {
        &self.rules
    }
}

impl ExclusionRules {
    /// Creates an empty rule set that matches nothing.
    pub fn empty() -> Self {
        Self {
            rules: Vec::new(),
            all_set: GlobSet::empty(),
            content_only_set: GlobSet::empty(),
        }
    }

    /// Sensible `ContentOnly` defaults for desktop repositories and Windows system directories.
    pub fn default_desktop() -> Self {
        let mut rules = Self::empty();
        for &pat in DEFAULT_DESKTOP_CONTENT_ONLY {
            // Static well-known patterns are always valid globs.
            if let Err(err) = rules.add_rule(pat, ExcludeScope::ContentOnly) {
                debug_assert!(false, "invalid built-in exclusion rule '{pat}': {err}");
            }
        }
        rules
    }

    /// Adds a plain path-component rule or glob pattern, normalizing `\` to `/`.
    ///
    /// Plain names (e.g. `node_modules`, `build`) match as a path component anywhere
    /// along the path and cover descendants beneath that component. Globs (e.g.
    /// `*.min.js`, `**/dist/**`) and relative subpaths (e.g. `foo/bar`) are matched
    /// case-insensitively with forward-slash separators on all platforms.
    pub fn add_rule(&mut self, pattern: impl Into<String>, scope: ExcludeScope) -> Result<()> {
        let raw = pattern.into();
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(LodeError::Other("exclusion pattern cannot be empty".into()));
        }

        let candidate = ExclusionRule {
            pattern: trimmed.to_owned(),
            scope,
        };
        let compiled = build_scope_set(&self.rules, scope, Some(&candidate))?;
        self.rules.push(candidate);
        match scope {
            ExcludeScope::All => self.all_set = compiled,
            ExcludeScope::ContentOnly => self.content_only_set = compiled,
        }
        Ok(())
    }

    /// Returns the effective exclusion scope for `path`, preferring `All` over `ContentOnly`.
    pub fn match_path(&self, path: &Path) -> Option<ExcludeScope> {
        if self.all_set.is_empty() && self.content_only_set.is_empty() {
            return None;
        }
        let normalized = normalize_path(path);
        if !self.all_set.is_empty() && self.all_set.is_match(normalized.as_ref()) {
            Some(ExcludeScope::All)
        } else if !self.content_only_set.is_empty()
            && self.content_only_set.is_match(normalized.as_ref())
        {
            Some(ExcludeScope::ContentOnly)
        } else {
            None
        }
    }
}

fn normalize_path(path: &Path) -> Cow<'_, str> {
    let s = path.to_string_lossy();
    if s.contains('\\') {
        Cow::Owned(s.replace('\\', "/"))
    } else {
        s
    }
}

fn normalize_pattern(raw: &str) -> String {
    let mut s = raw.replace('\\', "/");
    while s.len() > 1 && s.ends_with('/') {
        s.pop();
    }
    s
}

fn is_glob_pattern(pattern: &str) -> bool {
    pattern
        .chars()
        .any(|c| matches!(c, '*' | '?' | '[' | ']' | '{' | '}'))
}

fn expand_pattern(normalized: &str) -> Vec<String> {
    if is_glob_pattern(normalized) {
        if normalized.contains('/')
            && !normalized.starts_with('/')
            && !normalized.starts_with("**/")
        {
            vec![format!("**/{normalized}")]
        } else {
            vec![normalized.to_owned()]
        }
    } else if normalized.starts_with('/') {
        vec![normalized.to_owned(), format!("{normalized}/**")]
    } else {
        vec![format!("**/{normalized}"), format!("**/{normalized}/**")]
    }
}

fn build_scope_set(
    existing: &[ExclusionRule],
    scope: ExcludeScope,
    extra: Option<&ExclusionRule>,
) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    let iter = existing
        .iter()
        .chain(extra)
        .filter(|rule| rule.scope == scope);

    for rule in iter {
        let normalized = normalize_pattern(&rule.pattern);
        for expanded in expand_pattern(&normalized) {
            let glob = GlobBuilder::new(&expanded)
                .case_insensitive(true)
                .build()
                .map_err(|e| {
                    LodeError::Other(format!("invalid exclusion pattern '{}': {e}", rule.pattern))
                })?;
            builder.add(glob);
        }
    }

    builder
        .build()
        .map_err(|e| LodeError::Other(format!("failed to compile exclusion rules: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn empty_matches_nothing() {
        let rules = ExclusionRules::empty();
        assert_eq!(rules.match_path(Path::new("/a/b/node_modules")), None);
        assert_eq!(rules.match_path(Path::new("C:\\repo\\.git\\config")), None);
    }

    #[test]
    fn default_desktop_matches_expected_components_case_insensitively() {
        let rules = ExclusionRules::default_desktop();
        for p in [
            "/home/user/proj/.git",
            "/home/user/proj/.git/HEAD",
            "/home/user/proj/node_modules",
            "/home/user/proj/node_modules/pkg/index.js",
            "C:\\dev\\app\\target\\debug\\app.exe",
            "C:\\$RECYCLE.BIN\\S-1-5-21\\file",
            "C:\\System Volume Information",
            "c:\\system volume information\\WPSettings.dat",
            "D:\\proj\\Node_Modules\\foo.js",
        ] {
            assert_eq!(
                rules.match_path(Path::new(p)),
                Some(ExcludeScope::ContentOnly),
                "expected ContentOnly for {p}"
            );
        }

        // Non-matching similar names should not be caught.
        for p in [
            "/home/user/proj/src/main.rs",
            "/home/user/proj/my_node_modules/a.js",
            "/home/user/proj/target_dir/file.txt",
            "/home/user/proj/notes.gitignore",
        ] {
            assert_eq!(
                rules.match_path(Path::new(p)),
                None,
                "unexpected match for {p}"
            );
        }
    }

    #[test]
    fn plain_name_matches_component_anywhere() {
        let mut rules = ExclusionRules::empty();
        rules.add_rule("build", ExcludeScope::All).unwrap();

        assert_eq!(
            rules.match_path(Path::new("build")),
            Some(ExcludeScope::All)
        );
        assert_eq!(
            rules.match_path(Path::new("/repo/build")),
            Some(ExcludeScope::All)
        );
        assert_eq!(
            rules.match_path(Path::new("/repo/build/out.o")),
            Some(ExcludeScope::All)
        );
        assert_eq!(rules.match_path(Path::new("/repo/rebuild/out.o")), None);
        assert_eq!(rules.match_path(Path::new("/repo/build.rs")), None);
    }

    #[test]
    fn glob_and_relative_subpath_rules_match() {
        let mut rules = ExclusionRules::empty();
        rules
            .add_rule("*.min.js", ExcludeScope::ContentOnly)
            .unwrap();
        rules.add_rule("**/dist/**", ExcludeScope::All).unwrap();
        rules
            .add_rule("foo/bar", ExcludeScope::ContentOnly)
            .unwrap();

        assert_eq!(
            rules.match_path(Path::new("bundle.min.js")),
            Some(ExcludeScope::ContentOnly)
        );
        assert_eq!(
            rules.match_path(Path::new("/web/assets/app.min.js")),
            Some(ExcludeScope::ContentOnly)
        );
        assert_eq!(
            rules.match_path(Path::new("/web/dist/index.js")),
            Some(ExcludeScope::All)
        );
        assert_eq!(
            rules.match_path(Path::new("/proj/foo/bar")),
            Some(ExcludeScope::ContentOnly)
        );
        assert_eq!(
            rules.match_path(Path::new("/proj/foo/bar/baz.txt")),
            Some(ExcludeScope::ContentOnly)
        );
        assert_eq!(rules.match_path(Path::new("/proj/xfoo/bar")), None);
    }

    #[test]
    fn backslash_normalization_works_both_directions() {
        let mut rules = ExclusionRules::empty();
        rules.add_rule(r"cache\tmp", ExcludeScope::All).unwrap();
        rules
            .add_rule("logs/old", ExcludeScope::ContentOnly)
            .unwrap();

        assert_eq!(
            rules.match_path(&PathBuf::from("/app/cache/tmp/file.bin")),
            Some(ExcludeScope::All)
        );
        assert_eq!(
            rules.match_path(Path::new(r"C:\app\logs\old\2025.log")),
            Some(ExcludeScope::ContentOnly)
        );
    }

    #[test]
    fn all_scope_takes_precedence_over_content_only() {
        let mut rules = ExclusionRules::empty();
        rules
            .add_rule("node_modules", ExcludeScope::ContentOnly)
            .unwrap();
        rules.add_rule("*.secret", ExcludeScope::All).unwrap();

        assert_eq!(
            rules.match_path(Path::new("/proj/node_modules/pkg/index.js")),
            Some(ExcludeScope::ContentOnly)
        );
        assert_eq!(
            rules.match_path(Path::new("/proj/node_modules/pkg/key.secret")),
            Some(ExcludeScope::All)
        );
    }

    #[test]
    fn invalid_or_empty_rule_returns_error_without_corrupting_existing() {
        let mut rules = ExclusionRules::empty();
        rules.add_rule("build", ExcludeScope::All).unwrap();

        assert!(rules.add_rule("", ExcludeScope::All).is_err());
        assert!(rules.add_rule("   ", ExcludeScope::All).is_err());
        assert!(rules.add_rule("[unclosed", ExcludeScope::All).is_err());

        // Existing rule must still work.
        assert_eq!(
            rules.match_path(Path::new("/a/build")),
            Some(ExcludeScope::All)
        );
    }
}
