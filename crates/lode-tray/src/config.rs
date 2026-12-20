//! Persistent tray UI configuration, theme mode, hotkey parsing, and
//! symlink-safe / portable-confined settings storage.

use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::path::PathBuf;

use lode_core::{LodeError, Result, atomic_write_file, ensure_private_dir};
use lode_engine::validate_portable_path;
use serde::{Deserialize, Serialize};

/// Maximum permitted size for `settings.json` (1 MiB).
pub const MAX_SETTINGS_BYTES: u64 = 1024 * 1024;
/// Default maximum results displayed per section.
pub const DEFAULT_MAX_RESULTS: usize = 200;
/// Lower clamp bound for `max_results`.
pub const MIN_MAX_RESULTS: usize = 1;
/// Upper clamp bound for `max_results`.
pub const MAX_MAX_RESULTS: usize = 2_000;

/// UI color theme preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    #[default]
    Dark,
    Light,
}

impl ThemeMode {
    /// Toggles `self` between `Dark` and `Light` in place and returns the new mode.
    pub fn toggle(&mut self) -> Self {
        *self = self.toggled();
        *self
    }

    /// Returns the opposite theme mode without mutating `self`.
    #[must_use]
    pub fn toggled(self) -> Self {
        match self {
            Self::Dark => Self::Light,
            Self::Light => Self::Dark,
        }
    }
}

/// Global hotkey specification (default `Alt+Space`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HotkeySpec {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
    pub win: bool,
    pub key: String,
}

impl Default for HotkeySpec {
    fn default() -> Self {
        Self {
            ctrl: false,
            alt: true,
            shift: false,
            win: false,
            key: "Space".to_string(),
        }
    }
}

impl HotkeySpec {
    /// Parses a hotkey string such as `"Alt+Space"` or `"Ctrl+Shift+F12"`.
    pub fn parse(input: &str) -> std::result::Result<Self, String> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err("hotkey must not be empty".to_string());
        }

        let mut spec = Self {
            ctrl: false,
            alt: false,
            shift: false,
            win: false,
            key: String::new(),
        };

        for raw_part in trimmed.split('+') {
            let part = raw_part.trim();
            if part.is_empty() {
                return Err(format!("invalid empty hotkey segment in '{input}'"));
            }
            match part.to_ascii_lowercase().as_str() {
                "ctrl" | "control" => spec.ctrl = true,
                "alt" => spec.alt = true,
                "shift" => spec.shift = true,
                "win" | "super" | "meta" => spec.win = true,
                _ => {
                    if !spec.key.is_empty() {
                        return Err(format!(
                            "hotkey must contain exactly one primary key in '{input}'"
                        ));
                    }
                    spec.key = canonical_key(part)
                        .ok_or_else(|| format!("unsupported hotkey key '{part}'"))?;
                }
            }
        }

        spec.validate()?;
        Ok(spec)
    }

    /// Validates that at least one modifier is set and `key` is a supported key.
    pub fn validate(&self) -> std::result::Result<(), String> {
        if !(self.ctrl || self.alt || self.shift || self.win) {
            return Err("hotkey requires at least one modifier (Ctrl, Alt, Shift, or Win)".into());
        }
        if canonical_key(self.key.trim()).is_none() {
            return Err(format!("invalid hotkey key '{}'", self.key));
        }
        Ok(())
    }
}

impl fmt::Display for HotkeySpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<&str> = Vec::with_capacity(5);
        if self.ctrl {
            parts.push("Ctrl");
        }
        if self.alt {
            parts.push("Alt");
        }
        if self.shift {
            parts.push("Shift");
        }
        if self.win {
            parts.push("Win");
        }
        let key_canon = canonical_key(self.key.trim());
        let key_ref = key_canon.as_deref().unwrap_or_else(|| self.key.trim());
        if !key_ref.is_empty() {
            parts.push(key_ref);
        }
        f.write_str(&parts.join("+"))
    }
}

fn canonical_key(raw: &str) -> Option<String> {
    if raw.len() == 1 {
        let ch = raw.chars().next()?;
        if ch.is_ascii_alphabetic() {
            return Some(ch.to_ascii_uppercase().to_string());
        }
        if ch.is_ascii_digit() {
            return Some(ch.to_string());
        }
        return None;
    }
    if raw.eq_ignore_ascii_case("space") {
        return Some("Space".to_string());
    }
    if let Some(rest) = raw.strip_prefix(['f', 'F'])
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
        && let Ok(num) = rest.parse::<u8>()
        && (1..=12).contains(&num)
    {
        return Some(format!("F{num}"));
    }
    None
}

/// Persisted user configuration for the Lode tray application.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TraySettings {
    pub theme: ThemeMode,
    pub hotkey: HotkeySpec,
    pub autostart: bool,
    pub indexed_folders: Vec<PathBuf>,
    pub exclusions: Vec<String>,
    pub network_folders: Vec<PathBuf>,
    pub max_results: usize,
}

impl Default for TraySettings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::default(),
            hotkey: HotkeySpec::default(),
            autostart: false,
            indexed_folders: Vec::new(),
            exclusions: Vec::new(),
            network_folders: Vec::new(),
            max_results: DEFAULT_MAX_RESULTS,
        }
    }
}

impl TraySettings {
    /// Returns `max_results` clamped to `[MIN_MAX_RESULTS, MAX_MAX_RESULTS]`.
    #[must_use]
    pub fn clamped_max_results(&self) -> usize {
        self.max_results.clamp(MIN_MAX_RESULTS, MAX_MAX_RESULTS)
    }

    fn normalized(mut self) -> Self {
        self.max_results = self.clamped_max_results();
        if let Ok(canon) = canonical_key(self.hotkey.key.trim()).ok_or(()) {
            self.hotkey.key = canon;
        }
        self
    }
}

/// Symlink-safe and portable-confined JSON store for [`TraySettings`].
#[derive(Debug, Clone)]
pub struct SettingsStore {
    pub path: PathBuf,
    pub portable_root: Option<PathBuf>,
}

impl SettingsStore {
    #[must_use]
    pub fn new(path: PathBuf, portable_root: Option<PathBuf>) -> Self {
        Self {
            path,
            portable_root,
        }
    }

    fn resolve_target_path(&self) -> Result<PathBuf> {
        if let Some(ref root) = self.portable_root {
            validate_portable_path(root, &self.path)
        } else {
            Ok(self.path.clone())
        }
    }

    /// Loads settings from disk, returning [`TraySettings::default()`] if the
    /// file does not exist. Rejects symlinks, reparse points, non-regular files,
    /// oversized files (> 1 MiB), and portable confinement escapes.
    pub fn load(&self) -> Result<TraySettings> {
        let target = self.resolve_target_path()?;
        let meta = match fs::symlink_metadata(&target) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(TraySettings::default()),
            Err(e) => return Err(LodeError::Io(e)),
        };
        if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
            return Err(LodeError::Other(format!(
                "refusing non-regular or symlink settings file: {}",
                target.display()
            )));
        }
        if meta.len() > MAX_SETTINGS_BYTES {
            return Err(LodeError::Other(format!(
                "settings file exceeds {} bytes: {}",
                MAX_SETTINGS_BYTES,
                target.display()
            )));
        }

        let file = File::open(&target)?;
        let mut buf = Vec::new();
        file.take(MAX_SETTINGS_BYTES.saturating_add(1))
            .read_to_end(&mut buf)?;
        if (buf.len() as u64) > MAX_SETTINGS_BYTES {
            return Err(LodeError::Other(format!(
                "settings file exceeded {} bytes while reading: {}",
                MAX_SETTINGS_BYTES,
                target.display()
            )));
        }

        let settings: TraySettings = serde_json::from_slice(&buf)
            .map_err(|e| LodeError::Other(format!("failed to parse settings: {e}")))?;
        Ok(settings.normalized())
    }

    /// Atomically persists `settings` to disk using `ensure_private_dir` and
    /// `atomic_write_file`, enforcing portable confinement when configured.
    pub fn save(&self, settings: &TraySettings) -> Result<()> {
        let target = self.resolve_target_path()?;
        if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
            ensure_private_dir(parent)?;
        }
        match fs::symlink_metadata(&target) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) || !meta.file_type().is_file() {
                    return Err(LodeError::Other(format!(
                        "refusing to overwrite non-regular or symlink settings file: {}",
                        target.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(LodeError::Io(e)),
        }

        let normalized = settings.clone().normalized();
        let encoded = serde_json::to_vec_pretty(&normalized)
            .map_err(|e| LodeError::Other(format!("failed to serialize settings: {e}")))?;
        atomic_write_file(&target, |f| {
            f.write_all(&encoded)?;
            Ok(())
        })
    }
}

fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn theme_mode_defaults_to_dark_and_toggles() {
        let mut theme = ThemeMode::default();
        assert_eq!(theme, ThemeMode::Dark);
        assert_eq!(theme.toggle(), ThemeMode::Light);
        assert_eq!(theme, ThemeMode::Light);
        assert_eq!(theme.toggle(), ThemeMode::Dark);
        assert_eq!(ThemeMode::Dark.toggled(), ThemeMode::Light);

        let dark_json = serde_json::to_string(&ThemeMode::Dark).unwrap();
        let light_json = serde_json::to_string(&ThemeMode::Light).unwrap();
        assert_eq!(dark_json, "\"dark\"");
        assert_eq!(light_json, "\"light\"");
    }

    #[test]
    fn hotkey_spec_parse_display_and_validation() {
        let def = HotkeySpec::default();
        assert_eq!(def.to_string(), "Alt+Space");
        assert!(def.validate().is_ok());

        let parsed = HotkeySpec::parse("ctrl + shift + f12").unwrap();
        assert!(parsed.ctrl);
        assert!(parsed.shift);
        assert!(!parsed.alt);
        assert!(!parsed.win);
        assert_eq!(parsed.key, "F12");
        assert_eq!(parsed.to_string(), "Ctrl+Shift+F12");

        let win_num = HotkeySpec::parse("Win+9").unwrap();
        assert!(win_num.win);
        assert_eq!(win_num.key, "9");
        assert_eq!(win_num.to_string(), "Win+9");

        let alpha = HotkeySpec::parse("Control+Alt+k").unwrap();
        assert_eq!(alpha.to_string(), "Ctrl+Alt+K");

        // Invalid hotkeys rejected
        assert!(HotkeySpec::parse("").is_err());
        assert!(HotkeySpec::parse("Space").is_err()); // missing modifier
        assert!(HotkeySpec::parse("Alt").is_err()); // missing key
        assert!(HotkeySpec::parse("Alt+Ctrl+").is_err()); // empty trailing segment
        assert!(HotkeySpec::parse("Alt+F13").is_err()); // out-of-range function key
        assert!(HotkeySpec::parse("Alt+F0").is_err());
        assert!(HotkeySpec::parse("Alt+A+B").is_err()); // two keys
        assert!(HotkeySpec::parse("Alt+!").is_err());
    }

    #[test]
    fn settings_store_missing_returns_defaults_and_roundtrips() {
        let dir = tempfile::tempdir().unwrap();
        let settings_path = dir.path().join("cfg").join("settings.json");
        let store = SettingsStore::new(settings_path.clone(), None);

        let initial = store.load().unwrap();
        assert_eq!(initial, TraySettings::default());
        assert_eq!(initial.max_results, DEFAULT_MAX_RESULTS);

        let custom = TraySettings {
            theme: ThemeMode::Light,
            hotkey: HotkeySpec::parse("Ctrl+Alt+L").unwrap(),
            autostart: true,
            indexed_folders: vec![PathBuf::from("C:\\Work")],
            exclusions: vec!["*.tmp".into(), "node_modules".into()],
            network_folders: vec![PathBuf::from(r"\\fileserver\docs")],
            max_results: 99_999, // clamped on save/load
        };
        store.save(&custom).unwrap();
        assert!(settings_path.is_file());

        let loaded = store.load().unwrap();
        assert_eq!(loaded.theme, ThemeMode::Light);
        assert_eq!(loaded.hotkey.to_string(), "Ctrl+Alt+L");
        assert!(loaded.autostart);
        assert_eq!(loaded.indexed_folders, custom.indexed_folders);
        assert_eq!(loaded.exclusions, custom.exclusions);
        assert_eq!(loaded.network_folders, custom.network_folders);
        assert_eq!(loaded.max_results, MAX_MAX_RESULTS);
    }

    #[test]
    fn settings_store_rejects_oversized_file() {
        let dir = tempfile::tempdir().unwrap();
        let settings_path = dir.path().join("settings.json");
        let oversized = vec![b' '; (MAX_SETTINGS_BYTES as usize) + 16];
        fs::write(&settings_path, oversized).unwrap();

        let store = SettingsStore::new(settings_path, None);
        assert!(store.load().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn settings_store_rejects_symlink() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let real_file = outside.path().join("real.json");
        fs::write(&real_file, "{}").unwrap();

        let link_path = dir.path().join("settings.json");
        symlink(&real_file, &link_path).unwrap();

        let store = SettingsStore::new(link_path, None);
        assert!(store.load().is_err());
        assert!(store.save(&TraySettings::default()).is_err());
    }

    #[test]
    fn settings_store_enforces_portable_confinement() {
        let portable = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        let escaped = SettingsStore::new(
            outside.path().join("settings.json"),
            Some(portable.path().to_path_buf()),
        );
        assert!(escaped.load().is_err());
        assert!(escaped.save(&TraySettings::default()).is_err());

        let traversal = SettingsStore::new(
            portable.path().join("data/../outside.json"),
            Some(portable.path().to_path_buf()),
        );
        assert!(traversal.load().is_err());
        assert!(traversal.save(&TraySettings::default()).is_err());

        let inside = SettingsStore::new(
            PathBuf::from("data/settings.json"),
            Some(portable.path().to_path_buf()),
        );
        inside.save(&TraySettings::default()).unwrap();
        let loaded = inside.load().unwrap();
        assert_eq!(loaded, TraySettings::default());
        assert!(portable.path().join("data/settings.json").is_file());
    }

    #[test]
    fn settings_store_save_propagates_non_not_found_metadata_errors() {
        let dir = tempfile::tempdir().unwrap();
        let bad_target = dir.path().join("bad\0settings.json");
        let store = SettingsStore::new(bad_target, None);
        let err = store.save(&TraySettings::default()).unwrap_err();
        assert!(
            matches!(err, LodeError::Io(ref io_err) if io_err.kind() == ErrorKind::InvalidInput),
            "expected Io(InvalidInput) from symlink_metadata, got {err:?}"
        );
    }
}
