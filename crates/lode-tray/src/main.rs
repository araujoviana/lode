#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(windows)]
mod gpui_app;
#[cfg(windows)]
mod win_shell;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use lode_engine::mode::{
    ModeCapabilities, OperatingMode, PORTABLE_DATA_SUBDIR, default_user_index_dir,
    detect_operating_mode, validate_portable_path,
};
use lode_tray::config::{SettingsStore, TraySettings};

#[derive(Debug, Parser)]
#[command(name = "lode-tray", version, about = "Lode desktop search tray app")]
struct Args {
    /// Start hidden in the system tray without showing the search window.
    #[arg(long)]
    minimized: bool,
    /// Run in portable mode (data confined to the portable directory).
    #[arg(long)]
    portable: bool,
    /// Override portable root directory (implies `--portable`).
    #[arg(long = "portable-dir")]
    portable_dir: Option<PathBuf>,
    /// Override index directory (validated against portable confinement in portable mode).
    #[arg(long = "index-dir")]
    index_dir: Option<PathBuf>,
    /// Folder(s) to index on startup if not already tracked (repeatable).
    #[arg(long = "add-root")]
    add_roots: Vec<PathBuf>,
}

#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct LaunchConfig {
    pub minimized: bool,
    pub add_roots: Vec<PathBuf>,
    pub caps: ModeCapabilities,
    pub settings_store: SettingsStore,
    pub settings: TraySettings,
}

fn current_exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn resolve_capabilities_in(
    exe_dir: &Path,
    cwd: &Path,
    args: &Args,
) -> lode_core::Result<ModeCapabilities> {
    let force_portable = args.portable || args.portable_dir.is_some();
    let raw_root = args.portable_dir.as_deref().unwrap_or(exe_dir);
    let abs_root = if raw_root.is_absolute() {
        raw_root.to_path_buf()
    } else {
        cwd.join(raw_root)
    };
    let mut caps = detect_operating_mode(&abs_root, force_portable, false);

    if let Some(ref custom_index_dir) = args.index_dir {
        caps.index_dir = if let Some(ref portable_root) = caps.portable_root {
            validate_portable_path(portable_root, custom_index_dir)?
        } else {
            custom_index_dir.clone()
        };
    }

    Ok(caps)
}

fn resolve_capabilities(exe_dir: &Path, args: &Args) -> lode_core::Result<ModeCapabilities> {
    let cwd = std::env::current_dir().unwrap_or_else(|_| exe_dir.to_path_buf());
    resolve_capabilities_in(exe_dir, &cwd, args)
}

fn resolve_settings_store(caps: &ModeCapabilities) -> SettingsStore {
    if caps.mode == OperatingMode::Portable {
        let root = caps
            .portable_root
            .clone()
            .unwrap_or_else(|| PathBuf::from("."));
        let abs_root = if root.is_absolute() {
            root
        } else {
            std::env::current_dir().map_or_else(|_| root.clone(), |cwd| cwd.join(&root))
        };
        let settings_path = abs_root.join(PORTABLE_DATA_SUBDIR).join("settings.json");
        SettingsStore::new(settings_path, Some(abs_root))
    } else {
        let user_index_dir = default_user_index_dir();
        let config_dir = user_index_dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        SettingsStore::new(config_dir.join("settings.json"), None)
    }
}

fn build_launch_config(exe_dir: &Path, args: Args) -> Result<LaunchConfig, String> {
    let caps = resolve_capabilities(exe_dir, &args).map_err(|e| e.to_string())?;
    let settings_store = resolve_settings_store(&caps);
    let settings = settings_store.load().map_err(|e| e.to_string())?;
    Ok(LaunchConfig {
        minimized: args.minimized,
        add_roots: args.add_roots,
        caps,
        settings_store,
        settings,
    })
}

fn main() -> ExitCode {
    let args = Args::parse();
    let exe_dir = current_exe_dir();
    let launch = match build_launch_config(&exe_dir, args) {
        Ok(cfg) => cfg,
        Err(err) => {
            report_startup_error(fallback_error_log_dir(&exe_dir).as_deref(), &err);
            return ExitCode::FAILURE;
        }
    };

    run_platform(launch)
}

#[cfg_attr(not(windows), allow(dead_code))]
fn fallback_error_log_dir(exe_dir: &Path) -> Option<PathBuf> {
    if exe_dir
        .join(lode_engine::mode::PORTABLE_MARKER_FILE)
        .exists()
    {
        Some(exe_dir.join(PORTABLE_DATA_SUBDIR))
    } else {
        default_user_index_dir().parent().map(PathBuf::from)
    }
}

#[cfg(windows)]
fn report_startup_error(log_dir: Option<&Path>, err: &str) {
    if let Some(dir) = log_dir {
        let _ = std::fs::create_dir_all(dir);
        let log_path = dir.join("lode-tray-error.log");
        let _ = std::fs::write(&log_path, format!("{err}\n"));
    }
    eprintln!("lode-tray startup error: {err}");
    win_shell::show_error_dialog("Lode Startup Error", err);
}

#[cfg(not(windows))]
fn report_startup_error(_log_dir: Option<&Path>, err: &str) {
    eprintln!("lode-tray startup error: {err}");
}

#[cfg(windows)]
fn run_platform(launch: LaunchConfig) -> ExitCode {
    let log_dir = launch.settings_store.path.parent().map(PathBuf::from);
    match gpui_app::run(launch) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            report_startup_error(log_dir.as_deref(), &err);
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(windows))]
fn run_platform(launch: LaunchConfig) -> ExitCode {
    println!(
        "lode-tray GUI requires Windows (mode={:?}, index_dir={}, settings={}).",
        launch.caps.mode,
        launch.caps.index_dir.display(),
        launch.settings_store.path.display()
    );
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_all_tray_flags() {
        let args = Args::try_parse_from([
            "lode-tray",
            "--minimized",
            "--portable",
            "--portable-dir",
            "/tmp/lode-port",
            "--index-dir",
            "data/custom-idx",
            "--add-root",
            "/tmp/docs",
            "--add-root",
            "/tmp/code",
        ])
        .unwrap();

        assert!(args.minimized);
        assert!(args.portable);
        assert_eq!(args.portable_dir, Some(PathBuf::from("/tmp/lode-port")));
        assert_eq!(args.index_dir, Some(PathBuf::from("data/custom-idx")));
        assert_eq!(
            args.add_roots,
            vec![PathBuf::from("/tmp/docs"), PathBuf::from("/tmp/code")]
        );
    }

    #[test]
    fn portable_mode_confines_settings_and_validates_index_dir() {
        let portable_dir = tempfile::tempdir().unwrap();
        let outside_dir = tempfile::tempdir().unwrap();

        let escaped = Args::try_parse_from([
            "lode-tray",
            "--portable-dir",
            portable_dir.path().to_str().unwrap(),
            "--index-dir",
            outside_dir.path().to_str().unwrap(),
        ])
        .unwrap();
        assert!(resolve_capabilities(portable_dir.path(), &escaped).is_err());

        let valid = Args::try_parse_from([
            "lode-tray",
            "--portable-dir",
            portable_dir.path().to_str().unwrap(),
            "--index-dir",
            "data/custom_indexes",
        ])
        .unwrap();
        let cfg = build_launch_config(portable_dir.path(), valid).unwrap();
        assert_eq!(cfg.caps.mode, OperatingMode::Portable);
        assert_eq!(
            cfg.settings_store.portable_root.as_deref(),
            Some(portable_dir.path())
        );
        assert_eq!(
            cfg.settings_store.path,
            portable_dir.path().join("data").join("settings.json")
        );
        assert!(
            cfg.caps
                .index_dir
                .ends_with(Path::new("data").join("custom_indexes"))
        );
    }

    #[test]
    fn full_mode_places_settings_next_to_user_index_dir() {
        let exe_dir = tempfile::tempdir().unwrap();
        let args = Args::try_parse_from(["lode-tray"]).unwrap();
        let caps = resolve_capabilities(exe_dir.path(), &args).unwrap();
        assert_eq!(caps.mode, OperatingMode::Full);
        let store = resolve_settings_store(&caps);
        assert_eq!(store.portable_root, None);
        assert_eq!(
            store.path.file_name().and_then(|n| n.to_str()),
            Some("settings.json")
        );
    }

    #[test]
    fn relative_portable_dir_resolves_without_path_doubling() {
        let cwd = tempfile::tempdir().unwrap();
        let port_dir = cwd.path().join("port");
        std::fs::create_dir_all(&port_dir).unwrap();

        let args = Args::try_parse_from(["lode-tray", "--portable-dir", "port"]).unwrap();
        let caps = resolve_capabilities_in(cwd.path(), cwd.path(), &args).unwrap();
        assert_eq!(caps.mode, OperatingMode::Portable);
        assert_eq!(caps.portable_root.as_deref(), Some(port_dir.as_path()));
        assert_eq!(caps.index_dir, port_dir.join("data").join("indexes"));

        let store = resolve_settings_store(&caps);
        assert_eq!(store.portable_root.as_deref(), Some(port_dir.as_path()));
        assert_eq!(store.path, port_dir.join("data").join("settings.json"));

        store.save(&TraySettings::default()).unwrap();
        assert!(port_dir.join("data").join("settings.json").is_file());
        assert!(
            !port_dir
                .join("port")
                .join("data")
                .join("settings.json")
                .exists()
        );
    }
}
