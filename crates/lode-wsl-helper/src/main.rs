#[cfg(target_os = "linux")]
mod linux_cli {
    use std::path::PathBuf;
    use std::process::ExitCode;

    use clap::{Args, Parser, Subcommand, ValueEnum};
    use lode_core::{LodeError, Result};
    use lode_fallback::{DEFAULT_MAX_TEXT_BYTES, ExclusionRules};
    use lode_ipc::wsl::{MAX_WSL_RAW_FILE_BYTES, validate_distro_name};

    use lode_wsl_helper::client::{SessionConfig, connect_tcp, run_tcp_session};
    use lode_wsl_helper::privilege::{drop_privileges, read_token_file};
    use lode_wsl_helper::templates::{render_systemd_unit, render_uninstall_script};
    use lode_wsl_helper::watcher::WatchPreference;

    #[derive(Debug, Clone, Copy, ValueEnum)]
    enum WatchModeArg {
        Auto,
        Fanotify,
        Inotify,
        WalkOnly,
    }

    impl From<WatchModeArg> for WatchPreference {
        fn from(value: WatchModeArg) -> Self {
            match value {
                WatchModeArg::Auto => Self::Auto,
                WatchModeArg::Fanotify => Self::Fanotify,
                WatchModeArg::Inotify => Self::Inotify,
                WatchModeArg::WalkOnly => Self::WalkOnly,
            }
        }
    }

    #[derive(Debug, Parser)]
    #[command(
        name = "lode-wsl-helper",
        about = "Native Linux filesystem walker and watcher helper for Lode WSL2"
    )]
    struct Cli {
        #[command(subcommand)]
        command: Option<Command>,

        /// WSL distro name (must match the Windows-configured distro name).
        #[arg(long)]
        distro: Option<String>,

        /// Path to the 0600 shared authentication token file.
        #[arg(long = "token-file")]
        token_file: Option<PathBuf>,

        /// Windows bridge host address.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,

        /// Windows bridge TCP port.
        #[arg(long)]
        port: Option<u16>,

        /// Root directory to walk and watch (repeatable).
        #[arg(long = "root")]
        roots: Vec<PathBuf>,

        /// Optional cursor JSON file path for persistence across restarts.
        #[arg(long = "cursor-file")]
        cursor_file: Option<PathBuf>,

        /// Watch backend preference.
        #[arg(long = "watch-mode", value_enum, default_value_t = WatchModeArg::Auto)]
        watch_mode: WatchModeArg,

        /// Drop privileges to this UID after reading the token file (requires --drop-gid).
        #[arg(long = "drop-uid")]
        drop_uid: Option<u32>,

        /// Drop privileges to this GID after reading the token file (requires --drop-uid).
        #[arg(long = "drop-gid")]
        drop_gid: Option<u32>,

        /// Perform initial snapshot, wait for bridge Ack/Shutdown, and exit.
        #[arg(long = "single-shot")]
        single_shot: bool,

        /// Maximum file size (bytes) for plain-text content indexing.
        #[arg(long = "max-text-bytes", default_value_t = DEFAULT_MAX_TEXT_BYTES)]
        max_text_bytes: u64,

        /// Maximum file size (bytes) for raw structured document forwarding.
        #[arg(long = "max-doc-bytes", default_value_t = MAX_WSL_RAW_FILE_BYTES as u64)]
        max_doc_bytes: u64,
    }

    #[derive(Debug, Subcommand)]
    enum Command {
        /// Render a hardened systemd service unit to stdout.
        PrintSystemdUnit(PrintSystemdUnitArgs),
        /// Render a POSIX /bin/sh uninstall script to stdout.
        PrintUninstall(PrintUninstallArgs),
    }

    #[derive(Debug, Args)]
    struct PrintSystemdUnitArgs {
        #[arg(long)]
        distro: String,
        #[arg(long = "bin-path", default_value = "/usr/local/bin/lode-wsl-helper")]
        bin_path: String,
        #[arg(long = "token-file")]
        token_file: String,
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long)]
        port: u16,
        #[arg(long)]
        user: String,
        #[arg(long = "root", required = true)]
        roots: Vec<String>,
        #[arg(long = "cursor-file")]
        cursor_file: Option<String>,
    }

    #[derive(Debug, Args)]
    struct PrintUninstallArgs {
        #[arg(long = "bin-path", default_value = "/usr/local/bin/lode-wsl-helper")]
        bin_path: String,
        #[arg(long = "token-file")]
        token_file: String,
        #[arg(long = "cursor-file")]
        cursor_file: String,
        #[arg(
            long = "unit-path",
            default_value = "/etc/systemd/system/lode-wsl-helper.service"
        )]
        unit_path: String,
    }

    fn run(cli: Cli) -> Result<()> {
        if let Some(cmd) = cli.command {
            match cmd {
                Command::PrintSystemdUnit(args) => {
                    let unit = render_systemd_unit(
                        &args.distro,
                        &args.bin_path,
                        &args.token_file,
                        &args.host,
                        args.port,
                        &args.user,
                        &args.roots,
                        args.cursor_file.as_deref(),
                    )?;
                    print!("{unit}");
                }
                Command::PrintUninstall(args) => {
                    let script = render_uninstall_script(
                        &args.bin_path,
                        &args.token_file,
                        &args.cursor_file,
                        &args.unit_path,
                    )?;
                    print!("{script}");
                }
            }
            return Ok(());
        }

        let distro = cli
            .distro
            .ok_or_else(|| LodeError::Other("--distro is required".into()))?;
        validate_distro_name(&distro)?;
        let token_file = cli
            .token_file
            .ok_or_else(|| LodeError::Other("--token-file is required".into()))?;
        let port = cli
            .port
            .ok_or_else(|| LodeError::Other("--port is required".into()))?;
        if cli.roots.is_empty() {
            return Err(LodeError::Other(
                "at least one --root directory is required".into(),
            ));
        }

        let token = read_token_file(&token_file)?;
        match (cli.drop_uid, cli.drop_gid) {
            (Some(uid), Some(gid)) => drop_privileges(uid, gid)?,
            (None, None) => {}
            _ => {
                return Err(LodeError::Other(
                    "--drop-uid and --drop-gid must be provided together".into(),
                ));
            }
        }

        let config = SessionConfig {
            distro,
            token,
            roots: cli.roots,
            exclusions: ExclusionRules::default_desktop(),
            cursor_path: cli.cursor_file,
            watch_pref: cli.watch_mode.into(),
            max_text_bytes: cli.max_text_bytes,
            max_doc_bytes: cli.max_doc_bytes,
            single_shot: cli.single_shot,
        };

        let stream = connect_tcp(&cli.host, port)?;
        let _report = run_tcp_session(stream, &config)?;
        Ok(())
    }

    pub fn main() -> ExitCode {
        let cli = Cli::parse();
        match run(cli) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("lode-wsl-helper error: {err}");
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    linux_cli::main()
}

#[cfg(not(target_os = "linux"))]
fn main() -> std::process::ExitCode {
    eprintln!("lode-wsl-helper only runs inside Linux/WSL2");
    std::process::ExitCode::FAILURE
}
