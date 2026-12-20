use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "lode-ntfs-svc",
    about = "Minimal privileged Windows service for NTFS MFT/USN metadata streaming"
)]
struct Args {
    /// Run interactively in the foreground (elevated dev mode on Windows).
    #[arg(long)]
    console: bool,
}

fn main() {
    let args = Args::parse();

    #[cfg(windows)]
    {
        let result = if args.console {
            lode_ntfs_svc::win_service::run_console()
        } else {
            lode_ntfs_svc::win_service::run_service()
        };
        if let Err(err) = result {
            eprintln!("lode-ntfs-svc error: {err}");
            std::process::exit(1);
        }
    }

    #[cfg(not(windows))]
    {
        let _ = args.console;
        println!(
            "lode-ntfs-svc service hosting runs only on Windows. \
             Pure-Rust MFT, USN, ACL, and IPC server modules are verified via `cargo test -p lode-ntfs-svc`."
        );
    }
}
