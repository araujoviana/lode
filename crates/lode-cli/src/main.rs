use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use lode_core::{LodeError, MatchLocation};
use lode_engine::{
    Engine, EngineConfig, FsNetworkProbe, NetworkFolderConfig, OperatingMode, SearchOptions,
    SubprocessParserSandbox, detect_operating_mode, validate_portable_path,
};
use lode_fallback::{ExcludeScope, ExclusionRules};

#[derive(Debug, Parser)]
#[command(name = "lode", version, about = "Fast file name and content search")]
struct Cli {
    /// Run in portable mode (no NTFS service or WSL bridge; data confined to portable dir).
    #[arg(long, global = true)]
    portable: bool,
    /// Override portable root directory (implies `--portable`).
    #[arg(long = "portable-dir", global = true)]
    portable_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Index a folder and persist the index to `--index-dir`.
    Index {
        /// Folder to index.
        #[arg(long)]
        root: PathBuf,
        /// Directory where index files are saved (optional in portable mode).
        #[arg(long = "index-dir")]
        index_dir: Option<PathBuf>,
        /// Additional exclusion glob(s) (excluded from both name and content; persisted).
        #[arg(long = "exclude")]
        excludes: Vec<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Search file names and contents (from a persisted `--index-dir` or `--root`).
    Search {
        /// Plain-text or filter query (e.g. `ext:rs size:>1kb invoice OR report -draft`).
        query: String,
        /// Folder to index ad-hoc (or add/reconcile into `--index-dir`).
        #[arg(long)]
        root: Option<PathBuf>,
        /// Persisted index directory.
        #[arg(long = "index-dir")]
        index_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
        /// Case-sensitive matching.
        #[arg(long = "case")]
        case_sensitive: bool,
        /// Whole-word matching.
        #[arg(long = "word")]
        whole_word: bool,
        /// Interpret the entire query as a regex pattern.
        #[arg(long)]
        regex: bool,
        /// Maximum results per section (name and content).
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    /// Show indexing statistics and optionally skipped files.
    Status {
        /// Folder to index ad-hoc.
        #[arg(long)]
        root: Option<PathBuf>,
        /// Persisted index directory.
        #[arg(long = "index-dir")]
        index_dir: Option<PathBuf>,
        /// Include the full skip ledger (with reasons).
        #[arg(long)]
        skipped: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Compact persisted content segments into a single segment (dropping tombstones).
    Compact {
        /// Persisted index directory (optional in portable mode).
        #[arg(long = "index-dir")]
        index_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Delete Lode index artifacts from `--index-dir`.
    Purge {
        /// Persisted index directory to clean (optional in portable mode).
        #[arg(long = "index-dir")]
        index_dir: Option<PathBuf>,
        /// Confirm deletion.
        #[arg(long)]
        yes: bool,
    },
    /// Manage opt-in network folders (off by default).
    Network {
        #[command(subcommand)]
        action: NetworkCommand,
    },
}

#[derive(Debug, Subcommand)]
enum NetworkCommand {
    /// Opt in a network folder and perform an initial scan.
    Add {
        /// Network folder or share path.
        #[arg(long)]
        path: PathBuf,
        /// Persisted index directory (optional in portable mode).
        #[arg(long = "index-dir")]
        index_dir: Option<PathBuf>,
        /// Scheduled rescan interval in seconds (minimum 10).
        #[arg(long = "interval-secs", default_value_t = 900)]
        interval_secs: u64,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Remove an opt-in network folder and tombstone its indexed records.
    Remove {
        /// Network folder path to remove.
        #[arg(long)]
        path: PathBuf,
        /// Persisted index directory (optional in portable mode).
        #[arg(long = "index-dir")]
        index_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Rescan one opt-in network folder (or all due folders if `--path` is omitted).
    Rescan {
        /// Specific network folder to rescan.
        #[arg(long)]
        path: Option<PathBuf>,
        /// Persisted index directory (optional in portable mode).
        #[arg(long = "index-dir")]
        index_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// List configured opt-in network folders and their last-updated/offline state.
    List {
        /// Persisted index directory (optional in portable mode).
        #[arg(long = "index-dir")]
        index_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

fn now_epoch_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

struct ModeResolution {
    mode: OperatingMode,
    portable_root: Option<PathBuf>,
    limitations: Vec<String>,
    default_index_dir: PathBuf,
}

fn resolve_mode(
    portable: bool,
    portable_dir: Option<PathBuf>,
) -> lode_core::Result<ModeResolution> {
    let force_portable = portable || portable_dir.is_some();
    let exe_dir = match portable_dir {
        Some(dir) => dir,
        None => std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from))
            .unwrap_or_else(|| PathBuf::from(".")),
    };
    let caps = detect_operating_mode(&exe_dir, force_portable, false);
    Ok(ModeResolution {
        mode: caps.mode,
        portable_root: caps.portable_root,
        limitations: caps.limitations,
        default_index_dir: caps.index_dir,
    })
}

fn resolve_index_dir(
    mode: &ModeResolution,
    explicit: Option<PathBuf>,
    require_index_dir: bool,
) -> lode_core::Result<Option<PathBuf>> {
    let chosen = match (explicit, mode.mode) {
        (Some(p), _) => Some(p),
        (None, OperatingMode::Portable) => Some(mode.default_index_dir.clone()),
        (None, OperatingMode::Full) if require_index_dir => Some(mode.default_index_dir.clone()),
        (None, OperatingMode::Full) => None,
    };
    if let (Some(root), Some(dir)) = (&mode.portable_root, &chosen) {
        let confined = validate_portable_path(root, dir)?;
        return Ok(Some(confined));
    }
    Ok(chosen)
}

fn format_location(loc: &MatchLocation) -> String {
    match loc {
        MatchLocation::Line { line, col } => format!("L{line}:{col}"),
        MatchLocation::PdfPage { page } => format!("p.{page}"),
        MatchLocation::XlsxCell { sheet, cell } => format!("{sheet}!{cell}"),
        MatchLocation::PptxSlide { slide } => format!("slide {slide}"),
        MatchLocation::Paragraph { index } => format!("¶{index}"),
    }
}

fn attach_worker_sandbox(engine: Engine) -> Engine {
    match SubprocessParserSandbox::discover_sibling_worker() {
        Some(worker) => engine.with_worker_binary(worker),
        None => {
            eprintln!(
                "warning: lode-parser-worker not found next to lode; structured documents will be parsed in-process"
            );
            engine
        }
    }
}

fn load_engine(
    mode: &ModeResolution,
    root: Option<PathBuf>,
    index_dir: Option<PathBuf>,
    excludes: &[String],
) -> lode_core::Result<Engine> {
    let resolved_index_dir = resolve_index_dir(mode, index_dir, false)?;
    if root.is_none() && resolved_index_dir.is_none() {
        return Err(LodeError::Other(
            "provide at least one of --root or --index-dir".into(),
        ));
    }
    let mut rules = ExclusionRules::default_desktop();
    for pat in excludes {
        rules.add_rule(pat, ExcludeScope::All)?;
    }
    let mut engine = Engine::open_or_create(EngineConfig {
        index_dir: resolved_index_dir,
        exclusions: rules,
        mode: mode.mode,
        portable_root: mode.portable_root.clone(),
        limitations: mode.limitations.clone(),
        ..EngineConfig::default()
    })?;
    engine = attach_worker_sandbox(engine);
    if let Some(r) = root {
        engine.index_folder(&r)?;
    }
    Ok(engine)
}

fn run(cli: Cli) -> lode_core::Result<()> {
    let mode = resolve_mode(cli.portable, cli.portable_dir)?;
    match cli.command {
        Command::Index {
            root,
            index_dir,
            excludes,
            json,
        } => {
            let resolved_index_dir =
                resolve_index_dir(&mode, index_dir, true)?.expect("index_dir resolved");
            let mut rules = ExclusionRules::default_desktop();
            for pat in &excludes {
                rules.add_rule(pat, ExcludeScope::All)?;
            }
            let mut engine = Engine::open_or_create(EngineConfig {
                index_dir: Some(resolved_index_dir.clone()),
                exclusions: rules,
                mode: mode.mode,
                portable_root: mode.portable_root.clone(),
                limitations: mode.limitations.clone(),
                ..EngineConfig::default()
            })?;
            engine = attach_worker_sandbox(engine);
            let summary = engine.index_folder(&root)?;
            engine.save()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary)
                        .map_err(|e| LodeError::Other(e.to_string()))?
                );
            } else {
                println!(
                    "Indexed {} records ({} content docs, {} skipped) into {} ({} ms)",
                    summary.total_records,
                    summary.files_indexed_content,
                    summary.files_skipped,
                    resolved_index_dir.display(),
                    summary.elapsed_ms
                );
            }
        }
        Command::Search {
            query,
            root,
            index_dir,
            json,
            case_sensitive,
            whole_word,
            regex,
            limit,
        } => {
            let engine = load_engine(&mode, root, index_dir, &[])?;
            let resp = engine.search(
                &query,
                SearchOptions {
                    case_sensitive,
                    whole_word,
                    regex,
                    limit,
                    max_matches_per_file: 3,
                },
            )?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp)
                        .map_err(|e| LodeError::Other(e.to_string()))?
                );
            } else {
                println!(
                    "Name matches ({} shown of {}):",
                    resp.name_hits.len(),
                    resp.name_total
                );
                for hit in &resp.name_hits {
                    println!("  {}", hit.path.display());
                }
                println!(
                    "\nContent matches ({} shown of {}):",
                    resp.content_hits.len(),
                    resp.content_total
                );
                for hit in &resp.content_hits {
                    println!("  {}", hit.path.display());
                    for m in &hit.matches {
                        println!("    [{}] {}", format_location(&m.location), m.snippet);
                    }
                }
                println!("\n({:.2} ms)", resp.elapsed_ms);
            }
        }
        Command::Status {
            root,
            index_dir,
            skipped,
            json,
        } => {
            let engine = load_engine(&mode, root, index_dir, &[])?;
            let status = engine.status(skipped);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status)
                        .map_err(|e| LodeError::Other(e.to_string()))?
                );
            } else {
                let mode_str = match status.mode {
                    OperatingMode::Full => "full",
                    OperatingMode::Portable => "portable",
                };
                println!("Mode: {mode_str}");
                if !status.limitations.is_empty() {
                    println!("Limitations:");
                    for lim in &status.limitations {
                        println!("  - {lim}");
                    }
                }
                println!("Roots: {}", status.roots.len());
                println!("Name records: {}", status.name_records);
                println!("Name trigrams: {}", status.unique_name_trigrams);
                println!("Content docs: {}", status.content_docs);
                println!("Content trigrams: {}", status.unique_content_trigrams);
                println!("Content segments: {}", status.content_segments);
                if !status.network_folders.is_empty() {
                    println!("Network folders:");
                    for nf in &status.network_folders {
                        let state = if nf.is_offline {
                            "offline (stale)"
                        } else {
                            "online"
                        };
                        let updated = nf
                            .last_updated_ms
                            .map(|t| t.to_string())
                            .unwrap_or_else(|| "never".into());
                        println!(
                            "  {} [{state}, last_updated_ms={updated}]",
                            nf.path.display()
                        );
                    }
                }
                println!("Skipped entries: {}", status.skipped_count);
                if let Some(entries) = &status.skipped {
                    for s in entries {
                        match &s.detail {
                            Some(d) => println!("  [{:?}] {} ({d})", s.reason, s.path.display()),
                            None => println!("  [{:?}] {}", s.reason, s.path.display()),
                        }
                    }
                }
            }
        }
        Command::Compact { index_dir, json } => {
            let resolved_index_dir =
                resolve_index_dir(&mode, index_dir, true)?.expect("index_dir resolved");
            let mut engine = Engine::open_or_create(EngineConfig {
                index_dir: Some(resolved_index_dir.clone()),
                mode: mode.mode,
                portable_root: mode.portable_root.clone(),
                limitations: mode.limitations.clone(),
                ..EngineConfig::default()
            })?;
            let compacted = engine.compact()?;
            let status = engine.status(false);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "compacted": compacted,
                        "content_segments": status.content_segments,
                        "content_docs": status.content_docs,
                    }))
                    .map_err(|e| LodeError::Other(e.to_string()))?
                );
            } else {
                println!(
                    "Compacted={compacted} ({} segment(s), {} content doc(s)) in {}",
                    status.content_segments,
                    status.content_docs,
                    resolved_index_dir.display()
                );
            }
        }
        Command::Purge { index_dir, yes } => {
            let resolved_index_dir =
                resolve_index_dir(&mode, index_dir, true)?.expect("index_dir resolved");
            if !yes {
                return Err(LodeError::Other(
                    "refusing to purge without --yes confirmation".into(),
                ));
            }
            Engine::purge_index_dir(&resolved_index_dir)?;
            println!(
                "Purged Lode index artifacts from {}",
                resolved_index_dir.display()
            );
        }
        Command::Network { action } => match action {
            NetworkCommand::Add {
                path,
                index_dir,
                interval_secs,
                json,
            } => {
                let resolved_index_dir =
                    resolve_index_dir(&mode, index_dir, true)?.expect("index_dir resolved");
                let mut engine = Engine::open_or_create(EngineConfig {
                    index_dir: Some(resolved_index_dir),
                    mode: mode.mode,
                    portable_root: mode.portable_root.clone(),
                    limitations: mode.limitations.clone(),
                    ..EngineConfig::default()
                })?;
                engine = attach_worker_sandbox(engine);
                let now = now_epoch_ms();
                engine.add_network_folder(
                    NetworkFolderConfig::new(path.clone()).with_interval_secs(interval_secs),
                    now,
                )?;
                let outcome = engine.rescan_network_folder(&path, &FsNetworkProbe, now)?;
                engine.save()?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&outcome)
                            .map_err(|e| LodeError::Other(e.to_string()))?
                    );
                } else {
                    println!("{outcome:?}");
                }
            }
            NetworkCommand::Remove {
                path,
                index_dir,
                json,
            } => {
                let resolved_index_dir =
                    resolve_index_dir(&mode, index_dir, true)?.expect("index_dir resolved");
                let mut engine = Engine::open_or_create(EngineConfig {
                    index_dir: Some(resolved_index_dir),
                    mode: mode.mode,
                    portable_root: mode.portable_root.clone(),
                    limitations: mode.limitations.clone(),
                    ..EngineConfig::default()
                })?;
                let removed = engine.remove_network_folder(&path)?;
                engine.save()?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "path": path,
                            "removed": removed,
                        }))
                        .map_err(|e| LodeError::Other(e.to_string()))?
                    );
                } else {
                    println!("Removed={removed} for {}", path.display());
                }
            }
            NetworkCommand::Rescan {
                path,
                index_dir,
                json,
            } => {
                let resolved_index_dir =
                    resolve_index_dir(&mode, index_dir, true)?.expect("index_dir resolved");
                let mut engine = Engine::open_or_create(EngineConfig {
                    index_dir: Some(resolved_index_dir),
                    mode: mode.mode,
                    portable_root: mode.portable_root.clone(),
                    limitations: mode.limitations.clone(),
                    ..EngineConfig::default()
                })?;
                engine = attach_worker_sandbox(engine);
                let now = now_epoch_ms();
                let outcomes = match path {
                    Some(p) => vec![engine.rescan_network_folder(&p, &FsNetworkProbe, now)?],
                    None => engine.rescan_due_network_folders(&FsNetworkProbe, now)?,
                };
                engine.save()?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&outcomes)
                            .map_err(|e| LodeError::Other(e.to_string()))?
                    );
                } else {
                    for outcome in &outcomes {
                        println!("{outcome:?}");
                    }
                }
            }
            NetworkCommand::List { index_dir, json } => {
                let resolved_index_dir =
                    resolve_index_dir(&mode, index_dir, true)?.expect("index_dir resolved");
                let engine = Engine::open_or_create(EngineConfig {
                    index_dir: Some(resolved_index_dir),
                    mode: mode.mode,
                    portable_root: mode.portable_root.clone(),
                    limitations: mode.limitations.clone(),
                    ..EngineConfig::default()
                })?;
                let folders = engine.network_folders();
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(folders)
                            .map_err(|e| LodeError::Other(e.to_string()))?
                    );
                } else if folders.is_empty() {
                    println!("No opt-in network folders configured.");
                } else {
                    for nf in folders {
                        let state = if nf.is_offline {
                            "offline (stale)"
                        } else {
                            "online"
                        };
                        let updated = nf
                            .last_updated_ms
                            .map(|t| t.to_string())
                            .unwrap_or_else(|| "never".into());
                        println!(
                            "{} [{state}, interval={}s, last_updated_ms={updated}]",
                            nf.path.display(),
                            nf.rescan_interval_secs
                        );
                    }
                }
            }
        },
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
