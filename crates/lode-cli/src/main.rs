use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use lode_core::{LodeError, MatchLocation};
use lode_engine::{Engine, EngineConfig, SearchOptions, SubprocessParserSandbox};
use lode_fallback::{ExcludeScope, ExclusionRules};

#[derive(Debug, Parser)]
#[command(name = "lode", version, about = "Fast file name and content search")]
struct Cli {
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
        /// Directory where index files are saved.
        #[arg(long = "index-dir")]
        index_dir: PathBuf,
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
        /// Persisted index directory.
        #[arg(long = "index-dir")]
        index_dir: PathBuf,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Delete Lode index artifacts from `--index-dir`.
    Purge {
        /// Persisted index directory to clean.
        #[arg(long = "index-dir")]
        index_dir: PathBuf,
        /// Confirm deletion.
        #[arg(long)]
        yes: bool,
    },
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
    root: Option<PathBuf>,
    index_dir: Option<PathBuf>,
    excludes: &[String],
) -> lode_core::Result<Engine> {
    if root.is_none() && index_dir.is_none() {
        return Err(LodeError::Other(
            "provide at least one of --root or --index-dir".into(),
        ));
    }
    let mut rules = ExclusionRules::default_desktop();
    for pat in excludes {
        rules.add_rule(pat, ExcludeScope::All)?;
    }
    let mut engine = Engine::open_or_create(EngineConfig {
        index_dir,
        exclusions: rules,
        ..EngineConfig::default()
    })?;
    engine = attach_worker_sandbox(engine);
    if let Some(r) = root {
        engine.index_folder(&r)?;
    }
    Ok(engine)
}

fn run(cli: Cli) -> lode_core::Result<()> {
    match cli.command {
        Command::Index {
            root,
            index_dir,
            excludes,
            json,
        } => {
            let mut rules = ExclusionRules::default_desktop();
            for pat in &excludes {
                rules.add_rule(pat, ExcludeScope::All)?;
            }
            let mut engine = Engine::open_or_create(EngineConfig {
                index_dir: Some(index_dir.clone()),
                exclusions: rules,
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
                    index_dir.display(),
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
            let engine = load_engine(root, index_dir, &[])?;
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
            let engine = load_engine(root, index_dir, &[])?;
            let status = engine.status(skipped);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status)
                        .map_err(|e| LodeError::Other(e.to_string()))?
                );
            } else {
                println!("Roots: {}", status.roots.len());
                println!("Name records: {}", status.name_records);
                println!("Name trigrams: {}", status.unique_name_trigrams);
                println!("Content docs: {}", status.content_docs);
                println!("Content trigrams: {}", status.unique_content_trigrams);
                println!("Content segments: {}", status.content_segments);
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
            let mut engine = Engine::open_or_create(EngineConfig {
                index_dir: Some(index_dir.clone()),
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
                    index_dir.display()
                );
            }
        }
        Command::Purge { index_dir, yes } => {
            if !yes {
                return Err(LodeError::Other(
                    "refusing to purge without --yes confirmation".into(),
                ));
            }
            Engine::purge_index_dir(&index_dir)?;
            println!("Purged Lode index artifacts from {}", index_dir.display());
        }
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
