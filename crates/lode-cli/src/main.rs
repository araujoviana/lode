use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use lode_core::MatchLocation;
use lode_engine::{Engine, SearchOptions};

#[derive(Debug, Parser)]
#[command(name = "lode", version, about = "Fast file name and content search")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Search file names and contents under a root folder.
    Search {
        /// Plain-text or filter query (e.g. `ext:rs invoice -draft`).
        query: String,
        /// Folder to index and search (persistent indexes land in M2).
        #[arg(long)]
        root: PathBuf,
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
        /// Folder to index and inspect.
        #[arg(long)]
        root: PathBuf,
        /// Include the full skip ledger (with reasons).
        #[arg(long)]
        skipped: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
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

fn run(cli: Cli) -> lode_core::Result<()> {
    match cli.command {
        Command::Search {
            query,
            root,
            json,
            case_sensitive,
            whole_word,
            regex,
            limit,
        } => {
            let mut engine = Engine::new();
            engine.index_folder(&root)?;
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
                        .map_err(|e| lode_core::LodeError::Other(e.to_string()))?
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
            skipped,
            json,
        } => {
            let mut engine = Engine::new();
            engine.index_folder(&root)?;
            let status = engine.status(skipped);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status)
                        .map_err(|e| lode_core::LodeError::Other(e.to_string()))?
                );
            } else {
                println!("Roots: {}", status.roots.len());
                println!("Name records: {}", status.name_records);
                println!("Name trigrams: {}", status.unique_name_trigrams);
                println!("Content docs: {}", status.content_docs);
                println!("Content trigrams: {}", status.unique_content_trigrams);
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
