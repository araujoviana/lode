//! JSON and Markdown benchmark report rendering.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use lode_core::{LodeError, Result};
use lode_engine::OperatingMode;

use crate::runner::{BenchResults, QueryBenchmark};

fn mode_label(mode: OperatingMode) -> &'static str {
    match mode {
        OperatingMode::Full => "Full",
        OperatingMode::Portable => "Portable",
    }
}

fn append_query_rows(out: &mut String, mode: OperatingMode, queries: &[QueryBenchmark]) {
    for q in queries {
        let _ = writeln!(
            out,
            "| {} | `{}` | `{}` | {} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} |",
            mode_label(mode),
            q.name,
            q.query.replace('|', "\\|"),
            q.result_count,
            q.cold.p50_ms,
            q.cold.p95_ms,
            q.cold.p99_ms,
            q.warm.p50_ms,
            q.warm.p95_ms,
            q.warm.p99_ms,
        );
    }
}

/// Renders a human-readable Markdown report with non-headline guards and losses section.
pub fn render_markdown(results: &BenchResults) -> String {
    let mut out = String::new();
    out.push_str("# Lode Benchmark Report\n\n");

    if !results.environment.headline_eligible {
        out.push_str("> **NON-HEADLINE RUN — NOT PHYSICAL WINDOWS EVIDENCE**\n");
        let _ = writeln!(out, "> {}\n", results.environment.environment_note);
    }

    out.push_str("## Environment\n\n");
    out.push_str("| Field | Value |\n| --- | --- |\n");
    let _ = writeln!(out, "| OS | {} |", results.environment.os);
    let _ = writeln!(out, "| Arch | {} |", results.environment.arch);
    let _ = writeln!(out, "| CPUs | {} |", results.environment.cpu_count);
    let _ = writeln!(out, "| Rustc | {} |", results.environment.rustc_version);
    let _ = writeln!(
        out,
        "| Lode Version | {} |",
        results.environment.lode_version
    );
    let _ = writeln!(
        out,
        "| Headline Eligible | {} |",
        results.environment.headline_eligible
    );
    let _ = writeln!(out, "| Note | {} |", results.environment.environment_note);
    let _ = writeln!(out, "| Config | {} |\n", results.config_summary);

    out.push_str("## Corpus\n\n");
    out.push_str(
        "| Preset | Seed | Name Files | Content Files | Content Bytes | BLAKE3 Prefix-256 Hash |\n",
    );
    out.push_str("| --- | ---: | ---: | ---: | ---: | --- |\n");
    let _ = writeln!(
        out,
        "| {} | `{:#018x}` | {} | {} | {} | `{}` |\n",
        results.corpus.preset,
        results.corpus.seed,
        results.corpus.names_files,
        results.corpus.content_files,
        results.corpus.content_bytes,
        results.corpus.corpus_hash
    );

    out.push_str("## Index Build & Footprint (Full vs Portable)\n\n");
    out.push_str("| Mode | Name Index (ms) | Name Size (bytes) | Name Cold Open p50/p95 (ms) | Content Index (ms) | Content Size (bytes) | Content Cold Open p50/p95 (ms) |\n");
    out.push_str("| --- | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for m in &results.modes {
        let _ = writeln!(
            out,
            "| {} | {:.2} | {} | {:.3} / {:.3} | {:.2} | {} | {:.3} / {:.3} |",
            mode_label(m.mode),
            m.name_index_ms,
            m.name_index_size_bytes,
            m.name_cold_open.p50_ms,
            m.name_cold_open.p95_ms,
            m.content_index_ms,
            m.content_index_size_bytes,
            m.content_cold_open.p50_ms,
            m.content_cold_open.p95_ms,
        );
    }
    if let Some(first) = results.modes.first() {
        let _ = writeln!(out, "\n*Cache note:* {}\n", first.cache_note);
    }

    out.push_str("## Name Search Latency (Cold vs Warm)\n\n");
    out.push_str("| Mode | Query | Pattern | Hits | Cold p50 (ms) | Cold p95 (ms) | Cold p99 (ms) | Warm p50 (ms) | Warm p95 (ms) | Warm p99 (ms) |\n");
    out.push_str("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for m in &results.modes {
        append_query_rows(&mut out, m.mode, &m.name_queries);
    }
    out.push('\n');

    out.push_str("## Content Search Latency (Cold vs Warm)\n\n");
    out.push_str("| Mode | Query | Pattern | Hits | Cold p50 (ms) | Cold p95 (ms) | Cold p99 (ms) | Warm p50 (ms) | Warm p95 (ms) | Warm p99 (ms) |\n");
    out.push_str("| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n");
    for m in &results.modes {
        append_query_rows(&mut out, m.mode, &m.content_queries);
    }
    out.push('\n');

    out.push_str("## Self-Parity Checks\n\n");
    out.push_str("| Mode | Check | Passed | Detail |\n| --- | --- | --- | --- |\n");
    for m in &results.modes {
        for c in &m.parity_checks {
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | {} |",
                mode_label(m.mode),
                c.name,
                c.passed,
                c.detail.replace('|', "\\|")
            );
        }
    }
    out.push('\n');

    out.push_str("## Competitor Parity & Latency\n\n");
    if results.competitors.is_empty() {
        out.push_str(
            "Competitor runs were disabled for this invocation (`--competitors` not passed).\n\n",
        );
    } else {
        out.push_str("| Tool | Available | Version | Query | p50 (ms) | p95 (ms) | p99 (ms) | Parity | Note |\n");
        out.push_str("| --- | --- | --- | --- | ---: | ---: | ---: | --- | --- |\n");
        for comp in &results.competitors {
            let ver = comp.version.as_deref().unwrap_or("-");
            let (p50, p95, p99) = match &comp.stats {
                Some(s) => (
                    format!("{:.3}", s.p50_ms),
                    format!("{:.3}", s.p95_ms),
                    format!("{:.3}", s.p99_ms),
                ),
                None => ("-".to_string(), "-".to_string(), "-".to_string()),
            };
            let parity = match &comp.parity {
                Some(p) if p.matched => format!("MATCH ({})", p.lode_count),
                Some(p) => format!(
                    "MISMATCH (lode={}, comp={})",
                    p.lode_count, p.competitor_count
                ),
                None => "-".to_string(),
            };
            let _ = writeln!(
                out,
                "| {} | {} | {} | `{}` | {} | {} | {} | {} | {} |",
                comp.tool_name,
                comp.available,
                ver.replace('|', "\\|"),
                comp.query_name,
                p50,
                p95,
                p99,
                parity,
                comp.note.replace('|', "\\|")
            );
        }
        out.push('\n');
    }

    out.push_str("## Where Lode Loses\n\n");
    let unavailable: Vec<String> = results
        .competitors
        .iter()
        .filter(|c| !c.available || c.stats.is_none())
        .map(|c| format!("{} ({})", c.tool_name, c.note))
        .collect();
    if results.losses.is_empty() {
        if results.competitors.is_empty() {
            out.push_str(
                "No competitor comparisons were executed (`--competitors` was not enabled); \
                 head-to-head losses cannot be evaluated from this run.\n",
            );
        } else if unavailable.is_empty() {
            out.push_str(
                "Lode matched or beat all evaluated competitors on p95 latency in this run.\n",
            );
        } else {
            out.push_str("No p95 latency losses observed against timed competitors. Unavailable/un-timed competitors in this environment:\n");
            for item in unavailable {
                let _ = writeln!(out, "- {item}");
            }
        }
    } else {
        out.push_str("| Category | Mode | Query | Lode p95 (ms) | Competitor | Competitor p95 (ms) | Ratio | Explanation |\n");
        out.push_str("| --- | --- | --- | ---: | --- | ---: | ---: | --- |\n");
        for loss in &results.losses {
            let _ = writeln!(
                out,
                "| {} | {} | `{}` | {:.3} | {} | {:.3} | {:.2}x | {} |",
                loss.category,
                mode_label(loss.mode),
                loss.query,
                loss.lode_p95_ms,
                loss.competitor,
                loss.competitor_p95_ms,
                loss.ratio,
                loss.explanation.replace('|', "\\|")
            );
        }
        if !unavailable.is_empty() {
            out.push_str("\nUnavailable/un-timed competitors in this environment:\n");
            for item in unavailable {
                let _ = writeln!(out, "- {item}");
            }
        }
    }

    out
}

/// Writes `results.json` and `REPORT.md` inside `out_dir`.
pub fn write_reports(results: &BenchResults, out_dir: &Path) -> Result<(PathBuf, PathBuf)> {
    fs::create_dir_all(out_dir)?;
    let json_path = out_dir.join("results.json");
    let md_path = out_dir.join("REPORT.md");

    let json_bytes = serde_json::to_vec_pretty(results)
        .map_err(|e| LodeError::Other(format!("failed to serialize benchmark results: {e}")))?;
    fs::write(&json_path, json_bytes)?;

    let md = render_markdown(results);
    fs::write(&md_path, md)?;

    Ok((json_path, md_path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::CorpusManifest;
    use crate::runner::BenchLoss;
    use crate::stats::EnvironmentInfo;

    #[test]
    fn markdown_renders_non_headline_banner_and_losses() {
        let mut env = EnvironmentInfo::detect(false);
        env.headline_eligible = false;
        let results = BenchResults {
            environment: env,
            corpus: CorpusManifest {
                preset: "smoke".to_string(),
                seed: 1,
                names_files: 10,
                content_files: 5,
                content_bytes: 1024,
                corpus_hash: "abc".to_string(),
            },
            config_summary: "test".to_string(),
            modes: Vec::new(),
            competitors: Vec::new(),
            losses: vec![BenchLoss {
                category: "content".to_string(),
                query: "rare_term".to_string(),
                mode: OperatingMode::Full,
                lode_p95_ms: 12.5,
                competitor: "rg".to_string(),
                competitor_p95_ms: 5.0,
                ratio: 2.5,
                explanation: "rg was faster".to_string(),
            }],
        };

        let md = render_markdown(&results);
        assert!(md.contains("NON-HEADLINE RUN"));
        assert!(md.contains("## Where Lode Loses"));
        assert!(md.contains("2.50x"));
        assert!(md.contains("rg was faster"));
    }
}
