//! End-to-end Lode benchmark runner across Full and Portable operating modes.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use lode_core::{LodeError, Result};
use lode_engine::{Engine, EngineConfig, OperatingMode, SearchOptions, detect_operating_mode};
use lode_fallback::{ExcludeScope, ExclusionRules};
use serde::{Deserialize, Serialize};

use crate::competitors::{CompetitorRun, probe_everything, probe_tgrep, run_ripgrep_query};
use crate::corpus::{CorpusManifest, load_corpus_manifest};
use crate::stats::{EnvironmentInfo, LatencyStats, dir_size_bytes};

const CACHE_NOTE: &str = "Cold timings reopen a fresh Engine::open_or_create instance from disk \
    (cold in-process buffers/caches); index_folder+save precedes querying in the same run, \
    so OS page cache is warmed and NOT flushed without elevated privileges. \
    Full mode currently benchmarks index_folder (fallback scanner) pending real-Windows NTFS service wiring.";

/// Configuration for [`run_benchmarks`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchConfig {
    pub corpus_dir: PathBuf,
    pub work_dir: PathBuf,
    pub modes: Vec<OperatingMode>,
    pub cold_runs: usize,
    pub warm_runs: usize,
    pub run_competitors: bool,
    pub strict_parity: bool,
    pub physical_windows: bool,
}

/// Latency measurements for a single query.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueryBenchmark {
    pub name: String,
    pub query: String,
    pub cold: LatencyStats,
    pub warm: LatencyStats,
    pub result_count: usize,
}

/// Outcome of a self-parity assertion for a guaranteed needle query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedParityCheck {
    pub name: String,
    pub query: String,
    pub passed: bool,
    pub detail: String,
}

/// Benchmark metrics for a single [`OperatingMode`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModeBenchResult {
    pub mode: OperatingMode,
    pub name_index_ms: f64,
    pub name_index_size_bytes: u64,
    pub name_cold_open: LatencyStats,
    pub name_queries: Vec<QueryBenchmark>,
    pub content_index_ms: f64,
    pub content_index_size_bytes: u64,
    pub content_cold_open: LatencyStats,
    pub content_queries: Vec<QueryBenchmark>,
    pub parity_checks: Vec<NamedParityCheck>,
    pub cache_note: String,
}

/// Recorded case where a competitor outperformed Lode on p95 latency.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchLoss {
    pub category: String,
    pub query: String,
    pub mode: OperatingMode,
    pub lode_p95_ms: f64,
    pub competitor: String,
    pub competitor_p95_ms: f64,
    pub ratio: f64,
    pub explanation: String,
}

/// Complete benchmark output persisted to `results.json` and rendered to `REPORT.md`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchResults {
    pub environment: EnvironmentInfo,
    pub corpus: CorpusManifest,
    pub config_summary: String,
    pub modes: Vec<ModeBenchResult>,
    pub competitors: Vec<CompetitorRun>,
    pub losses: Vec<BenchLoss>,
}

struct QuerySpec {
    name: &'static str,
    query: &'static str,
    expected_files: &'static [&'static str],
    forbidden_files: &'static [&'static str],
}

const NAME_QUERIES: &[QuerySpec] = &[
    QuerySpec {
        name: "exact",
        query: "lode_needle_exact.rs",
        expected_files: &["lode_needle_exact.rs"],
        forbidden_files: &[],
    },
    QuerySpec {
        name: "prefix",
        query: "quarterly_rep",
        expected_files: &["quarterly_report_2026.pdf"],
        forbidden_files: &[],
    },
    QuerySpec {
        name: "substring",
        query: "needle_exact",
        expected_files: &["lode_needle_exact.rs"],
        forbidden_files: &[],
    },
    QuerySpec {
        name: "short_2char",
        query: "rs",
        expected_files: &["lode_needle_exact.rs"],
        forbidden_files: &[],
    },
    QuerySpec {
        name: "ext_filter",
        query: "ext:pdf",
        expected_files: &["quarterly_report_2026.pdf"],
        forbidden_files: &[],
    },
    QuerySpec {
        name: "unicode",
        query: "café",
        expected_files: &["café_résumé.md"],
        forbidden_files: &[],
    },
];

const CONTENT_QUERIES: &[QuerySpec] = &[
    QuerySpec {
        name: "rare_term",
        query: "lode_rare_needle_42",
        expected_files: &["needle_rare.rs"],
        forbidden_files: &["binary_noise.bin", "corrupt_noise.pdf"],
    },
    QuerySpec {
        name: "multi_term_and",
        query: "quarterly_alpha quarterly_beta",
        expected_files: &["needle_and.md"],
        forbidden_files: &["needle_alpha_only.txt", "needle_beta_only.txt"],
    },
    QuerySpec {
        name: "or_query",
        query: "lode_or_left OR lode_or_right",
        expected_files: &["needle_or_left.ts", "needle_or_right.py"],
        forbidden_files: &[],
    },
    QuerySpec {
        name: "regex_query",
        query: r"regex:fn\s+lode_regex_proc_\d+",
        expected_files: &["needle_regex.rs"],
        forbidden_files: &[],
    },
    QuerySpec {
        name: "pdf_term",
        query: "lode_pdf_needle_77",
        expected_files: &["needle_doc.pdf"],
        forbidden_files: &[],
    },
    QuerySpec {
        name: "docx_term",
        query: "lode_docx_needle_88",
        expected_files: &["needle_doc.docx"],
        forbidden_files: &[],
    },
    QuerySpec {
        name: "xlsx_term",
        query: "lode_xlsx_needle_99",
        expected_files: &["needle_doc.xlsx"],
        forbidden_files: &[],
    },
    QuerySpec {
        name: "pptx_term",
        query: "lode_pptx_needle_55",
        expected_files: &["needle_doc.pptx"],
        forbidden_files: &[],
    },
];

fn prepare_clean_dir(path: &Path) -> Result<()> {
    if path.exists() {
        fs::remove_dir_all(path)?;
    }
    fs::create_dir_all(path)?;
    Ok(())
}

fn make_engine_config(
    mode: OperatingMode,
    base_dir: &Path,
    exclusions: ExclusionRules,
) -> Result<(EngineConfig, PathBuf)> {
    prepare_clean_dir(base_dir)?;
    match mode {
        OperatingMode::Full => {
            let index_dir = base_dir.join("index");
            fs::create_dir_all(&index_dir)?;
            let cfg = EngineConfig {
                index_dir: Some(index_dir.clone()),
                exclusions,
                mode: OperatingMode::Full,
                portable_root: None,
                ..EngineConfig::default()
            };
            Ok((cfg, index_dir))
        }
        OperatingMode::Portable => {
            let caps = detect_operating_mode(base_dir, true, false);
            let index_dir = caps.index_dir.clone();
            let cfg = EngineConfig {
                index_dir: Some(caps.index_dir),
                exclusions,
                mode: caps.mode,
                portable_root: caps.portable_root,
                limitations: caps.limitations,
                ..EngineConfig::default()
            };
            Ok((cfg, index_dir))
        }
    }
}

fn reopen_config(template: &EngineConfig) -> EngineConfig {
    EngineConfig {
        index_dir: template.index_dir.clone(),
        exclusions: template.exclusions.clone(),
        max_text_bytes: template.max_text_bytes,
        battery_pause_percent: template.battery_pause_percent,
        mode: template.mode,
        portable_root: template.portable_root.clone(),
        limitations: template.limitations.clone(),
    }
}

struct QuerySuiteOutput {
    cold_open: LatencyStats,
    benchmarks: Vec<QueryBenchmark>,
    parity_checks: Vec<NamedParityCheck>,
    rel_sets: HashMap<String, BTreeSet<String>>,
}

fn bench_query_suite(
    cfg_template: &EngineConfig,
    queries: &[QuerySpec],
    is_name: bool,
    cold_runs: usize,
    warm_runs: usize,
    root_for_rel: &Path,
) -> Result<QuerySuiteOutput> {
    let cold_n = cold_runs.max(1);
    let warm_n = warm_runs.max(1);
    let mut open_durations: Vec<Duration> = Vec::with_capacity(queries.len() * cold_n + 1);
    let mut benchmarks = Vec::with_capacity(queries.len());
    let mut parity_checks = Vec::with_capacity(queries.len());
    let mut rel_sets: HashMap<String, BTreeSet<String>> = HashMap::new();

    // First collect cold samples for each query by reopening a fresh Engine before each run.
    let mut cold_map: HashMap<&'static str, Vec<Duration>> = HashMap::with_capacity(queries.len());
    for q in queries {
        let mut durs = Vec::with_capacity(cold_n);
        for _ in 0..cold_n {
            let t_open = Instant::now();
            let engine = Engine::open_or_create(reopen_config(cfg_template))?;
            open_durations.push(t_open.elapsed());

            let t_q = Instant::now();
            let _resp = engine.search(q.query, SearchOptions::default())?;
            durs.push(t_q.elapsed());
        }
        cold_map.insert(q.name, durs);
    }

    // Open once for warm runs and parity checks.
    let t_open = Instant::now();
    let warm_engine = Engine::open_or_create(reopen_config(cfg_template))?;
    open_durations.push(t_open.elapsed());

    for q in queries {
        // 1 unmeasured warmup iteration (first-touch mmap / Rayon pool / regex cache).
        let _ = warm_engine.search(q.query, SearchOptions::default())?;
        let mut warm_durs = Vec::with_capacity(warm_n);
        let mut total_count = 0usize;
        for _ in 0..warm_n {
            let t_q = Instant::now();
            let resp = warm_engine.search(q.query, SearchOptions::default())?;
            warm_durs.push(t_q.elapsed());
            total_count = if is_name {
                resp.name_total
            } else {
                resp.content_total
            };
        }

        // Untimed full-set parity pass (avoid limit=100 truncation).
        let full_opts = SearchOptions {
            limit: usize::MAX,
            ..SearchOptions::default()
        };
        let full_resp = warm_engine.search(q.query, full_opts)?;
        let (matched_names, rel_paths): (BTreeSet<String>, BTreeSet<String>) = if is_name {
            let names = full_resp.name_hits.iter().map(|h| h.name.clone()).collect();
            let rels = full_resp
                .name_hits
                .iter()
                .filter_map(|h| to_rel_unix(&h.path, root_for_rel))
                .collect();
            (names, rels)
        } else {
            let names = full_resp
                .content_hits
                .iter()
                .map(|h| h.name.clone())
                .collect();
            let rels = full_resp
                .content_hits
                .iter()
                .filter_map(|h| to_rel_unix(&h.path, root_for_rel))
                .collect();
            (names, rels)
        };

        let mut missing = Vec::new();
        for &exp in q.expected_files {
            if !matched_names.contains(exp) {
                missing.push(exp);
            }
        }
        let mut unexpected = Vec::new();
        for &forb in q.forbidden_files {
            if matched_names.contains(forb) {
                unexpected.push(forb);
            }
        }
        let passed = missing.is_empty() && unexpected.is_empty();
        let detail = if passed {
            format!(
                "matched {} file(s); verified expected needles {:?}",
                matched_names.len(),
                q.expected_files
            )
        } else {
            format!("missing={missing:?}, unexpected={unexpected:?}")
        };

        parity_checks.push(NamedParityCheck {
            name: format!("{}:{}", if is_name { "name" } else { "content" }, q.name),
            query: q.query.to_string(),
            passed,
            detail,
        });
        rel_sets.insert(q.name.to_string(), rel_paths);

        let cold_durs = cold_map.remove(q.name).unwrap_or_default();
        benchmarks.push(QueryBenchmark {
            name: q.name.to_string(),
            query: q.query.to_string(),
            cold: LatencyStats::from_durations(&cold_durs),
            warm: LatencyStats::from_durations(&warm_durs),
            result_count: total_count,
        });
    }

    Ok(QuerySuiteOutput {
        cold_open: LatencyStats::from_durations(&open_durations),
        benchmarks,
        parity_checks,
        rel_sets,
    })
}

fn to_rel_unix(path: &Path, root: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    Some(rel.to_string_lossy().replace('\\', "/"))
}

fn run_mode(
    mode: OperatingMode,
    cfg: &BenchConfig,
    names_dir: &Path,
    content_dir: &Path,
) -> Result<(ModeBenchResult, HashMap<String, BTreeSet<String>>)> {
    let mode_tag = match mode {
        OperatingMode::Full => "full",
        OperatingMode::Portable => "portable",
    };

    // 1. Name index & queries (ContentOnly exclusion skips content parsing for names/ files)
    let mut name_exclusions = ExclusionRules::empty();
    name_exclusions.add_rule("**/*", ExcludeScope::ContentOnly)?;
    let (name_cfg, name_index_dir) = make_engine_config(
        mode,
        &cfg.work_dir.join(format!("{mode_tag}_name")),
        name_exclusions,
    )?;

    let t_name_idx = Instant::now();
    {
        let mut engine = Engine::open_or_create(reopen_config(&name_cfg))?;
        engine.index_folder(names_dir)?;
        engine.save()?;
    }
    let name_index_ms = t_name_idx.elapsed().as_secs_f64() * 1000.0;
    let name_index_size_bytes = dir_size_bytes(&name_index_dir);

    let name_suite = bench_query_suite(
        &name_cfg,
        NAME_QUERIES,
        true,
        cfg.cold_runs,
        cfg.warm_runs,
        names_dir,
    )?;

    // 2. Content index & queries (empty exclusions so corpora under target/ work cleanly)
    let (content_cfg, content_index_dir) = make_engine_config(
        mode,
        &cfg.work_dir.join(format!("{mode_tag}_content")),
        ExclusionRules::empty(),
    )?;

    let t_content_idx = Instant::now();
    {
        let mut engine = Engine::open_or_create(reopen_config(&content_cfg))?;
        engine.index_folder(content_dir)?;
        engine.save()?;
    }
    let content_index_ms = t_content_idx.elapsed().as_secs_f64() * 1000.0;
    let content_index_size_bytes = dir_size_bytes(&content_index_dir);

    let content_suite = bench_query_suite(
        &content_cfg,
        CONTENT_QUERIES,
        false,
        cfg.cold_runs,
        cfg.warm_runs,
        content_dir,
    )?;

    let mut parity_checks = name_suite.parity_checks;
    parity_checks.extend(content_suite.parity_checks);

    Ok((
        ModeBenchResult {
            mode,
            name_index_ms,
            name_index_size_bytes,
            name_cold_open: name_suite.cold_open,
            name_queries: name_suite.benchmarks,
            content_index_ms,
            content_index_size_bytes,
            content_cold_open: content_suite.cold_open,
            content_queries: content_suite.benchmarks,
            parity_checks,
            cache_note: CACHE_NOTE.to_string(),
        },
        content_suite.rel_sets,
    ))
}

/// Executes the benchmark suite against a pre-generated corpus directory.
pub fn run_benchmarks(cfg: &BenchConfig) -> Result<BenchResults> {
    if cfg.modes.is_empty() {
        return Err(LodeError::Other(
            "BenchConfig.modes must contain at least one OperatingMode".into(),
        ));
    }

    let names_dir = cfg.corpus_dir.join("names");
    let content_dir = cfg.corpus_dir.join("content");
    if !names_dir.is_dir() || !content_dir.is_dir() {
        return Err(LodeError::Other(format!(
            "corpus directory {} must contain 'names' and 'content' subdirectories",
            cfg.corpus_dir.display()
        )));
    }

    let environment = EnvironmentInfo::detect(cfg.physical_windows);
    let corpus = load_corpus_manifest(&cfg.corpus_dir)?;
    fs::create_dir_all(&cfg.work_dir)?;

    let mut modes = Vec::with_capacity(cfg.modes.len());
    let mut reference_content_rels: Option<HashMap<String, BTreeSet<String>>> = None;

    for &mode in &cfg.modes {
        let (mode_res, rel_sets) = run_mode(mode, cfg, &names_dir, &content_dir)?;
        if let Some(ref reference) = reference_content_rels {
            if cfg.strict_parity {
                for (qname, actual) in &rel_sets {
                    if let Some(expected) = reference.get(qname)
                        && actual != expected
                    {
                        return Err(LodeError::Other(format!(
                            "cross-mode parity mismatch in {:?} mode for {qname}: {} vs {} hits",
                            mode,
                            actual.len(),
                            expected.len()
                        )));
                    }
                }
            }
        } else {
            reference_content_rels = Some(rel_sets);
        }
        modes.push(mode_res);
    }

    let mut competitors = Vec::new();
    if cfg.run_competitors {
        let rels = reference_content_rels.unwrap_or_default();
        let empty = BTreeSet::new();

        competitors.push(run_ripgrep_query(
            &content_dir,
            "rare_term",
            "lode_rare_needle_42",
            false,
            cfg.warm_runs,
            rels.get("rare_term").unwrap_or(&empty),
        ));
        competitors.push(run_ripgrep_query(
            &content_dir,
            "or_query",
            "lode_or_left|lode_or_right",
            true,
            cfg.warm_runs,
            rels.get("or_query").unwrap_or(&empty),
        ));
        competitors.push(run_ripgrep_query(
            &content_dir,
            "regex_query",
            r"fn\s+lode_regex_proc_\d+",
            true,
            cfg.warm_runs,
            rels.get("regex_query").unwrap_or(&empty),
        ));
        competitors.push(probe_tgrep("rare_term", "lode_rare_needle_42"));
        competitors.push(probe_everything("exact", "lode_needle_exact.rs"));
    }

    let mut losses = Vec::new();
    for comp in &competitors {
        let Some(ref comp_stats) = comp.stats else {
            continue;
        };
        for mode_res in &modes {
            if let Some(q) = mode_res
                .content_queries
                .iter()
                .find(|q| q.name == comp.query_name)
                && comp_stats.p95_ms < q.warm.p95_ms
            {
                let ratio = q.warm.p95_ms / comp_stats.p95_ms.max(0.0001);
                losses.push(BenchLoss {
                    category: "content".to_string(),
                    query: q.name.clone(),
                    mode: mode_res.mode,
                    lode_p95_ms: q.warm.p95_ms,
                    competitor: comp.tool_name.clone(),
                    competitor_p95_ms: comp_stats.p95_ms,
                    ratio,
                    explanation: format!(
                        "{} warm p95 ({:.3} ms) was faster than Lode warm p95 ({:.3} ms) [{ratio:.2}x]",
                        comp.tool_name, comp_stats.p95_ms, q.warm.p95_ms
                    ),
                });
            }
        }
    }

    if cfg.strict_parity {
        for mode_res in &modes {
            for check in &mode_res.parity_checks {
                if !check.passed {
                    return Err(LodeError::Other(format!(
                        "self-parity failure in {:?} mode for {}: {}",
                        mode_res.mode, check.name, check.detail
                    )));
                }
            }
        }
        for comp in &competitors {
            if let Some(ref parity) = comp.parity
                && !parity.matched
            {
                return Err(LodeError::Other(format!(
                    "competitor parity failure against {} for {}: only_in_lode={:?}, only_in_competitor={:?}",
                    comp.tool_name, comp.query_name, parity.only_in_lode, parity.only_in_competitor
                )));
            }
        }
    }

    let config_summary = format!(
        "modes={:?}, cold_runs={}, warm_runs={}, run_competitors={}, strict_parity={}, physical_windows={}",
        cfg.modes,
        cfg.cold_runs.max(1),
        cfg.warm_runs.max(1),
        cfg.run_competitors,
        cfg.strict_parity,
        cfg.physical_windows
    );

    Ok(BenchResults {
        environment,
        corpus,
        config_summary,
        modes,
        competitors,
        losses,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::corpus::{CorpusPreset, CorpusSpec, DEFAULT_SEED, generate_corpus};
    use crate::report::write_reports;

    #[test]
    fn smoke_end_to_end_benchmarks_and_reports() {
        let tmp = tempfile::tempdir().unwrap();
        let corpus_dir = tmp.path().join("corpus");
        let work_dir = tmp.path().join("work");
        let report_dir = tmp.path().join("out");

        let spec = CorpusSpec {
            preset: CorpusPreset::Smoke,
            seed: DEFAULT_SEED,
            names_count_override: Some(120),
            content_mib_override: Some(1),
        };
        generate_corpus(&corpus_dir, &spec).unwrap();

        let cfg = BenchConfig {
            corpus_dir,
            work_dir,
            modes: vec![OperatingMode::Full, OperatingMode::Portable],
            cold_runs: 2,
            warm_runs: 3,
            run_competitors: false,
            strict_parity: true,
            physical_windows: false,
        };

        let results = run_benchmarks(&cfg).unwrap();
        assert_eq!(results.modes.len(), 2);
        if !cfg!(windows) {
            assert!(!results.environment.headline_eligible);
        }

        for mode_res in &results.modes {
            assert_eq!(mode_res.name_queries.len(), 6);
            assert_eq!(mode_res.content_queries.len(), 8);
            assert!(mode_res.parity_checks.iter().all(|c| c.passed));
            for q in &mode_res.content_queries {
                assert!(
                    q.result_count >= 1,
                    "expected >= 1 result for content query '{}'",
                    q.name
                );
            }
        }

        let (json_path, md_path) = write_reports(&results, &report_dir).unwrap();
        assert!(json_path.is_file());
        assert!(md_path.is_file());

        let md = std::fs::read_to_string(&md_path).unwrap();
        assert!(md.contains("NON-HEADLINE RUN"));
        assert!(md.contains("Where Lode Loses"));
    }

    #[test]
    fn smoke_competitors_probe_and_rg_parity_when_available() {
        let tmp = tempfile::tempdir().unwrap();
        let corpus_dir = tmp.path().join("corpus");
        let work_dir = tmp.path().join("work");

        let spec = CorpusSpec {
            preset: CorpusPreset::Smoke,
            seed: DEFAULT_SEED,
            names_count_override: Some(20),
            content_mib_override: Some(1),
        };
        generate_corpus(&corpus_dir, &spec).unwrap();

        let cfg = BenchConfig {
            corpus_dir,
            work_dir,
            modes: vec![OperatingMode::Full],
            cold_runs: 1,
            warm_runs: 2,
            run_competitors: true,
            strict_parity: true,
            physical_windows: false,
        };

        let results = run_benchmarks(&cfg).unwrap();
        assert_eq!(results.competitors.len(), 5);
        for comp in &results.competitors {
            if comp.available
                && let Some(ref parity) = comp.parity
            {
                assert!(parity.matched, "parity mismatch for {}", comp.query_name);
            }
        }
    }
}
