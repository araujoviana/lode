//! External competitor probing, ripgrep execution, and exact result parity checking.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::stats::LatencyStats;

const RG_EXCLUDED_EXTS: &[&str] = &["bin", "pdf", "docx", "xlsx", "pptx"];

/// Supported external comparison tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompetitorKind {
    Everything,
    Ripgrep,
    Tgrep,
}

/// Exact set-difference comparison between Lode and a competitor tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParityResult {
    pub matched: bool,
    pub lode_count: usize,
    pub competitor_count: usize,
    pub only_in_lode: Vec<String>,
    pub only_in_competitor: Vec<String>,
}

/// Computes exact set parity between normalized relative path sets.
pub fn check_parity(lode: &BTreeSet<String>, competitor: &BTreeSet<String>) -> ParityResult {
    let only_in_lode: Vec<String> = lode.difference(competitor).cloned().collect();
    let only_in_competitor: Vec<String> = competitor.difference(lode).cloned().collect();
    let matched = only_in_lode.is_empty() && only_in_competitor.is_empty();

    ParityResult {
        matched,
        lode_count: lode.len(),
        competitor_count: competitor.len(),
        only_in_lode,
        only_in_competitor,
    }
}

/// Result of probing or running an external competitor tool.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompetitorRun {
    pub kind: CompetitorKind,
    pub tool_name: String,
    pub available: bool,
    pub version: Option<String>,
    pub query_name: String,
    pub pattern: String,
    pub stats: Option<LatencyStats>,
    pub parity: Option<ParityResult>,
    pub note: String,
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.is_file() && (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        meta.is_file()
    }
}

fn probe_version(path: &Path) -> String {
    for flag in ["--version", "-v", "-V"] {
        if let Ok(out) = Command::new(path).arg(flag).output() {
            let stdout = String::from_utf8_lossy(&out.stdout);
            if let Some(line) = stdout.lines().map(str::trim).find(|l| !l.is_empty()) {
                return line.to_string();
            }
            let stderr = String::from_utf8_lossy(&out.stderr);
            if let Some(line) = stderr.lines().map(str::trim).find(|l| !l.is_empty()) {
                return line.to_string();
            }
        }
    }
    "version unknown".to_string()
}

/// Looks up `tool` on `PATH` and queries its version string.
pub fn find_tool_on_path(tool: &str) -> Option<(PathBuf, String)> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(tool);
        if is_executable_file(&candidate) {
            let version = probe_version(&candidate);
            return Some((candidate, version));
        }
        #[cfg(windows)]
        if Path::new(tool).extension().is_none() {
            let exe_candidate = dir.join(format!("{tool}.exe"));
            if is_executable_file(&exe_candidate) {
                let version = probe_version(&exe_candidate);
                return Some((exe_candidate, version));
            }
        }
    }
    None
}

fn is_rg_excluded_rel_path(rel: &str) -> bool {
    let ext = Path::new(rel)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(ext.as_deref(), Some(e) if RG_EXCLUDED_EXTS.contains(&e))
}

fn normalize_rg_rel_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let slash = trimmed.replace('\\', "/");
    let stripped = slash.strip_prefix("./").unwrap_or(&slash);
    if stripped.is_empty() {
        None
    } else {
        Some(stripped.to_string())
    }
}

/// Runs `rg` against `content_dir` and compares normalized relative paths against `lode_rel_paths`.
///
/// Compares plain-text and source files only, excluding `.bin`, `.pdf`, `.docx`,
/// `.xlsx`, and `.pptx` from both sets because `rg` does not extract structured documents.
pub fn run_ripgrep_query(
    content_dir: &Path,
    query_name: &str,
    pattern: &str,
    is_regex: bool,
    warm_runs: usize,
    lode_rel_paths: &BTreeSet<String>,
) -> CompetitorRun {
    let Some((rg_path, version)) = find_tool_on_path("rg") else {
        return CompetitorRun {
            kind: CompetitorKind::Ripgrep,
            tool_name: "rg".to_string(),
            available: false,
            version: None,
            query_name: query_name.to_string(),
            pattern: pattern.to_string(),
            stats: None,
            parity: None,
            note: "not found on PATH".to_string(),
        };
    };

    let runs = warm_runs.max(1);
    let mut durations = Vec::with_capacity(runs);
    let mut rg_matches = BTreeSet::new();

    // 1 unmeasured warmup + `runs` timed iterations.
    for run_idx in 0..(runs + 1) {
        let mut cmd = Command::new(&rg_path);
        cmd.current_dir(content_dir)
            .arg("--files-with-matches")
            .arg("--no-ignore")
            .arg("--hidden")
            .arg("--ignore-case")
            .args([
                "--glob", "!*.bin", "--glob", "!*.pdf", "--glob", "!*.docx", "--glob", "!*.xlsx",
                "--glob", "!*.pptx",
            ]);
        if !is_regex {
            cmd.arg("--fixed-strings");
        }
        cmd.arg("--").arg(pattern).arg(".");

        let t0 = Instant::now();
        let output = match cmd.output() {
            Ok(out) => out,
            Err(err) => {
                return CompetitorRun {
                    kind: CompetitorKind::Ripgrep,
                    tool_name: "rg".to_string(),
                    available: true,
                    version: Some(version),
                    query_name: query_name.to_string(),
                    pattern: pattern.to_string(),
                    stats: None,
                    parity: None,
                    note: format!("failed to execute rg: {err}"),
                };
            }
        };
        let elapsed: Duration = t0.elapsed();
        let code = output.status.code();
        if code != Some(0) && code != Some(1) {
            let err_msg = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return CompetitorRun {
                kind: CompetitorKind::Ripgrep,
                tool_name: "rg".to_string(),
                available: true,
                version: Some(version),
                query_name: query_name.to_string(),
                pattern: pattern.to_string(),
                stats: None,
                parity: None,
                note: format!("rg exited with status {:?}: {err_msg}", code),
            };
        }

        if run_idx > 0 {
            durations.push(elapsed);
        }
        if run_idx == 0 {
            let stdout = String::from_utf8_lossy(&output.stdout);
            for line in stdout.lines() {
                if let Some(rel) = normalize_rg_rel_path(line)
                    && !is_rg_excluded_rel_path(&rel)
                {
                    rg_matches.insert(rel);
                }
            }
        }
    }

    let filtered_lode: BTreeSet<String> = lode_rel_paths
        .iter()
        .filter(|rel| !is_rg_excluded_rel_path(rel))
        .cloned()
        .collect();
    let parity = check_parity(&filtered_lode, &rg_matches);

    CompetitorRun {
        kind: CompetitorKind::Ripgrep,
        tool_name: "rg".to_string(),
        available: true,
        version: Some(version),
        query_name: query_name.to_string(),
        pattern: pattern.to_string(),
        stats: Some(LatencyStats::from_durations(&durations)),
        parity: Some(parity),
        note: "Plain-text/code subset only (excludes .bin, .pdf, .docx, .xlsx, .pptx via --glob); includes CLI subprocess spawn overhead (1 unmeasured warmup)".to_string(),
    }
}

/// Probes `tgrep` availability on `PATH`.
pub fn probe_tgrep(query_name: &str, pattern: &str) -> CompetitorRun {
    match find_tool_on_path("tgrep") {
        Some((_path, version)) => CompetitorRun {
            kind: CompetitorKind::Tgrep,
            tool_name: "tgrep".to_string(),
            available: true,
            version: Some(version),
            query_name: query_name.to_string(),
            pattern: pattern.to_string(),
            stats: None,
            parity: None,
            note: "detected on PATH (benchmark adapter reserved for Milestone 10 Step 2)"
                .to_string(),
        },
        None => CompetitorRun {
            kind: CompetitorKind::Tgrep,
            tool_name: "tgrep".to_string(),
            available: false,
            version: None,
            query_name: query_name.to_string(),
            pattern: pattern.to_string(),
            stats: None,
            parity: None,
            note: "not found on PATH".to_string(),
        },
    }
}

/// Probes `es.exe` (Everything CLI) availability on `PATH`.
pub fn probe_everything(query_name: &str, pattern: &str) -> CompetitorRun {
    let found = find_tool_on_path("es.exe").or_else(|| {
        if cfg!(windows) {
            find_tool_on_path("es")
        } else {
            None
        }
    });
    match found {
        Some((_path, version)) => CompetitorRun {
            kind: CompetitorKind::Everything,
            tool_name: "es.exe".to_string(),
            available: true,
            version: Some(version),
            query_name: query_name.to_string(),
            pattern: pattern.to_string(),
            stats: None,
            parity: None,
            note: "detected on PATH (Windows Everything IPC comparison reserved for physical Windows run)".to_string(),
        },
        None => CompetitorRun {
            kind: CompetitorKind::Everything,
            tool_name: "es.exe".to_string(),
            available: false,
            version: None,
            query_name: query_name.to_string(),
            pattern: pattern.to_string(),
            stats: None,
            parity: None,
            note: "not found on PATH".to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parity_matched_when_sets_equal() {
        let a: BTreeSet<String> = ["a.rs", "b.md"].into_iter().map(String::from).collect();
        let b: BTreeSet<String> = ["b.md", "a.rs"].into_iter().map(String::from).collect();
        let res = check_parity(&a, &b);
        assert!(res.matched);
        assert_eq!(res.lode_count, 2);
        assert_eq!(res.competitor_count, 2);
        assert!(res.only_in_lode.is_empty());
        assert!(res.only_in_competitor.is_empty());
    }

    #[test]
    fn parity_reports_diffs_when_mismatched() {
        let lode: BTreeSet<String> = ["a.rs", "only_lode.txt"]
            .into_iter()
            .map(String::from)
            .collect();
        let comp: BTreeSet<String> = ["a.rs", "only_comp.txt"]
            .into_iter()
            .map(String::from)
            .collect();
        let res = check_parity(&lode, &comp);
        assert!(!res.matched);
        assert_eq!(res.lode_count, 2);
        assert_eq!(res.competitor_count, 2);
        assert_eq!(res.only_in_lode, vec!["only_lode.txt"]);
        assert_eq!(res.only_in_competitor, vec!["only_comp.txt"]);
    }
}
