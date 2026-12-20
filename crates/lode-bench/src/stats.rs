//! Latency statistics, environment detection, and directory size helpers.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Summary latency distribution in milliseconds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatencyStats {
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub p99_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub mean_ms: f64,
    pub samples: usize,
}

impl LatencyStats {
    /// Computes percentile and summary statistics from raw `Duration` samples.
    pub fn from_durations(durations: &[Duration]) -> Self {
        if durations.is_empty() {
            return Self {
                p50_ms: 0.0,
                p95_ms: 0.0,
                p99_ms: 0.0,
                min_ms: 0.0,
                max_ms: 0.0,
                mean_ms: 0.0,
                samples: 0,
            };
        }

        let mut sorted: Vec<f64> = durations.iter().map(|d| d.as_secs_f64() * 1000.0).collect();
        sorted.sort_by(f64::total_cmp);

        let samples = sorted.len();
        let min_ms = sorted[0];
        let max_ms = sorted[samples - 1];
        let mean_ms = sorted.iter().sum::<f64>() / (samples as f64);

        Self {
            p50_ms: percentile(&sorted, 50.0),
            p95_ms: percentile(&sorted, 95.0),
            p99_ms: percentile(&sorted, 99.0),
            min_ms,
            max_ms,
            mean_ms,
            samples,
        }
    }
}

fn percentile(sorted: &[f64], pct: f64) -> f64 {
    debug_assert!(!sorted.is_empty());
    if sorted.len() == 1 {
        return sorted[0];
    }
    let pos = (pct / 100.0) * ((sorted.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        sorted[lo]
    } else {
        let frac = pos - (lo as f64);
        sorted[lo] + frac * (sorted[hi] - sorted[lo])
    }
}

/// Host environment metadata and headline eligibility flag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentInfo {
    pub os: String,
    pub arch: String,
    pub cpu_count: usize,
    pub rustc_version: String,
    pub lode_version: String,
    pub headline_eligible: bool,
    pub environment_note: String,
}

impl EnvironmentInfo {
    /// Detects current host details.
    ///
    /// **Honesty invariant**: `headline_eligible` is `true` ONLY when
    /// `cfg!(windows) && physical_windows`.
    pub fn detect(physical_windows: bool) -> Self {
        let os = std::env::consts::OS.to_string();
        let arch = std::env::consts::ARCH.to_string();
        let cpu_count = std::thread::available_parallelism()
            .map(usize::from)
            .unwrap_or(1);
        let rustc_version = detect_rustc_version();
        let lode_version = env!("CARGO_PKG_VERSION").to_string();
        let headline_eligible = cfg!(windows) && physical_windows;
        let environment_note = if headline_eligible {
            "Physical Windows host (--physical-windows); eligible for headline claims".to_string()
        } else if cfg!(windows) {
            "Windows host without --physical-windows confirmation; non-headline run".to_string()
        } else {
            format!("Non-Windows host ({os}); NOT physical Windows evidence")
        };

        Self {
            os,
            arch,
            cpu_count,
            rustc_version,
            lode_version,
            headline_eligible,
            environment_note,
        }
    }
}

fn detect_rustc_version() -> String {
    match Command::new("rustc").arg("--version").output() {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            text.lines()
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("unknown")
                .to_string()
        }
        _ => "unknown".to_string(),
    }
}

/// Computes total regular-file byte size under `path` without following symlinks.
pub fn dir_size_bytes(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.file_type().is_file() {
        return meta.len();
    }
    if !meta.file_type().is_dir() {
        return 0;
    }

    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let entry_path = entry.path();
            let Ok(m) = fs::symlink_metadata(&entry_path) else {
                continue;
            };
            if m.file_type().is_symlink() {
                continue;
            }
            if m.file_type().is_dir() {
                stack.push(entry_path);
            } else if m.file_type().is_file() {
                total = total.saturating_add(m.len());
            }
        }
    }
    total
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latency_stats_empty() {
        let stats = LatencyStats::from_durations(&[]);
        assert_eq!(stats.samples, 0);
        assert_eq!(stats.p50_ms, 0.0);
        assert_eq!(stats.p95_ms, 0.0);
        assert_eq!(stats.p99_ms, 0.0);
        assert_eq!(stats.min_ms, 0.0);
        assert_eq!(stats.max_ms, 0.0);
        assert_eq!(stats.mean_ms, 0.0);
    }

    #[test]
    fn latency_stats_percentiles() {
        let samples: Vec<Duration> = (1..=100).rev().map(Duration::from_millis).collect();
        let stats = LatencyStats::from_durations(&samples);
        assert_eq!(stats.samples, 100);
        assert!((stats.min_ms - 1.0).abs() < 1e-6);
        assert!((stats.max_ms - 100.0).abs() < 1e-6);
        assert!((stats.mean_ms - 50.5).abs() < 1e-6);
        assert!((stats.p50_ms - 50.5).abs() < 1e-6);
        assert!((stats.p95_ms - 95.05).abs() < 1e-6);
        assert!((stats.p99_ms - 99.01).abs() < 1e-6);
    }

    #[test]
    fn latency_stats_single_sample() {
        let stats = LatencyStats::from_durations(&[Duration::from_millis(42)]);
        assert_eq!(stats.samples, 1);
        assert!((stats.p50_ms - 42.0).abs() < 1e-6);
        assert!((stats.p95_ms - 42.0).abs() < 1e-6);
        assert!((stats.p99_ms - 42.0).abs() < 1e-6);
        assert!((stats.min_ms - 42.0).abs() < 1e-6);
        assert!((stats.max_ms - 42.0).abs() < 1e-6);
        assert!((stats.mean_ms - 42.0).abs() < 1e-6);
    }

    #[test]
    fn environment_honesty_invariant_on_non_windows() {
        let env_false = EnvironmentInfo::detect(false);
        let env_true = EnvironmentInfo::detect(true);
        if cfg!(windows) {
            assert!(!env_false.headline_eligible);
            assert!(env_true.headline_eligible);
        } else {
            assert!(!env_false.headline_eligible);
            assert!(!env_true.headline_eligible);
        }
    }

    #[test]
    fn dir_size_bytes_sums_regular_files_only() {
        let tmp = tempfile::tempdir().unwrap();
        let sub = tmp.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(tmp.path().join("a.bin"), vec![1u8; 100]).unwrap();
        fs::write(sub.join("b.bin"), vec![2u8; 250]).unwrap();
        assert_eq!(dir_size_bytes(tmp.path()), 350);
    }
}
