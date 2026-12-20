use serde::Serialize;
use std::sync::mpsc;
use std::thread;

pub const ROW_COUNT: usize = 10_000;
const EXTENSIONS: [&str; 5] = ["rs", "pdf", "docx", "xlsx", "md"];
const DIRS: [&str; 6] = [
    r"C:\src\lode\crates",
    r"C:\Users\dev\Documents\reports",
    r"C:\Users\dev\Documents\specs",
    r"C:\Users\dev\Sheets\finance",
    r"C:\src\lode\docs",
    r"C:\archive\projects",
];

pub const BENCH_QUERIES: [&str; 5] = ["file_00", ".rs", ".pdf", "042", ""];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    SingleProcess,
    SeparateGui,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::SingleProcess => "single-process",
            Mode::SeparateGui => "separate-gui",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub mode: Mode,
    pub hotkey_trials: usize,
    pub idle_sec: u64,
    pub auto_bench: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            mode: Mode::SingleProcess,
            hotkey_trials: 30,
            idle_sec: 30,
            auto_bench: false,
        }
    }
}

pub fn parse_args<I, S>(args: I) -> Result<Config, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut cfg = Config::default();
    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        match s {
            "--mode" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --mode".to_string())?;
                cfg.mode = match val.as_ref() {
                    "single-process" => Mode::SingleProcess,
                    "separate-gui" => Mode::SeparateGui,
                    other => {
                        return Err(format!(
                            "invalid --mode '{other}' (expected single-process or separate-gui)"
                        ));
                    }
                };
            }
            "--hotkey-trials" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --hotkey-trials".to_string())?;
                let n: usize = val
                    .as_ref()
                    .parse()
                    .map_err(|_| format!("invalid --hotkey-trials '{}'", val.as_ref()))?;
                if n == 0 {
                    return Err("--hotkey-trials must be >= 1".to_string());
                }
                cfg.hotkey_trials = n;
            }
            "--idle-sec" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --idle-sec".to_string())?;
                let n: u64 = val
                    .as_ref()
                    .parse()
                    .map_err(|_| format!("invalid --idle-sec '{}'", val.as_ref()))?;
                cfg.idle_sec = n;
            }
            "--auto-bench" => {
                cfg.auto_bench = true;
            }
            "--help" | "-h" => {
                return Err(
                    "usage: <bin> [--mode single-process|separate-gui] [--hotkey-trials N] [--idle-sec N] [--auto-bench]"
                        .to_string(),
                );
            }
            other => {
                return Err(format!("unknown argument '{other}'"));
            }
        }
    }
    Ok(cfg)
}

#[derive(Debug, Clone)]
pub struct Row {
    pub name: String,
    pub ext: &'static str,
    pub size_bytes: u64,
    pub path: String,
    name_lower: String,
    path_lower: String,
}

impl Row {
    pub fn matches_lower(&self, query_lower: &str) -> bool {
        query_lower.is_empty()
            || self.name_lower.contains(query_lower)
            || self.path_lower.contains(query_lower)
    }
}

pub fn generate_rows(count: usize) -> Vec<Row> {
    (0..count)
        .map(|i| {
            let ext = EXTENSIONS[i % EXTENSIONS.len()];
            let dir = DIRS[(i / 7) % DIRS.len()];
            let name = format!("file_{i:05}.{ext}");
            let path = format!(r"{dir}\{name}");
            let size_bytes = ((i as u64 * 4_099) % 5_242_880) + 512;
            let name_lower = name.to_ascii_lowercase();
            let path_lower = path.to_ascii_lowercase();
            Row {
                name,
                ext,
                size_bytes,
                path,
                name_lower,
                path_lower,
            }
        })
        .collect()
}

pub fn filter_indices(rows: &[Row], query: &str) -> Vec<usize> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return (0..rows.len()).collect();
    }
    rows.iter()
        .enumerate()
        .filter_map(|(i, row)| row.matches_lower(&q).then_some(i))
        .collect()
}

/// Abstracts filtering in `single-process` vs `separate-gui` (dedicated backend worker thread).
pub struct FilterBackend {
    mode: Mode,
    worker_tx: Option<mpsc::Sender<(String, mpsc::Sender<Vec<usize>>)>>,
}

impl FilterBackend {
    pub fn new(mode: Mode, rows: Vec<Row>) -> Self {
        match mode {
            Mode::SingleProcess => Self {
                mode,
                worker_tx: None,
            },
            Mode::SeparateGui => {
                let (tx, rx) = mpsc::channel::<(String, mpsc::Sender<Vec<usize>>)>();
                thread::spawn(move || {
                    while let Ok((query, reply)) = rx.recv() {
                        let hits = filter_indices(&rows, &query);
                        let _ = reply.send(hits);
                    }
                });
                Self {
                    mode,
                    worker_tx: Some(tx),
                }
            }
        }
    }

    pub fn filter(&self, local_rows: &[Row], query: &str) -> Vec<usize> {
        match self.mode {
            Mode::SingleProcess => filter_indices(local_rows, query),
            Mode::SeparateGui => {
                if let Some(tx) = &self.worker_tx {
                    let (rtx, rrx) = mpsc::channel();
                    if tx.send((query.to_string(), rtx)).is_ok()
                        && let Ok(hits) = rrx.recv()
                    {
                        return hits;
                    }
                }
                filter_indices(local_rows, query)
            }
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LatencyStats {
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub min: f64,
    pub max: f64,
}

pub fn compute_stats(samples_ms: &[f64]) -> LatencyStats {
    if samples_ms.is_empty() {
        return LatencyStats::default();
    }
    let mut sorted = samples_ms.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let pct = |p: f64| -> f64 {
        let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    };
    LatencyStats {
        p50: round3(pct(0.50)),
        p95: round3(pct(0.95)),
        p99: round3(pct(0.99)),
        min: round3(sorted[0]),
        max: round3(sorted[sorted.len() - 1]),
    }
}

pub fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct MemorySample {
    pub private_ws_mib: Option<f64>,
    pub working_set_mib: Option<f64>,
}

#[cfg(windows)]
pub fn sample_memory_mib() -> MemorySample {
    use std::mem::size_of;
    use windows_sys::Win32::System::ProcessStatus::{
        K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS, PROCESS_MEMORY_COUNTERS_EX2,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    const MIB: f64 = 1024.0 * 1024.0;
    unsafe {
        let handle = GetCurrentProcess();
        let mut ex2 = PROCESS_MEMORY_COUNTERS_EX2 {
            cb: size_of::<PROCESS_MEMORY_COUNTERS_EX2>() as u32,
            ..Default::default()
        };
        if K32GetProcessMemoryInfo(
            handle,
            (&raw mut ex2).cast::<PROCESS_MEMORY_COUNTERS>(),
            ex2.cb,
        ) != 0
        {
            return MemorySample {
                private_ws_mib: Some(round3(ex2.PrivateWorkingSetSize as f64 / MIB)),
                working_set_mib: Some(round3(ex2.WorkingSetSize as f64 / MIB)),
            };
        }

        let mut basic = PROCESS_MEMORY_COUNTERS {
            cb: size_of::<PROCESS_MEMORY_COUNTERS>() as u32,
            ..Default::default()
        };
        if K32GetProcessMemoryInfo(handle, &raw mut basic, basic.cb) != 0 {
            return MemorySample {
                private_ws_mib: None,
                working_set_mib: Some(round3(basic.WorkingSetSize as f64 / MIB)),
            };
        }
    }
    MemorySample::default()
}

#[cfg(not(windows))]
pub fn sample_memory_mib() -> MemorySample {
    MemorySample::default()
}

#[derive(Debug, Clone, Serialize)]
pub struct BenchReport {
    pub toolkit: &'static str,
    pub mode: &'static str,
    pub platform: &'static str,
    pub supported: bool,
    pub reason: Option<String>,
    pub rows_total: usize,
    pub cold_start_ms: f64,
    pub hotkey_trials: usize,
    pub hotkey_to_usable_ms: LatencyStats,
    pub keystroke_to_paint_ms: LatencyStats,
    pub idle_sec: u64,
    pub idle_private_ws_mib: Option<f64>,
    pub idle_working_set_mib: Option<f64>,
    pub theme_toggle_tested: bool,
    pub error: Option<String>,
}

impl BenchReport {
    #[cfg_attr(windows, allow(dead_code))]
    pub fn unsupported(toolkit: &'static str, cfg: &Config, reason: &str) -> Self {
        Self {
            toolkit,
            mode: cfg.mode.as_str(),
            platform: std::env::consts::OS,
            supported: false,
            reason: Some(reason.to_string()),
            rows_total: ROW_COUNT,
            cold_start_ms: 0.0,
            hotkey_trials: cfg.hotkey_trials,
            hotkey_to_usable_ms: LatencyStats::default(),
            keystroke_to_paint_ms: LatencyStats::default(),
            idle_sec: cfg.idle_sec,
            idle_private_ws_mib: None,
            idle_working_set_mib: None,
            theme_toggle_tested: false,
            error: None,
        }
    }

    pub fn print_json(&self) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed to serialize JSON report: {e}"))?;
        println!("{json}");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_defaults_and_flags() {
        let def = parse_args(["bin"]).expect("defaults");
        assert_eq!(def.mode, Mode::SingleProcess);
        assert_eq!(def.hotkey_trials, 30);
        assert_eq!(def.idle_sec, 30);
        assert!(!def.auto_bench);

        let custom = parse_args([
            "bin",
            "--mode",
            "separate-gui",
            "--hotkey-trials",
            "12",
            "--idle-sec",
            "5",
            "--auto-bench",
        ])
        .expect("custom flags");
        assert_eq!(custom.mode, Mode::SeparateGui);
        assert_eq!(custom.hotkey_trials, 12);
        assert_eq!(custom.idle_sec, 5);
        assert!(custom.auto_bench);
    }

    #[test]
    fn parse_rejects_bad_args() {
        assert!(parse_args(["bin", "--mode", "bogus"]).is_err());
        assert!(parse_args(["bin", "--hotkey-trials", "0"]).is_err());
        assert!(parse_args(["bin", "--idle-sec", "abc"]).is_err());
        assert!(parse_args(["bin", "--unknown"]).is_err());
    }

    #[test]
    fn generate_rows_is_deterministic_and_mixed() {
        let rows = generate_rows(ROW_COUNT);
        assert_eq!(rows.len(), ROW_COUNT);
        assert_eq!(rows[0].name, "file_00000.rs");
        assert_eq!(rows[1].name, "file_00001.pdf");
        assert_eq!(rows[2].name, "file_00002.docx");
        assert_eq!(rows[3].name, "file_00003.xlsx");
        assert_eq!(rows[4].name, "file_00004.md");
        assert_eq!(rows[9999].name, "file_09999.md");
    }

    #[test]
    fn filter_matches_case_insensitively() {
        let rows = generate_rows(100);
        assert_eq!(filter_indices(&rows, "").len(), 100);
        assert_eq!(filter_indices(&rows, ".RS").len(), 20);
        assert_eq!(filter_indices(&rows, "FILE_00042").len(), 1);
    }

    #[test]
    fn separate_gui_backend_matches_single_process() {
        let rows = generate_rows(200);
        let backend = FilterBackend::new(Mode::SeparateGui, rows.clone());
        let expected = filter_indices(&rows, ".pdf");
        let actual = backend.filter(&rows, ".pdf");
        assert_eq!(actual, expected);
    }

    #[test]
    fn stats_computes_percentiles() {
        let empty = compute_stats(&[]);
        assert_eq!(empty.p50, 0.0);

        let vals: Vec<f64> = (1..=100).map(|i| i as f64).collect();
        let st = compute_stats(&vals);
        assert!((st.min - 1.0).abs() < 1e-6);
        assert!((st.max - 100.0).abs() < 1e-6);
        assert!((st.p50 - 51.0).abs() <= 1.0);
        assert!((st.p95 - 95.0).abs() <= 1.0);
        assert!((st.p99 - 99.0).abs() <= 1.0);
    }

    #[test]
    fn unsupported_report_serializes_valid_json() {
        let cfg = Config::default();
        let report = BenchReport::unsupported("win32-d2d", &cfg, "windows only");
        let v: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&report).unwrap()).unwrap();
        assert_eq!(v["toolkit"], "win32-d2d");
        assert_eq!(v["supported"], false);
        assert!(v["idle_private_ws_mib"].is_null());
    }
}
