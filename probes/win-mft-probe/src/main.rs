#[cfg_attr(not(windows), allow(dead_code))]
mod parser;
#[cfg(windows)]
mod win_ntfs;

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

use clap::Parser;
use serde::{Deserialize, Serialize};

#[derive(Debug, Parser)]
#[command(
    name = "win-mft-probe",
    about = "Read-only NTFS MFT enumeration, USN live test, and ACL cache probe for Lode"
)]
struct Args {
    /// NTFS volume drive letter to open read-only (single ASCII letter, e.g. C).
    #[arg(long, default_value_t = 'C', value_parser = parse_volume_letter)]
    volume: char,

    /// Optional directory for live USN create/rename/delete test (3 temp files, removed after).
    #[arg(long)]
    live_test_dir: Option<PathBuf>,

    /// Maximum number of enumerated records to sample for top-down directory ACL checks.
    #[arg(long, default_value_t = 50_000)]
    acl_sample: usize,

    /// Path to write the JSON report atomically.
    #[arg(long)]
    out: PathBuf,
}

fn parse_volume_letter(raw: &str) -> Result<char, String> {
    let mut chars = raw.chars();
    let ch = chars
        .next()
        .ok_or_else(|| "volume letter cannot be empty".to_string())?;
    if chars.next().is_some() || !ch.is_ascii_alphabetic() {
        return Err(format!(
            "invalid volume '{raw}': expected a single ASCII letter (A-Z)"
        ));
    }
    Ok(ch.to_ascii_uppercase())
}

#[derive(Debug, Clone)]
pub(crate) struct ProbeOptions {
    pub volume: char,
    #[cfg_attr(not(windows), allow(dead_code))]
    pub live_test_dir: Option<PathBuf>,
    pub acl_sample: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct MftProbeReport {
    pub volume: String,
    pub volume_path: String,
    pub supported: bool,
    pub error: Option<String>,
    pub error_code: Option<u32>,

    pub usn_query_ok: bool,
    pub usn_query_error_code: Option<u32>,
    pub usn_query_error_detail: Option<String>,
    pub journal_id: Option<u64>,
    pub first_usn: Option<i64>,
    pub next_usn: Option<i64>,
    pub max_size: Option<u64>,

    pub mft_enum_ok: bool,
    pub mft_enum_error_code: Option<u32>,
    pub mft_enum_error_detail: Option<String>,
    pub total_records: u64,
    pub total_files: u64,
    pub total_dirs: u64,
    pub v2_records: u64,
    pub v3_records: u64,
    pub mft_enum_ms: f64,
    pub records_per_sec: f64,

    pub acl_sample_limit: usize,
    pub acl_records_sampled: usize,
    pub acl_sample_ok: bool,
    pub acl_sample_error_code: Option<u32>,
    pub acl_sample_error_detail: Option<String>,
    pub acl_dirs_checked: u64,
    pub acl_cache_hits: u64,
    pub acl_cache_hit_rate: f64,
    pub acl_denied_count: u64,
    pub acl_lookup_errors: u64,
    pub acl_sample_ms: f64,

    pub live_test_requested: bool,
    pub live_test_dir: Option<String>,
    pub live_test_ok: bool,
    pub live_test_error_code: Option<u32>,
    pub live_test_error_detail: Option<String>,
    pub live_event_latency_ms: Option<f64>,
    pub live_events_matched: u64,
    pub live_seen_create: bool,
    pub live_seen_rename: bool,
    pub live_seen_delete: bool,
}

impl MftProbeReport {
    pub(crate) fn new(opts: &ProbeOptions) -> Self {
        Self {
            volume: opts.volume.to_string(),
            volume_path: format!(r"\\.\{}:", opts.volume),
            supported: false,
            error: None,
            error_code: None,
            usn_query_ok: false,
            usn_query_error_code: None,
            usn_query_error_detail: None,
            journal_id: None,
            first_usn: None,
            next_usn: None,
            max_size: None,
            mft_enum_ok: false,
            mft_enum_error_code: None,
            mft_enum_error_detail: None,
            total_records: 0,
            total_files: 0,
            total_dirs: 0,
            v2_records: 0,
            v3_records: 0,
            mft_enum_ms: 0.0,
            records_per_sec: 0.0,
            acl_sample_limit: opts.acl_sample,
            acl_records_sampled: 0,
            acl_sample_ok: false,
            acl_sample_error_code: None,
            acl_sample_error_detail: None,
            acl_dirs_checked: 0,
            acl_cache_hits: 0,
            acl_cache_hit_rate: 0.0,
            acl_denied_count: 0,
            acl_lookup_errors: 0,
            acl_sample_ms: 0.0,
            live_test_requested: opts.live_test_dir.is_some(),
            live_test_dir: opts
                .live_test_dir
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            live_test_ok: false,
            live_test_error_code: None,
            live_test_error_detail: None,
            live_event_latency_ms: None,
            live_events_matched: 0,
            live_seen_create: false,
            live_seen_rename: false,
            live_seen_delete: false,
        }
    }
}

fn temp_sibling_path(path: &Path) -> PathBuf {
    let mut tmp_name = OsString::from(path.file_name().unwrap_or_default());
    if tmp_name.is_empty() {
        tmp_name.push("report");
    }
    tmp_name.push(".tmp");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn write_report_atomic(path: &Path, report: &MftProbeReport) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_path = temp_sibling_path(path);
    let payload = serde_json::to_vec_pretty(report)
        .map_err(|err| io::Error::new(ErrorKind::InvalidData, err))?;

    let mut file = File::create(&tmp_path)?;
    file.write_all(&payload)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, path)
}

fn main() -> io::Result<()> {
    let args = Args::parse();
    let opts = ProbeOptions {
        volume: args.volume,
        live_test_dir: args.live_test_dir,
        acl_sample: args.acl_sample,
    };

    #[cfg(windows)]
    let report = win_ntfs::run_probe(&opts);

    #[cfg(not(windows))]
    let report = {
        let mut r = MftProbeReport::new(&opts);
        r.error = Some(
            "win-mft-probe requires Windows NTFS volume access; run on Windows as Administrator"
                .to_string(),
        );
        eprintln!("{}", r.error.as_deref().unwrap_or_default());
        r
    };

    write_report_atomic(&args.out, &report)?;
    println!(
        "win-mft-probe wrote report to {} (supported={}, records={}, enum_ms={:.2})",
        args.out.display(),
        report.supported,
        report.total_records,
        report.mft_enum_ms
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_normalizes_volume_letter() {
        assert_eq!(parse_volume_letter("c"), Ok('C'));
        assert_eq!(parse_volume_letter("D"), Ok('D'));
        assert!(parse_volume_letter("").is_err());
        assert!(parse_volume_letter("C:").is_err());
        assert!(parse_volume_letter("1").is_err());
        assert!(parse_volume_letter("CD").is_err());
    }
}
