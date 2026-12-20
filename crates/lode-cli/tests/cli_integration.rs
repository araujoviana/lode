use std::fs;
use std::process::Command;

use lode_core::SearchResponse;
use tempfile::tempdir;

#[test]
fn cli_search_human_and_json_output() {
    let dir = tempdir().unwrap();
    fs::write(
        dir.path().join("budget_notes.md"),
        "Line one\nQuarterly budget approved\n",
    )
    .unwrap();
    fs::write(dir.path().join("other.txt"), "Unrelated text\n").unwrap();
    fs::write(dir.path().join("blob.bin"), [0u8, 1, 2, 3]).unwrap();

    let bin = env!("CARGO_BIN_EXE_lode");

    // Human output separates Name and Content sections
    let out = Command::new(bin)
        .args(["search", "budget", "--root", dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("Name matches (1 shown of 1):"));
    assert!(stdout.contains("Content matches (1 shown of 1):"));
    assert!(stdout.contains("[L2:"));
    assert!(stdout.contains("Quarterly budget approved"));

    // JSON output deserializes strictly into SearchResponse
    let out = Command::new(bin)
        .args([
            "search",
            "budget",
            "--root",
            dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let resp: SearchResponse = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(resp.name_total, 1);
    assert_eq!(resp.content_total, 1);
    assert!(resp.name_hits[0].path.ends_with("budget_notes.md"));
    assert!(resp.content_hits[0].path.ends_with("budget_notes.md"));

    // Status --skipped --json reports binary file
    let out = Command::new(bin)
        .args([
            "status",
            "--root",
            dir.path().to_str().unwrap(),
            "--skipped",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["content_docs"], 2);
    assert!(!val["skipped"].as_array().unwrap().is_empty());
}

#[test]
fn cli_reports_invalid_regex_with_nonzero_exit() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), "hello").unwrap();

    let bin = env!("CARGO_BIN_EXE_lode");
    let out = Command::new(bin)
        .args([
            "search",
            "[unclosed",
            "--regex",
            "--root",
            dir.path().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("invalid regex"));
}

#[test]
fn cli_reports_missing_root_with_nonzero_exit() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("nope");
    let bin = env!("CARGO_BIN_EXE_lode");
    let out = Command::new(bin)
        .args(["search", "hello", "--root", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
}
