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
fn cli_index_persisted_search_status_and_purge_lifecycle() {
    let corpus = tempdir().unwrap();
    let idx_dir = tempdir().unwrap();
    fs::write(corpus.path().join("plan.md"), "persisted_token_42\n").unwrap();
    fs::create_dir_all(corpus.path().join("ignored_dir")).unwrap();
    fs::write(
        corpus.path().join("ignored_dir/skip.txt"),
        "persisted_token_42\n",
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_lode");

    // 1. Index & persist
    let out = Command::new(bin)
        .args([
            "index",
            "--root",
            corpus.path().to_str().unwrap(),
            "--index-dir",
            idx_dir.path().to_str().unwrap(),
            "--exclude",
            "ignored_dir",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 2. Search using persisted index only (no --root!)
    let out = Command::new(bin)
        .args([
            "search",
            "persisted_token_42",
            "--index-dir",
            idx_dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let resp: SearchResponse = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(resp.content_total, 1);
    assert!(resp.content_hits[0].path.ends_with("plan.md"));

    // 3. Status reads persisted index
    let out = Command::new(bin)
        .args([
            "status",
            "--index-dir",
            idx_dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["content_docs"], 1);
    assert_eq!(val["content_segments"], 1);

    // 4. Purge refuses without --yes, succeeds with --yes
    let out = Command::new(bin)
        .args(["purge", "--index-dir", idx_dir.path().to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(idx_dir.path().join("lode_commit.json").exists());

    let out = Command::new(bin)
        .args([
            "purge",
            "--index-dir",
            idx_dir.path().to_str().unwrap(),
            "--yes",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(!idx_dir.path().join("name.idx").exists());
    assert!(!idx_dir.path().join("lode_commit.json").exists());
}

#[test]
fn cli_compact_and_or_size_queries() {
    let corpus = tempdir().unwrap();
    let idx_dir = tempdir().unwrap();
    fs::write(corpus.path().join("one.txt"), "alpha_cli_tok\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_lode");
    assert!(
        Command::new(bin)
            .args([
                "index",
                "--root",
                corpus.path().to_str().unwrap(),
                "--index-dir",
                idx_dir.path().to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    );

    fs::write(
        corpus.path().join("two.txt"),
        format!("beta_cli_tok\n{}", "z".repeat(400)),
    )
    .unwrap();
    assert!(
        Command::new(bin)
            .args([
                "index",
                "--root",
                corpus.path().to_str().unwrap(),
                "--index-dir",
                idx_dir.path().to_str().unwrap(),
            ])
            .output()
            .unwrap()
            .status
            .success()
    );

    let out = Command::new(bin)
        .args([
            "compact",
            "--index-dir",
            idx_dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(val["content_segments"], 1);

    let out = Command::new(bin)
        .args([
            "search",
            "alpha_cli_tok OR beta_cli_tok size:>200",
            "--index-dir",
            idx_dir.path().to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    let resp: SearchResponse = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(resp.content_total, 1);
    assert!(resp.content_hits[0].path.ends_with("two.txt"));
}

#[test]
fn cli_reports_invalid_regex_and_missing_root_with_nonzero_exit() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("a.txt"), "hello").unwrap();
    let missing = dir.path().join("nope");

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
    assert!(String::from_utf8_lossy(&out.stderr).contains("invalid regex"));

    let out = Command::new(bin)
        .args(["search", "hello", "--root", missing.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!out.status.success());

    let out = Command::new(bin)
        .args(["search", "hello"])
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn cli_portable_mode_and_network_commands() {
    let tmp = tempdir().unwrap();
    let portable_dir = tmp.path().join("portable_lode");
    let share_dir = tmp.path().join("mock_share");
    let outside_dir = tmp.path().join("outside");
    fs::create_dir_all(&portable_dir).unwrap();
    fs::create_dir_all(&share_dir).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::write(share_dir.join("policy.txt"), "remote_cli_needle_77\n").unwrap();

    let bin = env!("CARGO_BIN_EXE_lode");

    // Portable mode refuses --index-dir outside portable root
    let escaped = Command::new(bin)
        .args([
            "--portable-dir",
            portable_dir.to_str().unwrap(),
            "status",
            "--index-dir",
            outside_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!escaped.status.success());

    // Opt-in network add in portable mode stores index inside portable_dir/data/indexes
    let add = Command::new(bin)
        .args([
            "--portable-dir",
            portable_dir.to_str().unwrap(),
            "network",
            "add",
            "--path",
            share_dir.to_str().unwrap(),
            "--interval-secs",
            "120",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        add.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let add_val: serde_json::Value = serde_json::from_slice(&add.stdout).unwrap();
    assert_eq!(add_val["status"], "updated");
    assert!(
        portable_dir
            .join("data")
            .join("indexes")
            .join("lode_commit.json")
            .is_file()
    );
    assert!(fs::read_dir(&outside_dir).unwrap().next().is_none());

    // Status reports portable mode, limitations, and network folder
    let status = Command::new(bin)
        .args([
            "--portable-dir",
            portable_dir.to_str().unwrap(),
            "status",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(status.status.success());
    let status_val: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert_eq!(status_val["mode"], "portable");
    assert!(!status_val["limitations"].as_array().unwrap().is_empty());
    assert_eq!(status_val["network_folders"].as_array().unwrap().len(), 1);

    // Search finds network content
    let search = Command::new(bin)
        .args([
            "--portable-dir",
            portable_dir.to_str().unwrap(),
            "search",
            "remote_cli_needle_77 source:net",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(search.status.success());
    let resp: SearchResponse = serde_json::from_slice(&search.stdout).unwrap();
    assert_eq!(resp.content_total, 1);

    // List, rescan offline after deleting share, and remove
    let list = Command::new(bin)
        .args([
            "--portable-dir",
            portable_dir.to_str().unwrap(),
            "network",
            "list",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(list.status.success());
    let list_val: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_val.as_array().unwrap().len(), 1);

    fs::remove_dir_all(&share_dir).unwrap();
    let rescan = Command::new(bin)
        .args([
            "--portable-dir",
            portable_dir.to_str().unwrap(),
            "network",
            "rescan",
            "--path",
            share_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(rescan.status.success());
    let rescan_val: serde_json::Value = serde_json::from_slice(&rescan.stdout).unwrap();
    assert_eq!(rescan_val[0]["status"], "offline");

    let rm = Command::new(bin)
        .args([
            "--portable-dir",
            portable_dir.to_str().unwrap(),
            "network",
            "remove",
            "--path",
            share_dir.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert!(rm.status.success());
    let rm_val: serde_json::Value = serde_json::from_slice(&rm.stdout).unwrap();
    assert_eq!(rm_val["removed"], true);
}
