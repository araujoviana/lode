//! Brute-force oracle integration tests for `lode-engine`.
//!
//! Compares `Engine::search` results directly against an independent unindexed
//! directory walk + linear content scan across realistic mixed files.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use lode_core::SkipReason;
use lode_engine::{Engine, SearchOptions};
use lode_fallback::is_likely_binary;
use tempfile::tempdir;

fn build_corpus(root: &Path) {
    fs::create_dir_all(root.join("src/core")).unwrap();
    fs::create_dir_all(root.join("docs/finance")).unwrap();
    fs::create_dir_all(root.join("notes")).unwrap();

    fs::write(
        root.join("src/core/engine.rs"),
        "pub fn process_invoice_batch(id: u32) -> bool {\n    // Handle quarterly Invoice totals\n    let result = id > 0;\n    result\n}\n",
    )
    .unwrap();

    fs::write(
        root.join("src/core/parser.rs"),
        "pub fn parse_header(line: &str) -> Option<&str> {\n    // Draft helper for invoice parsing\n    Some(line.trim())\n}\n",
    )
    .unwrap();

    fs::write(
        root.join("src/lib.rs"),
        "pub mod core;\n// exact needle: CaseToken\n// lower needle: casetoken\n",
    )
    .unwrap();

    fs::write(
        root.join("docs/finance/quarterly_report.md"),
        "# Quarterly Report 2026\nAll invoice totals verified.\nSpecial café summary: résumé ready.\n",
    )
    .unwrap();

    fs::write(
        root.join("docs/finance/draft_budget.md"),
        "# Draft Budget\nPending invoice review.\n",
    )
    .unwrap();

    fs::write(
        root.join("notes/relatório_café.txt"),
        "Reunião café na terça.\nItem: supercalifragilistic marker 7742.\n",
    )
    .unwrap();

    fs::write(root.join("notes/empty.txt"), "").unwrap();

    fs::write(root.join("notes/short.txt"), "ab\n").unwrap();

    fs::write(
        root.join("notes/words.txt"),
        "indexer indexing index reindex\n",
    )
    .unwrap();

    fs::write(
        root.join("notes/binary.bin"),
        [
            0x7F, b'E', b'L', b'F', 0, 1, 2, 3, b'i', b'n', b'v', b'o', b'i', b'c', b'e',
        ],
    )
    .unwrap();

    fs::write(root.join("notes/bad_utf8.txt"), [0xFF, 0xFE, b'h', b'i']).unwrap();
}

fn collect_all_paths(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).unwrap().flatten() {
            let p = entry.path();
            let meta = fs::symlink_metadata(&p).unwrap();
            out.push(p.clone());
            if meta.is_dir() && !meta.file_type().is_symlink() {
                stack.push(p);
            }
        }
    }
    out.sort();
    out
}

fn collect_utf8_text_files(root: &Path) -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for p in collect_all_paths(root) {
        if !p.is_file() {
            continue;
        }
        let bytes = fs::read(&p).unwrap();
        if is_likely_binary(&bytes) {
            continue;
        }
        if let Ok(text) = String::from_utf8(bytes) {
            out.push((p, text));
        }
    }
    out
}

fn assert_sets_eq(label: &str, actual: BTreeSet<PathBuf>, expected: BTreeSet<PathBuf>) {
    assert_eq!(
        actual,
        expected,
        "ORACLE MISMATCH for '{label}':\n  missing (in expected only): {:?}\n  phantom (in actual only):   {:?}",
        expected.difference(&actual).collect::<Vec<_>>(),
        actual.difference(&expected).collect::<Vec<_>>(),
    );
}

#[test]
fn brute_force_oracle_matches_engine_on_all_queries() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    build_corpus(root);

    let mut engine = Engine::new();
    let summary = engine.index_folder(root).unwrap();
    assert_eq!(summary.files_indexed_content, 9);

    let status = engine.status(true);
    let skipped = status.skipped.unwrap();
    assert!(
        skipped.iter().any(|s| s.reason == SkipReason::BinaryFile),
        "binary file should be logged in skip ledger"
    );
    assert!(
        skipped
            .iter()
            .any(|s| s.reason == SkipReason::UnsupportedFormat),
        "invalid utf8 file should be logged in skip ledger"
    );

    let all_paths = collect_all_paths(root);
    let text_files = collect_utf8_text_files(root);
    let opts = SearchOptions {
        limit: 500,
        ..SearchOptions::default()
    };

    // 1. Single content term
    let resp = engine.search("invoice", opts).unwrap();
    let expected_content: BTreeSet<_> = text_files
        .iter()
        .filter(|(_, t)| t.to_lowercase().contains("invoice"))
        .map(|(p, _)| p.clone())
        .collect();
    assert!(!expected_content.is_empty());
    assert_sets_eq(
        "single_term_content",
        resp.content_hits.iter().map(|h| h.path.clone()).collect(),
        expected_content,
    );

    // 2. Multi-term AND
    let resp = engine.search("invoice totals", opts).unwrap();
    let expected_content: BTreeSet<_> = text_files
        .iter()
        .filter(|(_, t)| {
            let l = t.to_lowercase();
            l.contains("invoice") && l.contains("totals")
        })
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(expected_content.len(), 2);
    assert_sets_eq(
        "multi_term_and",
        resp.content_hits.iter().map(|h| h.path.clone()).collect(),
        expected_content,
    );

    // 3. Quoted phrase
    let resp = engine.search("\"quarterly invoice\"", opts).unwrap();
    let expected_content: BTreeSet<_> = text_files
        .iter()
        .filter(|(_, t)| t.to_lowercase().contains("quarterly invoice"))
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(expected_content.len(), 1);
    assert_sets_eq(
        "phrase",
        resp.content_hits.iter().map(|h| h.path.clone()).collect(),
        expected_content,
    );

    // 4. Negation
    let resp = engine.search("invoice -draft", opts).unwrap();
    let expected_content: BTreeSet<_> = text_files
        .iter()
        .filter(|(_, t)| {
            let l = t.to_lowercase();
            l.contains("invoice") && !l.contains("draft")
        })
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(expected_content.len(), 2);
    assert_sets_eq(
        "negation",
        resp.content_hits.iter().map(|h| h.path.clone()).collect(),
        expected_content,
    );

    // 5. Extension filter
    let resp = engine.search("ext:rs invoice", opts).unwrap();
    let expected_content: BTreeSet<_> = text_files
        .iter()
        .filter(|(p, t)| {
            p.extension().and_then(|e| e.to_str()) == Some("rs")
                && t.to_lowercase().contains("invoice")
        })
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(expected_content.len(), 2);
    assert_sets_eq(
        "ext_filter",
        resp.content_hits.iter().map(|h| h.path.clone()).collect(),
        expected_content,
    );

    // 6. Path filter
    let resp = engine.search("path:finance invoice", opts).unwrap();
    let expected_content: BTreeSet<_> = text_files
        .iter()
        .filter(|(p, t)| {
            p.to_string_lossy().to_lowercase().contains("finance")
                && t.to_lowercase().contains("invoice")
        })
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(expected_content.len(), 2);
    assert_sets_eq(
        "path_filter",
        resp.content_hits.iter().map(|h| h.path.clone()).collect(),
        expected_content,
    );

    // 7. Case-sensitive prefix
    let resp = engine.search("case:CaseToken", opts).unwrap();
    let expected_content: BTreeSet<_> = text_files
        .iter()
        .filter(|(_, t)| t.contains("CaseToken"))
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(expected_content.len(), 1);
    assert_sets_eq(
        "case_sensitive",
        resp.content_hits.iter().map(|h| h.path.clone()).collect(),
        expected_content,
    );

    // 8. Whole-word search
    let resp = engine.search("word:index", opts).unwrap();
    let expected_content: BTreeSet<_> = text_files
        .iter()
        .filter(|(_, t)| {
            t.split(|c: char| !c.is_alphanumeric() && c != '_')
                .any(|w| w.eq_ignore_ascii_case("index"))
        })
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(expected_content.len(), 1);
    assert_sets_eq(
        "whole_word",
        resp.content_hits.iter().map(|h| h.path.clone()).collect(),
        expected_content,
    );

    // 9. Regex search
    let resp = engine.search(r"regex:fn\s+process_[a-z_]+", opts).unwrap();
    assert_eq!(resp.content_hits.len(), 1);
    assert!(resp.content_hits[0].path.ends_with("engine.rs"));

    // 10. Unicode content & filename
    let resp = engine.search("café", opts).unwrap();
    let expected_names: BTreeSet<_> = all_paths
        .iter()
        .filter(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().to_lowercase().contains("café"))
                .unwrap_or(false)
        })
        .cloned()
        .collect();
    let expected_content: BTreeSet<_> = text_files
        .iter()
        .filter(|(_, t)| t.to_lowercase().contains("café"))
        .map(|(p, _)| p.clone())
        .collect();
    assert_eq!(expected_names.len(), 1);
    assert_eq!(expected_content.len(), 2);
    assert_sets_eq(
        "unicode_names",
        resp.name_hits.iter().map(|h| h.path.clone()).collect(),
        expected_names,
    );
    assert_sets_eq(
        "unicode_content",
        resp.content_hits.iter().map(|h| h.path.clone()).collect(),
        expected_content,
    );

    // 11. 2-char short query (bypasses trigrams cleanly)
    let resp = engine.search("ab", opts).unwrap();
    assert!(
        resp.content_hits
            .iter()
            .any(|h| h.path.ends_with("short.txt"))
    );

    // 12. Zero-hit query
    let resp = engine.search("definitely_not_present_99999", opts).unwrap();
    assert!(resp.name_hits.is_empty());
    assert!(resp.content_hits.is_empty());
    assert_eq!(resp.name_total, 0);
    assert_eq!(resp.content_total, 0);

    // 13. Name-only match with ext filter and no terms
    let resp = engine.search("ext:md", opts).unwrap();
    assert_eq!(resp.name_hits.len(), 2);
    assert!(resp.content_hits.is_empty());

    // 14. Path separator normalization (`\` matches `/`)
    let resp = engine.search(r"path:src\core invoice", opts).unwrap();
    assert_eq!(resp.content_hits.len(), 2);
}

#[test]
fn unicode_long_s_case_insensitive_is_sound() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("long_s.txt"), "value \u{017F}et here\n").unwrap();
    let mut engine = Engine::new();
    engine.index_folder(dir.path()).unwrap();
    let resp = engine.search("set", SearchOptions::default()).unwrap();
    assert_eq!(resp.content_hits.len(), 1);
    assert!(resp.content_hits[0].path.ends_with("long_s.txt"));
}

#[test]
fn max_text_bytes_records_too_large_skip_reason() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("big.txt"), "a".repeat(200)).unwrap();
    let mut engine = Engine::new().with_max_text_bytes(64);
    engine.index_folder(dir.path()).unwrap();
    let skipped = engine.status(true).skipped.unwrap();
    assert!(skipped.iter().any(|s| s.reason == SkipReason::TooLarge));
}
