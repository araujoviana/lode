use std::fs;

use lode_content_index::ContentIndex;
use lode_core::ParserLimits;
use lode_engine::{Engine, EngineConfig, SearchOptions};
use lode_extractors::{DocumentExtractor, PlainTextExtractor};
use lode_fallback::{ExcludeScope, ExclusionRules};
use lode_name_index::NameIndex;
use lode_query::{QueryOptions, build_query_plan, parse_query_at};
use tempfile::tempdir;

#[test]
fn multi_encoding_files_are_indexed_and_searchable() {
    let corpus = tempdir().unwrap();

    // UTF-16LE with BOM
    let mut utf16le = vec![0xFFu8, 0xFE];
    for cu in "utf16le_marker_alpha\n".encode_utf16() {
        utf16le.extend_from_slice(&cu.to_le_bytes());
    }
    fs::write(corpus.path().join("le.txt"), utf16le).unwrap();

    // UTF-16BE with BOM
    let mut utf16be = vec![0xFEu8, 0xFF];
    for cu in "utf16be_marker_beta\n".encode_utf16() {
        utf16be.extend_from_slice(&cu.to_be_bytes());
    }
    fs::write(corpus.path().join("be.txt"), utf16be).unwrap();

    // Windows-1252 (`€` = 0x80)
    let mut win1252 = b"price ".to_vec();
    win1252.push(0x80);
    win1252.extend_from_slice(b" win1252_marker_gamma\n");
    fs::write(corpus.path().join("w1252.txt"), win1252).unwrap();

    // Shift_JIS (`日本語` = 93 FA 96 7B 8C EA + ASCII marker)
    let mut sjis = vec![0x93u8, 0xFA, 0x96, 0x7B, 0x8C, 0xEA];
    sjis.extend_from_slice(b" sjis_marker_delta\n");
    fs::write(corpus.path().join("ja.txt"), sjis).unwrap();

    let mut engine = Engine::new();
    let summary = engine.index_folder(corpus.path()).unwrap();
    assert_eq!(summary.files_indexed_content, 4);

    for (needle, expected_file) in [
        ("utf16le_marker_alpha", "le.txt"),
        ("utf16be_marker_beta", "be.txt"),
        ("win1252_marker_gamma", "w1252.txt"),
        ("日本語", "ja.txt"),
        ("sjis_marker_delta", "ja.txt"),
    ] {
        let resp = engine.search(needle, SearchOptions::default()).unwrap();
        assert_eq!(resp.content_total, 1, "needle '{needle}' failed");
        assert!(resp.content_hits[0].path.ends_with(expected_file));
    }
}

#[test]
fn or_size_date_and_case_excluded_queries_work_end_to_end() {
    let corpus = tempdir().unwrap();
    fs::write(corpus.path().join("small.rs"), "alpha_only Draft\n").unwrap();
    fs::write(
        corpus.path().join("big.md"),
        format!("beta_only draft\n{}", "x".repeat(500)),
    )
    .unwrap();
    fs::write(corpus.path().join("third.txt"), "gamma_only\n").unwrap();

    let mut engine = Engine::new();
    engine.index_folder(corpus.path()).unwrap();

    // OR query
    let resp = engine
        .search("alpha_only OR beta_only", SearchOptions::default())
        .unwrap();
    assert_eq!(resp.content_total, 2);

    // size: filter narrows both name and content candidates
    let resp = engine
        .search("size:>200 beta_only", SearchOptions::default())
        .unwrap();
    assert_eq!(resp.content_total, 1);
    assert!(resp.content_hits[0].path.ends_with("big.md"));

    let resp = engine
        .search(
            "size:<100 alpha_only OR beta_only",
            SearchOptions::default(),
        )
        .unwrap();
    assert_eq!(resp.content_total, 1);
    assert!(resp.content_hits[0].path.ends_with("small.rs"));

    // date:today matches files written right now
    let resp = engine
        .search("date:today gamma_only", SearchOptions::default())
        .unwrap();
    assert_eq!(resp.content_total, 1);

    // --case propagates to excluded terms: `-Draft` excludes `small.rs` (Draft) but keeps `big.md` (draft)
    let resp = engine
        .search(
            "alpha_only OR beta_only -Draft",
            SearchOptions {
                case_sensitive: true,
                ..SearchOptions::default()
            },
        )
        .unwrap();
    assert_eq!(resp.content_total, 1);
    assert!(resp.content_hits[0].path.ends_with("big.md"));
}

#[test]
fn single_commit_manifest_persists_exclusions_and_compacts_segments() {
    let corpus = tempdir().unwrap();
    let idx_dir = tempdir().unwrap();
    fs::write(corpus.path().join("a.txt"), "token_a\n").unwrap();
    fs::create_dir_all(corpus.path().join("skip_me")).unwrap();
    fs::write(corpus.path().join("skip_me/secret.txt"), "token_a\n").unwrap();

    let mut rules = ExclusionRules::default_desktop();
    rules.add_rule("skip_me", ExcludeScope::All).unwrap();

    let cfg = EngineConfig {
        index_dir: Some(idx_dir.path().to_path_buf()),
        exclusions: rules,
        ..EngineConfig::default()
    };
    let mut engine = Engine::open_or_create(cfg).unwrap();
    engine.index_folder(corpus.path()).unwrap();
    engine.save().unwrap();
    drop(engine);
    assert!(idx_dir.path().join("lode_commit.json").exists());

    // Leave an orphan versioned snapshot behind.
    fs::write(idx_dir.path().join("name_999.idx"), b"orphan").unwrap();

    // Reopen WITHOUT passing `skip_me` — persisted exclusion must survive!
    let mut reopened = Engine::open_or_create(EngineConfig {
        index_dir: Some(idx_dir.path().to_path_buf()),
        ..EngineConfig::default()
    })
    .unwrap();
    assert_eq!(
        reopened
            .search("secret.txt", SearchOptions::default())
            .unwrap()
            .name_total,
        0
    );

    // Add a second file, save (new segment + new name_<gen>.idx), then compact.
    fs::write(corpus.path().join("b.txt"), "token_b\n").unwrap();
    reopened.index_folder(corpus.path()).unwrap();
    reopened.save().unwrap();
    assert!(!idx_dir.path().join("name_999.idx").exists());
    assert!(reopened.compact().unwrap());
    assert_eq!(reopened.status(false).content_segments, 1);
    assert_eq!(
        reopened
            .search("token_a OR token_b", SearchOptions::default())
            .unwrap()
            .content_total,
        2
    );

    // Purge cleans commit manifest & versioned snapshots cleanly.
    drop(reopened);
    Engine::purge_index_dir(idx_dir.path()).unwrap();
    assert!(!idx_dir.path().join("lode_commit.json").exists());
    assert!(!idx_dir.path().join("content").exists());
}

#[test]
fn fuzz_smoke_random_corrupt_inputs_never_panic() {
    let mut seed: u64 = 0xDEAD_BEEF_2026_1220;
    let mut next_byte = || {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (seed >> 33) as u8
    };

    let tmp = tempdir().unwrap();
    let snap_path = tmp.path().join("fuzz.idx");
    let seg_dir = tmp.path().join("seg");
    fs::create_dir_all(&seg_dir).unwrap();
    let extractor = PlainTextExtractor;
    let limits = ParserLimits {
        max_input_bytes: 64 * 1024,
        ..ParserLimits::default()
    };

    for i in 0..500usize {
        let len = i % 257;
        let data: Vec<u8> = (0..len).map(|_| next_byte()).collect();

        // 1. PlainTextExtractor
        let _ = extractor.extract(&data, &limits);

        // 2. Query parser + planner (valid UTF-8 inputs)
        if let Ok(s) = std::str::from_utf8(&data)
            && let Ok(parsed) = parse_query_at(s, QueryOptions::default(), 1_765_000_000_000)
        {
            let _ = build_query_plan(&parsed);
        }

        // 3. NameIndex snapshot loader
        fs::write(&snap_path, &data).unwrap();
        let _ = NameIndex::load_snapshot(&snap_path);

        // 4. ContentIndex manifest loader
        fs::write(seg_dir.join("manifest.json"), &data).unwrap();
        let _ = ContentIndex::open(&seg_dir);
    }
}
