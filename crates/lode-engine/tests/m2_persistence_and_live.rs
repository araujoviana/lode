use std::fs;
use std::sync::Arc;
use std::time::Duration;

use lode_core::{ChangeStream, PowerMonitor, PowerStatus, SkipReason, SourceId, SourceKind};
use lode_engine::{Engine, EngineConfig, SearchOptions};
use lode_fallback::{ExcludeScope, ExclusionRules, NotifyWatcher};
use tempfile::tempdir;

struct FixedPower(PowerStatus);
impl PowerMonitor for FixedPower {
    fn status(&self) -> PowerStatus {
        self.0
    }
}

#[test]
fn save_reopen_and_crash_orphan_recovery() {
    let corpus = tempdir().unwrap();
    let idx_dir = tempdir().unwrap();
    fs::write(
        corpus.path().join("alpha.rs"),
        "fn find_needle_alpha() { /* rocket */ }\n",
    )
    .unwrap();
    fs::write(
        corpus.path().join("beta.md"),
        "notes about rocket launch plans\n",
    )
    .unwrap();

    let cfg = EngineConfig {
        index_dir: Some(idx_dir.path().to_path_buf()),
        ..EngineConfig::default()
    };
    let mut engine = Engine::open_or_create(cfg.clone()).unwrap();
    engine.index_folder(corpus.path()).unwrap();
    engine.save().unwrap();

    // Simulate a crash leaving an orphan temp file and an unreferenced segment dir.
    fs::write(idx_dir.path().join(".lode-tmp-crash"), b"half-written").unwrap();
    fs::create_dir_all(idx_dir.path().join("content/seg_999")).unwrap();
    fs::write(idx_dir.path().join("content/seg_999/lookup.bin"), b"junk").unwrap();

    let reopened = Engine::open_or_create(cfg).unwrap();
    let resp = reopened.search("rocket", SearchOptions::default()).unwrap();
    assert_eq!(resp.content_total, 2);
    assert_eq!(reopened.status(false).content_segments, 1);

    // Re-indexing same root reconciles instead of duplicating DocIds.
    let mut reopened = reopened;
    fs::remove_file(corpus.path().join("beta.md")).unwrap();
    reopened.index_folder(corpus.path()).unwrap();
    let resp = reopened.search("rocket", SearchOptions::default()).unwrap();
    assert_eq!(resp.content_total, 1);
    assert!(resp.content_hits[0].path.ends_with("alpha.rs"));
}

#[test]
fn live_notify_watcher_updates_name_and_content_indexes() {
    let corpus = tempdir().unwrap();
    let seed_file = corpus.path().join("initial.txt");
    fs::write(&seed_file, "initial_token_111\n").unwrap();

    let mut engine = Engine::new();
    engine.index_folder(corpus.path()).unwrap();

    let mut watcher = NotifyWatcher::new(
        &[corpus.path().to_path_buf()],
        SourceId(0),
        SourceKind::Folder,
        ExclusionRules::default_desktop(),
    )
    .unwrap();

    // Helper: drain watcher events until predicate holds or timeout expires.
    let wait_until =
        |engine: &mut Engine, watcher: &mut NotifyWatcher, pred: &dyn Fn(&Engine) -> bool| {
            let deadline = std::time::Instant::now() + Duration::from_secs(4);
            let mut batch = Vec::new();
            while std::time::Instant::now() < deadline {
                batch.clear();
                watcher
                    .next_batch(&mut batch, Duration::from_millis(150))
                    .unwrap();
                if !batch.is_empty() {
                    engine.apply_changes(&batch).unwrap();
                    if pred(engine) {
                        return true;
                    }
                }
            }
            pred(engine)
        };

    // 1. Create
    let live_file = corpus.path().join("live_created.txt");
    fs::write(&live_file, "fresh_live_payload_222\n").unwrap();
    assert!(
        wait_until(&mut engine, &mut watcher, &|e| {
            e.search("fresh_live_payload_222", SearchOptions::default())
                .unwrap()
                .content_total
                == 1
        }),
        "created file did not appear in live search"
    );

    // 2. Edit
    fs::write(&live_file, "edited_live_payload_333\n").unwrap();
    assert!(
        wait_until(&mut engine, &mut watcher, &|e| {
            let old = e
                .search("fresh_live_payload_222", SearchOptions::default())
                .unwrap()
                .content_total;
            let new = e
                .search("edited_live_payload_333", SearchOptions::default())
                .unwrap()
                .content_total;
            old == 0 && new == 1
        }),
        "edited file did not replace old content"
    );

    // 3. Rename
    let renamed_file = corpus.path().join("live_renamed.txt");
    fs::rename(&live_file, &renamed_file).unwrap();
    assert!(
        wait_until(&mut engine, &mut watcher, &|e| {
            let old_name = e
                .search("live_created.txt", SearchOptions::default())
                .unwrap()
                .name_total;
            let new_name = e
                .search("live_renamed.txt", SearchOptions::default())
                .unwrap()
                .name_total;
            old_name == 0 && new_name == 1
        }),
        "renamed file did not update name index"
    );

    // 4. Delete
    fs::remove_file(&renamed_file).unwrap();
    assert!(
        wait_until(&mut engine, &mut watcher, &|e| {
            e.search("live_renamed.txt", SearchOptions::default())
                .unwrap()
                .name_total
                == 0
                && e.search("edited_live_payload_333", SearchOptions::default())
                    .unwrap()
                    .content_total
                    == 0
        }),
        "deleted file remained in live search"
    );
}

#[test]
fn exclusions_separate_content_only_and_all_scopes() {
    let corpus = tempdir().unwrap();
    fs::create_dir_all(corpus.path().join("node_modules/pkg")).unwrap();
    fs::create_dir_all(corpus.path().join("secret_cache")).unwrap();
    fs::write(
        corpus.path().join("node_modules/pkg/dep.js"),
        "secret_dep_marker\n",
    )
    .unwrap();
    fs::write(
        corpus.path().join("secret_cache/hidden.txt"),
        "secret_hidden_marker\n",
    )
    .unwrap();
    fs::write(corpus.path().join("main.rs"), "normal_marker\n").unwrap();

    let mut rules = ExclusionRules::default_desktop();
    rules.add_rule("secret_cache", ExcludeScope::All).unwrap();

    let mut engine = Engine::new().with_exclusions(rules);
    engine.index_folder(corpus.path()).unwrap();

    // ContentOnly (`node_modules`) is name-searchable, NOT content-searchable.
    let nm = engine.search("dep.js", SearchOptions::default()).unwrap();
    assert_eq!(nm.name_total, 1);
    let nm_content = engine
        .search("secret_dep_marker", SearchOptions::default())
        .unwrap();
    assert_eq!(nm_content.content_total, 0);

    // All (`secret_cache`) is hidden from both name and content search.
    let hidden = engine
        .search("hidden.txt", SearchOptions::default())
        .unwrap();
    assert_eq!(hidden.name_total, 0);

    let skipped = engine.status(true).skipped.unwrap();
    assert!(
        skipped
            .iter()
            .any(|s| s.reason == SkipReason::ExcludedByRule && s.path.ends_with("secret_cache"))
    );
    assert!(
        skipped
            .iter()
            .any(|s| s.reason == SkipReason::ExcludedByRule && s.path.ends_with("dep.js"))
    );
}

#[test]
fn battery_and_yield_flag_pause_background_content_indexing() {
    let corpus = tempdir().unwrap();
    fs::write(corpus.path().join("doc.txt"), "battery_test_needle\n").unwrap();

    // Low battery pauses content extraction while keeping names indexed.
    let mut eng = Engine::new()
        .with_power_monitor(Arc::new(FixedPower(PowerStatus::Battery { percent: 15 })));
    let summary = eng.index_folder(corpus.path()).unwrap();
    assert!(summary.paused);
    assert_eq!(summary.files_indexed_content, 0);
    assert_eq!(
        eng.search("doc.txt", SearchOptions::default())
            .unwrap()
            .name_total,
        1
    );

    // Yield flag pauses content extraction too.
    let mut eng2 = Engine::new();
    let flag = eng2.yield_flag();
    flag.store(true, std::sync::atomic::Ordering::Release);
    let summary2 = eng2.index_folder(corpus.path()).unwrap();
    assert!(summary2.paused);
    assert_eq!(summary2.files_indexed_content, 0);
}

#[test]
fn purge_removes_only_known_index_artifacts() {
    let corpus = tempdir().unwrap();
    let idx_dir = tempdir().unwrap();
    fs::write(corpus.path().join("a.txt"), "hello world").unwrap();
    let unrelated = idx_dir.path().join("keep_me.txt");
    fs::write(&unrelated, "do not delete").unwrap();

    let cfg = EngineConfig {
        index_dir: Some(idx_dir.path().to_path_buf()),
        ..EngineConfig::default()
    };
    let mut engine = Engine::open_or_create(cfg).unwrap();
    engine.index_folder(corpus.path()).unwrap();
    engine.save().unwrap();
    drop(engine);

    assert!(idx_dir.path().join("lode_commit.json").exists());
    Engine::purge_index_dir(idx_dir.path()).unwrap();
    assert!(!idx_dir.path().join("lode_commit.json").exists());
    assert!(!idx_dir.path().join("name.idx").exists());
    assert!(!idx_dir.path().join("roots.json").exists());
    assert!(!idx_dir.path().join("content").exists());
    assert!(unrelated.exists(), "unrelated file must not be removed");

    // Refuses to purge an unrelated directory containing a user `content/` folder.
    let unrelated_dir = tempdir().unwrap();
    fs::create_dir_all(unrelated_dir.path().join("content")).unwrap();
    fs::write(unrelated_dir.path().join("content/blog.md"), "keep").unwrap();
    assert!(Engine::purge_index_dir(unrelated_dir.path()).is_err());
    assert!(unrelated_dir.path().join("content/blog.md").exists());
}

#[test]
fn directory_rename_preserves_descendant_content_hits() {
    let corpus = tempdir().unwrap();
    let old_dir = corpus.path().join("old_dir");
    fs::create_dir_all(&old_dir).unwrap();
    fs::write(old_dir.join("nested.txt"), "descendant_rename_needle\n").unwrap();

    let mut engine = Engine::new();
    engine.index_folder(corpus.path()).unwrap();
    assert_eq!(
        engine
            .search("descendant_rename_needle", SearchOptions::default())
            .unwrap()
            .content_total,
        1
    );

    let new_dir = corpus.path().join("new_dir");
    fs::rename(&old_dir, &new_dir).unwrap();
    let rec = lode_core::VolumeRecord {
        path: new_dir.clone(),
        parent_path: Some(corpus.path().to_path_buf()),
        name: "new_dir".into(),
        size: 0,
        mtime_ms: 0,
        is_dir: true,
        is_reparse: false,
        source_id: SourceId(0),
        source_kind: SourceKind::Folder,
    };
    engine
        .apply_changes(&[lode_core::ChangeEvent::Rename {
            old_path: old_dir,
            new_record: rec,
        }])
        .unwrap();

    let resp = engine
        .search("descendant_rename_needle", SearchOptions::default())
        .unwrap();
    assert_eq!(resp.content_total, 1);
    assert!(resp.content_hits[0].path.ends_with("new_dir/nested.txt"));
}

#[test]
fn reindex_while_paused_preserves_existing_content_and_failed_root_not_added() {
    let corpus = tempdir().unwrap();
    fs::write(corpus.path().join("keep.txt"), "preserve_on_battery\n").unwrap();

    let mut engine = Engine::new();
    engine.index_folder(corpus.path()).unwrap();
    assert_eq!(
        engine
            .search("preserve_on_battery", SearchOptions::default())
            .unwrap()
            .content_total,
        1
    );

    // Failed root does not pollute `roots`.
    let missing = corpus.path().join("does-not-exist");
    assert!(engine.index_folder(&missing).is_err());
    assert_eq!(engine.status(false).roots.len(), 1);

    // Re-indexing while paused preserves existing content hits.
    let mut paused_engine = engine.with_power_monitor(Arc::new(FixedPower(PowerStatus::Saver)));
    let summary = paused_engine.index_folder(corpus.path()).unwrap();
    assert!(summary.paused);
    assert_eq!(
        paused_engine
            .search("preserve_on_battery", SearchOptions::default())
            .unwrap()
            .content_total,
        1
    );
}
