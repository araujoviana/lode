//! End-to-end Milestone 8 integration tests for opt-in network folders,
//! disconnect/backoff/stale-search behavior, and portable mode confinement.

use std::fs;
use std::path::PathBuf;

use lode_core::SourceKind;
use lode_engine::{
    Engine, EngineConfig, MockNetworkProbe, NetworkFolderConfig, NetworkScanOutcome, OperatingMode,
    PORTABLE_MARKER_FILE, SearchOptions, detect_operating_mode, validate_portable_path,
};
use tempfile::tempdir;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("lode-extractors")
        .join("tests")
        .join("fixtures")
        .join("docs")
}

#[test]
fn portable_mode_confines_all_writes_and_reports_limitations() {
    let tmp = tempdir().unwrap();
    let portable_root = tmp.path().join("usb_lode");
    let outside_dir = tmp.path().join("outside");
    let corpus = tmp.path().join("corpus");
    fs::create_dir_all(&portable_root).unwrap();
    fs::create_dir_all(&outside_dir).unwrap();
    fs::create_dir_all(&corpus).unwrap();
    fs::write(portable_root.join(PORTABLE_MARKER_FILE), "").unwrap();
    fs::write(corpus.join("hello.txt"), "portable_needle_99\n").unwrap();

    let caps = detect_operating_mode(&portable_root, false, true);
    assert_eq!(caps.mode, OperatingMode::Portable);
    assert!(!caps.ntfs_mft_available);
    assert!(!caps.wsl_bridge_available);
    assert!(caps.fallback_scanner_active);
    assert!(!caps.limitations.is_empty());

    // Reject path traversal outside portable root
    assert!(
        validate_portable_path(&portable_root, &portable_root.join("..").join("outside")).is_err()
    );
    assert!(validate_portable_path(&portable_root, &outside_dir).is_err());

    // Engine rejects saving outside portable root
    let escaped = Engine::open_or_create(EngineConfig {
        index_dir: Some(outside_dir.clone()),
        mode: OperatingMode::Portable,
        portable_root: Some(portable_root.clone()),
        limitations: caps.limitations.clone(),
        ..EngineConfig::default()
    });
    assert!(escaped.is_err());

    // Reject symlink escaping portable root
    #[cfg(unix)]
    {
        let link = portable_root.join("data");
        std::os::unix::fs::symlink(&outside_dir, &link).unwrap();
        assert!(validate_portable_path(&portable_root, &link.join("indexes")).is_err());
        fs::remove_file(&link).unwrap();
    }

    // Valid portable run keeps all index data inside portable_root/data/indexes
    let mut engine = Engine::open_or_create(EngineConfig {
        index_dir: Some(caps.index_dir.clone()),
        mode: caps.mode,
        portable_root: caps.portable_root.clone(),
        limitations: caps.limitations.clone(),
        ..EngineConfig::default()
    })
    .unwrap();
    engine.index_folder(&corpus).unwrap();
    engine.save().unwrap();

    assert!(caps.index_dir.join("lode_commit.json").is_file());
    assert!(fs::read_dir(&outside_dir).unwrap().next().is_none());

    let status = engine.status(false);
    assert_eq!(status.mode, OperatingMode::Portable);
    assert!(!status.limitations.is_empty());
}

#[test]
fn network_folder_opt_in_offline_backoff_stale_search_and_persistence() {
    let tmp = tempdir().unwrap();
    let share = tmp.path().join("share");
    let idx = tmp.path().join("index");
    fs::create_dir_all(&share).unwrap();
    fs::write(
        share.join("minutes.txt"),
        "sync notes\nnetshare_needle_42 approved\n",
    )
    .unwrap();
    fs::copy(fixtures_dir().join("sample.pdf"), share.join("brief.pdf")).unwrap();

    let mut engine = Engine::open_or_create(EngineConfig {
        index_dir: Some(idx.clone()),
        ..EngineConfig::default()
    })
    .unwrap();

    // Off by default
    assert!(engine.network_folders().is_empty());

    // Opt in & initial online scan
    engine
        .add_network_folder(
            NetworkFolderConfig::new(share.clone()).with_interval_secs(60),
            1_000,
        )
        .unwrap();
    let probe = MockNetworkProbe::new([share.clone()]);
    let outcome = engine.rescan_network_folder(&share, &probe, 1_000).unwrap();
    match outcome {
        NetworkScanOutcome::Updated {
            content_indexed,
            last_updated_ms,
            ..
        } => {
            assert_eq!(content_indexed, 2);
            assert_eq!(last_updated_ms, 1_000);
        }
        other => panic!("expected Updated, got {other:?}"),
    }
    engine.save().unwrap();

    // Reopen and verify network folder state persisted
    let mut reopened = Engine::open_or_create(EngineConfig {
        index_dir: Some(idx),
        ..EngineConfig::default()
    })
    .unwrap();
    assert_eq!(reopened.network_folders().len(), 1);
    assert_eq!(reopened.network_folders()[0].last_updated_ms, Some(1_000));
    assert!(!reopened.network_folders()[0].is_offline);

    // Disconnect share and physically delete it to prove search never touches it
    probe.set_reachable(&share, false);
    fs::remove_dir_all(&share).unwrap();

    let offline = reopened
        .rescan_network_folder(&share, &probe, 2_000)
        .unwrap();
    assert!(matches!(
        offline,
        NetworkScanOutcome::Offline {
            last_updated_ms: Some(1_000),
            ..
        }
    ));

    // Backoff defers immediate retry (next_due_ms = 2_000 + 30_000 = 32_000)
    assert!(
        reopened
            .rescan_due_network_folders(&probe, 10_000)
            .unwrap()
            .is_empty()
    );

    // Both name and content queries still succeed and are marked stale
    let resp = reopened
        .search("netshare_needle_42 source:net", SearchOptions::default())
        .unwrap();
    assert_eq!(resp.content_total, 1);
    assert_eq!(resp.content_hits[0].source_kind, SourceKind::Network);
    assert!(resp.content_hits[0].is_stale);

    let pdf_resp = reopened
        .search("brief.pdf source:net", SearchOptions::default())
        .unwrap();
    assert_eq!(pdf_resp.name_total, 1);
    assert!(pdf_resp.name_hits[0].is_stale);

    // Recreate share and reconnect -> clears stale & updates last_updated_ms
    fs::create_dir_all(&share).unwrap();
    fs::write(share.join("minutes.txt"), "netshare_needle_42 revised\n").unwrap();
    probe.set_reachable(&share, true);

    let updated = reopened.rescan_due_network_folders(&probe, 32_000).unwrap();
    assert_eq!(updated.len(), 1);
    assert!(matches!(
        updated[0],
        NetworkScanOutcome::Updated {
            last_updated_ms: 32_000,
            ..
        }
    ));

    let live = reopened
        .search("netshare_needle_42 source:net", SearchOptions::default())
        .unwrap();
    assert_eq!(live.content_total, 1);
    assert!(!live.content_hits[0].is_stale);

    // Removing the network folder tombstones all of its docs
    assert!(reopened.remove_network_folder(&share).unwrap());
    let after_rm = reopened
        .search("netshare_needle_42 source:net", SearchOptions::default())
        .unwrap();
    assert_eq!(after_rm.content_total, 0);
}
