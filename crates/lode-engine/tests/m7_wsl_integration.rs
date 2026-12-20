//! End-to-end Milestone 7 integration test between `lode-wsl-helper::client`
//! and `lode-engine::wsl::WslBridgeServer` over real loopback TCP.

#[cfg(unix)]
use std::collections::HashSet;
#[cfg(unix)]
use std::path::PathBuf;
use std::thread;

#[cfg(unix)]
use lode_core::SourceKind;
use lode_engine::wsl::WslTcpListener;
use lode_engine::{Engine, WslBridgeConfig, WslBridgeServer};
#[cfg(unix)]
use lode_engine::{EngineConfig, MockWslProbe, SearchOptions};
#[cfg(unix)]
use lode_fallback::ExclusionRules;
use lode_ipc::PROTOCOL_VERSION;
use lode_ipc::wsl::{
    MAX_WSL_HANDSHAKE_BYTES, MSG_WSL_AUTH_RESULT, MSG_WSL_HELLO, WslAuthResult, WslHello,
    WslWatchMode,
};
#[cfg(unix)]
use lode_ipc::wsl::{WslWireChange, WslWireRecord};
use lode_ipc::{read_frame, write_frame};
use lode_wsl_helper::client::connect_tcp;
#[cfg(unix)]
use lode_wsl_helper::client::{SessionConfig, run_session};
#[cfg(unix)]
use lode_wsl_helper::watcher::WatchPreference;

const VALID_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";
const WRONG_TOKEN: &str = "fedcba9876543210fedcba9876543210fedcba9876543210";

#[cfg(unix)]
fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("lode-extractors")
        .join("tests")
        .join("fixtures")
        .join("docs")
}

#[test]
fn wsl_bridge_rejects_unauthenticated_and_wrong_token_clients() {
    let listener = WslTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();

    let mut cfg = WslBridgeConfig::new();
    cfg.register_distro("Ubuntu", VALID_TOKEN).unwrap();
    let server = WslBridgeServer::new(cfg);

    let srv_thread = thread::spawn(move || {
        let mut engine = Engine::new();
        for _ in 0..2 {
            let (mut sock, _) = listener.accept().unwrap();
            assert!(server.serve_session(&mut sock, &mut engine).is_err());
        }
        engine
    });

    // 1. Wrong token for registered distro
    {
        let mut s = connect_tcp("127.0.0.1", addr.port()).unwrap();
        let hello = WslHello {
            distro: "Ubuntu".into(),
            token: WRONG_TOKEN.into(),
            helper_version: "0.1.0".into(),
            protocol_version: PROTOCOL_VERSION,
            cursor_seq: 0,
            watch_mode: WslWatchMode::WalkOnly,
        };
        write_frame(&mut s, MSG_WSL_HELLO, &hello.encode().unwrap()).unwrap();
        let (kind, payload) = read_frame(&mut s, MAX_WSL_HANDSHAKE_BYTES)
            .unwrap()
            .expect("auth result frame");
        assert_eq!(kind, MSG_WSL_AUTH_RESULT);
        let auth = WslAuthResult::decode(&payload).unwrap();
        assert!(!auth.accepted);
        assert_eq!(auth.reason.as_deref(), Some("unauthorized"));
    }

    // 2. Unknown distro with valid token
    {
        let mut s = connect_tcp("127.0.0.1", addr.port()).unwrap();
        let hello = WslHello {
            distro: "Debian".into(),
            token: VALID_TOKEN.into(),
            helper_version: "0.1.0".into(),
            protocol_version: PROTOCOL_VERSION,
            cursor_seq: 0,
            watch_mode: WslWatchMode::WalkOnly,
        };
        write_frame(&mut s, MSG_WSL_HELLO, &hello.encode().unwrap()).unwrap();
        let (kind, payload) = read_frame(&mut s, MAX_WSL_HANDSHAKE_BYTES)
            .unwrap()
            .expect("auth result frame");
        assert_eq!(kind, MSG_WSL_AUTH_RESULT);
        let auth = WslAuthResult::decode(&payload).unwrap();
        assert!(!auth.accepted);
        assert_eq!(auth.reason.as_deref(), Some("unauthorized"));
    }

    let engine = srv_thread.join().unwrap();
    assert_eq!(engine.status(false).name_records, 0);
}

#[cfg(unix)]
#[test]
fn wsl_helper_to_engine_end_to_end_text_pdf_changes_and_stale_lifecycle() {
    let tmp = tempfile::tempdir().unwrap();
    let wsl_root = tmp.path().join("wsl_fs");
    let index_dir = tmp.path().join("index");
    std::fs::create_dir_all(&wsl_root).unwrap();

    // Plain-text file and real PDF fixture inside simulated native Linux FS
    std::fs::write(
        wsl_root.join("notes.txt"),
        "alpha line\nquarterly wslneedle milestone\n",
    )
    .unwrap();
    std::fs::copy(fixtures_dir().join("sample.pdf"), wsl_root.join("spec.pdf")).unwrap();

    let listener = WslTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = listener.local_addr().unwrap();

    let mut cfg = WslBridgeConfig::new();
    cfg.mark_stale_on_disconnect = false;
    cfg.register_distro("Ubuntu", VALID_TOKEN).unwrap();
    let server = WslBridgeServer::new(cfg);

    let srv_thread = thread::spawn(move || {
        let mut engine = Engine::open_or_create(EngineConfig {
            index_dir: Some(index_dir),
            ..EngineConfig::default()
        })
        .unwrap();
        let (mut sock, _) = listener.accept().unwrap();
        let summary = server.serve_session(&mut sock, &mut engine).unwrap();
        (engine, summary)
    });

    let mut client_stream = connect_tcp("127.0.0.1", addr.port()).unwrap();
    let cursor_path = tmp.path().join("cursor.json");
    let report = run_session(
        &mut client_stream,
        &SessionConfig {
            distro: "Ubuntu".into(),
            token: VALID_TOKEN.into(),
            roots: vec![wsl_root.clone()],
            exclusions: ExclusionRules::default(),
            cursor_path: Some(cursor_path.clone()),
            watch_pref: WatchPreference::WalkOnly,
            max_text_bytes: 1024 * 1024,
            max_doc_bytes: 16 * 1024 * 1024,
            single_shot: true,
        },
    )
    .unwrap();
    drop(client_stream);

    assert!(report.records_sent >= 3);
    assert_eq!(report.text_files_sent, 1);
    assert_eq!(report.raw_docs_sent, 1);
    assert!(cursor_path.is_file());

    let (mut engine, summary) = srv_thread.join().unwrap();
    assert_eq!(summary.distro, "Ubuntu");
    assert_eq!(summary.text_docs_indexed, 1);
    assert_eq!(summary.raw_docs_indexed, 1);
    assert_eq!(summary.raw_docs_skipped, 0);

    // Search text content via source:wsl
    let resp = engine
        .search("wslneedle source:wsl", SearchOptions::default())
        .unwrap();
    assert_eq!(resp.content_total, 1);
    assert_eq!(resp.content_hits[0].source_kind, SourceKind::Wsl);
    assert!(!resp.content_hits[0].is_stale);

    // Search raw PDF forwarded to engine sandbox
    let pdf_resp = engine
        .search("spec.pdf source:wsl", SearchOptions::default())
        .unwrap();
    assert_eq!(pdf_resp.name_total, 1);
    assert_eq!(pdf_resp.name_hits[0].source_kind, SourceKind::Wsl);

    // Verify change batch (upsert + rename + delete)
    let linux_notes = format!("{}/notes.txt", wsl_root.to_string_lossy());
    let linux_renamed = format!("{}/notes_renamed.txt", wsl_root.to_string_lossy());
    let linux_new = format!("{}/added.md", wsl_root.to_string_lossy());
    let changes = vec![
        WslWireChange::Rename {
            old_linux_path: linux_notes,
            new_record: WslWireRecord {
                linux_path: linux_renamed.clone(),
                name: "notes_renamed.txt".into(),
                size: 40,
                mtime_ms: 1_760_000_001_000,
                is_dir: false,
                is_symlink: false,
                inode: 100,
                dev: 1,
            },
        },
        WslWireChange::Upsert(WslWireRecord {
            linux_path: linux_new.clone(),
            name: "added.md".into(),
            size: 12,
            mtime_ms: 1_760_000_001_000,
            is_dir: false,
            is_symlink: false,
            inode: 101,
            dev: 1,
        }),
    ];
    let applied = engine
        .ingest_wsl_changes("Ubuntu", &changes, report.cursor_seq + 1)
        .unwrap();
    assert_eq!(applied.renamed, 1);
    assert_eq!(applied.upserted, 1);

    let after_rename = engine
        .search("wslneedle source:wsl", SearchOptions::default())
        .unwrap();
    assert_eq!(after_rename.content_total, 1);
    assert!(
        after_rename.content_hits[0]
            .name
            .contains("notes_renamed.txt")
    );

    // Stop the distro via passive probe -> results stay searchable but marked stale
    let marked = engine
        .reconcile_wsl_running(&MockWslProbe::new(HashSet::new()))
        .unwrap();
    assert_eq!(marked, vec!["Ubuntu".to_string()]);

    let stale_resp = engine
        .search("wslneedle source:wsl", SearchOptions::default())
        .unwrap();
    assert_eq!(stale_resp.content_total, 1);
    assert!(stale_resp.content_hits[0].is_stale);

    // Delete via change batch clears stale flag on active distro catch-up
    engine
        .ingest_wsl_changes(
            "Ubuntu",
            &[WslWireChange::Delete {
                linux_path: linux_new,
            }],
            report.cursor_seq + 2,
        )
        .unwrap();
    let gone = engine
        .search("added.md source:wsl", SearchOptions::default())
        .unwrap();
    assert_eq!(gone.name_total, 0);

    let catch_up = engine
        .search("wslneedle source:wsl", SearchOptions::default())
        .unwrap();
    assert_eq!(catch_up.content_total, 1);
    assert!(!catch_up.content_hits[0].is_stale);
}
