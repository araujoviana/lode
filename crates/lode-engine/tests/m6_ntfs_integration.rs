use std::collections::HashSet;
use std::io::ErrorKind;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use lode_core::{AclChecker, AllowAllAclChecker, Checkpoint, LodeError, Result, SourceId};
use lode_engine::ntfs::{CatchUpOutcome, StreamNtfsSource};
use lode_engine::{Engine, EngineConfig, SearchOptions};
use lode_ipc::ntfs::{
    MAX_NTFS_REQUEST_BYTES, NtfsRequest, NtfsResponse, NtfsWireChange, NtfsWireRecord,
};
use lode_ntfs_svc::acl::SubtreeAclFilter;
use lode_ntfs_svc::mft::{
    NtfsBootSector, apply_usa_fixup, build_synthetic_ntfs_image, parse_mft_record,
    parse_ntfs_image, read_ntfs_image_file,
};
use lode_ntfs_svc::server::{BackendCatchUp, NtfsVolumeBackend, serve_connection};
use lode_ntfs_svc::usn::{UsnTracker, parse_usn_enum_buffer, parse_usn_journal_buffer};
use tempfile::tempdir;

#[derive(Clone, Default)]
struct DynamicDenyAcl {
    denied_prefixes: Arc<Mutex<Vec<String>>>,
}

impl DynamicDenyAcl {
    fn new(prefixes: &[&str]) -> Self {
        Self {
            denied_prefixes: Arc::new(Mutex::new(
                prefixes.iter().map(|s| s.to_ascii_lowercase()).collect(),
            )),
        }
    }

    fn deny(&self, prefix: &str) {
        self.denied_prefixes
            .lock()
            .expect("acl mutex")
            .push(prefix.to_ascii_lowercase());
    }

    fn allows(&self, path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        let denied = self.denied_prefixes.lock().expect("acl mutex");
        for prefix in denied.iter() {
            if lower == *prefix
                || lower
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('\\') || rest.starts_with('/'))
            {
                return false;
            }
        }
        true
    }
}

impl AclChecker for DynamicDenyAcl {
    fn can_list_dir(&self, path: &str) -> Result<bool> {
        Ok(self.allows(path))
    }

    fn can_read_file(&self, path: &str) -> Result<bool> {
        Ok(self.allows(path))
    }
}

#[derive(Clone)]
struct SyntheticImageBackend {
    image_path: PathBuf,
    journal_id: u64,
    next_usn: Arc<Mutex<i64>>,
    pending_events: Arc<Mutex<Vec<NtfsWireChange>>>,
    force_rescan_reason: Arc<Mutex<Option<String>>>,
    extra_snapshot_records: Arc<Mutex<Vec<NtfsWireRecord>>>,
}

impl SyntheticImageBackend {
    fn new(image_path: PathBuf) -> Self {
        Self {
            image_path,
            journal_id: 700,
            next_usn: Arc::new(Mutex::new(100)),
            pending_events: Arc::new(Mutex::new(Vec::new())),
            force_rescan_reason: Arc::new(Mutex::new(None)),
            extra_snapshot_records: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn push_events(&self, events: Vec<NtfsWireChange>, new_usn: i64) {
        *self.pending_events.lock().expect("events mutex") = events;
        *self.next_usn.lock().expect("usn mutex") = new_usn;
    }

    fn trigger_rescan(&self, reason: &str, new_journal_id_record: Option<NtfsWireRecord>) {
        *self.force_rescan_reason.lock().expect("rescan mutex") = Some(reason.to_string());
        if let Some(rec) = new_journal_id_record {
            self.extra_snapshot_records
                .lock()
                .expect("extra mutex")
                .push(rec);
        }
    }
}

impl NtfsVolumeBackend for SyntheticImageBackend {
    fn list_volumes(&self) -> Result<Vec<String>> {
        Ok(vec!["C".to_string()])
    }

    fn snapshot(
        &self,
        volume: char,
        sink: &mut dyn FnMut(NtfsWireRecord) -> Result<()>,
    ) -> Result<Checkpoint> {
        let records = read_ntfs_image_file(&self.image_path, volume, 16 * 1024 * 1024)?;
        for rec in records {
            sink(rec)?;
        }
        for rec in self.extra_snapshot_records.lock().expect("extra").iter() {
            sink(rec.clone())?;
        }
        let cursor = *self.next_usn.lock().expect("usn") as u64;
        Ok(Checkpoint {
            volume_id: format!("{volume}:\\"),
            journal_id: self.journal_id,
            cursor,
        })
    }

    fn changes_since(
        &self,
        volume: char,
        journal_id: u64,
        _next_usn: i64,
        sink: &mut dyn FnMut(NtfsWireChange) -> Result<()>,
    ) -> Result<BackendCatchUp> {
        if let Some(reason) = self.force_rescan_reason.lock().expect("rescan").take() {
            return Ok(BackendCatchUp::RescanRequired(reason));
        }
        if journal_id != self.journal_id {
            return Ok(BackendCatchUp::RescanRequired("journal id mismatch".into()));
        }
        let events = std::mem::take(&mut *self.pending_events.lock().expect("events"));
        for ev in events {
            sink(ev)?;
        }
        let cursor = *self.next_usn.lock().expect("usn") as u64;
        Ok(BackendCatchUp::Done(Checkpoint {
            volume_id: format!("{volume}:\\"),
            journal_id: self.journal_id,
            cursor,
        }))
    }
}

fn spawn_loopback_server<A: AclChecker + Clone + Send + 'static>(
    backend: SyntheticImageBackend,
    acl: A,
    max_conns: usize,
) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = thread::spawn(move || {
        for _ in 0..max_conns {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut filter = SubtreeAclFilter::new(acl.clone());
            let _ = serve_connection(&mut stream, &backend, &mut filter);
        }
    });
    (addr, handle)
}

fn write_synthetic_image(dir: &Path) -> PathBuf {
    let path = dir.join("synthetic.ntfs");
    std::fs::write(&path, build_synthetic_ntfs_image()).expect("write synthetic NTFS image");
    path
}

fn make_wire_record(frn: u128, path: &str, name: &str, is_dir: bool) -> NtfsWireRecord {
    NtfsWireRecord {
        frn,
        parent_frn: 6,
        path: path.into(),
        name: name.into(),
        size: if is_dir { 0 } else { 256 },
        mtime_ms: 1_760_000_001_000,
        is_dir,
        is_reparse: false,
        hardlink_count: 1,
    }
}

#[test]
fn snapshot_handles_hardlinks_unicode_long_paths_junction_and_deleted() {
    let tmp = tempdir().expect("tempdir");
    let img_path = write_synthetic_image(tmp.path());
    let backend = SyntheticImageBackend::new(img_path.clone());
    let (addr, server) = spawn_loopback_server(backend, AllowAllAclChecker, 1);

    let mut source = StreamNtfsSource::new('C', SourceId(0), move || {
        TcpStream::connect(addr).map_err(LodeError::Io)
    })
    .expect("create source");

    let mut engine = Engine::with_config(EngineConfig::default());
    let summary = engine
        .index_volume(Path::new(r"C:\"), &mut source, &AllowAllAclChecker)
        .expect("index volume");
    server.join().expect("server thread");

    assert!(!summary.used_fallback);
    assert!(summary.total_records >= 10);
    assert_eq!(engine.checkpoints().len(), 1);
    assert_eq!(engine.checkpoints()[0].journal_id, 700);
    assert_eq!(engine.checkpoints()[0].cursor, 100);

    // Hard links: FRN 10 must appear at both C:\Work\shared.docx and C:\shared_root.docx
    // while the DOS-only 8.3 alias SHARED~1.DOC is omitted.
    let shared = engine
        .search("shared", SearchOptions::default())
        .expect("search shared");
    let shared_paths: HashSet<String> = shared
        .name_hits
        .iter()
        .map(|h| h.path.to_string_lossy().into_owned())
        .collect();
    assert!(
        shared_paths.contains(r"C:\Work\shared.docx"),
        "{shared_paths:?}"
    );
    assert!(
        shared_paths.contains(r"C:\shared_root.docx"),
        "{shared_paths:?}"
    );
    assert!(
        !shared_paths.iter().any(|p| p.contains("SHARED~1")),
        "{shared_paths:?}"
    );

    // Unicode filename.
    let uni = engine
        .search("relatório_日本語", SearchOptions::default())
        .expect("search unicode");
    assert_eq!(uni.name_hits.len(), 1);
    assert_eq!(
        uni.name_hits[0].path.to_string_lossy(),
        r"C:\Work\relatório_日本語.txt"
    );

    // >260-char nested path.
    let deep = engine
        .search("deep_note.pdf", SearchOptions::default())
        .expect("search deep");
    assert_eq!(deep.name_hits.len(), 1);
    assert!(deep.name_hits[0].path.to_string_lossy().len() > 260);

    // Reparse junction flag preserved on parsed NTFS record and indexed by name.
    let parsed_records = read_ntfs_image_file(&img_path, 'C', 16 * 1024 * 1024).expect("read img");
    let junc_rec = parsed_records
        .iter()
        .find(|r| r.name == "Junction")
        .expect("junction record in NTFS image");
    assert!(junc_rec.is_reparse);
    let junc = engine
        .search("Junction", SearchOptions::default())
        .expect("search junction");
    assert_eq!(junc.name_hits.len(), 1);
    assert!(junc.name_hits[0].is_dir);

    // Deleted MFT record absent.
    let deleted = engine
        .search("deleted.tmp", SearchOptions::default())
        .expect("search deleted");
    assert!(deleted.name_hits.is_empty());
}

#[test]
fn incremental_usn_catch_up_and_journal_rescan() {
    let tmp = tempdir().expect("tempdir");
    let img_path = write_synthetic_image(tmp.path());
    let backend = SyntheticImageBackend::new(img_path.clone());
    let (addr, server) = spawn_loopback_server(backend.clone(), AllowAllAclChecker, 4);

    let mut source = StreamNtfsSource::new('C', SourceId(0), move || {
        TcpStream::connect(addr).map_err(LodeError::Io)
    })
    .expect("create source");
    let mut engine = Engine::with_config(EngineConfig::default());
    engine
        .index_volume(Path::new(r"C:\"), &mut source, &AllowAllAclChecker)
        .expect("initial snapshot");

    // Incremental create, rename, and delete.
    backend.push_events(
        vec![
            NtfsWireChange::Upsert(make_wire_record(
                100,
                r"C:\Work\alpha.rs",
                "alpha.rs",
                false,
            )),
            NtfsWireChange::Rename {
                old_path: r"C:\Work\alpha.rs".into(),
                new_record: make_wire_record(100, r"C:\Work\beta.rs", "beta.rs", false),
            },
            NtfsWireChange::Delete {
                path: r"C:\readme.txt".into(),
            },
        ],
        250,
    );

    match engine
        .catch_up_volume(Path::new(r"C:\"), &mut source, &AllowAllAclChecker)
        .expect("catch up")
    {
        CatchUpOutcome::UpToDate { checkpoint, .. } => {
            assert_eq!(checkpoint.cursor, 250);
        }
        other => panic!("expected UpToDate, got {other:?}"),
    }

    assert!(
        engine
            .search("alpha.rs", SearchOptions::default())
            .expect("search alpha")
            .name_hits
            .is_empty()
    );
    assert_eq!(
        engine
            .search("beta.rs", SearchOptions::default())
            .expect("search beta")
            .name_hits
            .len(),
        1
    );
    assert!(
        engine
            .search("readme.txt", SearchOptions::default())
            .expect("search readme")
            .name_hits
            .is_empty()
    );
    assert_eq!(engine.checkpoints()[0].cursor, 250);

    // Journal wrap / reset triggers full rescan.
    backend.trigger_rescan(
        "USN journal wrapped",
        Some(make_wire_record(
            200,
            r"C:\Work\after_rescan.txt",
            "after_rescan.txt",
            false,
        )),
    );
    match engine
        .catch_up_volume(Path::new(r"C:\"), &mut source, &AllowAllAclChecker)
        .expect("rescan catch up")
    {
        CatchUpOutcome::Rescanned { reason, summary } => {
            assert!(reason.contains("wrapped"));
            assert!(!summary.used_fallback);
        }
        other => panic!("expected Rescanned, got {other:?}"),
    }
    server.join().expect("server thread");

    assert_eq!(
        engine
            .search("after_rescan.txt", SearchOptions::default())
            .expect("search after_rescan")
            .name_hits
            .len(),
        1
    );
    // readme.txt reappears from the authoritative image snapshot.
    assert_eq!(
        engine
            .search("readme.txt", SearchOptions::default())
            .expect("search readme restored")
            .name_hits
            .len(),
        1
    );
}

#[test]
fn two_account_acl_filtering_and_security_change_revocation() {
    let tmp = tempdir().expect("tempdir");
    let img_path = write_synthetic_image(tmp.path());
    let backend = SyntheticImageBackend::new(img_path.clone());
    let std_user_acl = DynamicDenyAcl::new(&[r"C:\Secret"]);
    let (addr, server) = spawn_loopback_server(backend.clone(), std_user_acl.clone(), 2);

    let mut source = StreamNtfsSource::new('C', SourceId(0), move || {
        TcpStream::connect(addr).map_err(LodeError::Io)
    })
    .expect("create source");
    let mut engine = Engine::with_config(EngineConfig::default());

    engine
        .index_volume(Path::new(r"C:\"), &mut source, &std_user_acl)
        .expect("snapshot with std user ACL");

    // Denied subtree must return 0 results, while C:\Work stays visible.
    assert!(
        engine
            .search("passwords.txt", SearchOptions::default())
            .expect("search passwords")
            .name_hits
            .is_empty()
    );
    assert_eq!(
        engine
            .search("relatório_日本語", SearchOptions::default())
            .expect("search work unicode")
            .name_hits
            .len(),
        1
    );

    // Revoke access to C:\Work\relatório_日本語.txt and emit SecurityChanged.
    std_user_acl.deny(r"C:\Work\relatório_日本語.txt");
    backend.push_events(
        vec![NtfsWireChange::SecurityChanged {
            path: r"C:\Work\relatório_日本語.txt".into(),
        }],
        300,
    );
    engine
        .catch_up_volume(Path::new(r"C:\"), &mut source, &std_user_acl)
        .expect("catch up security change");
    server.join().expect("server thread");

    assert!(
        engine
            .search("relatório_日本語", SearchOptions::default())
            .expect("search revoked unicode")
            .name_hits
            .is_empty()
    );
}

#[test]
fn service_unavailable_falls_back_to_folder_scan() {
    let tmp = tempdir().expect("tempdir");
    let file_path = tmp.path().join("fallback_note.txt");
    std::fs::write(&file_path, "fallback search payload").expect("write fallback file");

    let mut source = StreamNtfsSource::new('C', SourceId(0), || -> Result<TcpStream> {
        Err(LodeError::Io(std::io::Error::new(
            ErrorKind::NotFound,
            "named pipe unavailable",
        )))
    })
    .expect("create source");

    let mut engine = Engine::with_config(EngineConfig::default());
    let summary = engine
        .index_volume_or_fallback(tmp.path(), &mut source, &AllowAllAclChecker)
        .expect("fallback index");

    assert!(summary.used_fallback);
    assert_eq!(summary.files_indexed_content, 1);
    let resp = engine
        .search("fallback search payload", SearchOptions::default())
        .expect("search fallback");
    assert_eq!(resp.name_hits.len(), 0);
    assert_eq!(resp.content_hits.len(), 1);
    assert_eq!(resp.content_hits[0].path, file_path);
}

#[test]
fn deterministic_m6_fuzz_smoke_never_panics() {
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next_byte = || -> u8 {
        state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
        (state >> 33) as u8
    };

    let mut samples: Vec<Vec<u8>> = vec![Vec::new(), vec![0; 4], vec![0xFF; 64]];
    let valid_img = build_synthetic_ntfs_image();
    samples.push(valid_img[..valid_img.len().min(600)].to_vec());
    for len in [1usize, 7, 8, 16, 48, 96, 512, 1024] {
        let mut buf = vec![0u8; len];
        for b in &mut buf {
            *b = next_byte();
        }
        samples.push(buf);
    }

    for sample in &samples {
        let _ = NtfsBootSector::parse(sample);
        let _ = parse_mft_record(sample, 5, 512);
        let _ = parse_ntfs_image(sample, 'C');
        let _ = parse_usn_enum_buffer(sample);
        let _ = parse_usn_journal_buffer(sample);
        let _ = NtfsRequest::decode(sample);
        let _ = NtfsResponse::decode(sample);
    }
}

#[test]
fn review_regressions_request_cap_acl_descendants_source_id_usa_and_frn0() {
    // 1. MAX_NTFS_REQUEST_BYTES rejects oversized request payloads.
    let huge = vec![b' '; MAX_NTFS_REQUEST_BYTES + 1];
    assert!(NtfsRequest::decode(&huge).is_err());

    // 2. apply_usa_fixup uses 512-byte stride even for 4Kn (4096-byte sector) disks.
    let mut rec = vec![0u8; 1024];
    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_offset = 48
    rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // seq + 2x512-byte strides
    rec[48..50].copy_from_slice(&[0x34, 0x12]);
    rec[50..52].copy_from_slice(&[0xAA, 0xBB]);
    rec[52..54].copy_from_slice(&[0xCC, 0xDD]);
    rec[510..512].copy_from_slice(&[0x34, 0x12]);
    rec[1022..1024].copy_from_slice(&[0x34, 0x12]);
    apply_usa_fixup(&mut rec, 4096).expect("4Kn 512-byte USA stride must succeed");
    assert_eq!(&rec[510..512], &[0xAA, 0xBB]);
    assert_eq!(&rec[1022..1024], &[0xCC, 0xDD]);

    // 3. UsnTracker never treats FRN 0 ($MFT) as root dir.
    let tracker = UsnTracker::new();
    assert!(tracker.resolve_path(r"C:\", 0, "mft_child.txt").is_none());

    // 4. Multi-root catch_up_volume rewrites SourceId and normalizes volume key (C: vs C:\).
    let tmp = tempdir().expect("tempdir");
    let d_dir = tmp.path().join("d_root");
    std::fs::create_dir_all(&d_dir).expect("create d_root");
    let img_path = write_synthetic_image(tmp.path());
    let backend = SyntheticImageBackend::new(img_path);
    let (addr, server) = spawn_loopback_server(backend.clone(), AllowAllAclChecker, 2);

    // Intentionally pass mismatched SourceId(99) to StreamNtfsSource.
    let mut source = StreamNtfsSource::new('C', SourceId(99), move || {
        TcpStream::connect(addr).map_err(LodeError::Io)
    })
    .expect("create source");
    let mut engine = Engine::with_config(EngineConfig::default());
    engine.index_folder(&d_dir).expect("index first root");
    engine
        .index_volume(Path::new(r"C:\"), &mut source, &AllowAllAclChecker)
        .expect("index C volume");

    backend.push_events(
        vec![NtfsWireChange::Upsert(make_wire_record(
            300,
            r"C:\Work\SubDir\child_case.txt",
            "child_case.txt",
            false,
        ))],
        150,
    );
    engine
        .catch_up_volume(Path::new("C:"), &mut source, &AllowAllAclChecker)
        .expect("catch up with C: label");
    server.join().expect("server thread");

    assert_eq!(
        engine
            .search("child_case.txt", SearchOptions::default())
            .expect("search child_case")
            .name_hits
            .len(),
        1
    );

    // 5. SecurityChanged on an unindexed parent dir with different case removes descendants.
    let acl = DynamicDenyAcl::new(&[r"C:\Work\SubDir"]);
    engine
        .apply_changes_with_acl(
            &[lode_core::ChangeEvent::SecurityChanged {
                path: PathBuf::from(r"c:\work\subdir"),
            }],
            &acl,
        )
        .expect("apply case-differing SecurityChanged");
    assert!(
        engine
            .search("child_case.txt", SearchOptions::default())
            .expect("search child_case revoked")
            .name_hits
            .is_empty()
    );
}
