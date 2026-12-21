//! Client adapter for the privileged `lode-ntfs-svc` named-pipe service.

use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use lode_core::{
    CatchUpResult, ChangeEvent, Checkpoint, LodeError, Result, SourceId, SourceKind, VolumeRecord,
    VolumeSource,
};
#[cfg(windows)]
use lode_ipc::ntfs::NTFS_PIPE_NAME;
use lode_ipc::ntfs::{
    MSG_NTFS_REQUEST, MSG_NTFS_RESPONSE, NtfsRequest, NtfsResponse, NtfsWireChange, NtfsWireRecord,
    validate_volume_letter,
};
use lode_ipc::{MAX_FRAME_BYTES, read_frame, write_frame};
use serde::Serialize;

use crate::ApplySummary;

/// Summary returned after indexing an NTFS volume (or falling back to folder walk).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolumeIndexSummary {
    pub volume: PathBuf,
    pub total_records: usize,
    pub files_indexed_content: usize,
    pub files_skipped: usize,
    pub acl_denied: usize,
    pub used_fallback: bool,
    pub paused: bool,
    pub checkpoint: Option<Checkpoint>,
    pub elapsed_ms: u64,
}

/// Outcome of attempting incremental catch-up on an indexed volume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum CatchUpOutcome {
    UpToDate {
        checkpoint: Checkpoint,
        summary: ApplySummary,
    },
    Rescanned {
        reason: String,
        summary: VolumeIndexSummary,
    },
}

/// Returns `true` when an error indicates the privileged NTFS service is unavailable
/// (so callers may transparently fall back to normal folder scanning).
pub fn is_service_unavailable_error(err: &LodeError) -> bool {
    matches!(
        err,
        LodeError::Io(e)
            if matches!(
                e.kind(),
                ErrorKind::NotFound
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::BrokenPipe
                    | ErrorKind::TimedOut
                    | ErrorKind::UnexpectedEof
            )
    )
}

/// Generic framed-stream client implementing [`VolumeSource`] against `lode-ntfs-svc`.
pub struct StreamNtfsSource<F, S> {
    volume: String,
    source_id: SourceId,
    connect: F,
    _marker: std::marker::PhantomData<fn() -> S>,
}

impl<F, S> StreamNtfsSource<F, S>
where
    F: FnMut() -> Result<S> + Send,
    S: Read + Write,
{
    pub fn new(volume: char, source_id: SourceId, connect: F) -> Result<Self> {
        let mut buf = [0u8; 4];
        let letter = validate_volume_letter(volume.encode_utf8(&mut buf))?;
        Ok(Self {
            volume: letter.to_string(),
            source_id,
            connect,
            _marker: std::marker::PhantomData,
        })
    }

    pub fn volume(&self) -> &str {
        &self.volume
    }
}

fn send_request<S: Write>(stream: &mut S, req: &NtfsRequest) -> Result<()> {
    let payload = req.encode()?;
    write_frame(stream, MSG_NTFS_REQUEST, &payload)
}

fn read_response<S: Read>(stream: &mut S) -> Result<Option<NtfsResponse>> {
    let Some((kind, payload)) = read_frame(stream, MAX_FRAME_BYTES)? else {
        return Ok(None);
    };
    if kind != MSG_NTFS_RESPONSE {
        return Err(LodeError::Other(format!(
            "unexpected NTFS frame kind {kind} (expected {MSG_NTFS_RESPONSE})"
        )));
    }
    NtfsResponse::decode(&payload).map(Some)
}

fn wire_to_record(source_id: SourceId, r: NtfsWireRecord) -> VolumeRecord {
    let parent_path = Path::new(&r.path).parent().map(Path::to_path_buf);
    VolumeRecord {
        path: PathBuf::from(r.path),
        parent_path,
        name: r.name,
        size: r.size,
        mtime_ms: r.mtime_ms,
        is_dir: r.is_dir,
        is_reparse: r.is_reparse,
        source_id,
        source_kind: SourceKind::Ntfs,
    }
}

fn wire_to_change(source_id: SourceId, ch: NtfsWireChange) -> ChangeEvent {
    match ch {
        NtfsWireChange::Upsert(r) => ChangeEvent::Upsert(wire_to_record(source_id, r)),
        NtfsWireChange::Rename {
            old_path,
            new_record,
        } => ChangeEvent::Rename {
            old_path: PathBuf::from(old_path),
            new_record: wire_to_record(source_id, new_record),
        },
        NtfsWireChange::Delete { path } => ChangeEvent::Delete {
            path: PathBuf::from(path),
        },
        NtfsWireChange::SecurityChanged { path } => ChangeEvent::SecurityChanged {
            path: PathBuf::from(path),
        },
    }
}

impl<F, S> StreamNtfsSource<F, S>
where
    F: FnMut() -> Result<S> + Send,
    S: Read + Write,
{
    pub fn ping(&mut self) -> Result<u16> {
        let mut stream = (self.connect)()?;
        send_request(&mut stream, &NtfsRequest::Ping)?;
        match read_response(&mut stream)? {
            Some(NtfsResponse::Pong { protocol_version }) => Ok(protocol_version),
            Some(NtfsResponse::Error { code, message }) => Err(LodeError::Other(format!(
                "NTFS service error {code}: {message}"
            ))),
            Some(other) => Err(LodeError::Other(format!(
                "unexpected NTFS response to ping: {other:?}"
            ))),
            None => Err(LodeError::Io(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "NTFS service closed stream before Pong",
            ))),
        }
    }

    pub fn list_volumes(&mut self) -> Result<Vec<String>> {
        let mut stream = (self.connect)()?;
        send_request(&mut stream, &NtfsRequest::ListVolumes)?;
        match read_response(&mut stream)? {
            Some(NtfsResponse::Volumes { volumes }) => Ok(volumes),
            Some(NtfsResponse::Error { code, message }) => Err(LodeError::Other(format!(
                "NTFS service error {code}: {message}"
            ))),
            Some(other) => Err(LodeError::Other(format!(
                "unexpected NTFS response to list_volumes: {other:?}"
            ))),
            None => Err(LodeError::Io(std::io::Error::new(
                ErrorKind::UnexpectedEof,
                "NTFS service closed stream before Volumes",
            ))),
        }
    }
}

impl<F, S> VolumeSource for StreamNtfsSource<F, S>
where
    F: FnMut() -> Result<S> + Send,
    S: Read + Write,
{
    fn snapshot(&mut self, sink: &mut dyn FnMut(VolumeRecord) -> Result<()>) -> Result<Checkpoint> {
        let mut stream = (self.connect)()?;
        send_request(
            &mut stream,
            &NtfsRequest::Snapshot {
                volume: self.volume.clone(),
            },
        )?;
        loop {
            let Some(resp) = read_response(&mut stream)? else {
                return Err(LodeError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "NTFS service closed stream before SnapshotDone",
                )));
            };
            match resp {
                NtfsResponse::RecordBatch { records } => {
                    for rec in records {
                        sink(wire_to_record(self.source_id, rec))?;
                    }
                }
                NtfsResponse::SnapshotDone { checkpoint } => return Ok(checkpoint),
                NtfsResponse::Error { code, message } => {
                    return Err(LodeError::Other(format!(
                        "NTFS service error {code}: {message}"
                    )));
                }
                other => {
                    return Err(LodeError::Other(format!(
                        "unexpected NTFS response during snapshot: {other:?}"
                    )));
                }
            }
        }
    }

    fn changes_since(
        &mut self,
        checkpoint: &Checkpoint,
        sink: &mut dyn FnMut(ChangeEvent) -> Result<()>,
    ) -> Result<CatchUpResult> {
        let Ok(next_usn) = i64::try_from(checkpoint.cursor) else {
            return Ok(CatchUpResult::RescanRequired {
                reason: format!("checkpoint cursor {} exceeds i64::MAX", checkpoint.cursor),
            });
        };
        let mut stream = (self.connect)()?;
        send_request(
            &mut stream,
            &NtfsRequest::ChangesSince {
                volume: self.volume.clone(),
                journal_id: checkpoint.journal_id,
                next_usn,
            },
        )?;
        loop {
            let Some(resp) = read_response(&mut stream)? else {
                return Err(LodeError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "NTFS service closed stream before CatchUpDone",
                )));
            };
            match resp {
                NtfsResponse::ChangeBatch { events } => {
                    for ev in events {
                        sink(wire_to_change(self.source_id, ev))?;
                    }
                }
                NtfsResponse::CatchUpDone { checkpoint } => {
                    return Ok(CatchUpResult::UpToDate(checkpoint));
                }
                NtfsResponse::RescanRequired { reason } => {
                    return Ok(CatchUpResult::RescanRequired { reason });
                }
                NtfsResponse::Error { code, message } => {
                    return Err(LodeError::Other(format!(
                        "NTFS service error {code}: {message}"
                    )));
                }
                other => {
                    return Err(LodeError::Other(format!(
                        "unexpected NTFS response during changes_since: {other:?}"
                    )));
                }
            }
        }
    }
}

/// Opens a [`StreamNtfsSource`] backed by the Windows named pipe `\\.\pipe\lode-ntfs-v1`.
#[cfg(windows)]
pub fn connect_ntfs_pipe(
    volume: char,
    source_id: SourceId,
) -> Result<StreamNtfsSource<impl FnMut() -> Result<std::fs::File> + Send, std::fs::File>> {
    StreamNtfsSource::new(volume, source_id, || {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(NTFS_PIPE_NAME)
            .map_err(LodeError::Io)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::{TcpListener, TcpStream};
    use std::thread;

    use lode_core::{AclChecker, AllowAllAclChecker};
    use lode_ipc::PROTOCOL_VERSION;

    use crate::{Engine, EngineConfig, SearchOptions};

    fn sample_wire_record(path: &str, name: &str, is_dir: bool) -> NtfsWireRecord {
        NtfsWireRecord {
            frn: 42,
            parent_frn: 5,
            path: path.into(),
            name: name.into(),
            size: if is_dir { 0 } else { 128 },
            mtime_ms: 1_760_000_000_000,
            is_dir,
            is_reparse: false,
            hardlink_count: 1,
        }
    }

    fn spawn_mock_server<H>(handler: H) -> (std::net::SocketAddr, thread::JoinHandle<()>)
    where
        H: FnOnce(NtfsRequest, &mut TcpStream) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let handle = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let Some((kind, payload)) = read_frame(&mut sock, MAX_FRAME_BYTES).expect("read req")
            else {
                return;
            };
            assert_eq!(kind, MSG_NTFS_REQUEST);
            let req = NtfsRequest::decode(&payload).expect("decode req");
            handler(req, &mut sock);
        });
        (addr, handle)
    }

    fn send_resp(sock: &mut TcpStream, resp: &NtfsResponse) {
        let payload = resp.encode().expect("encode resp");
        write_frame(sock, MSG_NTFS_RESPONSE, &payload).expect("write resp");
    }

    #[test]
    fn ping_and_list_volumes_roundtrip() {
        let (addr, h) = spawn_mock_server(|req, sock| {
            assert_eq!(req, NtfsRequest::Ping);
            send_resp(
                sock,
                &NtfsResponse::Pong {
                    protocol_version: PROTOCOL_VERSION,
                },
            );
        });
        let mut client = StreamNtfsSource::new('c', SourceId(0), move || {
            TcpStream::connect(addr).map_err(LodeError::Io)
        })
        .unwrap();
        assert_eq!(client.volume(), "C");
        assert_eq!(client.ping().unwrap(), PROTOCOL_VERSION);
        h.join().unwrap();

        let (addr, h) = spawn_mock_server(|req, sock| {
            assert_eq!(req, NtfsRequest::ListVolumes);
            send_resp(
                sock,
                &NtfsResponse::Volumes {
                    volumes: vec!["C".into(), "D".into()],
                },
            );
        });
        let mut client = StreamNtfsSource::new('D', SourceId(1), move || {
            TcpStream::connect(addr).map_err(LodeError::Io)
        })
        .unwrap();
        assert_eq!(client.list_volumes().unwrap(), vec!["C", "D"]);
        h.join().unwrap();
    }

    #[test]
    fn snapshot_streams_batches_and_returns_checkpoint() {
        let expected_cp = Checkpoint {
            volume_id: "C".into(),
            journal_id: 9,
            cursor: 512,
        };
        let cp_clone = expected_cp.clone();
        let (addr, h) = spawn_mock_server(move |req, sock| {
            assert_eq!(req, NtfsRequest::Snapshot { volume: "C".into() });
            send_resp(
                sock,
                &NtfsResponse::RecordBatch {
                    records: vec![sample_wire_record(r"C:\Work\a.txt", "a.txt", false)],
                },
            );
            send_resp(
                sock,
                &NtfsResponse::RecordBatch {
                    records: vec![sample_wire_record(r"C:\Work\b.rs", "b.rs", false)],
                },
            );
            send_resp(
                sock,
                &NtfsResponse::SnapshotDone {
                    checkpoint: cp_clone,
                },
            );
        });

        let mut client = StreamNtfsSource::new('c', SourceId(3), move || {
            TcpStream::connect(addr).map_err(LodeError::Io)
        })
        .unwrap();
        let mut collected = Vec::new();
        let cp = client
            .snapshot(&mut |rec| {
                collected.push(rec);
                Ok(())
            })
            .unwrap();
        assert_eq!(cp, expected_cp);
        assert_eq!(collected.len(), 2);
        assert_eq!(collected[0].source_id, SourceId(3));
        assert_eq!(collected[0].source_kind, SourceKind::Ntfs);
        assert_eq!(collected[0].name, "a.txt");
        assert_eq!(collected[1].name, "b.rs");
        h.join().unwrap();
    }

    #[test]
    fn changes_since_up_to_date_and_rescan_required() {
        let cp_in = Checkpoint {
            volume_id: "C".into(),
            journal_id: 7,
            cursor: 100,
        };
        let cp_out = Checkpoint {
            volume_id: "C".into(),
            journal_id: 7,
            cursor: 150,
        };
        let cp_out_clone = cp_out.clone();
        let (addr, h) = spawn_mock_server(move |req, sock| {
            assert_eq!(
                req,
                NtfsRequest::ChangesSince {
                    volume: "C".into(),
                    journal_id: 7,
                    next_usn: 100,
                }
            );
            send_resp(
                sock,
                &NtfsResponse::ChangeBatch {
                    events: vec![
                        NtfsWireChange::Upsert(sample_wire_record(r"C:\new.txt", "new.txt", false)),
                        NtfsWireChange::Delete {
                            path: r"C:\old.txt".into(),
                        },
                        NtfsWireChange::SecurityChanged {
                            path: r"C:\secret.txt".into(),
                        },
                    ],
                },
            );
            send_resp(
                sock,
                &NtfsResponse::CatchUpDone {
                    checkpoint: cp_out_clone,
                },
            );
        });
        let mut client = StreamNtfsSource::new('C', SourceId(0), move || {
            TcpStream::connect(addr).map_err(LodeError::Io)
        })
        .unwrap();
        let mut events = Vec::new();
        let res = client
            .changes_since(&cp_in, &mut |ev| {
                events.push(ev);
                Ok(())
            })
            .unwrap();
        assert_eq!(res, CatchUpResult::UpToDate(cp_out));
        assert_eq!(events.len(), 3);
        h.join().unwrap();

        let (addr, h) = spawn_mock_server(move |_, sock| {
            send_resp(
                sock,
                &NtfsResponse::RescanRequired {
                    reason: "journal wrapped".into(),
                },
            );
        });
        let mut client = StreamNtfsSource::new('C', SourceId(0), move || {
            TcpStream::connect(addr).map_err(LodeError::Io)
        })
        .unwrap();
        let res = client.changes_since(&cp_in, &mut |_| Ok(())).unwrap();
        assert_eq!(
            res,
            CatchUpResult::RescanRequired {
                reason: "journal wrapped".into()
            }
        );
        h.join().unwrap();
    }

    #[test]
    fn snapshot_premature_eof_and_service_error_fail() {
        let (addr, h) = spawn_mock_server(|_, sock| {
            send_resp(
                sock,
                &NtfsResponse::RecordBatch {
                    records: vec![sample_wire_record(r"C:\a.txt", "a.txt", false)],
                },
            );
            // Return without sending SnapshotDone so server closes stream cleanly.
        });
        let mut client = StreamNtfsSource::new('C', SourceId(0), move || {
            TcpStream::connect(addr).map_err(LodeError::Io)
        })
        .unwrap();
        let err = client.snapshot(&mut |_| Ok(())).unwrap_err();
        assert!(is_service_unavailable_error(&err), "got: {err}");
        h.join().unwrap();

        let (addr, h) = spawn_mock_server(|_, sock| {
            send_resp(
                sock,
                &NtfsResponse::Error {
                    code: 5,
                    message: "access denied".into(),
                },
            );
        });
        let mut client = StreamNtfsSource::new('C', SourceId(0), move || {
            TcpStream::connect(addr).map_err(LodeError::Io)
        })
        .unwrap();
        let err = client.snapshot(&mut |_| Ok(())).unwrap_err();
        assert!(err.to_string().contains("access denied"), "got: {err}");
        h.join().unwrap();
    }

    #[test]
    fn changes_since_i64_cursor_overflow_requests_rescan() {
        let mut client = StreamNtfsSource::new('C', SourceId(0), || {
            Err::<Cursor<Vec<u8>>, LodeError>(LodeError::Other("should not connect".into()))
        })
        .unwrap();
        let cp = Checkpoint {
            volume_id: "C".into(),
            journal_id: 1,
            cursor: (i64::MAX as u64) + 1,
        };
        let res = client.changes_since(&cp, &mut |_| Ok(())).unwrap();
        assert!(matches!(res, CatchUpResult::RescanRequired { .. }));
    }

    #[test]
    fn invalid_volume_letter_rejected() {
        assert!(
            StreamNtfsSource::new('1', SourceId(0), || {
                Ok::<Cursor<Vec<u8>>, LodeError>(Cursor::new(Vec::new()))
            })
            .is_err()
        );
    }

    #[test]
    fn is_service_unavailable_matches_expected_io_kinds() {
        for kind in [
            ErrorKind::NotFound,
            ErrorKind::ConnectionRefused,
            ErrorKind::BrokenPipe,
            ErrorKind::TimedOut,
            ErrorKind::UnexpectedEof,
        ] {
            let err = LodeError::Io(std::io::Error::new(kind, "down"));
            assert!(
                is_service_unavailable_error(&err),
                "expected true for {kind:?}"
            );
        }
        assert!(!is_service_unavailable_error(&LodeError::Io(
            std::io::Error::new(ErrorKind::PermissionDenied, "denied")
        )));
        assert!(!is_service_unavailable_error(&LodeError::Other(
            "boom".into()
        )));
    }

    struct DenyPrefixAcl {
        denied_substr: std::sync::Mutex<Option<String>>,
        error_on: Option<String>,
    }

    impl AclChecker for DenyPrefixAcl {
        fn can_list_dir(&self, dir_path: &str) -> Result<bool> {
            if let Some(ref e) = self.error_on
                && dir_path.contains(e)
            {
                return Err(LodeError::Other("acl query failed".into()));
            }
            let guard = self.denied_substr.lock().unwrap();
            Ok(!guard.as_deref().is_some_and(|s| dir_path.contains(s)))
        }

        fn can_read_file(&self, file_path: &str) -> Result<bool> {
            self.can_list_dir(file_path)
        }
    }

    struct MockVolumeSource {
        snap_records: Vec<VolumeRecord>,
        snap_cp: Checkpoint,
        snap_err: Option<ErrorKind>,
        catch_up: CatchUpResult,
        catch_up_events: Vec<ChangeEvent>,
    }

    impl VolumeSource for MockVolumeSource {
        fn snapshot(
            &mut self,
            sink: &mut dyn FnMut(VolumeRecord) -> Result<()>,
        ) -> Result<Checkpoint> {
            if let Some(kind) = self.snap_err {
                return Err(LodeError::Io(std::io::Error::new(kind, "unavailable")));
            }
            for rec in &self.snap_records {
                sink(rec.clone())?;
            }
            Ok(self.snap_cp.clone())
        }

        fn changes_since(
            &mut self,
            _checkpoint: &Checkpoint,
            sink: &mut dyn FnMut(ChangeEvent) -> Result<()>,
        ) -> Result<CatchUpResult> {
            for ev in &self.catch_up_events {
                sink(ev.clone())?;
            }
            Ok(self.catch_up.clone())
        }
    }

    fn mock_rec(path: &str, name: &str, is_dir: bool) -> VolumeRecord {
        VolumeRecord {
            path: PathBuf::from(path),
            parent_path: Path::new(path).parent().map(Path::to_path_buf),
            name: name.into(),
            size: if is_dir { 0 } else { 10 },
            mtime_ms: 1_760_000_000_000,
            is_dir,
            is_reparse: false,
            source_id: SourceId(0),
            source_kind: SourceKind::Ntfs,
        }
    }

    #[test]
    fn engine_index_volume_acl_fail_closed_and_catch_up() {
        let mut engine = Engine::new();
        let cp1 = Checkpoint {
            volume_id: "C".into(),
            journal_id: 1,
            cursor: 10,
        };
        let mut src = MockVolumeSource {
            snap_records: vec![
                mock_rec("/vol/public.txt", "public.txt", false),
                mock_rec("/vol/secret.txt", "secret.txt", false),
                mock_rec("/vol/err_file.txt", "err_file.txt", false),
            ],
            snap_cp: cp1.clone(),
            snap_err: None,
            catch_up: CatchUpResult::UpToDate(Checkpoint {
                volume_id: "C".into(),
                journal_id: 1,
                cursor: 20,
            }),
            catch_up_events: vec![
                ChangeEvent::Upsert(mock_rec("/vol/added.txt", "added.txt", false)),
                ChangeEvent::SecurityChanged {
                    path: PathBuf::from("/vol/public.txt"),
                },
            ],
        };
        let acl = DenyPrefixAcl {
            denied_substr: std::sync::Mutex::new(Some("secret".into())),
            error_on: Some("err_file".into()),
        };

        let summary = engine
            .index_volume(Path::new("C:\\"), &mut src, &acl)
            .unwrap();
        assert_eq!(summary.total_records, 1);
        assert_eq!(summary.acl_denied, 2);
        assert!(!summary.used_fallback);
        assert_eq!(summary.checkpoint, Some(cp1));
        assert_eq!(engine.checkpoints().len(), 1);

        // Now deny public.txt as well before catch_up_volume so SecurityChanged removes it.
        *acl.denied_substr.lock().unwrap() = Some("public".into());
        let outcome = engine
            .catch_up_volume(Path::new("C:\\"), &mut src, &acl)
            .unwrap();
        match outcome {
            CatchUpOutcome::UpToDate {
                checkpoint,
                summary,
            } => {
                assert_eq!(checkpoint.cursor, 20);
                assert_eq!(summary.upserted, 1);
                assert_eq!(summary.deleted, 1);
            }
            CatchUpOutcome::Rescanned { .. } => panic!("expected UpToDate"),
        }
        assert_eq!(engine.checkpoints()[0].cursor, 20);

        let resp = engine.search("public", SearchOptions::default()).unwrap();
        assert_eq!(resp.name_total, 0);
        let resp = engine.search("added", SearchOptions::default()).unwrap();
        assert_eq!(resp.name_total, 1);
    }

    #[test]
    fn engine_index_volume_or_fallback_falls_back_on_unavailable_service() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hello.txt"), "hello fallback").unwrap();
        let mut engine = Engine::with_config(EngineConfig::default());
        let mut src = MockVolumeSource {
            snap_records: Vec::new(),
            snap_cp: Checkpoint {
                volume_id: "D".into(),
                journal_id: 1,
                cursor: 1,
            },
            snap_err: Some(ErrorKind::NotFound),
            catch_up: CatchUpResult::RescanRequired {
                reason: "none".into(),
            },
            catch_up_events: Vec::new(),
        };

        let summary = engine
            .index_volume_or_fallback(dir.path(), &mut src, &AllowAllAclChecker)
            .unwrap();
        assert!(summary.used_fallback);
        assert!(summary.checkpoint.is_none());
        assert!(summary.files_indexed_content >= 1);

        let resp = engine.search("fallback", SearchOptions::default()).unwrap();
        assert_eq!(resp.content_total, 1);
    }

    #[test]
    fn changes_since_premature_eof_and_snapshot_unexpected_response_fail() {
        let cp = Checkpoint {
            volume_id: "C".into(),
            journal_id: 1,
            cursor: 5,
        };
        let (addr, h) = spawn_mock_server(|_, sock| {
            send_resp(
                sock,
                &NtfsResponse::ChangeBatch {
                    events: vec![NtfsWireChange::Delete {
                        path: r"C:\a.txt".into(),
                    }],
                },
            );
        });
        let mut client = StreamNtfsSource::new('C', SourceId(0), move || {
            TcpStream::connect(addr).map_err(LodeError::Io)
        })
        .unwrap();
        let err = client.changes_since(&cp, &mut |_| Ok(())).unwrap_err();
        assert!(is_service_unavailable_error(&err), "got: {err}");
        h.join().unwrap();

        let (addr, h) = spawn_mock_server(|_, sock| {
            send_resp(
                sock,
                &NtfsResponse::Pong {
                    protocol_version: PROTOCOL_VERSION,
                },
            );
        });
        let mut client = StreamNtfsSource::new('C', SourceId(0), move || {
            TcpStream::connect(addr).map_err(LodeError::Io)
        })
        .unwrap();
        assert!(client.snapshot(&mut |_| Ok(())).is_err());
        h.join().unwrap();
    }

    #[test]
    fn engine_rescan_reconciles_and_catch_up_handles_missing_or_rescan_required() {
        let mut engine = Engine::new();
        let cp1 = Checkpoint {
            volume_id: "C".into(),
            journal_id: 1,
            cursor: 10,
        };
        let cp2 = Checkpoint {
            volume_id: "C".into(),
            journal_id: 2,
            cursor: 1,
        };
        let mut src = MockVolumeSource {
            snap_records: vec![
                mock_rec("/vol/keep.txt", "keep.txt", false),
                mock_rec("/vol/drop.txt", "drop.txt", false),
            ],
            snap_cp: cp1.clone(),
            snap_err: None,
            catch_up: CatchUpResult::RescanRequired {
                reason: "journal id changed".into(),
            },
            catch_up_events: Vec::new(),
        };
        let acl = DenyPrefixAcl {
            denied_substr: std::sync::Mutex::new(None),
            error_on: None,
        };

        // Missing checkpoint triggers rescan.
        let outcome = engine
            .catch_up_volume(Path::new("C:\\"), &mut src, &acl)
            .unwrap();
        match outcome {
            CatchUpOutcome::Rescanned { reason, summary } => {
                assert_eq!(reason, "no saved checkpoint");
                assert_eq!(summary.total_records, 2);
            }
            CatchUpOutcome::UpToDate { .. } => panic!("expected Rescanned"),
        }

        // Now catch_up returns RescanRequired and snapshot omits drop.txt.
        src.snap_records = vec![mock_rec("/vol/keep.txt", "keep.txt", false)];
        src.snap_cp = cp2.clone();
        let outcome = engine
            .catch_up_volume(Path::new("C:\\"), &mut src, &acl)
            .unwrap();
        match outcome {
            CatchUpOutcome::Rescanned { reason, summary } => {
                assert_eq!(reason, "journal id changed");
                assert_eq!(summary.total_records, 1);
                assert_eq!(summary.checkpoint, Some(cp2.clone()));
            }
            CatchUpOutcome::UpToDate { .. } => panic!("expected Rescanned"),
        }
        assert_eq!(engine.checkpoints(), &[cp2]);
        assert_eq!(
            engine
                .search("drop", SearchOptions::default())
                .unwrap()
                .name_total,
            0
        );
        assert_eq!(
            engine
                .search("keep", SearchOptions::default())
                .unwrap()
                .name_total,
            1
        );
    }

    #[test]
    fn engine_apply_changes_with_acl_enforces_upsert_rename_and_dir_security() {
        let mut engine = Engine::new();
        let mut src = MockVolumeSource {
            snap_records: vec![
                mock_rec("/vol/dir", "dir", true),
                mock_rec("/vol/dir/child.txt", "child.txt", false),
                mock_rec("/vol/open.txt", "open.txt", false),
            ],
            snap_cp: Checkpoint {
                volume_id: "C".into(),
                journal_id: 1,
                cursor: 5,
            },
            snap_err: None,
            catch_up: CatchUpResult::RescanRequired {
                reason: "unused".into(),
            },
            catch_up_events: Vec::new(),
        };
        let acl = DenyPrefixAcl {
            denied_substr: std::sync::Mutex::new(None),
            error_on: None,
        };
        engine
            .index_volume(Path::new("C:\\"), &mut src, &acl)
            .unwrap();

        // Deny newly created and previously indexed paths.
        *acl.denied_substr.lock().unwrap() = Some("restricted".into());
        let events = vec![
            ChangeEvent::Upsert(mock_rec("/vol/restricted.txt", "restricted.txt", false)),
            // Rename open.txt into restricted path must tombstone open.txt.
            ChangeEvent::Rename {
                old_path: PathBuf::from("/vol/open.txt"),
                new_record: mock_rec(
                    "/vol/restricted_renamed.txt",
                    "restricted_renamed.txt",
                    false,
                ),
            },
        ];
        let summary = engine.apply_changes_with_acl(&events, &acl).unwrap();
        assert_eq!(summary.upserted, 0);
        assert_eq!(summary.renamed, 0);
        assert_eq!(summary.deleted, 1);
        assert_eq!(
            engine
                .search("open", SearchOptions::default())
                .unwrap()
                .name_total,
            0
        );
        assert_eq!(
            engine
                .search("restricted", SearchOptions::default())
                .unwrap()
                .name_total,
            0
        );

        // Denied upsert removes an already-indexed record.
        let summary = engine
            .apply_changes_with_acl(
                &[ChangeEvent::Upsert(mock_rec(
                    "/vol/existing.txt",
                    "existing.txt",
                    false,
                ))],
                &acl,
            )
            .unwrap();
        assert_eq!(summary.upserted, 1);
        *acl.denied_substr.lock().unwrap() = Some("existing".into());
        let summary = engine
            .apply_changes_with_acl(
                &[ChangeEvent::Upsert(mock_rec(
                    "/vol/existing.txt",
                    "existing.txt",
                    false,
                ))],
                &acl,
            )
            .unwrap();
        assert_eq!(summary.upserted, 0);
        assert_eq!(summary.deleted, 1);
        assert_eq!(
            engine
                .search("existing", SearchOptions::default())
                .unwrap()
                .name_total,
            0
        );

        // SecurityChanged on directory removes dir and its child.
        *acl.denied_substr.lock().unwrap() = Some("/vol/dir".into());
        let summary = engine
            .apply_changes_with_acl(
                &[ChangeEvent::SecurityChanged {
                    path: PathBuf::from("/vol/dir"),
                }],
                &acl,
            )
            .unwrap();
        assert_eq!(summary.deleted, 2);
        assert_eq!(
            engine
                .search("child", SearchOptions::default())
                .unwrap()
                .name_total,
            0
        );
    }

    #[test]
    fn engine_index_volume_or_fallback_propagates_permission_denied() {
        let dir = tempfile::tempdir().unwrap();
        let mut engine = Engine::new();
        let mut src = MockVolumeSource {
            snap_records: Vec::new(),
            snap_cp: Checkpoint {
                volume_id: "D".into(),
                journal_id: 1,
                cursor: 1,
            },
            snap_err: Some(ErrorKind::PermissionDenied),
            catch_up: CatchUpResult::RescanRequired {
                reason: "none".into(),
            },
            catch_up_events: Vec::new(),
        };
        let err = engine
            .index_volume_or_fallback(dir.path(), &mut src, &AllowAllAclChecker)
            .unwrap_err();
        assert!(matches!(
            err,
            LodeError::Io(e) if e.kind() == ErrorKind::PermissionDenied
        ));
    }

    #[test]
    fn engine_index_volume_names_only_indexes_names_and_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let sample_file = dir.path().join("notes.txt");
        std::fs::write(&sample_file, "needle inside file").unwrap();

        let mut engine = Engine::new();
        let cp = Checkpoint {
            volume_id: "C".into(),
            journal_id: 42,
            cursor: 9001,
        };
        let mut src = MockVolumeSource {
            snap_records: vec![VolumeRecord {
                path: sample_file.clone(),
                parent_path: Some(dir.path().to_path_buf()),
                name: "notes.txt".into(),
                size: 18,
                mtime_ms: 1_760_000_000_000,
                is_dir: false,
                is_reparse: false,
                source_id: SourceId(0),
                source_kind: SourceKind::Ntfs,
            }],
            snap_cp: cp.clone(),
            snap_err: None,
            catch_up: CatchUpResult::RescanRequired {
                reason: "unused".into(),
            },
            catch_up_events: Vec::new(),
        };

        let summary = engine
            .index_volume_names_only(Path::new("C:\\"), &mut src, &AllowAllAclChecker)
            .unwrap();
        assert_eq!(summary.total_records, 1);
        assert_eq!(summary.files_indexed_content, 0);
        assert_eq!(summary.checkpoint, Some(cp));

        let resp = engine
            .search("notes.txt", SearchOptions::default())
            .unwrap();
        assert_eq!(resp.name_total, 1);
        assert_eq!(engine.status(false).content_docs, 0);
    }
}
