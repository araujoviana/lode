//! Pure-Rust IPC server loop for `lode-ntfs-svc`.
//!
//! Enforces top-down ACL filtering on every snapshot record and incremental
//! change event before emitting framed `NtfsResponse` batches.

use std::io::{Read, Write};

use lode_core::{AclChecker, Checkpoint, Result};
use lode_ipc::ntfs::{
    MAX_NTFS_REQUEST_BYTES, MSG_NTFS_REQUEST, MSG_NTFS_RESPONSE, NtfsRequest, NtfsResponse,
    NtfsWireChange, NtfsWireRecord, validate_volume_letter,
};
use lode_ipc::{PROTOCOL_VERSION, read_frame, write_frame};

use crate::acl::SubtreeAclFilter;

pub const SERVER_BATCH_SIZE: usize = 4_096;
pub const SERVER_BATCH_MAX_BYTES: usize = 4 * 1024 * 1024;

/// Outcome of an incremental USN catch-up request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendCatchUp {
    Done(Checkpoint),
    RescanRequired(String),
}

/// Narrow volume-enumeration backend consumed by `serve_connection`.
pub trait NtfsVolumeBackend: Send + Sync {
    fn list_volumes(&self) -> Result<Vec<String>>;
    fn snapshot(
        &self,
        volume: char,
        sink: &mut dyn FnMut(NtfsWireRecord) -> Result<()>,
    ) -> Result<Checkpoint>;
    fn changes_since(
        &self,
        volume: char,
        journal_id: u64,
        next_usn: i64,
        sink: &mut dyn FnMut(NtfsWireChange) -> Result<()>,
    ) -> Result<BackendCatchUp>;
}

/// Serves framed `MSG_NTFS_REQUEST` messages on `stream` until clean EOF.
///
/// Backend errors are reported as `NtfsResponse::Error` without terminating
/// the session; transport write/read errors propagate to the caller.
pub fn serve_connection<S: Read + Write, A: AclChecker>(
    stream: &mut S,
    backend: &dyn NtfsVolumeBackend,
    acl: &mut SubtreeAclFilter<A>,
) -> Result<()> {
    loop {
        let Some((msg_kind, payload)) = read_frame(stream, MAX_NTFS_REQUEST_BYTES)? else {
            return Ok(());
        };
        if msg_kind != MSG_NTFS_REQUEST {
            send_response(
                stream,
                &NtfsResponse::Error {
                    code: 400,
                    message: format!("unexpected message kind {msg_kind}"),
                },
            )?;
            continue;
        }

        let req = match NtfsRequest::decode(&payload) {
            Ok(r) => r,
            Err(e) => {
                send_response(
                    stream,
                    &NtfsResponse::Error {
                        code: 400,
                        message: e.to_string(),
                    },
                )?;
                continue;
            }
        };

        match req {
            NtfsRequest::Ping => {
                send_response(
                    stream,
                    &NtfsResponse::Pong {
                        protocol_version: PROTOCOL_VERSION,
                    },
                )?;
            }
            NtfsRequest::ListVolumes => match backend.list_volumes() {
                Ok(volumes) => send_response(stream, &NtfsResponse::Volumes { volumes })?,
                Err(e) => send_response(
                    stream,
                    &NtfsResponse::Error {
                        code: 1,
                        message: e.to_string(),
                    },
                )?,
            },
            NtfsRequest::Snapshot { volume } => {
                let vol = match validate_volume_letter(&volume) {
                    Ok(v) => v,
                    Err(e) => {
                        send_response(
                            stream,
                            &NtfsResponse::Error {
                                code: 400,
                                message: e.to_string(),
                            },
                        )?;
                        continue;
                    }
                };
                handle_snapshot(stream, backend, acl, vol)?;
            }
            NtfsRequest::ChangesSince {
                volume,
                journal_id,
                next_usn,
            } => {
                let vol = match validate_volume_letter(&volume) {
                    Ok(v) => v,
                    Err(e) => {
                        send_response(
                            stream,
                            &NtfsResponse::Error {
                                code: 400,
                                message: e.to_string(),
                            },
                        )?;
                        continue;
                    }
                };
                handle_changes_since(stream, backend, acl, vol, journal_id, next_usn)?;
            }
        }
    }
}

fn handle_snapshot<S: Read + Write, A: AclChecker>(
    stream: &mut S,
    backend: &dyn NtfsVolumeBackend,
    acl: &mut SubtreeAclFilter<A>,
    vol: char,
) -> Result<()> {
    let mut batch = Vec::with_capacity(SERVER_BATCH_SIZE.min(256));
    let mut batch_bytes = 0usize;
    let mut stream_err = None;

    let res = backend.snapshot(vol, &mut |rec| {
        if !acl.can_see_path(&rec.path, rec.is_dir)? {
            return Ok(());
        }
        batch_bytes = batch_bytes.saturating_add(rec.path.len() + rec.name.len() + 96);
        batch.push(rec);
        if batch.len() >= SERVER_BATCH_SIZE || batch_bytes >= SERVER_BATCH_MAX_BYTES {
            let records = std::mem::take(&mut batch);
            batch_bytes = 0;
            if let Err(e) = send_response(stream, &NtfsResponse::RecordBatch { records }) {
                stream_err = Some(e);
                return Err(lode_core::LodeError::Other("stream write failed".into()));
            }
        }
        Ok(())
    });

    if let Some(e) = stream_err {
        return Err(e);
    }

    match res {
        Ok(checkpoint) => {
            if !batch.is_empty() {
                send_response(stream, &NtfsResponse::RecordBatch { records: batch })?;
            }
            send_response(stream, &NtfsResponse::SnapshotDone { checkpoint })
        }
        Err(e) => send_response(
            stream,
            &NtfsResponse::Error {
                code: 1,
                message: e.to_string(),
            },
        ),
    }
}

fn handle_changes_since<S: Read + Write, A: AclChecker>(
    stream: &mut S,
    backend: &dyn NtfsVolumeBackend,
    acl: &mut SubtreeAclFilter<A>,
    vol: char,
    journal_id: u64,
    next_usn: i64,
) -> Result<()> {
    let mut batch = Vec::with_capacity(SERVER_BATCH_SIZE.min(256));
    let mut batch_bytes = 0usize;
    let mut stream_err = None;
    let mut rescan_reason: Option<String> = None;

    let res = backend.changes_since(vol, journal_id, next_usn, &mut |ev| {
        if rescan_reason.is_some() {
            return Ok(());
        }
        let filtered = match ev {
            NtfsWireChange::Upsert(rec) => {
                if acl.can_see_path(&rec.path, rec.is_dir)? {
                    Some(NtfsWireChange::Upsert(rec))
                } else {
                    None
                }
            }
            NtfsWireChange::Rename {
                old_path,
                new_record,
            } => {
                let old_ok = acl.can_see_path(&old_path, new_record.is_dir)?;
                let new_ok = acl.can_see_path(&new_record.path, new_record.is_dir)?;
                match (old_ok, new_ok) {
                    (true, true) => Some(NtfsWireChange::Rename {
                        old_path,
                        new_record,
                    }),
                    (false, true) => {
                        if new_record.is_dir {
                            rescan_reason = Some(format!(
                                "directory moved from restricted subtree to '{}'",
                                new_record.path
                            ));
                            None
                        } else {
                            Some(NtfsWireChange::Upsert(new_record))
                        }
                    }
                    (true, false) => {
                        acl.invalidate_path(&old_path);
                        Some(NtfsWireChange::Delete { path: old_path })
                    }
                    (false, false) => None,
                }
            }
            NtfsWireChange::Delete { path } => {
                let visible = acl.can_see_path(&path, false)?;
                acl.invalidate_path(&path);
                if visible {
                    Some(NtfsWireChange::Delete { path })
                } else {
                    None
                }
            }
            NtfsWireChange::SecurityChanged { path } => {
                acl.invalidate_path(&path);
                if acl.can_see_path(&path, false)? {
                    Some(NtfsWireChange::SecurityChanged { path })
                } else {
                    None
                }
            }
        };

        if let Some(item) = filtered {
            batch_bytes = batch_bytes.saturating_add(estimate_change_bytes(&item));
            batch.push(item);
            if batch.len() >= SERVER_BATCH_SIZE || batch_bytes >= SERVER_BATCH_MAX_BYTES {
                let events = std::mem::take(&mut batch);
                batch_bytes = 0;
                if let Err(e) = send_response(stream, &NtfsResponse::ChangeBatch { events }) {
                    stream_err = Some(e);
                    return Err(lode_core::LodeError::Other("stream write failed".into()));
                }
            }
        }
        Ok(())
    });

    if let Some(e) = stream_err {
        return Err(e);
    }

    if let Some(reason) = rescan_reason {
        return send_response(stream, &NtfsResponse::RescanRequired { reason });
    }

    match res {
        Ok(BackendCatchUp::Done(checkpoint)) => {
            if !batch.is_empty() {
                send_response(stream, &NtfsResponse::ChangeBatch { events: batch })?;
            }
            send_response(stream, &NtfsResponse::CatchUpDone { checkpoint })
        }
        Ok(BackendCatchUp::RescanRequired(reason)) => {
            if !batch.is_empty() {
                send_response(stream, &NtfsResponse::ChangeBatch { events: batch })?;
            }
            send_response(stream, &NtfsResponse::RescanRequired { reason })
        }
        Err(e) => send_response(
            stream,
            &NtfsResponse::Error {
                code: 1,
                message: e.to_string(),
            },
        ),
    }
}

fn send_response<W: Write>(stream: &mut W, resp: &NtfsResponse) -> Result<()> {
    let payload = resp.encode()?;
    write_frame(stream, MSG_NTFS_RESPONSE, &payload)
}

fn estimate_change_bytes(ev: &NtfsWireChange) -> usize {
    match ev {
        NtfsWireChange::Upsert(r) => r.path.len() + r.name.len() + 128,
        NtfsWireChange::Rename {
            old_path,
            new_record,
        } => old_path.len() + new_record.path.len() + new_record.name.len() + 128,
        NtfsWireChange::Delete { path } | NtfsWireChange::SecurityChanged { path } => {
            path.len() + 64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::normalize_dir_path;
    use lode_core::LodeError;
    use lode_ipc::MAX_FRAME_BYTES;
    use std::collections::HashSet;
    use std::net::{TcpListener, TcpStream};
    use std::sync::Mutex;
    use std::thread;

    struct MockBackend {
        records: Vec<NtfsWireRecord>,
        changes: Vec<NtfsWireChange>,
        fail_volume: Option<char>,
        rescan: bool,
    }

    impl NtfsVolumeBackend for MockBackend {
        fn list_volumes(&self) -> Result<Vec<String>> {
            Ok(vec!["C".into()])
        }

        fn snapshot(
            &self,
            volume: char,
            sink: &mut dyn FnMut(NtfsWireRecord) -> Result<()>,
        ) -> Result<Checkpoint> {
            if self.fail_volume == Some(volume) {
                return Err(LodeError::Other("simulated backend failure".into()));
            }
            for rec in &self.records {
                sink(rec.clone())?;
            }
            Ok(Checkpoint {
                volume_id: volume.to_string(),
                journal_id: 7,
                cursor: 100,
            })
        }

        fn changes_since(
            &self,
            volume: char,
            journal_id: u64,
            _next_usn: i64,
            sink: &mut dyn FnMut(NtfsWireChange) -> Result<()>,
        ) -> Result<BackendCatchUp> {
            if self.rescan {
                return Ok(BackendCatchUp::RescanRequired("journal wrapped".into()));
            }
            for ev in &self.changes {
                sink(ev.clone())?;
            }
            Ok(BackendCatchUp::Done(Checkpoint {
                volume_id: volume.to_string(),
                journal_id,
                cursor: 200,
            }))
        }
    }

    struct DynamicAcl {
        denied: Mutex<HashSet<String>>,
    }

    impl DynamicAcl {
        fn new(denied: &[&str]) -> Self {
            Self {
                denied: Mutex::new(denied.iter().map(|s| normalize_dir_path(s)).collect()),
            }
        }
    }

    impl AclChecker for DynamicAcl {
        fn can_list_dir(&self, dir_path: &str) -> Result<bool> {
            Ok(!self
                .denied
                .lock()
                .unwrap()
                .contains(&normalize_dir_path(dir_path)))
        }

        fn can_read_file(&self, _file_path: &str) -> Result<bool> {
            Ok(true)
        }
    }

    fn rec(frn: u128, path: &str, name: &str, is_dir: bool) -> NtfsWireRecord {
        NtfsWireRecord {
            frn,
            parent_frn: 5,
            path: path.into(),
            name: name.into(),
            size: 10,
            mtime_ms: 1000,
            is_dir,
            is_reparse: false,
            hardlink_count: 1,
        }
    }

    fn send_req(stream: &mut TcpStream, req: &NtfsRequest) {
        write_frame(stream, MSG_NTFS_REQUEST, &req.encode().unwrap()).unwrap();
    }

    fn recv_resp(stream: &mut TcpStream) -> NtfsResponse {
        let (kind, payload) = read_frame(stream, MAX_FRAME_BYTES).unwrap().unwrap();
        assert_eq!(kind, MSG_NTFS_RESPONSE);
        NtfsResponse::decode(&payload).unwrap()
    }

    #[test]
    fn serve_connection_filters_snapshot_renames_and_survives_errors() {
        let backend = MockBackend {
            records: vec![
                rec(10, r"C:\Work\ok.txt", "ok.txt", false),
                rec(11, r"C:\Secret\leak.txt", "leak.txt", false),
            ],
            changes: vec![
                // Secret -> Work becomes Upsert
                NtfsWireChange::Rename {
                    old_path: r"C:\Secret\moved_out.txt".into(),
                    new_record: rec(12, r"C:\Work\moved_out.txt", "moved_out.txt", false),
                },
                // Work -> Secret becomes Delete(old_path)
                NtfsWireChange::Rename {
                    old_path: r"C:\Work\moved_in.txt".into(),
                    new_record: rec(13, r"C:\Secret\moved_in.txt", "moved_in.txt", false),
                },
                // Secret -> Secret dropped completely
                NtfsWireChange::Rename {
                    old_path: r"C:\Secret\a.txt".into(),
                    new_record: rec(14, r"C:\Secret\b.txt", "b.txt", false),
                },
                // Work -> Work stays Rename
                NtfsWireChange::Rename {
                    old_path: r"C:\Work\old.txt".into(),
                    new_record: rec(15, r"C:\Work\new.txt", "new.txt", false),
                },
                // SecurityChanged on C:\Secret invalidates cache; parent C:\ is visible
                NtfsWireChange::SecurityChanged {
                    path: r"C:\Secret".into(),
                },
                // SecurityChanged on nested item inside still-denied C:\Secret is dropped
                NtfsWireChange::SecurityChanged {
                    path: r"C:\Secret\nested".into(),
                },
            ],
            fail_volume: Some('Z'),
            rescan: false,
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut acl = SubtreeAclFilter::new(DynamicAcl::new(&[r"C:\Secret"]));
            serve_connection(&mut conn, &backend, &mut acl).unwrap();
        });

        let mut client = TcpStream::connect(addr).unwrap();

        // Ping
        send_req(&mut client, &NtfsRequest::Ping);
        assert_eq!(
            recv_resp(&mut client),
            NtfsResponse::Pong {
                protocol_version: PROTOCOL_VERSION
            }
        );

        // ListVolumes
        send_req(&mut client, &NtfsRequest::ListVolumes);
        assert_eq!(
            recv_resp(&mut client),
            NtfsResponse::Volumes {
                volumes: vec!["C".into()]
            }
        );

        // Backend error does not kill the session
        send_req(&mut client, &NtfsRequest::Snapshot { volume: "Z".into() });
        assert!(matches!(recv_resp(&mut client), NtfsResponse::Error { .. }));

        // Snapshot filters out C:\Secret\leak.txt
        send_req(&mut client, &NtfsRequest::Snapshot { volume: "C".into() });
        match recv_resp(&mut client) {
            NtfsResponse::RecordBatch { records } => {
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].path, r"C:\Work\ok.txt");
            }
            other => panic!("expected RecordBatch, got {other:?}"),
        }
        assert!(matches!(
            recv_resp(&mut client),
            NtfsResponse::SnapshotDone { .. }
        ));

        // ChangesSince rewrites rename boundaries accurately
        send_req(
            &mut client,
            &NtfsRequest::ChangesSince {
                volume: "C".into(),
                journal_id: 7,
                next_usn: 100,
            },
        );
        match recv_resp(&mut client) {
            NtfsResponse::ChangeBatch { events } => {
                assert_eq!(events.len(), 4);
                assert!(matches!(
                    &events[0],
                    NtfsWireChange::Upsert(r) if r.path == r"C:\Work\moved_out.txt"
                ));
                assert!(matches!(
                    &events[1],
                    NtfsWireChange::Delete { path } if path == r"C:\Work\moved_in.txt"
                ));
                assert!(matches!(
                    &events[2],
                    NtfsWireChange::Rename { old_path, new_record }
                        if old_path == r"C:\Work\old.txt" && new_record.path == r"C:\Work\new.txt"
                ));
                assert!(matches!(
                    &events[3],
                    NtfsWireChange::SecurityChanged { path } if path == r"C:\Secret"
                ));
            }
            other => panic!("expected ChangeBatch, got {other:?}"),
        }
        assert!(matches!(
            recv_resp(&mut client),
            NtfsResponse::CatchUpDone { .. }
        ));

        drop(client);
        server.join().unwrap();
    }
}
