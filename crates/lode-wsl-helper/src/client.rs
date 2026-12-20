//! Framed TCP/stream client for `lode-wsl-helper`.

use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use lode_core::{LodeError, Result};
use lode_extractors::is_structured_doc_ext;
use lode_fallback::{ExcludeScope, ExclusionRules, read_bytes_bounded, read_text_bounded};
use lode_ipc::wsl::{
    MAX_WSL_BATCH_BYTES, MAX_WSL_BATCH_RECORDS, MAX_WSL_CONTROL_BYTES, MAX_WSL_HANDSHAKE_BYTES,
    MAX_WSL_RAW_FILE_BYTES, MSG_WSL_AUTH_RESULT, MSG_WSL_BRIDGE_CMD, MSG_WSL_HELLO,
    MSG_WSL_HELPER_MSG, MSG_WSL_RAW_DOC, WslAuthResult, WslBridgeCommand, WslHello,
    WslHelperMessage, WslRawDocument, WslWatchMode, WslWireChange, WslWireRecord,
    validate_linux_path,
};
use lode_ipc::{PROTOCOL_VERSION, read_frame, write_frame};

use crate::cursor::HelperCursor;
use crate::walker::{self, DEFAULT_VIRTUAL_EXCLUDES, WalkConfig};
use crate::watcher::{WatchPreference, WslWatcher};

const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(15);
const WATCH_POLL_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Debug, Clone)]
pub struct SessionConfig {
    pub distro: String,
    pub token: String,
    pub roots: Vec<PathBuf>,
    pub exclusions: ExclusionRules,
    pub cursor_path: Option<PathBuf>,
    pub watch_pref: WatchPreference,
    pub max_text_bytes: u64,
    pub max_doc_bytes: u64,
    pub single_shot: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionReport {
    pub watch_mode: WslWatchMode,
    pub records_sent: usize,
    pub text_files_sent: usize,
    pub raw_docs_sent: usize,
    pub changes_sent: usize,
    pub cursor_seq: u64,
}

/// Connects to the Windows-side WSL bridge over loopback TCP.
pub fn connect_tcp(host: &str, port: u16) -> Result<TcpStream> {
    let stream = TcpStream::connect((host, port))?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn now_epoch_ms() -> i64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        Err(_) => 0,
    }
}

fn save_cursor_if_configured(
    config: &SessionConfig,
    cursor_seq: u64,
    watch_mode: WslWatchMode,
) -> Result<()> {
    if let Some(path) = &config.cursor_path {
        let cursor = HelperCursor {
            distro: config.distro.clone(),
            cursor_seq,
            last_full_scan_ms: now_epoch_ms(),
            watch_mode,
        };
        cursor.save(path)?;
    }
    Ok(())
}

fn is_fanotify_overflow_err(err: &LodeError) -> bool {
    err.to_string().contains("fanotify queue overflow")
}

struct ReaderThreadGuard {
    shutdown_stream: TcpStream,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for ReaderThreadGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_stream.shutdown(Shutdown::Both);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn is_peer_closed_err(err: &LodeError) -> bool {
    matches!(
        err,
        LodeError::Io(io_err)
            if matches!(
                io_err.kind(),
                ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::UnexpectedEof
            )
    )
}

fn send_helper_message<W: Write>(stream: &mut W, msg: &WslHelperMessage) -> Result<()> {
    let encoded = msg.encode()?;
    write_frame(stream, MSG_WSL_HELPER_MSG, &encoded)
}

fn estimate_record_json_bytes(rec: &WslWireRecord) -> usize {
    160 + rec.linux_path.len() * 2 + rec.name.len() * 2
}

fn estimate_change_json_bytes(ev: &WslWireChange) -> usize {
    match ev {
        WslWireChange::Upsert(rec) => 32 + estimate_record_json_bytes(rec),
        WslWireChange::Rename {
            old_linux_path,
            new_record,
        } => 48 + old_linux_path.len() * 2 + estimate_record_json_bytes(new_record),
        WslWireChange::Delete { linux_path } => 48 + linux_path.len() * 2,
    }
}

fn flush_snapshot_batch<W: Write>(stream: &mut W, batch: &mut Vec<WslWireRecord>) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let msg = WslHelperMessage::SnapshotBatch {
        records: std::mem::take(batch),
    };
    send_helper_message(stream, &msg)
}

fn flush_change_batch<W: Write>(
    stream: &mut W,
    cursor_seq: u64,
    batch: &mut Vec<WslWireChange>,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let msg = WslHelperMessage::ChangeBatch {
        cursor_seq,
        events: std::mem::take(batch),
    };
    send_helper_message(stream, &msg)
}

fn send_file_content<W: Write>(
    stream: &mut W,
    rec: &WslWireRecord,
    config: &SessionConfig,
    report: &mut SessionReport,
) -> Result<()> {
    if rec.is_dir || rec.is_symlink {
        return Ok(());
    }
    let path = Path::new(&rec.linux_path);
    if config.exclusions.match_path(path).is_some() {
        return Ok(());
    }

    let ext = Path::new(&rec.name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if !ext.is_empty() && is_structured_doc_ext(&ext) {
        let cap = config.max_doc_bytes.min(MAX_WSL_RAW_FILE_BYTES as u64);
        if rec.size > cap {
            return Ok(());
        }
        let Ok(bytes) = read_bytes_bounded(path, cap) else {
            return Ok(());
        };
        let doc = WslRawDocument {
            linux_path: rec.linux_path.clone(),
            ext,
            mtime_ms: rec.mtime_ms,
            size: rec.size,
            bytes,
        };
        if let Ok(encoded) = doc.encode() {
            write_frame(stream, MSG_WSL_RAW_DOC, &encoded)?;
            report.raw_docs_sent += 1;
        }
        return Ok(());
    }

    let cap = config.max_text_bytes.min(MAX_WSL_BATCH_BYTES as u64);
    if rec.size > cap {
        return Ok(());
    }
    let Ok(text) = read_text_bounded(path, cap) else {
        return Ok(());
    };
    let msg = WslHelperMessage::TextContent {
        linux_path: rec.linux_path.clone(),
        mtime_ms: rec.mtime_ms,
        size: rec.size,
        text,
    };
    if let Ok(encoded) = msg.encode() {
        write_frame(stream, MSG_WSL_HELPER_MSG, &encoded)?;
        report.text_files_sent += 1;
    } else if let WslHelperMessage::TextContent { text, .. } = msg {
        // JSON escaping can push text payloads over MAX_WSL_BATCH_BYTES; fall back
        // to binary WslRawDocument if within the raw document size cap.
        let bytes = text.into_bytes();
        let doc_cap = config.max_doc_bytes.min(MAX_WSL_RAW_FILE_BYTES as u64);
        if (bytes.len() as u64) <= doc_cap {
            let doc_ext = if ext.is_empty() {
                "txt".to_owned()
            } else {
                ext
            };
            let doc = WslRawDocument {
                linux_path: rec.linux_path.clone(),
                ext: doc_ext,
                mtime_ms: rec.mtime_ms,
                size: rec.size,
                bytes,
            };
            if let Ok(encoded) = doc.encode() {
                write_frame(stream, MSG_WSL_RAW_DOC, &encoded)?;
                report.raw_docs_sent += 1;
            }
        }
    }
    Ok(())
}

fn is_virtual_excluded_for_roots(path: &Path, roots: &[PathBuf]) -> bool {
    DEFAULT_VIRTUAL_EXCLUDES.iter().any(|virt_str| {
        let virt = Path::new(virt_str);
        if !path.starts_with(virt) {
            return false;
        }
        // Allow only if at least one configured root is explicitly inside `virt`
        // and `path` is within that root.
        !roots.iter().any(|root| {
            if root.starts_with(virt) && path.starts_with(root) {
                return true;
            }
            if let Ok(canon_root) = std::fs::canonicalize(root)
                && canon_root.starts_with(virt)
                && path.starts_with(&canon_root)
            {
                return true;
            }
            false
        })
    })
}

fn send_requested_file_bytes<W: Write>(
    stream: &mut W,
    linux_path: &str,
    max_bytes: u64,
    config: &SessionConfig,
) -> Result<()> {
    if validate_linux_path(linux_path).is_err() {
        return Ok(());
    }
    let path = Path::new(linux_path);
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Ok(());
    }
    if config.exclusions.match_path(path).is_some()
        || is_virtual_excluded_for_roots(path, &config.roots)
    {
        return Ok(());
    }

    let Ok(Some(rec)) = walker::stat_record(path) else {
        return Ok(());
    };
    if rec.is_dir || rec.is_symlink {
        return Ok(());
    }

    let Ok(canon) = std::fs::canonicalize(path) else {
        return Ok(());
    };
    if config.exclusions.match_path(&canon).is_some()
        || is_virtual_excluded_for_roots(&canon, &config.roots)
    {
        return Ok(());
    }
    let in_roots = config.roots.iter().any(|root| {
        std::fs::canonicalize(root)
            .map(|canon_root| canon.starts_with(&canon_root))
            .unwrap_or(false)
    });
    if !in_roots {
        return Ok(());
    }

    let cap = max_bytes.min(MAX_WSL_RAW_FILE_BYTES as u64);
    let Ok(bytes) = read_bytes_bounded(&canon, cap) else {
        return Ok(());
    };
    let ext = Path::new(&rec.name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let doc = WslRawDocument {
        linux_path: rec.linux_path,
        ext,
        mtime_ms: rec.mtime_ms,
        size: rec.size,
        bytes,
    };
    if let Ok(encoded) = doc.encode() {
        write_frame(stream, MSG_WSL_RAW_DOC, &encoded)?;
    }
    Ok(())
}

fn run_full_snapshot<W: Write>(
    stream: &mut W,
    config: &SessionConfig,
    report: &mut SessionReport,
) -> Result<()> {
    let walk_cfg = WalkConfig {
        roots: config.roots.clone(),
        exclusions: config.exclusions.clone(),
        virtual_excludes: DEFAULT_VIRTUAL_EXCLUDES.iter().map(PathBuf::from).collect(),
        max_text_bytes: config.max_text_bytes,
        max_doc_bytes: config.max_doc_bytes,
    };
    let records = walker::walk_roots(&walk_cfg)?;

    let mut batch: Vec<WslWireRecord> = Vec::new();
    let mut est_bytes: usize = 64;
    for rec in &records {
        let rec_est = estimate_record_json_bytes(rec);
        if !batch.is_empty()
            && (batch.len() >= MAX_WSL_BATCH_RECORDS
                || est_bytes + rec_est >= MAX_WSL_BATCH_BYTES.saturating_sub(8192))
        {
            flush_snapshot_batch(stream, &mut batch)?;
            est_bytes = 64;
        }
        batch.push(rec.clone());
        est_bytes += rec_est;
    }
    flush_snapshot_batch(stream, &mut batch)?;
    report.records_sent += records.len();

    for rec in &records {
        send_file_content(stream, rec, config, report)?;
    }

    report.cursor_seq += 1;
    send_helper_message(
        stream,
        &WslHelperMessage::SnapshotComplete {
            cursor_seq: report.cursor_seq,
        },
    )?;
    save_cursor_if_configured(config, report.cursor_seq, report.watch_mode)?;
    Ok(())
}

fn filter_change_by_exclusions(
    ev: WslWireChange,
    exclusions: &ExclusionRules,
) -> Option<WslWireChange> {
    match ev {
        WslWireChange::Upsert(rec) => {
            if exclusions.match_path(Path::new(&rec.linux_path)) == Some(ExcludeScope::All) {
                None
            } else {
                Some(WslWireChange::Upsert(rec))
            }
        }
        WslWireChange::Delete { linux_path } => {
            if exclusions.match_path(Path::new(&linux_path)) == Some(ExcludeScope::All) {
                None
            } else {
                Some(WslWireChange::Delete { linux_path })
            }
        }
        WslWireChange::Rename {
            old_linux_path,
            new_record,
        } => {
            let old_excl =
                exclusions.match_path(Path::new(&old_linux_path)) == Some(ExcludeScope::All);
            let new_excl =
                exclusions.match_path(Path::new(&new_record.linux_path)) == Some(ExcludeScope::All);
            match (old_excl, new_excl) {
                (true, true) => None,
                (true, false) => Some(WslWireChange::Upsert(new_record)),
                (false, true) => Some(WslWireChange::Delete {
                    linux_path: old_linux_path,
                }),
                (false, false) => Some(WslWireChange::Rename {
                    old_linux_path,
                    new_record,
                }),
            }
        }
    }
}

fn send_filtered_changes<W: Write>(
    stream: &mut W,
    events: Vec<WslWireChange>,
    config: &SessionConfig,
    report: &mut SessionReport,
) -> Result<()> {
    let filtered: Vec<WslWireChange> = events
        .into_iter()
        .filter_map(|ev| filter_change_by_exclusions(ev, &config.exclusions))
        .collect();
    if filtered.is_empty() {
        return Ok(());
    }

    report.cursor_seq += 1;
    let cursor_seq = report.cursor_seq;
    let mut batch: Vec<WslWireChange> = Vec::new();
    let mut est_bytes: usize = 64;
    for ev in &filtered {
        let ev_est = estimate_change_json_bytes(ev);
        if !batch.is_empty()
            && (batch.len() >= MAX_WSL_BATCH_RECORDS
                || est_bytes + ev_est >= MAX_WSL_BATCH_BYTES.saturating_sub(8192))
        {
            flush_change_batch(stream, cursor_seq, &mut batch)?;
            est_bytes = 64;
        }
        batch.push(ev.clone());
        est_bytes += ev_est;
    }
    flush_change_batch(stream, cursor_seq, &mut batch)?;
    report.changes_sent += filtered.len();

    for ev in &filtered {
        match ev {
            WslWireChange::Upsert(rec) => {
                send_file_content(stream, rec, config, report)?;
            }
            WslWireChange::Rename { new_record, .. } => {
                send_file_content(stream, new_record, config, report)?;
            }
            WslWireChange::Delete { .. } => {}
        }
    }

    save_cursor_if_configured(config, cursor_seq, report.watch_mode)?;
    Ok(())
}

fn perform_handshake<S: Read + Write>(
    stream: &mut S,
    config: &SessionConfig,
    watch_mode: WslWatchMode,
) -> Result<u64> {
    let loaded_cursor = if let Some(path) = &config.cursor_path {
        HelperCursor::load(path)?
    } else {
        None
    };
    let mut cursor_seq = loaded_cursor
        .as_ref()
        .filter(|c| c.distro == config.distro)
        .map_or(0, |c| c.cursor_seq);

    let hello = WslHello {
        distro: config.distro.clone(),
        token: config.token.clone(),
        helper_version: env!("CARGO_PKG_VERSION").to_owned(),
        protocol_version: PROTOCOL_VERSION,
        cursor_seq,
        watch_mode,
    };
    write_frame(stream, MSG_WSL_HELLO, &hello.encode()?)?;

    let (kind, payload) = read_frame(stream, MAX_WSL_HANDSHAKE_BYTES)?.ok_or_else(|| {
        LodeError::Other("connection closed before receiving WslAuthResult".into())
    })?;
    if kind != MSG_WSL_AUTH_RESULT {
        return Err(LodeError::Other(format!(
            "expected MSG_WSL_AUTH_RESULT ({MSG_WSL_AUTH_RESULT}), got {kind}"
        )));
    }
    let auth = WslAuthResult::decode(&payload)?;
    if !auth.accepted {
        let reason = auth.reason.unwrap_or_else(|| "unauthorized".into());
        return Err(LodeError::Other(format!(
            "WSL bridge rejected handshake: {reason}"
        )));
    }
    cursor_seq = cursor_seq.max(auth.expected_cursor_seq);
    Ok(cursor_seq)
}

/// Runs a helper session over any `Read + Write` stream.
///
/// In `single_shot: true` mode, sends the full snapshot and waits for one
/// `MSG_WSL_BRIDGE_CMD` (`Ack`, `Shutdown`, or clean EOF) before returning.
/// In `single_shot: false` mode, streams live watcher changes and periodic
/// heartbeats until the peer closes the connection.
pub fn run_session<S: Read + Write>(
    stream: &mut S,
    config: &SessionConfig,
) -> Result<SessionReport> {
    let mut watcher = WslWatcher::start(&config.roots, config.watch_pref)?;
    let watch_mode = watcher.mode();
    let cursor_seq = perform_handshake(stream, config, watch_mode)?;

    let mut report = SessionReport {
        watch_mode,
        records_sent: 0,
        text_files_sent: 0,
        raw_docs_sent: 0,
        changes_sent: 0,
        cursor_seq,
    };

    run_full_snapshot(stream, config, &mut report)?;

    if config.single_shot {
        match read_frame(stream, MAX_WSL_CONTROL_BYTES)? {
            None => return Ok(report),
            Some((MSG_WSL_BRIDGE_CMD, payload)) => {
                let cmd = WslBridgeCommand::decode(&payload)?;
                match cmd {
                    WslBridgeCommand::Ack { cursor_seq: ack } => {
                        if ack > report.cursor_seq {
                            report.cursor_seq = ack;
                            save_cursor_if_configured(config, ack, report.watch_mode)?;
                        }
                    }
                    WslBridgeCommand::Shutdown => {}
                    WslBridgeCommand::RequestRescan => {
                        run_full_snapshot(stream, config, &mut report)?;
                    }
                    WslBridgeCommand::RequestFileBytes {
                        linux_path,
                        max_bytes,
                    } => {
                        send_requested_file_bytes(stream, &linux_path, max_bytes, config)?;
                    }
                }
            }
            Some((other, _)) => {
                return Err(LodeError::Other(format!(
                    "expected MSG_WSL_BRIDGE_CMD ({MSG_WSL_BRIDGE_CMD}), got {other}"
                )));
            }
        }
        return Ok(report);
    }

    let mut last_heartbeat = Instant::now();
    loop {
        match watcher.next_events(WATCH_POLL_INTERVAL) {
            Ok(events) if !events.is_empty() => {
                if let Err(err) = send_filtered_changes(stream, events, config, &mut report) {
                    if is_peer_closed_err(&err) {
                        return Ok(report);
                    }
                    return Err(err);
                }
                last_heartbeat = Instant::now();
            }
            Ok(_) => {
                if last_heartbeat.elapsed() >= HEARTBEAT_INTERVAL {
                    let hb = WslHelperMessage::Heartbeat {
                        cursor_seq: report.cursor_seq,
                    };
                    if let Err(err) = send_helper_message(stream, &hb) {
                        if is_peer_closed_err(&err) {
                            return Ok(report);
                        }
                        return Err(err);
                    }
                    last_heartbeat = Instant::now();
                }
            }
            Err(err) if is_fanotify_overflow_err(&err) => {
                let msg = WslHelperMessage::RescanRequired {
                    reason: err.to_string(),
                };
                if let Err(send_err) = send_helper_message(stream, &msg) {
                    if is_peer_closed_err(&send_err) {
                        return Ok(report);
                    }
                    return Err(send_err);
                }
                last_heartbeat = Instant::now();
            }
            Err(err) => return Err(err),
        }
    }
}

/// Runs a full-duplex TCP session, reading `WslBridgeCommand` frames on a
/// cloned socket reader thread so `Shutdown`, `RequestRescan`, and
/// `RequestFileBytes` are processed without blocking filesystem watching.
pub fn run_tcp_session(mut stream: TcpStream, config: &SessionConfig) -> Result<SessionReport> {
    if config.single_shot {
        return run_session(&mut stream, config);
    }

    let mut watcher = WslWatcher::start(&config.roots, config.watch_pref)?;
    let watch_mode = watcher.mode();
    let cursor_seq = perform_handshake(&mut stream, config, watch_mode)?;

    let mut report = SessionReport {
        watch_mode,
        records_sent: 0,
        text_files_sent: 0,
        raw_docs_sent: 0,
        changes_sent: 0,
        cursor_seq,
    };

    run_full_snapshot(&mut stream, config, &mut report)?;

    let mut reader_stream = stream.try_clone()?;
    let shutdown_stream = stream.try_clone()?;
    let (cmd_tx, cmd_rx) = mpsc::channel::<Result<Option<WslBridgeCommand>>>();
    let reader_handle = thread::spawn(move || {
        loop {
            match read_frame(&mut reader_stream, MAX_WSL_CONTROL_BYTES) {
                Ok(None) => {
                    let _ = cmd_tx.send(Ok(None));
                    break;
                }
                Ok(Some((MSG_WSL_BRIDGE_CMD, payload))) => {
                    let res = WslBridgeCommand::decode(&payload).map(Some);
                    let is_err = res.is_err();
                    if cmd_tx.send(res).is_err() || is_err {
                        break;
                    }
                }
                Ok(Some((other, _))) => {
                    let _ = cmd_tx.send(Err(LodeError::Other(format!(
                        "expected MSG_WSL_BRIDGE_CMD ({MSG_WSL_BRIDGE_CMD}), got {other}"
                    ))));
                    break;
                }
                Err(e) => {
                    let _ = cmd_tx.send(Err(e));
                    break;
                }
            }
        }
    });
    let _reader_guard = ReaderThreadGuard {
        shutdown_stream,
        handle: Some(reader_handle),
    };

    let mut last_heartbeat = Instant::now();
    loop {
        while let Ok(cmd_msg) = cmd_rx.try_recv() {
            match cmd_msg {
                Ok(None) | Ok(Some(WslBridgeCommand::Shutdown)) => return Ok(report),
                Ok(Some(WslBridgeCommand::Ack { cursor_seq: ack })) => {
                    if ack > report.cursor_seq {
                        report.cursor_seq = ack;
                        save_cursor_if_configured(config, ack, report.watch_mode)?;
                    }
                }
                Ok(Some(WslBridgeCommand::RequestRescan)) => {
                    run_full_snapshot(&mut stream, config, &mut report)?;
                    last_heartbeat = Instant::now();
                }
                Ok(Some(WslBridgeCommand::RequestFileBytes {
                    linux_path,
                    max_bytes,
                })) => {
                    send_requested_file_bytes(&mut stream, &linux_path, max_bytes, config)?;
                }
                Err(err) => {
                    if is_peer_closed_err(&err) {
                        return Ok(report);
                    }
                    return Err(err);
                }
            }
        }

        match watcher.next_events(WATCH_POLL_INTERVAL) {
            Ok(events) if !events.is_empty() => {
                if let Err(err) = send_filtered_changes(&mut stream, events, config, &mut report) {
                    if is_peer_closed_err(&err) {
                        return Ok(report);
                    }
                    return Err(err);
                }
                last_heartbeat = Instant::now();
            }
            Ok(_) => {
                if last_heartbeat.elapsed() >= HEARTBEAT_INTERVAL {
                    let hb = WslHelperMessage::Heartbeat {
                        cursor_seq: report.cursor_seq,
                    };
                    if let Err(err) = send_helper_message(&mut stream, &hb) {
                        if is_peer_closed_err(&err) {
                            return Ok(report);
                        }
                        return Err(err);
                    }
                    last_heartbeat = Instant::now();
                }
            }
            Err(err) if is_fanotify_overflow_err(&err) => {
                let msg = WslHelperMessage::RescanRequired {
                    reason: err.to_string(),
                };
                if let Err(send_err) = send_helper_message(&mut stream, &msg) {
                    if is_peer_closed_err(&send_err) {
                        return Ok(report);
                    }
                    return Err(send_err);
                }
                last_heartbeat = Instant::now();
            }
            Err(err) => return Err(err),
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::net::TcpListener;

    const VALID_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn single_shot_session_streams_snapshot_text_raw_doc_and_saves_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("workspace");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("readme.txt"), "hello wsl bridge").unwrap();
        std::fs::write(root.join("spec.pdf"), b"%PDF-1.4\x00binary").unwrap();
        std::fs::write(root.join("blob.bin"), b"\x00\x01\x02\x03").unwrap();
        let cursor_path = dir.path().join("cursor.json");

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let (kind, payload) = read_frame(&mut sock, MAX_WSL_HANDSHAKE_BYTES)
                .unwrap()
                .unwrap();
            assert_eq!(kind, MSG_WSL_HELLO);
            let hello = WslHello::decode(&payload).unwrap();
            assert_eq!(hello.distro, "Ubuntu-24.04");
            assert_eq!(hello.token, VALID_TOKEN);

            let auth = WslAuthResult {
                accepted: true,
                reason: None,
                expected_cursor_seq: 0,
                require_full_rescan: true,
            };
            write_frame(&mut sock, MSG_WSL_AUTH_RESULT, &auth.encode().unwrap()).unwrap();

            let mut records = Vec::new();
            let mut texts = Vec::new();
            let mut raw_docs = Vec::new();
            let mut completed_seq = None;

            while let Some((k, p)) = read_frame(&mut sock, MAX_FRAME_BYTES_TEST).unwrap() {
                match k {
                    MSG_WSL_HELPER_MSG => match WslHelperMessage::decode(&p).unwrap() {
                        WslHelperMessage::SnapshotBatch { records: batch } => {
                            records.extend(batch);
                        }
                        WslHelperMessage::TextContent {
                            linux_path, text, ..
                        } => {
                            texts.push((linux_path, text));
                        }
                        WslHelperMessage::SnapshotComplete { cursor_seq } => {
                            completed_seq = Some(cursor_seq);
                            let ack = WslBridgeCommand::Ack { cursor_seq };
                            write_frame(&mut sock, MSG_WSL_BRIDGE_CMD, &ack.encode().unwrap())
                                .unwrap();
                            break;
                        }
                        _ => {}
                    },
                    MSG_WSL_RAW_DOC => {
                        raw_docs.push(WslRawDocument::decode(&p).unwrap());
                    }
                    other => panic!("unexpected frame kind {other}"),
                }
            }

            (records, texts, raw_docs, completed_seq)
        });

        let mut stream = connect_tcp("127.0.0.1", port).unwrap();
        let cfg = SessionConfig {
            distro: "Ubuntu-24.04".into(),
            token: VALID_TOKEN.into(),
            roots: vec![root],
            exclusions: ExclusionRules::empty(),
            cursor_path: Some(cursor_path.clone()),
            watch_pref: WatchPreference::WalkOnly,
            max_text_bytes: 1024 * 1024,
            max_doc_bytes: 1024 * 1024,
            single_shot: true,
        };
        let report = run_session(&mut stream, &cfg).unwrap();
        assert_eq!(report.watch_mode, WslWatchMode::WalkOnly);
        assert_eq!(report.text_files_sent, 1);
        assert_eq!(report.raw_docs_sent, 1);
        assert_eq!(report.cursor_seq, 1);

        let (records, texts, raw_docs, completed_seq) = server.join().unwrap();
        assert_eq!(completed_seq, Some(1));
        assert!(records.iter().any(|r| r.name == "readme.txt"));
        assert!(records.iter().any(|r| r.name == "spec.pdf"));
        assert!(records.iter().any(|r| r.name == "blob.bin"));
        assert_eq!(texts.len(), 1);
        assert_eq!(texts[0].1, "hello wsl bridge");
        assert_eq!(raw_docs.len(), 1);
        assert_eq!(raw_docs[0].ext, "pdf");

        let saved = HelperCursor::load(&cursor_path).unwrap().unwrap();
        assert_eq!(saved.cursor_seq, 1);
        assert_eq!(saved.distro, "Ubuntu-24.04");
    }

    const MAX_FRAME_BYTES_TEST: usize = 64 * 1024 * 1024;

    #[test]
    fn session_fails_fast_when_auth_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = read_frame(&mut sock, MAX_WSL_HANDSHAKE_BYTES).unwrap();
            let auth = WslAuthResult {
                accepted: false,
                reason: Some("bad token".into()),
                expected_cursor_seq: 0,
                require_full_rescan: false,
            };
            write_frame(&mut sock, MSG_WSL_AUTH_RESULT, &auth.encode().unwrap()).unwrap();
        });

        let mut stream = connect_tcp("127.0.0.1", port).unwrap();
        let cfg = SessionConfig {
            distro: "Ubuntu".into(),
            token: VALID_TOKEN.into(),
            roots: vec![dir.path().to_path_buf()],
            exclusions: ExclusionRules::empty(),
            cursor_path: None,
            watch_pref: WatchPreference::WalkOnly,
            max_text_bytes: 1024 * 1024,
            max_doc_bytes: 1024 * 1024,
            single_shot: true,
        };
        let err = run_session(&mut stream, &cfg).unwrap_err();
        assert!(err.to_string().contains("bad token"));
        server.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn tcp_session_streams_live_changes_and_honors_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("live");
        std::fs::create_dir_all(&root).unwrap();
        let root_for_writer = root.clone();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = read_frame(&mut sock, MAX_WSL_HANDSHAKE_BYTES).unwrap();
            let auth = WslAuthResult {
                accepted: true,
                reason: None,
                expected_cursor_seq: 0,
                require_full_rescan: true,
            };
            write_frame(&mut sock, MSG_WSL_AUTH_RESULT, &auth.encode().unwrap()).unwrap();

            // Wait for SnapshotComplete before mutating the watched folder.
            loop {
                let (k, p) = read_frame(&mut sock, MAX_FRAME_BYTES_TEST)
                    .unwrap()
                    .unwrap();
                if k == MSG_WSL_HELPER_MSG
                    && matches!(
                        WslHelperMessage::decode(&p).unwrap(),
                        WslHelperMessage::SnapshotComplete { .. }
                    )
                {
                    break;
                }
            }

            std::fs::write(root_for_writer.join("live_note.txt"), "live content").unwrap();

            let mut saw_change = false;
            let mut saw_text = false;
            while !(saw_change && saw_text) {
                let (k, p) = read_frame(&mut sock, MAX_FRAME_BYTES_TEST)
                    .unwrap()
                    .unwrap();
                if k == MSG_WSL_HELPER_MSG {
                    match WslHelperMessage::decode(&p).unwrap() {
                        WslHelperMessage::ChangeBatch { events, .. } => {
                            if events.iter().any(|ev| {
                                matches!(ev, WslWireChange::Upsert(r) if r.name == "live_note.txt")
                            }) {
                                saw_change = true;
                            }
                        }
                        WslHelperMessage::TextContent {
                            linux_path, text, ..
                        } if linux_path.ends_with("live_note.txt") && text == "live content" => {
                            saw_text = true;
                        }
                        _ => {}
                    }
                }
            }

            write_frame(
                &mut sock,
                MSG_WSL_BRIDGE_CMD,
                &WslBridgeCommand::Shutdown.encode().unwrap(),
            )
            .unwrap();
        });

        let stream = connect_tcp("127.0.0.1", port).unwrap();
        let cfg = SessionConfig {
            distro: "Ubuntu".into(),
            token: VALID_TOKEN.into(),
            roots: vec![root],
            exclusions: ExclusionRules::empty(),
            cursor_path: None,
            watch_pref: WatchPreference::Inotify,
            max_text_bytes: 1024 * 1024,
            max_doc_bytes: 1024 * 1024,
            single_shot: false,
        };
        let report = run_tcp_session(stream, &cfg).unwrap();
        assert_eq!(report.watch_mode, WslWatchMode::Inotify);
        assert!(report.changes_sent >= 1);
        assert!(report.text_files_sent >= 1);
        server.join().unwrap();
    }

    #[test]
    fn send_file_content_falls_back_to_raw_doc_when_json_exceeds_batch_limit() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("escaped.log");
        // 1.5 MiB of U+0001 expands 6x (\u0001) to ~9 MiB JSON > MAX_WSL_BATCH_BYTES (8 MiB),
        // while remaining well under MAX_WSL_RAW_FILE_BYTES (64 MiB).
        let content = "\x01".repeat(1_500_000);
        std::fs::write(&file, &content).unwrap();

        let rec = walker::stat_record(&file).unwrap().unwrap();
        let cfg = SessionConfig {
            distro: "Ubuntu".into(),
            token: VALID_TOKEN.into(),
            roots: vec![dir.path().to_path_buf()],
            exclusions: ExclusionRules::empty(),
            cursor_path: None,
            watch_pref: WatchPreference::WalkOnly,
            max_text_bytes: MAX_WSL_BATCH_BYTES as u64,
            max_doc_bytes: MAX_WSL_RAW_FILE_BYTES as u64,
            single_shot: true,
        };
        let mut report = SessionReport {
            watch_mode: WslWatchMode::WalkOnly,
            records_sent: 0,
            text_files_sent: 0,
            raw_docs_sent: 0,
            changes_sent: 0,
            cursor_seq: 0,
        };
        let mut buf = Vec::new();
        send_file_content(&mut buf, &rec, &cfg, &mut report).unwrap();
        assert_eq!(report.text_files_sent, 0);
        assert_eq!(report.raw_docs_sent, 1);

        let mut cursor = std::io::Cursor::new(buf);
        let (kind, payload) = read_frame(&mut cursor, MAX_FRAME_BYTES_TEST)
            .unwrap()
            .unwrap();
        assert_eq!(kind, MSG_WSL_RAW_DOC);
        let doc = WslRawDocument::decode(&payload).unwrap();
        assert_eq!(doc.ext, "log");
        assert_eq!(doc.bytes.len(), 1_500_000);
    }

    #[cfg(unix)]
    #[test]
    fn send_requested_file_bytes_enforces_root_exclusions_and_traversal_guards() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        let outside = dir.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();

        let allowed = root.join("ok.txt");
        let content_excl = root.join("secret.env");
        let all_excl_dir = root.join("ignored");
        std::fs::create_dir_all(&all_excl_dir).unwrap();
        let all_excl = all_excl_dir.join("file.txt");
        let outside_file = outside.join("leak.txt");
        let symlink_file = root.join("link.txt");

        std::fs::write(&allowed, "allowed-bytes").unwrap();
        std::fs::write(&content_excl, "SECRET=123").unwrap();
        std::fs::write(&all_excl, "ignored-bytes").unwrap();
        std::fs::write(&outside_file, "outside-bytes").unwrap();
        std::os::unix::fs::symlink(&outside_file, &symlink_file).unwrap();

        let mut exclusions = ExclusionRules::empty();
        exclusions
            .add_rule("*.env", ExcludeScope::ContentOnly)
            .unwrap();
        exclusions.add_rule("ignored", ExcludeScope::All).unwrap();

        let cfg = SessionConfig {
            distro: "Ubuntu".into(),
            token: VALID_TOKEN.into(),
            roots: vec![root.clone()],
            exclusions,
            cursor_path: None,
            watch_pref: WatchPreference::WalkOnly,
            max_text_bytes: 1024 * 1024,
            max_doc_bytes: 1024 * 1024,
            single_shot: true,
        };

        let traversal = format!("{}/../outside/leak.txt", root.display());
        for rejected in [
            "relative/path.txt",
            &traversal,
            &outside_file.to_string_lossy(),
            &content_excl.to_string_lossy(),
            &all_excl.to_string_lossy(),
            &symlink_file.to_string_lossy(),
            "/proc/version",
        ] {
            let mut buf = Vec::new();
            send_requested_file_bytes(&mut buf, rejected, 1024, &cfg).unwrap();
            assert!(
                buf.is_empty(),
                "expected {rejected} to be rejected by send_requested_file_bytes"
            );
        }

        let mut ok_buf = Vec::new();
        send_requested_file_bytes(&mut ok_buf, &allowed.to_string_lossy(), 1024, &cfg).unwrap();
        assert!(!ok_buf.is_empty());
        let mut cursor = std::io::Cursor::new(ok_buf);
        let (kind, payload) = read_frame(&mut cursor, MAX_FRAME_BYTES_TEST)
            .unwrap()
            .unwrap();
        assert_eq!(kind, MSG_WSL_RAW_DOC);
        let doc = WslRawDocument::decode(&payload).unwrap();
        assert_eq!(doc.bytes, b"allowed-bytes");
    }
}
