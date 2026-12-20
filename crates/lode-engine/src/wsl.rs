//! Windows-side WSL2 bridge: path mapping, passive distro probing, direct
//! index ingestion (never touching `\\wsl.localhost`), and authenticated TCP
//! bridge server for `lode-wsl-helper`.

use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use lode_content_index::DEFAULT_MAX_DECOMPRESSED_DOC_BYTES;
use lode_core::{
    ChangeEvent, Checkpoint, DocId, ExtractedDocument, LodeError, Result, SkipReason, SkippedEntry,
    SourceId, SourceKind, VolumeRecord,
};
use lode_fallback::ExcludeScope;
use lode_ipc::wsl::{
    MAX_WSL_BATCH_BYTES, MAX_WSL_HANDSHAKE_BYTES, MAX_WSL_RAW_FILE_BYTES, MSG_WSL_AUTH_RESULT,
    MSG_WSL_BRIDGE_CMD, MSG_WSL_HELLO, MSG_WSL_HELPER_MSG, MSG_WSL_RAW_DOC, WslAuthResult,
    WslBridgeCommand, WslHello, WslHelperMessage, WslRawDocument, WslWatchMode, WslWireChange,
    WslWireRecord, constant_time_eq, validate_distro_name, validate_linux_path, validate_token,
};
use lode_ipc::{read_frame, write_frame};

use crate::{ApplySummary, Engine};

const WSL_UNC_PREFIX: &str = r"\\wsl.localhost\";
const DUMMY_AUTH_TOKEN: &[u8] = b"000000000000000000000000000000000000000000000000";
const DEFAULT_WSL_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

enum WslPathMap {
    Mapped(PathBuf),
    UnsupportedBackslash,
}

fn map_wsl_display_path(distro: &str, linux_path: &str) -> Result<WslPathMap> {
    validate_distro_name(distro)?;
    validate_linux_path(linux_path)?;

    let mut out = format!("{WSL_UNC_PREFIX}{distro}");
    if linux_path != "/" {
        for seg in linux_path.split('/').filter(|s| !s.is_empty()) {
            if seg == "." || seg == ".." {
                return Err(LodeError::Other(format!(
                    "WSL linux_path contains traversal segment '{seg}': '{linux_path}'"
                )));
            }
            if seg.contains('\\') {
                return Ok(WslPathMap::UnsupportedBackslash);
            }
            out.push('\\');
            out.push_str(seg);
        }
    }
    Ok(WslPathMap::Mapped(PathBuf::from(out)))
}

/// Maps a validated WSL distro name to its Windows UNC root `\\wsl.localhost\<distro>`.
pub fn wsl_root_path(distro: &str) -> Result<PathBuf> {
    validate_distro_name(distro)?;
    Ok(PathBuf::from(format!("{WSL_UNC_PREFIX}{distro}")))
}

/// Maps a validated WSL distro and Linux absolute path to a Windows display path
/// under `\\wsl.localhost\<distro>`, joining segments with `\` consistently on
/// both Windows and Linux hosts.
pub fn wsl_display_path(distro: &str, linux_path: &str) -> Result<PathBuf> {
    match map_wsl_display_path(distro, linux_path)? {
        WslPathMap::Mapped(path) => Ok(path),
        WslPathMap::UnsupportedBackslash => Err(LodeError::Other(format!(
            "WSL linux_path contains forbidden backslash: '{linux_path}'"
        ))),
    }
}

/// Returns the Windows-style parent display path for a `\\wsl.localhost\<distro>\...`
/// path, or `None` for the distro root itself.
pub fn wsl_parent_path(display: &Path) -> Option<PathBuf> {
    let s = display.to_str()?;
    let rest = s.strip_prefix(WSL_UNC_PREFIX)?;
    let idx = rest.rfind('\\')?;
    if idx == 0 {
        return None;
    }
    Some(PathBuf::from(&s[..WSL_UNC_PREFIX.len() + idx]))
}

fn parse_wsl_root_distro(root: &Path) -> Option<&str> {
    let s = root.to_str()?;
    let prefix_len = WSL_UNC_PREFIX.len();
    let head = s.get(..prefix_len)?;
    if !head.eq_ignore_ascii_case(WSL_UNC_PREFIX) {
        return None;
    }
    let distro = s[prefix_len..].trim_end_matches(['\\', '/']);
    if distro.is_empty() || distro.contains(['\\', '/']) {
        return None;
    }
    validate_distro_name(distro).ok()?;
    Some(distro)
}

fn decode_utf16le_lossy(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Decodes raw stdout from `wsl.exe --list --running --quiet` (UTF-16LE with or
/// without BOM, or UTF-8 fallback), stripping BOM and empty lines.
pub fn decode_wsl_list_output(bytes: &[u8]) -> HashSet<String> {
    if bytes.is_empty() {
        return HashSet::new();
    }
    let text = if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        decode_utf16le_lossy(rest)
    } else if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        String::from_utf8_lossy(rest).into_owned()
    } else if bytes.len().is_multiple_of(2) && bytes.contains(&0x00) {
        decode_utf16le_lossy(bytes)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };

    let mut out = HashSet::new();
    for line in text.lines() {
        let trimmed =
            line.trim_matches(|c: char| c == '\u{feff}' || c == '\0' || c.is_whitespace());
        if !trimmed.is_empty() {
            out.insert(trimmed.to_string());
        }
    }
    out
}

/// Passive probe for currently running WSL2 distros. Implementations MUST NOT
/// boot or wake stopped distros.
pub trait WslDistroProbe: Send + Sync {
    fn running_distros(&self) -> Result<HashSet<String>>;
}

/// Test/in-memory [`WslDistroProbe`] returning a fixed set of running distro names.
#[derive(Debug, Clone, Default)]
pub struct MockWslProbe {
    pub running: HashSet<String>,
}

impl MockWslProbe {
    pub fn new(running: HashSet<String>) -> Self {
        Self { running }
    }
}

impl WslDistroProbe for MockWslProbe {
    fn running_distros(&self) -> Result<HashSet<String>> {
        Ok(self.running.clone())
    }
}

/// Windows passive probe invoking `wsl.exe --list --running --quiet`.
#[cfg(windows)]
#[derive(Debug, Clone, Copy, Default)]
pub struct PassiveWslProbe;

#[cfg(windows)]
impl WslDistroProbe for PassiveWslProbe {
    fn running_distros(&self) -> Result<HashSet<String>> {
        let output = std::process::Command::new("wsl.exe")
            .args(["--list", "--running", "--quiet"])
            .output()
            .map_err(LodeError::Io)?;
        if !output.status.success() {
            return Err(LodeError::Other(format!(
                "wsl.exe --list --running --quiet failed with {}",
                output.status
            )));
        }
        Ok(decode_wsl_list_output(&output.stdout))
    }
}

/// Configuration for [`WslBridgeServer`].
#[derive(Debug, Clone, Default)]
pub struct WslBridgeConfig {
    /// Keyed by lowercase distro name -> `(display_name, token)`.
    tokens: HashMap<String, (String, String)>,
    pub mark_stale_on_disconnect: bool,
}

impl WslBridgeConfig {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register_distro(&mut self, distro: &str, token: &str) -> Result<()> {
        validate_distro_name(distro)?;
        validate_token(token)?;
        self.tokens.insert(
            distro.to_ascii_lowercase(),
            (distro.to_string(), token.to_string()),
        );
        Ok(())
    }
}

/// Per-distro bridge connection state tracked by [`WslBridgeServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDistroState {
    pub distro: String,
    pub last_cursor_seq: u64,
    pub watch_mode: Option<WslWatchMode>,
    pub connected: bool,
}

/// Summary returned when a WSL helper session closes cleanly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslSessionSummary {
    pub distro: String,
    pub watch_mode: WslWatchMode,
    pub records_upserted: usize,
    pub changes_applied: usize,
    pub text_docs_indexed: usize,
    pub raw_docs_indexed: usize,
    pub raw_docs_skipped: usize,
    pub last_cursor_seq: u64,
}

fn send_auth_result<S: Write>(stream: &mut S, result: &WslAuthResult) -> Result<()> {
    let payload = result.encode()?;
    write_frame(stream, MSG_WSL_AUTH_RESULT, &payload)
}

fn send_auth_reject<S: Write>(stream: &mut S) {
    let reject = WslAuthResult {
        accepted: false,
        reason: Some("unauthorized".into()),
        expected_cursor_seq: 0,
        require_full_rescan: false,
    };
    let _ = send_auth_result(stream, &reject);
}

fn send_bridge_command<S: Write>(stream: &mut S, cmd: &WslBridgeCommand) -> Result<()> {
    let payload = cmd.encode()?;
    write_frame(stream, MSG_WSL_BRIDGE_CMD, &payload)
}

/// Authenticated framed-stream bridge server for `lode-wsl-helper`.
pub struct WslBridgeServer {
    config: WslBridgeConfig,
    states: Mutex<HashMap<String, WslDistroState>>,
}

impl WslBridgeServer {
    pub fn new(config: WslBridgeConfig) -> Self {
        Self {
            config,
            states: Mutex::new(HashMap::new()),
        }
    }

    pub fn distro_state(&self, distro: &str) -> Option<WslDistroState> {
        let key = distro.to_ascii_lowercase();
        self.states
            .lock()
            .ok()
            .and_then(|map| map.get(&key).cloned())
    }

    fn update_distro_state<F>(&self, distro: &str, f: F)
    where
        F: FnOnce(&mut WslDistroState),
    {
        let key = distro.to_ascii_lowercase();
        if let Ok(mut map) = self.states.lock() {
            let entry = map.entry(key).or_insert_with(|| WslDistroState {
                distro: distro.to_string(),
                last_cursor_seq: 0,
                watch_mode: None,
                connected: false,
            });
            f(entry);
        }
    }

    /// Reads and validates a single [`WslHello`] handshake frame using
    /// constant-time token comparison. Sends a generic `"unauthorized"`
    /// [`WslAuthResult`] on authentication/protocol failure.
    pub fn authenticate_stream<S: Read + Write>(&self, stream: &mut S) -> Result<WslHello> {
        let frame = match read_frame(stream, MAX_WSL_HANDSHAKE_BYTES) {
            Ok(Some(f)) => f,
            Ok(None) => {
                return Err(LodeError::Io(std::io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "WSL bridge stream closed before handshake",
                )));
            }
            Err(err) => {
                if !matches!(err, LodeError::Io(_)) {
                    send_auth_reject(stream);
                }
                return Err(err);
            }
        };

        let (kind, payload) = frame;
        if kind != MSG_WSL_HELLO {
            send_auth_reject(stream);
            return Err(LodeError::Other(format!(
                "unexpected WSL handshake frame kind {kind} (expected {MSG_WSL_HELLO})"
            )));
        }

        let mut hello = match WslHello::decode(&payload) {
            Ok(h) => h,
            Err(err) => {
                send_auth_reject(stream);
                return Err(err);
            }
        };

        // Always perform constant-time comparison even when the distro is unknown
        // so timing cannot distinguish unknown distro from bad token.
        let distro_key = hello.distro.to_ascii_lowercase();
        let (registered, expected_bytes, canonical_distro) =
            match self.config.tokens.get(&distro_key) {
                Some((display_name, tok)) => (true, tok.as_bytes(), Some(display_name.clone())),
                None => (false, DUMMY_AUTH_TOKEN, None),
            };
        let token_ok = constant_time_eq(hello.token.as_bytes(), expected_bytes);
        if !(registered && token_ok) {
            send_auth_reject(stream);
            return Err(LodeError::Other("unauthorized WSL bridge client".into()));
        }

        if let Some(display_name) = canonical_distro {
            hello.distro = display_name;
        }
        Ok(hello)
    }

    /// Authenticates a helper connection, registers its distro, dispatches
    /// streamed metadata/change/content/raw-document frames into `engine`,
    /// and returns a [`WslSessionSummary`] on clean EOF.
    pub fn serve_session<S: Read + Write>(
        &self,
        stream: &mut S,
        engine: &mut Engine,
    ) -> Result<WslSessionSummary> {
        let hello = self.authenticate_stream(stream)?;
        self.serve_authenticated_session(stream, engine, hello)
    }

    /// Applies a post-handshake idle read timeout to a helper [`TcpStream`].
    pub fn set_session_idle_timeout(stream: &TcpStream, timeout: Option<Duration>) -> Result<()> {
        stream.set_read_timeout(timeout).map_err(LodeError::Io)
    }

    /// Serves a [`TcpStream`] helper session, keeping the listener's
    /// handshake timeout for authentication and then switching to
    /// `idle_timeout` for the streaming session loop.
    pub fn serve_tcp_session(
        &self,
        stream: &mut TcpStream,
        engine: &mut Engine,
        idle_timeout: Option<Duration>,
    ) -> Result<WslSessionSummary> {
        let hello = self.authenticate_stream(stream)?;
        Self::set_session_idle_timeout(stream, idle_timeout)?;
        self.serve_authenticated_session(stream, engine, hello)
    }

    fn serve_authenticated_session<S: Read + Write>(
        &self,
        stream: &mut S,
        engine: &mut Engine,
        hello: WslHello,
    ) -> Result<WslSessionSummary> {
        let distro = hello.distro.clone();

        let expected_cursor_seq = engine.wsl_cursor_seq(&distro);
        let require_full_rescan =
            expected_cursor_seq == 0 || hello.cursor_seq < expected_cursor_seq;
        send_auth_result(
            stream,
            &WslAuthResult {
                accepted: true,
                reason: None,
                expected_cursor_seq,
                require_full_rescan,
            },
        )?;

        engine.register_wsl_distro(&distro)?;

        let mut summary = WslSessionSummary {
            distro: distro.clone(),
            watch_mode: hello.watch_mode,
            records_upserted: 0,
            changes_applied: 0,
            text_docs_indexed: 0,
            raw_docs_indexed: 0,
            raw_docs_skipped: 0,
            last_cursor_seq: expected_cursor_seq,
        };

        self.update_distro_state(&distro, |st| {
            st.connected = true;
            st.watch_mode = Some(hello.watch_mode);
            st.last_cursor_seq = expected_cursor_seq;
        });

        let result = self.run_session_loop(stream, engine, &distro, &mut summary);

        self.update_distro_state(&distro, |st| {
            st.connected = false;
            st.last_cursor_seq = summary.last_cursor_seq;
        });

        if self.config.mark_stale_on_disconnect {
            let _ = engine.mark_wsl_distro_stale(&distro, true);
        }
        result?;
        Ok(summary)
    }

    fn run_session_loop<S: Read + Write>(
        &self,
        stream: &mut S,
        engine: &mut Engine,
        distro: &str,
        summary: &mut WslSessionSummary,
    ) -> Result<()> {
        let max_session_frame = (MAX_WSL_RAW_FILE_BYTES + 8192).max(MAX_WSL_BATCH_BYTES);
        let mut snapshot_seen_paths: HashSet<PathBuf> = HashSet::new();

        while let Some((kind, payload)) = read_frame(stream, max_session_frame)? {
            match kind {
                MSG_WSL_HELPER_MSG => {
                    if payload.len() > MAX_WSL_BATCH_BYTES {
                        return Err(LodeError::Other(format!(
                            "WSL helper message {} bytes exceeds {MAX_WSL_BATCH_BYTES}",
                            payload.len()
                        )));
                    }
                    let msg = WslHelperMessage::decode(&payload)?;
                    match msg {
                        WslHelperMessage::SnapshotBatch { records } => {
                            for rec in &records {
                                if let WslPathMap::Mapped(path) =
                                    map_wsl_display_path(distro, &rec.linux_path)?
                                {
                                    snapshot_seen_paths.insert(path);
                                }
                            }
                            summary.records_upserted +=
                                engine.upsert_wsl_records(distro, &records)?;
                        }
                        WslHelperMessage::SnapshotComplete { cursor_seq } => {
                            let seen = std::mem::take(&mut snapshot_seen_paths);
                            let _ = engine.finish_wsl_snapshot(distro, &seen, cursor_seq)?;
                            summary.last_cursor_seq = cursor_seq;
                            self.update_distro_state(distro, |st| {
                                st.last_cursor_seq = cursor_seq;
                            });
                            send_bridge_command(stream, &WslBridgeCommand::Ack { cursor_seq })?;
                        }
                        WslHelperMessage::ChangeBatch { cursor_seq, events } => {
                            let apply = engine.ingest_wsl_changes(distro, &events, cursor_seq)?;
                            summary.changes_applied +=
                                apply.upserted + apply.renamed + apply.deleted;
                            summary.last_cursor_seq = cursor_seq;
                            self.update_distro_state(distro, |st| {
                                st.last_cursor_seq = cursor_seq;
                            });
                            send_bridge_command(stream, &WslBridgeCommand::Ack { cursor_seq })?;
                        }
                        WslHelperMessage::TextContent {
                            linux_path, text, ..
                        } => {
                            if engine.ingest_wsl_text_content(distro, &linux_path, &text)? {
                                summary.text_docs_indexed += 1;
                            }
                        }
                        WslHelperMessage::Heartbeat { cursor_seq } => {
                            summary.last_cursor_seq = summary.last_cursor_seq.max(cursor_seq);
                            self.update_distro_state(distro, |st| {
                                st.last_cursor_seq = st.last_cursor_seq.max(cursor_seq);
                            });
                            send_bridge_command(stream, &WslBridgeCommand::Ack { cursor_seq })?;
                        }
                        WslHelperMessage::RescanRequired { .. } => {
                            snapshot_seen_paths.clear();
                            send_bridge_command(stream, &WslBridgeCommand::RequestRescan)?;
                        }
                    }
                }
                MSG_WSL_RAW_DOC => {
                    if payload.len() > MAX_WSL_RAW_FILE_BYTES + 8192 {
                        return Err(LodeError::Other(format!(
                            "WSL raw doc frame {} bytes exceeds cap",
                            payload.len()
                        )));
                    }
                    let raw = WslRawDocument::decode(&payload)?;
                    if engine.ingest_wsl_raw_document(
                        distro,
                        &raw.linux_path,
                        &raw.ext,
                        &raw.bytes,
                    )? {
                        summary.raw_docs_indexed += 1;
                    } else {
                        summary.raw_docs_skipped += 1;
                    }
                }
                other => {
                    return Err(LodeError::Other(format!(
                        "unexpected WSL session frame kind {other}"
                    )));
                }
            }
        }
        Ok(())
    }
}

/// Loopback/TCP listener wrapper for the Windows-side WSL bridge.
pub struct WslTcpListener {
    inner: TcpListener,
    handshake_timeout: Option<Duration>,
}

impl WslTcpListener {
    pub fn bind(addr: SocketAddr) -> Result<Self> {
        let inner = TcpListener::bind(addr).map_err(LodeError::Io)?;
        Ok(Self {
            inner,
            handshake_timeout: Some(DEFAULT_WSL_HANDSHAKE_TIMEOUT),
        })
    }

    /// Configures the read timeout applied to newly accepted sockets during
    /// [`Self::accept`] (defaults to 10 seconds).
    pub fn set_handshake_timeout(&mut self, timeout: Option<Duration>) {
        self.handshake_timeout = timeout;
    }

    pub fn local_addr(&self) -> Result<SocketAddr> {
        self.inner.local_addr().map_err(LodeError::Io)
    }

    pub fn accept(&self) -> Result<(TcpStream, SocketAddr)> {
        self.accept_with_timeout(self.handshake_timeout)
    }

    pub fn accept_with_timeout(
        &self,
        timeout: Option<Duration>,
    ) -> Result<(TcpStream, SocketAddr)> {
        let (stream, addr) = self.inner.accept().map_err(LodeError::Io)?;
        stream.set_read_timeout(timeout).map_err(LodeError::Io)?;
        Ok((stream, addr))
    }
}

fn wsl_checkpoint_id(distro: &str) -> String {
    format!("wsl:{}", distro.to_ascii_lowercase())
}

fn wsl_wire_to_volume_record(
    distro: &str,
    source_id: SourceId,
    rec: &WslWireRecord,
) -> Result<Option<VolumeRecord>> {
    rec.validate()?;
    let path = match map_wsl_display_path(distro, &rec.linux_path)? {
        WslPathMap::Mapped(path) => path,
        WslPathMap::UnsupportedBackslash => return Ok(None),
    };
    let name = if rec.name.is_empty() && rec.linux_path == "/" {
        distro.to_string()
    } else {
        rec.name.clone()
    };
    // Store `parent_path: None` so `NameIndex::insert_record` keeps the exact
    // `\\wsl.localhost\<distro>\...` display path in `root_paths`, ensuring
    // `doc_id_for_path` and `meta.path` roundtrip identically on Linux and Windows.
    Ok(Some(VolumeRecord {
        path,
        parent_path: None,
        name,
        size: rec.size,
        mtime_ms: rec.mtime_ms,
        is_dir: rec.is_dir,
        is_reparse: rec.is_symlink,
        source_id,
        source_kind: SourceKind::Wsl,
    }))
}

fn strip_wsl_descendant_suffix<'a>(parent: &str, candidate: &'a str) -> Option<&'a str> {
    let p = parent.trim_end_matches(['\\', '/']);
    let rest = candidate.strip_prefix(p)?;
    let suffix = rest.strip_prefix(['\\', '/'])?;
    if suffix.is_empty() {
        None
    } else {
        Some(suffix)
    }
}

impl Engine {
    fn canonical_wsl_distro(&self, source_id: SourceId, fallback: &str) -> String {
        self.roots
            .get(usize::from(source_id.0))
            .and_then(|r| parse_wsl_root_distro(r))
            .unwrap_or(fallback)
            .to_string()
    }

    fn record_wsl_backslash_skip(&mut self, distro: &str, linux_path: &str) {
        self.record_skip(SkippedEntry {
            path: PathBuf::from(format!("wsl:{distro}:{linux_path}")),
            reason: SkipReason::UnsupportedFormat,
            detail: Some("Linux path segment contains '\\'".into()),
        });
    }

    fn find_wsl_distro_root(&self, distro: &str) -> Result<Option<SourceId>> {
        let root = wsl_root_path(distro)?;
        let root_lower = root.to_string_lossy().to_ascii_lowercase();
        Ok(self
            .roots
            .iter()
            .position(|r| r.to_string_lossy().to_ascii_lowercase() == root_lower)
            .and_then(|idx| u16::try_from(idx).ok())
            .map(SourceId))
    }

    fn wsl_cursor_seq(&self, distro: &str) -> u64 {
        let id = wsl_checkpoint_id(distro);
        self.checkpoints
            .iter()
            .find(|cp| cp.volume_id == id)
            .map_or(0, |cp| cp.cursor)
    }

    /// Registers `distro` (`\\wsl.localhost\<distro>`) in `self.roots` if not
    /// already present (matched case-insensitively), returning its [`SourceId`].
    pub fn register_wsl_distro(&mut self, distro: &str) -> Result<SourceId> {
        let root = wsl_root_path(distro)?;
        if let Some(existing) = self.find_wsl_distro_root(distro)? {
            return Ok(existing);
        }
        let id = SourceId(
            u16::try_from(self.roots.len())
                .map_err(|_| LodeError::Other("too many indexed roots (max 65535)".into()))?,
        );
        self.roots.push(root);
        Ok(id)
    }

    /// Upserts a batch of [`WslWireRecord`] items into `NameIndex` for `distro`
    /// without touching `\\wsl.localhost`.
    pub fn upsert_wsl_records(&mut self, distro: &str, records: &[WslWireRecord]) -> Result<usize> {
        let source_id = self.register_wsl_distro(distro)?;
        let canonical = self.canonical_wsl_distro(source_id, distro);
        let mut converted = Vec::with_capacity(records.len());
        for rec in records {
            match wsl_wire_to_volume_record(&canonical, source_id, rec)? {
                Some(vol_rec) => converted.push(vol_rec),
                None => self.record_wsl_backslash_skip(&canonical, &rec.linux_path),
            }
        }

        let mut count = 0usize;
        for vol_rec in &converted {
            if self.config.exclusions.match_path(&vol_rec.path) == Some(ExcludeScope::All) {
                let _ = self.remove_indexed_path(source_id, &vol_rec.path);
                continue;
            }
            let (old_id, _doc_id) = self.names.upsert_record(vol_rec);
            if let Some(prev) = old_id {
                self.contents.remove_doc(prev);
                self.text_cache.remove(prev);
            }
            count += 1;
        }
        Ok(count)
    }

    /// Completes a streaming WSL snapshot by tombstoning prior docs for `distro`
    /// absent from `seen_paths`, clearing the distro's stale flag, and recording
    /// `cursor_seq`.
    pub fn finish_wsl_snapshot(
        &mut self,
        distro: &str,
        seen_paths: &HashSet<PathBuf>,
        cursor_seq: u64,
    ) -> Result<usize> {
        let source_id = self.register_wsl_distro(distro)?;
        let mut tombstoned = 0usize;
        for (old_id, old_path) in self.names.source_doc_ids(source_id) {
            if !seen_paths.contains(&old_path) {
                let removed = self.names.remove_path(source_id, &old_path);
                self.contents.remove_doc(old_id);
                self.text_cache.remove(old_id);
                self.contents.remove_docs(&removed);
                for &rid in &removed {
                    self.text_cache.remove(rid);
                }
                tombstoned += removed.len();
            }
        }
        self.names.set_source_stale(source_id, false);
        self.upsert_checkpoint(Checkpoint {
            volume_id: wsl_checkpoint_id(distro),
            journal_id: 0,
            cursor: cursor_seq,
        });
        Ok(tombstoned)
    }

    /// Convenience single-slice snapshot ingestion combining
    /// [`Self::upsert_wsl_records`] and [`Self::finish_wsl_snapshot`].
    pub fn ingest_wsl_snapshot(
        &mut self,
        distro: &str,
        records: &[WslWireRecord],
        cursor_seq: u64,
    ) -> Result<usize> {
        let source_id = self.register_wsl_distro(distro)?;
        let canonical = self.canonical_wsl_distro(source_id, distro);
        let mut seen_paths = HashSet::with_capacity(records.len());
        for rec in records {
            if let WslPathMap::Mapped(path) = map_wsl_display_path(&canonical, &rec.linux_path)? {
                seen_paths.insert(path);
            }
        }
        let upserted = self.upsert_wsl_records(&canonical, records)?;
        let _tombstoned = self.finish_wsl_snapshot(&canonical, &seen_paths, cursor_seq)?;
        Ok(upserted)
    }

    /// Applies incremental WSL metadata changes directly to `self.names`,
    /// `self.contents`, and `self.text_cache` without touching `\\wsl.localhost`,
    /// and clears the distro's stale flag.
    pub fn ingest_wsl_changes(
        &mut self,
        distro: &str,
        events: &[WslWireChange],
        cursor_seq: u64,
    ) -> Result<ApplySummary> {
        let source_id = self.register_wsl_distro(distro)?;
        let canonical = self.canonical_wsl_distro(source_id, distro);
        let mut converted = Vec::with_capacity(events.len());
        for ev in events {
            ev.validate()?;
            let mapped = match ev {
                WslWireChange::Upsert(rec) => {
                    match wsl_wire_to_volume_record(&canonical, source_id, rec)? {
                        Some(vol_rec) => ChangeEvent::Upsert(vol_rec),
                        None => {
                            self.record_wsl_backslash_skip(&canonical, &rec.linux_path);
                            continue;
                        }
                    }
                }
                WslWireChange::Rename {
                    old_linux_path,
                    new_record,
                } => {
                    let old_mapped = map_wsl_display_path(&canonical, old_linux_path)?;
                    let new_mapped = wsl_wire_to_volume_record(&canonical, source_id, new_record)?;
                    match (old_mapped, new_mapped) {
                        (WslPathMap::Mapped(old_path), Some(vol_rec)) => ChangeEvent::Rename {
                            old_path,
                            new_record: vol_rec,
                        },
                        (WslPathMap::Mapped(old_path), None) => {
                            self.record_wsl_backslash_skip(&canonical, &new_record.linux_path);
                            ChangeEvent::Delete { path: old_path }
                        }
                        (WslPathMap::UnsupportedBackslash, Some(vol_rec)) => {
                            self.record_wsl_backslash_skip(&canonical, old_linux_path);
                            ChangeEvent::Upsert(vol_rec)
                        }
                        (WslPathMap::UnsupportedBackslash, None) => {
                            self.record_wsl_backslash_skip(&canonical, &new_record.linux_path);
                            continue;
                        }
                    }
                }
                WslWireChange::Delete { linux_path } => {
                    match map_wsl_display_path(&canonical, linux_path)? {
                        WslPathMap::Mapped(path) => ChangeEvent::Delete { path },
                        WslPathMap::UnsupportedBackslash => continue,
                    }
                }
            };
            converted.push(mapped);
        }

        let max_decompressed = usize::try_from(self.parser_limits.max_decompressed_total_bytes)
            .unwrap_or(DEFAULT_MAX_DECOMPRESSED_DOC_BYTES);
        let mut summary = ApplySummary::default();

        for ev in converted {
            match ev {
                ChangeEvent::Delete { path } => {
                    summary.deleted += self.remove_indexed_path(source_id, &path);
                }
                ChangeEvent::Upsert(rec) => {
                    if self.config.exclusions.match_path(&rec.path) == Some(ExcludeScope::All) {
                        summary.deleted += self.remove_indexed_path(source_id, &rec.path);
                        continue;
                    }
                    let (old_id, _doc_id) = self.names.upsert_record(&rec);
                    if let Some(prev) = old_id {
                        self.contents.remove_doc(prev);
                        self.text_cache.remove(prev);
                    }
                    summary.upserted += 1;
                }
                ChangeEvent::Rename {
                    old_path,
                    new_record,
                } => {
                    if self.config.exclusions.match_path(&new_record.path)
                        == Some(ExcludeScope::All)
                    {
                        summary.deleted += self.remove_indexed_path(source_id, &old_path);
                        summary.deleted += self.remove_indexed_path(source_id, &new_record.path);
                        continue;
                    }
                    self.apply_wsl_rename(source_id, &old_path, &new_record, max_decompressed);
                    summary.renamed += 1;
                }
                ChangeEvent::SecurityChanged { .. } => {}
            }
        }

        self.names.set_source_stale(source_id, false);
        self.upsert_checkpoint(Checkpoint {
            volume_id: wsl_checkpoint_id(distro),
            journal_id: 0,
            cursor: cursor_seq,
        });
        Ok(summary)
    }

    fn apply_wsl_rename(
        &mut self,
        source_id: SourceId,
        old_path: &Path,
        new_record: &VolumeRecord,
        max_decompressed: usize,
    ) {
        let old_id = self.names.doc_id_for_path(source_id, old_path);
        let old_is_dir = old_id
            .and_then(|id| self.names.meta(id))
            .is_some_and(|m| m.is_dir);

        if !old_is_dir && !new_record.is_dir {
            let cached = old_id.and_then(|id| {
                self.text_cache
                    .get_document(id, max_decompressed)
                    .ok()
                    .flatten()
            });
            let rename = self
                .names
                .rename_path_detailed(source_id, old_path, new_record);
            self.contents.remove_docs(&rename.tombstoned);
            for &rid in &rename.tombstoned {
                self.text_cache.remove(rid);
            }
            if let Some(doc) = cached {
                self.contents.index_text(rename.new_root_id, &doc.text);
                self.text_cache.insert_document(rename.new_root_id, &doc);
            }
            return;
        }

        // For directory renames, rewrite descendants with `parent_path: None`
        // and `\` separators so `NameIndex::full_path` stays identical on Linux & Windows.
        let old_str = old_path.to_string_lossy();
        let new_root_str = new_record
            .path
            .to_string_lossy()
            .trim_end_matches(['\\', '/'])
            .to_string();
        let mut descendants: Vec<(VolumeRecord, Option<ExtractedDocument>)> = Vec::new();
        for (desc_id, desc_path) in self.names.source_doc_ids(source_id) {
            let desc_str = desc_path.to_string_lossy();
            let Some(suffix) = strip_wsl_descendant_suffix(&old_str, &desc_str) else {
                continue;
            };
            let Some(meta) = self.names.meta(desc_id) else {
                continue;
            };
            let suffix_win = suffix.replace('/', "\\");
            let new_desc_path = PathBuf::from(format!("{new_root_str}\\{suffix_win}"));
            let cached = self
                .text_cache
                .get_document(desc_id, max_decompressed)
                .ok()
                .flatten();
            descendants.push((
                VolumeRecord {
                    path: new_desc_path,
                    parent_path: None,
                    name: meta.name,
                    size: meta.size,
                    mtime_ms: meta.mtime_ms,
                    is_dir: meta.is_dir,
                    is_reparse: meta.is_reparse,
                    source_id,
                    source_kind: SourceKind::Wsl,
                },
                cached,
            ));
        }

        let _ = self.remove_indexed_path(source_id, old_path);
        let _ = self.remove_indexed_path(source_id, &new_record.path);
        let _ = self.names.upsert_record(new_record);

        for (desc_rec, cached) in descendants {
            if self.config.exclusions.match_path(&desc_rec.path) == Some(ExcludeScope::All) {
                continue;
            }
            let (prev_id, new_desc_id) = self.names.upsert_record(&desc_rec);
            if let Some(prev) = prev_id {
                self.contents.remove_doc(prev);
                self.text_cache.remove(prev);
            }
            if let Some(doc) = cached {
                self.contents.index_text(new_desc_id, &doc.text);
                self.text_cache.insert_document(new_desc_id, &doc);
            }
        }
    }

    fn index_wsl_extracted_doc(
        &mut self,
        source_id: SourceId,
        display: &Path,
        mut doc_id: DocId,
        doc: ExtractedDocument,
    ) {
        if self.contents.contains_doc(doc_id)
            && let Some(meta) = self.names.meta(doc_id)
        {
            let rec = VolumeRecord {
                path: display.to_path_buf(),
                parent_path: None,
                name: meta.name,
                size: meta.size,
                mtime_ms: meta.mtime_ms,
                is_dir: meta.is_dir,
                is_reparse: meta.is_reparse,
                source_id,
                source_kind: SourceKind::Wsl,
            };
            let (old_id, new_id) = self.names.upsert_record(&rec);
            if let Some(prev) = old_id {
                self.contents.remove_doc(prev);
                self.text_cache.remove(prev);
            }
            doc_id = new_id;
        }
        self.contents.index_text(doc_id, &doc.text);
        self.text_cache.insert_document(doc_id, &doc);
    }

    /// Indexes plain-text content pushed by `lode-wsl-helper` for an existing
    /// WSL file record, storing it in `self.text_cache` (with empty `spans` so
    /// [`lode_content_index::CompiledMatcher::verify_document`] computes 1-based
    /// line/col locations) and NEVER reading from `\\wsl.localhost`.
    pub fn ingest_wsl_text_content(
        &mut self,
        distro: &str,
        linux_path: &str,
        text: &str,
    ) -> Result<bool> {
        let Some(source_id) = self.find_wsl_distro_root(distro)? else {
            let _ = map_wsl_display_path(distro, linux_path)?;
            return Ok(false);
        };
        let canonical = self.canonical_wsl_distro(source_id, distro);
        let display = match map_wsl_display_path(&canonical, linux_path)? {
            WslPathMap::Mapped(path) => path,
            WslPathMap::UnsupportedBackslash => {
                self.record_wsl_backslash_skip(&canonical, linux_path);
                return Ok(false);
            }
        };
        let Some(doc_id) = self.names.doc_id_for_path(source_id, &display) else {
            return Ok(false);
        };
        if matches!(
            self.config.exclusions.match_path(&display),
            Some(ExcludeScope::ContentOnly | ExcludeScope::All)
        ) {
            self.record_skip(SkippedEntry {
                path: display,
                reason: SkipReason::ExcludedByRule,
                detail: Some("content excluded by rule".into()),
            });
            return Ok(false);
        }

        let doc = ExtractedDocument {
            text: text.to_owned(),
            spans: Vec::new(),
        };
        self.index_wsl_extracted_doc(source_id, &display, doc_id, doc);
        Ok(true)
    }

    /// Parses untrusted raw document bytes pushed from WSL inside `self.sandbox`
    /// on the Windows side, indexing extracted text + spans or recording a skip
    /// entry on failure.
    pub fn ingest_wsl_raw_document(
        &mut self,
        distro: &str,
        linux_path: &str,
        ext: &str,
        bytes: &[u8],
    ) -> Result<bool> {
        let Some(source_id) = self.find_wsl_distro_root(distro)? else {
            let _ = map_wsl_display_path(distro, linux_path)?;
            return Ok(false);
        };
        let canonical = self.canonical_wsl_distro(source_id, distro);
        let display = match map_wsl_display_path(&canonical, linux_path)? {
            WslPathMap::Mapped(path) => path,
            WslPathMap::UnsupportedBackslash => {
                self.record_wsl_backslash_skip(&canonical, linux_path);
                return Ok(false);
            }
        };
        let Some(doc_id) = self.names.doc_id_for_path(source_id, &display) else {
            return Ok(false);
        };
        if matches!(
            self.config.exclusions.match_path(&display),
            Some(ExcludeScope::ContentOnly | ExcludeScope::All)
        ) {
            self.record_skip(SkippedEntry {
                path: display,
                reason: SkipReason::ExcludedByRule,
                detail: Some("content excluded by rule".into()),
            });
            return Ok(false);
        }

        let ext_norm = ext.trim_start_matches('.').to_ascii_lowercase();
        match self.sandbox.extract(&ext_norm, bytes, &self.parser_limits) {
            Ok(doc) => {
                self.index_wsl_extracted_doc(source_id, &display, doc_id, doc);
                Ok(true)
            }
            Err(reason) => {
                self.record_skip(SkippedEntry {
                    path: display,
                    reason,
                    detail: None,
                });
                Ok(false)
            }
        }
    }

    /// Marks all indexed records belonging to `distro` as stale or fresh.
    pub fn mark_wsl_distro_stale(&mut self, distro: &str, stale: bool) -> Result<()> {
        if let Some(source_id) = self.find_wsl_distro_root(distro)? {
            self.names.set_source_stale(source_id, stale);
        }
        Ok(())
    }

    /// Passively queries `probe` for running distros and marks any registered
    /// `\\wsl.localhost\<distro>` root not currently running as `stale = true`,
    /// returning the sorted list of distro names marked stale.
    pub fn reconcile_wsl_running(&mut self, probe: &dyn WslDistroProbe) -> Result<Vec<String>> {
        let running = probe.running_distros()?;
        let running_lower: HashSet<String> =
            running.iter().map(|d| d.to_ascii_lowercase()).collect();

        let mut to_mark_stale: Vec<(SourceId, String)> = Vec::new();
        for (idx, root) in self.roots.iter().enumerate() {
            let Some(distro) = parse_wsl_root_distro(root) else {
                continue;
            };
            let Ok(sid_raw) = u16::try_from(idx) else {
                continue;
            };
            if !running_lower.contains(&distro.to_ascii_lowercase()) {
                to_mark_stale.push((SourceId(sid_raw), distro.to_string()));
            }
        }

        let mut stale_distros = Vec::with_capacity(to_mark_stale.len());
        for (sid, distro) in to_mark_stale {
            self.names.set_source_stale(sid, true);
            stale_distros.push(distro);
        }
        stale_distros.sort();
        stale_distros.dedup();
        Ok(stale_distros)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::thread;

    use lode_core::MatchLocation;
    use lode_ipc::PROTOCOL_VERSION;

    use crate::{EngineConfig, SearchOptions};

    const VALID_TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef";
    const OTHER_TOKEN: &str = "fedcba9876543210fedcba9876543210fedcba9876543210";

    fn sample_wire_record(linux_path: &str, name: &str, is_dir: bool) -> WslWireRecord {
        WslWireRecord {
            linux_path: linux_path.into(),
            name: name.into(),
            size: if is_dir { 0 } else { 42 },
            mtime_ms: 1_760_000_000_000,
            is_dir,
            is_symlink: false,
            inode: 100,
            dev: 2049,
        }
    }

    fn utf16le_bytes(s: &str, with_bom: bool) -> Vec<u8> {
        let mut out = Vec::new();
        if with_bom {
            out.extend_from_slice(&[0xFF, 0xFE]);
        }
        for unit in s.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    #[test]
    fn wsl_paths_map_and_reject_traversal_and_bad_chars() {
        assert_eq!(
            wsl_root_path("Ubuntu-24.04").unwrap(),
            PathBuf::from(r"\\wsl.localhost\Ubuntu-24.04")
        );
        assert!(wsl_root_path("").is_err());
        assert!(wsl_root_path(".").is_err());
        assert!(wsl_root_path("..").is_err());
        assert!(wsl_root_path("Ubuntu/evil").is_err());
        assert!(wsl_root_path("Ubuntu\\evil").is_err());
        assert!(wsl_root_path("bad name").is_err());

        assert_eq!(
            wsl_display_path("Ubuntu", "/").unwrap(),
            PathBuf::from(r"\\wsl.localhost\Ubuntu")
        );
        assert_eq!(
            wsl_display_path("Ubuntu", "/home/u/a.txt").unwrap(),
            PathBuf::from(r"\\wsl.localhost\Ubuntu\home\u\a.txt")
        );
        assert_eq!(
            wsl_display_path("Ubuntu", "/home/u/").unwrap(),
            PathBuf::from(r"\\wsl.localhost\Ubuntu\home\u")
        );

        assert!(wsl_display_path("Ubuntu", "relative/path").is_err());
        assert!(wsl_display_path("Ubuntu", "/home/../etc/passwd").is_err());
        assert!(wsl_display_path("Ubuntu", "/home/./a.txt").is_err());
        assert!(wsl_display_path("Ubuntu", "/home/bad\\seg").is_err());
        assert!(wsl_display_path("Ubuntu", "/home/bad\0seg").is_err());
        assert!(wsl_display_path("Ubuntu", "/home/bad\nseg").is_err());
        assert!(wsl_display_path("../escape", "/home/u").is_err());

        assert_eq!(
            wsl_parent_path(&PathBuf::from(r"\\wsl.localhost\Ubuntu")),
            None
        );
        assert_eq!(
            wsl_parent_path(&PathBuf::from(r"\\wsl.localhost\Ubuntu\home\u\a.txt")),
            Some(PathBuf::from(r"\\wsl.localhost\Ubuntu\home\u"))
        );
    }

    #[test]
    fn decode_wsl_list_output_handles_utf16le_bom_and_utf8() {
        let with_bom = utf16le_bytes("Ubuntu\r\n\r\nDebian\r\n", true);
        assert_eq!(
            decode_wsl_list_output(&with_bom),
            HashSet::from(["Ubuntu".to_string(), "Debian".to_string()])
        );

        let without_bom = utf16le_bytes("Ubuntu-24.04\r\nAlpine\r\n", false);
        assert_eq!(
            decode_wsl_list_output(&without_bom),
            HashSet::from(["Ubuntu-24.04".to_string(), "Alpine".to_string()])
        );

        let utf8_with_bom = "\u{feff}Ubuntu\n\nKali\r\n".as_bytes();
        assert_eq!(
            decode_wsl_list_output(utf8_with_bom),
            HashSet::from(["Ubuntu".to_string(), "Kali".to_string()])
        );

        assert!(decode_wsl_list_output(b"").is_empty());
    }

    #[test]
    fn authenticate_stream_rejects_bad_auth_with_generic_unauthorized() {
        let mut cfg = WslBridgeConfig::new();
        cfg.register_distro("Ubuntu", VALID_TOKEN).unwrap();
        assert!(cfg.register_distro("Ubuntu", "short").is_err());
        assert!(cfg.register_distro("../evil", VALID_TOKEN).is_err());
        let server = WslBridgeServer::new(cfg);

        let read_rejection = |buf: Vec<u8>| -> WslAuthResult {
            let listener = WslTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
            let addr = listener.local_addr().unwrap();
            let client = thread::spawn(move || {
                let mut sock = TcpStream::connect(addr).unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                sock.write_all(&buf).unwrap();
                let _ = sock.shutdown(std::net::Shutdown::Write);
                let (kind, payload) = read_frame(&mut sock, MAX_WSL_HANDSHAKE_BYTES)
                    .unwrap()
                    .expect("expected rejection frame");
                assert_eq!(kind, MSG_WSL_AUTH_RESULT);
                WslAuthResult::decode(&payload).unwrap()
            });
            let (mut srv_sock, _) = listener.accept().unwrap();
            assert!(server.authenticate_stream(&mut srv_sock).is_err());
            client.join().unwrap()
        };

        // 1. Wrong token
        let mut wrong_tok_frame = Vec::new();
        let hello = WslHello {
            distro: "Ubuntu".into(),
            token: OTHER_TOKEN.into(),
            helper_version: "0.1.0".into(),
            protocol_version: PROTOCOL_VERSION,
            cursor_seq: 1,
            watch_mode: WslWatchMode::Inotify,
        };
        write_frame(
            &mut wrong_tok_frame,
            MSG_WSL_HELLO,
            &hello.encode().unwrap(),
        )
        .unwrap();
        let rej = read_rejection(wrong_tok_frame);
        assert!(!rej.accepted);
        assert_eq!(rej.reason.as_deref(), Some("unauthorized"));

        // 2. Unknown distro
        let mut unknown_distro_frame = Vec::new();
        let hello_unknown = WslHello {
            distro: "Debian".into(),
            token: VALID_TOKEN.into(),
            helper_version: "0.1.0".into(),
            protocol_version: PROTOCOL_VERSION,
            cursor_seq: 1,
            watch_mode: WslWatchMode::Inotify,
        };
        write_frame(
            &mut unknown_distro_frame,
            MSG_WSL_HELLO,
            &hello_unknown.encode().unwrap(),
        )
        .unwrap();
        let rej = read_rejection(unknown_distro_frame);
        assert!(!rej.accepted);
        assert_eq!(rej.reason.as_deref(), Some("unauthorized"));

        // 3. Malformed handshake (wrong frame kind & invalid JSON)
        let mut wrong_kind = Vec::new();
        write_frame(&mut wrong_kind, MSG_WSL_HELPER_MSG, b"{}").unwrap();
        let rej = read_rejection(wrong_kind);
        assert!(!rej.accepted);
        assert_eq!(rej.reason.as_deref(), Some("unauthorized"));

        let mut bad_json = Vec::new();
        write_frame(&mut bad_json, MSG_WSL_HELLO, b"{not-json").unwrap();
        let rej = read_rejection(bad_json);
        assert!(!rej.accepted);
        assert_eq!(rej.reason.as_deref(), Some("unauthorized"));

        // 4. Bad protocol version in WslHello JSON
        let mut bad_ver = Vec::new();
        let raw_bad_ver = serde_json::to_vec(&WslHello {
            distro: "Ubuntu".into(),
            token: VALID_TOKEN.into(),
            helper_version: "0.1.0".into(),
            protocol_version: PROTOCOL_VERSION + 1,
            cursor_seq: 1,
            watch_mode: WslWatchMode::Inotify,
        })
        .unwrap();
        write_frame(&mut bad_ver, MSG_WSL_HELLO, &raw_bad_ver).unwrap();
        let rej = read_rejection(bad_ver);
        assert!(!rej.accepted);
        assert_eq!(rej.reason.as_deref(), Some("unauthorized"));

        // 5. Clean EOF returns Io UnexpectedEof
        let mut eof = Cursor::new(Vec::<u8>::new());
        assert!(server.authenticate_stream(&mut eof).is_err());
    }

    #[test]
    fn ingest_snapshot_changes_text_and_raw_document_end_to_end() {
        let mut engine = Engine::new();
        let records = vec![
            sample_wire_record("/home/u", "u", true),
            sample_wire_record("/home/u/notes.txt", "notes.txt", false),
            sample_wire_record("/home/u/spec.txt", "spec.txt", false),
            sample_wire_record("/home/u/broken.pdf", "broken.pdf", false),
            sample_wire_record("/home/u/dir", "dir", true),
            sample_wire_record("/home/u/dir/inside.txt", "inside.txt", false),
        ];
        let count = engine.ingest_wsl_snapshot("Ubuntu", &records, 10).unwrap();
        assert_eq!(count, 6);

        // Verify NameIndex roundtrips exact Windows UNC display path on Linux & Windows
        let sid = engine.register_wsl_distro("ubuntu").unwrap();
        assert_eq!(sid, SourceId(0));
        let expected_path = wsl_display_path("Ubuntu", "/home/u/notes.txt").unwrap();
        let doc_id = engine.names.doc_id_for_path(sid, &expected_path).unwrap();
        let meta = engine.names.meta(doc_id).unwrap();
        assert_eq!(meta.path, expected_path);
        assert_eq!(meta.source_kind, SourceKind::Wsl);

        // Text content ingestion & line-numbered search
        assert!(
            engine
                .ingest_wsl_text_content(
                    "Ubuntu",
                    "/home/u/notes.txt",
                    "first line\nwsl_alpha_token here\n"
                )
                .unwrap()
        );
        assert!(
            engine
                .ingest_wsl_text_content("Ubuntu", "/home/u/dir/inside.txt", "wsl_dir_descendant")
                .unwrap()
        );
        // Re-indexing existing doc updates content cleanly
        assert!(
            engine
                .ingest_wsl_text_content(
                    "Ubuntu",
                    "/home/u/notes.txt",
                    "first line\nwsl_beta_token here\n"
                )
                .unwrap()
        );
        assert!(
            !engine
                .ingest_wsl_text_content("Ubuntu", "/home/u/missing.txt", "nope")
                .unwrap()
        );

        // Raw document ingestion: valid plain-text + corrupt PDF skipped
        assert!(
            engine
                .ingest_wsl_raw_document("Ubuntu", "/home/u/spec.txt", "txt", b"wsl_raw_doc_needle")
                .unwrap()
        );
        assert!(
            !engine
                .ingest_wsl_raw_document("Ubuntu", "/home/u/broken.pdf", "pdf", b"not-a-pdf")
                .unwrap()
        );
        let status = engine.status(true);
        let skipped = status.skipped.unwrap();
        assert!(
            skipped
                .iter()
                .any(|s| s.path == wsl_display_path("Ubuntu", "/home/u/broken.pdf").unwrap())
        );

        let old_resp = engine
            .search("wsl_alpha_token source:wsl", SearchOptions::default())
            .unwrap();
        assert_eq!(old_resp.content_total, 0);

        let resp = engine
            .search("wsl_beta_token source:wsl", SearchOptions::default())
            .unwrap();
        assert_eq!(resp.content_total, 1);
        assert_eq!(resp.content_hits[0].source_kind, SourceKind::Wsl);
        assert_eq!(resp.content_hits[0].path, expected_path);
        assert_eq!(
            resp.content_hits[0].matches[0].location,
            MatchLocation::Line { line: 2, col: 1 }
        );

        // Incremental changes: upsert, file rename, directory rename, delete
        let changes = vec![
            WslWireChange::Upsert(sample_wire_record("/home/u/added.rs", "added.rs", false)),
            WslWireChange::Rename {
                old_linux_path: "/home/u/notes.txt".into(),
                new_record: sample_wire_record(
                    "/home/u/notes_renamed.txt",
                    "notes_renamed.txt",
                    false,
                ),
            },
            WslWireChange::Rename {
                old_linux_path: "/home/u/dir".into(),
                new_record: sample_wire_record("/home/u/dir2", "dir2", true),
            },
            WslWireChange::Delete {
                linux_path: "/home/u/spec.txt".into(),
            },
        ];
        let summary = engine.ingest_wsl_changes("Ubuntu", &changes, 11).unwrap();
        assert_eq!(summary.upserted, 1);
        assert_eq!(summary.renamed, 2);
        assert_eq!(summary.deleted, 1);

        let renamed_resp = engine
            .search("notes_renamed source:wsl", SearchOptions::default())
            .unwrap();
        assert_eq!(renamed_resp.name_total, 1);
        assert_eq!(
            renamed_resp.name_hits[0].path,
            wsl_display_path("Ubuntu", "/home/u/notes_renamed.txt").unwrap()
        );

        // Cached content survived both file rename and directory rename with exact `\` path
        let renamed_content = engine
            .search("wsl_beta_token source:wsl", SearchOptions::default())
            .unwrap();
        assert_eq!(renamed_content.content_total, 1);
        assert_eq!(
            renamed_content.content_hits[0].path,
            wsl_display_path("Ubuntu", "/home/u/notes_renamed.txt").unwrap()
        );

        let dir_desc = engine
            .search("wsl_dir_descendant source:wsl", SearchOptions::default())
            .unwrap();
        assert_eq!(dir_desc.content_total, 1);
        assert_eq!(
            dir_desc.content_hits[0].path,
            wsl_display_path("Ubuntu", "/home/u/dir2/inside.txt").unwrap()
        );
    }

    #[test]
    fn reconcile_wsl_running_marks_stopped_stale_and_preserves_search_results() {
        let mut engine = Engine::new();
        engine
            .ingest_wsl_snapshot(
                "Ubuntu",
                &[sample_wire_record("/home/u/u.txt", "u.txt", false)],
                1,
            )
            .unwrap();
        engine
            .ingest_wsl_text_content("Ubuntu", "/home/u/u.txt", "ubuntu_secret_phrase")
            .unwrap();

        engine
            .ingest_wsl_snapshot(
                "Debian",
                &[sample_wire_record("/home/d/d.txt", "d.txt", false)],
                1,
            )
            .unwrap();
        engine
            .ingest_wsl_text_content("Debian", "/home/d/d.txt", "debian_secret_phrase")
            .unwrap();

        let probe = MockWslProbe::new(HashSet::from(["Ubuntu".to_string()]));
        let stale = engine.reconcile_wsl_running(&probe).unwrap();
        assert_eq!(stale, vec!["Debian".to_string()]);

        let deb = engine
            .search("debian_secret_phrase", SearchOptions::default())
            .unwrap();
        assert_eq!(deb.content_total, 1);
        assert!(deb.content_hits[0].is_stale);

        let deb_name = engine.search("d.txt", SearchOptions::default()).unwrap();
        assert_eq!(deb_name.name_total, 1);
        assert!(deb_name.name_hits[0].is_stale);

        let ubu = engine
            .search("ubuntu_secret_phrase", SearchOptions::default())
            .unwrap();
        assert_eq!(ubu.content_total, 1);
        assert!(!ubu.content_hits[0].is_stale);
    }

    #[test]
    fn search_never_reads_filesystem_for_wsl_doc_missing_from_text_cache() {
        let dir = tempfile::tempdir().unwrap();
        let disk_file = dir.path().join("should_never_be_read.txt");
        std::fs::write(&disk_file, "forbidden_disk_fallback_token").unwrap();

        let mut engine = Engine::new();
        let sid = engine.register_wsl_distro("Ubuntu").unwrap();
        let rec = VolumeRecord {
            path: disk_file,
            parent_path: None,
            name: "should_never_be_read.txt".into(),
            size: 29,
            mtime_ms: 1_760_000_000_000,
            is_dir: false,
            is_reparse: false,
            source_id: sid,
            source_kind: SourceKind::Wsl,
        };
        let doc_id = engine.names.insert_record(&rec);
        engine
            .contents
            .index_text(doc_id, "forbidden_disk_fallback_token");
        // Intentionally omit inserting `doc_id` into `engine.text_cache`.

        let resp = engine
            .search("forbidden_disk_fallback_token", SearchOptions::default())
            .unwrap();
        assert_eq!(resp.content_total, 0);
        assert!(resp.content_hits.is_empty());
    }

    #[test]
    fn serve_session_streams_snapshot_changes_content_raw_and_persists() {
        let idx_dir = tempfile::tempdir().unwrap();
        let mut cfg = WslBridgeConfig::new();
        cfg.register_distro("Ubuntu", VALID_TOKEN).unwrap();
        cfg.mark_stale_on_disconnect = true;
        let server = WslBridgeServer::new(cfg);

        let listener = WslTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let mut sock = TcpStream::connect(addr).unwrap();
            sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let hello = WslHello {
                distro: "Ubuntu".into(),
                token: VALID_TOKEN.into(),
                helper_version: "0.1.0".into(),
                protocol_version: PROTOCOL_VERSION,
                cursor_seq: 0,
                watch_mode: WslWatchMode::Fanotify,
            };
            write_frame(&mut sock, MSG_WSL_HELLO, &hello.encode().unwrap()).unwrap();

            let (kind, payload) = read_frame(&mut sock, MAX_WSL_HANDSHAKE_BYTES)
                .unwrap()
                .unwrap();
            assert_eq!(kind, MSG_WSL_AUTH_RESULT);
            let auth = WslAuthResult::decode(&payload).unwrap();
            assert!(auth.accepted);

            let batch = WslHelperMessage::SnapshotBatch {
                records: vec![
                    sample_wire_record("/home/u/a.txt", "a.txt", false),
                    sample_wire_record("/home/u/b.txt", "b.txt", false),
                    sample_wire_record("/home/u/stale.txt", "stale.txt", false),
                ],
            };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &batch.encode().unwrap()).unwrap();

            let txt = WslHelperMessage::TextContent {
                linux_path: "/home/u/a.txt".into(),
                mtime_ms: 1_760_000_000_000,
                size: 16,
                text: "bridge_text_body".into(),
            };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &txt.encode().unwrap()).unwrap();

            let raw = WslRawDocument {
                linux_path: "/home/u/b.txt".into(),
                ext: "txt".into(),
                mtime_ms: 1_760_000_000_000,
                size: 15,
                bytes: b"bridge_raw_body".to_vec(),
            };
            write_frame(&mut sock, MSG_WSL_RAW_DOC, &raw.encode().unwrap()).unwrap();

            let done = WslHelperMessage::SnapshotComplete { cursor_seq: 5 };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &done.encode().unwrap()).unwrap();
            let (ack_kind, ack_payload) = read_frame(&mut sock, 4096).unwrap().unwrap();
            assert_eq!(ack_kind, MSG_WSL_BRIDGE_CMD);
            assert_eq!(
                WslBridgeCommand::decode(&ack_payload).unwrap(),
                WslBridgeCommand::Ack { cursor_seq: 5 }
            );

            let changes = WslHelperMessage::ChangeBatch {
                cursor_seq: 6,
                events: vec![WslWireChange::Delete {
                    linux_path: "/home/u/stale.txt".into(),
                }],
            };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &changes.encode().unwrap()).unwrap();
            let (_, ack2) = read_frame(&mut sock, 4096).unwrap().unwrap();
            assert_eq!(
                WslBridgeCommand::decode(&ack2).unwrap(),
                WslBridgeCommand::Ack { cursor_seq: 6 }
            );

            let hb = WslHelperMessage::Heartbeat { cursor_seq: 6 };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &hb.encode().unwrap()).unwrap();
            let (_, ack3) = read_frame(&mut sock, 4096).unwrap().unwrap();
            assert_eq!(
                WslBridgeCommand::decode(&ack3).unwrap(),
                WslBridgeCommand::Ack { cursor_seq: 6 }
            );
        });

        let (mut srv_sock, _) = listener.accept().unwrap();
        let mut engine = Engine::open_or_create(EngineConfig {
            index_dir: Some(idx_dir.path().to_path_buf()),
            ..EngineConfig::default()
        })
        .unwrap();
        let summary = server.serve_session(&mut srv_sock, &mut engine).unwrap();
        client.join().unwrap();

        assert_eq!(summary.distro, "Ubuntu");
        assert_eq!(summary.watch_mode, WslWatchMode::Fanotify);
        assert_eq!(summary.records_upserted, 3);
        assert_eq!(summary.changes_applied, 1);
        assert_eq!(summary.text_docs_indexed, 1);
        assert_eq!(summary.raw_docs_indexed, 1);
        assert_eq!(summary.raw_docs_skipped, 0);
        assert_eq!(summary.last_cursor_seq, 6);

        let st = server.distro_state("Ubuntu").unwrap();
        assert!(!st.connected);
        assert_eq!(st.last_cursor_seq, 6);

        engine.save().unwrap();
        let reopened = Engine::open_or_create(EngineConfig {
            index_dir: Some(idx_dir.path().to_path_buf()),
            ..EngineConfig::default()
        })
        .unwrap();

        let resp = reopened
            .search("bridge_text_body", SearchOptions::default())
            .unwrap();
        assert_eq!(resp.content_total, 1);
        assert!(resp.content_hits[0].is_stale);

        let raw_resp = reopened
            .search("bridge_raw_body", SearchOptions::default())
            .unwrap();
        assert_eq!(raw_resp.content_total, 1);

        let deleted_resp = reopened
            .search("stale.txt", SearchOptions::default())
            .unwrap();
        assert_eq!(deleted_resp.name_total, 0);
    }

    #[test]
    fn snapshot_and_session_skip_linux_paths_with_backslash_without_aborting() {
        let mut engine = Engine::new();
        let records = vec![
            sample_wire_record(r"/home/u/a\b.txt", r"a\b.txt", false),
            sample_wire_record("/home/u/good.txt", "good.txt", false),
        ];
        let count = engine.ingest_wsl_snapshot("Ubuntu", &records, 1).unwrap();
        assert_eq!(count, 1);

        let good_resp = engine
            .search("good.txt source:wsl", SearchOptions::default())
            .unwrap();
        assert_eq!(good_resp.name_total, 1);
        assert_eq!(
            good_resp.name_hits[0].path,
            wsl_display_path("Ubuntu", "/home/u/good.txt").unwrap()
        );
        assert!(engine.status(true).skipped_count >= 1);

        // Text and raw doc ingestion skip backslash paths without failing
        assert!(
            !engine
                .ingest_wsl_text_content("Ubuntu", r"/home/u/a\b.txt", "ignored")
                .unwrap()
        );
        assert!(
            !engine
                .ingest_wsl_raw_document("Ubuntu", r"/home/u/a\b.pdf", "pdf", b"%PDF-1.4")
                .unwrap()
        );

        // Incremental changes skip backslash paths, handle cross-boundary renames, and apply valid ones
        let changes = vec![
            WslWireChange::Upsert(sample_wire_record(r"/home/u/c\d.txt", r"c\d.txt", false)),
            WslWireChange::Rename {
                old_linux_path: r"/home/u/e\f.txt".into(),
                new_record: sample_wire_record("/home/u/from_bs.txt", "from_bs.txt", false),
            },
            WslWireChange::Rename {
                old_linux_path: "/home/u/good.txt".into(),
                new_record: sample_wire_record(r"/home/u/to\bs.txt", r"to\bs.txt", false),
            },
            WslWireChange::Delete {
                linux_path: r"/home/u/g\h.txt".into(),
            },
            WslWireChange::Upsert(sample_wire_record("/home/u/ok.txt", "ok.txt", false)),
        ];
        let apply = engine.ingest_wsl_changes("Ubuntu", &changes, 2).unwrap();
        assert_eq!(apply.upserted, 2);
        assert_eq!(apply.deleted, 1);

        assert_eq!(
            engine
                .search("good.txt source:wsl", SearchOptions::default())
                .unwrap()
                .name_total,
            0
        );
        assert_eq!(
            engine
                .search("from_bs.txt source:wsl", SearchOptions::default())
                .unwrap()
                .name_total,
            1
        );
        assert_eq!(
            engine
                .search("ok.txt source:wsl", SearchOptions::default())
                .unwrap()
                .name_total,
            1
        );

        // Traversal & invalid distro still fail
        assert!(
            engine
                .ingest_wsl_snapshot(
                    "Ubuntu",
                    &[sample_wire_record("/home/../etc/passwd", "passwd", false)],
                    3,
                )
                .is_err()
        );
        assert!(
            engine
                .ingest_wsl_text_content("../evil", "/home/u/ok.txt", "x")
                .is_err()
        );

        // Full bridge session with backslash filename in SnapshotBatch keeps good.txt and completes
        let mut cfg = WslBridgeConfig::new();
        cfg.register_distro("Ubuntu", VALID_TOKEN).unwrap();
        let server = WslBridgeServer::new(cfg);

        let listener = WslTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = thread::spawn(move || {
            let mut sock = TcpStream::connect(addr).unwrap();
            let hello = WslHello {
                distro: "Ubuntu".into(),
                token: VALID_TOKEN.into(),
                helper_version: "0.1.0".into(),
                protocol_version: PROTOCOL_VERSION,
                cursor_seq: 0,
                watch_mode: WslWatchMode::WalkOnly,
            };
            write_frame(&mut sock, MSG_WSL_HELLO, &hello.encode().unwrap()).unwrap();
            let _ = read_frame(&mut sock, MAX_WSL_HANDSHAKE_BYTES).unwrap();

            let batch = WslHelperMessage::SnapshotBatch {
                records: vec![
                    sample_wire_record(r"/home/u/a\b.txt", r"a\b.txt", false),
                    sample_wire_record("/home/u/good.txt", "good.txt", false),
                ],
            };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &batch.encode().unwrap()).unwrap();

            let bad_txt = WslHelperMessage::TextContent {
                linux_path: r"/home/u/a\b.txt".into(),
                mtime_ms: 1_760_000_000_000,
                size: 5,
                text: "skipme".into(),
            };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &bad_txt.encode().unwrap()).unwrap();

            let good_txt = WslHelperMessage::TextContent {
                linux_path: "/home/u/good.txt".into(),
                mtime_ms: 1_760_000_000_000,
                size: 13,
                text: "good_txt_body".into(),
            };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &good_txt.encode().unwrap()).unwrap();

            let bad_raw = WslRawDocument {
                linux_path: r"/home/u/a\b.pdf".into(),
                ext: "pdf".into(),
                mtime_ms: 1_760_000_000_000,
                size: 4,
                bytes: b"%PDF".to_vec(),
            };
            write_frame(&mut sock, MSG_WSL_RAW_DOC, &bad_raw.encode().unwrap()).unwrap();

            let done = WslHelperMessage::SnapshotComplete { cursor_seq: 9 };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &done.encode().unwrap()).unwrap();
            let _ = read_frame(&mut sock, 4096).unwrap();
        });

        let (mut srv_sock, _) = listener.accept().unwrap();
        let mut sess_engine = Engine::new();
        let summary = server
            .serve_session(&mut srv_sock, &mut sess_engine)
            .unwrap();
        client.join().unwrap();

        assert_eq!(summary.records_upserted, 1);
        assert_eq!(summary.text_docs_indexed, 1);
        assert_eq!(summary.raw_docs_skipped, 1);
        let resp = sess_engine
            .search("good_txt_body source:wsl", SearchOptions::default())
            .unwrap();
        assert_eq!(resp.content_total, 1);
    }

    #[test]
    fn serve_session_marks_stale_on_abrupt_disconnect_and_keeps_stale_until_data() {
        let mut cfg = WslBridgeConfig::new();
        cfg.register_distro("Ubuntu", VALID_TOKEN).unwrap();
        cfg.mark_stale_on_disconnect = true;
        let server = WslBridgeServer::new(cfg);

        let listener = WslTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let mut sock = TcpStream::connect(addr).unwrap();
            let hello = WslHello {
                distro: "Ubuntu".into(),
                token: VALID_TOKEN.into(),
                helper_version: "0.1.0".into(),
                protocol_version: PROTOCOL_VERSION,
                cursor_seq: 0,
                watch_mode: WslWatchMode::Inotify,
            };
            write_frame(&mut sock, MSG_WSL_HELLO, &hello.encode().unwrap()).unwrap();
            let _ = read_frame(&mut sock, MAX_WSL_HANDSHAKE_BYTES).unwrap();

            let batch = WslHelperMessage::SnapshotBatch {
                records: vec![sample_wire_record("/home/u/crash.txt", "crash.txt", false)],
            };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &batch.encode().unwrap()).unwrap();
            let txt = WslHelperMessage::TextContent {
                linux_path: "/home/u/crash.txt".into(),
                mtime_ms: 1_760_000_000_000,
                size: 16,
                text: "crash_stale_body".into(),
            };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &txt.encode().unwrap()).unwrap();
            let done = WslHelperMessage::SnapshotComplete { cursor_seq: 1 };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &done.encode().unwrap()).unwrap();
            let _ = read_frame(&mut sock, 4096).unwrap();

            // Abruptly send a truncated frame header/body and drop socket.
            sock.write_all(&[0x64, 0x00, 0x00, 0x00, 0x01, 0x02])
                .unwrap();
        });

        let (mut srv_sock, _) = listener.accept().unwrap();
        let mut engine = Engine::new();
        let err = server.serve_session(&mut srv_sock, &mut engine);
        client.join().unwrap();
        assert!(err.is_err());
        assert!(!server.distro_state("Ubuntu").unwrap().connected);

        let resp = engine
            .search("crash_stale_body", SearchOptions::default())
            .unwrap();
        assert_eq!(resp.content_total, 1);
        assert!(resp.content_hits[0].is_stale);

        // Reconnect without mark_stale_on_disconnect and drop before SnapshotComplete:
        // stale must NOT be cleared on auth alone.
        let mut cfg2 = WslBridgeConfig::new();
        cfg2.register_distro("Ubuntu", VALID_TOKEN).unwrap();
        cfg2.mark_stale_on_disconnect = false;
        let server2 = WslBridgeServer::new(cfg2);

        let listener2 = WslTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let client2 = thread::spawn(move || {
            let mut sock = TcpStream::connect(addr2).unwrap();
            let hello = WslHello {
                distro: "Ubuntu".into(),
                token: VALID_TOKEN.into(),
                helper_version: "0.1.0".into(),
                protocol_version: PROTOCOL_VERSION,
                cursor_seq: 1,
                watch_mode: WslWatchMode::Inotify,
            };
            write_frame(&mut sock, MSG_WSL_HELLO, &hello.encode().unwrap()).unwrap();
            let _ = read_frame(&mut sock, MAX_WSL_HANDSHAKE_BYTES).unwrap();
        });

        let (mut srv_sock2, _) = listener2.accept().unwrap();
        server2.serve_session(&mut srv_sock2, &mut engine).unwrap();
        client2.join().unwrap();

        let still_stale = engine
            .search("crash_stale_body", SearchOptions::default())
            .unwrap();
        assert_eq!(still_stale.content_total, 1);
        assert!(still_stale.content_hits[0].is_stale);
    }

    #[test]
    fn listener_applies_handshake_timeout_and_idle_timeout_helper() {
        let mut listener = WslTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();

        // Default accept applies 10s read timeout
        let c1 = thread::spawn(move || TcpStream::connect(addr).unwrap());
        let (srv_default, _) = listener.accept().unwrap();
        assert_eq!(
            srv_default.read_timeout().unwrap(),
            Some(Duration::from_secs(10))
        );
        let _ = c1.join().unwrap();

        // Custom handshake timeout rejects silent client quickly
        listener.set_handshake_timeout(Some(Duration::from_millis(60)));
        let cfg = WslBridgeConfig::new();
        let server = WslBridgeServer::new(cfg);
        let silent = thread::spawn(move || {
            let s = TcpStream::connect(addr).unwrap();
            thread::sleep(Duration::from_millis(250));
            drop(s);
        });
        let (mut srv_timed, _) = listener.accept().unwrap();
        assert_eq!(
            srv_timed.read_timeout().unwrap(),
            Some(Duration::from_millis(60))
        );
        assert!(server.authenticate_stream(&mut srv_timed).is_err());
        silent.join().unwrap();

        // accept_with_timeout + set_session_idle_timeout
        let c3 = thread::spawn(move || TcpStream::connect(addr).unwrap());
        let (srv_custom, _) = listener
            .accept_with_timeout(Some(Duration::from_millis(90)))
            .unwrap();
        assert_eq!(
            srv_custom.read_timeout().unwrap(),
            Some(Duration::from_millis(90))
        );
        WslBridgeServer::set_session_idle_timeout(&srv_custom, Some(Duration::from_secs(30)))
            .unwrap();
        assert_eq!(
            srv_custom.read_timeout().unwrap(),
            Some(Duration::from_secs(30))
        );
        let _ = c3.join().unwrap();

        // serve_tcp_session keeps handshake timeout during auth then applies idle timeout
        let mut cfg_tcp = WslBridgeConfig::new();
        cfg_tcp.register_distro("Ubuntu", VALID_TOKEN).unwrap();
        let server_tcp = WslBridgeServer::new(cfg_tcp);
        let c4 = thread::spawn(move || {
            let mut sock = TcpStream::connect(addr).unwrap();
            let hello = WslHello {
                distro: "Ubuntu".into(),
                token: VALID_TOKEN.into(),
                helper_version: "0.1.0".into(),
                protocol_version: PROTOCOL_VERSION,
                cursor_seq: 0,
                watch_mode: WslWatchMode::WalkOnly,
            };
            write_frame(&mut sock, MSG_WSL_HELLO, &hello.encode().unwrap()).unwrap();
            let _ = read_frame(&mut sock, MAX_WSL_HANDSHAKE_BYTES).unwrap();
        });
        let (mut srv_tcp, _) = listener.accept().unwrap();
        let mut tcp_engine = Engine::new();
        server_tcp
            .serve_tcp_session(&mut srv_tcp, &mut tcp_engine, Some(Duration::from_secs(45)))
            .unwrap();
        assert_eq!(
            srv_tcp.read_timeout().unwrap(),
            Some(Duration::from_secs(45))
        );
        c4.join().unwrap();
    }

    #[test]
    fn bridge_auth_and_states_are_case_insensitive_and_preserve_display_name() {
        let mut cfg = WslBridgeConfig::new();
        cfg.register_distro("Ubuntu", VALID_TOKEN).unwrap();
        let server = WslBridgeServer::new(cfg);

        let listener = WslTcpListener::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = listener.local_addr().unwrap();

        let client = thread::spawn(move || {
            let mut sock = TcpStream::connect(addr).unwrap();
            let hello = WslHello {
                distro: "ubuntu".into(),
                token: VALID_TOKEN.into(),
                helper_version: "0.1.0".into(),
                protocol_version: PROTOCOL_VERSION,
                cursor_seq: 0,
                watch_mode: WslWatchMode::WalkOnly,
            };
            write_frame(&mut sock, MSG_WSL_HELLO, &hello.encode().unwrap()).unwrap();
            let _ = read_frame(&mut sock, MAX_WSL_HANDSHAKE_BYTES).unwrap();

            let batch = WslHelperMessage::SnapshotBatch {
                records: vec![sample_wire_record("/home/u/case.txt", "case.txt", false)],
            };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &batch.encode().unwrap()).unwrap();
            let done = WslHelperMessage::SnapshotComplete { cursor_seq: 3 };
            write_frame(&mut sock, MSG_WSL_HELPER_MSG, &done.encode().unwrap()).unwrap();
            let _ = read_frame(&mut sock, 4096).unwrap();
        });

        let (mut srv_sock, _) = listener.accept().unwrap();
        let mut engine = Engine::new();
        let summary = server.serve_session(&mut srv_sock, &mut engine).unwrap();
        client.join().unwrap();

        assert_eq!(summary.distro, "Ubuntu");
        assert_eq!(server.distro_state("Ubuntu").unwrap().distro, "Ubuntu");
        assert_eq!(server.distro_state("ubuntu").unwrap().distro, "Ubuntu");

        let resp = engine
            .search("case.txt source:wsl", SearchOptions::default())
            .unwrap();
        assert_eq!(resp.name_total, 1);
        assert_eq!(
            resp.name_hits[0].path,
            wsl_display_path("Ubuntu", "/home/u/case.txt").unwrap()
        );
    }
}
