//! Live filesystem watcher (`fanotify` on Linux with `inotify` fallback via `notify`).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use lode_core::{LodeError, Result};
use lode_ipc::wsl::{WslWatchMode, WslWireChange};
use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use crate::walker::stat_record;

const FAN_EVENT_METADATA_LEN: usize = 24;
const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFanotifyRecord {
    pub mask: u64,
    pub pid: i32,
    pub fd: i32,
    pub fsid: Option<[u8; 8]>,
    pub file_handle_bytes: Option<Vec<u8>>,
    pub file_handle_type: Option<i32>,
    pub name: Option<String>,
}

/// Pure-Rust bounds-checked parser for Linux `fanotify_event_metadata` +
/// `FAN_EVENT_INFO_TYPE_DFID_NAME` info records.
pub fn parse_fanotify_buffer(buf: &[u8]) -> Vec<ParsedFanotifyRecord> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos
        .checked_add(FAN_EVENT_METADATA_LEN)
        .is_some_and(|end| end <= buf.len())
    {
        let event_len =
            u32::from_ne_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        let metadata_len = u16::from_ne_bytes([buf[pos + 6], buf[pos + 7]]) as usize;
        let Some(event_end) = pos.checked_add(event_len) else {
            break;
        };
        if event_len < FAN_EVENT_METADATA_LEN
            || metadata_len < FAN_EVENT_METADATA_LEN
            || event_end > buf.len()
            || metadata_len > event_len
        {
            break;
        }
        let mask = u64::from_ne_bytes([
            buf[pos + 8],
            buf[pos + 9],
            buf[pos + 10],
            buf[pos + 11],
            buf[pos + 12],
            buf[pos + 13],
            buf[pos + 14],
            buf[pos + 15],
        ]);
        let fd = i32::from_ne_bytes([buf[pos + 16], buf[pos + 17], buf[pos + 18], buf[pos + 19]]);
        let pid = i32::from_ne_bytes([buf[pos + 20], buf[pos + 21], buf[pos + 22], buf[pos + 23]]);

        let mut rec = ParsedFanotifyRecord {
            mask,
            pid,
            fd,
            fsid: None,
            file_handle_bytes: None,
            file_handle_type: None,
            name: None,
        };

        let mut ipos = pos + metadata_len;
        while ipos.checked_add(4).is_some_and(|h| h <= event_end) {
            let info_type = buf[ipos];
            let info_len = u16::from_ne_bytes([buf[ipos + 2], buf[ipos + 3]]) as usize;
            let Some(info_end) = ipos.checked_add(info_len) else {
                break;
            };
            if info_len < 4 || info_end > event_end {
                break;
            }
            if info_type == FAN_EVENT_INFO_TYPE_DFID_NAME && info_len >= 4 + 8 + 8 {
                let mut fsid = [0u8; 8];
                fsid.copy_from_slice(&buf[ipos + 4..ipos + 12]);
                rec.fsid = Some(fsid);

                let hpos = ipos + 12;
                let handle_bytes_len =
                    u32::from_ne_bytes([buf[hpos], buf[hpos + 1], buf[hpos + 2], buf[hpos + 3]])
                        as usize;
                let handle_type = i32::from_ne_bytes([
                    buf[hpos + 4],
                    buf[hpos + 5],
                    buf[hpos + 6],
                    buf[hpos + 7],
                ]);
                let fhandle_start = hpos + 8;
                let Some(fhandle_end) = fhandle_start.checked_add(handle_bytes_len) else {
                    break;
                };
                if fhandle_end <= info_end {
                    rec.file_handle_type = Some(handle_type);
                    rec.file_handle_bytes = Some(buf[fhandle_start..fhandle_end].to_vec());
                    let name_slice = &buf[fhandle_end..info_end];
                    let nul = name_slice
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(name_slice.len());
                    if nul > 0 {
                        rec.name = Some(String::from_utf8_lossy(&name_slice[..nul]).into_owned());
                    }
                }
            }
            ipos = info_end;
        }

        out.push(rec);
        pos = event_end;
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchPreference {
    Auto,
    Fanotify,
    Inotify,
    WalkOnly,
}

#[cfg(target_os = "linux")]
mod fanotify_impl {
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use lode_core::{LodeError, Result};
    use lode_ipc::wsl::WslWireChange;

    use super::parse_fanotify_buffer;
    use crate::walker::stat_record;

    pub struct FanotifyWatcher {
        fan_fd: OwnedFd,
        mount_fds: Vec<OwnedFd>,
        roots: Vec<PathBuf>,
    }

    impl FanotifyWatcher {
        pub fn start(roots: &[PathBuf]) -> Result<Self> {
            if roots.is_empty() {
                return Err(LodeError::Other(
                    "fanotify requires at least one root".into(),
                ));
            }
            let init_flags = libc::FAN_CLASS_NOTIF
                | libc::FAN_REPORT_DFID_NAME
                | libc::FAN_NONBLOCK
                | libc::FAN_CLOEXEC;
            let event_flags = (libc::O_RDONLY | libc::O_LARGEFILE) as u32;
            // SAFETY: `fanotify_init` takes integer flags and returns a new fd or -1.
            let raw_fd = unsafe { libc::fanotify_init(init_flags, event_flags) };
            if raw_fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(LodeError::Other(format!("fanotify_init failed: {err}")));
            }
            // SAFETY: `raw_fd` is a valid newly opened descriptor returned by `fanotify_init`.
            let fan_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

            let mark_mask: u64 = libc::FAN_CREATE
                | libc::FAN_DELETE
                | libc::FAN_MOVED_FROM
                | libc::FAN_MOVED_TO
                | libc::FAN_CLOSE_WRITE
                | libc::FAN_ONDIR;

            let mut canonical_roots = Vec::with_capacity(roots.len());
            let mut mount_fds = Vec::with_capacity(roots.len());

            for root in roots {
                let canon = root.canonicalize().unwrap_or_else(|_| root.clone());
                let c_path = CString::new(canon.as_os_str().as_bytes()).map_err(|_| {
                    LodeError::Other(format!("root path contains NUL byte: {}", canon.display()))
                })?;
                // SAFETY: `fan_fd` is valid and `c_path` is NUL-terminated.
                let rc = unsafe {
                    libc::fanotify_mark(
                        fan_fd.as_raw_fd(),
                        libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                        mark_mask,
                        libc::AT_FDCWD,
                        c_path.as_ptr(),
                    )
                };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    return Err(LodeError::Other(format!(
                        "fanotify_mark(FAN_MARK_FILESYSTEM) failed for {}: {err}",
                        canon.display()
                    )));
                }
                let mount_file = fs::File::open(&canon)?;
                mount_fds.push(mount_file.into());
                canonical_roots.push(canon);
            }

            Ok(Self {
                fan_fd,
                mount_fds,
                roots: canonical_roots,
            })
        }

        pub fn next_events(&mut self, timeout: Duration) -> Result<Vec<WslWireChange>> {
            let mut pfd = libc::pollfd {
                fd: self.fan_fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
            // SAFETY: `pfd` points to a single valid `pollfd` struct.
            let ready = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
            if ready < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    return Ok(Vec::new());
                }
                return Err(LodeError::Io(err));
            }
            if ready == 0 {
                return Ok(Vec::new());
            }

            let mut raw_buf = vec![0u64; 8192];
            let mut out = Vec::new();
            let mut overflow = false;
            for _ in 0..64 {
                // SAFETY: `fan_fd` is valid and `raw_buf` holds `raw_buf.len() * 8` writable bytes.
                let n = unsafe {
                    libc::read(
                        self.fan_fd.as_raw_fd(),
                        raw_buf.as_mut_ptr().cast::<libc::c_void>(),
                        raw_buf.len() * 8,
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) {
                        break;
                    }
                    return Err(LodeError::Io(err));
                }
                if n == 0 {
                    break;
                }
                let n_usize = n as usize;
                if n_usize > raw_buf.len() * 8 {
                    break;
                }
                // SAFETY: `read` initialized `n_usize` bytes within `raw_buf`.
                let bytes =
                    unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), n_usize) };
                for rec in parse_fanotify_buffer(bytes) {
                    if rec.fd >= 0 {
                        // SAFETY: Fanotify event fds must be closed by the reader.
                        unsafe {
                            let _ = libc::close(rec.fd);
                        }
                    }
                    if has_overflow(rec.mask) {
                        overflow = true;
                        continue;
                    }
                    let (Some(ht), Some(hb)) =
                        (rec.file_handle_type, rec.file_handle_bytes.as_deref())
                    else {
                        continue;
                    };
                    let Some(dir_path) = resolve_dir_handle(&self.mount_fds, ht, hb) else {
                        continue;
                    };
                    let full_path = match rec.name.as_deref() {
                        Some(".") | Some("..") => dir_path,
                        Some(name) => dir_path.join(name),
                        None => dir_path,
                    };
                    if !self.roots.iter().any(|r| full_path.starts_with(r)) {
                        continue;
                    }

                    if let Some(change) = resolve_mask_change(rec.mask, &full_path)? {
                        out.push(change);
                    }
                }
                if overflow {
                    return Err(LodeError::Other(
                        "fanotify queue overflow: rescan required".into(),
                    ));
                }
            }
            Ok(out)
        }
    }

    pub(super) fn has_overflow(mask: u64) -> bool {
        (mask & libc::FAN_Q_OVERFLOW) != 0
    }

    pub(super) fn resolve_mask_change(
        mask: u64,
        full_path: &Path,
    ) -> Result<Option<WslWireChange>> {
        let linux_path = full_path.to_string_lossy().into_owned();
        let is_delete = (mask & (libc::FAN_DELETE | libc::FAN_MOVED_FROM)) != 0;
        let is_upsert =
            (mask & (libc::FAN_CREATE | libc::FAN_CLOSE_WRITE | libc::FAN_MOVED_TO)) != 0;
        if is_upsert {
            let change = match stat_record(full_path)? {
                Some(record) => WslWireChange::Upsert(record),
                None => WslWireChange::Delete { linux_path },
            };
            Ok(Some(change))
        } else if is_delete {
            Ok(Some(WslWireChange::Delete { linux_path }))
        } else {
            Ok(None)
        }
    }

    fn resolve_dir_handle(
        mount_fds: &[OwnedFd],
        handle_type: i32,
        handle_bytes: &[u8],
    ) -> Option<PathBuf> {
        let total = 8usize.checked_add(handle_bytes.len())?;
        let words = total.div_ceil(8);
        let mut aligned = vec![0u64; words];
        let bytes = aligned.as_mut_ptr().cast::<u8>();
        // SAFETY: `aligned` has `words * 8 >= 8 + handle_bytes.len()` initialized bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(
                (handle_bytes.len() as u32).to_ne_bytes().as_ptr(),
                bytes,
                4,
            );
            std::ptr::copy_nonoverlapping(handle_type.to_ne_bytes().as_ptr(), bytes.add(4), 4);
            std::ptr::copy_nonoverlapping(handle_bytes.as_ptr(), bytes.add(8), handle_bytes.len());
        }

        for mount_fd in mount_fds {
            // SAFETY: `mount_fd` is valid and `bytes` points to an aligned `libc::file_handle`.
            let dir_raw = unsafe {
                libc::open_by_handle_at(
                    mount_fd.as_raw_fd(),
                    bytes.cast::<libc::file_handle>(),
                    libc::O_RDONLY | libc::O_PATH | libc::O_CLOEXEC,
                )
            };
            if dir_raw < 0 {
                continue;
            }
            // SAFETY: `dir_raw` is a newly opened descriptor returned by `open_by_handle_at`.
            let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };
            let link_path = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
            if let Ok(resolved) = fs::read_link(Path::new(&link_path)) {
                return Some(resolved);
            }
        }
        None
    }
}

#[cfg(not(target_os = "linux"))]
mod fanotify_impl {
    use std::path::PathBuf;
    use std::time::Duration;

    use lode_core::{LodeError, Result};
    use lode_ipc::wsl::WslWireChange;

    pub struct FanotifyWatcher {
        _private: (),
    }

    impl FanotifyWatcher {
        pub fn start(_roots: &[PathBuf]) -> Result<Self> {
            Err(LodeError::Other(
                "fanotify is only supported on Linux".into(),
            ))
        }

        pub fn next_events(&mut self, _timeout: Duration) -> Result<Vec<WslWireChange>> {
            Ok(Vec::new())
        }
    }
}

pub use fanotify_impl::FanotifyWatcher;

pub struct InotifyWatcher {
    _watcher: RecommendedWatcher,
    rx: Receiver<notify::Result<Event>>,
}

impl InotifyWatcher {
    pub fn start(roots: &[PathBuf]) -> Result<Self> {
        let (tx, rx) = mpsc::channel();
        let mut watcher = notify::recommended_watcher(tx)
            .map_err(|e| LodeError::Other(format!("failed to start watcher: {e}")))?;
        for root in roots {
            watcher.watch(root, RecursiveMode::Recursive).map_err(|e| {
                LodeError::Other(format!("failed to watch '{}': {e}", root.display()))
            })?;
        }
        Ok(Self {
            _watcher: watcher,
            rx,
        })
    }

    pub fn next_events(&mut self, timeout: Duration) -> Result<Vec<WslWireChange>> {
        const MAX_RAW_BATCH: usize = 4096;
        let deadline = Instant::now() + timeout;
        let mut raw = Vec::new();

        let remaining = deadline.saturating_duration_since(Instant::now());
        match self.rx.recv_timeout(remaining) {
            Ok(Ok(ev)) => raw.push(ev),
            Ok(Err(e)) => return Err(LodeError::Other(format!("watcher error: {e}"))),
            Err(RecvTimeoutError::Timeout) => return Ok(Vec::new()),
            Err(RecvTimeoutError::Disconnected) => {
                return Err(LodeError::Other("watcher channel disconnected".into()));
            }
        }

        while raw.len() < MAX_RAW_BATCH {
            match self.rx.try_recv() {
                Ok(Ok(ev)) => raw.push(ev),
                Ok(Err(e)) => return Err(LodeError::Other(format!("watcher error: {e}"))),
                Err(_) => break,
            }
        }

        Ok(translate_notify_events(&raw))
    }
}

fn path_to_linux_string(path: &Path) -> Option<String> {
    let s = path.to_string_lossy().into_owned();
    #[cfg(unix)]
    if lode_ipc::wsl::validate_linux_path(&s).is_err() {
        return None;
    }
    Some(s)
}

fn upsert_or_delete_path(path: &Path) -> Option<WslWireChange> {
    if let Ok(Some(rec)) = stat_record(path) {
        Some(WslWireChange::Upsert(rec))
    } else {
        path_to_linux_string(path).map(|linux_path| WslWireChange::Delete { linux_path })
    }
}

fn translate_notify_events(events: &[Event]) -> Vec<WslWireChange> {
    let mut paired_from: HashSet<(usize, PathBuf)> = HashSet::new();
    let mut paired_to: HashSet<(usize, PathBuf)> = HashSet::new();
    for ev in events {
        if matches!(
            ev.kind,
            EventKind::Modify(ModifyKind::Name(RenameMode::Both))
        ) && ev.paths.len() >= 2
            && let Some(tracker) = ev.tracker()
        {
            paired_from.insert((tracker, ev.paths[0].clone()));
            paired_to.insert((tracker, ev.paths[1].clone()));
        }
    }

    let mut out = Vec::new();
    for ev in events {
        match ev.kind {
            EventKind::Create(_) | EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Any) => {
                for path in &ev.paths {
                    if let Some(change) = upsert_or_delete_path(path) {
                        out.push(change);
                    }
                }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
                if ev.paths.len() >= 2 {
                    let old_path = &ev.paths[0];
                    let new_path = &ev.paths[1];
                    if let Some(old_linux_path) = path_to_linux_string(old_path) {
                        if let Ok(Some(new_record)) = stat_record(new_path) {
                            out.push(WslWireChange::Rename {
                                old_linux_path,
                                new_record,
                            });
                        } else {
                            out.push(WslWireChange::Delete {
                                linux_path: old_linux_path,
                            });
                        }
                    }
                } else if let Some(path) = ev.paths.first()
                    && let Some(change) = upsert_or_delete_path(path)
                {
                    out.push(change);
                }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
                for path in &ev.paths {
                    if let Some(tracker) = ev.tracker()
                        && paired_from.contains(&(tracker, path.clone()))
                    {
                        continue;
                    }
                    if let Some(linux_path) = path_to_linux_string(path) {
                        out.push(WslWireChange::Delete { linux_path });
                    }
                }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
                for path in &ev.paths {
                    if let Some(tracker) = ev.tracker()
                        && paired_to.contains(&(tracker, path.clone()))
                    {
                        continue;
                    }
                    if let Some(change) = upsert_or_delete_path(path) {
                        out.push(change);
                    }
                }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::Any)) => {
                for path in &ev.paths {
                    if let Some(change) = upsert_or_delete_path(path) {
                        out.push(change);
                    }
                }
            }
            EventKind::Remove(_) => {
                for path in &ev.paths {
                    if let Some(linux_path) = path_to_linux_string(path) {
                        out.push(WslWireChange::Delete { linux_path });
                    }
                }
            }
            EventKind::Access(_)
            | EventKind::Other
            | EventKind::Any
            | EventKind::Modify(
                ModifyKind::Name(RenameMode::Other) | ModifyKind::Metadata(_) | ModifyKind::Other,
            ) => {}
        }
    }
    out
}

pub enum WslWatcher {
    Fanotify(FanotifyWatcher),
    Inotify(InotifyWatcher),
    WalkOnly,
}

impl WslWatcher {
    pub fn start(roots: &[PathBuf], pref: WatchPreference) -> Result<Self> {
        match pref {
            WatchPreference::Auto => match FanotifyWatcher::start(roots) {
                Ok(w) => Ok(Self::Fanotify(w)),
                Err(_) => InotifyWatcher::start(roots).map(Self::Inotify),
            },
            WatchPreference::Fanotify => FanotifyWatcher::start(roots).map(Self::Fanotify),
            WatchPreference::Inotify => InotifyWatcher::start(roots).map(Self::Inotify),
            WatchPreference::WalkOnly => Ok(Self::WalkOnly),
        }
    }

    pub fn mode(&self) -> WslWatchMode {
        match self {
            Self::Fanotify(_) => WslWatchMode::Fanotify,
            Self::Inotify(_) => WslWatchMode::Inotify,
            Self::WalkOnly => WslWatchMode::WalkOnly,
        }
    }

    pub fn next_events(&mut self, timeout: Duration) -> Result<Vec<WslWireChange>> {
        match self {
            Self::Fanotify(w) => w.next_events(timeout),
            Self::Inotify(w) => w.next_events(timeout),
            Self::WalkOnly => {
                std::thread::sleep(timeout);
                Ok(Vec::new())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_fanotify_buffer_valid_truncated_and_malformed() {
        let mut buf = Vec::new();
        let event_len: u32 = 24 + 32;
        buf.extend_from_slice(&event_len.to_ne_bytes());
        buf.push(3);
        buf.push(0);
        buf.extend_from_slice(&24u16.to_ne_bytes());
        buf.extend_from_slice(&0x100u64.to_ne_bytes());
        buf.extend_from_slice(&(-1i32).to_ne_bytes());
        buf.extend_from_slice(&1234i32.to_ne_bytes());

        buf.push(FAN_EVENT_INFO_TYPE_DFID_NAME);
        buf.push(0);
        buf.extend_from_slice(&32u16.to_ne_bytes());
        buf.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        buf.extend_from_slice(&4u32.to_ne_bytes());
        buf.extend_from_slice(&7i32.to_ne_bytes());
        buf.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        buf.extend_from_slice(b"a.txt\0\0\0");

        let parsed = parse_fanotify_buffer(&buf);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].mask, 0x100);
        assert_eq!(parsed[0].pid, 1234);
        assert_eq!(parsed[0].fd, -1);
        assert_eq!(parsed[0].fsid, Some([1, 2, 3, 4, 5, 6, 7, 8]));
        assert_eq!(parsed[0].file_handle_type, Some(7));
        assert_eq!(
            parsed[0].file_handle_bytes.as_deref(),
            Some(&[0xAA, 0xBB, 0xCC, 0xDD][..])
        );
        assert_eq!(parsed[0].name.as_deref(), Some("a.txt"));

        // Truncated
        assert!(parse_fanotify_buffer(&buf[..10]).is_empty());
        assert!(parse_fanotify_buffer(&buf[..30]).is_empty());

        // Malformed metadata_len > event_len
        let mut bad = buf.clone();
        bad[6..8].copy_from_slice(&99u16.to_ne_bytes());
        assert!(parse_fanotify_buffer(&bad).is_empty());

        // Malformed huge handle_bytes_len inside info header
        let mut bad_handle = buf;
        bad_handle[36..40].copy_from_slice(&u32::MAX.to_ne_bytes());
        let parsed_bad = parse_fanotify_buffer(&bad_handle);
        assert_eq!(parsed_bad.len(), 1);
        assert_eq!(parsed_bad[0].file_handle_bytes, None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fanotify_mask_handles_overflow_and_combined_delete_upsert() {
        assert!(fanotify_impl::has_overflow(libc::FAN_Q_OVERFLOW));
        assert!(!fanotify_impl::has_overflow(libc::FAN_CREATE));

        let dir = tempfile::tempdir().unwrap();
        let existing = dir.path().join("present.txt");
        let missing = dir.path().join("absent.txt");
        std::fs::write(&existing, "data").unwrap();

        let combined_mask = libc::FAN_DELETE | libc::FAN_CREATE;
        let present_ev = fanotify_impl::resolve_mask_change(combined_mask, &existing)
            .unwrap()
            .expect("expected change");
        assert!(matches!(present_ev, WslWireChange::Upsert(r) if r.name == "present.txt"));

        let missing_ev = fanotify_impl::resolve_mask_change(combined_mask, &missing)
            .unwrap()
            .expect("expected change");
        assert!(matches!(missing_ev, WslWireChange::Delete { .. }));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn inotify_watcher_detects_create_modify_rename_delete() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_path_buf();
        let mut watcher =
            WslWatcher::start(std::slice::from_ref(&root), WatchPreference::Inotify).unwrap();
        assert_eq!(watcher.mode(), WslWatchMode::Inotify);

        let a = root.join("alpha.txt");
        let b = root.join("beta.txt");

        let collect_until = |watcher: &mut WslWatcher,
                             pred: &dyn Fn(&[WslWireChange]) -> bool|
         -> Vec<WslWireChange> {
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut acc = Vec::new();
            while Instant::now() < deadline {
                acc.extend(watcher.next_events(Duration::from_millis(50)).unwrap());
                if pred(&acc) {
                    return acc;
                }
            }
            acc
        };

        // 1. Create
        std::fs::write(&a, "hello").unwrap();
        let created = collect_until(&mut watcher, &|evs| {
            evs.iter()
                .any(|e| matches!(e, WslWireChange::Upsert(r) if r.name == "alpha.txt"))
        });
        assert!(
            created
                .iter()
                .any(|e| matches!(e, WslWireChange::Upsert(r) if r.name == "alpha.txt")),
            "expected create Upsert for alpha.txt, got {created:?}"
        );

        // 2. Modify
        std::fs::write(&a, "hello world").unwrap();
        let modified = collect_until(&mut watcher, &|evs| {
            evs.iter().any(
                |e| matches!(e, WslWireChange::Upsert(r) if r.name == "alpha.txt" && r.size == 11),
            )
        });
        assert!(
            modified.iter().any(
                |e| matches!(e, WslWireChange::Upsert(r) if r.name == "alpha.txt" && r.size == 11)
            ),
            "expected modify Upsert (size 11) for alpha.txt, got {modified:?}"
        );

        // 3. Rename
        std::fs::rename(&a, &b).unwrap();
        let renamed = collect_until(&mut watcher, &|evs| {
            evs.iter().any(|e| match e {
                WslWireChange::Rename {
                    old_linux_path,
                    new_record,
                } => old_linux_path.ends_with("alpha.txt") && new_record.name == "beta.txt",
                WslWireChange::Upsert(r) => r.name == "beta.txt",
                _ => false,
            })
        });
        assert!(
            renamed.iter().any(|e| matches!(
                e,
                WslWireChange::Rename { old_linux_path, new_record }
                    if old_linux_path.ends_with("alpha.txt") && new_record.name == "beta.txt"
            ) || matches!(e, WslWireChange::Upsert(r) if r.name == "beta.txt")),
            "expected Rename/Upsert for beta.txt, got {renamed:?}"
        );

        // 4. Delete
        std::fs::remove_file(&b).unwrap();
        let deleted = collect_until(&mut watcher, &|evs| {
            evs.iter().any(
                |e| matches!(e, WslWireChange::Delete { linux_path } if linux_path.ends_with("beta.txt")),
            )
        });
        assert!(
            deleted.iter().any(
                |e| matches!(e, WslWireChange::Delete { linux_path } if linux_path.ends_with("beta.txt"))
            ),
            "expected Delete for beta.txt, got {deleted:?}"
        );
    }
}
