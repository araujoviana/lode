//! Windows-only named-pipe service host, caller token impersonation,
//! `AccessCheck` ACL evaluator, and read-only NTFS USN volume backend.
//!
//! Every `unsafe` block is isolated to this module and documents its invariants.

use std::collections::HashMap;
use std::ffi::c_void;
use std::io::{self, Read, Write};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use lode_core::{AclChecker, Checkpoint, LodeError, Result};
use lode_ipc::ntfs::{NTFS_PIPE_NAME, NtfsWireChange, NtfsWireRecord};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF, ERROR_INSUFFICIENT_BUFFER,
    ERROR_IO_PENDING, ERROR_JOURNAL_ENTRY_DELETED, ERROR_JOURNAL_NOT_ACTIVE, ERROR_MORE_DATA,
    ERROR_NO_MORE_FILES, ERROR_PIPE_CONNECTED, GENERIC_READ, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree, NO_ERROR, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::{
    AccessCheck, DACL_SECURITY_INFORMATION, DuplicateToken, GENERIC_MAPPING,
    GROUP_SECURITY_INFORMATION, MapGenericMask, OWNER_SECURITY_INFORMATION, PRIVILEGE_SET,
    PSECURITY_DESCRIPTOR, RevertToSelf, SECURITY_ATTRIBUTES, SecurityImpersonation,
    TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_FIRST_PIPE_INSTANCE,
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE,
    FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE,
    FlushFileBuffers, GetDriveTypeW, GetLogicalDrives, GetVolumeInformationW, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_ENUM_USN_DATA, FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, MFT_ENUM_DATA_V0,
    READ_USN_JOURNAL_DATA_V0, USN_JOURNAL_DATA_V0,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
    SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, INFINITE, OpenThreadToken, ResetEvent, SetEvent,
    WaitForMultipleObjects,
};

use crate::acl::SubtreeAclFilter;
use crate::mft::{FILE_ATTRIBUTE_DIRECTORY, NTFS_ROOT_FRN};
use crate::server::{BackendCatchUp, NtfsVolumeBackend, serve_connection};
use crate::usn::{UsnTracker, parse_usn_enum_buffer, parse_usn_journal_buffer};

/// Service name registered with the Windows Service Control Manager.
pub const SERVICE_NAME: &str = "LodeNtfsSvc";

/// SDDL granting SYSTEM full access and interactive local users read/write.
const PIPE_SDDL: &str = "D:(A;;GA;;;SY)(A;;GRGW;;;IU)";

const PIPE_BUFFER_BYTES: u32 = 64 * 1024;
const USN_IOCTL_BUFFER_U64S: usize = 8 * 1024; // 64 KiB, 8-byte aligned
const DRIVE_FIXED_VALUE: u32 = 3;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static STOP_EVENT_HANDLE: AtomicUsize = AtomicUsize::new(0);
static SERVICE_STATUS_HANDLE_CELL: Mutex<usize> = Mutex::new(0);

/// RAII wrapper around a Win32 `HANDLE`.
struct OwnedHandle(HANDLE);

// SAFETY: Win32 kernel object handles (`HANDLE`) are process-wide and safe to
// send/share across threads when closed once via `OwnedHandle::drop`.
unsafe impl Send for OwnedHandle {}
// SAFETY: Shared read-only handle operations (`AccessCheck`, event signaling) are thread-safe.
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    fn from_raw(h: HANDLE) -> Result<Self> {
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return Err(LodeError::Io(io::Error::last_os_error()));
        }
        Ok(Self(h))
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is exclusively owned by this guard and closed once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// RAII wrapper freeing memory allocated by Win32 APIs (`LocalAlloc` / SDDL).
struct LocalFreeGuard(*mut c_void);

impl LocalFreeGuard {
    fn raw(&self) -> *mut c_void {
        self.0
    }
}

impl Drop for LocalFreeGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was returned by a Win32 API requiring `LocalFree`.
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}

/// RAII guard for impersonating a named-pipe client and capturing its token.
struct ImpersonationGuard {
    token: Arc<OwnedHandle>,
}

impl ImpersonationGuard {
    fn impersonate_and_duplicate(pipe: HANDLE) -> Result<Self> {
        // SAFETY: `pipe` is a valid connected server-side named-pipe handle.
        let ok = unsafe { ImpersonateNamedPipeClient(pipe) };
        if ok == 0 {
            return Err(LodeError::Io(io::Error::last_os_error()));
        }

        // Immediately construct revert guard so every error path calls RevertToSelf.
        let revert = RevertGuard;

        let mut thread_token: HANDLE = null_mut();
        // SAFETY: `GetCurrentThread` returns a valid pseudo-handle and `thread_token`
        // points to writable stack storage.
        let tok_ok = unsafe {
            OpenThreadToken(
                GetCurrentThread(),
                TOKEN_DUPLICATE | TOKEN_QUERY,
                1,
                &mut thread_token,
            )
        };
        if tok_ok == 0 {
            return Err(LodeError::Io(io::Error::last_os_error()));
        }
        let thread_token = OwnedHandle::from_raw(thread_token)?;

        let mut dup_token: HANDLE = null_mut();
        // SAFETY: `thread_token` is a valid open thread token and `dup_token` is
        // writable stack storage.
        let dup_ok =
            unsafe { DuplicateToken(thread_token.raw(), SecurityImpersonation, &mut dup_token) };
        if dup_ok == 0 {
            return Err(LodeError::Io(io::Error::last_os_error()));
        }
        let token = Arc::new(OwnedHandle::from_raw(dup_token)?);

        // Revert thread impersonation immediately; keep the duplicated token for AccessCheck.
        drop(revert);
        Ok(Self { token })
    }

    fn token(&self) -> Arc<OwnedHandle> {
        Arc::clone(&self.token)
    }
}

struct RevertGuard;

impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: Paired with a successful `ImpersonateNamedPipeClient` on this thread.
        let ok = unsafe { RevertToSelf() };
        if ok == 0 {
            // Never allow the privileged service thread to continue impersonating a client.
            std::process::abort();
        }
    }
}

/// Evaluates directory listing permissions against an owned client token.
pub struct WinTokenAclChecker {
    token: Arc<OwnedHandle>,
}

impl WinTokenAclChecker {
    fn from_token(token: Arc<OwnedHandle>) -> Self {
        Self { token }
    }
}

impl AclChecker for WinTokenAclChecker {
    fn can_list_dir(&self, dir_path: &str) -> Result<bool> {
        let extended = to_extended_path(dir_path);
        let wide = to_wide_null(&extended);

        let mut sec_desc: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `wide` is null-terminated UTF-16 and `sec_desc` receives a
        // LocalAlloc-owned security descriptor freed by `LocalFreeGuard`.
        let status = unsafe {
            GetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut sec_desc,
            )
        };
        if status == ERROR_ACCESS_DENIED {
            return Ok(false);
        }
        if status != NO_ERROR || sec_desc.is_null() {
            return Ok(false); // Fail closed on any ACL retrieval error.
        }
        let _sd_guard = LocalFreeGuard(sec_desc);

        let mut desired: u32 = FILE_LIST_DIRECTORY | FILE_TRAVERSE;
        let mapping = GENERIC_MAPPING {
            GenericRead: FILE_GENERIC_READ,
            GenericWrite: FILE_GENERIC_WRITE,
            GenericExecute: FILE_GENERIC_EXECUTE,
            GenericAll: FILE_ALL_ACCESS,
        };
        // SAFETY: `desired` and `mapping` are valid stack values.
        unsafe {
            MapGenericMask(&mut desired, &mapping);
        }

        let init_u64s = (std::mem::size_of::<PRIVILEGE_SET>() + 64).div_ceil(8);
        let mut priv_buf = vec![0u64; init_u64s];
        let mut priv_len = (priv_buf.len() * 8) as u32;
        let mut granted: u32 = 0;
        let mut access_status: i32 = 0;

        loop {
            // SAFETY: `priv_buf` is 8-byte aligned (`>= align_of::<PRIVILEGE_SET>()`),
            // all pointers reference live buffers, and `priv_len` matches byte capacity.
            let ok = unsafe {
                AccessCheck(
                    sec_desc,
                    self.token.raw(),
                    desired,
                    &mapping,
                    priv_buf.as_mut_ptr().cast::<PRIVILEGE_SET>(),
                    &mut priv_len,
                    &mut granted,
                    &mut access_status,
                )
            };
            if ok != 0 {
                return Ok(access_status != 0);
            }
            // SAFETY: Calling `GetLastError` immediately after a failed Win32 call.
            let err = unsafe { GetLastError() };
            if err == ERROR_INSUFFICIENT_BUFFER && (priv_len as usize) > priv_buf.len() * 8 {
                if (priv_len as usize) > 64 * 1024 {
                    return Ok(false);
                }
                priv_buf.resize((priv_len as usize).div_ceil(8), 0);
                priv_len = (priv_buf.len() * 8) as u32;
                continue;
            }
            return Ok(false); // Fail closed.
        }
    }

    fn can_read_file(&self, _file_path: &str) -> Result<bool> {
        // `lode-ntfs-svc` never opens or reads file contents.
        Ok(false)
    }
}

type DirFrnMap = HashMap<u128, (u128, String)>;

/// Strictly read-only NTFS backend backed by USN journal IOCTLs.
#[derive(Debug, Default)]
pub struct WinNtfsBackend {
    /// Cached per-volume directory FRN -> (parent_frn, name) map seeded by `snapshot`
    /// and kept updated across `changes_since` calls.
    dir_maps: Mutex<HashMap<char, DirFrnMap>>,
}

impl WinNtfsBackend {
    fn open_volume_readonly(volume: char) -> Result<OwnedHandle> {
        let vol = volume.to_ascii_uppercase();
        let path = format!(r"\\.\{vol}:");
        let wide = to_wide_null(&path);
        // SAFETY: `wide` is null-terminated UTF-16; opens volume strictly read-only.
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        OwnedHandle::from_raw(handle)
    }

    fn query_usn_journal(handle: HANDLE) -> Result<USN_JOURNAL_DATA_V0> {
        // SAFETY: `USN_JOURNAL_DATA_V0` is a plain-old-data C struct where all-zero is valid.
        let mut data: USN_JOURNAL_DATA_V0 = unsafe { std::mem::zeroed() };
        let mut returned: u32 = 0;
        // SAFETY: `handle` is a valid read-only volume handle; `data` is properly
        // sized stack storage for `USN_JOURNAL_DATA_V0`.
        let ok = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_QUERY_USN_JOURNAL,
                null(),
                0,
                (&mut data as *mut USN_JOURNAL_DATA_V0).cast::<c_void>(),
                std::mem::size_of::<USN_JOURNAL_DATA_V0>() as u32,
                &mut returned,
                null_mut(),
            )
        };
        if ok == 0 {
            return Err(LodeError::Io(io::Error::last_os_error()));
        }
        Ok(data)
    }
}

impl NtfsVolumeBackend for WinNtfsBackend {
    fn list_volumes(&self) -> Result<Vec<String>> {
        // SAFETY: `GetLogicalDrives` takes no arguments and has no preconditions.
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for idx in 0..26u32 {
            if (mask & (1 << idx)) == 0 {
                continue;
            }
            let letter = (b'A' + idx as u8) as char;
            let root = format!(r"{letter}:\");
            let root_w = to_wide_null(&root);
            // SAFETY: `root_w` is null-terminated UTF-16.
            if unsafe { GetDriveTypeW(root_w.as_ptr()) } != DRIVE_FIXED_VALUE {
                continue;
            }
            let mut fs_name = [0u16; 32];
            // SAFETY: `fs_name` buffer length matches `fs_name.len()`.
            let ok = unsafe {
                GetVolumeInformationW(
                    root_w.as_ptr(),
                    null_mut(),
                    0,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    fs_name.as_mut_ptr(),
                    fs_name.len() as u32,
                )
            };
            if ok != 0 {
                let end = fs_name
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(fs_name.len());
                let name = String::from_utf16_lossy(&fs_name[..end]);
                if name.eq_ignore_ascii_case("NTFS") {
                    out.push(letter.to_string());
                }
            }
        }
        Ok(out)
    }

    fn snapshot(
        &self,
        volume: char,
        sink: &mut dyn FnMut(NtfsWireRecord) -> Result<()>,
    ) -> Result<Checkpoint> {
        let vol = volume.to_ascii_uppercase();
        let vol_prefix = format!(r"{vol}:\");
        let handle = Self::open_volume_readonly(vol)?;
        let journal = Self::query_usn_journal(handle.raw())?;

        // Pass 1: collect directories only to keep memory bounded while resolving paths.
        let mut dirs: HashMap<u128, (u128, String)> = HashMap::new();
        let mut files = Vec::new();

        let mut med = MFT_ENUM_DATA_V0 {
            StartFileReferenceNumber: 0,
            LowUsn: 0,
            HighUsn: journal.NextUsn,
        };
        let mut buf = vec![0u64; USN_IOCTL_BUFFER_U64S];
        let buf_bytes = buf.len() * 8;

        loop {
            let mut returned: u32 = 0;
            // SAFETY: `med` and `buf` are live and properly aligned for `FSCTL_ENUM_USN_DATA`.
            let ok = unsafe {
                DeviceIoControl(
                    handle.raw(),
                    FSCTL_ENUM_USN_DATA,
                    (&med as *const MFT_ENUM_DATA_V0).cast::<c_void>(),
                    std::mem::size_of::<MFT_ENUM_DATA_V0>() as u32,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf_bytes as u32,
                    &mut returned,
                    null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: Calling `GetLastError` immediately after `DeviceIoControl`.
                let err = unsafe { GetLastError() };
                if err == ERROR_HANDLE_EOF || err == ERROR_NO_MORE_FILES {
                    break;
                }
                return Err(LodeError::Io(io::Error::from_raw_os_error(err as i32)));
            }
            let n = returned as usize;
            if n > buf_bytes {
                return Err(LodeError::IndexCorrupt(
                    "FSCTL_ENUM_USN_DATA returned length exceeding buffer".into(),
                ));
            }
            // SAFETY: `buf` is initialized `u64` storage of length `buf_bytes` and `n <= buf_bytes`.
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
            let (next_frn, recs) = parse_usn_enum_buffer(bytes)?;
            for rec in recs {
                if (rec.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
                    dirs.insert(rec.frn, (rec.parent_frn, rec.file_name.clone()));
                }
                files.push(rec);
            }
            if next_frn == med.StartFileReferenceNumber {
                break;
            }
            med.StartFileReferenceNumber = next_frn;
        }

        // Build tracker from directories only for parent path resolution.
        let mut tracker = UsnTracker::new();
        tracker.insert_entry(NTFS_ROOT_FRN, NTFS_ROOT_FRN, ".".into(), true, false);
        for (&frn, (parent_frn, name)) in &dirs {
            tracker.insert_entry(frn, *parent_frn, name.clone(), true, false);
        }

        for rec in files {
            if let Some(path) = tracker.resolve_path(&vol_prefix, rec.parent_frn, &rec.file_name) {
                let is_dir = (rec.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                let is_reparse = rec.is_reparse();
                sink(NtfsWireRecord {
                    frn: rec.frn,
                    parent_frn: rec.parent_frn,
                    path,
                    name: rec.file_name,
                    size: 0,
                    mtime_ms: rec.timestamp_ms,
                    is_dir,
                    is_reparse,
                    hardlink_count: 1,
                })?;
            }
        }

        // Persist the directory FRN map so incremental USN catch-up can resolve subtree paths.
        {
            let mut maps = self.dir_maps.lock().unwrap_or_else(|e| e.into_inner());
            maps.insert(vol, dirs);
        }

        Ok(Checkpoint {
            volume_id: vol.to_string(),
            journal_id: journal.UsnJournalID,
            cursor: journal.NextUsn as u64,
        })
    }

    fn changes_since(
        &self,
        volume: char,
        journal_id: u64,
        next_usn: i64,
        sink: &mut dyn FnMut(NtfsWireChange) -> Result<()>,
    ) -> Result<BackendCatchUp> {
        let vol = volume.to_ascii_uppercase();
        let vol_prefix = format!(r"{vol}:\");
        let handle = Self::open_volume_readonly(vol)?;
        let journal = match Self::query_usn_journal(handle.raw()) {
            Ok(j) => j,
            Err(LodeError::Io(e)) if e.raw_os_error() == Some(ERROR_JOURNAL_NOT_ACTIVE as i32) => {
                return Ok(BackendCatchUp::RescanRequired(
                    "USN journal is not active".into(),
                ));
            }
            Err(e) => return Err(e),
        };

        if journal.UsnJournalID != journal_id {
            return Ok(BackendCatchUp::RescanRequired(format!(
                "USN journal ID changed ({journal_id} -> {})",
                journal.UsnJournalID
            )));
        }

        let mut tracker = {
            let maps = self.dir_maps.lock().unwrap_or_else(|e| e.into_inner());
            let Some(dirs) = maps.get(&vol) else {
                return Ok(BackendCatchUp::RescanRequired(
                    "directory FRN map not cached after service restart".into(),
                ));
            };
            let mut t = UsnTracker::new();
            t.insert_entry(NTFS_ROOT_FRN, NTFS_ROOT_FRN, ".".into(), true, false);
            for (&frn, (parent_frn, name)) in dirs {
                t.insert_entry(frn, *parent_frn, name.clone(), true, false);
            }
            t
        };
        let mut cursor = next_usn;
        let mut buf = vec![0u64; USN_IOCTL_BUFFER_U64S];
        let buf_bytes = buf.len() * 8;

        while cursor < journal.NextUsn {
            let read_data = READ_USN_JOURNAL_DATA_V0 {
                StartUsn: cursor,
                ReasonMask: 0xFFFF_FFFF,
                ReturnOnlyOnClose: 0,
                Timeout: 0,
                BytesToWaitFor: 0,
                UsnJournalID: journal_id,
            };
            let mut returned: u32 = 0;
            // SAFETY: `read_data` and `buf` are live and properly aligned.
            let ok = unsafe {
                DeviceIoControl(
                    handle.raw(),
                    FSCTL_READ_USN_JOURNAL,
                    (&read_data as *const READ_USN_JOURNAL_DATA_V0).cast::<c_void>(),
                    std::mem::size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf_bytes as u32,
                    &mut returned,
                    null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: Calling `GetLastError` immediately after `DeviceIoControl`.
                let err = unsafe { GetLastError() };
                if err == ERROR_JOURNAL_ENTRY_DELETED || err == ERROR_JOURNAL_NOT_ACTIVE {
                    return Ok(BackendCatchUp::RescanRequired(format!(
                        "USN journal catch-up invalidated (win32 error {err})"
                    )));
                }
                if err == ERROR_HANDLE_EOF {
                    break;
                }
                return Err(LodeError::Io(io::Error::from_raw_os_error(err as i32)));
            }
            let n = returned as usize;
            if n > buf_bytes {
                return Err(LodeError::IndexCorrupt(
                    "FSCTL_READ_USN_JOURNAL returned length exceeding buffer".into(),
                ));
            }
            // SAFETY: `buf` is initialized `u64` storage of length `buf_bytes` and `n <= buf_bytes`.
            let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n) };
            let (new_cursor, recs) = parse_usn_journal_buffer(bytes)?;
            for rec in recs {
                {
                    let mut maps = self.dir_maps.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(dirs) = maps.get_mut(&vol) {
                        let is_dir = rec.is_dir();
                        const FILE_DELETE: u32 = 0x0000_0200;
                        if is_dir {
                            if (rec.reason & FILE_DELETE) != 0 {
                                dirs.remove(&rec.frn);
                            } else {
                                dirs.insert(rec.frn, (rec.parent_frn, rec.file_name.clone()));
                            }
                        }
                    }
                }
                for ev in tracker.process_record(&vol_prefix, &rec) {
                    sink(ev)?;
                }
            }
            if new_cursor <= cursor {
                break;
            }
            cursor = new_cursor;
        }

        Ok(BackendCatchUp::Done(Checkpoint {
            volume_id: vol.to_string(),
            journal_id,
            cursor: cursor.max(0) as u64,
        }))
    }
}

fn create_manual_event() -> Result<OwnedHandle> {
    // SAFETY: Creating an unnamed manual-reset unsignaled Win32 event object.
    let h = unsafe { CreateEventW(null(), 1, 0, null()) };
    OwnedHandle::from_raw(h)
}

/// Thin `Read + Write` wrapper over an overlapped server-side named-pipe handle.
struct PipeStream {
    pipe: HANDLE,
    io_event: OwnedHandle,
}

impl PipeStream {
    fn new(pipe: HANDLE) -> Result<Self> {
        Ok(Self {
            pipe,
            io_event: create_manual_event()?,
        })
    }

    fn finish_overlapped(&self, ov: &OVERLAPPED) -> io::Result<usize> {
        let mut transferred: u32 = 0;
        // SAFETY: `self.pipe` and `ov` (including `ov.hEvent`) are live while waiting.
        let ok = unsafe { GetOverlappedResult(self.pipe, ov, &mut transferred, 1) };
        if ok != 0 {
            return Ok(transferred as usize);
        }
        // SAFETY: Immediately reading Win32 error after `GetOverlappedResult`.
        let err = unsafe { GetLastError() };
        if err == ERROR_MORE_DATA {
            return Ok(transferred as usize);
        }
        if err == 109 {
            return Ok(0);
        }
        Err(io::Error::from_raw_os_error(err as i32))
    }
}

impl Read for PipeStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let len = buf.len().min(u32::MAX as usize) as u32;
        let mut read_bytes: u32 = 0;
        // SAFETY: `self.io_event` is a valid manual-reset event handle.
        unsafe {
            ResetEvent(self.io_event.raw());
        }
        // SAFETY: `OVERLAPPED` is valid when zero-initialized with `hEvent` set.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.io_event.raw();
        // SAFETY: `self.pipe` is a live connected overlapped pipe handle; `buf` and `ov`
        // stay live until synchronous completion or `GetOverlappedResult` finishes.
        let ok = unsafe { ReadFile(self.pipe, buf.as_mut_ptr(), len, &mut read_bytes, &mut ov) };
        if ok != 0 {
            return Ok(read_bytes as usize);
        }
        // SAFETY: Immediately reading Win32 error after `ReadFile` failure.
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            return self.finish_overlapped(&ov);
        }
        if err == ERROR_MORE_DATA {
            return Ok(read_bytes as usize);
        }
        if err == 109 {
            // ERROR_BROKEN_PIPE => clean EOF
            return Ok(0);
        }
        Err(io::Error::from_raw_os_error(err as i32))
    }
}

impl Write for PipeStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let len = buf.len().min(u32::MAX as usize) as u32;
        let mut written: u32 = 0;
        // SAFETY: `self.io_event` is a valid manual-reset event handle.
        unsafe {
            ResetEvent(self.io_event.raw());
        }
        // SAFETY: `OVERLAPPED` is valid when zero-initialized with `hEvent` set.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = self.io_event.raw();
        // SAFETY: `self.pipe` is a live connected overlapped pipe handle; `buf` and `ov`
        // stay live until synchronous completion or `GetOverlappedResult` finishes.
        let ok = unsafe { WriteFile(self.pipe, buf.as_ptr(), len, &mut written, &mut ov) };
        if ok != 0 {
            return Ok(written as usize);
        }
        // SAFETY: Immediately reading Win32 error after `WriteFile` failure.
        let err = unsafe { GetLastError() };
        if err == ERROR_IO_PENDING {
            return self.finish_overlapped(&ov);
        }
        Err(io::Error::from_raw_os_error(err as i32))
    }

    fn flush(&mut self) -> io::Result<()> {
        // SAFETY: `self.pipe` is a live connected server-side pipe handle.
        let ok = unsafe { FlushFileBuffers(self.pipe) };
        if ok != 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

fn create_secure_pipe() -> Result<OwnedHandle> {
    let sddl_w = to_wide_null(PIPE_SDDL);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let mut sd_size: u32 = 0;
    // SAFETY: `sddl_w` is null-terminated UTF-16; returned descriptor is freed by `LocalFreeGuard`.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            &mut sd_size,
        )
    };
    if ok == 0 || sd.is_null() {
        return Err(LodeError::Io(io::Error::last_os_error()));
    }
    let sd_guard = LocalFreeGuard(sd);

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_guard.raw(),
        bInheritHandle: 0,
    };
    let pipe_name = to_wide_null(NTFS_PIPE_NAME);

    // SAFETY: `pipe_name` is null-terminated UTF-16 and `sa` points to a valid
    // security descriptor for the duration of `CreateNamedPipeW`.
    // `FILE_FLAG_FIRST_PIPE_INSTANCE` fails closed if another process already owns the pipe.
    let handle = unsafe {
        CreateNamedPipeW(
            pipe_name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &sa,
        )
    };
    OwnedHandle::from_raw(handle)
}

struct PipeServer {
    stop_event: OwnedHandle,
    connect_event: OwnedHandle,
    pipe: OwnedHandle,
}

impl PipeServer {
    fn init() -> Result<Self> {
        STOP_REQUESTED.store(false, Ordering::SeqCst);
        let stop_event = create_manual_event()?;
        let connect_event = create_manual_event()?;
        let pipe = create_secure_pipe()?;
        STOP_EVENT_HANDLE.store(stop_event.raw() as usize, Ordering::SeqCst);
        Ok(Self {
            stop_event,
            connect_event,
            pipe,
        })
    }

    fn serve_loop(self) {
        let backend = WinNtfsBackend::default();

        while !STOP_REQUESTED.load(Ordering::SeqCst) {
            // SAFETY: `self.connect_event` is a valid manual-reset event handle.
            unsafe {
                ResetEvent(self.connect_event.raw());
            }
            // SAFETY: `OVERLAPPED` is valid when zero-initialized with `hEvent` set.
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = self.connect_event.raw();
            // SAFETY: `self.pipe` and `ov` are valid for the overlapped `ConnectNamedPipe` call.
            let connected = unsafe { ConnectNamedPipe(self.pipe.raw(), &mut ov) };
            if connected == 0 {
                // SAFETY: Calling `GetLastError` immediately after `ConnectNamedPipe`.
                let err = unsafe { GetLastError() };
                if err == ERROR_IO_PENDING {
                    let wait_handles = [self.stop_event.raw(), self.connect_event.raw()];
                    // SAFETY: Both handles in `wait_handles` are live for the duration of the wait.
                    let wait = unsafe {
                        WaitForMultipleObjects(
                            wait_handles.len() as u32,
                            wait_handles.as_ptr(),
                            0,
                            INFINITE,
                        )
                    };
                    if wait == WAIT_OBJECT_0 || STOP_REQUESTED.load(Ordering::SeqCst) {
                        // SAFETY: Cancel the pending overlapped connect before dropping `ov`.
                        unsafe {
                            CancelIoEx(self.pipe.raw(), &ov);
                        }
                        let mut ignored: u32 = 0;
                        // SAFETY: Wait for cancellation so `ov` is no longer referenced by the kernel.
                        unsafe {
                            GetOverlappedResult(self.pipe.raw(), &ov, &mut ignored, 1);
                        }
                        break;
                    }
                    if wait != WAIT_OBJECT_0 + 1 {
                        continue;
                    }
                } else if err != ERROR_PIPE_CONNECTED {
                    continue;
                }
            }

            if let (Ok(guard), Ok(mut stream)) = (
                ImpersonationGuard::impersonate_and_duplicate(self.pipe.raw()),
                PipeStream::new(self.pipe.raw()),
            ) {
                let checker = WinTokenAclChecker::from_token(guard.token());
                let mut acl = SubtreeAclFilter::new(checker);
                let _ = serve_connection(&mut stream, &backend, &mut acl);
            }

            // Keep the first pipe handle open across clients to prevent pipe-squatting gaps.
            // SAFETY: `self.pipe` is a valid server-side named-pipe handle.
            unsafe {
                DisconnectNamedPipe(self.pipe.raw());
            }
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        STOP_EVENT_HANDLE.store(0, Ordering::SeqCst);
    }
}

/// Runs the named-pipe server loop in the foreground (elevated dev `--console` mode).
pub fn run_console() -> Result<()> {
    PipeServer::init()?.serve_loop();
    Ok(())
}

/// Starts the minimal Windows Service Control Manager (SCM) host.
pub fn run_service() -> Result<()> {
    let mut name_w = to_wide_null(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name_w.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: null_mut(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: `table` is null-terminated and lives for the duration of the call.
    let ok = unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) };
    if ok == 0 {
        return Err(LodeError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

unsafe extern "system" fn service_ctrl_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            STOP_REQUESTED.store(true, Ordering::SeqCst);
            let ev = STOP_EVENT_HANDLE.load(Ordering::SeqCst);
            if ev != 0 {
                // SAFETY: `STOP_EVENT_HANDLE` holds a live manual-reset event while
                // `PipeServer` is alive.
                unsafe {
                    SetEvent(ev as HANDLE);
                }
            }
            set_service_status(SERVICE_STOP_PENDING, 0, 0);
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => NO_ERROR,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut *mut u16) {
    let name_w = to_wide_null(SERVICE_NAME);
    // SAFETY: `name_w` is null-terminated UTF-16 and `service_ctrl_handler` matches the ABI.
    let status_handle: SERVICE_STATUS_HANDLE = unsafe {
        RegisterServiceCtrlHandlerExW(name_w.as_ptr(), Some(service_ctrl_handler), null_mut())
    };
    if status_handle.is_null() {
        return;
    }
    *SERVICE_STATUS_HANDLE_CELL.lock().unwrap() = status_handle as usize;

    set_service_status(SERVICE_START_PENDING, 0, 0);

    match PipeServer::init() {
        Ok(server) => {
            set_service_status(
                SERVICE_RUNNING,
                SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
                0,
            );
            server.serve_loop();
            set_service_status(SERVICE_STOPPED, 0, 0);
        }
        Err(err) => {
            let win32_exit_code = match err {
                LodeError::Io(io_err) => io_err
                    .raw_os_error()
                    .and_then(|c| u32::try_from(c).ok())
                    .filter(|&c| c != 0)
                    .unwrap_or(1),
                _ => 1,
            };
            set_service_status(SERVICE_STOPPED, 0, win32_exit_code);
        }
    }
}

fn set_service_status(current_state: u32, controls_accepted: u32, win32_exit_code: u32) {
    let raw_handle = *SERVICE_STATUS_HANDLE_CELL.lock().unwrap();
    if raw_handle == 0 {
        return;
    }
    let handle = raw_handle as SERVICE_STATUS_HANDLE;
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: current_state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    // SAFETY: `handle` was returned by `RegisterServiceCtrlHandlerExW` and `status` is valid stack data.
    unsafe {
        SetServiceStatus(handle, &status);
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn to_extended_path(path: &str) -> String {
    if path.starts_with(r"\\?\") {
        path.to_string()
    } else {
        format!(r"\\?\{path}")
    }
}
