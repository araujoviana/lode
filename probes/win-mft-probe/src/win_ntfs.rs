use std::collections::HashMap;
use std::ffi::{OsStr, c_void};
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF, ERROR_INVALID_PARAMETER,
    ERROR_JOURNAL_NOT_ACTIVE, ERROR_SUCCESS, GENERIC_READ, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    AccessCheck, DACL_SECURITY_INFORMATION, DuplicateToken, GENERIC_MAPPING,
    GROUP_SECURITY_INFORMATION, MapGenericMask, OWNER_SECURITY_INFORMATION, PRIVILEGE_SET,
    PSECURITY_DESCRIPTOR, SecurityImpersonation, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ,
    FILE_GENERIC_WRITE, FILE_LIST_DIRECTORY, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_TRAVERSE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Ioctl::{
    FSCTL_ENUM_USN_DATA, FSCTL_QUERY_USN_JOURNAL, FSCTL_READ_USN_JOURNAL, MFT_ENUM_DATA_V0,
    MFT_ENUM_DATA_V1, READ_USN_JOURNAL_DATA_V0, READ_USN_JOURNAL_DATA_V1, USN_JOURNAL_DATA_V0,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::parser::{
    DirAclCache, USN_REASON_FILE_CREATE, USN_REASON_FILE_DELETE, USN_REASON_RENAME_NEW_NAME,
    USN_REASON_RENAME_OLD_NAME, parse_usn_enum_buffer, parse_usn_journal_buffer, resolve_path,
};
use crate::{MftProbeReport, ProbeOptions};

const IOCTL_BUF_U64_LEN: usize = (64 * 1024) / 8;

struct OwnedHandle(HANDLE);

impl OwnedHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an owned valid Win32 handle opened by this wrapper.
            unsafe { CloseHandle(self.0) };
        }
    }
}

struct SecurityDescriptorGuard(PSECURITY_DESCRIPTOR);

impl Drop for SecurityDescriptorGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `GetNamedSecurityInfoW` and must be freed via `LocalFree`.
            unsafe { LocalFree(self.0) };
        }
    }
}

fn to_wide_null(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn win32_error_label(code: u32) -> String {
    match code {
        ERROR_ACCESS_DENIED => "ERROR_ACCESS_DENIED (5)".to_string(),
        ERROR_HANDLE_EOF => "ERROR_HANDLE_EOF (38)".to_string(),
        ERROR_INVALID_PARAMETER => "ERROR_INVALID_PARAMETER (87)".to_string(),
        ERROR_JOURNAL_NOT_ACTIVE => "ERROR_JOURNAL_NOT_ACTIVE (1179)".to_string(),
        other => format!("WIN32_ERROR ({other})"),
    }
}

fn open_volume_readonly(volume_path: &str) -> Result<OwnedHandle, u32> {
    let wide = to_wide_null(OsStr::new(volume_path));
    // SAFETY: `wide` is null-terminated UTF-16. We strictly request `GENERIC_READ` only
    // (never `GENERIC_WRITE`) with full share flags and `OPEN_EXISTING`.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        // SAFETY: Called immediately after `CreateFileW` returned `INVALID_HANDLE_VALUE`.
        return Err(unsafe { GetLastError() });
    }
    Ok(OwnedHandle(handle))
}

fn query_usn_journal(volume: HANDLE) -> Result<USN_JOURNAL_DATA_V0, u32> {
    let mut data = USN_JOURNAL_DATA_V0::default();
    let mut bytes_returned: u32 = 0;
    // SAFETY: `volume` is a valid read-only volume handle; `data` is a writable output buffer
    // whose exact size is passed as `noutbuffersize`.
    let ok = unsafe {
        DeviceIoControl(
            volume,
            FSCTL_QUERY_USN_JOURNAL,
            ptr::null(),
            0,
            (&mut data as *mut USN_JOURNAL_DATA_V0).cast::<c_void>(),
            size_of::<USN_JOURNAL_DATA_V0>() as u32,
            &mut bytes_returned,
            ptr::null_mut(),
        )
    };
    if ok == 0 {
        // SAFETY: Called immediately after `DeviceIoControl` failed.
        return Err(unsafe { GetLastError() });
    }
    Ok(data)
}

struct EnumStats {
    total_records: u64,
    total_files: u64,
    total_dirs: u64,
    v2_records: u64,
    v3_records: u64,
    elapsed_ms: f64,
    records_per_sec: f64,
    frn_map: HashMap<u128, (u128, String, bool)>,
    sample_parents: Vec<u128>,
}

fn ioctl_enum_chunk(
    volume: HANDLE,
    start_frn: u64,
    high_usn: i64,
    use_v1: bool,
    out_buf: &mut [u64],
) -> Result<u32, u32> {
    let mut bytes_returned: u32 = 0;
    let out_bytes = size_of_val(out_buf) as u32;
    let ok = if use_v1 {
        let input = MFT_ENUM_DATA_V1 {
            StartFileReferenceNumber: start_frn,
            LowUsn: 0,
            HighUsn: high_usn,
            MinMajorVersion: 2,
            MaxMajorVersion: 3,
        };
        // SAFETY: `input` and `out_buf` are valid, properly aligned buffers matching their byte sizes.
        unsafe {
            DeviceIoControl(
                volume,
                FSCTL_ENUM_USN_DATA,
                (&input as *const MFT_ENUM_DATA_V1).cast::<c_void>(),
                size_of::<MFT_ENUM_DATA_V1>() as u32,
                out_buf.as_mut_ptr().cast::<c_void>(),
                out_bytes,
                &mut bytes_returned,
                ptr::null_mut(),
            )
        }
    } else {
        let input = MFT_ENUM_DATA_V0 {
            StartFileReferenceNumber: start_frn,
            LowUsn: 0,
            HighUsn: high_usn,
        };
        // SAFETY: `input` and `out_buf` are valid, properly aligned buffers matching their byte sizes.
        unsafe {
            DeviceIoControl(
                volume,
                FSCTL_ENUM_USN_DATA,
                (&input as *const MFT_ENUM_DATA_V0).cast::<c_void>(),
                size_of::<MFT_ENUM_DATA_V0>() as u32,
                out_buf.as_mut_ptr().cast::<c_void>(),
                out_bytes,
                &mut bytes_returned,
                ptr::null_mut(),
            )
        }
    };

    if ok == 0 {
        // SAFETY: Called immediately after `DeviceIoControl` failed.
        return Err(unsafe { GetLastError() });
    }
    Ok(bytes_returned)
}

fn enumerate_mft(volume: HANDLE, high_usn: i64, acl_sample_limit: usize) -> Result<EnumStats, u32> {
    let start = Instant::now();
    let mut buf = vec![0u64; IOCTL_BUF_U64_LEN];
    let mut start_frn = 0u64;
    let mut use_v1 = true;

    let mut total_records = 0u64;
    let mut total_files = 0u64;
    let mut total_dirs = 0u64;
    let mut v2_records = 0u64;
    let mut v3_records = 0u64;
    let mut frn_map: HashMap<u128, (u128, String, bool)> = HashMap::new();
    let mut sample_parents: Vec<u128> = Vec::with_capacity(acl_sample_limit.min(100_000));

    loop {
        let bytes_returned = match ioctl_enum_chunk(volume, start_frn, high_usn, use_v1, &mut buf) {
            Ok(n) => n as usize,
            Err(ERROR_HANDLE_EOF) => break,
            Err(ERROR_INVALID_PARAMETER) if use_v1 && total_records == 0 => {
                use_v1 = false;
                continue;
            }
            Err(err) => return Err(err),
        };

        if bytes_returned <= 8 {
            break;
        }
        let max_bytes = buf.len() * std::mem::size_of::<u64>();
        if bytes_returned > max_bytes {
            return Err(ERROR_INVALID_PARAMETER);
        }

        // SAFETY: `buf` is initialized `Vec<u64>`, and `bytes_returned <= max_bytes`
        // was verified above.
        let byte_slice =
            unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), bytes_returned) };
        let (next_token, records) = parse_usn_enum_buffer(byte_slice);

        for rec in records {
            total_records += 1;
            if rec.is_dir {
                total_dirs += 1;
                frn_map.insert(rec.frn, (rec.parent_frn, rec.name, true));
            } else {
                total_files += 1;
            }
            match rec.major_version {
                2 => v2_records += 1,
                3 => v3_records += 1,
                _ => {}
            }
            if sample_parents.len() < acl_sample_limit {
                sample_parents.push(rec.parent_frn);
            }
        }

        let next_frn = next_token as u64;
        if next_frn <= start_frn {
            break;
        }
        start_frn = next_frn;
    }

    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let records_per_sec = if elapsed_ms > 0.0 {
        total_records as f64 / (elapsed_ms / 1000.0)
    } else {
        0.0
    };

    Ok(EnumStats {
        total_records,
        total_files,
        total_dirs,
        v2_records,
        v3_records,
        elapsed_ms,
        records_per_sec,
        frn_map,
        sample_parents,
    })
}

fn open_impersonation_token() -> Result<OwnedHandle, u32> {
    let mut proc_token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns the pseudo-handle for the current process;
    // `proc_token` is a valid out-pointer.
    let ok = unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY | TOKEN_DUPLICATE,
            &mut proc_token,
        )
    };
    if ok == 0 {
        // SAFETY: Called immediately after `OpenProcessToken` failed.
        return Err(unsafe { GetLastError() });
    }
    let proc_token = OwnedHandle(proc_token);

    let mut imp_token: HANDLE = ptr::null_mut();
    // SAFETY: `proc_token` is a valid token opened with `TOKEN_DUPLICATE`.
    let ok = unsafe { DuplicateToken(proc_token.raw(), SecurityImpersonation, &mut imp_token) };
    if ok == 0 {
        // SAFETY: Called immediately after `DuplicateToken` failed.
        return Err(unsafe { GetLastError() });
    }
    Ok(OwnedHandle(imp_token))
}

fn check_dir_access(imp_token: HANDLE, path: &str) -> Result<bool, u32> {
    let extended = if path.starts_with(r"\\?\") {
        path.to_string()
    } else {
        format!(r"\\?\{path}")
    };
    let wide = to_wide_null(OsStr::new(&extended));
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();

    // SAFETY: `wide` is null-terminated UTF-16. On `ERROR_SUCCESS`, `sd` is owned by
    // `SecurityDescriptorGuard` and freed via `LocalFree`.
    let rc = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut sd,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(rc);
    }
    let _sd_guard = SecurityDescriptorGuard(sd);

    let generic_mapping = GENERIC_MAPPING {
        GenericRead: FILE_GENERIC_READ,
        GenericWrite: FILE_GENERIC_WRITE,
        GenericExecute: FILE_GENERIC_EXECUTE,
        GenericAll: FILE_ALL_ACCESS,
    };
    let mut desired_access = FILE_LIST_DIRECTORY | FILE_TRAVERSE;
    // SAFETY: Both pointers refer to valid initialized stack structs.
    unsafe { MapGenericMask(&mut desired_access, &generic_mapping) };

    let mut priv_buf = [0u64; 16];
    let mut priv_len = size_of_val(&priv_buf) as u32;
    let mut granted_access = 0u32;
    let mut access_status = 0i32;

    // SAFETY: `sd` is valid for the duration of `_sd_guard`, `imp_token` is a valid impersonation
    // token, and all pointer arguments refer to valid writable aligned buffers.
    let ok = unsafe {
        AccessCheck(
            sd,
            imp_token,
            desired_access,
            &generic_mapping,
            priv_buf.as_mut_ptr().cast::<PRIVILEGE_SET>(),
            &mut priv_len,
            &mut granted_access,
            &mut access_status,
        )
    };
    if ok == 0 {
        // SAFETY: Called immediately after `AccessCheck` failed.
        return Err(unsafe { GetLastError() });
    }
    Ok(access_status != 0)
}

fn sample_acl_cache(
    volume_prefix: &str,
    frn_map: &HashMap<u128, (u128, String, bool)>,
    sample_parents: &[u128],
    report: &mut MftProbeReport,
) {
    let start = Instant::now();
    let imp_token = match open_impersonation_token() {
        Ok(tok) => tok,
        Err(err) => {
            report.acl_sample_ok = false;
            report.acl_sample_error_code = Some(err);
            report.acl_sample_error_detail = Some(win32_error_label(err));
            report.acl_sample_ms = start.elapsed().as_secs_f64() * 1000.0;
            return;
        }
    };

    let mut cache: DirAclCache<u128> = DirAclCache::new();
    let mut lookup_errors = 0u64;

    for &parent_frn in sample_parents {
        cache.get_or_check(parent_frn, || {
            let Some(path) = resolve_path(frn_map, volume_prefix, parent_frn) else {
                lookup_errors += 1;
                return false;
            };
            match check_dir_access(imp_token.raw(), &path) {
                Ok(allowed) => allowed,
                Err(_) => {
                    lookup_errors += 1;
                    false
                }
            }
        });
    }

    report.acl_records_sampled = sample_parents.len();
    report.acl_sample_ok = true;
    report.acl_dirs_checked = cache.checked();
    report.acl_cache_hits = cache.hits();
    report.acl_cache_hit_rate = cache.hit_rate();
    report.acl_denied_count = cache.denied();
    report.acl_lookup_errors = lookup_errors;
    report.acl_sample_ms = start.elapsed().as_secs_f64() * 1000.0;
}

fn ioctl_read_usn_chunk(
    volume: HANDLE,
    journal_id: u64,
    start_usn: i64,
    use_v1: bool,
    out_buf: &mut [u64],
) -> Result<u32, u32> {
    let mut bytes_returned: u32 = 0;
    let out_bytes = size_of_val(out_buf) as u32;
    let ok = if use_v1 {
        let input = READ_USN_JOURNAL_DATA_V1 {
            StartUsn: start_usn,
            ReasonMask: u32::MAX,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_id,
            MinMajorVersion: 2,
            MaxMajorVersion: 3,
        };
        // SAFETY: `input` and `out_buf` are valid, properly aligned buffers matching their byte sizes.
        unsafe {
            DeviceIoControl(
                volume,
                FSCTL_READ_USN_JOURNAL,
                (&input as *const READ_USN_JOURNAL_DATA_V1).cast::<c_void>(),
                size_of::<READ_USN_JOURNAL_DATA_V1>() as u32,
                out_buf.as_mut_ptr().cast::<c_void>(),
                out_bytes,
                &mut bytes_returned,
                ptr::null_mut(),
            )
        }
    } else {
        let input = READ_USN_JOURNAL_DATA_V0 {
            StartUsn: start_usn,
            ReasonMask: u32::MAX,
            ReturnOnlyOnClose: 0,
            Timeout: 0,
            BytesToWaitFor: 0,
            UsnJournalID: journal_id,
        };
        // SAFETY: `input` and `out_buf` are valid, properly aligned buffers matching their byte sizes.
        unsafe {
            DeviceIoControl(
                volume,
                FSCTL_READ_USN_JOURNAL,
                (&input as *const READ_USN_JOURNAL_DATA_V0).cast::<c_void>(),
                size_of::<READ_USN_JOURNAL_DATA_V0>() as u32,
                out_buf.as_mut_ptr().cast::<c_void>(),
                out_bytes,
                &mut bytes_returned,
                ptr::null_mut(),
            )
        }
    };

    if ok == 0 {
        // SAFETY: Called immediately after `DeviceIoControl` failed.
        return Err(unsafe { GetLastError() });
    }
    Ok(bytes_returned)
}

struct ProbeDirGuard {
    subdir: std::path::PathBuf,
    files: Vec<std::path::PathBuf>,
}

impl Drop for ProbeDirGuard {
    fn drop(&mut self) {
        // Only remove exact probe files we created and the empty unique subdir we created.
        // Never call `remove_dir_all` on a caller-provided directory.
        for f in &self.files {
            let _ = fs::remove_file(f);
        }
        let _ = fs::remove_dir(&self.subdir);
    }
}

fn run_live_usn_test(
    volume: HANDLE,
    journal_id: u64,
    fallback_start_usn: i64,
    dir: &Path,
    report: &mut MftProbeReport,
) {
    if let Err(err) = fs::create_dir_all(dir) {
        report.live_test_error_detail = Some(format!("create_dir_all failed: {err}"));
        return;
    }

    // Create a unique subdirectory inside `dir` atomically so we never delete
    // pre-existing user files or directories when cleaning up.
    let pid = std::process::id();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let probe_subdir = dir.join(format!("lode-usn-probe-{pid}-{nonce}"));
    if let Err(err) = fs::create_dir(&probe_subdir) {
        report.live_test_error_detail = Some(format!("create unique probe subdir failed: {err}"));
        return;
    }
    let mut cleanup = ProbeDirGuard {
        subdir: probe_subdir.clone(),
        files: Vec::new(),
    };

    let mut cursor_usn = query_usn_journal(volume)
        .map(|d| d.NextUsn)
        .unwrap_or(fallback_start_usn);

    let names = [
        "lode-usn-probe-1.tmp",
        "lode-usn-probe-2.tmp",
        "lode-usn-probe-3.tmp",
    ];
    let renamed_name = "lode-usn-probe-1-renamed.tmp";

    let ops_start = Instant::now();
    let op_res = (|| -> std::io::Result<()> {
        for name in &names {
            let p = probe_subdir.join(name);
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&p)?;
            cleanup.files.push(p);
        }
        let old_p = probe_subdir.join(names[0]);
        let new_p = probe_subdir.join(renamed_name);
        fs::rename(&old_p, &new_p)?;
        cleanup.files.push(new_p.clone());
        fs::remove_file(&new_p)?;
        fs::remove_file(probe_subdir.join(names[1]))?;
        fs::remove_file(probe_subdir.join(names[2]))?;
        cleanup.files.clear();
        Ok(())
    })();

    if let Err(err) = op_res {
        report.live_test_error_detail = Some(format!("live test file ops failed: {err}"));
        return;
    }

    let mut buf = vec![0u64; IOCTL_BUF_U64_LEN];
    let mut use_v1 = true;
    let deadline = ops_start + Duration::from_secs(5);
    let mut seen_create = false;
    let mut seen_rename = false;
    let mut seen_delete = false;
    let mut matched = 0u64;
    let mut first_latency_ms: Option<f64> = None;

    let is_probe_name = |name: &str| -> bool {
        names.iter().any(|n| name.eq_ignore_ascii_case(n))
            || name.eq_ignore_ascii_case(renamed_name)
    };

    while Instant::now() < deadline && !(seen_create && seen_rename && seen_delete) {
        let bytes_returned =
            match ioctl_read_usn_chunk(volume, journal_id, cursor_usn, use_v1, &mut buf) {
                Ok(n) => n as usize,
                Err(ERROR_INVALID_PARAMETER) if use_v1 => {
                    use_v1 = false;
                    continue;
                }
                Err(err) => {
                    report.live_test_error_code = Some(err);
                    report.live_test_error_detail = Some(win32_error_label(err));
                    return;
                }
            };

        if bytes_returned <= 8 {
            thread::sleep(Duration::from_millis(10));
            continue;
        }
        let max_bytes = buf.len() * std::mem::size_of::<u64>();
        if bytes_returned > max_bytes {
            report.live_test_error_code = Some(ERROR_INVALID_PARAMETER);
            report.live_test_error_detail =
                Some("kernel returned bytes_returned exceeding buffer size".into());
            return;
        }

        // SAFETY: `buf` is initialized `Vec<u64>` and `bytes_returned <= max_bytes`.
        let byte_slice =
            unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), bytes_returned) };
        let (next_usn, records) = parse_usn_journal_buffer(byte_slice);
        cursor_usn = next_usn;

        let mut found_new = false;
        for rec in records {
            if !is_probe_name(&rec.name) {
                continue;
            }
            found_new = true;
            matched += 1;
            if first_latency_ms.is_none() {
                first_latency_ms = Some(ops_start.elapsed().as_secs_f64() * 1000.0);
            }
            if (rec.reason & USN_REASON_FILE_CREATE) != 0 {
                seen_create = true;
            }
            if (rec.reason & (USN_REASON_RENAME_OLD_NAME | USN_REASON_RENAME_NEW_NAME)) != 0 {
                seen_rename = true;
            }
            if (rec.reason & USN_REASON_FILE_DELETE) != 0 {
                seen_delete = true;
            }
        }

        if !found_new {
            thread::sleep(Duration::from_millis(10));
        }
    }

    drop(cleanup);

    report.live_events_matched = matched;
    report.live_seen_create = seen_create;
    report.live_seen_rename = seen_rename;
    report.live_seen_delete = seen_delete;
    report.live_event_latency_ms = if seen_create && seen_rename && seen_delete {
        Some(ops_start.elapsed().as_secs_f64() * 1000.0)
    } else {
        first_latency_ms
    };
    report.live_test_ok = seen_create && seen_rename && seen_delete;
}

pub fn run_probe(opts: &ProbeOptions) -> MftProbeReport {
    let mut report = MftProbeReport::new(opts);
    report.supported = true;

    let volume = match open_volume_readonly(&report.volume_path) {
        Ok(handle) => handle,
        Err(err) => {
            report.error_code = Some(err);
            report.error = Some(format!(
                "failed to open {} read-only: {}",
                report.volume_path,
                win32_error_label(err)
            ));
            return report;
        }
    };

    let journal = match query_usn_journal(volume.raw()) {
        Ok(data) => {
            report.usn_query_ok = true;
            report.journal_id = Some(data.UsnJournalID);
            report.first_usn = Some(data.FirstUsn);
            report.next_usn = Some(data.NextUsn);
            report.max_size = Some(data.MaximumSize);
            Some(data)
        }
        Err(err) => {
            report.usn_query_ok = false;
            report.usn_query_error_code = Some(err);
            report.usn_query_error_detail = Some(win32_error_label(err));
            None
        }
    };

    let high_usn = journal.as_ref().map_or(i64::MAX, |j| j.NextUsn);
    match enumerate_mft(volume.raw(), high_usn, opts.acl_sample) {
        Ok(stats) => {
            report.mft_enum_ok = true;
            report.total_records = stats.total_records;
            report.total_files = stats.total_files;
            report.total_dirs = stats.total_dirs;
            report.v2_records = stats.v2_records;
            report.v3_records = stats.v3_records;
            report.mft_enum_ms = stats.elapsed_ms;
            report.records_per_sec = stats.records_per_sec;

            let volume_prefix = format!("{}:", opts.volume);
            sample_acl_cache(
                &volume_prefix,
                &stats.frn_map,
                &stats.sample_parents,
                &mut report,
            );
        }
        Err(err) => {
            report.mft_enum_ok = false;
            report.mft_enum_error_code = Some(err);
            report.mft_enum_error_detail = Some(win32_error_label(err));
        }
    }

    if let Some(dir) = opts.live_test_dir.as_deref() {
        if let Some(j) = journal.as_ref() {
            run_live_usn_test(volume.raw(), j.UsnJournalID, j.NextUsn, dir, &mut report);
        } else {
            report.live_test_error_detail =
                Some("skipped live USN test because FSCTL_QUERY_USN_JOURNAL failed".to_string());
        }
    }

    report
}
