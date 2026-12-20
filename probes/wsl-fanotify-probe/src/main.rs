//! Linux/WSL2 probe for `fanotify` (`FAN_MARK_FILESYSTEM` + `open_by_handle_at`),
//! unprivileged `inotify` availability/limits, and loopback TCP vs `AF_VSOCK`
//! round-trip latency.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, ValueEnum};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Mode {
    Unpriv,
    Fanotify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Transport {
    None,
    Tcp,
    Vsock,
    Both,
}

#[derive(Debug, Parser)]
#[command(
    name = "wsl-fanotify-probe",
    about = "Probe WSL2 fanotify/inotify watching and TCP vs AF_VSOCK latency"
)]
struct Args {
    /// Probe mode: `unpriv` checks limits and permissions; `fanotify` tests live watching.
    #[arg(long, value_enum, default_value_t = Mode::Unpriv)]
    mode: Mode,
    /// Temporary directory created for live fanotify tests (removed afterwards if created).
    #[arg(long = "test-dir", default_value = "/tmp/lode-probe")]
    test_dir: PathBuf,
    /// Optional latency benchmark against `win-transport-bench`.
    #[arg(long, value_enum, default_value_t = Transport::None)]
    transport: Transport,
    /// Loopback TCP port matching `win-transport-bench`.
    #[arg(long = "tcp-port", default_value_t = 47391)]
    tcp_port: u16,
    /// `AF_VSOCK` port matching `win-transport-bench`.
    #[arg(long = "vsock-port", default_value_t = 47392)]
    vsock_port: u32,
    /// Number of 8-byte ping-pong round trips per transport.
    #[arg(long, default_value_t = 100)]
    pings: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct InotifyLimits {
    max_user_watches: Option<u64>,
    max_user_instances: Option<u64>,
    max_queued_events: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ProbeCheck {
    ok: bool,
    errno: Option<i32>,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct LatencyStats {
    transport: String,
    ok: bool,
    errno: Option<i32>,
    pings: usize,
    p50_us: Option<f64>,
    p95_us: Option<f64>,
    p99_us: Option<f64>,
    detail: String,
}

#[derive(Debug, Clone, Serialize)]
struct FanotifyEventSample {
    mask: u64,
    name: Option<String>,
    resolved_dir: Option<String>,
    resolve_errno: Option<i32>,
    latency_ms: f64,
}

#[derive(Debug, Clone, Serialize)]
struct UnprivReport {
    mode: &'static str,
    kernel_release: String,
    inotify_limits: InotifyLimits,
    fanotify_init: ProbeCheck,
    fanotify_mark_filesystem: ProbeCheck,
    inotify_watch: ProbeCheck,
}

#[derive(Debug, Clone, Serialize)]
struct FanotifyReport {
    mode: &'static str,
    kernel_release: String,
    test_dir: String,
    fanotify_init: ProbeCheck,
    fanotify_mark_filesystem: ProbeCheck,
    events_received: usize,
    events_resolved: usize,
    samples: Vec<FanotifyEventSample>,
    transports: Vec<LatencyStats>,
}

/// Computes `(p50, p95, p99)` using nearest-rank indexing over sorted samples.
pub(crate) fn compute_percentiles_us(mut samples_us: Vec<f64>) -> (f64, f64, f64) {
    if samples_us.is_empty() {
        return (0.0, 0.0, 0.0);
    }
    samples_us.sort_by(|a, b| a.total_cmp(b));
    let n = samples_us.len();
    let pick = |pct: f64| -> f64 {
        let idx = ((pct / 100.0) * n as f64).ceil() as usize;
        samples_us[idx.saturating_sub(1).min(n - 1)]
    };
    (pick(50.0), pick(95.0), pick(99.0))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedFanotifyRecord {
    pub mask: u64,
    pub pid: i32,
    pub fd: i32,
    pub fsid: Option<[u8; 8]>,
    pub file_handle_bytes: Option<Vec<u8>>,
    pub file_handle_type: Option<i32>,
    pub name: Option<String>,
}

const FAN_EVENT_METADATA_LEN: usize = 24;
const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;

/// Pure-Rust parser for Linux `fanotify_event_metadata` + `FAN_EVENT_INFO_TYPE_DFID_NAME`
/// info records read from a fanotify fd. Tested natively with synthetic byte buffers.
pub(crate) fn parse_fanotify_buffer(buf: &[u8]) -> Vec<ParsedFanotifyRecord> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + FAN_EVENT_METADATA_LEN <= buf.len() {
        let event_len =
            u32::from_ne_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        let metadata_len = u16::from_ne_bytes([buf[pos + 6], buf[pos + 7]]) as usize;
        if event_len < FAN_EVENT_METADATA_LEN
            || metadata_len < FAN_EVENT_METADATA_LEN
            || pos + event_len > buf.len()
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
        let end = pos + event_len;
        // fanotify_event_info_header: info_type (u8), pad (u8), len (u16)
        while ipos + 4 <= end {
            let info_type = buf[ipos];
            let info_len = u16::from_ne_bytes([buf[ipos + 2], buf[ipos + 3]]) as usize;
            if info_len < 4 || ipos + info_len > end {
                break;
            }
            if info_type == FAN_EVENT_INFO_TYPE_DFID_NAME && info_len >= 4 + 8 + 8 {
                // fanotify_event_info_fid: header(4) + fsid(8) + file_handle(handle_bytes u32, handle_type i32, f_handle[])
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
                if fhandle_end <= ipos + info_len {
                    rec.file_handle_type = Some(handle_type);
                    rec.file_handle_bytes = Some(buf[fhandle_start..fhandle_end].to_vec());
                    let name_slice = &buf[fhandle_end..ipos + info_len];
                    let nul = name_slice
                        .iter()
                        .position(|&b| b == 0)
                        .unwrap_or(name_slice.len());
                    if nul > 0 {
                        rec.name = Some(String::from_utf8_lossy(&name_slice[..nul]).into_owned());
                    }
                }
            }
            ipos += info_len;
        }

        out.push(rec);
        pos += event_len;
    }
    out
}

#[cfg(target_os = "linux")]
mod linux_probe {
    use std::ffi::CString;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpStream};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::thread;
    use std::time::{Duration, Instant};

    use super::{
        Args, FanotifyEventSample, FanotifyReport, InotifyLimits, LatencyStats, ProbeCheck,
        Transport, UnprivReport, compute_percentiles_us, parse_fanotify_buffer,
    };

    const VMADDR_CID_HOST: u32 = 2;

    fn read_sysctl_u64(path: &str) -> Option<u64> {
        fs::read_to_string(path).ok()?.trim().parse::<u64>().ok()
    }

    fn kernel_release() -> String {
        fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|s| s.trim().to_owned())
            .unwrap_or_else(|_| "unknown".into())
    }

    fn last_errno() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    }

    fn errno_detail(errno: i32) -> String {
        std::io::Error::from_raw_os_error(errno).to_string()
    }

    fn read_inotify_limits() -> InotifyLimits {
        InotifyLimits {
            max_user_watches: read_sysctl_u64("/proc/sys/fs/inotify/max_user_watches"),
            max_user_instances: read_sysctl_u64("/proc/sys/fs/inotify/max_user_instances"),
            max_queued_events: read_sysctl_u64("/proc/sys/fs/inotify/max_queued_events"),
        }
    }

    fn check_inotify_watch() -> ProbeCheck {
        let Ok(tmp) = tempfile::tempdir() else {
            return ProbeCheck {
                ok: false,
                errno: Some(last_errno()),
                detail: "failed to create temp dir".into(),
            };
        };
        // SAFETY: `inotify_init1` takes pure flag bits and returns a new fd or -1.
        let raw_fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        if raw_fd < 0 {
            let e = last_errno();
            return ProbeCheck {
                ok: false,
                errno: Some(e),
                detail: format!("inotify_init1 failed: {}", errno_detail(e)),
            };
        }
        // SAFETY: `raw_fd` is a valid newly-owned descriptor returned by `inotify_init1`.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let Ok(c_path) = CString::new(tmp.path().as_os_str().as_bytes()) else {
            return ProbeCheck {
                ok: false,
                errno: None,
                detail: "invalid temp dir path".into(),
            };
        };
        // SAFETY: `fd` is valid and `c_path` is a valid NUL-terminated string.
        let wd = unsafe {
            libc::inotify_add_watch(
                fd.as_raw_fd(),
                c_path.as_ptr(),
                libc::IN_CREATE | libc::IN_DELETE | libc::IN_MODIFY,
            )
        };
        if wd < 0 {
            let e = last_errno();
            return ProbeCheck {
                ok: false,
                errno: Some(e),
                detail: format!("inotify_add_watch failed: {}", errno_detail(e)),
            };
        }
        ProbeCheck {
            ok: true,
            errno: None,
            detail: "ok".into(),
        }
    }

    fn init_fanotify_dfid_name() -> Result<OwnedFd, ProbeCheck> {
        let flags = libc::FAN_CLASS_NOTIF
            | libc::FAN_REPORT_DFID_NAME
            | libc::FAN_CLOEXEC
            | libc::FAN_NONBLOCK;
        // SAFETY: `fanotify_init` takes integer flag bitmasks and returns an fd or -1.
        let raw_fd = unsafe { libc::fanotify_init(flags, libc::O_RDONLY as u32) };
        if raw_fd < 0 {
            let e = last_errno();
            return Err(ProbeCheck {
                ok: false,
                errno: Some(e),
                detail: format!("fanotify_init failed: {}", errno_detail(e)),
            });
        }
        // SAFETY: `raw_fd` is a valid owned descriptor from `fanotify_init`.
        Ok(unsafe { OwnedFd::from_raw_fd(raw_fd) })
    }

    fn mark_filesystem(fan_fd: &OwnedFd, path: &Path) -> ProbeCheck {
        let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
            return ProbeCheck {
                ok: false,
                errno: None,
                detail: "invalid mark path".into(),
            };
        };
        let mask: u64 = libc::FAN_CREATE
            | libc::FAN_DELETE
            | libc::FAN_MOVED_FROM
            | libc::FAN_MOVED_TO
            | libc::FAN_CLOSE_WRITE
            | libc::FAN_ONDIR;
        // SAFETY: `fan_fd` is a valid fanotify descriptor and `c_path` is NUL-terminated.
        let rc = unsafe {
            libc::fanotify_mark(
                fan_fd.as_raw_fd(),
                libc::FAN_MARK_ADD | libc::FAN_MARK_FILESYSTEM,
                mask,
                libc::AT_FDCWD,
                c_path.as_ptr(),
            )
        };
        if rc != 0 {
            let e = last_errno();
            return ProbeCheck {
                ok: false,
                errno: Some(e),
                detail: format!(
                    "fanotify_mark(FAN_MARK_FILESYSTEM) failed: {}",
                    errno_detail(e)
                ),
            };
        }
        ProbeCheck {
            ok: true,
            errno: None,
            detail: "ok".into(),
        }
    }

    fn resolve_dir_handle(
        mount_fd: &OwnedFd,
        handle_type: i32,
        handle_bytes: &[u8],
    ) -> Result<String, i32> {
        // Build `struct file_handle { u32 handle_bytes; i32 handle_type; u8 f_handle[]; }`
        // in an aligned buffer so `open_by_handle_at` receives valid alignment.
        let total = 8usize + handle_bytes.len();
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
        // SAFETY: `mount_fd` is valid and `bytes` points to a properly aligned `file_handle`.
        let dir_raw = unsafe {
            libc::open_by_handle_at(
                mount_fd.as_raw_fd(),
                bytes.cast::<libc::file_handle>(),
                libc::O_RDONLY | libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        if dir_raw < 0 {
            return Err(last_errno());
        }
        // SAFETY: `dir_raw` is a newly owned fd from `open_by_handle_at`.
        let dir_fd = unsafe { OwnedFd::from_raw_fd(dir_raw) };
        let link_path = format!("/proc/self/fd/{}", dir_fd.as_raw_fd());
        fs::read_link(&link_path)
            .map(|p| p.to_string_lossy().into_owned())
            .map_err(|_| last_errno())
    }

    fn run_ping_loop<S: Read + Write>(stream: &mut S, pings: usize) -> std::io::Result<Vec<f64>> {
        let mut samples = Vec::with_capacity(pings);
        let mut rx = [0u8; 8];
        for i in 0..pings {
            let tx = (i as u64).to_le_bytes();
            let t0 = Instant::now();
            stream.write_all(&tx)?;
            stream.flush()?;
            stream.read_exact(&mut rx)?;
            let rtt_us = t0.elapsed().as_secs_f64() * 1_000_000.0;
            if rx != tx {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "echo payload mismatch",
                ));
            }
            samples.push(rtt_us);
        }
        Ok(samples)
    }

    fn bench_tcp(port: u16, pings: usize) -> LatencyStats {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("valid addr");
        let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            Ok(s) => s,
            Err(e) => {
                return LatencyStats {
                    transport: "tcp".into(),
                    ok: false,
                    errno: e.raw_os_error(),
                    pings: 0,
                    p50_us: None,
                    p95_us: None,
                    p99_us: None,
                    detail: format!("connect failed: {e}"),
                };
            }
        };
        let _ = stream.set_nodelay(true);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
        match run_ping_loop(&mut stream, pings) {
            Ok(samples) => {
                let (p50, p95, p99) = compute_percentiles_us(samples);
                LatencyStats {
                    transport: "tcp".into(),
                    ok: true,
                    errno: None,
                    pings,
                    p50_us: Some(p50),
                    p95_us: Some(p95),
                    p99_us: Some(p99),
                    detail: "ok".into(),
                }
            }
            Err(e) => LatencyStats {
                transport: "tcp".into(),
                ok: false,
                errno: e.raw_os_error(),
                pings: 0,
                p50_us: None,
                p95_us: None,
                p99_us: None,
                detail: format!("ping failed: {e}"),
            },
        }
    }

    fn bench_vsock(port: u32, pings: usize) -> LatencyStats {
        // SAFETY: `socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0)` returns fd or -1.
        let raw_fd =
            unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            let e = last_errno();
            return LatencyStats {
                transport: "vsock".into(),
                ok: false,
                errno: Some(e),
                pings: 0,
                p50_us: None,
                p95_us: None,
                p99_us: None,
                detail: format!("socket(AF_VSOCK) failed: {}", errno_detail(e)),
            };
        }
        // SAFETY: `raw_fd` is valid and owned.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        // SAFETY: `fd` is valid and `tv` is an initialized `libc::timeval`.
        unsafe {
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&raw const tv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
            let _ = libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDTIMEO,
                (&raw const tv).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        let mut addr: libc::sockaddr_vm =
            // SAFETY: Plain C struct where all-zero is valid initialization.
            unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_cid = VMADDR_CID_HOST;
        addr.svm_port = port;
        // SAFETY: `fd` is valid and `addr` points to a properly sized `sockaddr_vm`.
        let rc = unsafe {
            libc::connect(
                fd.as_raw_fd(),
                (&raw const addr).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let e = last_errno();
            return LatencyStats {
                transport: "vsock".into(),
                ok: false,
                errno: Some(e),
                pings: 0,
                p50_us: None,
                p95_us: None,
                p99_us: None,
                detail: format!("connect(AF_VSOCK host:{port}) failed: {}", errno_detail(e)),
            };
        }
        let mut stream = fs::File::from(fd);
        match run_ping_loop(&mut stream, pings) {
            Ok(samples) => {
                let (p50, p95, p99) = compute_percentiles_us(samples);
                LatencyStats {
                    transport: "vsock".into(),
                    ok: true,
                    errno: None,
                    pings,
                    p50_us: Some(p50),
                    p95_us: Some(p95),
                    p99_us: Some(p99),
                    detail: "ok".into(),
                }
            }
            Err(e) => LatencyStats {
                transport: "vsock".into(),
                ok: false,
                errno: e.raw_os_error(),
                pings: 0,
                p50_us: None,
                p95_us: None,
                p99_us: None,
                detail: format!("ping failed: {e}"),
            },
        }
    }

    pub(crate) fn run_unpriv() -> UnprivReport {
        let (init_check, mark_check) = match init_fanotify_dfid_name() {
            Ok(fd) => {
                let mark = mark_filesystem(&fd, Path::new("/"));
                (
                    ProbeCheck {
                        ok: true,
                        errno: None,
                        detail: "ok".into(),
                    },
                    mark,
                )
            }
            Err(err) => (
                err,
                ProbeCheck {
                    ok: false,
                    errno: None,
                    detail: "skipped (fanotify_init failed)".into(),
                },
            ),
        };
        UnprivReport {
            mode: "unpriv",
            kernel_release: kernel_release(),
            inotify_limits: read_inotify_limits(),
            fanotify_init: init_check,
            fanotify_mark_filesystem: mark_check,
            inotify_watch: check_inotify_watch(),
        }
    }

    pub(crate) fn run_fanotify(args: &Args) -> FanotifyReport {
        let mut transports = Vec::new();
        if matches!(args.transport, Transport::Tcp | Transport::Both) {
            transports.push(bench_tcp(args.tcp_port, args.pings));
        }
        if matches!(args.transport, Transport::Vsock | Transport::Both) {
            transports.push(bench_vsock(args.vsock_port, args.pings));
        }

        let probe_tmp = match fs::create_dir_all(&args.test_dir).and_then(|_| {
            tempfile::Builder::new()
                .prefix("lode-probe-")
                .tempdir_in(&args.test_dir)
        }) {
            Ok(d) => d,
            Err(e) => {
                return FanotifyReport {
                    mode: "fanotify",
                    kernel_release: kernel_release(),
                    test_dir: args.test_dir.display().to_string(),
                    fanotify_init: ProbeCheck {
                        ok: false,
                        errno: e.raw_os_error(),
                        detail: format!("failed to create unique probe subdir: {e}"),
                    },
                    fanotify_mark_filesystem: ProbeCheck {
                        ok: false,
                        errno: None,
                        detail: "skipped".into(),
                    },
                    events_received: 0,
                    events_resolved: 0,
                    samples: Vec::new(),
                    transports,
                };
            }
        };
        let work_dir = probe_tmp.path().to_path_buf();

        let fan_fd = match init_fanotify_dfid_name() {
            Ok(fd) => fd,
            Err(err) => {
                return FanotifyReport {
                    mode: "fanotify",
                    kernel_release: kernel_release(),
                    test_dir: work_dir.display().to_string(),
                    fanotify_init: err,
                    fanotify_mark_filesystem: ProbeCheck {
                        ok: false,
                        errno: None,
                        detail: "skipped".into(),
                    },
                    events_received: 0,
                    events_resolved: 0,
                    samples: Vec::new(),
                    transports,
                };
            }
        };

        let mark = mark_filesystem(&fan_fd, &work_dir);
        if !mark.ok {
            return FanotifyReport {
                mode: "fanotify",
                kernel_release: kernel_release(),
                test_dir: work_dir.display().to_string(),
                fanotify_init: ProbeCheck {
                    ok: true,
                    errno: None,
                    detail: "ok".into(),
                },
                fanotify_mark_filesystem: mark,
                events_received: 0,
                events_resolved: 0,
                samples: Vec::new(),
                transports,
            };
        }

        let mount_file = match fs::File::open(&work_dir) {
            Ok(f) => f,
            Err(e) => {
                return FanotifyReport {
                    mode: "fanotify",
                    kernel_release: kernel_release(),
                    test_dir: work_dir.display().to_string(),
                    fanotify_init: ProbeCheck {
                        ok: true,
                        errno: None,
                        detail: "ok".into(),
                    },
                    fanotify_mark_filesystem: ProbeCheck {
                        ok: false,
                        errno: e.raw_os_error(),
                        detail: format!("failed to open mount fd: {e}"),
                    },
                    events_received: 0,
                    events_resolved: 0,
                    samples: Vec::new(),
                    transports,
                };
            }
        };
        let mount_fd: OwnedFd = mount_file.into();

        // Trigger create, modify, rename, delete strictly inside `work_dir` using `create_new`.
        let dir_for_worker = work_dir.clone();
        let t_start = Instant::now();
        let writer = thread::spawn(move || {
            thread::sleep(Duration::from_millis(25));
            let f1 = dir_for_worker.join("lode_probe_1.txt");
            let f2 = dir_for_worker.join("lode_probe_2.txt");
            let f3 = dir_for_worker.join("lode_probe_3.txt");
            let f1_ren = dir_for_worker.join("lode_probe_1_renamed.txt");
            for (p, data) in [
                (&f1, &b"alpha"[..]),
                (&f2, &b"beta"[..]),
                (&f3, &b"gamma"[..]),
            ] {
                if let Ok(mut f) = fs::OpenOptions::new().write(true).create_new(true).open(p) {
                    let _ = f.write_all(data);
                }
            }
            let _ = fs::rename(&f1, &f1_ren);
            let _ = fs::remove_file(&f1_ren);
            let _ = fs::remove_file(&f2);
            let _ = fs::remove_file(&f3);
        });

        let expected_dir = work_dir.canonicalize().unwrap_or_else(|_| work_dir.clone());
        let expected_dir_str = expected_dir.to_string_lossy().into_owned();

        let mut raw_buf = vec![0u64; 8192]; // 64 KiB, 8-byte aligned
        let mut samples = Vec::new();
        let mut events_received = 0usize;
        let mut events_resolved = 0usize;
        let deadline = Instant::now() + Duration::from_secs(2);

        while Instant::now() < deadline && events_received < 20 {
            let n = {
                let slice = raw_buf.as_mut_ptr().cast::<libc::c_void>();
                // SAFETY: `fan_fd` is valid and `raw_buf` holds 65,536 writable bytes.
                unsafe { libc::read(fan_fd.as_raw_fd(), slice, raw_buf.len() * 8) }
            };
            if n < 0 {
                let e = last_errno();
                if e == libc::EAGAIN || e == libc::EWOULDBLOCK || e == libc::EINTR {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                }
                break;
            }
            if n == 0 || (n as usize) > raw_buf.len() * 8 {
                break;
            }
            let elapsed_ms = t_start.elapsed().as_secs_f64() * 1000.0;
            // SAFETY: `read` initialized `n` bytes and `n <= raw_buf.len() * 8` was verified.
            let bytes =
                unsafe { std::slice::from_raw_parts(raw_buf.as_ptr().cast::<u8>(), n as usize) };
            for rec in parse_fanotify_buffer(bytes) {
                if rec.fd >= 0 {
                    // SAFETY: fanotify fd field, if non-negative, must be closed.
                    unsafe {
                        let _ = libc::close(rec.fd);
                    }
                }
                let (resolved_dir, resolve_errno) =
                    match (rec.file_handle_type, rec.file_handle_bytes.as_deref()) {
                        (Some(ht), Some(hb)) => match resolve_dir_handle(&mount_fd, ht, hb) {
                            Ok(p) => (Some(p), None),
                            Err(e) => (None, Some(e)),
                        },
                        _ => (None, None),
                    };
                // Filter report samples to our test directory so unrelated OS activity is ignored.
                if resolved_dir.as_deref() == Some(expected_dir_str.as_str()) {
                    events_received += 1;
                    if resolved_dir.is_some() {
                        events_resolved += 1;
                    }
                    if samples.len() < 16 {
                        samples.push(FanotifyEventSample {
                            mask: rec.mask,
                            name: rec.name,
                            resolved_dir,
                            resolve_errno,
                            latency_ms: elapsed_ms,
                        });
                    }
                }
            }
        }

        let _ = writer.join();
        drop(probe_tmp);

        FanotifyReport {
            mode: "fanotify",
            kernel_release: kernel_release(),
            test_dir: work_dir.display().to_string(),
            fanotify_init: ProbeCheck {
                ok: true,
                errno: None,
                detail: "ok".into(),
            },
            fanotify_mark_filesystem: mark,
            events_received,
            events_resolved,
            samples,
            transports,
        }
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    #[cfg(target_os = "linux")]
    {
        match args.mode {
            Mode::Unpriv => {
                let report = linux_probe::run_unpriv();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serialize report")
                );
                ExitCode::SUCCESS
            }
            Mode::Fanotify => {
                let report = linux_probe::run_fanotify(&args);
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("serialize report")
                );
                ExitCode::SUCCESS
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        eprintln!("wsl-fanotify-probe only runs on Linux/WSL2");
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percentile_calculation_is_exact() {
        let vals: Vec<f64> = (1..=100).map(|i| i as f64).collect();
        assert_eq!(compute_percentiles_us(vals), (50.0, 95.0, 99.0));
        assert_eq!(compute_percentiles_us(vec![]), (0.0, 0.0, 0.0));
    }

    #[test]
    fn parse_synthetic_fanotify_dfid_name_record() {
        // Construct metadata (24B) + info_fid (header 4 + fsid 8 + handle_bytes 4 + handle_type 4 + handle 4 + name "a.txt\0\0\0" 8 = 32B)
        let mut buf = Vec::new();
        let event_len: u32 = 24 + 32;
        buf.extend_from_slice(&event_len.to_ne_bytes());
        buf.push(3); // vers
        buf.push(0); // reserved
        buf.extend_from_slice(&24u16.to_ne_bytes()); // metadata_len
        buf.extend_from_slice(&0x100u64.to_ne_bytes()); // mask (FAN_CREATE)
        buf.extend_from_slice(&(-1i32).to_ne_bytes()); // fd = FAN_NOFD
        buf.extend_from_slice(&1234i32.to_ne_bytes()); // pid

        // info header
        buf.push(FAN_EVENT_INFO_TYPE_DFID_NAME);
        buf.push(0);
        buf.extend_from_slice(&32u16.to_ne_bytes());
        buf.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // fsid
        buf.extend_from_slice(&4u32.to_ne_bytes()); // handle_bytes
        buf.extend_from_slice(&7i32.to_ne_bytes()); // handle_type
        buf.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]); // f_handle
        buf.extend_from_slice(b"a.txt\0\0\0");

        let parsed = parse_fanotify_buffer(&buf);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].mask, 0x100);
        assert_eq!(parsed[0].pid, 1234);
        assert_eq!(parsed[0].fd, -1);
        assert_eq!(parsed[0].file_handle_type, Some(7));
        assert_eq!(
            parsed[0].file_handle_bytes.as_deref(),
            Some(&[0xAA, 0xBB, 0xCC, 0xDD][..])
        );
        assert_eq!(parsed[0].name.as_deref(), Some("a.txt"));

        // Truncated buffer does not panic and rejects incomplete event_len.
        assert!(parse_fanotify_buffer(&buf[..10]).is_empty());
        assert!(parse_fanotify_buffer(&buf[..30]).is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn unpriv_probe_runs_cleanly_on_linux() {
        let report = linux_probe::run_unpriv();
        assert_eq!(report.mode, "unpriv");
        assert!(report.inotify_watch.ok, "{}", report.inotify_watch.detail);
        assert!(report.inotify_limits.max_user_watches.is_some());
    }
}
