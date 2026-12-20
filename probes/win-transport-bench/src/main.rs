use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use clap::Parser;
use serde::{Deserialize, Serialize};

const PING_LEN: usize = 8;

#[derive(Debug, Parser)]
#[command(
    name = "win-transport-bench",
    about = "Windows-side loopback TCP echo and AF_HYPERV socket probe for Lode"
)]
struct Args {
    /// Path to write the JSON report atomically.
    #[arg(long)]
    out: PathBuf,

    /// Loopback TCP port to listen on.
    #[arg(long, default_value_t = 47391)]
    tcp_port: u16,

    /// Hyper-V / vsock port recorded in the report.
    #[arg(long, default_value_t = 47392)]
    vsock_port: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VsockProbeResult {
    ok: bool,
    error: Option<i32>,
    detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ConnectionStats {
    id: u64,
    peer: String,
    pings_echoed: u64,
    bytes_echoed: u64,
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct TransportReport {
    status: String,
    started_at_unix_ms: u64,
    updated_at_unix_ms: u64,
    tcp_bind_addr: String,
    tcp_port: u16,
    vsock_port: u32,
    vsock_probe_ok: bool,
    vsock_probe_error: Option<i32>,
    vsock_probe_detail: String,
    total_connections: u64,
    total_pings_echoed: u64,
    total_bytes_echoed: u64,
    connections: Vec<ConnectionStats>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(windows)]
fn probe_af_hyperv() -> VsockProbeResult {
    use windows_sys::Win32::Networking::WinSock::{
        AF_HYPERV, INVALID_SOCKET, SOCK_STREAM, WSACleanup, WSADATA, WSAGetLastError, WSAStartup,
        closesocket, socket,
    };

    const HV_PROTOCOL_RAW: i32 = 1;

    let mut wsa_data = WSADATA::default();
    // SAFETY: `wsa_data` is a valid, properly aligned writable `WSADATA` struct.
    let rc = unsafe { WSAStartup(0x0202, &mut wsa_data) };
    if rc != 0 {
        return VsockProbeResult {
            ok: false,
            error: Some(rc),
            detail: format!("WSAStartup(2.2) failed with error {rc}"),
        };
    }

    // SAFETY: Winsock was initialized above and will be cleaned up before returning.
    let sock = unsafe { socket(i32::from(AF_HYPERV), SOCK_STREAM, HV_PROTOCOL_RAW) };
    let result = if sock == INVALID_SOCKET {
        // SAFETY: Winsock is active on this thread immediately after a failed `socket` call.
        let err = unsafe { WSAGetLastError() };
        VsockProbeResult {
            ok: false,
            error: Some(err),
            detail: format!(
                "socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW) failed with WSA {err}"
            ),
        }
    } else {
        // SAFETY: `sock` is a valid socket handle returned by `socket`.
        unsafe { closesocket(sock) };
        VsockProbeResult {
            ok: true,
            error: None,
            detail: "socket(AF_HYPERV, SOCK_STREAM, HV_PROTOCOL_RAW) succeeded and closed"
                .to_string(),
        }
    };

    // SAFETY: Matches the single successful `WSAStartup` call above.
    unsafe { WSACleanup() };
    result
}

#[cfg(not(windows))]
fn probe_af_hyperv() -> VsockProbeResult {
    VsockProbeResult {
        ok: false,
        error: None,
        detail: "AF_HYPERV socket probe is only supported on Windows".to_string(),
    }
}

fn temp_sibling_path(path: &Path) -> PathBuf {
    let mut tmp_name = OsString::from(path.file_name().unwrap_or_default());
    if tmp_name.is_empty() {
        tmp_name.push("report");
    }
    tmp_name.push(".tmp");
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

fn write_report_atomic(path: &Path, report: &TransportReport) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let tmp_path = temp_sibling_path(path);
    let payload = serde_json::to_vec_pretty(report)
        .map_err(|err| io::Error::new(ErrorKind::InvalidData, err))?;

    let mut file = File::create(&tmp_path)?;
    file.write_all(&payload)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);

    fs::rename(&tmp_path, path)
}

fn handle_client(stream: &mut TcpStream, id: u64) -> ConnectionStats {
    let peer = stream
        .peer_addr()
        .map(|addr| addr.to_string())
        .unwrap_or_else(|_| "unknown".to_string());

    let mut stats = ConnectionStats {
        id,
        peer,
        pings_echoed: 0,
        bytes_echoed: 0,
        error: None,
    };

    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(10)));

    let mut buf = [0u8; PING_LEN];
    let mut filled = 0usize;

    loop {
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                if filled > 0 {
                    stats.error = Some(format!(
                        "unexpected EOF after {filled} of {PING_LEN} ping bytes"
                    ));
                }
                break;
            }
            Ok(n) => {
                filled += n;
                if filled == PING_LEN {
                    if let Err(err) = stream.write_all(&buf) {
                        stats.error = Some(format!("write failed: {err}"));
                        break;
                    }
                    stats.pings_echoed += 1;
                    stats.bytes_echoed += PING_LEN as u64;
                    filled = 0;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => {
                stats.error = Some(format!("read failed: {err}"));
                break;
            }
        }
    }

    stats
}

fn build_report(
    bind_addr: String,
    tcp_port: u16,
    vsock_port: u32,
    vsock: VsockProbeResult,
) -> TransportReport {
    let ts = now_unix_ms();
    TransportReport {
        status: "running".to_string(),
        started_at_unix_ms: ts,
        updated_at_unix_ms: ts,
        tcp_bind_addr: bind_addr,
        tcp_port,
        vsock_port,
        vsock_probe_ok: vsock.ok,
        vsock_probe_error: vsock.error,
        vsock_probe_detail: vsock.detail,
        total_connections: 0,
        total_pings_echoed: 0,
        total_bytes_echoed: 0,
        connections: Vec::new(),
    }
}

fn run_server(
    listener: TcpListener,
    out_path: &Path,
    mut report: TransportReport,
    max_connections: Option<usize>,
) -> io::Result<TransportReport> {
    write_report_atomic(out_path, &report)?;

    for (next_id, incoming) in (1u64..).zip(listener.incoming()) {
        let mut stream = match incoming {
            Ok(s) => s,
            Err(err) => {
                report.status = format!("accept_error: {err}");
                report.updated_at_unix_ms = now_unix_ms();
                let _ = write_report_atomic(out_path, &report);
                return Err(err);
            }
        };

        let stats = handle_client(&mut stream, next_id);

        report.total_connections += 1;
        report.total_pings_echoed += stats.pings_echoed;
        report.total_bytes_echoed += stats.bytes_echoed;
        if report.connections.len() >= 100 {
            report.connections.remove(0);
        }
        report.connections.push(stats);
        report.updated_at_unix_ms = now_unix_ms();
        write_report_atomic(out_path, &report)?;

        if let Some(limit) = max_connections
            && report.total_connections >= limit as u64
        {
            break;
        }
    }

    report.status = "stopped".to_string();
    report.updated_at_unix_ms = now_unix_ms();
    write_report_atomic(out_path, &report)?;
    Ok(report)
}

fn main() -> io::Result<()> {
    let args = Args::parse();
    let vsock = probe_af_hyperv();
    let listener = TcpListener::bind(("127.0.0.1", args.tcp_port))?;
    let local_addr = listener.local_addr()?;

    let report = build_report(
        local_addr.to_string(),
        local_addr.port(),
        args.vsock_port,
        vsock,
    );

    println!(
        "win-transport-bench listening on {} (AF_HYPERV ok={}), writing report to {}",
        local_addr,
        report.vsock_probe_ok,
        args.out.display()
    );

    run_server(listener, &args.out, report, None)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;
    use tempfile::tempdir;

    #[test]
    fn echoes_ten_eight_byte_pings_and_writes_atomic_json() {
        let dir = tempdir().expect("tempdir");
        let out_path = dir.path().join("nested").join("probe1-wsl.json");

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local_addr");
        let report = build_report(addr.to_string(), addr.port(), 47392, probe_af_hyperv());

        let server_out = out_path.clone();
        let server_handle = thread::spawn(move || {
            run_server(listener, &server_out, report, Some(1)).expect("server exits cleanly")
        });

        let mut client = TcpStream::connect(addr).expect("connect to echo server");
        client.set_nodelay(true).expect("set_nodelay");

        for seq in 0u64..10 {
            let ping = seq.to_le_bytes();
            client.write_all(&ping).expect("write ping");
            let mut reply = [0u8; PING_LEN];
            client.read_exact(&mut reply).expect("read echoed ping");
            assert_eq!(reply, ping, "ping #{seq} echoed verbatim");
        }
        drop(client);

        let final_report = server_handle.join().expect("server thread joined");
        assert_eq!(final_report.status, "stopped");
        assert_eq!(final_report.tcp_port, addr.port());
        assert_eq!(final_report.vsock_port, 47392);
        assert_eq!(final_report.total_connections, 1);
        assert_eq!(final_report.total_pings_echoed, 10);
        assert_eq!(final_report.total_bytes_echoed, 80);
        assert_eq!(final_report.connections.len(), 1);
        assert_eq!(final_report.connections[0].error, None);

        // Sibling temp file must not linger after atomic rename.
        assert!(!temp_sibling_path(&out_path).exists());

        // On-disk JSON must parse cleanly and match returned report.
        let raw = fs::read_to_string(&out_path).expect("read report json");
        let parsed: TransportReport = serde_json::from_str(&raw).expect("valid json report");
        assert_eq!(parsed, final_report);
    }

    #[test]
    fn records_partial_ping_eof_error_and_keeps_valid_json() {
        let dir = tempdir().expect("tempdir");
        let out_path = dir.path().join("partial.json");

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local_addr");
        let report = build_report(addr.to_string(), addr.port(), 47392, probe_af_hyperv());

        let server_out = out_path.clone();
        let server_handle = thread::spawn(move || {
            run_server(listener, &server_out, report, Some(1)).expect("server exits cleanly")
        });

        let mut client = TcpStream::connect(addr).expect("connect to echo server");
        client
            .write_all(&[1, 2, 3, 4, 5, 6, 7, 8])
            .expect("full ping");
        let mut reply = [0u8; PING_LEN];
        client.read_exact(&mut reply).expect("read echo");
        assert_eq!(reply, [1, 2, 3, 4, 5, 6, 7, 8]);
        client.write_all(&[9, 10, 11]).expect("partial ping");
        drop(client);

        let final_report = server_handle.join().expect("server thread joined");
        assert_eq!(final_report.total_pings_echoed, 1);
        assert_eq!(final_report.total_bytes_echoed, 8);
        assert!(
            final_report.connections[0]
                .error
                .as_deref()
                .is_some_and(|e| e.contains("unexpected EOF after 3")),
            "expected partial EOF error, got {:?}",
            final_report.connections[0].error
        );

        let raw = fs::read_to_string(&out_path).expect("read report json");
        let parsed: TransportReport = serde_json::from_str(&raw).expect("valid json report");
        assert_eq!(parsed, final_report);
    }

    #[test]
    fn fragmented_ping_stream_echoes_exact_packets() {
        let dir = tempdir().expect("tempdir");
        let out_path = dir.path().join("frag.json");

        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind ephemeral port");
        let addr = listener.local_addr().expect("local_addr");
        let report = build_report(addr.to_string(), addr.port(), 47392, probe_af_hyperv());

        let server_out = out_path.clone();
        let server_handle = thread::spawn(move || {
            run_server(listener, &server_out, report, Some(1)).expect("server exits cleanly")
        });

        let mut client = TcpStream::connect(addr).expect("connect to echo server");
        let ping = 0x0102_0304_0506_0708u64.to_le_bytes();
        for chunk in ping.chunks(3) {
            client.write_all(chunk).expect("write chunk");
            client.flush().expect("flush chunk");
        }
        let mut reply = [0u8; PING_LEN];
        client
            .read_exact(&mut reply)
            .expect("read full echoed ping");
        assert_eq!(reply, ping);
        drop(client);

        let final_report = server_handle.join().expect("server thread joined");
        assert_eq!(final_report.total_pings_echoed, 1);
        assert_eq!(final_report.connections[0].error, None);
    }

    #[cfg(not(windows))]
    #[test]
    fn non_windows_vsock_probe_reports_unsupported_cleanly() {
        let res = probe_af_hyperv();
        assert!(!res.ok);
        assert_eq!(res.error, None);
        assert!(res.detail.contains("Windows"));
    }
}
