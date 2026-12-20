//! Sandboxed low-privilege document parser worker for Lode.
//!
//! Communicates with the parent engine strictly over stdin/stdout using
//! `lode-ipc` length-prefixed binary frames. Never opens files directly and
//! catches panics inside document extractors so malformed input cannot crash
//! the main application.

use std::io::{self, BufReader, BufWriter};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::ExitCode;

use lode_core::SkipReason;
use lode_extractors::ExtractorRegistry;
use lode_ipc::{
    MAX_FRAME_BYTES, MSG_PARSE_REQUEST, MSG_PARSE_RESPONSE, ParseRequest, ParseResponse,
    read_frame, write_frame,
};

#[cfg(unix)]
fn apply_unix_self_hardening() -> io::Result<()> {
    // Disable writing files and core dumps inside the parser worker.
    let zero_limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `setrlimit` takes a valid pointer to an initialized `libc::rlimit`
    // and applies strictly more restrictive zero limits for the current process.
    if unsafe { libc::setrlimit(libc::RLIMIT_FSIZE, &zero_limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: Same as above, disabling core dumps for untrusted parser memory.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_limit) } != 0 {
        return Err(io::Error::last_os_error());
    }

    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` prevents this worker
        // (and any accidental exec) from gaining privileges via setuid/caps.
        if unsafe {
            libc::prctl(
                libc::PR_SET_NO_NEW_PRIVS,
                1 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
                0 as libc::c_ulong,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(())
}

#[cfg(not(unix))]
fn apply_unix_self_hardening() -> io::Result<()> {
    // On Windows, Job Object limits (memory, active process count = 1,
    // kill-on-close, die-on-unhandled-exception) are applied by the parent in
    // `lode-engine::sandbox`. AppContainer token restriction is scheduled with
    // Windows service/packaging hardening (M6/M9).
    Ok(())
}

fn run() -> Result<(), String> {
    apply_unix_self_hardening().map_err(|e| format!("failed to harden worker: {e}"))?;

    let registry = ExtractorRegistry::with_defaults();
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = BufReader::new(stdin.lock());
    let mut writer = BufWriter::new(stdout.lock());

    while let Some((msg_kind, payload)) =
        read_frame(&mut reader, MAX_FRAME_BYTES).map_err(|e| format!("read frame: {e}"))?
    {
        if msg_kind != MSG_PARSE_REQUEST {
            return Err(format!("unexpected message kind {msg_kind}"));
        }

        let req = ParseRequest::decode(&payload).map_err(|e| format!("decode request: {e}"))?;
        let response = if (req.bytes.len() as u64) > req.limits.max_input_bytes {
            ParseResponse::Skipped {
                reason: SkipReason::TooLarge,
            }
        } else {
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                registry.extract(&req.ext, &req.bytes, &req.limits)
            }));
            match outcome {
                Ok(Ok(document)) => ParseResponse::Ok { document },
                Ok(Err(reason)) => ParseResponse::Skipped { reason },
                Err(_) => ParseResponse::Skipped {
                    reason: SkipReason::ParserCrash,
                },
            }
        };

        let encoded = match response.encode() {
            Ok(bytes) => bytes,
            Err(_) => {
                // Fall back to a compact `TooLarge` response rather than exiting
                // the worker and making the parent misclassify it as `ParserCrash`.
                ParseResponse::Skipped {
                    reason: SkipReason::TooLarge,
                }
                .encode()
                .map_err(|e| format!("encode fallback response: {e}"))?
            }
        };
        write_frame(&mut writer, MSG_PARSE_RESPONSE, &encoded)
            .map_err(|e| format!("write frame: {e}"))?;
    }

    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("lode-parser-worker: {msg}");
            ExitCode::FAILURE
        }
    }
}
