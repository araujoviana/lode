//! Sandboxed parser execution boundaries for untrusted documents.
//!
//! - [`InProcessParserSandbox`] runs extractors inside `catch_unwind` (used for
//!   trusted/fast plain-text paths and unit tests).
//! - [`SubprocessParserSandbox`] runs `lode-parser-worker` in a separate child
//!   process with a cleared environment, piped stdin/stdout, wall-clock timeout
//!   enforcement, crash recovery, and Windows Job Object limits on Windows.
//!
//! Windows AppContainer token isolation (`CreateAppContainerProfile` +
//! `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`) is documented in `docs/DESIGN.md`
//! and remains an open Windows-only hardening step until verified on physical
//! Windows hardware.

use std::io::{BufReader, BufWriter};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use lode_core::{ExtractedDocument, ParserLimits, ParserSandbox, SkipReason};
use lode_extractors::ExtractorRegistry;
use lode_ipc::{
    MAX_FRAME_BYTES, MSG_PARSE_REQUEST, MSG_PARSE_RESPONSE, ParseRequest, ParseResponse,
    read_frame, write_frame,
};

/// In-process parser boundary guarded by `catch_unwind`.
pub struct InProcessParserSandbox {
    registry: Arc<ExtractorRegistry>,
}

impl InProcessParserSandbox {
    pub fn new(registry: Arc<ExtractorRegistry>) -> Self {
        Self { registry }
    }
}

impl Default for InProcessParserSandbox {
    fn default() -> Self {
        Self::new(Arc::new(ExtractorRegistry::with_defaults()))
    }
}

impl ParserSandbox for InProcessParserSandbox {
    fn extract(
        &self,
        ext: &str,
        bytes: &[u8],
        limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason> {
        if (bytes.len() as u64) > limits.max_input_bytes {
            return Err(SkipReason::TooLarge);
        }
        match catch_unwind(AssertUnwindSafe(|| {
            self.registry.extract(ext, bytes, limits)
        })) {
            Ok(result) => result,
            Err(_) => Err(SkipReason::ParserCrash),
        }
    }
}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JobObjectExtendedLimitInformation, SetInformationJobObject,
    };

    /// RAII handle wrapping a Windows Job Object restricting a parser worker.
    pub(super) struct JobGuard(HANDLE);

    // SAFETY: Windows Job Object handles are kernel objects safe to transfer and
    // close from any thread.
    unsafe impl Send for JobGuard {}

    impl Drop for JobGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned valid handle returned by `CreateJobObjectW`.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    pub(super) fn attach_job_object(
        child: &Child,
        max_memory_bytes: u64,
    ) -> std::io::Result<JobGuard> {
        // SAFETY: Passing null security attributes and null name creates an
        // anonymous Job Object owned by this process.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let guard = JobGuard(job);

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
            // SAFETY: Plain C struct where all-zero bits is a valid initial state.
            unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        info.BasicLimitInformation.ActiveProcessLimit = 1;
        if max_memory_bytes > 0 {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            info.ProcessMemoryLimit = usize::try_from(max_memory_bytes).unwrap_or(usize::MAX);
        }

        // SAFETY: `guard.0` is a valid Job Object handle and `info` points to
        // an initialized `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` of matching size.
        let ok = unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast::<c_void>(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }

        let proc_handle = child.as_raw_handle() as HANDLE;
        // SAFETY: `guard.0` is valid and `proc_handle` is the live child process handle.
        let assigned = unsafe { AssignProcessToJobObject(guard.0, proc_handle) };
        if assigned == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(guard)
    }
}

struct WorkerProcess {
    child: Child,
    stdin: Option<BufWriter<ChildStdin>>,
    stdout: Option<BufReader<ChildStdout>>,
    max_memory_bytes: u64,
    #[cfg(windows)]
    _job: win_job::JobGuard,
}

impl WorkerProcess {
    fn spawn(worker_path: &Path, max_memory_bytes: u64) -> std::io::Result<Self> {
        let mut cmd = Command::new(worker_path);
        cmd.env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        if let Some(sys_root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", sys_root);
        }
        let mut child = cmd.spawn()?;

        #[cfg(windows)]
        let job = match win_job::attach_job_object(&child, max_memory_bytes) {
            Ok(guard) => guard,
            Err(err) => {
                // Fail closed: never allow an unconstrained worker to run silently.
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
        };

        let stdin = child.stdin.take().map(BufWriter::new);
        let stdout = child.stdout.take().map(BufReader::new);
        Ok(Self {
            child,
            stdin,
            stdout,
            max_memory_bytes,
            #[cfg(windows)]
            _job: job,
        })
    }

    fn kill_and_reap(&mut self) {
        self.stdin.take();
        self.stdout.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for WorkerProcess {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// Out-of-process parser sandbox executing `lode-parser-worker` over `lode-ipc`.
pub struct SubprocessParserSandbox {
    worker_path: PathBuf,
    worker: Mutex<Option<WorkerProcess>>,
}

impl SubprocessParserSandbox {
    pub fn new(worker_path: PathBuf) -> Self {
        Self {
            worker_path,
            worker: Mutex::new(None),
        }
    }

    /// Returns the path of a sibling `lode-parser-worker` binary next to the
    /// current executable, if present.
    pub fn discover_sibling_worker() -> Option<PathBuf> {
        let exe = std::env::current_exe().ok()?;
        let dir = exe.parent()?;
        #[cfg(windows)]
        let name = "lode-parser-worker.exe";
        #[cfg(not(windows))]
        let name = "lode-parser-worker";
        let candidate = dir.join(name);
        std::fs::symlink_metadata(&candidate)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            .map(|_| candidate)
    }

    pub fn worker_path(&self) -> &Path {
        &self.worker_path
    }
}

impl ParserSandbox for SubprocessParserSandbox {
    fn extract(
        &self,
        ext: &str,
        bytes: &[u8],
        limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason> {
        if (bytes.len() as u64) > limits.max_input_bytes {
            return Err(SkipReason::TooLarge);
        }

        let req = ParseRequest {
            ext: ext.to_string(),
            limits: limits.clone(),
            bytes: bytes.to_vec(),
        };
        let payload = req.encode().map_err(|_| SkipReason::TooLarge)?;

        let mut guard = self
            .worker
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        // Ensure a live worker process exists with the requested memory limit.
        if let Some(existing) = guard.as_ref()
            && existing.max_memory_bytes != limits.max_memory_bytes
            && let Some(mut stale) = guard.take()
        {
            stale.kill_and_reap();
        }
        if guard.is_none() {
            let proc = WorkerProcess::spawn(&self.worker_path, limits.max_memory_bytes)
                .map_err(|_| SkipReason::ParserCrash)?;
            *guard = Some(proc);
        }

        let mut proc = guard.take().ok_or(SkipReason::ParserCrash)?;
        let Some(mut stdin) = proc.stdin.take() else {
            proc.kill_and_reap();
            return Err(SkipReason::ParserCrash);
        };
        let Some(mut stdout) = proc.stdout.take() else {
            proc.kill_and_reap();
            return Err(SkipReason::ParserCrash);
        };

        let timeout = Duration::from_millis(limits.timeout_ms.max(1));
        let (tx, rx) = mpsc::sync_channel(1);
        let io_thread = thread::spawn(move || {
            let res = (|| {
                write_frame(&mut stdin, MSG_PARSE_REQUEST, &payload)
                    .map_err(|_| SkipReason::ParserCrash)?;
                let Some((kind, resp_bytes)) = read_frame(&mut stdout, MAX_FRAME_BYTES)
                    .map_err(|_| SkipReason::ParserCrash)?
                else {
                    return Err(SkipReason::ParserCrash);
                };
                if kind != MSG_PARSE_RESPONSE {
                    return Err(SkipReason::ParserCrash);
                }
                let parsed =
                    ParseResponse::decode(&resp_bytes).map_err(|_| SkipReason::ParserCrash)?;
                Ok((parsed, stdin, stdout))
            })();
            let _ = tx.send(res);
        });

        match rx.recv_timeout(timeout) {
            Ok(Ok((resp, stdin, stdout))) => {
                let _ = io_thread.join();
                proc.stdin = Some(stdin);
                proc.stdout = Some(stdout);
                *guard = Some(proc);
                match resp {
                    ParseResponse::Ok { document } => Ok(document),
                    ParseResponse::Skipped { reason } => Err(reason),
                }
            }
            Ok(Err(reason)) => {
                proc.kill_and_reap();
                let _ = io_thread.join();
                Err(reason)
            }
            Err(_) => {
                // Killing the child closes its pipes for single-process workers
                // (including `lode-parser-worker` and Windows Job Objects with
                // ActiveProcessLimit = 1). Do not block-join `io_thread` here so
                // a grandchild holding stdout open cannot stall past `timeout_ms`.
                proc.kill_and_reap();
                drop(io_thread);
                Err(SkipReason::ParserTimeout)
            }
        }
    }
}
