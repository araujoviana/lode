//! Background engine worker owning [`Engine`] on a dedicated thread with
//! search coalescing, wake notifications, and safe mmap-releasing purge.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{SystemTime, UNIX_EPOCH};

use lode_core::SearchResponse;
use lode_engine::{
    Engine, EngineConfig, EngineStatus, FsNetworkProbe, NetworkFolderConfig, NetworkFolderState,
    OperatingMode, SearchOptions, SubprocessParserSandbox,
};
#[cfg(windows)]
use lode_engine::{PassiveWslProbe, WslDistroProbe, connect_ntfs_pipe};
use lode_fallback::{ExcludeScope, ExclusionRules};

use crate::config::{SettingsStore, TraySettings};
use crate::viewmodel::{IndexingProgress, ServiceStatus, WslDistroStatus};

/// Commands sent from the UI thread to [`EngineWorker`].
#[derive(Debug, Clone)]
pub enum WorkerCommand {
    Search {
        seq: u64,
        query: String,
        options: SearchOptions,
    },
    IndexFolder {
        path: PathBuf,
    },
    AddExclusion {
        pattern: String,
    },
    RemoveExclusion {
        pattern: String,
    },
    AddNetworkFolder {
        path: PathBuf,
        interval_secs: u64,
    },
    RemoveNetworkFolder {
        path: PathBuf,
    },
    RescanNetworkFolders,
    RefreshStatus,
    AutoIndexNtfsVolumes,
    SaveSettings {
        store: SettingsStore,
        settings: TraySettings,
    },
    PurgeAllIndexes,
    Shutdown,
}

/// Events emitted from [`EngineWorker`] back to the UI thread.
#[derive(Debug, Clone)]
pub enum WorkerEvent {
    SearchResult {
        seq: u64,
        response: SearchResponse,
    },
    SearchError {
        seq: u64,
        error: String,
    },
    Progress(IndexingProgress),
    StatusUpdated {
        engine_status: EngineStatus,
        service_status: ServiceStatus,
        wsl_distros: Vec<WslDistroStatus>,
        network_folders: Vec<NetworkFolderState>,
    },
    PurgeComplete(Result<(), String>),
    SettingsSaveError(String),
    Error(String),
}

/// Startup configuration for [`EngineWorker`].
#[derive(Clone, Default)]
pub struct WorkerConfig {
    pub engine_config: EngineConfig,
    pub wake_callback: Option<Arc<dyn Fn() + Send + Sync>>,
    pub worker_binary: Option<PathBuf>,
}

/// Owns the background [`Engine`] thread and lock-free command/event channels.
pub struct EngineWorker {
    cmd_tx: Option<mpsc::Sender<WorkerCommand>>,
    evt_rx: mpsc::Receiver<WorkerEvent>,
    join_handle: Option<JoinHandle<()>>,
    yield_flag: Arc<Mutex<Arc<AtomicBool>>>,
    shutdown_requested: Arc<AtomicBool>,
}

impl EngineWorker {
    /// Spawns the background engine worker thread and initializes [`Engine`].
    pub fn spawn(cfg: WorkerConfig) -> Result<Self, String> {
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCommand>();
        let (evt_tx, evt_rx) = mpsc::channel::<WorkerEvent>();
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<(), String>>(1);
        let yield_flag = Arc::new(Mutex::new(Arc::new(AtomicBool::new(false))));
        let shutdown_requested = Arc::new(AtomicBool::new(false));
        let worker_yield = Arc::clone(&yield_flag);
        let worker_shutdown = Arc::clone(&shutdown_requested);

        let handle = thread::Builder::new()
            .name("lode-tray-worker".to_string())
            .spawn(move || {
                worker_thread_main(cfg, cmd_rx, evt_tx, init_tx, worker_yield, worker_shutdown);
            })
            .map_err(|e| format!("failed to spawn worker thread: {e}"))?;

        match init_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                cmd_tx: Some(cmd_tx),
                evt_rx,
                join_handle: Some(handle),
                yield_flag,
                shutdown_requested,
            }),
            Ok(Err(err)) => {
                let _ = handle.join();
                Err(err)
            }
            Err(_) => {
                let _ = handle.join();
                Err("worker thread exited before initialization completed".to_string())
            }
        }
    }

    /// Returns a handle to the active engine's cooperative yield flag.
    #[must_use]
    pub fn yield_flag(&self) -> Arc<AtomicBool> {
        self.yield_flag
            .lock()
            .map_or_else(|e| Arc::clone(&e.into_inner()), |g| Arc::clone(&g))
    }

    /// Sends a command to the background worker thread.
    pub fn send(&self, cmd: WorkerCommand) -> Result<(), String> {
        let Some(ref tx) = self.cmd_tx else {
            return Err("worker has been shut down".to_string());
        };
        tx.send(cmd)
            .map_err(|e| format!("failed to send command to worker: {e}"))
    }

    /// Attempts to receive a single pending event without blocking.
    #[must_use]
    pub fn try_recv(&self) -> Option<WorkerEvent> {
        self.evt_rx.try_recv().ok()
    }

    /// Drains all currently queued events without blocking.
    #[must_use]
    pub fn drain_events(&self) -> Vec<WorkerEvent> {
        let mut events = Vec::new();
        while let Ok(ev) = self.evt_rx.try_recv() {
            events.push(ev);
        }
        events
    }

    /// Sends [`WorkerCommand::Shutdown`] and waits for the worker thread to exit.
    pub fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        self.shutdown_requested.store(true, Ordering::Release);
        match self.yield_flag.lock() {
            Ok(flag) => flag.store(true, Ordering::Release),
            Err(poisoned) => poisoned.into_inner().store(true, Ordering::Release),
        }
        if let Some(tx) = self.cmd_tx.take() {
            let _ = tx.send(WorkerCommand::Shutdown);
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for EngineWorker {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn resolve_worker_binary(explicit: Option<&Path>) -> Option<PathBuf> {
    explicit
        .map(Path::to_path_buf)
        .or_else(SubprocessParserSandbox::discover_sibling_worker)
}

fn open_engine(cfg: &EngineConfig, worker_binary: Option<&Path>) -> lode_core::Result<Engine> {
    let mut engine = Engine::open_or_create(cfg.clone())?;
    if let Some(worker) = worker_binary {
        engine = engine.with_worker_binary(worker.to_path_buf());
    }
    Ok(engine)
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn emit_event(
    tx: &mpsc::Sender<WorkerEvent>,
    wake: Option<&Arc<dyn Fn() + Send + Sync>>,
    event: WorkerEvent,
) {
    if tx.send(event).is_ok()
        && let Some(cb) = wake
    {
        cb();
    }
}

/// Coalesces queued commands:
/// - If [`WorkerCommand::Shutdown`] is present, discards heavy queued work
///   (`IndexFolder`, `RescanNetworkFolders`, `RefreshStatus`, `Search`, etc.)
///   while preserving any [`WorkerCommand::SaveSettings`] queued ahead of `Shutdown`.
/// - Otherwise keeps only the latest [`WorkerCommand::Search`] (`max(seq)`, ties
///   broken by latest position) and preserves all other commands in FIFO order.
fn coalesce_pending_commands(pending: &mut VecDeque<WorkerCommand>) {
    if let Some(shutdown_idx) = pending
        .iter()
        .position(|cmd| matches!(cmd, WorkerCommand::Shutdown))
    {
        let mut filtered = VecDeque::with_capacity(pending.len());
        for (idx, cmd) in pending.drain(..).enumerate() {
            if idx < shutdown_idx && matches!(cmd, WorkerCommand::SaveSettings { .. }) {
                filtered.push_back(cmd);
            } else if idx == shutdown_idx {
                filtered.push_back(cmd);
                break;
            }
        }
        *pending = filtered;
        return;
    }

    let mut best: Option<(usize, u64)> = None;
    for (idx, cmd) in pending.iter().enumerate() {
        if let WorkerCommand::Search { seq, .. } = cmd {
            match best {
                None => best = Some((idx, *seq)),
                Some((_, best_seq)) if *seq >= best_seq => best = Some((idx, *seq)),
                Some(_) => {}
            }
        }
    }
    let Some((keep_idx, _)) = best else {
        return;
    };

    let mut filtered = VecDeque::with_capacity(pending.len());
    for (idx, cmd) in pending.drain(..).enumerate() {
        if matches!(cmd, WorkerCommand::Search { .. }) && idx != keep_idx {
            continue;
        }
        filtered.push_back(cmd);
    }
    *pending = filtered;
}

fn update_shared_yield_flag(
    shared: &Arc<Mutex<Arc<AtomicBool>>>,
    shutdown_requested: &Arc<AtomicBool>,
    flag: Arc<AtomicBool>,
) {
    if shutdown_requested.load(Ordering::Acquire) {
        flag.store(true, Ordering::Release);
    }
    match shared.lock() {
        Ok(mut guard) => *guard = flag,
        Err(poisoned) => *poisoned.into_inner() = flag,
    }
}

fn worker_thread_main(
    cfg: WorkerConfig,
    cmd_rx: mpsc::Receiver<WorkerCommand>,
    evt_tx: mpsc::Sender<WorkerEvent>,
    init_tx: mpsc::SyncSender<Result<(), String>>,
    shared_yield_flag: Arc<Mutex<Arc<AtomicBool>>>,
    shutdown_requested: Arc<AtomicBool>,
) {
    let initial_config = cfg.engine_config.clone();
    let mut active_config = cfg.engine_config;
    let resolved_worker = resolve_worker_binary(cfg.worker_binary.as_deref());
    let wake = cfg.wake_callback.as_ref();

    let mut engine = match open_engine(&active_config, resolved_worker.as_deref()) {
        Ok(eng) => {
            update_shared_yield_flag(&shared_yield_flag, &shutdown_requested, eng.yield_flag());
            let _ = init_tx.send(Ok(()));
            Some(eng)
        }
        Err(e) => {
            let _ = init_tx.send(Err(e.to_string()));
            return;
        }
    };

    let mut exclusions = active_config.exclusions.clone();
    let mut pending: VecDeque<WorkerCommand> = VecDeque::new();

    loop {
        if pending.is_empty() {
            match cmd_rx.recv() {
                Ok(cmd) => pending.push_back(cmd),
                Err(_) => break,
            }
        }
        while let Ok(more) = cmd_rx.try_recv() {
            pending.push_back(more);
        }
        coalesce_pending_commands(&mut pending);

        let Some(cmd) = pending.pop_front() else {
            continue;
        };

        match cmd {
            WorkerCommand::Shutdown => break,
            WorkerCommand::Search {
                seq,
                query,
                options,
            } => {
                let Some(ref eng) = engine else {
                    emit_event(
                        &evt_tx,
                        wake,
                        WorkerEvent::SearchError {
                            seq,
                            error: "engine unavailable".to_string(),
                        },
                    );
                    continue;
                };
                match eng.search(&query, options) {
                    Ok(response) => {
                        emit_event(&evt_tx, wake, WorkerEvent::SearchResult { seq, response });
                    }
                    Err(e) => {
                        emit_event(
                            &evt_tx,
                            wake,
                            WorkerEvent::SearchError {
                                seq,
                                error: e.to_string(),
                            },
                        );
                    }
                }
            }
            WorkerCommand::IndexFolder { path } => {
                let Some(ref mut eng) = engine else {
                    emit_event(
                        &evt_tx,
                        wake,
                        WorkerEvent::Error("engine unavailable".into()),
                    );
                    continue;
                };
                emit_event(
                    &evt_tx,
                    wake,
                    WorkerEvent::Progress(IndexingProgress {
                        active: true,
                        current_root: Some(path.clone()),
                        files_done: 0,
                        message: format!("Indexing {}...", path.display()),
                    }),
                );
                match eng.index_folder(&path) {
                    Ok(summary) => {
                        let mut save_err: Option<String> = None;
                        if active_config.index_dir.is_some()
                            && let Err(e) = eng.save()
                        {
                            save_err = Some(e.to_string());
                        }
                        let msg = match save_err {
                            Some(ref err) => format!(
                                "Indexed {} records (save error: {err})",
                                summary.total_records
                            ),
                            None => format!(
                                "Indexed {} records ({} content docs)",
                                summary.total_records, summary.files_indexed_content
                            ),
                        };
                        emit_event(
                            &evt_tx,
                            wake,
                            WorkerEvent::Progress(IndexingProgress {
                                active: false,
                                current_root: Some(path),
                                files_done: summary.total_records as u64,
                                message: msg,
                            }),
                        );
                        if let Some(err) = save_err {
                            emit_event(&evt_tx, wake, WorkerEvent::Error(err));
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string();
                        emit_event(
                            &evt_tx,
                            wake,
                            WorkerEvent::Progress(IndexingProgress {
                                active: false,
                                current_root: Some(path),
                                files_done: 0,
                                message: format!("Indexing failed: {msg}"),
                            }),
                        );
                        emit_event(&evt_tx, wake, WorkerEvent::Error(msg));
                    }
                }
            }
            WorkerCommand::AddExclusion { pattern } => {
                let trimmed = pattern.trim();
                let already_present = exclusions
                    .rules()
                    .iter()
                    .any(|r| r.pattern == trimmed && r.scope == ExcludeScope::All);
                if !already_present && let Err(e) = exclusions.add_rule(&pattern, ExcludeScope::All)
                {
                    emit_event(&evt_tx, wake, WorkerEvent::Error(e.to_string()));
                    continue;
                }
                active_config.exclusions = exclusions.clone();
                if let Some(eng) = engine.take() {
                    let mut updated = eng.with_exclusions(exclusions.clone());
                    if active_config.index_dir.is_some()
                        && let Err(e) = updated.save()
                    {
                        emit_event(&evt_tx, wake, WorkerEvent::Error(e.to_string()));
                    }
                    engine = Some(updated);
                }
            }
            WorkerCommand::RemoveExclusion { pattern } => {
                let target = pattern.trim();
                let mut rebuilt = ExclusionRules::empty();
                let mut err_msg = None;
                for rule in exclusions.rules() {
                    if rule.pattern == target {
                        continue;
                    }
                    if let Err(e) = rebuilt.add_rule(&rule.pattern, rule.scope) {
                        err_msg = Some(e.to_string());
                        break;
                    }
                }
                if let Some(msg) = err_msg {
                    emit_event(&evt_tx, wake, WorkerEvent::Error(msg));
                    continue;
                }
                exclusions = rebuilt;
                active_config.exclusions = exclusions.clone();
                if let Some(eng) = engine.take() {
                    let mut updated = eng.with_exclusions(exclusions.clone());
                    if active_config.index_dir.is_some()
                        && let Err(e) = updated.save()
                    {
                        emit_event(&evt_tx, wake, WorkerEvent::Error(e.to_string()));
                    }
                    engine = Some(updated);
                }
            }
            WorkerCommand::AddNetworkFolder {
                path,
                interval_secs,
            } => {
                let Some(ref mut eng) = engine else {
                    emit_event(
                        &evt_tx,
                        wake,
                        WorkerEvent::Error("engine unavailable".into()),
                    );
                    continue;
                };
                let net_cfg = NetworkFolderConfig::new(path).with_interval_secs(interval_secs);
                if let Err(e) = eng.add_network_folder(net_cfg, now_epoch_ms()) {
                    emit_event(&evt_tx, wake, WorkerEvent::Error(e.to_string()));
                    continue;
                }
                if active_config.index_dir.is_some()
                    && let Err(e) = eng.save()
                {
                    emit_event(&evt_tx, wake, WorkerEvent::Error(e.to_string()));
                }
            }
            WorkerCommand::RemoveNetworkFolder { path } => {
                let Some(ref mut eng) = engine else {
                    emit_event(
                        &evt_tx,
                        wake,
                        WorkerEvent::Error("engine unavailable".into()),
                    );
                    continue;
                };
                if let Err(e) = eng.remove_network_folder(&path) {
                    emit_event(&evt_tx, wake, WorkerEvent::Error(e.to_string()));
                    continue;
                }
                if active_config.index_dir.is_some()
                    && let Err(e) = eng.save()
                {
                    emit_event(&evt_tx, wake, WorkerEvent::Error(e.to_string()));
                }
            }
            WorkerCommand::RescanNetworkFolders => {
                let Some(ref mut eng) = engine else {
                    emit_event(
                        &evt_tx,
                        wake,
                        WorkerEvent::Error("engine unavailable".into()),
                    );
                    continue;
                };
                let enabled_paths: Vec<PathBuf> = eng
                    .network_folders()
                    .iter()
                    .filter(|nf| nf.enabled)
                    .map(|nf| nf.path.clone())
                    .collect();
                emit_event(
                    &evt_tx,
                    wake,
                    WorkerEvent::Progress(IndexingProgress {
                        active: true,
                        current_root: None,
                        files_done: 0,
                        message: format!("Rescanning {} network folder(s)...", enabled_paths.len()),
                    }),
                );
                let now = now_epoch_ms();
                let mut had_error = false;
                for path in &enabled_paths {
                    if let Err(e) = eng.rescan_network_folder(path, &FsNetworkProbe, now) {
                        had_error = true;
                        emit_event(&evt_tx, wake, WorkerEvent::Error(e.to_string()));
                    }
                }
                if active_config.index_dir.is_some()
                    && let Err(e) = eng.save()
                {
                    had_error = true;
                    emit_event(&evt_tx, wake, WorkerEvent::Error(e.to_string()));
                }
                let message = if had_error {
                    "Network rescan finished with errors".to_string()
                } else {
                    "Network rescan complete".to_string()
                };
                emit_event(
                    &evt_tx,
                    wake,
                    WorkerEvent::Progress(IndexingProgress {
                        active: false,
                        current_root: None,
                        files_done: enabled_paths.len() as u64,
                        message,
                    }),
                );
            }
            WorkerCommand::RefreshStatus => {
                let Some(ref mut eng) = engine else {
                    emit_event(
                        &evt_tx,
                        wake,
                        WorkerEvent::Error("engine unavailable".into()),
                    );
                    continue;
                };
                let service_status = probe_service_status(active_config.mode);
                let wsl_distros = probe_wsl_distros(eng, active_config.mode);
                let engine_status = eng.status(true);
                let network_folders = engine_status.network_folders.clone();
                emit_event(
                    &evt_tx,
                    wake,
                    WorkerEvent::StatusUpdated {
                        engine_status,
                        service_status,
                        wsl_distros,
                        network_folders,
                    },
                );
            }
            WorkerCommand::AutoIndexNtfsVolumes => {
                if let Some(ref mut eng) = engine {
                    handle_auto_index_ntfs_volumes(
                        eng,
                        &active_config,
                        &evt_tx,
                        wake,
                        &shutdown_requested,
                    );
                }
            }
            WorkerCommand::SaveSettings { store, settings } => {
                if let Err(e) = store.save(&settings) {
                    emit_event(&evt_tx, wake, WorkerEvent::SettingsSaveError(e.to_string()));
                }
            }
            WorkerCommand::PurgeAllIndexes => {
                // Drop the Engine first so all mmap handles close cleanly before deleting files
                // (prevents OS error 1224 on Windows).
                drop(engine.take());

                let purge_res = match active_config.index_dir {
                    Some(ref dir) => Engine::purge_index_dir(dir).map_err(|e| e.to_string()),
                    None => Ok(()),
                };

                active_config = initial_config.clone();
                active_config.exclusions = exclusions.clone();
                match open_engine(&active_config, resolved_worker.as_deref()) {
                    Ok(fresh) => {
                        update_shared_yield_flag(
                            &shared_yield_flag,
                            &shutdown_requested,
                            fresh.yield_flag(),
                        );
                        engine = Some(fresh);
                    }
                    Err(e) => {
                        emit_event(&evt_tx, wake, WorkerEvent::Error(e.to_string()));
                    }
                }
                emit_event(&evt_tx, wake, WorkerEvent::PurgeComplete(purge_res));
            }
        }
    }
}

fn probe_service_status(mode: OperatingMode) -> ServiceStatus {
    if mode == OperatingMode::Portable {
        return ServiceStatus::DisabledPortable;
    }
    #[cfg(windows)]
    {
        match connect_ntfs_pipe('C', lode_core::SourceId(0)).and_then(|mut src| src.ping()) {
            Ok(_) => ServiceStatus::Connected,
            Err(e) => ServiceStatus::Unavailable(e.to_string()),
        }
    }
    #[cfg(not(windows))]
    {
        ServiceStatus::Unavailable("not running on Windows".to_string())
    }
}

#[cfg(windows)]
struct CachedWslProbe(std::collections::HashSet<String>);

#[cfg(windows)]
impl WslDistroProbe for CachedWslProbe {
    fn running_distros(&self) -> lode_core::Result<std::collections::HashSet<String>> {
        Ok(self.0.clone())
    }
}

#[cfg(windows)]
fn probe_wsl_distros(eng: &mut Engine, mode: OperatingMode) -> Vec<WslDistroStatus> {
    use std::collections::{BTreeMap, HashSet};

    if mode == OperatingMode::Portable {
        return Vec::new();
    }

    let raw_running = match PassiveWslProbe.running_distros() {
        Ok(set) => {
            let probe = CachedWslProbe(set.clone());
            let _ = eng.reconcile_wsl_running(&probe);
            set
        }
        Err(_) => HashSet::new(),
    };
    let running_set: HashSet<String> = raw_running.iter().map(|d| d.to_ascii_lowercase()).collect();
    let status = eng.status(false);

    let mut by_lower: BTreeMap<String, WslDistroStatus> = BTreeMap::new();
    for root in &status.roots {
        let s = root.to_string_lossy();
        if let Some(rest) = s
            .strip_prefix(r"\\wsl.localhost\")
            .or_else(|| s.strip_prefix(r"\\WSL.LOCALHOST\"))
        {
            let name = rest.trim_end_matches(['\\', '/']);
            if !name.is_empty() && !name.contains(['\\', '/']) {
                let lower = name.to_ascii_lowercase();
                let running = running_set.contains(&lower);
                by_lower.insert(
                    lower,
                    WslDistroStatus {
                        name: name.to_string(),
                        running,
                        stale: !running,
                    },
                );
            }
        }
    }

    for name in raw_running {
        let lower = name.to_ascii_lowercase();
        by_lower.entry(lower).or_insert(WslDistroStatus {
            name,
            running: true,
            stale: false,
        });
    }

    by_lower.into_values().collect()
}

#[cfg(not(windows))]
fn probe_wsl_distros(_eng: &mut Engine, _mode: OperatingMode) -> Vec<WslDistroStatus> {
    Vec::new()
}

#[cfg(windows)]
fn handle_auto_index_ntfs_volumes(
    eng: &mut Engine,
    active_config: &EngineConfig,
    evt_tx: &mpsc::Sender<WorkerEvent>,
    wake: Option<&Arc<dyn Fn() + Send + Sync>>,
    shutdown_requested: &Arc<AtomicBool>,
) {
    if active_config.mode != OperatingMode::Full {
        return;
    }
    let Ok(volumes) =
        connect_ntfs_pipe('C', lode_core::SourceId(0)).and_then(|mut s| s.list_volumes())
    else {
        // Service unavailable — Diagnostics already reports service status without error spam.
        return;
    };

    for vol in volumes {
        if shutdown_requested.load(Ordering::Acquire) {
            break;
        }
        let Some(letter) = vol.chars().find(char::is_ascii_alphabetic) else {
            continue;
        };
        let upper = letter.to_ascii_uppercase();
        let root = PathBuf::from(format!(r"{upper}:\"));
        let Ok(mut src) = connect_ntfs_pipe(upper, lode_core::SourceId(0)) else {
            continue;
        };
        let already_indexed = eng.status(false).roots.iter().any(|r| {
            r.to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .eq_ignore_ascii_case(root.to_string_lossy().trim_end_matches(['\\', '/']))
        });

        emit_event(
            evt_tx,
            wake,
            WorkerEvent::Progress(IndexingProgress {
                active: true,
                current_root: Some(root.clone()),
                files_done: 0,
                message: if already_indexed {
                    format!("Catching up {} via NTFS...", root.display())
                } else {
                    format!("Indexing {} names via NTFS...", root.display())
                },
            }),
        );

        let message = if already_indexed {
            match eng.catch_up_volume(&root, &mut src, &lode_core::AllowAllAclChecker) {
                Ok(lode_engine::CatchUpOutcome::UpToDate { summary, .. }) => {
                    let changes = summary.upserted + summary.renamed + summary.deleted;
                    format!("Updated {} ({changes} changes)", root.display())
                }
                Ok(lode_engine::CatchUpOutcome::Rescanned { summary, .. }) => {
                    format!(
                        "Indexed {} names ({} records)",
                        root.display(),
                        summary.total_records
                    )
                }
                Err(e) => format!("NTFS catch-up failed for {}: {e}", root.display()),
            }
        } else {
            match eng.index_volume_names_only(&root, &mut src, &lode_core::AllowAllAclChecker) {
                Ok(summary) => format!(
                    "Indexed {} names ({} records)",
                    root.display(),
                    summary.total_records
                ),
                Err(e) => format!("NTFS index failed for {}: {e}", root.display()),
            }
        };

        if active_config.index_dir.is_some()
            && let Err(e) = eng.save()
        {
            emit_event(evt_tx, wake, WorkerEvent::Error(e.to_string()));
        }

        let total_names = eng.status(false).name_records as u64;
        emit_event(
            evt_tx,
            wake,
            WorkerEvent::Progress(IndexingProgress {
                active: false,
                current_root: Some(root),
                files_done: total_names,
                message,
            }),
        );

        let service_status = probe_service_status(active_config.mode);
        let wsl_distros = probe_wsl_distros(eng, active_config.mode);
        let engine_status = eng.status(true);
        let network_folders = engine_status.network_folders.clone();
        emit_event(
            evt_tx,
            wake,
            WorkerEvent::StatusUpdated {
                engine_status,
                service_status,
                wsl_distros,
                network_folders,
            },
        );
    }
}

#[cfg(not(windows))]
fn handle_auto_index_ntfs_volumes(
    _eng: &mut Engine,
    _active_config: &EngineConfig,
    _evt_tx: &mpsc::Sender<WorkerEvent>,
    _wake: Option<&Arc<dyn Fn() + Send + Sync>>,
    _shutdown_requested: &Arc<AtomicBool>,
) {
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};

    fn wait_until<F>(timeout: Duration, mut pred: F)
    where
        F: FnMut() -> bool,
    {
        let start = Instant::now();
        while start.elapsed() < timeout {
            if pred() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for worker condition");
    }

    fn collect_until<T, F>(worker: &EngineWorker, timeout: Duration, mut matcher: F) -> T
    where
        F: FnMut(WorkerEvent) -> Option<T>,
    {
        let start = Instant::now();
        while start.elapsed() < timeout {
            for ev in worker.drain_events() {
                if let Some(found) = matcher(ev) {
                    return found;
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for matching WorkerEvent");
    }

    #[test]
    fn coalesce_pending_commands_keeps_only_latest_search_and_preserves_order() {
        let mut q = VecDeque::from([
            WorkerCommand::Search {
                seq: 1,
                query: "a".into(),
                options: SearchOptions::default(),
            },
            WorkerCommand::Search {
                seq: 2,
                query: "ab".into(),
                options: SearchOptions::default(),
            },
            WorkerCommand::RefreshStatus,
            WorkerCommand::Search {
                seq: 3,
                query: "abc".into(),
                options: SearchOptions::default(),
            },
            WorkerCommand::AddExclusion {
                pattern: "*.tmp".into(),
            },
        ]);

        coalesce_pending_commands(&mut q);
        assert_eq!(q.len(), 3);
        assert!(matches!(q[0], WorkerCommand::RefreshStatus));
        assert!(matches!(
            &q[1],
            WorkerCommand::Search { seq: 3, query, .. } if query == "abc"
        ));
        assert!(matches!(
            &q[2],
            WorkerCommand::AddExclusion { pattern } if pattern == "*.tmp"
        ));
    }

    #[test]
    fn coalesce_pending_commands_shutdown_preempts_heavy_work_but_keeps_save_settings() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::config::SettingsStore::new(dir.path().join("settings.json"), None);
        let mut q = VecDeque::from([
            WorkerCommand::IndexFolder {
                path: dir.path().to_path_buf(),
            },
            WorkerCommand::Search {
                seq: 7,
                query: "abc".into(),
                options: SearchOptions::default(),
            },
            WorkerCommand::SaveSettings {
                store,
                settings: crate::config::TraySettings::default(),
            },
            WorkerCommand::RefreshStatus,
            WorkerCommand::RescanNetworkFolders,
            WorkerCommand::Shutdown,
        ]);

        coalesce_pending_commands(&mut q);
        assert_eq!(q.len(), 2);
        assert!(matches!(q[0], WorkerCommand::SaveSettings { .. }));
        assert!(matches!(q[1], WorkerCommand::Shutdown));
    }

    #[test]
    fn worker_coalesces_queued_searches_behind_index_folder() {
        let data_dir = tempfile::tempdir().unwrap();
        for i in 0..20 {
            fs::write(
                data_dir.path().join(format!("note_{i}.txt")),
                format!("alpha_marker_{i} beta_marker"),
            )
            .unwrap();
        }

        let wake_count = Arc::new(AtomicUsize::new(0));
        let wake_clone = Arc::clone(&wake_count);
        let worker = EngineWorker::spawn(WorkerConfig {
            engine_config: EngineConfig::default(),
            wake_callback: Some(Arc::new(move || {
                wake_clone.fetch_add(1, Ordering::Relaxed);
            })),
            worker_binary: None,
        })
        .unwrap();

        // Queue IndexFolder followed immediately by 3 searches so they queue while indexing runs.
        worker
            .send(WorkerCommand::IndexFolder {
                path: data_dir.path().to_path_buf(),
            })
            .unwrap();
        for (seq, q) in [(1, "alpha"), (2, "beta"), (3, "alpha_marker_7")] {
            worker
                .send(WorkerCommand::Search {
                    seq,
                    query: q.into(),
                    options: SearchOptions::default(),
                })
                .unwrap();
        }

        let mut seen_seqs = Vec::new();
        let mut got_latest = false;
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(5) && !got_latest {
            for ev in worker.drain_events() {
                if let WorkerEvent::SearchResult { seq, response } = ev {
                    seen_seqs.push(seq);
                    if seq == 3 {
                        assert_eq!(response.content_total, 1);
                        got_latest = true;
                    }
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(got_latest, "never received seq=3 search result");
        assert!(
            !seen_seqs.contains(&1) && !seen_seqs.contains(&2),
            "expected earlier queued searches to be coalesced, saw seqs={seen_seqs:?}"
        );
        assert!(wake_count.load(Ordering::Relaxed) >= 1);

        worker.shutdown();
    }

    #[test]
    fn worker_index_search_exclusions_status_purge_and_shutdown() {
        let data_dir = tempfile::tempdir().unwrap();
        let index_dir = tempfile::tempdir().unwrap();
        fs::write(data_dir.path().join("keep.txt"), "lode_keep_token").unwrap();
        fs::write(data_dir.path().join("secret.log"), "lode_secret_token").unwrap();

        let worker = EngineWorker::spawn(WorkerConfig {
            engine_config: EngineConfig {
                index_dir: Some(index_dir.path().to_path_buf()),
                ..EngineConfig::default()
            },
            wake_callback: None,
            worker_binary: None,
        })
        .unwrap();

        // 1. Add exclusion before indexing
        worker
            .send(WorkerCommand::AddExclusion {
                pattern: "*.log".into(),
            })
            .unwrap();
        worker
            .send(WorkerCommand::IndexFolder {
                path: data_dir.path().to_path_buf(),
            })
            .unwrap();

        collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::Progress(p) if !p.active => Some(()),
            _ => None,
        });

        // Search finds keep.txt, not secret.log
        worker
            .send(WorkerCommand::Search {
                seq: 1,
                query: "lode_secret_token".into(),
                options: SearchOptions::default(),
            })
            .unwrap();
        let secret_resp = collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::SearchResult { seq: 1, response } => Some(response),
            _ => None,
        });
        assert_eq!(secret_resp.content_total, 0);

        worker
            .send(WorkerCommand::Search {
                seq: 2,
                query: "lode_keep_token".into(),
                options: SearchOptions::default(),
            })
            .unwrap();
        let keep_resp = collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::SearchResult { seq: 2, response } => Some(response),
            _ => None,
        });
        assert_eq!(keep_resp.content_total, 1);

        // 2. Remove exclusion and re-index -> secret.log is now indexed
        worker
            .send(WorkerCommand::RemoveExclusion {
                pattern: "*.log".into(),
            })
            .unwrap();
        worker
            .send(WorkerCommand::IndexFolder {
                path: data_dir.path().to_path_buf(),
            })
            .unwrap();
        collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::Progress(p) if !p.active => Some(()),
            _ => None,
        });

        worker
            .send(WorkerCommand::Search {
                seq: 3,
                query: "lode_secret_token".into(),
                options: SearchOptions::default(),
            })
            .unwrap();
        let secret_after = collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::SearchResult { seq: 3, response } => Some(response),
            _ => None,
        });
        assert_eq!(secret_after.content_total, 1);

        // 3. RefreshStatus
        worker.send(WorkerCommand::RefreshStatus).unwrap();
        let (eng_status, svc_status) =
            collect_until(&worker, Duration::from_secs(5), |ev| match ev {
                WorkerEvent::StatusUpdated {
                    engine_status,
                    service_status,
                    ..
                } => Some((engine_status, service_status)),
                _ => None,
            });
        assert!(eng_status.name_records >= 2);
        #[cfg(not(windows))]
        assert_eq!(
            svc_status,
            ServiceStatus::Unavailable("not running on Windows".into())
        );
        #[cfg(windows)]
        let _ = svc_status;

        // Index files exist on disk before purge
        assert!(index_dir.path().join("lode_commit.json").exists());

        // 4. PurgeAllIndexes deletes files and reopens a working fresh engine
        worker.send(WorkerCommand::PurgeAllIndexes).unwrap();
        let purge_res = collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::PurgeComplete(res) => Some(res),
            _ => None,
        });
        assert!(purge_res.is_ok(), "purge failed: {purge_res:?}");
        wait_until(Duration::from_secs(2), || {
            !index_dir.path().join("lode_commit.json").exists()
        });

        // Fresh reopened engine returns 0 hits and can index again
        worker
            .send(WorkerCommand::Search {
                seq: 4,
                query: "lode_keep_token".into(),
                options: SearchOptions::default(),
            })
            .unwrap();
        let empty_resp = collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::SearchResult { seq: 4, response } => Some(response),
            _ => None,
        });
        assert_eq!(empty_resp.content_total, 0);
        assert_eq!(empty_resp.name_total, 0);

        // Re-indexing after purge works cleanly
        worker
            .send(WorkerCommand::IndexFolder {
                path: data_dir.path().to_path_buf(),
            })
            .unwrap();
        collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::Progress(p) if !p.active => Some(()),
            _ => None,
        });
        assert!(index_dir.path().join("lode_commit.json").exists());

        worker.shutdown();
    }

    #[test]
    fn add_exclusion_survives_purge_all_indexes() {
        let data_dir = tempfile::tempdir().unwrap();
        let index_dir = tempfile::tempdir().unwrap();
        fs::write(data_dir.path().join("keep.txt"), "keep_after_purge_token").unwrap();
        fs::write(data_dir.path().join("skip.log"), "skip_after_purge_token").unwrap();

        let worker = EngineWorker::spawn(WorkerConfig {
            engine_config: EngineConfig {
                index_dir: Some(index_dir.path().to_path_buf()),
                ..EngineConfig::default()
            },
            wake_callback: None,
            worker_binary: None,
        })
        .unwrap();

        worker
            .send(WorkerCommand::AddExclusion {
                pattern: "*.log".into(),
            })
            .unwrap();
        worker.send(WorkerCommand::PurgeAllIndexes).unwrap();
        let purge_res = collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::PurgeComplete(res) => Some(res),
            _ => None,
        });
        assert!(purge_res.is_ok(), "purge failed: {purge_res:?}");

        // Re-index after purge; `*.log` exclusion must still be active.
        worker
            .send(WorkerCommand::IndexFolder {
                path: data_dir.path().to_path_buf(),
            })
            .unwrap();
        collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::Progress(p) if !p.active => Some(()),
            _ => None,
        });

        worker
            .send(WorkerCommand::Search {
                seq: 1,
                query: "skip_after_purge_token".into(),
                options: SearchOptions::default(),
            })
            .unwrap();
        let skipped_resp = collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::SearchResult { seq: 1, response } => Some(response),
            _ => None,
        });
        assert_eq!(skipped_resp.content_total, 0);

        worker
            .send(WorkerCommand::Search {
                seq: 2,
                query: "keep_after_purge_token".into(),
                options: SearchOptions::default(),
            })
            .unwrap();
        let kept_resp = collect_until(&worker, Duration::from_secs(5), |ev| match ev {
            WorkerEvent::SearchResult { seq: 2, response } => Some(response),
            _ => None,
        });
        assert_eq!(kept_resp.content_total, 1);

        worker.shutdown();
    }

    #[test]
    fn shutdown_sets_yield_flag_and_flushes_save_settings_while_preempting_heavy_work() {
        let data_dir = tempfile::tempdir().unwrap();
        let settings_dir = tempfile::tempdir().unwrap();
        for i in 0..10 {
            fs::write(
                data_dir.path().join(format!("item_{i}.txt")),
                format!("payload_{i}"),
            )
            .unwrap();
        }
        let settings_path = settings_dir.path().join("settings.json");
        let store = crate::config::SettingsStore::new(settings_path.clone(), None);
        let settings = crate::config::TraySettings {
            theme: crate::config::ThemeMode::Light,
            ..crate::config::TraySettings::default()
        };

        let worker = EngineWorker::spawn(WorkerConfig {
            engine_config: EngineConfig::default(),
            wake_callback: None,
            worker_binary: None,
        })
        .unwrap();
        let yield_flag = worker.yield_flag();
        assert!(!yield_flag.load(Ordering::Acquire));

        // Queue a first IndexFolder so subsequent commands pile up behind it,
        // then queue SaveSettings + heavy IndexFolder + Search before shutdown.
        worker
            .send(WorkerCommand::IndexFolder {
                path: data_dir.path().to_path_buf(),
            })
            .unwrap();
        worker
            .send(WorkerCommand::SaveSettings {
                store: store.clone(),
                settings,
            })
            .unwrap();
        worker
            .send(WorkerCommand::IndexFolder {
                path: data_dir.path().to_path_buf(),
            })
            .unwrap();
        worker
            .send(WorkerCommand::Search {
                seq: 99,
                query: "payload_0".into(),
                options: SearchOptions::default(),
            })
            .unwrap();

        worker.shutdown();
        assert!(yield_flag.load(Ordering::Acquire));

        let loaded = store.load().unwrap();
        assert_eq!(loaded.theme, crate::config::ThemeMode::Light);
    }
}
