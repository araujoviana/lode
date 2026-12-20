//! Opt-in network folder scheduling, timeout-bounded reachability probing, and
//! exponential backoff for disconnected shares.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, mpsc};
use std::thread;
use std::time::Duration;

use lode_core::{Result, SourceId, SourceKind};
use serde::{Deserialize, Serialize};

use crate::{ExclusionRules, WalkOutput, walk_folder_with_exclusions};

/// Default scheduled rescan interval for opt-in network folders (15 minutes).
pub const DEFAULT_NETWORK_RESCAN_SECS: u64 = 900;
/// Minimum allowed rescan interval (10 seconds) to prevent tight rescan loops.
pub const MIN_NETWORK_RESCAN_SECS: u64 = 10;
/// Default reachability probe timeout (2 seconds).
pub const DEFAULT_NETWORK_PROBE_TIMEOUT_MS: u64 = 2_000;
/// Initial exponential backoff after a failed network probe (30 seconds).
pub const BASE_BACKOFF_SECS: u64 = 30;
/// Upper bound on failure backoff (1 hour).
pub const MAX_BACKOFF_SECS: u64 = 3_600;
/// Maximum concurrent in-flight network probe threads to avoid unbounded leaks on hung mounts.
pub const MAX_INFLIGHT_NETWORK_PROBES: usize = 8;

fn inflight_probes() -> &'static Mutex<HashSet<PathBuf>> {
    static INFLIGHT: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    INFLIGHT.get_or_init(|| Mutex::new(HashSet::new()))
}

/// Configuration for an opt-in network folder root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFolderConfig {
    pub path: PathBuf,
    pub rescan_interval_secs: u64,
    pub probe_timeout_ms: u64,
    pub enabled: bool,
}

impl NetworkFolderConfig {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            rescan_interval_secs: DEFAULT_NETWORK_RESCAN_SECS,
            probe_timeout_ms: DEFAULT_NETWORK_PROBE_TIMEOUT_MS,
            enabled: true,
        }
    }

    pub fn with_interval_secs(mut self, secs: u64) -> Self {
        self.rescan_interval_secs = secs.max(MIN_NETWORK_RESCAN_SECS);
        self
    }

    pub fn with_probe_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.probe_timeout_ms = timeout_ms.max(50);
        self
    }
}

/// Persisted scheduler and connectivity state for an opt-in network folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkFolderState {
    pub path: PathBuf,
    pub rescan_interval_secs: u64,
    pub probe_timeout_ms: u64,
    pub enabled: bool,
    pub last_updated_ms: Option<i64>,
    pub last_attempt_ms: Option<i64>,
    pub is_offline: bool,
    pub consecutive_failures: u32,
    pub next_due_ms: i64,
    pub last_error: Option<String>,
}

/// Deterministic, clock-injected scheduler for opt-in network folder rescans.
#[derive(Debug, Clone, Default)]
pub struct NetworkRescanScheduler {
    states: Vec<NetworkFolderState>,
}

impl NetworkRescanScheduler {
    pub fn new() -> Self {
        Self { states: Vec::new() }
    }

    pub fn from_states(mut states: Vec<NetworkFolderState>) -> Self {
        for state in &mut states {
            state.rescan_interval_secs = state.rescan_interval_secs.max(MIN_NETWORK_RESCAN_SECS);
            state.probe_timeout_ms = state.probe_timeout_ms.max(50);
        }
        Self { states }
    }

    pub fn states(&self) -> &[NetworkFolderState] {
        &self.states
    }

    pub fn get(&self, path: &Path) -> Option<&NetworkFolderState> {
        self.states.iter().find(|s| s.path == path)
    }

    /// Registers or updates an opt-in network folder. Newly added folders are
    /// immediately due at `now_ms`.
    pub fn add_folder(&mut self, cfg: NetworkFolderConfig, now_ms: i64) {
        let interval = cfg.rescan_interval_secs.max(MIN_NETWORK_RESCAN_SECS);
        let timeout_ms = cfg.probe_timeout_ms.max(50);
        if let Some(existing) = self.states.iter_mut().find(|s| s.path == cfg.path) {
            existing.rescan_interval_secs = interval;
            existing.probe_timeout_ms = timeout_ms;
            existing.enabled = cfg.enabled;
            if cfg.enabled && existing.next_due_ms > now_ms {
                existing.next_due_ms = now_ms;
            }
            return;
        }
        self.states.push(NetworkFolderState {
            path: cfg.path,
            rescan_interval_secs: interval,
            probe_timeout_ms: timeout_ms,
            enabled: cfg.enabled,
            last_updated_ms: None,
            last_attempt_ms: None,
            is_offline: false,
            consecutive_failures: 0,
            next_due_ms: now_ms,
            last_error: None,
        });
    }

    pub fn remove_folder(&mut self, path: &Path) -> bool {
        let before = self.states.len();
        self.states.retain(|s| s.path != path);
        self.states.len() != before
    }

    /// Returns all enabled folders whose `next_due_ms <= now_ms`.
    pub fn due_folders(&self, now_ms: i64) -> Vec<PathBuf> {
        self.states
            .iter()
            .filter(|s| s.enabled && s.next_due_ms <= now_ms)
            .map(|s| s.path.clone())
            .collect()
    }

    pub fn record_success(&mut self, path: &Path, now_ms: i64) {
        if let Some(state) = self.states.iter_mut().find(|s| s.path == path) {
            state.last_updated_ms = Some(now_ms);
            state.last_attempt_ms = Some(now_ms);
            state.is_offline = false;
            state.consecutive_failures = 0;
            state.last_error = None;
            let interval_ms =
                i64::try_from(state.rescan_interval_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
            state.next_due_ms = now_ms.saturating_add(interval_ms);
        }
    }

    pub fn record_failure(&mut self, path: &Path, now_ms: i64, error: impl Into<String>) {
        if let Some(state) = self.states.iter_mut().find(|s| s.path == path) {
            state.last_attempt_ms = Some(now_ms);
            state.is_offline = true;
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_error = Some(error.into());
            let shift = state.consecutive_failures.saturating_sub(1).min(16);
            let raw_backoff = BASE_BACKOFF_SECS.saturating_mul(1u64 << shift);
            let cap = MAX_BACKOFF_SECS.max(state.rescan_interval_secs);
            let backoff_secs = raw_backoff.min(cap);
            let backoff_ms = i64::try_from(backoff_secs.saturating_mul(1_000)).unwrap_or(i64::MAX);
            state.next_due_ms = now_ms.saturating_add(backoff_ms);
        }
    }
}

/// Checks whether a network share root is reachable within `timeout` without
/// stalling caller threads indefinitely on disconnected SMB/NFS mounts.
pub trait NetworkPathProbe: Send + Sync {
    fn is_reachable(&self, path: &Path, timeout: Duration) -> bool;
}

/// Thread-safe mock probe for testing online/offline share transitions.
#[derive(Debug, Default, Clone)]
pub struct MockNetworkProbe {
    reachable: Arc<Mutex<HashSet<PathBuf>>>,
}

impl MockNetworkProbe {
    pub fn new(paths: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            reachable: Arc::new(Mutex::new(paths.into_iter().collect())),
        }
    }

    pub fn set_reachable(&self, path: &Path, online: bool) {
        let mut guard = self
            .reachable
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if online {
            guard.insert(path.to_path_buf());
        } else {
            guard.remove(path);
        }
    }
}

impl NetworkPathProbe for MockNetworkProbe {
    fn is_reachable(&self, path: &Path, _timeout: Duration) -> bool {
        let guard = self
            .reachable
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        guard.contains(path)
    }
}

/// Real filesystem probe running `fs::read_dir` on a short-lived worker thread
/// bounded by `mpsc::recv_timeout` so stalled mounts cannot block callers.
#[derive(Debug, Default, Clone, Copy)]
pub struct FsNetworkProbe;

impl NetworkPathProbe for FsNetworkProbe {
    fn is_reachable(&self, path: &Path, timeout: Duration) -> bool {
        {
            let mut active = inflight_probes()
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            if active.len() >= MAX_INFLIGHT_NETWORK_PROBES || active.contains(path) {
                return false;
            }
            active.insert(path.to_path_buf());
        }
        let path_owned = path.to_path_buf();
        let path_for_cleanup = path_owned.clone();
        let (tx, rx) = mpsc::channel();
        let spawn = thread::Builder::new()
            .name("lode-net-probe".into())
            .spawn(move || {
                let ok = fs::read_dir(&path_owned).is_ok();
                let mut active = inflight_probes()
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                active.remove(&path_for_cleanup);
                drop(active);
                let _ = tx.send(ok);
            });
        if spawn.is_err() {
            let mut active = inflight_probes()
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            active.remove(path);
            return false;
        }
        rx.recv_timeout(timeout).unwrap_or(false)
    }
}

/// Returns `true` for Windows UNC share paths (`\\server\share` or
/// `\\?\UNC\server\share`). String-based so behavior is identical on Linux.
pub fn is_unc_path(path: &Path) -> bool {
    let s = path.to_string_lossy();
    let lower = s.to_ascii_lowercase();
    if lower.starts_with(r"\\?\unc\") {
        return true;
    }
    if let Some(rest) = s.strip_prefix(r"\\") {
        if rest.starts_with('?') || rest.starts_with('.') {
            return false;
        }
        let mut parts = rest.split('\\').filter(|p| !p.is_empty());
        return parts.next().is_some() && parts.next().is_some();
    }
    false
}

/// Walks an opt-in network folder root without following symlinks/junctions and
/// stamps every emitted record with [`SourceKind::Network`].
pub fn walk_network_folder(
    root: &Path,
    source_id: SourceId,
    exclusions: &ExclusionRules,
) -> Result<WalkOutput> {
    walk_folder_with_exclusions(root, source_id, SourceKind::Network, exclusions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scheduler_is_empty_by_default_and_tracks_due_and_backoff() {
        let mut sched = NetworkRescanScheduler::new();
        assert!(sched.states().is_empty());
        assert!(sched.due_folders(1_000_000).is_empty());

        let share = PathBuf::from(r"\\fileserver\docs");
        sched.add_folder(
            NetworkFolderConfig::new(share.clone()).with_interval_secs(60),
            1_000,
        );
        assert_eq!(sched.due_folders(1_000), vec![share.clone()]);
        assert!(sched.due_folders(999).is_empty());

        // First failure: 30s backoff
        sched.record_failure(&share, 1_000, "timeout");
        let st = sched.get(&share).unwrap();
        assert!(st.is_offline);
        assert_eq!(st.consecutive_failures, 1);
        assert_eq!(st.next_due_ms, 31_000);
        assert!(sched.due_folders(30_999).is_empty());
        assert_eq!(sched.due_folders(31_000), vec![share.clone()]);

        // Second failure: 60s backoff
        sched.record_failure(&share, 31_000, "timeout");
        assert_eq!(sched.get(&share).unwrap().next_due_ms, 91_000);

        // Many failures cap at MAX_BACKOFF_SECS
        for i in 0..20 {
            sched.record_failure(&share, 100_000 + i, "still offline");
        }
        let capped = sched.get(&share).unwrap();
        assert_eq!(
            capped.next_due_ms,
            100_019 + i64::try_from(MAX_BACKOFF_SECS * 1_000).unwrap()
        );

        // Recovery clears failure state and schedules normal interval
        sched.record_success(&share, 500_000);
        let recovered = sched.get(&share).unwrap();
        assert!(!recovered.is_offline);
        assert_eq!(recovered.consecutive_failures, 0);
        assert_eq!(recovered.last_updated_ms, Some(500_000));
        assert_eq!(recovered.last_error, None);
        assert_eq!(recovered.next_due_ms, 560_000);

        assert!(sched.remove_folder(&share));
        assert!(!sched.remove_folder(&share));
        assert!(sched.states().is_empty());
    }

    #[test]
    fn unc_path_detection() {
        assert!(is_unc_path(Path::new(r"\\server\share")));
        assert!(is_unc_path(Path::new(r"\\server\share\sub\file.pdf")));
        assert!(is_unc_path(Path::new(r"\\?\UNC\server\share\file.txt")));
        assert!(!is_unc_path(Path::new(r"\\server")));
        assert!(!is_unc_path(Path::new(r"\\.\pipe\lode-ntfs-v1")));
        assert!(!is_unc_path(Path::new(r"\\?\C:\Work")));
        assert!(!is_unc_path(Path::new(r"C:\Work")));
        assert!(!is_unc_path(Path::new("/mnt/share")));
    }

    #[test]
    fn mock_and_fs_probes_and_network_walk_tag_source_kind() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("report.txt"), "network content").unwrap();

        let mock = MockNetworkProbe::new([dir.path().to_path_buf()]);
        assert!(mock.is_reachable(dir.path(), Duration::from_secs(1)));
        mock.set_reachable(dir.path(), false);
        assert!(!mock.is_reachable(dir.path(), Duration::from_secs(1)));

        let fs_probe = FsNetworkProbe;
        assert!(fs_probe.is_reachable(dir.path(), Duration::from_secs(2)));
        assert!(!fs_probe.is_reachable(&dir.path().join("missing"), Duration::from_secs(2)));

        let walk = walk_network_folder(dir.path(), SourceId(7), &ExclusionRules::empty()).unwrap();
        assert!(!walk.records.is_empty());
        assert!(
            walk.records
                .iter()
                .all(|r| r.source_kind == SourceKind::Network)
        );
    }
}
