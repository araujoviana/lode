//! Opt-in network share indexing, reachability-guarded rescanning, and offline
//! staleness tracking for [`Engine`].

use std::path::{Path, PathBuf};
use std::time::Duration;

use lode_core::{LodeError, Result, SourceId};
use lode_fallback::{
    NetworkFolderConfig, NetworkFolderState, NetworkPathProbe, is_unc_path, walk_network_folder,
};
use serde::Serialize;

use crate::Engine;

/// Outcome of probing and rescanning an opt-in network folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum NetworkScanOutcome {
    Updated {
        path: PathBuf,
        total_records: usize,
        content_indexed: usize,
        files_skipped: usize,
        last_updated_ms: i64,
    },
    Offline {
        path: PathBuf,
        last_updated_ms: Option<i64>,
        error: String,
    },
}

impl Engine {
    fn find_network_root(&self, path: &Path) -> Option<SourceId> {
        let target_lower = is_unc_path(path).then(|| path.to_string_lossy().to_ascii_lowercase());
        self.roots
            .iter()
            .position(|r| {
                r == path
                    || target_lower.as_ref().is_some_and(|tl| {
                        is_unc_path(r) && r.to_string_lossy().to_ascii_lowercase() == *tl
                    })
            })
            .and_then(|idx| u16::try_from(idx).ok())
            .map(SourceId)
    }

    fn resolve_registered_network_path(&self, path: &Path) -> Option<PathBuf> {
        if self.network_scheduler.get(path).is_some() {
            return Some(path.to_path_buf());
        }
        if is_unc_path(path)
            && let Some(sid) = self.find_network_root(path)
            && let Some(root) = self.roots.get(usize::from(sid.0))
            && self.network_scheduler.get(root).is_some()
        {
            return Some(root.clone());
        }
        None
    }

    /// Registers an opt-in network folder in `self.roots` and the network
    /// rescan scheduler, reusing any existing `SourceId` matched by exact path
    /// or case-insensitive UNC path.
    pub fn add_network_folder(
        &mut self,
        mut cfg: NetworkFolderConfig,
        now_ms: i64,
    ) -> Result<SourceId> {
        let source_id = match self.find_network_root(&cfg.path) {
            Some(existing) => {
                if is_unc_path(&cfg.path)
                    && self.network_scheduler.get(&cfg.path).is_none()
                    && let Some(root) = self.roots.get(usize::from(existing.0))
                    && self.network_scheduler.get(root).is_some()
                {
                    cfg.path = root.clone();
                }
                existing
            }
            None => {
                let id =
                    SourceId(u16::try_from(self.roots.len()).map_err(|_| {
                        LodeError::Other("too many indexed roots (max 65535)".into())
                    })?);
                self.roots.push(cfg.path.clone());
                id
            }
        };
        self.network_scheduler.add_folder(cfg, now_ms);
        Ok(source_id)
    }

    /// Removes a registered network folder from the scheduler and tombstones all
    /// documents belonging to its `SourceId` without shifting `self.roots`.
    pub fn remove_network_folder(&mut self, path: &Path) -> Result<bool> {
        let Some(sched_path) = self.resolve_registered_network_path(path) else {
            return Ok(false);
        };
        let removed_sched = self.network_scheduler.remove_folder(&sched_path);
        if removed_sched && let Some(source_id) = self.find_network_root(&sched_path) {
            for (doc_id, doc_path) in self.names.source_doc_ids(source_id) {
                let removed = self.names.remove_path(source_id, &doc_path);
                self.contents.remove_doc(doc_id);
                self.text_cache.remove(doc_id);
                self.contents.remove_docs(&removed);
                for &rid in &removed {
                    self.text_cache.remove(rid);
                }
            }
        }
        Ok(removed_sched)
    }

    /// Returns the persisted state of all registered opt-in network folders.
    pub fn network_folders(&self) -> &[NetworkFolderState] {
        self.network_scheduler.states()
    }

    /// Probes and rescans a single registered network folder, caching both
    /// plain-text and structured documents offline or marking the source stale
    /// when unreachable.
    pub fn rescan_network_folder(
        &mut self,
        path: &Path,
        probe: &dyn NetworkPathProbe,
        now_ms: i64,
    ) -> Result<NetworkScanOutcome> {
        let sched_path = self.resolve_registered_network_path(path).ok_or_else(|| {
            LodeError::Other(format!("network folder not registered: {}", path.display()))
        })?;
        let state = self
            .network_scheduler
            .get(&sched_path)
            .cloned()
            .ok_or_else(|| {
                LodeError::Other(format!("network folder not registered: {}", path.display()))
            })?;
        let source_id = self.find_network_root(&sched_path).ok_or_else(|| {
            LodeError::Other(format!(
                "network root missing for registered folder: {}",
                sched_path.display()
            ))
        })?;

        let timeout = Duration::from_millis(state.probe_timeout_ms);
        if !probe.is_reachable(&sched_path, timeout) {
            let error = format!("network share unreachable: {}", sched_path.display());
            self.network_scheduler
                .record_failure(&sched_path, now_ms, error.clone());
            self.names.set_source_stale(source_id, true);
            return Ok(NetworkScanOutcome::Offline {
                path: sched_path,
                last_updated_ms: state.last_updated_ms,
                error,
            });
        }

        let walk = match walk_network_folder(&sched_path, source_id, &self.config.exclusions) {
            Ok(w) => w,
            Err(e) => {
                let error = e.to_string();
                self.network_scheduler
                    .record_failure(&sched_path, now_ms, error.clone());
                self.names.set_source_stale(source_id, true);
                return Ok(NetworkScanOutcome::Offline {
                    path: sched_path,
                    last_updated_ms: state.last_updated_ms,
                    error,
                });
            }
        };

        let has_dir_io_failure = walk.records.is_empty()
            || walk.skipped.iter().any(|s| {
                matches!(
                    s.reason,
                    lode_core::SkipReason::IoError | lode_core::SkipReason::PermissionDenied
                ) && s.path == sched_path
            });
        if has_dir_io_failure {
            let error = walk
                .skipped
                .iter()
                .find(|s| s.path == sched_path)
                .and_then(|s| s.detail.clone())
                .unwrap_or_else(|| format!("incomplete network walk: {}", sched_path.display()));
            self.network_scheduler
                .record_failure(&sched_path, now_ms, error.clone());
            self.names.set_source_stale(source_id, true);
            return Ok(NetworkScanOutcome::Offline {
                path: sched_path,
                last_updated_ms: state.last_updated_ms,
                error,
            });
        }

        let skip_start = self.total_skipped;
        for entry in walk.skipped {
            self.record_skip(entry);
        }

        self.tombstone_missing_source_paths(source_id, &walk.records);
        let (content_indexed, paused) = self.index_walk_records(source_id, &walk.records, true);
        if !paused {
            self.names.set_source_stale(source_id, false);
            self.network_scheduler.record_success(&sched_path, now_ms);
        }

        Ok(NetworkScanOutcome::Updated {
            path: sched_path,
            total_records: walk.records.len(),
            content_indexed,
            files_skipped: self.total_skipped.saturating_sub(skip_start),
            last_updated_ms: if paused {
                state.last_updated_ms.unwrap_or(now_ms)
            } else {
                now_ms
            },
        })
    }

    /// Rescans all enabled network folders that are due at `now_ms`.
    pub fn rescan_due_network_folders(
        &mut self,
        probe: &dyn NetworkPathProbe,
        now_ms: i64,
    ) -> Result<Vec<NetworkScanOutcome>> {
        let due = self.network_scheduler.due_folders(now_ms);
        let mut outcomes = Vec::with_capacity(due.len());
        for path in due {
            outcomes.push(self.rescan_network_folder(&path, probe, now_ms)?);
        }
        Ok(outcomes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{EngineConfig, SearchOptions};
    use lode_core::SourceKind;
    use lode_fallback::MockNetworkProbe;

    #[test]
    fn network_folder_rescan_offline_staleness_and_non_stalling_search() {
        let share = tempfile::tempdir().unwrap();
        let idx_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            share.path().join("budget.txt"),
            "quarter_budget_alpha_2026\n",
        )
        .unwrap();

        let mut engine = Engine::open_or_create(EngineConfig {
            index_dir: Some(idx_dir.path().to_path_buf()),
            ..EngineConfig::default()
        })
        .unwrap();

        let cfg = NetworkFolderConfig::new(share.path().to_path_buf()).with_interval_secs(60);
        let sid = engine.add_network_folder(cfg, 1_000).unwrap();
        assert_eq!(sid, SourceId(0));

        let probe = MockNetworkProbe::new([share.path().to_path_buf()]);
        let outcomes = engine.rescan_due_network_folders(&probe, 1_000).unwrap();
        assert_eq!(outcomes.len(), 1);
        assert!(matches!(
            outcomes[0],
            NetworkScanOutcome::Updated {
                content_indexed: 1,
                last_updated_ms: 1_000,
                ..
            }
        ));

        // Search while online returns non-stale Network hit.
        let online_resp = engine
            .search("quarter_budget", SearchOptions::default())
            .unwrap();
        assert_eq!(online_resp.content_hits.len(), 1);
        assert_eq!(online_resp.content_hits[0].source_kind, SourceKind::Network);
        assert!(!online_resp.content_hits[0].is_stale);

        // Save and reopen should preserve network_folders state.
        engine.save().unwrap();
        let mut reopened = Engine::open_or_create(EngineConfig {
            index_dir: Some(idx_dir.path().to_path_buf()),
            ..EngineConfig::default()
        })
        .unwrap();
        assert_eq!(reopened.network_folders().len(), 1);
        assert_eq!(reopened.status(false).network_folders.len(), 1);

        // Now mark share unreachable AND delete file on disk to prove cached offline search works.
        probe.set_reachable(share.path(), false);
        std::fs::remove_file(share.path().join("budget.txt")).unwrap();

        let offline = reopened
            .rescan_network_folder(share.path(), &probe, 61_000)
            .unwrap();
        assert!(matches!(
            offline,
            NetworkScanOutcome::Offline {
                last_updated_ms: Some(1_000),
                ..
            }
        ));

        // Cached offline search still returns stale Network hit without touching share.
        let stale_resp = reopened.search("budget", SearchOptions::default()).unwrap();
        assert_eq!(stale_resp.content_hits.len(), 1);
        assert_eq!(stale_resp.name_hits.len(), 1);
        assert!(stale_resp.content_hits[0].is_stale);
        assert!(stale_resp.name_hits[0].is_stale);

        // Removing the network folder tombstones its docs.
        assert!(reopened.remove_network_folder(share.path()).unwrap());
        assert!(reopened.network_folders().is_empty());
        let after_remove = reopened
            .search("quarter_budget", SearchOptions::default())
            .unwrap();
        assert!(after_remove.name_hits.is_empty());
        assert!(after_remove.content_hits.is_empty());
    }

    #[test]
    fn unc_network_folder_reuses_source_id_case_insensitively_and_preserves_other_roots() {
        let local = tempfile::tempdir().unwrap();
        std::fs::write(local.path().join("local.txt"), "local_marker_xyz\n").unwrap();

        let mut engine = Engine::new();
        engine.index_folder(local.path()).unwrap();

        let unc1 = PathBuf::from(r"\\FileServer\Docs");
        let unc2 = PathBuf::from(r"\\fileserver\docs");
        let sid1 = engine
            .add_network_folder(NetworkFolderConfig::new(unc1.clone()), 100)
            .unwrap();
        let sid2 = engine
            .add_network_folder(NetworkFolderConfig::new(unc2.clone()), 200)
            .unwrap();
        assert_eq!(sid1, SourceId(1));
        assert_eq!(sid2, sid1);
        assert_eq!(engine.network_folders().len(), 1);

        // Removing the network folder leaves local folder intact.
        assert!(engine.remove_network_folder(&unc2).unwrap());
        assert!(engine.network_folders().is_empty());
        let resp = engine
            .search("local_marker_xyz", SearchOptions::default())
            .unwrap();
        assert_eq!(resp.content_hits.len(), 1);
    }

    #[test]
    fn search_skips_uncached_stale_network_doc_without_reading_disk() {
        let share = tempfile::tempdir().unwrap();
        let file = share.path().join("uncached.txt");
        std::fs::write(&file, "stale_uncached_token_777\n").unwrap();

        let mut engine = Engine::new();
        let sid = engine
            .add_network_folder(NetworkFolderConfig::new(share.path().to_path_buf()), 1_000)
            .unwrap();
        let probe = MockNetworkProbe::new([share.path().to_path_buf()]);
        engine
            .rescan_network_folder(share.path(), &probe, 1_000)
            .unwrap();

        // Simulate uncached doc (e.g., evicted or legacy) while network source is stale:
        // drop from text_cache directly, mark source offline, and verify search does NOT
        // read from disk even though the file still exists on disk!
        let doc_id = engine.names.doc_id_for_path(sid, &file).unwrap();
        engine.text_cache.remove(doc_id);
        probe.set_reachable(share.path(), false);
        engine
            .rescan_network_folder(share.path(), &probe, 61_000)
            .unwrap();

        let resp = engine
            .search("stale_uncached_token_777", SearchOptions::default())
            .unwrap();
        // Name hit exists and is stale, but content search skips disk read cleanly.
        assert_eq!(resp.name_hits.len(), 0); // filename is uncached.txt
        assert!(resp.content_hits.is_empty());
    }
}
