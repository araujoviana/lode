use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use lode_core::{ChangeEvent, ChangeStream, LodeError, Result, SourceId, SourceKind};
use notify::event::{ModifyKind, RenameMode};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};

use crate::exclusions::{ExcludeScope, ExclusionRules};
use crate::record_from_path;

/// Live filesystem watcher backed by `notify::RecommendedWatcher`.
pub struct NotifyWatcher {
    _watcher: Option<RecommendedWatcher>,
    rx: Receiver<notify::Result<Event>>,
    source_id: SourceId,
    source_kind: SourceKind,
    exclusions: ExclusionRules,
}

impl NotifyWatcher {
    /// Starts watching every path in `roots` recursively.
    pub fn new(
        roots: &[PathBuf],
        source_id: SourceId,
        source_kind: SourceKind,
        exclusions: ExclusionRules,
    ) -> Result<Self> {
        let (tx, rx) = mpsc::channel();
        let mut watcher = notify::recommended_watcher(tx)
            .map_err(|e| LodeError::Other(format!("failed to create filesystem watcher: {e}")))?;

        for root in roots {
            watcher.watch(root, RecursiveMode::Recursive).map_err(|e| {
                LodeError::Other(format!("failed to watch '{}': {e}", root.display()))
            })?;
        }

        Ok(Self {
            _watcher: Some(watcher),
            rx,
            source_id,
            source_kind,
            exclusions,
        })
    }

    #[cfg(test)]
    fn from_receiver(
        rx: Receiver<notify::Result<Event>>,
        source_id: SourceId,
        source_kind: SourceKind,
        exclusions: ExclusionRules,
    ) -> Self {
        Self {
            _watcher: None,
            rx,
            source_id,
            source_kind,
            exclusions,
        }
    }
}

impl ChangeStream for NotifyWatcher {
    fn next_batch(&mut self, out: &mut Vec<ChangeEvent>, timeout: Duration) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut raw = Vec::new();

        const MAX_BATCH_EVENTS: usize = 4096;

        let remaining = deadline.saturating_duration_since(Instant::now());
        match self.rx.recv_timeout(remaining) {
            Ok(Ok(event)) => raw.push(event),
            Ok(Err(err)) => {
                return Err(LodeError::Other(format!("watcher error: {err}")));
            }
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                return Ok(());
            }
        }

        while raw.len() < MAX_BATCH_EVENTS {
            match self.rx.try_recv() {
                Ok(Ok(event)) => raw.push(event),
                Ok(Err(err)) => {
                    return Err(LodeError::Other(format!("watcher error: {err}")));
                }
                Err(_) => break,
            }
        }

        // On Windows, ReadDirectoryChangesW emits RenameMode::From and RenameMode::To
        // as two consecutive events without RenameMode::Both or a tracker cookie.
        // Wait briefly so an immediately-following RenameMode::To lands in this batch.
        if raw.len() < MAX_BATCH_EVENTS
            && matches!(
                raw.last().map(|ev| ev.kind),
                Some(EventKind::Modify(ModifyKind::Name(RenameMode::From)))
            )
        {
            let pair_wait =
                Duration::from_millis(15).min(deadline.saturating_duration_since(Instant::now()));
            if !pair_wait.is_zero()
                && let Ok(Ok(event)) = self.rx.recv_timeout(pair_wait)
            {
                raw.push(event);
                while raw.len() < MAX_BATCH_EVENTS {
                    match self.rx.try_recv() {
                        Ok(Ok(ev)) => raw.push(ev),
                        Ok(Err(err)) => {
                            return Err(LodeError::Other(format!("watcher error: {err}")));
                        }
                        Err(_) => break,
                    }
                }
            }
        }

        translate_events(
            &raw,
            self.source_id,
            self.source_kind,
            &self.exclusions,
            out,
        );
        Ok(())
    }
}

fn is_excluded_all(exclusions: &ExclusionRules, path: &Path) -> bool {
    exclusions.match_path(path) == Some(ExcludeScope::All)
}

fn upsert_or_delete(path: PathBuf, source_id: SourceId, source_kind: SourceKind) -> ChangeEvent {
    match record_from_path(&path, source_id, source_kind) {
        Some(record) => ChangeEvent::Upsert(record),
        None => ChangeEvent::Delete { path },
    }
}

fn emit_rename(
    old_path: &Path,
    new_path: &Path,
    source_id: SourceId,
    source_kind: SourceKind,
    exclusions: &ExclusionRules,
    batch: &mut Vec<ChangeEvent>,
) {
    match (
        is_excluded_all(exclusions, old_path),
        is_excluded_all(exclusions, new_path),
    ) {
        (true, true) => {}
        (true, false) => {
            if let Some(rec) = record_from_path(new_path, source_id, source_kind) {
                coalesce_push(batch, ChangeEvent::Upsert(rec));
            }
        }
        (false, true) => {
            coalesce_push(
                batch,
                ChangeEvent::Delete {
                    path: old_path.to_path_buf(),
                },
            );
        }
        (false, false) => {
            let change = match record_from_path(new_path, source_id, source_kind) {
                Some(new_record) => ChangeEvent::Rename {
                    old_path: old_path.to_path_buf(),
                    new_record,
                },
                None => ChangeEvent::Delete {
                    path: old_path.to_path_buf(),
                },
            };
            coalesce_push(batch, change);
        }
    }
}

fn translate_events(
    events: &[Event],
    source_id: SourceId,
    source_kind: SourceKind,
    exclusions: &ExclusionRules,
    out: &mut Vec<ChangeEvent>,
) {
    // Inotify emits RenameMode::From, RenameMode::To, and RenameMode::Both sharing
    // a cookie tracker for the same rename operation. Suppress the redundant From/To
    // halves when the paired Both event is present in the same batch.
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

    let mut batch = Vec::new();
    let mut i = 0;
    while i < events.len() {
        let ev = &events[i];
        match ev.kind {
            EventKind::Create(_) | EventKind::Modify(ModifyKind::Data(_) | ModifyKind::Any) => {
                for path in &ev.paths {
                    if is_excluded_all(exclusions, path) {
                        continue;
                    }
                    coalesce_push(
                        &mut batch,
                        upsert_or_delete(path.clone(), source_id, source_kind),
                    );
                }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::Both)) => {
                if ev.paths.len() >= 2 {
                    emit_rename(
                        &ev.paths[0],
                        &ev.paths[1],
                        source_id,
                        source_kind,
                        exclusions,
                        &mut batch,
                    );
                } else if let Some(path) = ev.paths.first()
                    && !is_excluded_all(exclusions, path)
                {
                    coalesce_push(
                        &mut batch,
                        upsert_or_delete(path.clone(), source_id, source_kind),
                    );
                }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::From)) => {
                if ev.paths.len() == 1
                    && !ev
                        .tracker()
                        .is_some_and(|t| paired_from.contains(&(t, ev.paths[0].clone())))
                    && let Some(next) = events.get(i + 1)
                    && matches!(
                        next.kind,
                        EventKind::Modify(ModifyKind::Name(RenameMode::To))
                    )
                    && next.paths.len() == 1
                    && !next
                        .tracker()
                        .is_some_and(|t| paired_to.contains(&(t, next.paths[0].clone())))
                    && ev.tracker() == next.tracker()
                {
                    emit_rename(
                        &ev.paths[0],
                        &next.paths[0],
                        source_id,
                        source_kind,
                        exclusions,
                        &mut batch,
                    );
                    i += 2;
                    continue;
                }
                for path in &ev.paths {
                    if is_excluded_all(exclusions, path) {
                        continue;
                    }
                    if let Some(tracker) = ev.tracker()
                        && paired_from.contains(&(tracker, path.clone()))
                    {
                        continue;
                    }
                    coalesce_push(&mut batch, ChangeEvent::Delete { path: path.clone() });
                }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
                for path in &ev.paths {
                    if is_excluded_all(exclusions, path) {
                        continue;
                    }
                    if let Some(tracker) = ev.tracker()
                        && paired_to.contains(&(tracker, path.clone()))
                    {
                        continue;
                    }
                    coalesce_push(
                        &mut batch,
                        upsert_or_delete(path.clone(), source_id, source_kind),
                    );
                }
            }
            EventKind::Modify(ModifyKind::Name(RenameMode::Any)) => {
                for path in &ev.paths {
                    if is_excluded_all(exclusions, path) {
                        continue;
                    }
                    coalesce_push(
                        &mut batch,
                        upsert_or_delete(path.clone(), source_id, source_kind),
                    );
                }
            }
            EventKind::Remove(_) => {
                for path in &ev.paths {
                    if is_excluded_all(exclusions, path) {
                        continue;
                    }
                    coalesce_push(&mut batch, ChangeEvent::Delete { path: path.clone() });
                }
            }
            EventKind::Access(_)
            | EventKind::Other
            | EventKind::Any
            | EventKind::Modify(
                ModifyKind::Name(RenameMode::Other) | ModifyKind::Metadata(_) | ModifyKind::Other,
            ) => {}
        }
        i += 1;
    }

    out.extend(batch);
}

fn coalesce_push(batch: &mut Vec<ChangeEvent>, event: ChangeEvent) {
    match &event {
        ChangeEvent::Upsert(rec) => {
            batch.retain(|existing| match existing {
                ChangeEvent::Upsert(r) => r.path != rec.path,
                ChangeEvent::Delete { path } => *path != rec.path,
                _ => true,
            });
            batch.push(event);
        }
        ChangeEvent::Delete { path } => {
            let mut promoted_deletes = Vec::new();
            batch.retain(|existing| match existing {
                ChangeEvent::Upsert(r) => r.path != *path,
                ChangeEvent::Delete { path: p } => p != path,
                ChangeEvent::Rename {
                    old_path,
                    new_record,
                } if new_record.path == *path => {
                    promoted_deletes.push(old_path.clone());
                    false
                }
                _ => true,
            });
            for old_path in promoted_deletes {
                if old_path != *path {
                    batch.retain(|existing| {
                        !matches!(existing, ChangeEvent::Delete { path: p } if *p == old_path)
                    });
                    batch.push(ChangeEvent::Delete { path: old_path });
                }
            }
            batch.push(event);
        }
        ChangeEvent::Rename {
            old_path,
            new_record,
        } => {
            batch.retain(|existing| match existing {
                ChangeEvent::Upsert(r) => r.path != *old_path && r.path != new_record.path,
                ChangeEvent::Delete { path } => path != old_path,
                _ => true,
            });
            batch.push(event);
        }
        ChangeEvent::SecurityChanged { path } => {
            batch.retain(|existing| {
                !matches!(existing, ChangeEvent::SecurityChanged { path: p } if p == path)
            });
            batch.push(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exclusions::ExcludeScope;
    use notify::event::{CreateKind, DataChange, RemoveKind};
    use std::fs;
    use tempfile::tempdir;

    fn wait_for_event<F>(
        watcher: &mut NotifyWatcher,
        timeout: Duration,
        mut pred: F,
    ) -> Option<ChangeEvent>
    where
        F: FnMut(&ChangeEvent) -> bool,
    {
        let deadline = Instant::now() + timeout;
        let mut batch = Vec::new();
        while Instant::now() < deadline {
            batch.clear();
            let remaining = deadline.saturating_duration_since(Instant::now());
            watcher
                .next_batch(&mut batch, remaining.min(Duration::from_millis(200)))
                .unwrap();
            if let Some(ev) = batch.iter().find(|e| pred(e)) {
                return Some(ev.clone());
            }
        }
        None
    }

    fn event_mentions_path(ev: &ChangeEvent, target: &Path) -> bool {
        match ev {
            ChangeEvent::Upsert(rec) => rec.path == target,
            ChangeEvent::Rename {
                old_path,
                new_record,
            } => old_path == target || new_record.path == target,
            ChangeEvent::Delete { path } | ChangeEvent::SecurityChanged { path } => path == target,
        }
    }

    #[test]
    fn watches_create_modify_rename_delete_and_skips_excluded() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        let excluded_dir = root.join("ignored");
        fs::create_dir(&excluded_dir).unwrap();

        let mut exclusions = ExclusionRules::empty();
        exclusions.add_rule("ignored", ExcludeScope::All).unwrap();

        let mut watcher = NotifyWatcher::new(
            &[root.to_path_buf()],
            SourceId(1),
            SourceKind::Folder,
            exclusions,
        )
        .unwrap();

        // Excluded file should not produce events.
        let ignored_file = excluded_dir.join("skip.txt");
        fs::write(&ignored_file, "hidden").unwrap();

        // 1. Create
        let file_a = root.join("alpha.txt");
        fs::write(&file_a, "hello").unwrap();
        let created = wait_for_event(
            &mut watcher,
            Duration::from_secs(3),
            |ev| matches!(ev, ChangeEvent::Upsert(rec) if rec.path == file_a),
        );
        assert!(
            created.is_some(),
            "expected Upsert for created file {file_a:?}"
        );

        // 2. Modify
        fs::write(&file_a, "hello updated world").unwrap();
        let modified = wait_for_event(
            &mut watcher,
            Duration::from_secs(3),
            |ev| matches!(ev, ChangeEvent::Upsert(rec) if rec.path == file_a && rec.size == 19),
        );
        assert!(
            modified.is_some(),
            "expected Upsert with updated size for {file_a:?}"
        );

        // 3. Rename
        let file_b = root.join("beta.txt");
        fs::rename(&file_a, &file_b).unwrap();
        let renamed = wait_for_event(&mut watcher, Duration::from_secs(3), |ev| {
            matches!(
                ev,
                ChangeEvent::Rename { old_path, new_record }
                    if old_path == &file_a && new_record.path == file_b
            )
        });
        assert!(
            renamed.is_some(),
            "expected Rename from {file_a:?} to {file_b:?}"
        );

        // 4. Delete
        fs::remove_file(&file_b).unwrap();
        let deleted = wait_for_event(
            &mut watcher,
            Duration::from_secs(3),
            |ev| matches!(ev, ChangeEvent::Delete { path } if path == &file_b),
        );
        assert!(deleted.is_some(), "expected Delete for {file_b:?}");

        // Drain briefly and assert excluded path never leaked.
        let leaked = wait_for_event(&mut watcher, Duration::from_millis(150), |ev| {
            event_mentions_path(ev, &ignored_file)
        });
        assert!(
            leaked.is_none(),
            "unexpected event for excluded path: {leaked:?}"
        );
    }

    #[test]
    fn burst_events_are_deduplicated_and_vanished_files_emit_delete() {
        let dir = tempdir().unwrap();
        let existing = dir.path().join("doc.txt");
        fs::write(&existing, "final").unwrap();
        let vanished = dir.path().join("gone.txt");

        let raw = vec![
            Event::new(EventKind::Create(CreateKind::File)).add_path(existing.clone()),
            Event::new(EventKind::Modify(ModifyKind::Data(DataChange::Content)))
                .add_path(existing.clone()),
            Event::new(EventKind::Create(CreateKind::File)).add_path(vanished.clone()),
            Event::new(EventKind::Remove(RemoveKind::File)).add_path(existing.clone()),
            Event::new(EventKind::Create(CreateKind::File)).add_path(existing.clone()),
        ];

        let mut out = Vec::new();
        translate_events(
            &raw,
            SourceId(0),
            SourceKind::Folder,
            &ExclusionRules::empty(),
            &mut out,
        );

        assert_eq!(out.len(), 2);
        assert!(matches!(&out[0], ChangeEvent::Delete { path } if path == &vanished));
        assert!(matches!(&out[1], ChangeEvent::Upsert(rec) if rec.path == existing));
    }

    #[test]
    fn rename_triple_from_inotify_coalesces_to_single_rename() {
        let dir = tempdir().unwrap();
        let old_p = dir.path().join("old.txt");
        let new_p = dir.path().join("new.txt");
        fs::write(&new_p, "data").unwrap();

        let raw = vec![
            Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::From)))
                .add_path(old_p.clone())
                .set_tracker(7),
            Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::To)))
                .add_path(new_p.clone())
                .set_tracker(7),
            Event::new(EventKind::Modify(ModifyKind::Name(RenameMode::Both)))
                .add_path(old_p.clone())
                .add_path(new_p.clone())
                .set_tracker(7),
        ];

        let mut out = Vec::new();
        translate_events(
            &raw,
            SourceId(0),
            SourceKind::Folder,
            &ExclusionRules::empty(),
            &mut out,
        );

        assert_eq!(out.len(), 1);
        assert!(matches!(
            &out[0],
            ChangeEvent::Rename { old_path, new_record }
                if old_path == &old_p && new_record.path == new_p
        ));
    }

    #[test]
    fn rename_from_to_without_both_coalesces_to_single_rename() {
        let dir = tempdir().unwrap();
        let old_p = dir.path().join("alpha.txt");
        let new_p = dir.path().join("beta.txt");
        fs::write(&new_p, "data").unwrap();

        let (tx, rx) = mpsc::channel();
        tx.send(Ok(Event::new(EventKind::Modify(ModifyKind::Name(
            RenameMode::From,
        )))
        .add_path(old_p.clone())))
            .unwrap();
        tx.send(Ok(Event::new(EventKind::Modify(ModifyKind::Name(
            RenameMode::To,
        )))
        .add_path(new_p.clone())))
            .unwrap();

        let mut watcher = NotifyWatcher::from_receiver(
            rx,
            SourceId(0),
            SourceKind::Folder,
            ExclusionRules::empty(),
        );
        let mut out = Vec::new();
        watcher
            .next_batch(&mut out, Duration::from_millis(50))
            .unwrap();

        assert_eq!(out.len(), 1);
        assert!(matches!(
            &out[0],
            ChangeEvent::Rename { old_path, new_record }
                if old_path == &old_p && new_record.path == new_p
        ));
    }

    #[test]
    fn disconnected_channel_returns_ok_without_panicking() {
        let (tx, rx) = mpsc::channel();
        drop(tx);
        let mut watcher = NotifyWatcher::from_receiver(
            rx,
            SourceId(0),
            SourceKind::Folder,
            ExclusionRules::empty(),
        );
        let mut out = Vec::new();
        let res = watcher.next_batch(&mut out, Duration::from_millis(50));
        assert!(res.is_ok());
        assert!(out.is_empty());
    }
}
