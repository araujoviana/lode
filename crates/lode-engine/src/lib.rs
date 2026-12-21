//! Search and indexing coordinator for Lode.

pub mod mode;
pub mod network;
pub mod ntfs;
pub mod sandbox;
pub mod wsl;

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use lode_content_index::{
    CandidateSet, ContentIndex, ContentMatcher, ContentTerm, DEFAULT_MAX_CACHE_FILE_BYTES,
    DEFAULT_MAX_DECOMPRESSED_DOC_BYTES, TextCache,
};
use lode_core::{
    AclChecker, AllowAllAclChecker, AlwaysAcPowerMonitor, CatchUpResult, ChangeEvent, Checkpoint,
    ContentHit, DocId, ExtractedDocument, LodeError, ParserLimits, ParserSandbox, PowerMonitor,
    PowerStatus, Result, SearchResponse, SkipReason, SkippedEntry, SourceId, SourceKind,
    VolumeRecord, VolumeSource, atomic_write_file, ensure_private_dir,
};
use lode_extractors::{ExtractorRegistry, is_structured_doc_ext};
use lode_fallback::{
    DEFAULT_MAX_TEXT_BYTES, ExcludeScope, ExclusionRules, read_bytes_bounded,
    walk_folder_with_exclusions,
};
use lode_name_index::{NameIndex, NameQuery, NameTerm};
use lode_query::{QueryOptions, QueryTerm, build_query_plan, parse_query};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

pub use lode_fallback::{
    FsNetworkProbe, MockNetworkProbe, NetworkFolderConfig, NetworkFolderState, NetworkPathProbe,
    NetworkRescanScheduler, is_unc_path,
};
pub use mode::{
    ModeCapabilities, OperatingMode, PORTABLE_MARKER_FILE, detect_operating_mode,
    validate_portable_path,
};
pub use network::NetworkScanOutcome;
#[cfg(windows)]
pub use ntfs::connect_ntfs_pipe;
pub use ntfs::{CatchUpOutcome, StreamNtfsSource, VolumeIndexSummary};
pub use sandbox::{InProcessParserSandbox, SubprocessParserSandbox};
#[cfg(windows)]
pub use wsl::PassiveWslProbe;
pub use wsl::{
    MockWslProbe, WslBridgeConfig, WslBridgeServer, WslDistroProbe, WslSessionSummary,
    WslTcpListener, wsl_display_path, wsl_root_path,
};

const COMMIT_MANIFEST_FILE: &str = "lode_commit.json";
const COMMIT_MANIFEST_VERSION: u32 = 1;
const LEGACY_NAME_SNAPSHOT_FILE: &str = "name.idx";
const LEGACY_ROOTS_FILE: &str = "roots.json";
const CONTENT_DIR: &str = "content";
const TEXT_CACHE_FILE: &str = "cache.lz4";
const MAX_SKIP_LEDGER_ENTRIES: usize = 10_000;
const MAX_COMMIT_BYTES: u64 = 16 * 1024 * 1024;

fn is_strict_seg_dir(name: &str) -> bool {
    name.strip_prefix("seg_")
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|g| format!("seg_{g}") == name)
}

fn is_strict_tomb_file(name: &str) -> bool {
    name.strip_prefix("tombstones_")
        .and_then(|s| s.strip_suffix(".roar"))
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|g| format!("tombstones_{g}.roar") == name)
}

fn is_strict_name_snapshot(name: &str) -> bool {
    name.strip_prefix("name_")
        .and_then(|s| s.strip_suffix(".idx"))
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|g| format!("name_{g}.idx") == name)
}

fn is_strict_cache_file(name: &str) -> bool {
    name.strip_prefix("cache_")
        .and_then(|s| s.strip_suffix(".lz4"))
        .and_then(|s| s.parse::<u64>().ok())
        .is_some_and(|g| format!("cache_{g}.lz4") == name)
}

fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .ok()
        .is_some_and(|m| !m.file_type().is_symlink() && m.file_type().is_file())
}

fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(LodeError::IndexCorrupt(format!(
            "expected regular file: {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(LodeError::IndexCorrupt(format!(
            "file too large ({} > {max_bytes}): {}",
            meta.len(),
            path.display()
        )));
    }
    let f = fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(LodeError::IndexCorrupt(format!(
            "file exceeded {max_bytes} bytes while reading: {}",
            path.display()
        )));
    }
    Ok(buf)
}

/// Configuration for [`Engine`].
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub index_dir: Option<PathBuf>,
    pub exclusions: ExclusionRules,
    pub max_text_bytes: u64,
    pub battery_pause_percent: u8,
    pub mode: OperatingMode,
    pub portable_root: Option<PathBuf>,
    pub limitations: Vec<String>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            index_dir: None,
            exclusions: ExclusionRules::default_desktop(),
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            battery_pause_percent: 30,
            mode: OperatingMode::Full,
            portable_root: None,
            limitations: Vec::new(),
        }
    }
}

/// Options controlling a search call.
#[derive(Debug, Clone, Copy)]
pub struct SearchOptions {
    pub case_sensitive: bool,
    pub whole_word: bool,
    pub regex: bool,
    pub limit: usize,
    pub max_matches_per_file: usize,
}

impl Default for SearchOptions {
    fn default() -> Self {
        Self {
            case_sensitive: false,
            whole_word: false,
            regex: false,
            limit: 100,
            max_matches_per_file: 3,
        }
    }
}

/// Summary returned after indexing a folder root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IndexSummary {
    pub root: PathBuf,
    pub total_records: usize,
    pub files_indexed_content: usize,
    pub files_skipped: usize,
    pub paused: bool,
    pub elapsed_ms: u64,
}

/// Summary returned after applying live filesystem change events.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ApplySummary {
    pub upserted: usize,
    pub renamed: usize,
    pub deleted: usize,
    pub content_indexed: usize,
    pub content_paused: bool,
}

/// Snapshot of index diagnostics for `lode status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EngineStatus {
    pub roots: Vec<PathBuf>,
    pub name_records: usize,
    pub content_docs: usize,
    pub unique_content_trigrams: usize,
    pub unique_name_trigrams: usize,
    pub content_segments: usize,
    pub skipped_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<SkippedEntry>>,
    pub mode: OperatingMode,
    pub limitations: Vec<String>,
    pub network_folders: Vec<NetworkFolderState>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PersistedScope {
    All,
    ContentOnly,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PersistedRule {
    pattern: String,
    scope: PersistedScope,
}

/// Single top-level atomic commit manifest uniting versioned name snapshot,
/// content directory reference, indexed roots, and user exclusion rules.
#[derive(Debug, Serialize, Deserialize)]
struct CommitManifest {
    version: u32,
    commit_gen: u64,
    name_snapshot: String,
    #[serde(default)]
    cache_file: Option<String>,
    roots: Vec<PathBuf>,
    #[serde(default)]
    exclusions: Vec<PersistedRule>,
    #[serde(default)]
    network_folders: Vec<NetworkFolderState>,
}

#[derive(Debug, Serialize, Deserialize)]
struct LegacyRootsMeta {
    version: u32,
    roots: Vec<PathBuf>,
}

struct YieldGuard(Arc<AtomicBool>);

impl YieldGuard {
    fn enter(flag: &Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::Release);
        Self(Arc::clone(flag))
    }
}

impl Drop for YieldGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

fn scope_to_wire(scope: ExcludeScope) -> PersistedScope {
    match scope {
        ExcludeScope::All => PersistedScope::All,
        ExcludeScope::ContentOnly => PersistedScope::ContentOnly,
    }
}

fn acl_allows(acl: &dyn AclChecker, path: &Path, is_dir: bool) -> bool {
    let path_str = path.to_string_lossy();
    let allowed = if is_dir {
        acl.can_list_dir(&path_str)
    } else {
        acl.can_read_file(&path_str)
    };
    matches!(allowed, Ok(true))
}

fn volume_key(label: &str) -> String {
    let trimmed = label.trim_end_matches(['\\', '/']);
    let bytes = trimmed.as_bytes();
    match bytes {
        [letter] | [letter, b':'] if letter.is_ascii_alphabetic() => {
            (letter.to_ascii_uppercase() as char).to_string()
        }
        _ => label.to_string(),
    }
}

fn wire_to_scope(scope: PersistedScope) -> ExcludeScope {
    match scope {
        PersistedScope::All => ExcludeScope::All,
        PersistedScope::ContentOnly => ExcludeScope::ContentOnly,
    }
}

/// Coordinates name and content indexes, persistence, exclusions, extraction, and throttling.
pub struct Engine {
    names: NameIndex,
    contents: ContentIndex,
    text_cache: TextCache,
    extractors: Arc<ExtractorRegistry>,
    sandbox: Arc<dyn ParserSandbox>,
    parser_limits: ParserLimits,
    roots: Vec<PathBuf>,
    checkpoints: Vec<Checkpoint>,
    network_scheduler: NetworkRescanScheduler,
    skip_ledger: Vec<SkippedEntry>,
    total_skipped: usize,
    commit_gen: u64,
    deferred_cleanup: Vec<PathBuf>,
    config: EngineConfig,
    power: Arc<dyn PowerMonitor>,
    yield_flag: Arc<AtomicBool>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.deferred_cleanup.retain(|p| {
            let Ok(meta) = fs::symlink_metadata(p) else {
                return false;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return false;
            }
            fs::remove_file(p).is_err()
        });
    }
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        Self::with_config(EngineConfig::default())
    }

    pub fn with_config(config: EngineConfig) -> Self {
        let extractors = Arc::new(ExtractorRegistry::with_defaults());
        let sandbox: Arc<dyn ParserSandbox> =
            Arc::new(InProcessParserSandbox::new(Arc::clone(&extractors)));
        Self {
            names: NameIndex::new(),
            contents: ContentIndex::new(),
            text_cache: TextCache::new(),
            extractors,
            sandbox,
            parser_limits: ParserLimits::default(),
            roots: Vec::new(),
            checkpoints: Vec::new(),
            network_scheduler: NetworkRescanScheduler::new(),
            skip_ledger: Vec::new(),
            total_skipped: 0,
            commit_gen: 0,
            deferred_cleanup: Vec::new(),
            config,
            power: Arc::new(AlwaysAcPowerMonitor),
            yield_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Loads an existing persisted index from `config.index_dir` if present
    /// (preferring atomic `lode_commit.json`, falling back to legacy `name.idx`),
    /// otherwise creates a fresh empty engine configured to save there.
    pub fn open_or_create(mut config: EngineConfig) -> Result<Self> {
        if config.mode == OperatingMode::Portable && config.portable_root.is_none() {
            return Err(LodeError::Other(
                "portable mode requires portable_root to be configured".into(),
            ));
        }
        if let Some(ref portable_root) = config.portable_root {
            let _ = validate_portable_path(portable_root, portable_root)?;
            if let Some(ref dir) = config.index_dir {
                let confined = validate_portable_path(portable_root, dir)?;
                config.index_dir = Some(confined);
            }
        }
        let Some(ref dir) = config.index_dir else {
            return Ok(Self::with_config(config));
        };
        let commit_path = dir.join(COMMIT_MANIFEST_FILE);
        if fs::symlink_metadata(&commit_path).is_ok() {
            let bytes = read_regular_bounded(&commit_path, MAX_COMMIT_BYTES)?;
            let commit: CommitManifest = serde_json::from_slice(&bytes).map_err(|e| {
                LodeError::IndexCorrupt(format!("corrupt {COMMIT_MANIFEST_FILE}: {e}"))
            })?;
            if commit.version != COMMIT_MANIFEST_VERSION {
                return Err(LodeError::IndexCorrupt(format!(
                    "unsupported {COMMIT_MANIFEST_FILE} version {}",
                    commit.version
                )));
            }
            if !is_strict_name_snapshot(&commit.name_snapshot)
                && commit.name_snapshot != LEGACY_NAME_SNAPSHOT_FILE
            {
                return Err(LodeError::IndexCorrupt(format!(
                    "invalid name snapshot filename in {COMMIT_MANIFEST_FILE}: {}",
                    commit.name_snapshot
                )));
            }
            let (names, checkpoints) = NameIndex::load_snapshot(&dir.join(&commit.name_snapshot))?;
            let content_dir = dir.join(CONTENT_DIR);
            let (contents, text_cache) = match fs::symlink_metadata(&content_dir) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                        return Err(LodeError::IndexCorrupt(
                            "content directory must be a regular directory".into(),
                        ));
                    }
                    let c = if is_regular_file(&content_dir.join("manifest.json")) {
                        ContentIndex::open(&content_dir)?
                    } else {
                        ContentIndex::new()
                    };
                    let tc = match commit.cache_file.as_deref() {
                        Some(name) => {
                            if !is_strict_cache_file(name) && name != TEXT_CACHE_FILE {
                                return Err(LodeError::IndexCorrupt(format!(
                                    "invalid cache filename in {COMMIT_MANIFEST_FILE}: {name}"
                                )));
                            }
                            TextCache::load(&content_dir.join(name), DEFAULT_MAX_CACHE_FILE_BYTES)?
                        }
                        None => {
                            let legacy = content_dir.join(TEXT_CACHE_FILE);
                            if is_regular_file(&legacy) {
                                TextCache::load(&legacy, DEFAULT_MAX_CACHE_FILE_BYTES)?
                            } else {
                                TextCache::new()
                            }
                        }
                    };
                    (c, tc)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if commit.cache_file.is_some() {
                        return Err(LodeError::IndexCorrupt(
                            "commit manifest references cache file but content directory is missing"
                                .into(),
                        ));
                    }
                    (ContentIndex::new(), TextCache::new())
                }
                Err(e) => return Err(LodeError::Io(e)),
            };
            // Restore persisted exclusions only if caller didn't override with custom rules beyond defaults
            // or merge persisted rules cleanly.
            let mut restored_rules = ExclusionRules::empty();
            for r in &commit.exclusions {
                restored_rules.add_rule(&r.pattern, wire_to_scope(r.scope.clone()))?;
            }
            for r in config.exclusions.rules() {
                let already = restored_rules
                    .rules()
                    .iter()
                    .any(|pr| pr.pattern == r.pattern && pr.scope == r.scope);
                if !already {
                    restored_rules.add_rule(&r.pattern, r.scope)?;
                }
            }
            config.exclusions = restored_rules;
            let next_commit_gen = commit
                .commit_gen
                .checked_add(1)
                .ok_or_else(|| LodeError::IndexCorrupt("commit_gen exhausted".into()))?;
            let network_scheduler = NetworkRescanScheduler::from_states(commit.network_folders);

            let extractors = Arc::new(ExtractorRegistry::with_defaults());
            let sandbox: Arc<dyn ParserSandbox> =
                Arc::new(InProcessParserSandbox::new(Arc::clone(&extractors)));
            return Ok(Self {
                names,
                contents,
                text_cache,
                extractors,
                sandbox,
                parser_limits: ParserLimits::default(),
                roots: commit.roots,
                checkpoints,
                network_scheduler,
                skip_ledger: Vec::new(),
                total_skipped: 0,
                commit_gen: next_commit_gen,
                deferred_cleanup: Vec::new(),
                config,
                power: Arc::new(AlwaysAcPowerMonitor),
                yield_flag: Arc::new(AtomicBool::new(false)),
            });
        }

        // Legacy M2 layout fallback (`name.idx` + optional `roots.json`).
        let name_path = dir.join(LEGACY_NAME_SNAPSHOT_FILE);
        if !name_path.exists() {
            return Ok(Self::with_config(config));
        }

        let (names, checkpoints) = NameIndex::load_snapshot(&name_path)?;
        let content_dir = dir.join(CONTENT_DIR);
        let (contents, text_cache) = match fs::symlink_metadata(&content_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(LodeError::IndexCorrupt(
                        "content directory must be a regular directory".into(),
                    ));
                }
                let c = if is_regular_file(&content_dir.join("manifest.json")) {
                    ContentIndex::open(&content_dir)?
                } else {
                    ContentIndex::new()
                };
                let cache_path = content_dir.join(TEXT_CACHE_FILE);
                let tc = if is_regular_file(&cache_path) {
                    TextCache::load(&cache_path, DEFAULT_MAX_CACHE_FILE_BYTES)?
                } else {
                    TextCache::new()
                };
                (c, tc)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                (ContentIndex::new(), TextCache::new())
            }
            Err(e) => return Err(LodeError::Io(e)),
        };
        let roots_path = dir.join(LEGACY_ROOTS_FILE);
        let roots = if roots_path.exists() {
            let bytes = read_regular_bounded(&roots_path, MAX_COMMIT_BYTES)?;
            let meta: LegacyRootsMeta = serde_json::from_slice(&bytes)
                .map_err(|e| LodeError::IndexCorrupt(format!("roots.json: {e}")))?;
            if meta.version != 1 {
                return Err(LodeError::IndexCorrupt(format!(
                    "unsupported roots.json version {}",
                    meta.version
                )));
            }
            meta.roots
        } else {
            Vec::new()
        };
        let extractors = Arc::new(ExtractorRegistry::with_defaults());
        let sandbox: Arc<dyn ParserSandbox> =
            Arc::new(InProcessParserSandbox::new(Arc::clone(&extractors)));

        Ok(Self {
            names,
            contents,
            text_cache,
            extractors,
            sandbox,
            parser_limits: ParserLimits::default(),
            roots,
            checkpoints,
            network_scheduler: NetworkRescanScheduler::new(),
            skip_ledger: Vec::new(),
            total_skipped: 0,
            commit_gen: 0,
            deferred_cleanup: Vec::new(),
            config,
            power: Arc::new(AlwaysAcPowerMonitor),
            yield_flag: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn with_max_text_bytes(mut self, max_bytes: u64) -> Self {
        self.config.max_text_bytes = max_bytes;
        self
    }

    pub fn with_power_monitor(mut self, power: Arc<dyn PowerMonitor>) -> Self {
        self.power = power;
        self
    }

    pub fn with_exclusions(mut self, exclusions: ExclusionRules) -> Self {
        self.config.exclusions = exclusions;
        self
    }

    pub fn with_sandbox(mut self, sandbox: Arc<dyn ParserSandbox>) -> Self {
        self.sandbox = sandbox;
        self
    }

    pub fn with_worker_binary(mut self, worker_path: PathBuf) -> Self {
        self.sandbox = Arc::new(SubprocessParserSandbox::new(worker_path));
        self
    }

    pub fn with_parser_limits(mut self, limits: ParserLimits) -> Self {
        self.parser_limits = limits;
        self
    }

    pub fn yield_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.yield_flag)
    }

    pub fn should_pause_background(&self) -> bool {
        if self.yield_flag.load(Ordering::Acquire) {
            return true;
        }
        match self.power.status() {
            PowerStatus::Ac => false,
            PowerStatus::Saver => true,
            PowerStatus::Battery { percent } => percent < self.config.battery_pause_percent,
        }
    }

    fn record_skip(&mut self, entry: SkippedEntry) {
        self.total_skipped = self.total_skipped.saturating_add(1);
        if self.skip_ledger.len() < MAX_SKIP_LEDGER_ENTRIES {
            self.skip_ledger.push(entry);
        }
    }

    fn extract_file_document(
        &self,
        path: &Path,
        ext: &str,
    ) -> std::result::Result<ExtractedDocument, (SkipReason, Option<String>)> {
        if is_structured_doc_ext(ext) {
            let limits = &self.parser_limits;
            let bytes = read_bytes_bounded(path, limits.max_input_bytes)?;
            self.sandbox
                .extract(ext, &bytes, limits)
                .map_err(|reason| (reason, None))
        } else {
            let bytes = read_bytes_bounded(path, self.config.max_text_bytes)?;
            let limits = ParserLimits {
                max_input_bytes: self.config.max_text_bytes,
                ..self.parser_limits.clone()
            };
            self.extractors
                .extract(ext, &bytes, &limits)
                .map_err(|reason| (reason, None))
        }
    }

    fn ext_of(path: &Path) -> String {
        path.extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default()
    }

    fn find_existing_root(&self, root: &Path) -> Option<SourceId> {
        self.roots
            .iter()
            .position(|r| r == root)
            .and_then(|idx| u16::try_from(idx).ok())
            .map(SourceId)
    }

    fn find_volume_root(&self, volume_label: &Path) -> Option<SourceId> {
        let key = volume_key(&volume_label.to_string_lossy());
        self.roots
            .iter()
            .position(|r| volume_key(&r.to_string_lossy()) == key)
            .and_then(|idx| u16::try_from(idx).ok())
            .map(SourceId)
    }

    pub(crate) fn tombstone_missing_source_paths(
        &mut self,
        source_id: SourceId,
        records: &[VolumeRecord],
    ) {
        let mut seen_paths: HashSet<PathBuf> = HashSet::with_capacity(records.len());
        for rec in records {
            seen_paths.insert(rec.path.clone());
        }
        for (old_id, old_path) in self.names.source_doc_ids(source_id) {
            if !seen_paths.contains(&old_path) {
                let removed = self.names.remove_path(source_id, &old_path);
                self.contents.remove_doc(old_id);
                self.text_cache.remove(old_id);
                self.contents.remove_docs(&removed);
                for &rid in &removed {
                    self.text_cache.remove(rid);
                }
            }
        }
    }

    pub(crate) fn index_walk_records(
        &mut self,
        source_id: SourceId,
        records: &[VolumeRecord],
        cache_all_docs: bool,
    ) -> (usize, bool) {
        let mut content_docs = 0usize;
        let mut paused = false;
        for rec in records {
            if rec.is_dir || rec.is_reparse {
                self.names.upsert_record(rec);
                continue;
            }
            let excluded = matches!(
                self.config.exclusions.match_path(&rec.path),
                Some(ExcludeScope::ContentOnly | ExcludeScope::All)
            );
            if excluded {
                let (old_id, _doc_id) = self.names.upsert_record(rec);
                if let Some(prev) = old_id {
                    self.contents.remove_doc(prev);
                    self.text_cache.remove(prev);
                }
                self.record_skip(SkippedEntry {
                    path: rec.path.clone(),
                    reason: SkipReason::ExcludedByRule,
                    detail: Some("content excluded by rule".into()),
                });
                continue;
            }
            // If background content extraction is paused, preserve any existing
            // unchanged DocId + indexed content instead of wiping it.
            if self.should_pause_background() {
                paused = true;
                if self.names.doc_id_for_path(source_id, &rec.path).is_none() {
                    self.names.insert_record(rec);
                }
                continue;
            }
            let (old_id, doc_id) = self.names.upsert_record(rec);
            if let Some(prev) = old_id {
                self.contents.remove_doc(prev);
                self.text_cache.remove(prev);
            }
            let ext = Self::ext_of(&rec.path);
            let doc = match self.extract_file_document(&rec.path, &ext) {
                Ok(d) => d,
                Err((reason, detail)) => {
                    self.record_skip(SkippedEntry {
                        path: rec.path.clone(),
                        reason,
                        detail,
                    });
                    continue;
                }
            };
            self.contents.index_text(doc_id, &doc.text);
            if cache_all_docs || is_structured_doc_ext(&ext) || !doc.spans.is_empty() {
                self.text_cache.insert_document(doc_id, &doc);
            }
            content_docs += 1;
        }
        (content_docs, paused)
    }

    pub fn index_folder(&mut self, root: &Path) -> Result<IndexSummary> {
        let t0 = Instant::now();
        let (source_id, is_reindex) = match self.find_existing_root(root) {
            Some(id) => (id, true),
            None => {
                let id =
                    SourceId(u16::try_from(self.roots.len()).map_err(|_| {
                        LodeError::Other("too many indexed roots (max 65535)".into())
                    })?);
                (id, false)
            }
        };
        let walk = walk_folder_with_exclusions(
            root,
            source_id,
            SourceKind::Folder,
            &self.config.exclusions,
        )?;
        // Only register root after walk succeeds so failed scans never pollute commit manifest.
        if !is_reindex {
            self.roots.push(root.to_path_buf());
        }
        let skip_start = self.total_skipped;
        for entry in walk.skipped {
            self.record_skip(entry);
        }

        // If re-indexing an existing root, tombstone previously indexed records
        // that disappeared so DocIds never stay stale.
        if is_reindex {
            self.tombstone_missing_source_paths(source_id, &walk.records);
        }

        let (content_docs, paused) = self.index_walk_records(source_id, &walk.records, false);

        Ok(IndexSummary {
            root: root.to_path_buf(),
            total_records: walk.records.len(),
            files_indexed_content: content_docs,
            files_skipped: self.total_skipped.saturating_sub(skip_start),
            paused,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }

    fn upsert_checkpoint(&mut self, cp: Checkpoint) {
        if let Some(existing) = self
            .checkpoints
            .iter_mut()
            .find(|c| c.volume_id == cp.volume_id)
        {
            *existing = cp;
        } else {
            self.checkpoints.push(cp);
        }
    }

    pub fn checkpoints(&self) -> &[Checkpoint] {
        &self.checkpoints
    }

    fn find_checkpoint(&self, volume_label: &Path) -> Option<Checkpoint> {
        let target_key = volume_key(&volume_label.to_string_lossy());
        self.checkpoints
            .iter()
            .find(|cp| volume_key(&cp.volume_id) == target_key)
            .cloned()
    }

    fn remove_indexed_path(&mut self, source_id: SourceId, path: &Path) -> usize {
        let removed = self.names.remove_path(source_id, path);
        if !removed.is_empty() {
            self.contents.remove_docs(&removed);
            for &rid in &removed {
                self.text_cache.remove(rid);
            }
        }
        removed.len()
    }

    /// Indexes a volume via `source` while enforcing `acl` defensively (fail closed).
    pub fn index_volume(
        &mut self,
        volume_label: &Path,
        source: &mut dyn VolumeSource,
        acl: &dyn AclChecker,
    ) -> Result<VolumeIndexSummary> {
        self.index_volume_inner(volume_label, source, acl, true)
    }

    /// Indexes only file and folder names from a volume via `source` (skipping
    /// whole-drive content extraction so name search becomes usable within seconds).
    pub fn index_volume_names_only(
        &mut self,
        volume_label: &Path,
        source: &mut dyn VolumeSource,
        acl: &dyn AclChecker,
    ) -> Result<VolumeIndexSummary> {
        self.index_volume_inner(volume_label, source, acl, false)
    }

    fn index_volume_inner(
        &mut self,
        volume_label: &Path,
        source: &mut dyn VolumeSource,
        acl: &dyn AclChecker,
        extract_content: bool,
    ) -> Result<VolumeIndexSummary> {
        let t0 = Instant::now();
        let (source_id, is_reindex) = match self.find_volume_root(volume_label) {
            Some(id) => (id, true),
            None => {
                let id =
                    SourceId(u16::try_from(self.roots.len()).map_err(|_| {
                        LodeError::Other("too many indexed roots (max 65535)".into())
                    })?);
                (id, false)
            }
        };

        let mut records = Vec::new();
        let checkpoint = source.snapshot(&mut |mut rec| {
            rec.source_id = source_id;
            records.push(rec);
            Ok(())
        })?;

        // Only register root after snapshot succeeds so failed scans never pollute commit manifest.
        if !is_reindex {
            self.roots.push(volume_label.to_path_buf());
        }

        let skip_start = self.total_skipped;
        let mut acl_denied = 0usize;
        let mut visible = Vec::with_capacity(records.len());
        for rec in records {
            if !acl_allows(acl, &rec.path, rec.is_dir) {
                acl_denied += 1;
                continue;
            }
            visible.push(rec);
        }

        if is_reindex {
            let seen_paths: HashSet<PathBuf> = visible.iter().map(|r| r.path.clone()).collect();
            for (old_id, old_path) in self.names.source_doc_ids(source_id) {
                if !seen_paths.contains(&old_path) {
                    let removed = self.names.remove_path(source_id, &old_path);
                    self.contents.remove_doc(old_id);
                    self.text_cache.remove(old_id);
                    self.contents.remove_docs(&removed);
                    for &rid in &removed {
                        self.text_cache.remove(rid);
                    }
                }
            }
        }

        let mut content_docs = 0usize;
        let mut paused = false;
        for rec in &visible {
            if !extract_content || rec.is_dir || rec.is_reparse {
                self.names.upsert_record(rec);
                continue;
            }
            let excluded = matches!(
                self.config.exclusions.match_path(&rec.path),
                Some(ExcludeScope::ContentOnly | ExcludeScope::All)
            );
            if excluded {
                let (old_id, _doc_id) = self.names.upsert_record(rec);
                if let Some(prev) = old_id {
                    self.contents.remove_doc(prev);
                    self.text_cache.remove(prev);
                }
                self.record_skip(SkippedEntry {
                    path: rec.path.clone(),
                    reason: SkipReason::ExcludedByRule,
                    detail: Some("content excluded by rule".into()),
                });
                continue;
            }
            if self.should_pause_background() {
                paused = true;
                if self.names.doc_id_for_path(source_id, &rec.path).is_none() {
                    self.names.insert_record(rec);
                }
                continue;
            }
            let (old_id, doc_id) = self.names.upsert_record(rec);
            if let Some(prev) = old_id {
                self.contents.remove_doc(prev);
                self.text_cache.remove(prev);
            }
            let ext = Self::ext_of(&rec.path);
            let doc = match self.extract_file_document(&rec.path, &ext) {
                Ok(d) => d,
                Err((reason, detail)) => {
                    self.record_skip(SkippedEntry {
                        path: rec.path.clone(),
                        reason,
                        detail,
                    });
                    continue;
                }
            };
            self.contents.index_text(doc_id, &doc.text);
            if is_structured_doc_ext(&ext) || !doc.spans.is_empty() {
                self.text_cache.insert_document(doc_id, &doc);
            }
            content_docs += 1;
        }

        self.upsert_checkpoint(checkpoint.clone());
        Ok(VolumeIndexSummary {
            volume: volume_label.to_path_buf(),
            total_records: visible.len(),
            files_indexed_content: content_docs,
            files_skipped: self.total_skipped.saturating_sub(skip_start),
            acl_denied,
            used_fallback: false,
            paused,
            checkpoint: Some(checkpoint),
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }

    /// Attempts incremental catch-up from the saved checkpoint for `volume_label`,
    /// falling back to a full volume rescan if no checkpoint exists or the source
    /// reports `RescanRequired`.
    pub fn catch_up_volume(
        &mut self,
        volume_label: &Path,
        source: &mut dyn VolumeSource,
        acl: &dyn AclChecker,
    ) -> Result<CatchUpOutcome> {
        let Some(source_id) = self.find_volume_root(volume_label) else {
            let reason = "no saved checkpoint".to_string();
            let summary = self.index_volume(volume_label, source, acl)?;
            return Ok(CatchUpOutcome::Rescanned { reason, summary });
        };
        let Some(cp) = self.find_checkpoint(volume_label) else {
            let reason = "no saved checkpoint".to_string();
            let summary = self.index_volume(volume_label, source, acl)?;
            return Ok(CatchUpOutcome::Rescanned { reason, summary });
        };

        let mut events = Vec::new();
        match source.changes_since(&cp, &mut |mut ev| {
            match &mut ev {
                ChangeEvent::Upsert(rec) => rec.source_id = source_id,
                ChangeEvent::Rename { new_record, .. } => new_record.source_id = source_id,
                ChangeEvent::Delete { .. } | ChangeEvent::SecurityChanged { .. } => {}
            }
            events.push(ev);
            Ok(())
        })? {
            CatchUpResult::UpToDate(new_cp) => {
                let summary = self.apply_changes_with_acl(&events, acl)?;
                self.upsert_checkpoint(new_cp.clone());
                Ok(CatchUpOutcome::UpToDate {
                    checkpoint: new_cp,
                    summary,
                })
            }
            CatchUpResult::RescanRequired { reason } => {
                let summary = self.index_volume(volume_label, source, acl)?;
                Ok(CatchUpOutcome::Rescanned { reason, summary })
            }
        }
    }

    /// Indexes a volume using `source`, transparently falling back to
    /// [`Self::index_folder`] when the privileged NTFS service is unavailable.
    pub fn index_volume_or_fallback(
        &mut self,
        root: &Path,
        source: &mut dyn VolumeSource,
        acl: &dyn AclChecker,
    ) -> Result<VolumeIndexSummary> {
        match self.index_volume(root, source, acl) {
            Ok(summary) => Ok(summary),
            Err(err) if ntfs::is_service_unavailable_error(&err) => {
                let fallback = self.index_folder(root)?;
                Ok(VolumeIndexSummary {
                    volume: fallback.root,
                    total_records: fallback.total_records,
                    files_indexed_content: fallback.files_indexed_content,
                    files_skipped: fallback.files_skipped,
                    acl_denied: 0,
                    used_fallback: true,
                    paused: fallback.paused,
                    checkpoint: None,
                    elapsed_ms: fallback.elapsed_ms,
                })
            }
            Err(err) => Err(err),
        }
    }

    /// Applies incremental change events (e.g. from `NotifyWatcher`) to both
    /// name and content indexes. Name updates always proceed even when
    /// background content extraction is paused for battery or foreground yield.
    pub fn apply_changes(&mut self, events: &[ChangeEvent]) -> Result<ApplySummary> {
        self.apply_changes_with_acl(events, &AllowAllAclChecker)
    }

    /// Applies incremental change events while enforcing `acl` defensively on
    /// `Upsert`, `Rename`, and `SecurityChanged` events (fail closed).
    pub fn apply_changes_with_acl(
        &mut self,
        events: &[ChangeEvent],
        acl: &dyn AclChecker,
    ) -> Result<ApplySummary> {
        let mut summary = ApplySummary::default();
        for ev in events {
            match ev {
                ChangeEvent::Delete { path } => {
                    for idx in 0..self.roots.len() {
                        let sid = SourceId(idx as u16);
                        summary.deleted += self.remove_indexed_path(sid, path);
                    }
                }
                ChangeEvent::Upsert(rec) => {
                    if !acl_allows(acl, &rec.path, rec.is_dir)
                        || self.config.exclusions.match_path(&rec.path) == Some(ExcludeScope::All)
                    {
                        summary.deleted += self.remove_indexed_path(rec.source_id, &rec.path);
                        continue;
                    }
                    let (old_id, doc_id) = self.names.upsert_record(rec);
                    if let Some(prev) = old_id {
                        self.contents.remove_doc(prev);
                        self.text_cache.remove(prev);
                    }
                    summary.upserted += 1;
                    if !rec.is_dir && !rec.is_reparse && self.maybe_index_content(doc_id, &rec.path)
                    {
                        summary.content_indexed += 1;
                    } else if !rec.is_dir && !rec.is_reparse && self.should_pause_background() {
                        summary.content_paused = true;
                    }
                }
                ChangeEvent::Rename {
                    old_path,
                    new_record,
                } => {
                    if !acl_allows(acl, &new_record.path, new_record.is_dir)
                        || self.config.exclusions.match_path(&new_record.path)
                            == Some(ExcludeScope::All)
                    {
                        summary.deleted += self.remove_indexed_path(new_record.source_id, old_path);
                        summary.deleted +=
                            self.remove_indexed_path(new_record.source_id, &new_record.path);
                        continue;
                    }
                    let rename =
                        self.names
                            .rename_path_detailed(new_record.source_id, old_path, new_record);
                    self.contents.remove_docs(&rename.tombstoned);
                    for &rid in &rename.tombstoned {
                        self.text_cache.remove(rid);
                    }
                    summary.renamed += 1;
                    if !new_record.is_dir && !new_record.is_reparse {
                        if self.maybe_index_content(rename.new_root_id, &new_record.path) {
                            summary.content_indexed += 1;
                        } else if self.should_pause_background() {
                            summary.content_paused = true;
                        }
                    } else {
                        for desc in rename.descendants {
                            if self.names.is_tombstoned(desc.doc_id) {
                                continue;
                            }
                            if !acl_allows(acl, &desc.path, desc.is_dir) {
                                summary.deleted +=
                                    self.remove_indexed_path(new_record.source_id, &desc.path);
                                continue;
                            }
                            if desc.is_dir || desc.is_reparse {
                                continue;
                            }
                            if self.maybe_index_content(desc.doc_id, &desc.path) {
                                summary.content_indexed += 1;
                            } else if self.should_pause_background() {
                                summary.content_paused = true;
                            }
                        }
                    }
                }
                ChangeEvent::SecurityChanged { path } => {
                    let target_norm = path
                        .to_string_lossy()
                        .trim_end_matches(['\\', '/'])
                        .to_ascii_lowercase();
                    for idx in 0..self.roots.len() {
                        let sid = SourceId(idx as u16);
                        let candidates: Vec<(DocId, PathBuf)> = self
                            .names
                            .source_doc_ids(sid)
                            .into_iter()
                            .filter(|(_, p)| {
                                let p_norm = p
                                    .to_string_lossy()
                                    .trim_end_matches(['\\', '/'])
                                    .to_ascii_lowercase();
                                p_norm == target_norm
                                    || p_norm.strip_prefix(&target_norm).is_some_and(|rest| {
                                        rest.starts_with('\\') || rest.starts_with('/')
                                    })
                            })
                            .collect();
                        for (doc_id, cand_path) in candidates {
                            let is_dir = self.names.meta(doc_id).is_some_and(|m| m.is_dir);
                            if !acl_allows(acl, &cand_path, is_dir) {
                                summary.deleted += self.remove_indexed_path(sid, &cand_path);
                            }
                        }
                    }
                }
            }
        }
        Ok(summary)
    }

    fn maybe_index_content(&mut self, doc_id: DocId, path: &Path) -> bool {
        if matches!(
            self.config.exclusions.match_path(path),
            Some(ExcludeScope::ContentOnly | ExcludeScope::All)
        ) {
            self.record_skip(SkippedEntry {
                path: path.to_path_buf(),
                reason: SkipReason::ExcludedByRule,
                detail: Some("content excluded by rule".into()),
            });
            return false;
        }
        if self.should_pause_background() {
            return false;
        }
        let ext = Self::ext_of(path);
        match self.extract_file_document(path, &ext) {
            Ok(doc) => {
                self.contents.index_text(doc_id, &doc.text);
                if is_structured_doc_ext(&ext) || !doc.spans.is_empty() {
                    self.text_cache.insert_document(doc_id, &doc);
                }
                true
            }
            Err((reason, detail)) => {
                self.record_skip(SkippedEntry {
                    path: path.to_path_buf(),
                    reason,
                    detail,
                });
                false
            }
        }
    }

    fn resolve_confined_index_dir(&self, op: &str) -> Result<PathBuf> {
        let raw_dir = self
            .config
            .index_dir
            .clone()
            .ok_or_else(|| LodeError::Other(format!("no index_dir configured for {op}")))?;
        if self.config.mode == OperatingMode::Portable && self.config.portable_root.is_none() {
            return Err(LodeError::Other(format!(
                "portable mode requires portable_root for {op}"
            )));
        }
        if let Some(ref portable_root) = self.config.portable_root {
            validate_portable_path(portable_root, &raw_dir)
        } else {
            Ok(raw_dir)
        }
    }

    /// Manually trigger LSM compaction of the content index in `config.index_dir`.
    pub fn compact(&mut self) -> Result<bool> {
        let dir = self.resolve_confined_index_dir("compact()")?;
        let content_dir = dir.join(CONTENT_DIR);
        if let Some(ref portable_root) = self.config.portable_root {
            let _ = validate_portable_path(portable_root, &content_dir)?;
        }
        ensure_private_dir(&content_dir)?;
        self.contents.compact(&content_dir)
    }

    /// Atomically persists content and versioned name snapshot, then commits
    /// both together via a single atomic rename of `lode_commit.json`.
    pub fn save(&mut self) -> Result<()> {
        let dir = self.resolve_confined_index_dir("save()")?;
        ensure_private_dir(&dir)?;
        let content_dir = dir.join(CONTENT_DIR);
        if let Some(ref portable_root) = self.config.portable_root {
            let _ = validate_portable_path(portable_root, &content_dir)?;
        }
        ensure_private_dir(&content_dir)?;

        self.contents.flush(&content_dir)?;
        if self.contents.should_compact() {
            let _ = self.contents.compact(&content_dir)?;
        }

        let commit_gen = self.commit_gen;
        let next_commit_gen = commit_gen
            .checked_add(1)
            .ok_or_else(|| LodeError::Other("commit generation space exhausted".into()))?;
        let name_filename = format!("name_{commit_gen}.idx");
        self.names
            .save_snapshot(&dir.join(&name_filename), &self.checkpoints)?;

        let cache_file = if !self.text_cache.is_empty() {
            let cache_name = format!("cache_{commit_gen}.lz4");
            self.text_cache.save(&content_dir.join(&cache_name))?;
            Some(cache_name)
        } else {
            None
        };

        let exclusions = self
            .config
            .exclusions
            .rules()
            .iter()
            .map(|r| PersistedRule {
                pattern: r.pattern.clone(),
                scope: scope_to_wire(r.scope),
            })
            .collect();

        let commit = CommitManifest {
            version: COMMIT_MANIFEST_VERSION,
            commit_gen,
            name_snapshot: name_filename.clone(),
            cache_file: cache_file.clone(),
            roots: self.roots.clone(),
            exclusions,
            network_folders: self.network_scheduler.states().to_vec(),
        };
        let encoded = serde_json::to_vec_pretty(&commit)
            .map_err(|e| LodeError::Other(format!("failed to serialize commit manifest: {e}")))?;
        atomic_write_file(&dir.join(COMMIT_MANIFEST_FILE), |f| {
            f.write_all(&encoded)?;
            Ok(())
        })?;
        self.commit_gen = next_commit_gen;

        // Clean up superseded versioned `name_<u64>.idx`, `cache_<u64>.lz4`, and legacy files safely.
        let active_cache = cache_file.as_deref().map(|name| content_dir.join(name));
        if let Ok(entries) = fs::read_dir(&content_dir) {
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let fname = entry.file_name();
                let name = fname.to_string_lossy();
                let path = entry.path();
                let is_old_cache = (is_strict_cache_file(&name) || name == TEXT_CACHE_FILE)
                    && active_cache.as_deref() != Some(path.as_path());
                if is_old_cache && !self.deferred_cleanup.contains(&path) {
                    self.deferred_cleanup.push(path);
                }
            }
        }
        let active_name = dir.join(&name_filename);
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() || !ft.is_file() {
                    continue;
                }
                let fname = entry.file_name();
                let name = fname.to_string_lossy();
                let path = entry.path();
                if (is_strict_name_snapshot(&name)
                    || name == LEGACY_NAME_SNAPSHOT_FILE
                    || name == LEGACY_ROOTS_FILE)
                    && path != active_name
                    && !self.deferred_cleanup.contains(&path)
                {
                    self.deferred_cleanup.push(path);
                }
            }
        }
        self.deferred_cleanup.retain(|p| {
            let Ok(meta) = fs::symlink_metadata(p) else {
                return false;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return false;
            }
            fs::remove_file(p).is_err()
        });
        Ok(())
    }

    /// Safely deletes only Lode's verified index artifacts inside `index_dir`.
    pub fn purge_index_dir(index_dir: &Path) -> Result<()> {
        let dir_meta = match fs::symlink_metadata(index_dir) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(LodeError::Io(e)),
        };
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(LodeError::Other(format!(
                "refusing to purge non-directory or symlink: {}",
                index_dir.display()
            )));
        }

        let commit_path = index_dir.join(COMMIT_MANIFEST_FILE);
        let legacy_name_path = index_dir.join(LEGACY_NAME_SNAPSHOT_FILE);
        let legacy_roots_path = index_dir.join(LEGACY_ROOTS_FILE);
        let content_dir = index_dir.join(CONTENT_DIR);

        let has_commit_manifest = fs::symlink_metadata(&commit_path)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            .and_then(|_| {
                let bytes = read_regular_bounded(&commit_path, MAX_COMMIT_BYTES).ok()?;
                let commit: CommitManifest = serde_json::from_slice(&bytes).ok()?;
                Some(commit.version == COMMIT_MANIFEST_VERSION)
            })
            .unwrap_or(false);

        let has_legacy_name_magic = fs::symlink_metadata(&legacy_name_path)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            .and_then(|_| {
                let mut f = fs::File::open(&legacy_name_path).ok()?;
                let mut magic = [0u8; 4];
                f.read_exact(&mut magic).ok()?;
                Some(&magic == b"LDNM")
            })
            .unwrap_or(false);

        let has_content_manifest = fs::symlink_metadata(&content_dir)
            .ok()
            .is_some_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir())
            && fs::symlink_metadata(content_dir.join("manifest.json"))
                .ok()
                .is_some_and(|m| !m.file_type().is_symlink() && m.file_type().is_file());

        if !has_commit_manifest && !has_legacy_name_magic && !has_content_manifest {
            return Err(LodeError::Other(format!(
                "refusing to purge {}: no valid Lode index found",
                index_dir.display()
            )));
        }

        if has_commit_manifest {
            fs::remove_file(&commit_path)?;
        }
        if has_legacy_name_magic {
            fs::remove_file(&legacy_name_path)?;
        }
        if let Ok(m) = fs::symlink_metadata(&legacy_roots_path)
            && !m.file_type().is_symlink()
            && m.file_type().is_file()
        {
            fs::remove_file(&legacy_roots_path)?;
        }
        // Remove versioned `name_<u64>.idx` snapshots and orphan `.lode-tmp-*` files (never symlinks).
        for entry in fs::read_dir(index_dir)?.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() || !ft.is_file() {
                continue;
            }
            let fname = entry.file_name();
            let name = fname.to_string_lossy();
            if is_strict_name_snapshot(&name) || name.starts_with(".lode-tmp-") {
                fs::remove_file(entry.path())?;
            }
        }
        let content_dir_is_real = fs::symlink_metadata(&content_dir)
            .ok()
            .is_some_and(|m| !m.file_type().is_symlink() && m.file_type().is_dir());
        if content_dir_is_real {
            for entry in fs::read_dir(&content_dir)?.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let fname = entry.file_name();
                let name = fname.to_string_lossy();
                let path = entry.path();
                if ft.is_dir() && (is_strict_seg_dir(&name) || name.starts_with(".lode-ext-")) {
                    fs::remove_dir_all(&path)?;
                } else if ft.is_file()
                    && (name == "manifest.json"
                        || name == "tombstones.roar"
                        || name == TEXT_CACHE_FILE
                        || is_strict_cache_file(&name)
                        || name.starts_with(".lode-tmp-")
                        || is_strict_tomb_file(&name))
                {
                    fs::remove_file(&path)?;
                }
            }
            let _ = fs::remove_dir(&content_dir);
        }
        Ok(())
    }

    pub fn status(&self, include_skipped: bool) -> EngineStatus {
        EngineStatus {
            roots: self.roots.clone(),
            name_records: self.names.active_len(),
            content_docs: self.contents.len(),
            unique_content_trigrams: self.contents.unique_trigrams(),
            unique_name_trigrams: self.names.unique_trigrams(),
            content_segments: self.contents.segment_count(),
            skipped_count: self.total_skipped,
            skipped: include_skipped.then(|| self.skip_ledger.clone()),
            mode: self.config.mode,
            limitations: self.config.limitations.clone(),
            network_folders: self.network_scheduler.states().to_vec(),
        }
    }

    pub fn search(&self, query: &str, opts: SearchOptions) -> Result<SearchResponse> {
        let _yield_guard = YieldGuard::enter(&self.yield_flag);
        let t0 = Instant::now();
        let parsed = parse_query(
            query,
            QueryOptions {
                case_sensitive: opts.case_sensitive,
                whole_word: opts.whole_word,
                regex: opts.regex,
            },
        )?;

        // 1. Name matches
        let map_name_term = |t: &QueryTerm| match t {
            QueryTerm::Literal {
                text,
                case_sensitive,
                whole_word,
            } => NameTerm::Literal {
                text: text.clone(),
                case_sensitive: *case_sensitive,
                whole_word: *whole_word,
            },
            QueryTerm::Phrase {
                text,
                case_sensitive,
            } => NameTerm::Literal {
                text: text.clone(),
                case_sensitive: *case_sensitive,
                whole_word: false,
            },
            QueryTerm::Regex {
                pattern,
                case_sensitive,
                whole_word,
            } => NameTerm::Regex {
                pattern: pattern.clone(),
                case_sensitive: *case_sensitive,
                whole_word: *whole_word,
            },
        };

        let name_term_groups: Vec<Vec<NameTerm>> = parsed
            .term_groups
            .iter()
            .map(|g| g.iter().map(map_name_term).collect())
            .collect();
        let name_terms: Vec<NameTerm> = parsed.terms.iter().map(map_name_term).collect();

        let name_query = NameQuery {
            terms: name_terms,
            term_groups: name_term_groups,
            excluded_terms: parsed.excluded_terms.clone(),
            excluded_case_sensitive: parsed.case_sensitive,
            extensions: parsed.extensions.clone(),
            path_filters: parsed.path_filters.clone(),
            source_filters: parsed.source_filters.clone(),
            size_filters: parsed.size_filters.clone(),
            date_filters: parsed.date_filters.clone(),
            limit: opts.limit,
        };
        let (name_total, name_hits) = self.names.search(&name_query)?;

        // 2. Content matches (only when there are positive search terms)
        if parsed.term_groups.is_empty() && parsed.terms.is_empty() {
            return Ok(SearchResponse {
                query: query.to_string(),
                name_hits,
                name_total,
                content_hits: Vec::new(),
                content_total: 0,
                elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
            });
        }

        let plan = build_query_plan(&parsed)?;
        let raw_candidates = self.contents.candidates(&plan);
        let candidate_ids: Vec<DocId> = match raw_candidates {
            CandidateSet::All => self.contents.active_docs(),
            CandidateSet::Ids(ids) => ids.into_iter().map(DocId).collect(),
        };

        // Pre-filter content candidates using in-RAM NameIndex metadata before touching disk
        let ext_set: HashSet<&str> = parsed.extensions.iter().map(String::as_str).collect();
        let path_lowers: Vec<String> = parsed
            .path_filters
            .iter()
            .map(|p| p.to_lowercase().replace('\\', "/"))
            .collect();
        let filtered_ids: Vec<DocId> = candidate_ids
            .into_iter()
            .filter(|&id| {
                if self.names.is_tombstoned(id) {
                    return false;
                }
                let Some(meta) = self.names.meta(id) else {
                    return false;
                };
                if !ext_set.is_empty() && !ext_set.contains(meta.ext.as_str()) {
                    return false;
                }
                if !parsed.source_filters.is_empty()
                    && !parsed.source_filters.contains(&meta.source_kind)
                {
                    return false;
                }
                if !parsed.size_filters.is_empty()
                    && !parsed.size_filters.iter().all(|f| f.matches(meta.size))
                {
                    return false;
                }
                if !parsed.date_filters.is_empty()
                    && !parsed.date_filters.iter().all(|f| f.matches(meta.mtime_ms))
                {
                    return false;
                }
                if !path_lowers.is_empty() {
                    let full_lower = meta
                        .path
                        .to_string_lossy()
                        .to_lowercase()
                        .replace('\\', "/");
                    if !path_lowers
                        .iter()
                        .all(|pf| full_lower.contains(pf.as_str()))
                    {
                        return false;
                    }
                }
                true
            })
            .collect();

        let map_content_term = |t: &QueryTerm| match t {
            QueryTerm::Literal {
                text,
                case_sensitive,
                whole_word,
            } => ContentTerm::Literal {
                text: text.clone(),
                case_sensitive: *case_sensitive,
                whole_word: *whole_word,
            },
            QueryTerm::Phrase {
                text,
                case_sensitive,
            } => ContentTerm::Literal {
                text: text.clone(),
                case_sensitive: *case_sensitive,
                whole_word: false,
            },
            QueryTerm::Regex {
                pattern,
                case_sensitive,
                whole_word,
            } => ContentTerm::Regex {
                pattern: pattern.clone(),
                case_sensitive: *case_sensitive,
                whole_word: *whole_word,
            },
        };

        let content_term_groups: Vec<Vec<ContentTerm>> = parsed
            .term_groups
            .iter()
            .map(|g| g.iter().map(map_content_term).collect())
            .collect();
        let content_terms: Vec<ContentTerm> = parsed.terms.iter().map(map_content_term).collect();

        let matcher = ContentMatcher {
            terms: content_terms,
            term_groups: content_term_groups,
            excluded_terms: parsed.excluded_terms.clone(),
            excluded_case_sensitive: parsed.case_sensitive,
        }
        .compile()?;

        let max_matches = opts.max_matches_per_file.max(1);
        let name_hit_ids: HashSet<DocId> = name_hits.iter().map(|h| h.doc_id).collect();

        let max_decompressed = usize::try_from(self.parser_limits.max_decompressed_total_bytes)
            .unwrap_or(DEFAULT_MAX_DECOMPRESSED_DOC_BYTES);

        let mut content_hits: Vec<ContentHit> = filtered_ids
            .par_iter()
            .filter_map(|&doc_id| {
                let meta = self.names.meta(doc_id)?;
                let matches = match self.text_cache.get_document(doc_id, max_decompressed) {
                    Ok(Some(doc)) => matcher.verify_document(&doc, max_matches),
                    Ok(None) => {
                        if matches!(meta.source_kind, SourceKind::Wsl | SourceKind::Network) {
                            return None;
                        }
                        let doc = self.extract_file_document(&meta.path, &meta.ext).ok()?;
                        matcher.verify_document(&doc, max_matches)
                    }
                    Err(_) => return None,
                };
                if matches.is_empty() {
                    return None;
                }
                let mut score = (matches.len() as u32).min(10) * 10 + 100;
                if name_hit_ids.contains(&doc_id) {
                    score += 50;
                }
                Some(ContentHit {
                    doc_id,
                    path: meta.path,
                    name: meta.name,
                    ext: meta.ext,
                    size: meta.size,
                    mtime_ms: meta.mtime_ms,
                    is_stale: meta.is_stale,
                    source_kind: meta.source_kind,
                    score,
                    matches,
                })
            })
            .collect();

        content_hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.is_stale.cmp(&b.is_stale))
                .then_with(|| b.mtime_ms.cmp(&a.mtime_ms))
                .then_with(|| a.path.cmp(&b.path))
        });

        let content_total = content_hits.len();
        content_hits.truncate(opts.limit);

        Ok(SearchResponse {
            query: query.to_string(),
            name_hits,
            name_total,
            content_hits,
            content_total,
            elapsed_ms: t0.elapsed().as_secs_f64() * 1000.0,
        })
    }
}
