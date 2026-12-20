//! Search and indexing coordinator for Lode.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use lode_content_index::{CandidateSet, ContentIndex, ContentMatcher, ContentTerm};
use lode_core::{
    AlwaysAcPowerMonitor, ChangeEvent, Checkpoint, ContentHit, DocId, LodeError, PowerMonitor,
    PowerStatus, Result, SearchResponse, SkipReason, SkippedEntry, SourceId, SourceKind,
    atomic_write_file, ensure_private_dir,
};
use lode_fallback::{
    DEFAULT_MAX_TEXT_BYTES, ExcludeScope, ExclusionRules, read_text_bounded,
    walk_folder_with_exclusions,
};
use lode_name_index::{NameIndex, NameQuery, NameTerm};
use lode_query::{QueryOptions, QueryTerm, build_query_plan, parse_query};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};

const NAME_SNAPSHOT_FILE: &str = "name.idx";
const ROOTS_FILE: &str = "roots.json";
const CONTENT_DIR: &str = "content";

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

/// Configuration for [`Engine`].
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub index_dir: Option<PathBuf>,
    pub exclusions: ExclusionRules,
    pub max_text_bytes: u64,
    pub battery_pause_percent: u8,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            index_dir: None,
            exclusions: ExclusionRules::default_desktop(),
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
            battery_pause_percent: 30,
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
}

#[derive(Debug, Serialize, Deserialize)]
struct RootsMeta {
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

/// Coordinates name and content indexes, persistence, exclusions, and throttling.
pub struct Engine {
    names: NameIndex,
    contents: ContentIndex,
    roots: Vec<PathBuf>,
    checkpoints: Vec<Checkpoint>,
    skip_ledger: Vec<SkippedEntry>,
    config: EngineConfig,
    power: Arc<dyn PowerMonitor>,
    yield_flag: Arc<AtomicBool>,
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
        Self {
            names: NameIndex::new(),
            contents: ContentIndex::new(),
            roots: Vec::new(),
            checkpoints: Vec::new(),
            skip_ledger: Vec::new(),
            config,
            power: Arc::new(AlwaysAcPowerMonitor),
            yield_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Loads an existing persisted index from `config.index_dir` if present,
    /// otherwise creates a fresh empty engine configured to save there.
    pub fn open_or_create(config: EngineConfig) -> Result<Self> {
        let Some(ref dir) = config.index_dir else {
            return Ok(Self::with_config(config));
        };
        let name_path = dir.join(NAME_SNAPSHOT_FILE);
        if !name_path.exists() {
            return Ok(Self::with_config(config));
        }

        let (names, checkpoints) = NameIndex::load_snapshot(&name_path)?;
        let content_dir = dir.join(CONTENT_DIR);
        let contents = if content_dir.join("manifest.json").exists() {
            ContentIndex::open(&content_dir)?
        } else {
            ContentIndex::new()
        };
        let roots_path = dir.join(ROOTS_FILE);
        let roots = if roots_path.exists() {
            let bytes = fs::read(&roots_path)?;
            let meta: RootsMeta = serde_json::from_slice(&bytes)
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

        Ok(Self {
            names,
            contents,
            roots,
            checkpoints,
            skip_ledger: Vec::new(),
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

    fn find_existing_root(&self, root: &Path) -> Option<SourceId> {
        self.roots
            .iter()
            .position(|r| r == root)
            .and_then(|idx| u16::try_from(idx).ok())
            .map(SourceId)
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
        // Only register root after walk succeeds so failed scans never pollute roots.json.
        if !is_reindex {
            self.roots.push(root.to_path_buf());
        }
        let skip_start = self.skip_ledger.len();
        self.skip_ledger.extend(walk.skipped);

        // If re-indexing an existing root, tombstone previously indexed records
        // that disappeared so DocIds never stay stale.
        let mut seen_paths: HashSet<PathBuf> = HashSet::with_capacity(walk.records.len());
        if is_reindex {
            for rec in &walk.records {
                seen_paths.insert(rec.path.clone());
            }
            for (old_id, old_path) in self.names.source_doc_ids(source_id) {
                if !seen_paths.contains(&old_path) {
                    let removed = self.names.remove_path(source_id, &old_path);
                    self.contents.remove_doc(old_id);
                    self.contents.remove_docs(&removed);
                }
            }
        }

        let mut content_docs = 0usize;
        let mut paused = false;
        for rec in &walk.records {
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
                }
                self.skip_ledger.push(SkippedEntry {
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
            }
            let text = match read_text_bounded(&rec.path, self.config.max_text_bytes) {
                Ok(s) => s,
                Err((reason, detail)) => {
                    self.skip_ledger.push(SkippedEntry {
                        path: rec.path.clone(),
                        reason,
                        detail,
                    });
                    continue;
                }
            };
            self.contents.index_text(doc_id, &text);
            content_docs += 1;
        }

        Ok(IndexSummary {
            root: root.to_path_buf(),
            total_records: walk.records.len(),
            files_indexed_content: content_docs,
            files_skipped: self.skip_ledger.len() - skip_start,
            paused,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }

    /// Applies incremental change events (e.g. from `NotifyWatcher`) to both
    /// name and content indexes. Name updates always proceed even when
    /// background content extraction is paused for battery or foreground yield.
    pub fn apply_changes(&mut self, events: &[ChangeEvent]) -> Result<ApplySummary> {
        let mut summary = ApplySummary::default();
        for ev in events {
            match ev {
                ChangeEvent::Delete { path } => {
                    for idx in 0..self.roots.len() {
                        let sid = SourceId(idx as u16);
                        let removed = self.names.remove_path(sid, path);
                        if !removed.is_empty() {
                            self.contents.remove_docs(&removed);
                            summary.deleted += removed.len();
                        }
                    }
                }
                ChangeEvent::Upsert(rec) => {
                    if self.config.exclusions.match_path(&rec.path) == Some(ExcludeScope::All) {
                        let removed = self.names.remove_path(rec.source_id, &rec.path);
                        self.contents.remove_docs(&removed);
                        summary.deleted += removed.len();
                        continue;
                    }
                    let (old_id, doc_id) = self.names.upsert_record(rec);
                    if let Some(prev) = old_id {
                        self.contents.remove_doc(prev);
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
                    if self.config.exclusions.match_path(&new_record.path)
                        == Some(ExcludeScope::All)
                    {
                        let removed = self.names.remove_path(new_record.source_id, old_path);
                        self.contents.remove_docs(&removed);
                        summary.deleted += removed.len();
                        continue;
                    }
                    let rename =
                        self.names
                            .rename_path_detailed(new_record.source_id, old_path, new_record);
                    self.contents.remove_docs(&rename.tombstoned);
                    summary.renamed += 1;
                    if !new_record.is_dir && !new_record.is_reparse {
                        if self.maybe_index_content(rename.new_root_id, &new_record.path) {
                            summary.content_indexed += 1;
                        } else if self.should_pause_background() {
                            summary.content_paused = true;
                        }
                    } else {
                        for desc in rename.descendants {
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
                ChangeEvent::SecurityChanged { .. } => {}
            }
        }
        Ok(summary)
    }

    fn maybe_index_content(&mut self, doc_id: DocId, path: &Path) -> bool {
        if matches!(
            self.config.exclusions.match_path(path),
            Some(ExcludeScope::ContentOnly | ExcludeScope::All)
        ) {
            self.skip_ledger.push(SkippedEntry {
                path: path.to_path_buf(),
                reason: SkipReason::ExcludedByRule,
                detail: Some("content excluded by rule".into()),
            });
            return false;
        }
        if self.should_pause_background() {
            return false;
        }
        match read_text_bounded(path, self.config.max_text_bytes) {
            Ok(text) => {
                self.contents.index_text(doc_id, &text);
                true
            }
            Err((reason, detail)) => {
                self.skip_ledger.push(SkippedEntry {
                    path: path.to_path_buf(),
                    reason,
                    detail,
                });
                false
            }
        }
    }

    /// Atomically persists name and content indexes to `config.index_dir`.
    pub fn save(&mut self) -> Result<()> {
        let dir = self
            .config
            .index_dir
            .clone()
            .ok_or_else(|| LodeError::Other("no index_dir configured for save()".into()))?;
        ensure_private_dir(&dir)?;
        let content_dir = dir.join(CONTENT_DIR);
        ensure_private_dir(&content_dir)?;
        self.contents.flush(&content_dir)?;
        self.names
            .save_snapshot(&dir.join(NAME_SNAPSHOT_FILE), &self.checkpoints)?;
        let roots_meta = RootsMeta {
            version: 1,
            roots: self.roots.clone(),
        };
        let encoded = serde_json::to_vec_pretty(&roots_meta)
            .map_err(|e| LodeError::Other(format!("failed to serialize roots.json: {e}")))?;
        use std::io::Write;
        atomic_write_file(&dir.join(ROOTS_FILE), |f| {
            f.write_all(&encoded)?;
            Ok(())
        })?;
        Ok(())
    }

    /// Safely deletes only Lode's verified index artifacts inside `index_dir`.
    ///
    /// Refuses symlinks, requires evidence that `index_dir` actually holds a
    /// Lode index (`name.idx` with `LDNM` magic or `content/manifest.json`), and
    /// deletes only known artifact filenames inside `content/` rather than
    /// calling `remove_dir_all` blindly.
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

        let name_path = index_dir.join(NAME_SNAPSHOT_FILE);
        let roots_path = index_dir.join(ROOTS_FILE);
        let content_dir = index_dir.join(CONTENT_DIR);

        let has_name_magic = fs::symlink_metadata(&name_path)
            .ok()
            .filter(|m| !m.file_type().is_symlink() && m.file_type().is_file())
            .and_then(|_| {
                use std::io::Read;
                let mut f = fs::File::open(&name_path).ok()?;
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

        if !has_name_magic && !has_content_manifest {
            return Err(LodeError::Other(format!(
                "refusing to purge {}: no valid Lode index found",
                index_dir.display()
            )));
        }

        if has_name_magic {
            fs::remove_file(&name_path)?;
        }
        if let Ok(m) = fs::symlink_metadata(&roots_path)
            && !m.file_type().is_symlink()
            && m.file_type().is_file()
        {
            fs::remove_file(&roots_path)?;
        }
        if has_content_manifest {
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
                if ft.is_dir() && is_strict_seg_dir(&name) {
                    fs::remove_dir_all(&path)?;
                } else if ft.is_file()
                    && (name == "manifest.json"
                        || name == "tombstones.roar"
                        || name.starts_with(".lode-tmp-")
                        || is_strict_tomb_file(&name))
                {
                    fs::remove_file(&path)?;
                }
            }
            // Remove content_dir only if empty so unrelated user files are preserved.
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
            skipped_count: self.skip_ledger.len(),
            skipped: include_skipped.then(|| self.skip_ledger.clone()),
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
        let name_terms = parsed
            .terms
            .iter()
            .map(|t| match t {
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
            })
            .collect();

        let name_query = NameQuery {
            terms: name_terms,
            excluded_terms: parsed.excluded_terms.clone(),
            extensions: parsed.extensions.clone(),
            path_filters: parsed.path_filters.clone(),
            source_filters: parsed.source_filters.clone(),
            limit: opts.limit,
        };
        let (name_total, name_hits) = self.names.search(&name_query)?;

        // 2. Content matches (only when there are positive search terms)
        if parsed.terms.is_empty() {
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

        let content_terms = parsed
            .terms
            .iter()
            .map(|t| match t {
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
            })
            .collect();

        let matcher = ContentMatcher {
            terms: content_terms,
            excluded_terms: parsed.excluded_terms.clone(),
        }
        .compile()?;

        let max_matches = opts.max_matches_per_file.max(1);
        let name_hit_ids: HashSet<DocId> = name_hits.iter().map(|h| h.doc_id).collect();

        let mut content_hits: Vec<ContentHit> = filtered_ids
            .par_iter()
            .filter_map(|&doc_id| {
                let meta = self.names.meta(doc_id)?;
                let text = read_text_bounded(&meta.path, self.config.max_text_bytes).ok()?;
                let matches = matcher.verify_text(&text, max_matches);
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
