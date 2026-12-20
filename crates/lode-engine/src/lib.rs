//! Search and indexing coordinator for Lode.

use std::path::{Path, PathBuf};
use std::time::Instant;

use lode_content_index::{CandidateSet, ContentIndex, ContentMatcher, ContentTerm};
use lode_core::{
    ContentHit, DocId, LodeError, Result, SearchResponse, SkippedEntry, SourceId, SourceKind,
};
use lode_fallback::{DEFAULT_MAX_TEXT_BYTES, read_text_bounded, walk_folder};
use lode_name_index::{NameIndex, NameQuery, NameTerm};
use lode_query::{QueryOptions, QueryTerm, build_query_plan, parse_query};
use rayon::prelude::*;
use std::collections::HashSet;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexSummary {
    pub root: PathBuf,
    pub total_records: usize,
    pub files_indexed_content: usize,
    pub files_skipped: usize,
    pub elapsed_ms: u64,
}

/// Snapshot of index diagnostics for `lode status`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct EngineStatus {
    pub roots: Vec<PathBuf>,
    pub name_records: usize,
    pub content_docs: usize,
    pub unique_content_trigrams: usize,
    pub unique_name_trigrams: usize,
    pub skipped_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skipped: Option<Vec<SkippedEntry>>,
}

/// In-memory Lode engine (M1 thin vertical slice).
#[derive(Debug)]
pub struct Engine {
    names: NameIndex,
    contents: ContentIndex,
    roots: Vec<PathBuf>,
    skip_ledger: Vec<SkippedEntry>,
    max_text_bytes: u64,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        Self {
            names: NameIndex::new(),
            contents: ContentIndex::new(),
            roots: Vec::new(),
            skip_ledger: Vec::new(),
            max_text_bytes: DEFAULT_MAX_TEXT_BYTES,
        }
    }

    pub fn with_max_text_bytes(mut self, max_bytes: u64) -> Self {
        self.max_text_bytes = max_bytes;
        self
    }

    pub fn index_folder(&mut self, root: &Path) -> Result<IndexSummary> {
        let t0 = Instant::now();
        let source_id = SourceId(
            u16::try_from(self.roots.len())
                .map_err(|_| LodeError::Other("too many indexed roots (max 65535)".into()))?,
        );
        let walk = walk_folder(root, source_id, SourceKind::Folder)?;
        let skip_start = self.skip_ledger.len();
        self.skip_ledger.extend(walk.skipped);

        let mut content_docs = 0usize;
        for rec in &walk.records {
            let doc_id = self.names.insert_record(rec);
            if rec.is_dir || rec.is_reparse {
                continue;
            }
            let text = match read_text_bounded(&rec.path, self.max_text_bytes) {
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

        self.roots.push(root.to_path_buf());
        Ok(IndexSummary {
            root: root.to_path_buf(),
            total_records: walk.records.len(),
            files_indexed_content: content_docs,
            files_skipped: self.skip_ledger.len() - skip_start,
            elapsed_ms: t0.elapsed().as_millis() as u64,
        })
    }

    pub fn status(&self, include_skipped: bool) -> EngineStatus {
        EngineStatus {
            roots: self.roots.clone(),
            name_records: self.names.len(),
            content_docs: self.contents.len(),
            unique_content_trigrams: self.contents.unique_trigrams(),
            unique_name_trigrams: self.names.unique_trigrams(),
            skipped_count: self.skip_ledger.len(),
            skipped: include_skipped.then(|| self.skip_ledger.clone()),
        }
    }

    pub fn search(&self, query: &str, opts: SearchOptions) -> Result<SearchResponse> {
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
            CandidateSet::All => self.contents.indexed_docs().to_vec(),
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
                let text = read_text_bounded(&meta.path, self.max_text_bytes).ok()?;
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
