//! Compact flat Structure-of-Arrays (SoA) arena for fast filename and path search.

pub mod snapshot;

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use lode_core::text::{
    REGEX_DFA_SIZE_LIMIT, REGEX_NEST_LIMIT, REGEX_SIZE_LIMIT, has_whole_word_boundary,
};
use lode_core::varint::{
    decode_postings, intersect_sorted_with_encoded, union_sorted, write_varint,
};
use lode_core::{
    DateFilter, DocId, FileMeta, LodeError, NameHit, Result, SizeFilter, SourceId, SourceKind,
    VolumeRecord, pack_trigram_lower,
};
use memchr::memmem;
use rayon::prelude::*;
use regex::{Regex, RegexBuilder};
use roaring::RoaringBitmap;

const NO_PARENT: u32 = u32::MAX;
const NO_EXT: u16 = u16::MAX;

const FLAG_IS_DIR: u16 = 1 << 0;
const FLAG_IS_REPARSE: u16 = 1 << 1;
const FLAG_IS_STALE: u16 = 1 << 2;

const SCORE_EXACT: u32 = 1000;
const SCORE_PREFIX: u32 = 500;
const SCORE_WHOLE_WORD: u32 = 300;
const SCORE_SUBSTRING: u32 = 100;

/// A descendant record re-inserted during a directory rename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenamedDescendant {
    pub doc_id: DocId,
    pub path: PathBuf,
    pub is_dir: bool,
    pub is_reparse: bool,
}

/// Outcome of [`NameIndex::rename_path_detailed`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenameOutcome {
    pub tombstoned: Vec<DocId>,
    pub new_root_id: DocId,
    pub descendants: Vec<RenamedDescendant>,
}

/// A single positive term in a filename query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NameTerm {
    Literal {
        text: String,
        case_sensitive: bool,
        whole_word: bool,
    },
    Regex {
        pattern: String,
        case_sensitive: bool,
        whole_word: bool,
    },
}

/// Filename/path search query over [`NameIndex`].
///
/// When `term_groups` is non-empty it is evaluated as an OR of AND groups:
/// a record matches if at least one group has all of its terms match. When
/// `term_groups` is empty, `terms` is treated as a single AND group for
/// backward compatibility.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameQuery {
    pub terms: Vec<NameTerm>,
    pub term_groups: Vec<Vec<NameTerm>>,
    pub excluded_terms: Vec<String>,
    pub excluded_case_sensitive: bool,
    pub extensions: Vec<String>,
    pub path_filters: Vec<String>,
    pub source_filters: Vec<SourceKind>,
    pub size_filters: Vec<SizeFilter>,
    pub date_filters: Vec<DateFilter>,
    pub limit: usize,
}

impl Default for NameQuery {
    fn default() -> Self {
        Self {
            terms: Vec::new(),
            term_groups: Vec::new(),
            excluded_terms: Vec::new(),
            excluded_case_sensitive: false,
            extensions: Vec::new(),
            path_filters: Vec::new(),
            source_filters: Vec::new(),
            size_filters: Vec::new(),
            date_filters: Vec::new(),
            limit: 200,
        }
    }
}

/// Structure-of-Arrays filename arena with a delta-varint filename trigram index.
#[derive(Debug, Default)]
pub struct NameIndex {
    names_lower: Vec<u8>,
    names_orig: Vec<u8>,
    parent_id: Vec<u32>,
    lower_offset: Vec<u32>,
    lower_len: Vec<u32>,
    orig_offset: Vec<u32>,
    orig_len: Vec<u32>,
    ext_id: Vec<u16>,
    exts: Vec<String>,
    ext_map: HashMap<String, u16>,
    size: Vec<u64>,
    mtime_ms: Vec<i64>,
    flags: Vec<u16>,
    source_id: Vec<u16>,
    source_kind: Vec<SourceKind>,
    path_to_id: HashMap<(SourceId, PathBuf), DocId>,
    root_paths: HashMap<u32, PathBuf>,
    tombstones: RoaringBitmap,
    postings: HashMap<u32, Vec<u8>>,
    last_doc: HashMap<u32, u32>,
}

enum CompiledNameTerm {
    Literal {
        needle: String,
        finder: Box<memmem::Finder<'static>>,
        case_sensitive: bool,
        whole_word: bool,
    },
    Regex {
        regex: Regex,
        whole_word: bool,
    },
}

impl CompiledNameTerm {
    fn match_score(&self, name_orig: &str, name_lower: &str) -> Option<u32> {
        match self {
            Self::Literal {
                needle,
                finder,
                case_sensitive,
                whole_word,
            } => {
                if needle.is_empty() {
                    return None;
                }
                let hay = if *case_sensitive {
                    name_orig
                } else {
                    name_lower
                };
                match_literal_score(hay, needle, finder, *whole_word)
            }
            Self::Regex { regex, whole_word } => match_regex_score(name_orig, regex, *whole_word),
        }
    }
}

#[inline]
fn span_score(haystack: &str, start: usize, end: usize) -> u32 {
    if start == 0 && end == haystack.len() {
        SCORE_EXACT
    } else if start == 0 {
        SCORE_PREFIX
    } else if has_whole_word_boundary(haystack, start, end) {
        SCORE_WHOLE_WORD
    } else {
        SCORE_SUBSTRING
    }
}

fn match_literal_score(
    hay: &str,
    needle: &str,
    finder: &memmem::Finder<'static>,
    whole_word: bool,
) -> Option<u32> {
    let hay_bytes = hay.as_bytes();
    let n_len = needle.len();
    let mut best: Option<u32> = None;
    let mut offset = 0usize;

    while let Some(rel) = finder.find(&hay_bytes[offset..]) {
        let start = offset + rel;
        let end = start + n_len;
        if hay.is_char_boundary(start) && hay.is_char_boundary(end) {
            let is_word = has_whole_word_boundary(hay, start, end);
            if !whole_word || is_word {
                let s = if start == 0 && end == hay.len() {
                    SCORE_EXACT
                } else if start == 0 {
                    SCORE_PREFIX
                } else if is_word {
                    SCORE_WHOLE_WORD
                } else {
                    SCORE_SUBSTRING
                };
                best = Some(best.map_or(s, |b| b.max(s)));
                if s == SCORE_EXACT {
                    return Some(SCORE_EXACT);
                }
            }
        }
        // Advance by one UTF-8 character so overlapping/boundary matches are never skipped.
        let step = hay[start..].chars().next().map_or(1, char::len_utf8);
        offset = start + step;
        if offset >= hay_bytes.len() {
            break;
        }
    }

    best
}

fn match_regex_score(hay: &str, regex: &Regex, whole_word: bool) -> Option<u32> {
    let mut best: Option<u32> = None;
    for m in regex.find_iter(hay) {
        if whole_word && !has_whole_word_boundary(hay, m.start(), m.end()) {
            continue;
        }
        let s = span_score(hay, m.start(), m.end());
        best = Some(best.map_or(s, |b| b.max(s)));
        if s == SCORE_EXACT {
            return Some(SCORE_EXACT);
        }
    }
    best
}

fn extract_trigrams(bytes: &[u8], out: &mut Vec<u32>) {
    if bytes.len() < 3 {
        return;
    }
    out.extend(
        bytes
            .windows(3)
            .map(|w| pack_trigram_lower(w[0], w[1], w[2])),
    );
}

fn strip_descendant_suffix<'a>(parent: &str, candidate: &'a str) -> Option<&'a str> {
    let p = parent.trim_end_matches(['/', '\\']);
    if p.is_empty() {
        if (parent == "/" || parent == "\\")
            && candidate.starts_with(['/', '\\'])
            && candidate.len() > 1
        {
            return Some(&candidate[1..]);
        }
        return None;
    }
    let rest = candidate.strip_prefix(p)?;
    let suffix = rest.strip_prefix(['/', '\\'])?;
    if suffix.is_empty() {
        None
    } else {
        Some(suffix)
    }
}

fn rewrite_descendant_path(new_root: &Path, suffix: &str) -> (PathBuf, PathBuf) {
    let root_str = new_root.to_string_lossy();
    let sep = if root_str.contains('\\') && !root_str.contains('/') {
        '\\'
    } else {
        '/'
    };
    let root_trimmed = root_str.trim_end_matches(['/', '\\']);
    let suffix_norm = if sep == '\\' {
        suffix.replace('/', "\\")
    } else {
        suffix.replace('\\', "/")
    };
    let full = format!("{root_trimmed}{sep}{suffix_norm}");
    let parent = match full.rfind(['/', '\\']) {
        Some(0) => full[..1].to_owned(),
        Some(pos) => full[..pos].to_owned(),
        None => root_trimmed.to_owned(),
    };
    (PathBuf::from(full), PathBuf::from(parent))
}

impl NameIndex {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.parent_id.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.parent_id.is_empty()
    }

    #[inline]
    pub fn unique_trigrams(&self) -> usize {
        self.postings.len()
    }

    #[inline]
    pub fn active_len(&self) -> usize {
        self.parent_id
            .len()
            .saturating_sub(self.tombstones.len() as usize)
    }

    #[inline]
    pub fn is_tombstoned(&self, id: DocId) -> bool {
        self.tombstones.contains(id.0)
    }

    pub fn doc_id_for_path(&self, source_id: SourceId, path: &Path) -> Option<DocId> {
        self.path_to_id
            .get(&(source_id, path.to_path_buf()))
            .copied()
            .filter(|&id| !self.tombstones.contains(id.0))
    }

    /// Insert or replace a record keyed by `(rec.source_id, rec.path)`.
    ///
    /// If a live doc already exists at that `(source_id, path)`, its old
    /// [`DocId`] is tombstoned and returned as `(Some(old_id), new_id)`.
    pub fn upsert_record(&mut self, rec: &VolumeRecord) -> (Option<DocId>, DocId) {
        let key = (rec.source_id, rec.path.clone());
        let old = self
            .path_to_id
            .get(&key)
            .copied()
            .filter(|&id| !self.tombstones.contains(id.0));
        if let Some(old_id) = old {
            self.tombstones.insert(old_id.0);
        }
        let new_id = self.insert_record(rec);
        (old, new_id)
    }

    /// Collect all live descendant docs under `path` for `source_id`.
    fn live_descendants(&self, source_id: SourceId, path: &Path) -> Vec<(DocId, PathBuf, String)> {
        let parent_str = path.to_string_lossy();
        let mut out = Vec::new();
        for raw_id in 0..self.parent_id.len() as u32 {
            if self.tombstones.contains(raw_id) {
                continue;
            }
            if self.source_id[raw_id as usize] != source_id.0 {
                continue;
            }
            let doc_id = DocId(raw_id);
            let fp = self.full_path(doc_id);
            let fp_str = fp.to_string_lossy();
            if let Some(suffix) = strip_descendant_suffix(&parent_str, &fp_str) {
                let suffix_owned = suffix.to_owned();
                out.push((doc_id, fp, suffix_owned));
            }
        }
        out
    }

    /// Tombstone the doc at `(source_id, path)` and, if it is a directory, all
    /// live descendants under it. Removes tombstoned entries from `path_to_id`
    /// and returns all newly tombstoned [`DocId`]s.
    pub fn remove_path(&mut self, source_id: SourceId, path: &Path) -> Vec<DocId> {
        let key = (source_id, path.to_path_buf());
        let Some(root_id) = self.path_to_id.remove(&key) else {
            return Vec::new();
        };

        let mut tombstoned = Vec::new();
        let root_is_dir = (self.flags[root_id.index()] & FLAG_IS_DIR) != 0;
        if self.tombstones.insert(root_id.0) {
            tombstoned.push(root_id);
        }

        if root_is_dir {
            for (desc_id, desc_path, _) in self.live_descendants(source_id, path) {
                if self.tombstones.insert(desc_id.0) {
                    tombstoned.push(desc_id);
                }
                self.path_to_id.remove(&(source_id, desc_path));
            }
        }

        tombstoned
    }

    /// Rename `(source_id, old_path)` to `new_rec`, tombstoning the old doc and
    /// any live descendants if `old_path` is a directory, then re-inserting
    /// `new_rec` and rewritten descendants (parents before children).
    ///
    /// Returns `(all_tombstoned_old_ids, new_root_doc_id)`.
    pub fn rename_path(
        &mut self,
        source_id: SourceId,
        old_path: &Path,
        new_rec: &VolumeRecord,
    ) -> (Vec<DocId>, DocId) {
        let out = self.rename_path_detailed(source_id, old_path, new_rec);
        (out.tombstoned, out.new_root_id)
    }

    /// Like [`Self::rename_path`], also returning all newly inserted descendant
    /// entries so callers can re-index descendant contents cleanly.
    pub fn rename_path_detailed(
        &mut self,
        source_id: SourceId,
        old_path: &Path,
        new_rec: &VolumeRecord,
    ) -> RenameOutcome {
        let mut tombstoned = Vec::new();
        let mut descendants_to_reinsert: Vec<(VolumeRecord, bool)> = Vec::new();

        let old_key = (source_id, old_path.to_path_buf());
        if let Some(old_id) = self.path_to_id.remove(&old_key) {
            let old_is_dir = (self.flags[old_id.index()] & FLAG_IS_DIR) != 0;
            if self.tombstones.insert(old_id.0) {
                tombstoned.push(old_id);
            }

            if old_is_dir {
                let descs = self.live_descendants(source_id, old_path);
                for (desc_id, desc_path, suffix) in descs {
                    let idx = desc_id.index();
                    let flags = self.flags[idx];
                    let (new_desc_path, new_parent_path) =
                        rewrite_descendant_path(&new_rec.path, &suffix);
                    let child_rec = VolumeRecord {
                        path: new_desc_path,
                        parent_path: Some(new_parent_path),
                        name: self.name_orig(desc_id).to_owned(),
                        size: self.size[idx],
                        mtime_ms: self.mtime_ms[idx],
                        is_dir: (flags & FLAG_IS_DIR) != 0,
                        is_reparse: (flags & FLAG_IS_REPARSE) != 0,
                        source_id: new_rec.source_id,
                        source_kind: new_rec.source_kind,
                    };
                    let was_stale = (flags & FLAG_IS_STALE) != 0;
                    descendants_to_reinsert.push((child_rec, was_stale));

                    if self.tombstones.insert(desc_id.0) {
                        tombstoned.push(desc_id);
                    }
                    self.path_to_id.remove(&(source_id, desc_path));
                }
            }
        }

        // If a distinct live doc already occupies the destination path, tombstone it.
        let new_key = (new_rec.source_id, new_rec.path.clone());
        if let Some(&existing_id) = self.path_to_id.get(&new_key)
            && self.tombstones.insert(existing_id.0)
        {
            tombstoned.push(existing_id);
        }

        let new_root_id = self.insert_record(new_rec);

        // Sort descendants by path length ascending so parent dirs precede children.
        descendants_to_reinsert.sort_by_key(|(rec, _)| rec.path.as_os_str().len());
        let mut descendants = Vec::with_capacity(descendants_to_reinsert.len());
        for (child_rec, was_stale) in descendants_to_reinsert {
            let new_child_id = self.insert_record(&child_rec);
            if was_stale {
                self.set_stale(new_child_id, true);
            }
            descendants.push(RenamedDescendant {
                doc_id: new_child_id,
                path: child_rec.path,
                is_dir: child_rec.is_dir,
                is_reparse: child_rec.is_reparse,
            });
        }

        RenameOutcome {
            tombstoned,
            new_root_id,
            descendants,
        }
    }

    pub fn set_stale(&mut self, id: DocId, stale: bool) {
        let idx = id.index();
        if idx >= self.flags.len() {
            return;
        }
        if stale {
            self.flags[idx] |= FLAG_IS_STALE;
        } else {
            self.flags[idx] &= !FLAG_IS_STALE;
        }
    }

    pub fn set_source_stale(&mut self, source_id: SourceId, stale: bool) {
        for (idx, &sid) in self.source_id.iter().enumerate() {
            if sid == source_id.0 {
                if stale {
                    self.flags[idx] |= FLAG_IS_STALE;
                } else {
                    self.flags[idx] &= !FLAG_IS_STALE;
                }
            }
        }
    }

    pub fn source_doc_ids(&self, source_id: SourceId) -> Vec<(DocId, PathBuf)> {
        let mut out = Vec::new();
        for raw_id in 0..self.parent_id.len() as u32 {
            if self.tombstones.contains(raw_id) {
                continue;
            }
            if self.source_id[raw_id as usize] == source_id.0 {
                let doc_id = DocId(raw_id);
                out.push((doc_id, self.full_path(doc_id)));
            }
        }
        out
    }

    /// Insert a record into the SoA arena and index its filename trigrams.
    pub fn insert_record(&mut self, rec: &VolumeRecord) -> DocId {
        let raw_id = u32::try_from(self.parent_id.len()).expect("name index exceeds u32::MAX docs");
        assert!(raw_id < NO_PARENT, "name index exceeds reserved sentinel");
        let id = DocId(raw_id);

        let orig_bytes = rec.name.as_bytes();
        let lower_name = rec.name.to_lowercase();
        let lower_bytes = lower_name.as_bytes();

        let orig_off = u32::try_from(self.names_orig.len()).expect("names_orig slab exceeds 4 GiB");
        let orig_l = u32::try_from(orig_bytes.len()).expect("filename exceeds 4 GiB");
        self.names_orig.extend_from_slice(orig_bytes);

        let lower_off =
            u32::try_from(self.names_lower.len()).expect("names_lower slab exceeds 4 GiB");
        let lower_l = u32::try_from(lower_bytes.len()).expect("lowercased filename exceeds 4 GiB");
        self.names_lower.extend_from_slice(lower_bytes);

        let pid = rec
            .parent_path
            .as_ref()
            .and_then(|p| self.path_to_id.get(&(rec.source_id, p.clone())).copied())
            .map(|d| d.0)
            .unwrap_or(NO_PARENT);

        if pid == NO_PARENT {
            self.root_paths.insert(raw_id, rec.path.clone());
        }
        self.path_to_id
            .insert((rec.source_id, rec.path.clone()), id);

        let ext_id = if rec.is_dir {
            NO_EXT
        } else {
            match Path::new(&rec.name)
                .extension()
                .and_then(|e| e.to_str())
                .filter(|s| !s.is_empty())
            {
                Some(ext) => self.intern_ext(&ext.to_lowercase()),
                None => NO_EXT,
            }
        };

        let mut flag_bits = 0u16;
        if rec.is_dir {
            flag_bits |= FLAG_IS_DIR;
        }
        if rec.is_reparse {
            flag_bits |= FLAG_IS_REPARSE;
        }

        self.parent_id.push(pid);
        self.orig_offset.push(orig_off);
        self.orig_len.push(orig_l);
        self.lower_offset.push(lower_off);
        self.lower_len.push(lower_l);
        self.ext_id.push(ext_id);
        self.size.push(rec.size);
        self.mtime_ms.push(rec.mtime_ms);
        self.flags.push(flag_bits);
        self.source_id.push(rec.source_id.0);
        self.source_kind.push(rec.source_kind);

        // Index filename trigrams from both original bytes (ASCII-folded) and
        // full Unicode-lowercased bytes so both case-sensitive and Unicode
        // case-insensitive queries are 100% sound.
        let mut tris = Vec::new();
        extract_trigrams(orig_bytes, &mut tris);
        if !rec.name.is_ascii() {
            extract_trigrams(lower_bytes, &mut tris);
        }
        tris.sort_unstable();
        tris.dedup();
        for tri in tris {
            let list = self.postings.entry(tri).or_default();
            let delta = match self.last_doc.get(&tri).copied() {
                Some(prev) => raw_id - prev,
                None => raw_id,
            };
            write_varint(list, delta);
            self.last_doc.insert(tri, raw_id);
        }

        id
    }

    fn intern_ext(&mut self, ext_lower: &str) -> u16 {
        if let Some(&id) = self.ext_map.get(ext_lower) {
            return id;
        }
        if self.exts.len() >= NO_EXT as usize {
            return NO_EXT;
        }
        let id = self.exts.len() as u16;
        self.exts.push(ext_lower.to_owned());
        self.ext_map.insert(ext_lower.to_owned(), id);
        id
    }

    #[inline]
    fn name_lower(&self, id: DocId) -> &str {
        let idx = id.index();
        if idx >= self.len() {
            return "";
        }
        let start = self.lower_offset[idx] as usize;
        let end = start + self.lower_len[idx] as usize;
        std::str::from_utf8(&self.names_lower[start..end]).unwrap_or("")
    }

    #[inline]
    pub fn name_orig(&self, id: DocId) -> &str {
        let idx = id.index();
        if idx >= self.len() {
            return "";
        }
        let start = self.orig_offset[idx] as usize;
        let end = start + self.orig_len[idx] as usize;
        std::str::from_utf8(&self.names_orig[start..end]).unwrap_or("")
    }

    #[inline]
    pub fn ext(&self, id: DocId) -> &str {
        let idx = id.index();
        if idx >= self.len() {
            return "";
        }
        let eid = self.ext_id[idx];
        if eid == NO_EXT {
            ""
        } else {
            self.exts.get(eid as usize).map_or("", String::as_str)
        }
    }

    /// Reconstruct the exact original path for `id`.
    pub fn full_path(&self, id: DocId) -> PathBuf {
        if id.is_none() || id.index() >= self.len() {
            return PathBuf::new();
        }
        let mut chain = Vec::new();
        let mut cur = id.0;
        loop {
            let pid = self.parent_id[cur as usize];
            if pid == NO_PARENT {
                let mut path = self
                    .root_paths
                    .get(&cur)
                    .cloned()
                    .unwrap_or_else(|| PathBuf::from(self.name_orig(DocId(cur))));
                for child_id in chain.into_iter().rev() {
                    path.push(self.name_orig(DocId(child_id)));
                }
                return path;
            }
            chain.push(cur);
            cur = pid;
        }
    }

    pub fn meta(&self, id: DocId) -> Option<FileMeta> {
        let idx = id.index();
        if idx >= self.len() {
            return None;
        }
        let flags = self.flags[idx];
        Some(FileMeta {
            doc_id: id,
            path: self.full_path(id),
            name: self.name_orig(id).to_owned(),
            ext: self.ext(id).to_owned(),
            size: self.size[idx],
            mtime_ms: self.mtime_ms[idx],
            is_dir: (flags & FLAG_IS_DIR) != 0,
            is_reparse: (flags & FLAG_IS_REPARSE) != 0,
            is_stale: (flags & FLAG_IS_STALE) != 0,
            source_id: SourceId(self.source_id[idx]),
            source_kind: self.source_kind[idx],
        })
    }

    /// Execute a filename/path query, returning `(total_matches, top_hits)`.
    pub fn search(&self, req: &NameQuery) -> Result<(usize, Vec<NameHit>)> {
        // Compile terms first so invalid regexes always return Err even when the index is empty.
        let effective_groups: Vec<&[NameTerm]> = if !req.term_groups.is_empty() {
            req.term_groups.iter().map(Vec::as_slice).collect()
        } else if !req.terms.is_empty() {
            vec![req.terms.as_slice()]
        } else {
            Vec::new()
        };

        let mut compiled_groups: Vec<(Vec<CompiledNameTerm>, Vec<u32>)> =
            Vec::with_capacity(effective_groups.len());

        for group in &effective_groups {
            let mut compiled_terms = Vec::with_capacity(group.len());
            let mut group_tris = Vec::new();
            for term in *group {
                match term {
                    NameTerm::Literal {
                        text,
                        case_sensitive,
                        whole_word,
                    } => {
                        let needle = if *case_sensitive {
                            text.clone()
                        } else {
                            text.to_lowercase()
                        };
                        if needle.len() >= 3 {
                            extract_trigrams(needle.as_bytes(), &mut group_tris);
                        }
                        let finder = Box::new(memmem::Finder::new(needle.as_bytes()).into_owned());
                        compiled_terms.push(CompiledNameTerm::Literal {
                            needle,
                            finder,
                            case_sensitive: *case_sensitive,
                            whole_word: *whole_word,
                        });
                    }
                    NameTerm::Regex {
                        pattern,
                        case_sensitive,
                        whole_word,
                    } => {
                        let regex = RegexBuilder::new(pattern)
                            .case_insensitive(!*case_sensitive)
                            .size_limit(REGEX_SIZE_LIMIT)
                            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                            .nest_limit(REGEX_NEST_LIMIT)
                            .build()
                            .map_err(|e| LodeError::InvalidRegex {
                                pattern: pattern.clone(),
                                message: e.to_string(),
                            })?;
                        compiled_terms.push(CompiledNameTerm::Regex {
                            regex,
                            whole_word: *whole_word,
                        });
                    }
                }
            }
            group_tris.sort_unstable();
            group_tris.dedup();
            compiled_groups.push((compiled_terms, group_tris));
        }

        if self.is_empty() {
            return Ok((0, Vec::new()));
        }

        let ext_filters: Vec<String> = req
            .extensions
            .iter()
            .map(|e| e.trim_start_matches('.').to_lowercase())
            .collect();
        let excluded_finders: Vec<(String, memmem::Finder<'static>)> = req
            .excluded_terms
            .iter()
            .filter(|t| !t.is_empty())
            .map(|t| {
                let needle = if req.excluded_case_sensitive {
                    t.clone()
                } else {
                    t.to_lowercase()
                };
                let finder = memmem::Finder::new(needle.as_bytes()).into_owned();
                (needle, finder)
            })
            .collect();
        let path_filters_lower: Vec<String> =
            req.path_filters.iter().map(|p| p.to_lowercase()).collect();

        // Pre-narrow via filename trigram index when EVERY OR group has at
        // least one trigram-narrowable literal term; fall back to parallel
        // rayon scan if any group lacks a trigram.
        let non_empty_groups: Vec<&(Vec<CompiledNameTerm>, Vec<u32>)> = compiled_groups
            .iter()
            .filter(|(terms, _)| !terms.is_empty())
            .collect();
        let candidates: Option<Vec<u32>> = if !compiled_groups.is_empty() {
            if non_empty_groups.is_empty() {
                return Ok((0, Vec::new()));
            }
            if non_empty_groups.iter().all(|(_, tris)| !tris.is_empty()) {
                let mut acc_union: Vec<u32> = Vec::new();
                for (_, tris) in &non_empty_groups {
                    let mut lists = Vec::with_capacity(tris.len());
                    let mut missing_tri = false;
                    for &tri in tris {
                        let Some(bytes) = self.postings.get(&tri) else {
                            missing_tri = true;
                            break;
                        };
                        lists.push(bytes.as_slice());
                    }
                    if missing_tri {
                        continue;
                    }
                    lists.sort_unstable_by_key(|b| b.len());

                    let mut group_ids = decode_postings(lists[0]).ok_or_else(|| {
                        LodeError::IndexCorrupt("corrupt name trigram postings".into())
                    })?;
                    for bytes in &lists[1..] {
                        if group_ids.is_empty() {
                            break;
                        }
                        group_ids =
                            intersect_sorted_with_encoded(&group_ids, bytes).ok_or_else(|| {
                                LodeError::IndexCorrupt("corrupt name trigram postings".into())
                            })?;
                    }
                    if acc_union.is_empty() {
                        acc_union = group_ids;
                    } else if !group_ids.is_empty() {
                        acc_union = union_sorted(&acc_union, &group_ids);
                    }
                }
                if acc_union.is_empty() {
                    return Ok((0, Vec::new()));
                }
                Some(acc_union)
            } else {
                None
            }
        } else {
            None
        };

        let eval_doc = |raw_id: u32| -> Option<NameHit> {
            if self.tombstones.contains(raw_id) {
                return None;
            }
            let idx = raw_id as usize;
            let doc_id = DocId(raw_id);

            if !ext_filters.is_empty() {
                let ext = self.ext(doc_id);
                if !ext_filters.iter().any(|e| e == ext) {
                    return None;
                }
            }

            let sk = self.source_kind[idx];
            if !req.source_filters.is_empty() && !req.source_filters.contains(&sk) {
                return None;
            }

            if !req.size_filters.is_empty() {
                let sz = self.size[idx];
                if !req.size_filters.iter().all(|f| f.matches(sz)) {
                    return None;
                }
            }

            if !req.date_filters.is_empty() {
                let mt = self.mtime_ms[idx];
                if !req.date_filters.iter().all(|f| f.matches(mt)) {
                    return None;
                }
            }

            let name_lower = self.name_lower(doc_id);
            let name_orig = self.name_orig(doc_id);
            if !excluded_finders.is_empty() {
                let excl_hay = if req.excluded_case_sensitive {
                    name_orig.as_bytes()
                } else {
                    name_lower.as_bytes()
                };
                for (_, finder) in &excluded_finders {
                    if finder.find(excl_hay).is_some() {
                        return None;
                    }
                }
            }

            let base_score = if compiled_groups.is_empty() {
                SCORE_SUBSTRING
            } else {
                let mut best_group: Option<u32> = None;
                for (terms, _) in &non_empty_groups {
                    let mut group_score = 0u32;
                    let mut all_ok = true;
                    for term in terms {
                        match term.match_score(name_orig, name_lower) {
                            Some(s) => {
                                if s > group_score {
                                    group_score = s;
                                }
                            }
                            None => {
                                all_ok = false;
                                break;
                            }
                        }
                    }
                    if all_ok {
                        best_group = Some(best_group.map_or(group_score, |b| b.max(group_score)));
                    }
                }
                best_group?
            };

            let path = self.full_path(doc_id);
            let path_str = path.to_string_lossy();
            if !path_filters_lower.is_empty() {
                let path_lower = path_str.to_lowercase().replace('\\', "/");
                for pf in &path_filters_lower {
                    let pf_norm = pf.replace('\\', "/");
                    if !path_lower.contains(pf_norm.as_str()) {
                        return None;
                    }
                }
            }

            let penalty = (path_str.chars().count() / 4).min(50) as u32;
            let score = base_score.saturating_sub(penalty);
            let flags = self.flags[idx];

            Some(NameHit {
                doc_id,
                path,
                name: name_orig.to_owned(),
                ext: self.ext(doc_id).to_owned(),
                size: self.size[idx],
                mtime_ms: self.mtime_ms[idx],
                is_dir: (flags & FLAG_IS_DIR) != 0,
                is_stale: (flags & FLAG_IS_STALE) != 0,
                source_kind: sk,
                score,
            })
        };

        let mut hits: Vec<NameHit> = match candidates {
            Some(ids) => ids.into_par_iter().filter_map(eval_doc).collect(),
            None => (0..self.len() as u32)
                .into_par_iter()
                .filter_map(eval_doc)
                .collect(),
        };

        let total = hits.len();
        if req.limit == 0 {
            return Ok((total, Vec::new()));
        }

        hits.sort_unstable_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.is_stale.cmp(&b.is_stale))
                .then_with(|| b.mtime_ms.cmp(&a.mtime_ms))
                .then_with(|| a.path.cmp(&b.path))
        });
        hits.truncate(req.limit);

        Ok((total, hits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_record(
        path: &str,
        parent: Option<&str>,
        name: &str,
        size: u64,
        mtime_ms: i64,
        is_dir: bool,
        source_kind: SourceKind,
    ) -> VolumeRecord {
        VolumeRecord {
            path: PathBuf::from(path),
            parent_path: parent.map(PathBuf::from),
            name: name.to_string(),
            size,
            mtime_ms,
            is_dir,
            is_reparse: false,
            source_id: SourceId(1),
            source_kind,
        }
    }

    fn brute_force_matches(rec: &VolumeRecord, req: &NameQuery) -> bool {
        let name_orig = rec.name.as_str();
        let name_lower = name_orig.to_lowercase();
        let ext = if rec.is_dir {
            String::new()
        } else {
            Path::new(name_orig)
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_lowercase())
                .unwrap_or_default()
        };

        if !req.extensions.is_empty() {
            let wanted: Vec<String> = req
                .extensions
                .iter()
                .map(|e| e.trim_start_matches('.').to_lowercase())
                .collect();
            if !wanted.iter().any(|e| e == &ext) {
                return false;
            }
        }

        if !req.source_filters.is_empty() && !req.source_filters.contains(&rec.source_kind) {
            return false;
        }

        for excl in &req.excluded_terms {
            if !excl.is_empty() && name_lower.contains(&excl.to_lowercase()) {
                return false;
            }
        }

        for term in &req.terms {
            let matched = match term {
                NameTerm::Literal {
                    text,
                    case_sensitive,
                    whole_word,
                } => {
                    let hay = if *case_sensitive {
                        name_orig
                    } else {
                        &name_lower
                    };
                    let needle = if *case_sensitive {
                        text.clone()
                    } else {
                        text.to_lowercase()
                    };
                    if needle.is_empty() {
                        false
                    } else if !*whole_word {
                        hay.contains(&needle)
                    } else {
                        hay.match_indices(&needle).any(|(start, _)| {
                            has_whole_word_boundary(hay, start, start + needle.len())
                        })
                    }
                }
                NameTerm::Regex {
                    pattern,
                    case_sensitive,
                    whole_word,
                } => {
                    let re = RegexBuilder::new(pattern)
                        .case_insensitive(!*case_sensitive)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                        .nest_limit(REGEX_NEST_LIMIT)
                        .build()
                        .unwrap();
                    if !*whole_word {
                        re.is_match(name_orig)
                    } else {
                        re.find_iter(name_orig)
                            .any(|m| has_whole_word_boundary(name_orig, m.start(), m.end()))
                    }
                }
            };
            if !matched {
                return false;
            }
        }

        if !req.path_filters.is_empty() {
            let full_lower = rec.path.to_string_lossy().to_lowercase();
            for pf in &req.path_filters {
                if !full_lower.contains(&pf.to_lowercase()) {
                    return false;
                }
            }
        }

        true
    }

    #[test]
    fn insert_and_reconstruct_paths_and_meta() {
        let mut idx = NameIndex::new();
        assert!(idx.is_empty());

        let root = make_record("/work", None, "work", 0, 100, true, SourceKind::Folder);
        let root_id = idx.insert_record(&root);
        assert_eq!(idx.full_path(root_id), PathBuf::from("/work"));
        assert_eq!(idx.ext(root_id), "");

        let child = make_record(
            "/work/src",
            Some("/work"),
            "src",
            0,
            200,
            true,
            SourceKind::Folder,
        );
        let child_id = idx.insert_record(&child);
        assert_eq!(idx.full_path(child_id), PathBuf::from("/work/src"));

        let file = make_record(
            "/work/src/Main.RS",
            Some("/work/src"),
            "Main.RS",
            512,
            300,
            false,
            SourceKind::Ntfs,
        );
        let file_id = idx.insert_record(&file);
        assert_eq!(idx.len(), 3);
        assert_eq!(idx.name_orig(file_id), "Main.RS");
        assert_eq!(idx.ext(file_id), "rs");
        assert_eq!(idx.full_path(file_id), PathBuf::from("/work/src/Main.RS"));

        let meta = idx.meta(file_id).unwrap();
        assert_eq!(meta.doc_id, file_id);
        assert_eq!(meta.size, 512);
        assert_eq!(meta.mtime_ms, 300);
        assert!(!meta.is_dir);
        assert!(!meta.is_reparse);
        assert!(!meta.is_stale);
        assert_eq!(meta.source_kind, SourceKind::Ntfs);

        // Orphan with parent_path not yet indexed preserves exact full path.
        let orphan = make_record(
            "/missing/deep/Report.PDF",
            Some("/missing/deep"),
            "Report.PDF",
            999,
            400,
            false,
            SourceKind::Wsl,
        );
        let orphan_id = idx.insert_record(&orphan);
        assert_eq!(
            idx.full_path(orphan_id),
            PathBuf::from("/missing/deep/Report.PDF")
        );
        assert!(idx.meta(DocId(999)).is_none());
    }

    #[test]
    fn dir_with_dot_has_empty_extension() {
        let mut idx = NameIndex::new();
        let rec = make_record("/repo/v1.0", None, "v1.0", 0, 100, true, SourceKind::Folder);
        let id = idx.insert_record(&rec);
        assert_eq!(idx.ext(id), "");
    }

    #[test]
    fn scoring_order_exact_prefix_word_substring() {
        let mut idx = NameIndex::new();
        let files = [
            ("/d/alpha_beta_report.txt", "alpha_beta_report.txt"), // substring (underscore joins word)
            ("/d/myreportfile.txt", "myreportfile.txt"),           // substring
            ("/d/report_summary.txt", "report_summary.txt"),       // prefix
            ("/d/report", "report"),                               // exact
            ("/d/annual report.txt", "annual report.txt"),         // whole word
        ];
        for (i, (p, n)) in files.iter().enumerate() {
            idx.insert_record(&make_record(
                p,
                None,
                n,
                100,
                1000 + i as i64,
                false,
                SourceKind::Folder,
            ));
        }

        let q = NameQuery {
            terms: vec![NameTerm::Literal {
                text: "report".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            limit: 10,
            ..Default::default()
        };
        let (total, hits) = idx.search(&q).unwrap();
        assert_eq!(total, 5);
        assert_eq!(hits[0].name, "report");
        assert_eq!(hits[1].name, "report_summary.txt");
        assert_eq!(hits[2].name, "annual report.txt");
        assert!(hits[0].score > hits[1].score);
        assert!(hits[1].score > hits[2].score);
        assert!(hits[2].score > hits[3].score);
    }

    #[test]
    fn invalid_regex_returns_error() {
        let idx = NameIndex::new();
        let q = NameQuery {
            terms: vec![NameTerm::Regex {
                pattern: "[unclosed".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            ..Default::default()
        };
        let err = idx.search(&q).unwrap_err();
        assert!(matches!(err, LodeError::InvalidRegex { pattern, .. } if pattern == "[unclosed"));
    }

    #[test]
    fn unicode_case_insensitive_search_soundness() {
        let mut idx = NameIndex::new();
        let records = [
            make_record(
                "/d/CAFÉ_2026.txt",
                None,
                "CAFÉ_2026.txt",
                10,
                1,
                false,
                SourceKind::Folder,
            ),
            make_record(
                "/d/café_notes.txt",
                None,
                "café_notes.txt",
                10,
                2,
                false,
                SourceKind::Folder,
            ),
            make_record(
                "/d/Straße.md",
                None,
                "Straße.md",
                10,
                3,
                false,
                SourceKind::Folder,
            ),
            make_record(
                "/d/\u{212a}elvin.log",
                None,
                "\u{212a}elvin.log",
                10,
                4,
                false,
                SourceKind::Folder,
            ),
            make_record(
                "/d/日本語ファイル.rs",
                None,
                "日本語ファイル.rs",
                10,
                5,
                false,
                SourceKind::Wsl,
            ),
        ];
        for r in &records {
            idx.insert_record(r);
        }

        let cases = [
            ("café", 2usize),
            ("CAFÉ", 2usize),
            ("straße", 1usize),
            ("kelvin", 1usize),
            ("日本語", 1usize),
        ];
        for (needle, expected) in cases {
            let (total, hits) = idx
                .search(&NameQuery {
                    terms: vec![NameTerm::Literal {
                        text: needle.into(),
                        case_sensitive: false,
                        whole_word: false,
                    }],
                    limit: 20,
                    ..Default::default()
                })
                .unwrap();
            assert_eq!(total, expected, "query={needle}, hits={hits:?}");
        }
    }

    #[test]
    fn tie_break_stale_mtime_and_path() {
        let mut idx = NameIndex::new();
        let older = make_record(
            "/b/notes.txt",
            None,
            "notes.txt",
            10,
            100,
            false,
            SourceKind::Folder,
        );
        let newer = make_record(
            "/b/notes.txt",
            None,
            "notes.txt",
            10,
            200,
            false,
            SourceKind::Folder,
        );
        let path_a = make_record(
            "/a/notes.txt",
            None,
            "notes.txt",
            10,
            200,
            false,
            SourceKind::Folder,
        );
        idx.insert_record(&older);
        idx.insert_record(&newer);
        idx.insert_record(&path_a);

        // Mark /a/notes.txt? No, check mtime and path tie-breaks with same score
        let q = NameQuery {
            terms: vec![NameTerm::Literal {
                text: "notes.txt".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            limit: 10,
            ..Default::default()
        };
        let (total, hits) = idx.search(&q).unwrap();
        assert_eq!(total, 3);
        assert_eq!(hits[0].path, PathBuf::from("/a/notes.txt"));
        assert_eq!(hits[1].mtime_ms, 200);
        assert_eq!(hits[2].mtime_ms, 100);
    }

    #[test]
    fn parity_with_brute_force_over_5000_files() {
        let mut idx = NameIndex::new();
        let mut records = Vec::with_capacity(5000);

        let roots = ["/alpha", "/beta/sub", "/unicode/café", "/wsl/home/user"];
        let stems = [
            "invoice",
            "Invoice",
            "report",
            "config",
            "main",
            "lib",
            "ab",
            "x",
            "CAFÉ",
            "résumé",
            "日本語doc",
            "notes_v2",
            "myreport",
            "test_case",
            "archive",
        ];
        let exts = ["", ".rs", ".TXT", ".pdf", ".md", ".json", ".log", ".toml"];
        let kinds = [
            SourceKind::Ntfs,
            SourceKind::Folder,
            SourceKind::Wsl,
            SourceKind::Network,
        ];

        for (ri, root) in roots.iter().enumerate() {
            let name = root.rsplit('/').next().unwrap();
            let rec = make_record(
                root,
                None,
                name,
                0,
                1000 + ri as i64,
                true,
                kinds[ri % kinds.len()],
            );
            idx.insert_record(&rec);
            records.push(rec);
        }

        let mut i = records.len();
        let mut seed: u64 = 0xDEAD_BEEF_1234_5678;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        while i < 5000 {
            let r = next_u64();
            let root = roots[(r as usize) % roots.len()];
            let stem = stems[((r >> 8) as usize) % stems.len()];
            let ext = exts[((r >> 16) as usize) % exts.len()];
            let is_dir = (r & 0x3F) == 0;
            let name = if is_dir {
                format!("{stem}_{i}")
            } else {
                format!("{stem}_{i}{ext}")
            };
            let path = format!("{root}/{name}");
            let parent = if (r & 1) == 0 { Some(root) } else { None };
            let rec = make_record(
                &path,
                parent,
                &name,
                (r % 100_000) + 1,
                1_700_000_000_000 + (r % 1_000_000) as i64,
                is_dir,
                kinds[((r >> 24) as usize) % kinds.len()],
            );
            let id = idx.insert_record(&rec);
            assert_eq!(idx.full_path(id), rec.path);
            records.push(rec);
            i += 1;
        }
        assert_eq!(idx.len(), 5000);

        let queries = vec![
            NameQuery {
                limit: 25,
                ..Default::default()
            },
            NameQuery {
                terms: vec![NameTerm::Literal {
                    text: "ab".into(),
                    case_sensitive: false,
                    whole_word: false,
                }],
                limit: 5000,
                ..Default::default()
            },
            NameQuery {
                terms: vec![NameTerm::Literal {
                    text: "report".into(),
                    case_sensitive: false,
                    whole_word: false,
                }],
                limit: 5000,
                ..Default::default()
            },
            NameQuery {
                terms: vec![NameTerm::Literal {
                    text: "Invoice".into(),
                    case_sensitive: true,
                    whole_word: false,
                }],
                limit: 5000,
                ..Default::default()
            },
            NameQuery {
                terms: vec![NameTerm::Literal {
                    text: "report".into(),
                    case_sensitive: false,
                    whole_word: true,
                }],
                limit: 5000,
                ..Default::default()
            },
            NameQuery {
                terms: vec![NameTerm::Literal {
                    text: "invoice".into(),
                    case_sensitive: false,
                    whole_word: false,
                }],
                excluded_terms: vec!["2".into(), "9".into()],
                extensions: vec!["txt".into(), ".PDF".into()],
                limit: 5000,
                ..Default::default()
            },
            NameQuery {
                terms: vec![NameTerm::Literal {
                    text: "config".into(),
                    case_sensitive: false,
                    whole_word: false,
                }],
                path_filters: vec!["BETA/sub".into()],
                source_filters: vec![SourceKind::Wsl, SourceKind::Network],
                limit: 5000,
                ..Default::default()
            },
            NameQuery {
                terms: vec![NameTerm::Literal {
                    text: "café".into(),
                    case_sensitive: false,
                    whole_word: false,
                }],
                limit: 5000,
                ..Default::default()
            },
            NameQuery {
                terms: vec![NameTerm::Regex {
                    pattern: r"^(main|lib)_\d+\.(rs|toml)$".into(),
                    case_sensitive: false,
                    whole_word: false,
                }],
                limit: 5000,
                ..Default::default()
            },
            NameQuery {
                terms: vec![NameTerm::Regex {
                    pattern: r"v\d+".into(),
                    case_sensitive: false,
                    whole_word: true,
                }],
                limit: 5000,
                ..Default::default()
            },
        ];

        for (qi, q) in queries.iter().enumerate() {
            let expected: Vec<PathBuf> = records
                .iter()
                .filter(|r| brute_force_matches(r, q))
                .map(|r| r.path.clone())
                .collect();
            let (total, hits) = idx.search(q).unwrap();
            assert_eq!(total, expected.len(), "query #{qi} total mismatch: {q:?}");
            assert_eq!(hits.len(), expected.len().min(q.limit));
            if q.limit >= expected.len() {
                let mut got: Vec<PathBuf> = hits.into_iter().map(|h| h.path).collect();
                let mut exp = expected;
                got.sort();
                exp.sort();
                assert_eq!(got, exp, "query #{qi} result set mismatch: {q:?}");
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn make_record_with_source(
        source_id: SourceId,
        path: &str,
        parent: Option<&str>,
        name: &str,
        size: u64,
        mtime_ms: i64,
        is_dir: bool,
        source_kind: SourceKind,
    ) -> VolumeRecord {
        VolumeRecord {
            path: PathBuf::from(path),
            parent_path: parent.map(PathBuf::from),
            name: name.to_string(),
            size,
            mtime_ms,
            is_dir,
            is_reparse: false,
            source_id,
            source_kind,
        }
    }

    #[test]
    fn path_to_id_is_scoped_by_source_id() {
        let mut idx = NameIndex::new();
        let s1 = SourceId(1);
        let s2 = SourceId(2);
        let d1 = idx.insert_record(&make_record_with_source(
            s1,
            "/shared/config.toml",
            None,
            "config.toml",
            10,
            100,
            false,
            SourceKind::Folder,
        ));
        let d2 = idx.insert_record(&make_record_with_source(
            s2,
            "/shared/config.toml",
            None,
            "config.toml",
            20,
            200,
            false,
            SourceKind::Wsl,
        ));
        assert_ne!(d1, d2);
        assert_eq!(
            idx.doc_id_for_path(s1, Path::new("/shared/config.toml")),
            Some(d1)
        );
        assert_eq!(
            idx.doc_id_for_path(s2, Path::new("/shared/config.toml")),
            Some(d2)
        );
        assert_eq!(
            idx.doc_id_for_path(SourceId(3), Path::new("/shared/config.toml")),
            None
        );

        let removed = idx.remove_path(s1, Path::new("/shared/config.toml"));
        assert_eq!(removed, vec![d1]);
        assert!(idx.is_tombstoned(d1));
        assert!(!idx.is_tombstoned(d2));
        assert_eq!(
            idx.doc_id_for_path(s1, Path::new("/shared/config.toml")),
            None
        );
        assert_eq!(
            idx.doc_id_for_path(s2, Path::new("/shared/config.toml")),
            Some(d2)
        );
    }

    #[test]
    fn live_upsert_rename_remove_and_dir_subtree_parity() {
        let mut idx = NameIndex::new();
        let s1 = SourceId(1);
        let mut live: std::collections::BTreeMap<PathBuf, VolumeRecord> =
            std::collections::BTreeMap::new();

        let dir =
            make_record_with_source(s1, "/proj", None, "proj", 0, 100, true, SourceKind::Folder);
        let sub = make_record_with_source(
            s1,
            "/proj/sub",
            Some("/proj"),
            "sub",
            0,
            101,
            true,
            SourceKind::Folder,
        );
        let f1 = make_record_with_source(
            s1,
            "/proj/sub/report.txt",
            Some("/proj/sub"),
            "report.txt",
            50,
            102,
            false,
            SourceKind::Folder,
        );
        let f2 = make_record_with_source(
            s1,
            "/proj/keep.rs",
            Some("/proj"),
            "keep.rs",
            80,
            103,
            false,
            SourceKind::Folder,
        );
        // Sibling with similar prefix must NOT be touched by dir remove/rename.
        let sibling = make_record_with_source(
            s1,
            "/proj_other/report.txt",
            None,
            "report.txt",
            99,
            104,
            false,
            SourceKind::Folder,
        );

        for r in [&dir, &sub, &f1, &f2, &sibling] {
            let (old, _new) = idx.upsert_record(r);
            assert!(old.is_none());
            live.insert(r.path.clone(), r.clone());
        }
        assert_eq!(idx.active_len(), 5);

        // Upsert updates existing file and tombstones old DocId.
        let f1_old = idx
            .doc_id_for_path(s1, Path::new("/proj/sub/report.txt"))
            .unwrap();
        let f1_v2 = make_record_with_source(
            s1,
            "/proj/sub/report.txt",
            Some("/proj/sub"),
            "report.txt",
            75,
            200,
            false,
            SourceKind::Folder,
        );
        let (old, f1_new) = idx.upsert_record(&f1_v2);
        assert_eq!(old, Some(f1_old));
        assert!(idx.is_tombstoned(f1_old));
        assert!(!idx.is_tombstoned(f1_new));
        assert_eq!(idx.active_len(), 5);
        live.insert(f1_v2.path.clone(), f1_v2);

        // Rename directory /proj -> /renamed and verify descendants follow.
        let renamed_dir = make_record_with_source(
            s1,
            "/renamed",
            None,
            "renamed",
            0,
            300,
            true,
            SourceKind::Folder,
        );
        let (tombstoned_ids, new_dir_id) = idx.rename_path(s1, Path::new("/proj"), &renamed_dir);
        assert_eq!(tombstoned_ids.len(), 4);
        assert!(!idx.is_tombstoned(new_dir_id));
        assert_eq!(idx.active_len(), 5);
        assert!(idx.doc_id_for_path(s1, Path::new("/proj")).is_none());
        assert!(
            idx.doc_id_for_path(s1, Path::new("/proj/sub/report.txt"))
                .is_none()
        );
        assert!(
            idx.doc_id_for_path(s1, Path::new("/renamed/sub/report.txt"))
                .is_some()
        );
        assert!(
            idx.doc_id_for_path(s1, Path::new("/renamed/keep.rs"))
                .is_some()
        );
        assert!(
            idx.doc_id_for_path(s1, Path::new("/proj_other/report.txt"))
                .is_some()
        );

        let moved_report_id = idx
            .doc_id_for_path(s1, Path::new("/renamed/sub/report.txt"))
            .unwrap();
        let moved_meta = idx.meta(moved_report_id).unwrap();
        assert_eq!(moved_meta.size, 75);
        assert_eq!(moved_meta.mtime_ms, 200);
        assert_eq!(moved_meta.path, PathBuf::from("/renamed/sub/report.txt"));

        // Brute-force parity after rename.
        let expected_after_rename = vec![
            PathBuf::from("/proj_other/report.txt"),
            PathBuf::from("/renamed/sub/report.txt"),
        ];
        let q_report = NameQuery {
            terms: vec![NameTerm::Literal {
                text: "report".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            limit: 20,
            ..Default::default()
        };
        let (total, hits) = idx.search(&q_report).unwrap();
        assert_eq!(total, 2);
        let mut got: Vec<PathBuf> = hits.into_iter().map(|h| h.path).collect();
        got.sort();
        assert_eq!(got, expected_after_rename);

        // Short-query (no trigram) scan also skips tombstones.
        let (short_total, short_hits) = idx
            .search(&NameQuery {
                terms: vec![NameTerm::Literal {
                    text: "rs".into(),
                    case_sensitive: false,
                    whole_word: false,
                }],
                limit: 20,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(short_total, 1);
        assert_eq!(short_hits[0].path, PathBuf::from("/renamed/keep.rs"));

        // Remove directory /renamed -> tombstones entire subtree, leaves sibling intact.
        let removed_subtree = idx.remove_path(s1, Path::new("/renamed"));
        assert_eq!(removed_subtree.len(), 4);
        assert_eq!(idx.active_len(), 1);
        let src_docs = idx.source_doc_ids(s1);
        assert_eq!(src_docs.len(), 1);
        assert_eq!(src_docs[0].1, PathBuf::from("/proj_other/report.txt"));

        // Removing again returns nothing.
        assert!(idx.remove_path(s1, Path::new("/renamed")).is_empty());

        // Search confirms only sibling remains.
        let (total_final, hits_final) = idx.search(&q_report).unwrap();
        assert_eq!(total_final, 1);
        assert_eq!(hits_final[0].path, PathBuf::from("/proj_other/report.txt"));
        let _ = live;
    }

    #[test]
    fn set_stale_toggles_flag_and_affects_tie_breaking() {
        let mut idx = NameIndex::new();
        let s1 = SourceId(1);
        let s2 = SourceId(2);
        let id_a = idx.insert_record(&make_record_with_source(
            s1,
            "/a/notes.txt",
            None,
            "notes.txt",
            10,
            500,
            false,
            SourceKind::Folder,
        ));
        let id_b = idx.insert_record(&make_record_with_source(
            s2,
            "/b/notes.txt",
            None,
            "notes.txt",
            10,
            500,
            false,
            SourceKind::Folder,
        ));

        let q = NameQuery {
            terms: vec![NameTerm::Literal {
                text: "notes.txt".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            limit: 10,
            ..Default::default()
        };

        // Initially /a/notes.txt wins by path tie-breaker.
        let (_, hits) = idx.search(&q).unwrap();
        assert_eq!(hits[0].doc_id, id_a);
        assert!(!hits[0].is_stale);

        // Marking id_a stale puts id_b ahead.
        idx.set_stale(id_a, true);
        assert!(idx.meta(id_a).unwrap().is_stale);
        let (_, hits) = idx.search(&q).unwrap();
        assert_eq!(hits[0].doc_id, id_b);
        assert!(!hits[0].is_stale);
        assert_eq!(hits[1].doc_id, id_a);
        assert!(hits[1].is_stale);

        // Clearing stale restores id_a to first.
        idx.set_stale(id_a, false);
        assert!(!idx.meta(id_a).unwrap().is_stale);
        let (_, hits) = idx.search(&q).unwrap();
        assert_eq!(hits[0].doc_id, id_a);

        // Source-wide stale toggle.
        idx.set_source_stale(s1, true);
        assert!(idx.meta(id_a).unwrap().is_stale);
        assert!(!idx.meta(id_b).unwrap().is_stale);
        let (_, hits) = idx.search(&q).unwrap();
        assert_eq!(hits[0].doc_id, id_b);

        idx.set_source_stale(s1, false);
        assert!(!idx.meta(id_a).unwrap().is_stale);
    }

    #[test]
    fn snapshot_roundtrip_and_corruption_detection() {
        let dir = tempfile::tempdir().unwrap();
        let snap_path = dir.path().join("name.snapshot");

        let mut idx = NameIndex::new();
        let s1 = SourceId(1);
        let s2 = SourceId(2);
        let root =
            make_record_with_source(s1, "/root", None, "root", 0, 100, true, SourceKind::Ntfs);
        let child = make_record_with_source(
            s1,
            "/root/café_report.PDF",
            Some("/root"),
            "café_report.PDF",
            4096,
            200,
            false,
            SourceKind::Ntfs,
        );
        let deleted = make_record_with_source(
            s1,
            "/root/old.txt",
            Some("/root"),
            "old.txt",
            12,
            150,
            false,
            SourceKind::Ntfs,
        );
        let wsl = make_record_with_source(
            s2,
            "/root/old.txt",
            None,
            "old.txt",
            99,
            300,
            false,
            SourceKind::Wsl,
        );
        idx.insert_record(&root);
        let child_id = idx.insert_record(&child);
        let del_id = idx.insert_record(&deleted);
        let wsl_id = idx.insert_record(&wsl);
        idx.set_stale(child_id, true);
        idx.remove_path(s1, Path::new("/root/old.txt"));

        let checkpoints = vec![
            lode_core::Checkpoint {
                volume_id: "C:".into(),
                journal_id: 42,
                cursor: 123_456,
            },
            lode_core::Checkpoint {
                volume_id: "wsl:Ubuntu".into(),
                journal_id: 7,
                cursor: 99,
            },
        ];

        idx.save_snapshot(&snap_path, &checkpoints).unwrap();
        let (loaded, loaded_cp) = NameIndex::load_snapshot(&snap_path).unwrap();

        assert_eq!(loaded_cp, checkpoints);
        assert_eq!(loaded.len(), idx.len());
        assert_eq!(loaded.active_len(), idx.active_len());
        assert_eq!(loaded.unique_trigrams(), idx.unique_trigrams());
        assert!(loaded.is_tombstoned(del_id));
        assert!(!loaded.is_tombstoned(wsl_id));
        assert_eq!(loaded.meta(child_id), idx.meta(child_id));
        assert_eq!(
            loaded.doc_id_for_path(s2, Path::new("/root/old.txt")),
            Some(wsl_id)
        );
        assert_eq!(loaded.doc_id_for_path(s1, Path::new("/root/old.txt")), None);

        let (total, hits) = loaded
            .search(&NameQuery {
                terms: vec![NameTerm::Literal {
                    text: "café".into(),
                    case_sensitive: false,
                    whole_word: false,
                }],
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(hits[0].path, PathBuf::from("/root/café_report.PDF"));
        assert!(hits[0].is_stale);

        // Truncated snapshot returns IndexCorrupt.
        let bytes = std::fs::read(&snap_path).unwrap();
        let trunc_path = dir.path().join("trunc.snapshot");
        std::fs::write(&trunc_path, &bytes[..bytes.len() - 5]).unwrap();
        assert!(matches!(
            NameIndex::load_snapshot(&trunc_path),
            Err(LodeError::IndexCorrupt(_))
        ));

        // Bit-flipped snapshot returns IndexCorrupt.
        let mut flipped = bytes.clone();
        flipped[20] ^= 0x01;
        let flip_path = dir.path().join("flip.snapshot");
        std::fs::write(&flip_path, &flipped).unwrap();
        assert!(matches!(
            NameIndex::load_snapshot(&flip_path),
            Err(LodeError::IndexCorrupt(_))
        ));

        // Empty file returns IndexCorrupt.
        let empty_path = dir.path().join("empty.snapshot");
        std::fs::write(&empty_path, b"").unwrap();
        assert!(matches!(
            NameIndex::load_snapshot(&empty_path),
            Err(LodeError::IndexCorrupt(_))
        ));

        // Mutating the loaded index continues to work cleanly (last_doc preserved).
        let mut loaded = loaded;
        let extra = make_record_with_source(
            s1,
            "/root/café_v2.txt",
            Some("/root"),
            "café_v2.txt",
            100,
            400,
            false,
            SourceKind::Ntfs,
        );
        let extra_id = loaded.insert_record(&extra);
        assert_eq!(extra_id.0, idx.len() as u32);
        let (t2, _) = loaded
            .search(&NameQuery {
                terms: vec![NameTerm::Literal {
                    text: "café".into(),
                    case_sensitive: false,
                    whole_word: false,
                }],
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(t2, 2);
    }

    #[test]
    fn size_and_date_filters_and_excluded_case_sensitive() {
        let mut idx = NameIndex::new();
        idx.insert_record(&make_record(
            "/d/small_old.txt",
            None,
            "small_old.txt",
            100,
            1_000,
            false,
            SourceKind::Folder,
        ));
        idx.insert_record(&make_record(
            "/d/mid_recent.txt",
            None,
            "mid_recent.txt",
            5_000,
            5_000,
            false,
            SourceKind::Folder,
        ));
        idx.insert_record(&make_record(
            "/d/LARGE_TMP.txt",
            None,
            "LARGE_TMP.txt",
            50_000,
            9_000,
            false,
            SourceKind::Folder,
        ));

        // SizeFilter combinations
        let (t, hits) = idx
            .search(&NameQuery {
                size_filters: vec![SizeFilter::Gt(100), SizeFilter::Lt(50_000)],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(t, 1);
        assert_eq!(hits[0].name, "mid_recent.txt");

        let (t, hits) = idx
            .search(&NameQuery {
                size_filters: vec![SizeFilter::Range(100, 5_000)],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(t, 2);
        assert!(hits.iter().all(|h| h.size <= 5_000));

        // DateFilter combinations
        let (t, hits) = idx
            .search(&NameQuery {
                date_filters: vec![DateFilter::After(5_000)],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(t, 2);
        assert!(hits.iter().all(|h| h.mtime_ms >= 5_000));

        let (t, hits) = idx
            .search(&NameQuery {
                date_filters: vec![DateFilter::Range(2_000, 6_000)],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(t, 1);
        assert_eq!(hits[0].name, "mid_recent.txt");

        // excluded_case_sensitive = false excludes "LARGE_TMP.txt" for "tmp"
        let (t, _) = idx
            .search(&NameQuery {
                excluded_terms: vec!["tmp".into()],
                excluded_case_sensitive: false,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(t, 2);

        // excluded_case_sensitive = true keeps "LARGE_TMP.txt" for lowercase "tmp"
        let (t, _) = idx
            .search(&NameQuery {
                excluded_terms: vec!["tmp".into()],
                excluded_case_sensitive: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(t, 3);

        // excluded_case_sensitive = true excludes "LARGE_TMP.txt" for exact "TMP"
        let (t, hits) = idx
            .search(&NameQuery {
                excluded_terms: vec!["TMP".into()],
                excluded_case_sensitive: true,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(t, 2);
        assert!(hits.iter().all(|h| h.name != "LARGE_TMP.txt"));
    }

    #[test]
    fn or_term_groups_trigram_narrowed_and_fallback_scan() {
        let mut idx = NameIndex::new();
        for (p, n) in [
            ("/d/alpha_one.rs", "alpha_one.rs"),
            ("/d/beta_two.rs", "beta_two.rs"),
            ("/d/gamma_three.rs", "gamma_three.rs"),
            ("/d/ab.rs", "ab.rs"),
            ("/d/missing_beta.txt", "missing_beta.txt"),
        ] {
            idx.insert_record(&make_record(
                p,
                None,
                n,
                100,
                100,
                false,
                SourceKind::Folder,
            ));
        }

        // All groups have >=3 byte literal -> trigram union narrowing
        let (total, hits) = idx
            .search(&NameQuery {
                term_groups: vec![
                    vec![NameTerm::Literal {
                        text: "alpha".into(),
                        case_sensitive: false,
                        whole_word: false,
                    }],
                    vec![
                        NameTerm::Literal {
                            text: "beta".into(),
                            case_sensitive: false,
                            whole_word: false,
                        },
                        NameTerm::Literal {
                            text: "two".into(),
                            case_sensitive: false,
                            whole_word: false,
                        },
                    ],
                ],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2);
        let mut names: Vec<&str> = hits.iter().map(|h| h.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["alpha_one.rs", "beta_two.rs"]);

        // One group has a short term (<3 bytes) -> falls back to parallel rayon scan
        let (total, hits) = idx
            .search(&NameQuery {
                term_groups: vec![
                    vec![NameTerm::Literal {
                        text: "gamma".into(),
                        case_sensitive: false,
                        whole_word: false,
                    }],
                    vec![NameTerm::Literal {
                        text: "ab".into(),
                        case_sensitive: false,
                        whole_word: false,
                    }],
                ],
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2);
        let mut names: Vec<&str> = hits.iter().map(|h| h.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["ab.rs", "gamma_three.rs"]);
    }
}
