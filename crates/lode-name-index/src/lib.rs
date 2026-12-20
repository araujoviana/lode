//! Compact flat Structure-of-Arrays (SoA) arena for fast filename and path search.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use lode_core::{
    DocId, FileMeta, LodeError, NameHit, Result, SourceId, SourceKind, VolumeRecord,
    pack_trigram_lower,
};
use memchr::memmem;
use rayon::prelude::*;
use regex::{Regex, RegexBuilder};

const NO_PARENT: u32 = u32::MAX;
const NO_EXT: u16 = u16::MAX;

const FLAG_IS_DIR: u16 = 1 << 0;
const FLAG_IS_REPARSE: u16 = 1 << 1;
const FLAG_IS_STALE: u16 = 1 << 2;

const SCORE_EXACT: u32 = 1000;
const SCORE_PREFIX: u32 = 500;
const SCORE_WHOLE_WORD: u32 = 300;
const SCORE_SUBSTRING: u32 = 100;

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameQuery {
    pub terms: Vec<NameTerm>,
    pub excluded_terms: Vec<String>,
    pub extensions: Vec<String>,
    pub path_filters: Vec<String>,
    pub source_filters: Vec<SourceKind>,
    pub limit: usize,
}

impl Default for NameQuery {
    fn default() -> Self {
        Self {
            terms: Vec::new(),
            excluded_terms: Vec::new(),
            extensions: Vec::new(),
            path_filters: Vec::new(),
            source_filters: Vec::new(),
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
    path_to_id: HashMap<PathBuf, DocId>,
    root_paths: HashMap<u32, PathBuf>,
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
fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

#[inline]
fn has_whole_word_boundary(haystack: &str, start: usize, end: usize) -> bool {
    let left_ok = start == 0
        || !haystack[..start]
            .chars()
            .next_back()
            .is_some_and(is_word_char);
    let right_ok =
        end == haystack.len() || !haystack[end..].chars().next().is_some_and(is_word_char);
    left_ok && right_ok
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

fn write_varint(out: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7F) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let mut result = 0u32;
    let mut shift = 0u32;
    loop {
        let &byte = bytes.get(*pos)?;
        *pos += 1;
        if shift == 28 && (byte & 0xF0) != 0 {
            return None;
        }
        result |= ((byte & 0x7F) as u32) << shift;
        if (byte & 0x80) == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 32 {
            return None;
        }
    }
}

fn decode_postings(bytes: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut acc = 0u32;
    while let Some(delta) = read_varint(bytes, &mut pos) {
        let Some(next) = acc.checked_add(delta) else {
            break;
        };
        out.push(next);
        acc = next;
    }
    out
}

fn intersect_sorted_with_encoded(acc: &mut Vec<u32>, bytes: &[u8]) {
    let mut write = 0usize;
    let mut read = 0usize;
    let mut pos = 0usize;
    let mut cur = 0u32;

    while read < acc.len() {
        let Some(delta) = read_varint(bytes, &mut pos) else {
            break;
        };
        let Some(next) = cur.checked_add(delta) else {
            break;
        };
        cur = next;

        while read < acc.len() && acc[read] < cur {
            read += 1;
        }
        if read < acc.len() && acc[read] == cur {
            acc[write] = cur;
            write += 1;
            read += 1;
        }
    }

    acc.truncate(write);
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

    pub fn unique_trigrams(&self) -> usize {
        self.postings.len()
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
            .and_then(|p| self.path_to_id.get(p).copied())
            .map(|d| d.0)
            .unwrap_or(NO_PARENT);

        if pid == NO_PARENT {
            self.root_paths.insert(raw_id, rec.path.clone());
        }
        self.path_to_id.insert(rec.path.clone(), id);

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
        let mut compiled_terms = Vec::with_capacity(req.terms.len());
        let mut query_tris = Vec::new();

        for term in &req.terms {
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
                        extract_trigrams(needle.as_bytes(), &mut query_tris);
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

        if self.is_empty() {
            return Ok((0, Vec::new()));
        }

        let ext_filters: Vec<String> = req
            .extensions
            .iter()
            .map(|e| e.trim_start_matches('.').to_lowercase())
            .collect();
        let excluded_lower: Vec<(String, memmem::Finder<'static>)> = req
            .excluded_terms
            .iter()
            .filter(|t| !t.is_empty())
            .map(|t| {
                let low = t.to_lowercase();
                let finder = memmem::Finder::new(low.as_bytes()).into_owned();
                (low, finder)
            })
            .collect();
        let path_filters_lower: Vec<String> =
            req.path_filters.iter().map(|p| p.to_lowercase()).collect();

        // Pre-narrow via filename trigram index when any Literal term has >= 3 bytes.
        let candidates: Option<Vec<u32>> = if !query_tris.is_empty() {
            query_tris.sort_unstable();
            query_tris.dedup();

            let mut lists = Vec::with_capacity(query_tris.len());
            for tri in query_tris {
                let Some(bytes) = self.postings.get(&tri) else {
                    return Ok((0, Vec::new()));
                };
                lists.push(bytes.as_slice());
            }
            lists.sort_unstable_by_key(|b| b.len());

            let mut acc = decode_postings(lists[0]);
            for bytes in &lists[1..] {
                if acc.is_empty() {
                    break;
                }
                intersect_sorted_with_encoded(&mut acc, bytes);
            }
            if acc.is_empty() {
                return Ok((0, Vec::new()));
            }
            Some(acc)
        } else {
            None
        };

        let eval_doc = |raw_id: u32| -> Option<NameHit> {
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

            let name_lower = self.name_lower(doc_id);
            if !excluded_lower.is_empty() {
                let lower_bytes = name_lower.as_bytes();
                for (_, finder) in &excluded_lower {
                    if finder.find(lower_bytes).is_some() {
                        return None;
                    }
                }
            }

            let name_orig = self.name_orig(doc_id);
            let mut base_score = if compiled_terms.is_empty() {
                SCORE_SUBSTRING
            } else {
                0u32
            };
            for term in &compiled_terms {
                let s = term.match_score(name_orig, name_lower)?;
                if s > base_score {
                    base_score = s;
                }
            }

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
}
