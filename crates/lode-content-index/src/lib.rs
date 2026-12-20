//! Delta-varint trigram content index and exact match verifier for Lode.
//!
//! The multiply-xorshift [`TrigramHasher`] is adapted from `microsoft/tgrep`
//! (MIT License, copyright Microsoft Corporation / Shengyu Fu).

pub mod verify;

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, Hasher};

use lode_core::{DocId, TrigramPlan, pack_trigram_lower};

pub use verify::{CompiledMatcher, ContentMatcher, ContentTerm};

/// Fast multiply-xorshift hasher tuned for 24-bit packed trigram keys.
///
/// Adapted from `microsoft/tgrep` (MIT License, copyright Microsoft Corporation
/// / Shengyu Fu).
#[derive(Debug, Default, Clone, Copy)]
pub struct TrigramHasher(u64);

impl Hasher for TrigramHasher {
    #[inline]
    fn write_u32(&mut self, i: u32) {
        let mixed = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.0 = mixed ^ (mixed >> 32);
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (b as u64);
        }
        self.0 = h ^ (h >> 32);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

/// `BuildHasher` producing [`TrigramHasher`] instances.
#[derive(Debug, Default, Clone, Copy)]
pub struct BuildTrigramHasher;

impl BuildHasher for BuildTrigramHasher {
    type Hasher = TrigramHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        TrigramHasher::default()
    }
}

/// Encode an unsigned 32-bit integer using LEB128 varint encoding.
#[inline]
pub fn write_varint(out: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        out.push(((value as u8) & 0x7F) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Decode an unsigned 32-bit integer using LEB128 varint encoding.
///
/// Returns `None` on truncated input or 32-bit overflow so corrupt posting
/// lists can never panic.
#[inline]
pub fn read_varint(bytes: &[u8], pos: &mut usize) -> Option<u32> {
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

fn encode_postings(ids: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ids.len());
    let mut prev = 0u32;
    for &id in ids {
        write_varint(&mut out, id - prev);
        prev = id;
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

fn intersect_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().min(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out
}

fn union_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    let mut out = Vec::with_capacity(a.len().max(b.len()));
    let (mut i, mut j) = (0usize, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Less => {
                out.push(a[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                out.push(b[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                out.push(a[i]);
                i += 1;
                j += 1;
            }
        }
    }
    out.extend_from_slice(&a[i..]);
    out.extend_from_slice(&b[j..]);
    out
}

fn extract_trigrams_into(bytes: &[u8], set: &mut HashSet<u32, BuildTrigramHasher>) {
    if bytes.len() < 3 {
        return;
    }
    for w in bytes.windows(3) {
        set.insert(pack_trigram_lower(w[0], w[1], w[2]));
    }
}

/// Result of querying the trigram index with a [`TrigramPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateSet {
    All,
    Ids(Vec<u32>),
}

/// Delta-varint compressed trigram inverted index.
///
/// Documents are best indexed in strictly monotonic [`DocId`] order for O(1)
/// amortized appends, though duplicate or out-of-order IDs are handled safely.
#[derive(Debug, Default)]
pub struct ContentIndex {
    postings: HashMap<u32, Vec<u8>, BuildTrigramHasher>,
    last_doc: HashMap<u32, u32, BuildTrigramHasher>,
    indexed_docs: Vec<DocId>,
}

impl ContentIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Extract unique ASCII-lowercased trigrams from `text` and record `doc_id`.
    ///
    /// For non-ASCII text, full Unicode-lowercased trigrams are also indexed so
    /// Unicode case-insensitive queries remain sound.
    pub fn index_text(&mut self, doc_id: DocId, text: &str) {
        let raw_id = doc_id.0;
        let mut tris: HashSet<u32, BuildTrigramHasher> = HashSet::default();
        extract_trigrams_into(text.as_bytes(), &mut tris);
        if !text.is_ascii() {
            let lower = text.to_lowercase();
            extract_trigrams_into(lower.as_bytes(), &mut tris);
        }

        for tri in tris {
            match self.last_doc.get(&tri).copied() {
                None => {
                    let list = self.postings.entry(tri).or_default();
                    write_varint(list, raw_id);
                    self.last_doc.insert(tri, raw_id);
                }
                Some(prev) if raw_id > prev => {
                    let list = self.postings.entry(tri).or_default();
                    write_varint(list, raw_id - prev);
                    self.last_doc.insert(tri, raw_id);
                }
                Some(prev) if raw_id == prev => {
                    // Already indexed as the tail entry; skip duplicate.
                }
                Some(_prev) => {
                    // Out-of-order doc_id: decode, binary-insert if absent, re-encode.
                    let list = self.postings.entry(tri).or_default();
                    let mut ids = decode_postings(list);
                    if let Err(pos) = ids.binary_search(&raw_id) {
                        ids.insert(pos, raw_id);
                        *list = encode_postings(&ids);
                    }
                }
            }
        }

        match self.indexed_docs.last().copied() {
            None => self.indexed_docs.push(doc_id),
            Some(last) if doc_id > last => self.indexed_docs.push(doc_id),
            Some(last) if doc_id == last => {}
            Some(_) => {
                if let Err(pos) = self.indexed_docs.binary_search(&doc_id) {
                    self.indexed_docs.insert(pos, doc_id);
                }
            }
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.indexed_docs.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.indexed_docs.is_empty()
    }

    #[inline]
    pub fn unique_trigrams(&self) -> usize {
        self.postings.len()
    }

    #[inline]
    pub fn indexed_docs(&self) -> &[DocId] {
        &self.indexed_docs
    }

    /// Evaluate a [`TrigramPlan`] against the inverted index.
    pub fn candidates(&self, plan: &TrigramPlan) -> CandidateSet {
        match plan {
            TrigramPlan::MatchAll => CandidateSet::All,
            TrigramPlan::And(tris) => {
                if tris.is_empty() {
                    return CandidateSet::All;
                }
                let mut lists = Vec::with_capacity(tris.len());
                for &tri in tris {
                    let Some(bytes) = self.postings.get(&tri) else {
                        return CandidateSet::Ids(Vec::new());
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
                CandidateSet::Ids(acc)
            }
            TrigramPlan::All(plans) => {
                let mut acc: Option<Vec<u32>> = None;
                for child in plans {
                    match self.candidates(child) {
                        CandidateSet::All => {}
                        CandidateSet::Ids(ids) => {
                            if ids.is_empty() {
                                return CandidateSet::Ids(Vec::new());
                            }
                            acc = match acc {
                                None => Some(ids),
                                Some(prev) => {
                                    let next = intersect_sorted(&prev, &ids);
                                    if next.is_empty() {
                                        return CandidateSet::Ids(Vec::new());
                                    }
                                    Some(next)
                                }
                            };
                        }
                    }
                }
                acc.map_or(CandidateSet::All, CandidateSet::Ids)
            }
            TrigramPlan::Or(plans) => {
                if plans.is_empty() {
                    return CandidateSet::Ids(Vec::new());
                }
                let mut acc = Vec::new();
                for child in plans {
                    match self.candidates(child) {
                        CandidateSet::All => return CandidateSet::All,
                        CandidateSet::Ids(ids) => {
                            if acc.is_empty() {
                                acc = ids;
                            } else if !ids.is_empty() {
                                acc = union_sorted(&acc, &ids);
                            }
                        }
                    }
                }
                CandidateSet::Ids(acc)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lode_core::{LodeError, MatchLocation};

    fn trigrams_for(s: &str) -> Vec<u32> {
        let bytes = s.as_bytes();
        if bytes.len() < 3 {
            return Vec::new();
        }
        let mut tris: Vec<u32> = bytes
            .windows(3)
            .map(|w| pack_trigram_lower(w[0], w[1], w[2]))
            .collect();
        tris.sort_unstable();
        tris.dedup();
        tris
    }

    #[test]
    fn varint_roundtrip_and_corrupt_inputs() {
        let values = [
            0u32,
            1,
            127,
            128,
            16_383,
            16_384,
            2_097_151,
            2_097_152,
            268_435_455,
            268_435_456,
            u32::MAX - 1,
            u32::MAX,
        ];
        let mut buf = Vec::new();
        for &v in &values {
            write_varint(&mut buf, v);
        }
        let mut pos = 0;
        for &expected in &values {
            assert_eq!(read_varint(&buf, &mut pos), Some(expected));
        }
        assert_eq!(pos, buf.len());
        assert_eq!(read_varint(&buf, &mut pos), None);

        // Truncated continuation byte
        let mut pos = 0;
        assert_eq!(read_varint(&[0x80], &mut pos), None);

        // 5th byte overflow (> u32::MAX)
        let mut pos = 0;
        assert_eq!(read_varint(&[0xFF, 0xFF, 0xFF, 0xFF, 0x10], &mut pos), None);

        // 6 bytes of continuation
        let mut pos = 0;
        assert_eq!(
            read_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01], &mut pos),
            None
        );
    }

    #[test]
    fn trigram_hasher_deterministic_and_mixed() {
        let mut h1 = TrigramHasher::default();
        h1.write_u32(pack_trigram_lower(b'a', b'b', b'c'));
        let mut h2 = TrigramHasher::default();
        h2.write_u32(pack_trigram_lower(b'A', b'B', b'C'));
        let mut h3 = TrigramHasher::default();
        h3.write_u32(pack_trigram_lower(b'a', b'b', b'd'));
        assert_eq!(h1.finish(), h2.finish());
        assert_ne!(h1.finish(), h3.finish());
    }

    #[test]
    fn candidates_and_all_or_match_all() {
        let mut idx = ContentIndex::new();
        idx.index_text(DocId(0), "alpha beta gamma");
        idx.index_text(DocId(1), "beta delta");
        idx.index_text(DocId(2), "gamma omega");
        idx.index_text(DocId(3), "alpha omega");

        assert_eq!(idx.len(), 4);
        assert!(!idx.is_empty());
        assert!(idx.unique_trigrams() > 0);
        assert_eq!(
            idx.indexed_docs(),
            &[DocId(0), DocId(1), DocId(2), DocId(3)]
        );

        assert_eq!(idx.candidates(&TrigramPlan::MatchAll), CandidateSet::All);

        let p_alpha = TrigramPlan::And(trigrams_for("alpha"));
        let p_omega = TrigramPlan::And(trigrams_for("omega"));
        let p_beta = TrigramPlan::And(trigrams_for("beta"));
        let p_missing = TrigramPlan::And(trigrams_for("zzzzz"));

        assert_eq!(idx.candidates(&p_alpha), CandidateSet::Ids(vec![0, 3]));
        assert_eq!(idx.candidates(&p_missing), CandidateSet::Ids(vec![]));

        assert_eq!(
            idx.candidates(&TrigramPlan::All(vec![
                p_alpha.clone(),
                p_omega.clone(),
                TrigramPlan::MatchAll,
            ])),
            CandidateSet::Ids(vec![3])
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::Or(vec![p_alpha.clone(), p_beta.clone()])),
            CandidateSet::Ids(vec![0, 1, 3])
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::Or(vec![p_alpha, TrigramPlan::MatchAll])),
            CandidateSet::All
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::Or(vec![])),
            CandidateSet::Ids(vec![])
        );
    }

    #[test]
    fn duplicate_and_out_of_order_doc_ids_handled_safely() {
        let mut idx = ContentIndex::new();
        idx.index_text(DocId(10), "hello world");
        idx.index_text(DocId(2), "hello rust");
        idx.index_text(DocId(10), "hello world again");
        idx.index_text(DocId(5), "world peace");

        assert_eq!(idx.len(), 3);
        assert_eq!(
            idx.candidates(&TrigramPlan::And(trigrams_for("hello"))),
            CandidateSet::Ids(vec![2, 10])
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::And(trigrams_for("world"))),
            CandidateSet::Ids(vec![5, 10])
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::And(trigrams_for("again"))),
            CandidateSet::Ids(vec![10])
        );
    }

    #[test]
    fn verify_utf8_snippet_slicing_emoji_cjk_accents() {
        let prefix = "日本語テスト🚀✨🔥 ".repeat(15);
        let suffix = " café naïve résumé 🎉🎯".repeat(15);
        let text = format!("{prefix}TARGET_TOKEN{suffix}");
        let matcher = ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: "target_token".into(),
                case_sensitive: false,
                whole_word: true,
            }],
            excluded_terms: vec![],
        }
        .compile()
        .unwrap();

        let matches = matcher.verify_text(&text, 5);
        assert_eq!(matches.len(), 1);
        let m = &matches[0];
        assert!(m.snippet.chars().count() <= 200);
        assert_eq!(&m.snippet[m.match_start..m.match_end], "TARGET_TOKEN");
        assert!(matches!(m.location, MatchLocation::Line { line: 1, .. }));
    }

    #[test]
    fn verify_multi_term_and_phrase_negation_case_whole_word_regex() {
        let text = "Line one: alpha beta\nLine two: AlphaGamma\nLine three: exact phrase here\nLine four: num=42\n";

        // Multi-term AND across different lines
        let m = ContentMatcher {
            terms: vec![
                ContentTerm::Literal {
                    text: "alpha".into(),
                    case_sensitive: false,
                    whole_word: true,
                },
                ContentTerm::Literal {
                    text: "phrase".into(),
                    case_sensitive: true,
                    whole_word: true,
                },
            ],
            excluded_terms: vec![],
        }
        .compile()
        .unwrap();
        let hits = m.verify_text(text, 10);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].location, MatchLocation::Line { line: 1, col: 11 });
        assert_eq!(
            &hits[0].snippet[hits[0].match_start..hits[0].match_end],
            "alpha"
        );
        assert_eq!(hits[1].location, MatchLocation::Line { line: 3, col: 19 });
        assert_eq!(
            &hits[1].snippet[hits[1].match_start..hits[1].match_end],
            "phrase"
        );

        // Negation rejects entire document
        let neg = ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: "alpha".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            excluded_terms: vec!["NUM=42".into()],
        }
        .compile()
        .unwrap();
        assert!(neg.verify_text(text, 10).is_empty());

        // Case sensitive
        let cs = ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: "AlphaGamma".into(),
                case_sensitive: true,
                whole_word: false,
            }],
            excluded_terms: vec![],
        }
        .compile()
        .unwrap();
        assert_eq!(cs.verify_text(text, 10).len(), 1);

        // Multi-line regex
        let re = ContentMatcher {
            terms: vec![ContentTerm::Regex {
                pattern: r"here\nLine four: num=\d+".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            excluded_terms: vec![],
        }
        .compile()
        .unwrap();
        let hits = re.verify_text(text, 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location, MatchLocation::Line { line: 3, col: 26 });
        assert!(hits[0].match_end <= hits[0].snippet.len());
        assert_eq!(
            &hits[0].snippet[hits[0].match_start..hits[0].match_end],
            "here\nLine four: num=42"
        );

        // Invalid regex returns LodeError::InvalidRegex
        let bad = ContentMatcher {
            terms: vec![ContentTerm::Regex {
                pattern: "(unclosed".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            excluded_terms: vec![],
        }
        .compile();
        assert!(matches!(bad, Err(LodeError::InvalidRegex { .. })));
    }

    #[test]
    fn parity_with_brute_force_over_500_docs() {
        let mut idx = ContentIndex::new();
        let mut docs: Vec<String> = Vec::with_capacity(500);

        let vocab = [
            "invoice",
            "Invoice",
            "quarterly",
            "summary",
            "alpha_beta",
            "alpha",
            "rust",
            "café",
            "CAFÉ",
            "🚀launch",
            "forbidden",
            "token123",
            "exact phrase",
            "kernel",
            "driver",
            "memory",
        ];

        let mut seed: u64 = 0xCAFE_BABE_9876_5432;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for i in 0..500u32 {
            let mut lines = Vec::new();
            let n_lines = 2 + (next_u64() % 5) as usize;
            for l in 0..n_lines {
                let w1 = vocab[(next_u64() as usize) % vocab.len()];
                let w2 = vocab[(next_u64() as usize) % vocab.len()];
                lines.push(format!("doc{i} line{l}: {w1} and {w2}"));
            }
            let text = lines.join("\n");
            idx.index_text(DocId(i), &text);
            docs.push(text);
        }

        let cases = [
            (
                TrigramPlan::And(trigrams_for("invoice")),
                ContentMatcher {
                    terms: vec![ContentTerm::Literal {
                        text: "invoice".into(),
                        case_sensitive: false,
                        whole_word: true,
                    }],
                    excluded_terms: vec![],
                },
            ),
            (
                TrigramPlan::And(trigrams_for("Invoice")),
                ContentMatcher {
                    terms: vec![ContentTerm::Literal {
                        text: "Invoice".into(),
                        case_sensitive: true,
                        whole_word: true,
                    }],
                    excluded_terms: vec![],
                },
            ),
            (
                TrigramPlan::All(vec![
                    TrigramPlan::And(trigrams_for("quarterly")),
                    TrigramPlan::And(trigrams_for("summary")),
                ]),
                ContentMatcher {
                    terms: vec![
                        ContentTerm::Literal {
                            text: "quarterly".into(),
                            case_sensitive: false,
                            whole_word: true,
                        },
                        ContentTerm::Literal {
                            text: "summary".into(),
                            case_sensitive: false,
                            whole_word: true,
                        },
                    ],
                    excluded_terms: vec!["forbidden".into()],
                },
            ),
            (
                TrigramPlan::And(trigrams_for("exact phrase")),
                ContentMatcher {
                    terms: vec![ContentTerm::Literal {
                        text: "exact phrase".into(),
                        case_sensitive: false,
                        whole_word: false,
                    }],
                    excluded_terms: vec![],
                },
            ),
            (
                TrigramPlan::And(trigrams_for("café")),
                ContentMatcher {
                    terms: vec![ContentTerm::Literal {
                        text: "café".into(),
                        case_sensitive: false,
                        whole_word: false,
                    }],
                    excluded_terms: vec![],
                },
            ),
            (
                TrigramPlan::Or(vec![
                    TrigramPlan::And(trigrams_for("kernel")),
                    TrigramPlan::And(trigrams_for("driver")),
                ]),
                ContentMatcher {
                    terms: vec![ContentTerm::Regex {
                        pattern: r"(kernel|driver)\s+and\s+\w+".into(),
                        case_sensitive: false,
                        whole_word: false,
                    }],
                    excluded_terms: vec![],
                },
            ),
        ];

        for (ci, (plan, matcher_spec)) in cases.iter().enumerate() {
            let compiled = matcher_spec.compile().unwrap();
            let candidate_ids: Vec<u32> = match idx.candidates(plan) {
                CandidateSet::All => (0..docs.len() as u32).collect(),
                CandidateSet::Ids(ids) => ids,
            };

            let mut indexed_hits: Vec<u32> = candidate_ids
                .into_iter()
                .filter(|&id| !compiled.verify_text(&docs[id as usize], 3).is_empty())
                .collect();
            indexed_hits.sort_unstable();

            let brute_hits: Vec<u32> = docs
                .iter()
                .enumerate()
                .filter(|(_, text)| !compiled.verify_text(text, 3).is_empty())
                .map(|(i, _)| i as u32)
                .collect();

            assert!(
                !brute_hits.is_empty(),
                "case #{ci} should match at least one doc"
            );
            assert_eq!(indexed_hits, brute_hits, "parity mismatch in case #{ci}");
        }
    }
}
