//! Exact match verification and UTF-8-safe snippet extraction for content hits.

use lode_core::text::{
    REGEX_DFA_SIZE_LIMIT, REGEX_NEST_LIMIT, REGEX_SIZE_LIMIT, has_whole_word_boundary,
};
use lode_core::{ContentMatch, ExtractedDocument, LodeError, MatchLocation, Result};
use memchr::{memchr, memchr_iter, memmem, memrchr};
use regex::{Regex, RegexBuilder};

const MAX_SNIPPET_CHARS: usize = 200;

/// A single positive term in a content search query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentTerm {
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

/// Uncompiled content matcher holding positive and excluded terms.
///
/// When `term_groups` is non-empty it is evaluated as an OR of AND groups:
/// a document matches if no excluded term matches AND at least one group has
/// all of its terms match. When `term_groups` is empty, `terms` is treated as
/// a single AND group for backward compatibility.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContentMatcher {
    pub terms: Vec<ContentTerm>,
    pub term_groups: Vec<Vec<ContentTerm>>,
    pub excluded_terms: Vec<String>,
    pub excluded_case_sensitive: bool,
}

enum CompiledTerm {
    Empty,
    LiteralCaseSensitive {
        finder: Box<memmem::Finder<'static>>,
        needle_len: usize,
        whole_word: bool,
    },
    Regex {
        regex: Regex,
        whole_word: bool,
    },
}

/// Pre-compiled content matcher safe to share across parallel worker threads.
pub struct CompiledMatcher {
    groups: Vec<Vec<CompiledTerm>>,
    excluded: Vec<Regex>,
}

impl CompiledTerm {
    fn collect_matches(&self, text: &str, cap: usize, out: &mut Vec<(usize, usize)>) -> bool {
        let mut found_any = false;
        match self {
            Self::Empty => return false,
            Self::LiteralCaseSensitive {
                finder,
                needle_len,
                whole_word,
            } => {
                let bytes = text.as_bytes();
                let mut offset = 0usize;
                let mut collected = 0usize;
                while let Some(rel) = finder.find(&bytes[offset..]) {
                    let start = offset + rel;
                    let end = start + *needle_len;
                    if text.is_char_boundary(start)
                        && text.is_char_boundary(end)
                        && (!*whole_word || has_whole_word_boundary(text, start, end))
                    {
                        found_any = true;
                        if collected < cap {
                            out.push((start, end));
                            collected += 1;
                        }
                        if collected >= cap {
                            break;
                        }
                    }
                    let step = text[start..].chars().next().map_or(1, char::len_utf8);
                    offset = start + step;
                    if offset >= bytes.len() {
                        break;
                    }
                }
            }
            Self::Regex { regex, whole_word } => {
                let mut collected = 0usize;
                for m in regex.find_iter(text) {
                    if *whole_word && !has_whole_word_boundary(text, m.start(), m.end()) {
                        continue;
                    }
                    found_any = true;
                    if collected < cap {
                        out.push((m.start(), m.end()));
                        collected += 1;
                    }
                    if collected >= cap {
                        break;
                    }
                }
            }
        }
        found_any
    }
}

fn compile_term(term: &ContentTerm) -> Result<CompiledTerm> {
    match term {
        ContentTerm::Literal {
            text,
            case_sensitive,
            whole_word,
        } => {
            if text.is_empty() {
                Ok(CompiledTerm::Empty)
            } else if *case_sensitive {
                Ok(CompiledTerm::LiteralCaseSensitive {
                    finder: Box::new(memmem::Finder::new(text.as_bytes()).into_owned()),
                    needle_len: text.len(),
                    whole_word: *whole_word,
                })
            } else {
                let escaped = regex::escape(text);
                let regex = RegexBuilder::new(&escaped)
                    .case_insensitive(true)
                    .size_limit(REGEX_SIZE_LIMIT)
                    .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                    .nest_limit(REGEX_NEST_LIMIT)
                    .build()
                    .map_err(|e| LodeError::InvalidRegex {
                        pattern: text.clone(),
                        message: e.to_string(),
                    })?;
                Ok(CompiledTerm::Regex {
                    regex,
                    whole_word: *whole_word,
                })
            }
        }
        ContentTerm::Regex {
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
            Ok(CompiledTerm::Regex {
                regex,
                whole_word: *whole_word,
            })
        }
    }
}

impl ContentMatcher {
    /// Pre-compile all positive and excluded terms once before scanning files.
    pub fn compile(&self) -> Result<CompiledMatcher> {
        let mut groups = Vec::new();
        if !self.term_groups.is_empty() {
            for group in &self.term_groups {
                if group.is_empty() {
                    continue;
                }
                let mut compiled_group = Vec::with_capacity(group.len());
                for term in group {
                    compiled_group.push(compile_term(term)?);
                }
                groups.push(compiled_group);
            }
        } else if !self.terms.is_empty() {
            let mut compiled_group = Vec::with_capacity(self.terms.len());
            for term in &self.terms {
                compiled_group.push(compile_term(term)?);
            }
            groups.push(compiled_group);
        }

        let mut excluded = Vec::new();
        for excl in &self.excluded_terms {
            if excl.is_empty() {
                continue;
            }
            let escaped = regex::escape(excl);
            let regex = RegexBuilder::new(&escaped)
                .case_insensitive(!self.excluded_case_sensitive)
                .size_limit(REGEX_SIZE_LIMIT)
                .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
                .nest_limit(REGEX_NEST_LIMIT)
                .build()
                .map_err(|e| LodeError::InvalidRegex {
                    pattern: excl.clone(),
                    message: e.to_string(),
                })?;
            excluded.push(regex);
        }

        Ok(CompiledMatcher { groups, excluded })
    }
}

#[inline]
fn line_end_at(bytes: &[u8], from: usize) -> usize {
    let raw_end = memchr(b'\n', &bytes[from..]).map_or(bytes.len(), |rel| from + rel);
    if raw_end > from && bytes[raw_end - 1] == b'\r' {
        raw_end - 1
    } else {
        raw_end
    }
}

#[inline]
fn step_back_chars(text: &str, start: usize, bound: usize, count: usize) -> usize {
    if count == 0 || start <= bound {
        return start.max(bound);
    }
    let mut pos = start;
    let mut remaining = count;
    for (idx, _) in text[bound..start].char_indices().rev() {
        pos = bound + idx;
        remaining -= 1;
        if remaining == 0 {
            break;
        }
    }
    pos
}

#[inline]
fn step_forward_chars(text: &str, start: usize, bound: usize, count: usize) -> usize {
    if count == 0 || start >= bound {
        return start.min(bound);
    }
    let mut pos = start;
    let mut remaining = count;
    for (idx, ch) in text[start..bound].char_indices() {
        pos = start + idx + ch.len_utf8();
        remaining -= 1;
        if remaining == 0 {
            break;
        }
    }
    pos
}

fn build_snippet(
    text: &str,
    m_start: usize,
    m_end: usize,
    line_start: usize,
) -> (String, usize, usize) {
    let bytes = text.as_bytes();
    let base_start = line_start;
    let base_end = line_end_at(bytes, m_end.max(line_start)).max(m_end);
    let base_slice = &text[base_start..base_end];
    let base_chars = base_slice.chars().count();

    let (mut win_start, mut win_end) = if base_chars <= MAX_SNIPPET_CHARS {
        (base_start, base_end)
    } else {
        let match_chars = text[m_start..m_end].chars().count();
        if match_chars >= MAX_SNIPPET_CHARS {
            let end = step_forward_chars(text, m_start, base_end, MAX_SNIPPET_CHARS);
            return (text[m_start..end].to_owned(), 0, end - m_start);
        }
        let budget = MAX_SNIPPET_CHARS - match_chars;
        let before_target = budget / 2;
        let after_target = budget - before_target;

        let mut ws = step_back_chars(text, m_start, base_start, before_target);
        let mut we = step_forward_chars(text, m_end, base_end, after_target);

        let before_used = text[ws..m_start].chars().count();
        let after_used = text[m_end..we].chars().count();
        if before_used < before_target {
            we = step_forward_chars(text, we, base_end, before_target - before_used);
        } else if after_used < after_target {
            ws = step_back_chars(text, ws, base_start, after_target - after_used);
        }
        (ws, we)
    };

    // Trim leading/trailing whitespace outside the matched span.
    while win_start < m_start {
        let Some(ch) = text[win_start..m_start].chars().next() else {
            break;
        };
        if !ch.is_whitespace() {
            break;
        }
        win_start += ch.len_utf8();
    }
    while win_end > m_end {
        let Some(ch) = text[m_end..win_end].chars().next_back() else {
            break;
        };
        if !ch.is_whitespace() {
            break;
        }
        win_end -= ch.len_utf8();
    }

    let snippet = text[win_start..win_end].to_owned();
    let match_start = m_start - win_start;
    let match_end = m_end.min(win_end) - win_start;
    (snippet, match_start, match_end)
}

impl CompiledMatcher {
    fn collect_chosen_spans(&self, text: &str, max_matches: usize) -> Vec<(usize, usize)> {
        for excl in &self.excluded {
            if excl.is_match(text) {
                return Vec::new();
            }
        }
        if self.groups.is_empty() || max_matches == 0 {
            return Vec::new();
        }

        let per_term_cap = max_matches.max(1);
        let mut matched_groups: Vec<Vec<Vec<(usize, usize)>>> = Vec::new();
        for group in &self.groups {
            let mut per_term_spans: Vec<Vec<(usize, usize)>> = Vec::with_capacity(group.len());
            let mut all_matched = true;
            for term in group {
                let mut local = Vec::new();
                if !term.collect_matches(text, per_term_cap, &mut local) {
                    all_matched = false;
                    break;
                }
                per_term_spans.push(local);
            }
            if all_matched {
                matched_groups.push(per_term_spans);
            }
        }

        if matched_groups.is_empty() {
            return Vec::new();
        }

        // Reserve one span per distinct matched term in the winning group first
        // (and then from any other matching groups) so later terms are not
        // crowded out by frequent earlier terms.
        let mut chosen: Vec<(usize, usize)> = Vec::with_capacity(max_matches);
        for per_term_spans in &matched_groups {
            for local in per_term_spans {
                if chosen.len() >= max_matches {
                    break;
                }
                if let Some(&first) = local.first()
                    && !chosen.contains(&first)
                {
                    chosen.push(first);
                }
            }
            if chosen.len() >= max_matches {
                break;
            }
        }
        if chosen.len() < max_matches {
            let mut rest: Vec<(usize, usize)> =
                matched_groups.into_iter().flatten().flatten().collect();
            rest.sort_unstable();
            rest.dedup();
            for span in rest {
                if chosen.len() >= max_matches {
                    break;
                }
                if !chosen.contains(&span) {
                    chosen.push(span);
                }
            }
        }
        chosen.sort_unstable();
        chosen
    }

    /// Verify `text` against all excluded and positive term groups, returning
    /// up to `max_matches` UTF-8-safe context snippets with 1-based line/column
    /// positions.
    pub fn verify_text(&self, text: &str, max_matches: usize) -> Vec<ContentMatch> {
        let spans = self.collect_chosen_spans(text, max_matches);
        if spans.is_empty() {
            return Vec::new();
        }

        let bytes = text.as_bytes();
        let mut results = Vec::with_capacity(spans.len());
        let mut last_byte = 0usize;
        let mut line = 1u32;
        let mut line_start = 0usize;

        for (m_start, m_end) in spans {
            if m_start > last_byte {
                let slice = &bytes[last_byte..m_start];
                let newlines = memchr_iter(b'\n', slice).count();
                if newlines > 0 {
                    line = line.saturating_add(u32::try_from(newlines).unwrap_or(u32::MAX));
                    if let Some(rel) = memrchr(b'\n', slice) {
                        line_start = last_byte + rel + 1;
                    }
                }
                last_byte = m_start;
            }
            let col = 1u32.saturating_add(
                u32::try_from(text[line_start..m_start].chars().count()).unwrap_or(u32::MAX),
            );
            let (snippet, match_start, match_end) = build_snippet(text, m_start, m_end, line_start);
            results.push(ContentMatch {
                location: MatchLocation::Line { line, col },
                snippet,
                match_start,
                match_end,
            });
        }

        results
    }

    /// Verify an [`ExtractedDocument`] against all excluded and positive term
    /// groups, resolving each match's [`MatchLocation`] from `doc.spans` when
    /// present or falling back to 1-based line/column positions otherwise.
    pub fn verify_document(
        &self,
        doc: &ExtractedDocument,
        max_matches: usize,
    ) -> Vec<ContentMatch> {
        if doc.spans.is_empty() {
            return self.verify_text(&doc.text, max_matches);
        }

        let spans = self.collect_chosen_spans(&doc.text, max_matches);
        if spans.is_empty() {
            return Vec::new();
        }

        let bytes = doc.text.as_bytes();
        let mut results = Vec::with_capacity(spans.len());
        for (m_start, m_end) in spans {
            let line_start = memrchr(b'\n', &bytes[..m_start]).map_or(0, |idx| idx + 1);
            let (snippet, match_start, match_end) =
                build_snippet(&doc.text, m_start, m_end, line_start);
            let span_idx = doc
                .spans
                .partition_point(|s| s.byte_offset <= m_start)
                .saturating_sub(1);
            let location = doc.spans[span_idx].location.clone();
            results.push(ContentMatch {
                location,
                snippet,
                match_start,
                match_end,
            });
        }

        results
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lode_core::ExtractedSpan;

    fn literal_matcher(text: &str) -> CompiledMatcher {
        ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: text.into(),
                case_sensitive: false,
                whole_word: false,
            }],
            ..Default::default()
        }
        .compile()
        .unwrap()
    }

    #[test]
    fn verify_document_empty_spans_delegates_to_verify_text() {
        let matcher = literal_matcher("needle");
        let doc = ExtractedDocument {
            text: "first line\nsecond needle here\n".into(),
            spans: Vec::new(),
        };
        assert_eq!(
            matcher.verify_document(&doc, 10),
            matcher.verify_text(&doc.text, 10)
        );
    }

    #[test]
    fn verify_document_resolves_pdf_xlsx_pptx_docx_spans_and_boundaries() {
        // PDF multi-page, including match starting exactly at page 2 boundary
        let p1 = "intro page one\nsecond line with target\n";
        let p2 = "target right at boundary\nand more";
        let pdf_doc = ExtractedDocument {
            text: format!("{p1}{p2}"),
            spans: vec![
                ExtractedSpan {
                    byte_offset: 0,
                    location: MatchLocation::PdfPage { page: 1 },
                },
                ExtractedSpan {
                    byte_offset: p1.len(),
                    location: MatchLocation::PdfPage { page: 2 },
                },
            ],
        };
        let matcher = literal_matcher("target");
        let hits = matcher.verify_document(&pdf_doc, 10);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].location, MatchLocation::PdfPage { page: 1 });
        assert_eq!(
            &hits[0].snippet[hits[0].match_start..hits[0].match_end],
            "target"
        );
        assert_eq!(hits[1].location, MatchLocation::PdfPage { page: 2 });
        assert_eq!(
            &hits[1].snippet[hits[1].match_start..hits[1].match_end],
            "target"
        );

        // XLSX, PPTX, DOCX mixed locations
        let s1 = "Summary Q1 target\n";
        let s2 = "Slide text target\n";
        let s3 = "Body paragraph target.";
        let mixed_doc = ExtractedDocument {
            text: format!("{s1}{s2}{s3}"),
            spans: vec![
                ExtractedSpan {
                    byte_offset: 0,
                    location: MatchLocation::XlsxCell {
                        sheet: "Sheet1".into(),
                        cell: "B2".into(),
                    },
                },
                ExtractedSpan {
                    byte_offset: s1.len(),
                    location: MatchLocation::PptxSlide { slide: 3 },
                },
                ExtractedSpan {
                    byte_offset: s1.len() + s2.len(),
                    location: MatchLocation::Paragraph { index: 7 },
                },
            ],
        };
        let hits = matcher.verify_document(&mixed_doc, 10);
        assert_eq!(hits.len(), 3);
        assert_eq!(
            hits[0].location,
            MatchLocation::XlsxCell {
                sheet: "Sheet1".into(),
                cell: "B2".into(),
            }
        );
        assert_eq!(hits[1].location, MatchLocation::PptxSlide { slide: 3 });
        assert_eq!(hits[2].location, MatchLocation::Paragraph { index: 7 });
    }

    #[test]
    fn verify_document_match_before_first_span_uses_first_span() {
        let doc = ExtractedDocument {
            text: "prefix target later".into(),
            spans: vec![ExtractedSpan {
                byte_offset: 10,
                location: MatchLocation::Paragraph { index: 0 },
            }],
        };
        let hits = literal_matcher("target").verify_document(&doc, 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location, MatchLocation::Paragraph { index: 0 });
    }

    #[test]
    fn verify_document_multiline_within_single_span() {
        let doc = ExtractedDocument {
            text: "alpha\nbeta needle gamma\ndelta".into(),
            spans: vec![ExtractedSpan {
                byte_offset: 0,
                location: MatchLocation::PdfPage { page: 4 },
            }],
        };
        let hits = literal_matcher("needle").verify_document(&doc, 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location, MatchLocation::PdfPage { page: 4 });
        assert_eq!(hits[0].snippet, "beta needle gamma");
        assert_eq!(
            &hits[0].snippet[hits[0].match_start..hits[0].match_end],
            "needle"
        );
    }

    #[test]
    fn verify_document_respects_excluded_terms() {
        let matcher = ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: "invoice".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            excluded_terms: vec!["draft".into()],
            ..Default::default()
        }
        .compile()
        .unwrap();

        let doc = ExtractedDocument {
            text: "invoice total\ndraft watermark".into(),
            spans: vec![
                ExtractedSpan {
                    byte_offset: 0,
                    location: MatchLocation::PdfPage { page: 1 },
                },
                ExtractedSpan {
                    byte_offset: 14,
                    location: MatchLocation::PdfPage { page: 2 },
                },
            ],
        };
        assert!(matcher.verify_document(&doc, 10).is_empty());
    }
}
