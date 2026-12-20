//! Sound regex HIR-to-trigram planner for Lode.
//!
//! The `regex-syntax` HIR-to-trigram decomposition concept is adapted from
//! `microsoft/tgrep` (MIT License, copyright Microsoft Corporation / Shengyu Fu).

use lode_core::text::REGEX_NEST_LIMIT;
use lode_core::{LodeError, Result, TrigramPlan, fold_ascii_lower, pack_trigram_lower};
use regex_syntax::ParserBuilder;
use regex_syntax::hir::{Class, Hir, HirKind};

use crate::parser::{ParsedQuery, QueryTerm};

/// Build a sound trigram plan for a literal string.
///
/// Index trigrams are always stored ASCII-lowercased (`pack_trigram_lower`),
/// so both case-sensitive and ASCII case-insensitive queries extract
/// ASCII-lowercased trigrams (a sound superset for exact verification).
/// Case-insensitive literals that are non-ASCII or contain `s`/`S`/`k`/`K`
/// (which fold to Unicode `\u{017F}` long s or `\u{212A}` Kelvin sign under
/// `regex` simple Unicode case folding) delegate to [`build_regex_plan`] on
/// the escaped literal so narrowing never drops a valid match.
pub fn build_literal_plan(literal: &str, case_insensitive: bool) -> TrigramPlan {
    if case_insensitive
        && (!literal.is_ascii()
            || literal
                .bytes()
                .any(|b| matches!(b, b's' | b'S' | b'k' | b'K')))
    {
        let escaped = regex_syntax::escape(literal);
        return build_regex_plan(&escaped, true).unwrap_or(TrigramPlan::MatchAll);
    }
    trigrams_from_bytes(literal.as_bytes())
}

/// Parse a regex pattern with `regex-syntax` and derive a sound trigram plan.
///
/// Every document matching the regex is guaranteed to satisfy the returned
/// [`TrigramPlan`]. Invalid regex patterns return [`LodeError::InvalidRegex`].
pub fn build_regex_plan(pattern: &str, case_insensitive: bool) -> Result<TrigramPlan> {
    let hir = ParserBuilder::new()
        .case_insensitive(case_insensitive)
        .nest_limit(REGEX_NEST_LIMIT)
        .build()
        .parse(pattern)
        .map_err(|err| LodeError::InvalidRegex {
            pattern: pattern.to_string(),
            message: err.to_string(),
        })?;
    Ok(hir_to_plan(&hir))
}

/// Combine all positive terms in a [`ParsedQuery`] into a trigram plan.
///
/// Outer `term_groups` are combined with logical OR and inner terms with
/// logical AND. If `term_groups` is empty, falls back to `parsed.terms` if
/// non-empty, otherwise returns [`TrigramPlan::MatchAll`].
pub fn build_query_plan(parsed: &ParsedQuery) -> Result<TrigramPlan> {
    if parsed.term_groups.is_empty() {
        if parsed.terms.is_empty() {
            return Ok(TrigramPlan::MatchAll);
        }
        return terms_to_plan(&parsed.terms);
    }

    let mut group_plans = Vec::with_capacity(parsed.term_groups.len());
    for group in &parsed.term_groups {
        group_plans.push(terms_to_plan(group)?);
    }
    Ok(TrigramPlan::or_all(group_plans))
}

fn terms_to_plan(terms: &[QueryTerm]) -> Result<TrigramPlan> {
    let mut plans = Vec::with_capacity(terms.len());
    for term in terms {
        let plan = match term {
            QueryTerm::Literal {
                text,
                case_sensitive,
                ..
            } => build_literal_plan(text, !case_sensitive),
            QueryTerm::Phrase {
                text,
                case_sensitive,
            } => build_literal_plan(text, !case_sensitive),
            QueryTerm::Regex {
                pattern,
                case_sensitive,
                ..
            } => build_regex_plan(pattern, !case_sensitive)?,
        };
        plans.push(plan);
    }
    Ok(TrigramPlan::and_all(plans))
}

fn trigrams_from_bytes(bytes: &[u8]) -> TrigramPlan {
    if bytes.len() < 3 {
        return TrigramPlan::MatchAll;
    }
    let mut trigrams: Vec<u32> = bytes
        .windows(3)
        .map(|w| pack_trigram_lower(w[0], w[1], w[2]))
        .collect();
    trigrams.sort_unstable();
    trigrams.dedup();
    TrigramPlan::And(trigrams)
}

fn flush_run(run: &mut Vec<u8>, plans: &mut Vec<TrigramPlan>) {
    if run.len() >= 3 {
        plans.push(trigrams_from_bytes(run));
    }
    run.clear();
}

/// If every member of `class` represents a single byte that folds under
/// `fold_ascii_lower` to the same value, return that folded byte.
///
/// Any non-ASCII Unicode scalar (such as Kelvin sign U+212A or long s U+017F)
/// returns `None` so case-insensitive lookups remain 100% sound.
fn single_folded_byte(class: &Class) -> Option<u8> {
    match class {
        Class::Unicode(uc) => {
            let mut expected: Option<u8> = None;
            for range in uc.ranges() {
                if !range.start().is_ascii() || !range.end().is_ascii() {
                    return None;
                }
                for b in (range.start() as u8)..=(range.end() as u8) {
                    let folded = fold_ascii_lower(b);
                    match expected {
                        None => expected = Some(folded),
                        Some(prev) if prev != folded => return None,
                        Some(_) => {}
                    }
                }
            }
            expected
        }
        Class::Bytes(bc) => {
            let mut expected: Option<u8> = None;
            for range in bc.ranges() {
                for b in range.start()..=range.end() {
                    let folded = fold_ascii_lower(b);
                    match expected {
                        None => expected = Some(folded),
                        Some(prev) if prev != folded => return None,
                        Some(_) => {}
                    }
                }
            }
            expected
        }
    }
}

fn collect_concat(parts: &[Hir], run: &mut Vec<u8>, plans: &mut Vec<TrigramPlan>) {
    for part in parts {
        match part.kind() {
            HirKind::Literal(lit) => {
                run.extend(lit.0.iter().copied().map(fold_ascii_lower));
            }
            HirKind::Class(class) => {
                if let Some(b) = single_folded_byte(class) {
                    run.push(b);
                } else {
                    flush_run(run, plans);
                }
            }
            HirKind::Capture(cap) => {
                collect_concat(std::slice::from_ref(&cap.sub), run, plans);
            }
            HirKind::Concat(inner) => {
                collect_concat(inner, run, plans);
            }
            _ => {
                flush_run(run, plans);
                let plan = hir_to_plan(part);
                if !plan.is_match_all() {
                    plans.push(plan);
                }
            }
        }
    }
}

fn hir_to_plan(hir: &Hir) -> TrigramPlan {
    match hir.kind() {
        HirKind::Literal(lit) => trigrams_from_bytes(&lit.0),
        HirKind::Concat(parts) => {
            let mut run = Vec::new();
            let mut plans = Vec::new();
            collect_concat(parts, &mut run, &mut plans);
            flush_run(&mut run, &mut plans);
            TrigramPlan::and_all(plans)
        }
        HirKind::Alternation(branches) => {
            TrigramPlan::or_all(branches.iter().map(hir_to_plan).collect())
        }
        HirKind::Repetition(rep) => {
            if rep.min >= 1 {
                hir_to_plan(&rep.sub)
            } else {
                TrigramPlan::MatchAll
            }
        }
        HirKind::Capture(cap) => hir_to_plan(&cap.sub),
        HirKind::Empty | HirKind::Look(_) | HirKind::Class(_) => TrigramPlan::MatchAll,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{QueryOptions, parse_query};
    use lode_core::{LodeError, pack_trigram_lower};
    use std::collections::HashSet;

    fn doc_trigrams(text: &str) -> HashSet<u32> {
        text.as_bytes()
            .windows(3)
            .map(|w| pack_trigram_lower(w[0], w[1], w[2]))
            .collect()
    }

    fn plan_matches(plan: &TrigramPlan, trigrams: &HashSet<u32>) -> bool {
        match plan {
            TrigramPlan::And(ts) => ts.iter().all(|t| trigrams.contains(t)),
            TrigramPlan::All(ps) => ps.iter().all(|p| plan_matches(p, trigrams)),
            TrigramPlan::Or(ps) => ps.iter().any(|p| plan_matches(p, trigrams)),
            TrigramPlan::MatchAll => true,
        }
    }

    fn tri(s: &str) -> u32 {
        let b = s.as_bytes();
        assert_eq!(b.len(), 3);
        pack_trigram_lower(b[0], b[1], b[2])
    }

    #[test]
    fn literal_shorter_than_three_bytes_is_match_all() {
        assert_eq!(build_literal_plan("", true), TrigramPlan::MatchAll);
        assert_eq!(build_literal_plan("a", false), TrigramPlan::MatchAll);
        assert_eq!(build_literal_plan("ab", true), TrigramPlan::MatchAll);
    }

    #[test]
    fn literal_uses_ascii_lowercased_trigrams_for_both_case_modes() {
        let ci = build_literal_plan("Hello", true);
        let cs = build_literal_plan("Hello", false);
        assert_eq!(ci, cs);

        let doc = doc_trigrams("say hello world");
        assert!(plan_matches(&ci, &doc));
        assert!(plan_matches(&cs, &doc));

        // Exact trigram values are ASCII-lowercased and deduplicated.
        let mut expected = vec![tri("hel"), tri("ell"), tri("llo")];
        expected.sort_unstable();
        assert_eq!(ci, TrigramPlan::And(expected));

        // Non-matching doc is filtered out.
        assert!(!plan_matches(&cs, &doc_trigrams("goodbye world")));
    }

    #[test]
    fn unicode_case_insensitive_literal_is_sound() {
        let plan = build_literal_plan("Café", true);
        assert!(plan_matches(&plan, &doc_trigrams("a nice café here")));
        assert!(plan_matches(&plan, &doc_trigrams("A NICE CAFÉ HERE")));
        assert!(plan_matches(&plan, &doc_trigrams("café")));

        let short_unicode = build_literal_plan("äöü", true);
        assert!(plan_matches(&short_unicode, &doc_trigrams("ÄÖÜ")));
        assert!(plan_matches(&short_unicode, &doc_trigrams("äöü")));
        assert_eq!(short_unicode, TrigramPlan::MatchAll);

        let sharp_s = build_literal_plan("Straße", true);
        assert!(plan_matches(&sharp_s, &doc_trigrams("STRASSE")));
        assert!(plan_matches(&sharp_s, &doc_trigrams("straße")));
    }

    #[test]
    fn unicode_case_sensitive_literal_extracts_exact_utf8_trigrams() {
        let plan = build_literal_plan("Café", false);
        assert!(plan_matches(&plan, &doc_trigrams("Café latte")));
        assert!(plan_matches(&plan, &doc_trigrams("café latte")));
        assert!(!plan_matches(&plan, &doc_trigrams("CAFÉ latte")));
    }

    #[test]
    fn regex_concat_and_capture_extract_trigrams() {
        let plan = build_regex_plan(r"(foo)\d+bar", false).unwrap();
        assert!(plan_matches(&plan, &doc_trigrams("x foo123bar y")));
        assert!(!plan_matches(&plan, &doc_trigrams("x baz123bar y")));
        assert!(!plan_matches(&plan, &doc_trigrams("x foo123qux y")));

        // Contiguous literals inside concat merge across node boundaries.
        let merged = build_regex_plan(r"a(b)c", false).unwrap();
        assert_eq!(merged, TrigramPlan::And(vec![tri("abc")]));
        assert!(plan_matches(&merged, &doc_trigrams("xxabcxx")));
        assert!(!plan_matches(&merged, &doc_trigrams("xxaxbxcxx")));
    }

    #[test]
    fn regex_alternation_builds_or_and_absorbs_match_all() {
        let plan = build_regex_plan("alpha|omega", true).unwrap();
        assert!(matches!(plan, TrigramPlan::Or(_)));
        assert!(plan_matches(&plan, &doc_trigrams("ALPHA")));
        assert!(plan_matches(&plan, &doc_trigrams("omega")));
        assert!(!plan_matches(&plan, &doc_trigrams("beta")));

        let absorbed = build_regex_plan("alpha|a", false).unwrap();
        assert_eq!(absorbed, TrigramPlan::MatchAll);
    }

    #[test]
    fn regex_repetition_plus_vs_star_and_question() {
        let plus = build_regex_plan("(hello)+", false).unwrap();
        assert!(!plus.is_match_all());
        assert!(plan_matches(&plus, &doc_trigrams("hello")));
        assert!(!plan_matches(&plus, &doc_trigrams("world")));

        let star = build_regex_plan("(hello)*", false).unwrap();
        assert_eq!(star, TrigramPlan::MatchAll);

        let opt = build_regex_plan("(hello)?", false).unwrap();
        assert_eq!(opt, TrigramPlan::MatchAll);

        let mixed = build_regex_plan("prefix(mid)?suffix", false).unwrap();
        assert!(plan_matches(&mixed, &doc_trigrams("prefixsuffix")));
        assert!(plan_matches(&mixed, &doc_trigrams("prefixmidsuffix")));
        assert!(!plan_matches(&mixed, &doc_trigrams("prefixonly")));
        assert!(!plan_matches(&mixed, &doc_trigrams("suffixonly")));
    }

    #[test]
    fn regex_case_insensitive_kelvin_and_long_s_are_sound() {
        let kelvin = build_regex_plan("kel", true).unwrap();
        assert!(plan_matches(&kelvin, &doc_trigrams("\u{212A}el")));

        let long_s = build_regex_plan("set", true).unwrap();
        assert!(plan_matches(&long_s, &doc_trigrams("\u{017F}et")));
    }

    #[test]
    fn malformed_regex_returns_invalid_regex_error() {
        let err = build_regex_plan("(unclosed", false).unwrap_err();
        assert!(
            matches!(err, LodeError::InvalidRegex { ref pattern, .. } if pattern == "(unclosed"),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn build_query_plan_combines_positive_terms_only() {
        let q = parse_query(
            r#"alpha "beta gamma" -excluded ext:rs path:src source:wsl"#,
            QueryOptions::default(),
        )
        .unwrap();
        let plan = build_query_plan(&q).unwrap();
        assert!(plan_matches(&plan, &doc_trigrams("alpha and beta gamma")));
        assert!(!plan_matches(&plan, &doc_trigrams("alpha only")));
        assert!(plan_matches(
            &plan,
            &doc_trigrams("alpha beta gamma excluded")
        ));

        let empty = parse_query("ext:rs -draft", QueryOptions::default()).unwrap();
        assert_eq!(build_query_plan(&empty).unwrap(), TrigramPlan::MatchAll);

        let bad_regex = parse_query("regex:[unclosed", QueryOptions::default()).unwrap();
        assert!(matches!(
            build_query_plan(&bad_regex),
            Err(LodeError::InvalidRegex { .. })
        ));
    }

    #[test]
    fn build_query_plan_handles_or_groups_and_fallback() {
        let q = parse_query("alpha beta OR gamma", QueryOptions::default()).unwrap();
        let plan = build_query_plan(&q).unwrap();
        assert!(plan_matches(&plan, &doc_trigrams("alpha and beta")));
        assert!(plan_matches(&plan, &doc_trigrams("only gamma here")));
        assert!(!plan_matches(&plan, &doc_trigrams("alpha only")));
        assert!(!plan_matches(&plan, &doc_trigrams("delta epsilon")));

        let absorbed = parse_query("alpha OR a", QueryOptions::default()).unwrap();
        assert_eq!(build_query_plan(&absorbed).unwrap(), TrigramPlan::MatchAll);

        let fallback = ParsedQuery {
            raw: "hello".into(),
            terms: vec![QueryTerm::Literal {
                text: "hello".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            term_groups: Vec::new(),
            excluded_terms: Vec::new(),
            extensions: Vec::new(),
            path_filters: Vec::new(),
            source_filters: Vec::new(),
            size_filters: Vec::new(),
            date_filters: Vec::new(),
            case_sensitive: false,
            whole_word: false,
        };
        let fb_plan = build_query_plan(&fallback).unwrap();
        assert!(plan_matches(&fb_plan, &doc_trigrams("say hello")));
        assert!(!plan_matches(&fb_plan, &doc_trigrams("goodbye")));

        let empty = ParsedQuery {
            terms: Vec::new(),
            ..fallback
        };
        assert_eq!(build_query_plan(&empty).unwrap(), TrigramPlan::MatchAll);
    }
}
