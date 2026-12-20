//! Plain-text-first query parser for Lode.

use std::time::{SystemTime, UNIX_EPOCH};

use lode_core::{DateFilter, Result, SizeFilter, SourceKind};

const MS_PER_HOUR: i64 = 3_600_000;
const MS_PER_DAY: i64 = 86_400_000;
const MS_PER_WEEK: i64 = 7 * MS_PER_DAY;
const KIB: u64 = 1024;

/// Options controlling how a raw query string is interpreted.
#[derive(Debug, Clone, Copy, Default)]
pub struct QueryOptions {
    pub case_sensitive: bool,
    pub whole_word: bool,
    pub regex: bool,
}

/// A single positive matching term extracted from a user query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryTerm {
    Literal {
        text: String,
        case_sensitive: bool,
        whole_word: bool,
    },
    Phrase {
        text: String,
        case_sensitive: bool,
    },
    Regex {
        pattern: String,
        case_sensitive: bool,
        whole_word: bool,
    },
}

/// Structured representation of a parsed Lode query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedQuery {
    pub raw: String,
    pub terms: Vec<QueryTerm>,
    /// Disjunctive normal form: outer `Vec` is OR, inner `Vec` is AND.
    /// When no `OR` operator is present, this has 0 or 1 group and `terms`
    /// mirrors `term_groups[0]` for backward compatibility.
    pub term_groups: Vec<Vec<QueryTerm>>,
    pub excluded_terms: Vec<String>,
    pub extensions: Vec<String>,
    pub path_filters: Vec<String>,
    pub source_filters: Vec<SourceKind>,
    pub size_filters: Vec<SizeFilter>,
    pub date_filters: Vec<DateFilter>,
    pub case_sensitive: bool,
    pub whole_word: bool,
}

enum TermItem {
    Term(QueryTerm),
    OrToken,
}

/// Parse a user query string into structured positive terms, exclusions, and filters,
/// resolving relative `date:`/`modified:` shortcuts against the current system clock.
pub fn parse_query(input: &str, opts: QueryOptions) -> Result<ParsedQuery> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    parse_query_at(input, opts, now_ms)
}

/// Parse a user query string with an explicit UTC epoch millisecond reference time.
pub fn parse_query_at(input: &str, opts: QueryOptions, now_ms: i64) -> Result<ParsedQuery> {
    let mut parsed = ParsedQuery {
        raw: input.to_string(),
        terms: Vec::new(),
        term_groups: Vec::new(),
        excluded_terms: Vec::new(),
        extensions: Vec::new(),
        path_filters: Vec::new(),
        source_filters: Vec::new(),
        size_filters: Vec::new(),
        date_filters: Vec::new(),
        case_sensitive: opts.case_sensitive,
        whole_word: opts.whole_word,
    };

    if opts.regex {
        if !input.is_empty() {
            let term = QueryTerm::Regex {
                pattern: input.to_string(),
                case_sensitive: opts.case_sensitive,
                whole_word: opts.whole_word,
            };
            parsed.terms.push(term.clone());
            parsed.term_groups.push(vec![term]);
        }
        return Ok(parsed);
    }

    let mut items: Vec<TermItem> = Vec::new();
    let mut rest = input;
    while !rest.is_empty() {
        rest = rest.trim_start();
        if rest.is_empty() {
            break;
        }

        if let Some(after_open) = rest.strip_prefix('"') {
            let (phrase, after) = read_quoted(after_open);
            rest = after;
            if !phrase.is_empty() {
                items.push(TermItem::Term(QueryTerm::Phrase {
                    text: phrase.to_string(),
                    case_sensitive: opts.case_sensitive,
                }));
            }
            continue;
        }

        if let Some(after_open) = rest.strip_prefix("-\"") {
            let (excluded, after) = read_quoted(after_open);
            rest = after;
            if !excluded.is_empty() {
                parsed.excluded_terms.push(excluded.to_string());
            }
            continue;
        }

        let (token, after) = read_token(rest);
        rest = after;
        match token {
            Token::QuotedPrefix { prefix, value, raw } => {
                if prefix.starts_with('-') {
                    if let Some(stripped) = raw.strip_prefix('-')
                        && !stripped.is_empty()
                    {
                        parsed.excluded_terms.push(stripped.to_string());
                    }
                } else {
                    apply_prefix(prefix, value, raw, opts, now_ms, &mut parsed, &mut items);
                }
            }
            Token::Plain(tok) => {
                if tok == "OR" {
                    items.push(TermItem::OrToken);
                } else if tok == "-" {
                    items.push(TermItem::Term(QueryTerm::Literal {
                        text: "-".to_string(),
                        case_sensitive: opts.case_sensitive,
                        whole_word: opts.whole_word,
                    }));
                } else if let Some(excluded) = tok.strip_prefix('-') {
                    parsed.excluded_terms.push(excluded.to_string());
                } else if let Some((prefix, value)) = tok.split_once(':') {
                    apply_prefix(prefix, value, tok, opts, now_ms, &mut parsed, &mut items);
                } else {
                    items.push(TermItem::Term(QueryTerm::Literal {
                        text: tok.to_string(),
                        case_sensitive: opts.case_sensitive,
                        whole_word: opts.whole_word,
                    }));
                }
            }
        }
    }

    parsed.term_groups = split_term_groups(items, opts);
    if let Some(first) = parsed.term_groups.first() {
        parsed.terms = first.clone();
    }

    Ok(parsed)
}

/// Split term items on standalone `OR` tokens only when immediately surrounded
/// by non-`OR` terms. Leading, trailing, or consecutive `OR` tokens degrade to
/// literal `"OR"` terms.
fn split_term_groups(items: Vec<TermItem>, opts: QueryOptions) -> Vec<Vec<QueryTerm>> {
    let mut groups = Vec::new();
    let mut current = Vec::new();
    let mut prev_was_term = false;
    let mut iter = items.into_iter().peekable();

    while let Some(item) = iter.next() {
        match item {
            TermItem::Term(term) => {
                current.push(term);
                prev_was_term = true;
            }
            TermItem::OrToken => {
                let next_is_term = matches!(iter.peek(), Some(TermItem::Term(_)));
                if prev_was_term && next_is_term {
                    groups.push(std::mem::take(&mut current));
                } else {
                    current.push(QueryTerm::Literal {
                        text: "OR".to_string(),
                        case_sensitive: opts.case_sensitive,
                        whole_word: opts.whole_word,
                    });
                }
                prev_was_term = false;
            }
        }
    }

    if !current.is_empty() {
        groups.push(current);
    }
    groups
}

enum Token<'a> {
    Plain(&'a str),
    QuotedPrefix {
        prefix: &'a str,
        value: &'a str,
        raw: &'a str,
    },
}

/// Read up to the next closing `"`, or to the end of input if unclosed.
/// Backslashes are preserved verbatim so Windows paths like `C:\Users\` stay intact.
fn read_quoted(s: &str) -> (&str, &str) {
    match s.find('"') {
        Some(end) => (&s[..end], &s[end + 1..]),
        None => (s, ""),
    }
}

fn read_token(s: &str) -> (Token<'_>, &str) {
    for (idx, ch) in s.char_indices() {
        if ch.is_whitespace() {
            return (Token::Plain(&s[..idx]), &s[idx..]);
        }
        if ch == ':' && s[idx + 1..].starts_with('"') {
            let prefix = &s[..idx];
            let after_open = &s[idx + 2..];
            let (value, after) = read_quoted(after_open);
            let consumed = s.len() - after.len();
            return (
                Token::QuotedPrefix {
                    prefix,
                    value,
                    raw: &s[..consumed],
                },
                after,
            );
        }
    }
    (Token::Plain(s), "")
}

fn apply_prefix(
    prefix: &str,
    value: &str,
    raw: &str,
    opts: QueryOptions,
    now_ms: i64,
    parsed: &mut ParsedQuery,
    items: &mut Vec<TermItem>,
) {
    match prefix.to_ascii_lowercase().as_str() {
        "ext" => {
            for part in value.split(',') {
                let ext = part.trim().trim_start_matches('.').to_lowercase();
                if !ext.is_empty() && !parsed.extensions.contains(&ext) {
                    parsed.extensions.push(ext);
                }
            }
        }
        "path" => {
            if !value.is_empty() {
                parsed.path_filters.push(value.to_string());
            }
        }
        "source" => {
            if value.is_empty() {
                return;
            }
            match value.to_ascii_lowercase().as_str() {
                "win" | "windows" => {
                    push_unique(&mut parsed.source_filters, SourceKind::Ntfs);
                    push_unique(&mut parsed.source_filters, SourceKind::Folder);
                }
                "ntfs" => push_unique(&mut parsed.source_filters, SourceKind::Ntfs),
                "folder" => push_unique(&mut parsed.source_filters, SourceKind::Folder),
                "wsl" => push_unique(&mut parsed.source_filters, SourceKind::Wsl),
                "net" | "network" => push_unique(&mut parsed.source_filters, SourceKind::Network),
                _ => push_literal(items, raw, opts),
            }
        }
        "size" => {
            if value.is_empty() {
                return;
            }
            match parse_size_filter(value) {
                Some(filter) => parsed.size_filters.push(filter),
                None => push_literal(items, raw, opts),
            }
        }
        "date" | "modified" => {
            if value.is_empty() {
                return;
            }
            match parse_date_filter(value, now_ms) {
                Some(filter) => parsed.date_filters.push(filter),
                None => push_literal(items, raw, opts),
            }
        }
        "regex" => {
            if !value.is_empty() {
                items.push(TermItem::Term(QueryTerm::Regex {
                    pattern: value.to_string(),
                    case_sensitive: opts.case_sensitive,
                    whole_word: opts.whole_word,
                }));
            }
        }
        "case" => {
            if !value.is_empty() {
                items.push(TermItem::Term(QueryTerm::Literal {
                    text: value.to_string(),
                    case_sensitive: true,
                    whole_word: opts.whole_word,
                }));
            }
        }
        "word" => {
            if !value.is_empty() {
                items.push(TermItem::Term(QueryTerm::Literal {
                    text: value.to_string(),
                    case_sensitive: opts.case_sensitive,
                    whole_word: true,
                }));
            }
        }
        _ => push_literal(items, raw, opts),
    }
}

fn push_literal(items: &mut Vec<TermItem>, raw: &str, opts: QueryOptions) {
    items.push(TermItem::Term(QueryTerm::Literal {
        text: raw.to_string(),
        case_sensitive: opts.case_sensitive,
        whole_word: opts.whole_word,
    }));
}

fn parse_size_filter(value: &str) -> Option<SizeFilter> {
    if let Some(rest) = value.strip_prefix(">=") {
        return parse_size_value(rest).map(SizeFilter::Ge);
    }
    if let Some(rest) = value.strip_prefix("<=") {
        return parse_size_value(rest).map(SizeFilter::Le);
    }
    if let Some(rest) = value.strip_prefix('>') {
        return parse_size_value(rest).map(SizeFilter::Gt);
    }
    if let Some(rest) = value.strip_prefix('<') {
        return parse_size_value(rest).map(SizeFilter::Lt);
    }
    if let Some((lo_s, hi_s)) = value.split_once("..") {
        let lo = parse_size_value(lo_s)?;
        let hi = parse_size_value(hi_s)?;
        return (lo <= hi).then_some(SizeFilter::Range(lo, hi));
    }
    parse_size_value(value).map(SizeFilter::Eq)
}

fn parse_size_value(s: &str) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let split = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (digits, unit) = s.split_at(split);
    if digits.is_empty() {
        return None;
    }
    let num = digits.parse::<u64>().ok()?;
    let multiplier = match unit.to_ascii_lowercase().as_str() {
        "" | "b" => 1u64,
        "k" | "kb" | "kib" => KIB,
        "m" | "mb" | "mib" => KIB * KIB,
        "g" | "gb" | "gib" => KIB * KIB * KIB,
        "t" | "tb" | "tib" => KIB * KIB * KIB * KIB,
        _ => return None,
    };
    num.checked_mul(multiplier)
}

fn parse_date_filter(value: &str, now_ms: i64) -> Option<DateFilter> {
    if let Some(rest) = value.strip_prefix(">=") {
        let (start, _) = parse_date_endpoint(rest, now_ms)?;
        return Some(DateFilter::After(start));
    }
    if let Some(rest) = value.strip_prefix("<=") {
        let (_, end) = parse_date_endpoint(rest, now_ms)?;
        return Some(DateFilter::Before(end));
    }
    if let Some(rest) = value.strip_prefix('>') {
        let (_, end) = parse_date_endpoint(rest, now_ms)?;
        return end.checked_add(1).map(DateFilter::After);
    }
    if let Some(rest) = value.strip_prefix('<') {
        let (start, _) = parse_date_endpoint(rest, now_ms)?;
        return start.checked_sub(1).map(DateFilter::Before);
    }
    if let Some((lo_s, hi_s)) = value.split_once("..") {
        let (lo_start, _) = parse_date_endpoint(lo_s, now_ms)?;
        let (_, hi_end) = parse_date_endpoint(hi_s, now_ms)?;
        return (lo_start <= hi_end).then_some(DateFilter::Range(lo_start, hi_end));
    }

    let lower = value.to_ascii_lowercase();
    if lower == "today" {
        let (start, _) = utc_day_bounds(now_ms.div_euclid(MS_PER_DAY))?;
        return Some(DateFilter::After(start));
    }
    if lower == "yesterday" {
        let yday = now_ms.div_euclid(MS_PER_DAY).checked_sub(1)?;
        let (start, end) = utc_day_bounds(yday)?;
        return Some(DateFilter::Range(start, end));
    }
    if let Some(ts) = parse_relative_cutoff(&lower, now_ms) {
        return Some(DateFilter::After(ts));
    }
    let (start, end) = parse_iso_date(value)?;
    Some(DateFilter::Range(start, end))
}

fn parse_date_endpoint(s: &str, now_ms: i64) -> Option<(i64, i64)> {
    let lower = s.to_ascii_lowercase();
    if lower == "today" {
        return utc_day_bounds(now_ms.div_euclid(MS_PER_DAY));
    }
    if lower == "yesterday" {
        let yday = now_ms.div_euclid(MS_PER_DAY).checked_sub(1)?;
        return utc_day_bounds(yday);
    }
    if let Some(ts) = parse_relative_cutoff(&lower, now_ms) {
        return Some((ts, ts));
    }
    parse_iso_date(s)
}

fn parse_relative_cutoff(lower: &str, now_ms: i64) -> Option<i64> {
    let (digits, unit_ms) = if let Some(d) = lower.strip_suffix('h') {
        (d, MS_PER_HOUR)
    } else if let Some(d) = lower.strip_suffix('d') {
        (d, MS_PER_DAY)
    } else {
        let d = lower.strip_suffix('w')?;
        (d, MS_PER_WEEK)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let count = digits.parse::<i64>().ok()?;
    let delta = count.checked_mul(unit_ms)?;
    now_ms.checked_sub(delta)
}

fn utc_day_bounds(days_since_epoch: i64) -> Option<(i64, i64)> {
    let start = days_since_epoch.checked_mul(MS_PER_DAY)?;
    let end = start.checked_add(MS_PER_DAY - 1)?;
    Some((start, end))
}

fn parse_iso_date(s: &str) -> Option<(i64, i64)> {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    if !b[0..4].iter().all(u8::is_ascii_digit)
        || !b[5..7].iter().all(u8::is_ascii_digit)
        || !b[8..10].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let year = s[0..4].parse::<i64>().ok()?;
    let month = s[5..7].parse::<u32>().ok()?;
    let day = s[8..10].parse::<u32>().ok()?;
    if !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return None;
    }
    utc_day_bounds(days_from_civil(year, month, day))
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Convert a proleptic Gregorian date to days since 1970-01-01.
///
/// Algorithm by Howard Hinnant ("chrono-Compatible Low-Level Date Algorithms").
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn push_unique<T: PartialEq>(vec: &mut Vec<T>, item: T) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_whitespace_queries_produce_no_terms() {
        let q = parse_query("", QueryOptions::default()).unwrap();
        assert_eq!(q.raw, "");
        assert!(q.terms.is_empty());
        assert!(q.excluded_terms.is_empty());
        assert!(q.extensions.is_empty());
        assert!(q.path_filters.is_empty());
        assert!(q.source_filters.is_empty());

        let ws = parse_query("   \t\n  ", QueryOptions::default()).unwrap();
        assert!(ws.terms.is_empty());
    }

    #[test]
    fn plain_text_splits_on_whitespace_with_options() {
        let opts = QueryOptions {
            case_sensitive: true,
            whole_word: true,
            regex: false,
        };
        let q = parse_query("hello   world", opts).unwrap();
        assert!(q.case_sensitive);
        assert!(q.whole_word);
        assert_eq!(
            q.terms,
            vec![
                QueryTerm::Literal {
                    text: "hello".into(),
                    case_sensitive: true,
                    whole_word: true,
                },
                QueryTerm::Literal {
                    text: "world".into(),
                    case_sensitive: true,
                    whole_word: true,
                },
            ]
        );
    }

    #[test]
    fn regex_option_treats_whole_input_as_single_regex() {
        let opts = QueryOptions {
            case_sensitive: true,
            whole_word: false,
            regex: true,
        };
        let q = parse_query(r"foo\s+bar", opts).unwrap();
        assert_eq!(
            q.terms,
            vec![QueryTerm::Regex {
                pattern: r"foo\s+bar".into(),
                case_sensitive: true,
                whole_word: false,
            }]
        );

        let empty = parse_query("", opts).unwrap();
        assert!(empty.terms.is_empty());
    }

    #[test]
    fn quoted_phrases_and_unclosed_quote_degrade_gracefully() {
        let q = parse_query(r#"foo "exact phrase" bar"#, QueryOptions::default()).unwrap();
        assert_eq!(
            q.terms,
            vec![
                QueryTerm::Literal {
                    text: "foo".into(),
                    case_sensitive: false,
                    whole_word: false,
                },
                QueryTerm::Phrase {
                    text: "exact phrase".into(),
                    case_sensitive: false,
                },
                QueryTerm::Literal {
                    text: "bar".into(),
                    case_sensitive: false,
                    whole_word: false,
                },
            ]
        );

        let unclosed = parse_query(r#"start "unclosed phrase"#, QueryOptions::default()).unwrap();
        assert_eq!(
            unclosed.terms,
            vec![
                QueryTerm::Literal {
                    text: "start".into(),
                    case_sensitive: false,
                    whole_word: false,
                },
                QueryTerm::Phrase {
                    text: "unclosed phrase".into(),
                    case_sensitive: false,
                },
            ]
        );
    }

    #[test]
    fn empty_quotes_are_ignored() {
        let q = parse_query(r#""" -"" alpha"#, QueryOptions::default()).unwrap();
        assert_eq!(
            q.terms,
            vec![QueryTerm::Literal {
                text: "alpha".into(),
                case_sensitive: false,
                whole_word: false,
            }]
        );
        assert!(q.excluded_terms.is_empty());
    }

    #[test]
    fn negation_and_lone_dash() {
        let q = parse_query(r#"report -draft -"old version" -"#, QueryOptions::default()).unwrap();
        assert_eq!(
            q.terms,
            vec![
                QueryTerm::Literal {
                    text: "report".into(),
                    case_sensitive: false,
                    whole_word: false,
                },
                QueryTerm::Literal {
                    text: "-".into(),
                    case_sensitive: false,
                    whole_word: false,
                },
            ]
        );
        assert_eq!(q.excluded_terms, vec!["draft", "old version"]);

        let unclosed_neg = parse_query(r#"-"trailing draft"#, QueryOptions::default()).unwrap();
        assert!(unclosed_neg.terms.is_empty());
        assert_eq!(unclosed_neg.excluded_terms, vec!["trailing draft"]);
    }

    #[test]
    fn ext_prefix_parses_lowercases_strips_dots_and_dedups() {
        let q = parse_query("ext:.RS,md,rs EXT:Toml ext:", QueryOptions::default()).unwrap();
        assert_eq!(q.extensions, vec!["rs", "md", "toml"]);
        assert!(q.terms.is_empty());
    }

    #[test]
    fn path_prefix_preserves_inner_value_and_handles_quotes() {
        let q = parse_query(
            r#"path:src/foo PATH:"My Folder" path:"#,
            QueryOptions::default(),
        )
        .unwrap();
        assert_eq!(q.path_filters, vec!["src/foo", "My Folder"]);
        assert!(q.terms.is_empty());

        let unclosed = parse_query(r#"path:"Program Files"#, QueryOptions::default()).unwrap();
        assert_eq!(unclosed.path_filters, vec!["Program Files"]);
    }

    #[test]
    fn path_prefix_preserves_windows_backslashes_inside_quotes() {
        let q = parse_query(r#"path:"C:\Users\alice\Docs""#, QueryOptions::default()).unwrap();
        assert_eq!(q.path_filters, vec![r"C:\Users\alice\Docs"]);
    }

    #[test]
    fn source_prefix_maps_known_kinds_and_degrades_unknown_to_literal() {
        let q = parse_query(
            "source:windows SOURCE:net source:wsl source:ntfs source:folder source:network",
            QueryOptions::default(),
        )
        .unwrap();
        assert_eq!(
            q.source_filters,
            vec![
                SourceKind::Ntfs,
                SourceKind::Folder,
                SourceKind::Network,
                SourceKind::Wsl,
            ]
        );
        assert!(q.terms.is_empty());

        let win = parse_query("source:win", QueryOptions::default()).unwrap();
        assert_eq!(
            win.source_filters,
            vec![SourceKind::Ntfs, SourceKind::Folder]
        );

        let unknown = parse_query("source:main.rs source:", QueryOptions::default()).unwrap();
        assert!(unknown.source_filters.is_empty());
        assert_eq!(
            unknown.terms,
            vec![QueryTerm::Literal {
                text: "source:main.rs".into(),
                case_sensitive: false,
                whole_word: false,
            }]
        );
    }

    #[test]
    fn case_word_and_regex_prefixes() {
        let opts = QueryOptions {
            case_sensitive: false,
            whole_word: false,
            regex: false,
        };
        let q = parse_query(
            r#"CASE:Foo WORD:bar regex:\bfoo\d+\b case: word: regex:"#,
            opts,
        )
        .unwrap();
        assert_eq!(
            q.terms,
            vec![
                QueryTerm::Literal {
                    text: "Foo".into(),
                    case_sensitive: true,
                    whole_word: false,
                },
                QueryTerm::Literal {
                    text: "bar".into(),
                    case_sensitive: false,
                    whole_word: true,
                },
                QueryTerm::Regex {
                    pattern: r"\bfoo\d+\b".into(),
                    case_sensitive: false,
                    whole_word: false,
                },
            ]
        );

        let opts_ww = QueryOptions {
            case_sensitive: true,
            whole_word: true,
            regex: false,
        };
        let q2 = parse_query("case:Alpha word:beta", opts_ww).unwrap();
        assert_eq!(
            q2.terms,
            vec![
                QueryTerm::Literal {
                    text: "Alpha".into(),
                    case_sensitive: true,
                    whole_word: true,
                },
                QueryTerm::Literal {
                    text: "beta".into(),
                    case_sensitive: true,
                    whole_word: true,
                },
            ]
        );
    }

    #[test]
    fn unknown_prefix_stays_literal() {
        let q = parse_query("http://example.com foo:bar", QueryOptions::default()).unwrap();
        assert_eq!(
            q.terms,
            vec![
                QueryTerm::Literal {
                    text: "http://example.com".into(),
                    case_sensitive: false,
                    whole_word: false,
                },
                QueryTerm::Literal {
                    text: "foo:bar".into(),
                    case_sensitive: false,
                    whole_word: false,
                },
            ]
        );
    }

    fn lit(text: &str) -> QueryTerm {
        QueryTerm::Literal {
            text: text.into(),
            case_sensitive: false,
            whole_word: false,
        }
    }

    #[test]
    fn or_operator_splits_only_when_surrounded_by_terms() {
        let q = parse_query("foo OR bar", QueryOptions::default()).unwrap();
        assert_eq!(q.term_groups, vec![vec![lit("foo")], vec![lit("bar")]]);
        assert_eq!(q.terms, vec![lit("foo")]);

        let multi = parse_query("a b OR c d OR e", QueryOptions::default()).unwrap();
        assert_eq!(
            multi.term_groups,
            vec![
                vec![lit("a"), lit("b")],
                vec![lit("c"), lit("d")],
                vec![lit("e")]
            ]
        );
        assert_eq!(multi.terms, vec![lit("a"), lit("b")]);

        let leading = parse_query("OR foo", QueryOptions::default()).unwrap();
        assert_eq!(leading.term_groups, vec![vec![lit("OR"), lit("foo")]]);

        let trailing = parse_query("foo OR", QueryOptions::default()).unwrap();
        assert_eq!(trailing.term_groups, vec![vec![lit("foo"), lit("OR")]]);

        let lone = parse_query("OR", QueryOptions::default()).unwrap();
        assert_eq!(lone.term_groups, vec![vec![lit("OR")]]);

        let consec = parse_query("foo OR OR bar", QueryOptions::default()).unwrap();
        assert_eq!(
            consec.term_groups,
            vec![vec![lit("foo"), lit("OR"), lit("OR"), lit("bar")]]
        );

        let consec_end = parse_query("foo OR OR", QueryOptions::default()).unwrap();
        assert_eq!(
            consec_end.term_groups,
            vec![vec![lit("foo"), lit("OR"), lit("OR")]]
        );

        let double_or = parse_query("OR OR", QueryOptions::default()).unwrap();
        assert_eq!(double_or.term_groups, vec![vec![lit("OR"), lit("OR")]]);

        let lower = parse_query("foo or bar", QueryOptions::default()).unwrap();
        assert_eq!(
            lower.term_groups,
            vec![vec![lit("foo"), lit("or"), lit("bar")]]
        );

        let quoted = parse_query(r#"foo "OR" bar"#, QueryOptions::default()).unwrap();
        assert_eq!(
            quoted.term_groups,
            vec![vec![
                lit("foo"),
                QueryTerm::Phrase {
                    text: "OR".into(),
                    case_sensitive: false,
                },
                lit("bar"),
            ]]
        );

        let with_filter = parse_query("foo OR ext:rs bar", QueryOptions::default()).unwrap();
        assert_eq!(with_filter.extensions, vec!["rs"]);
        assert_eq!(
            with_filter.term_groups,
            vec![vec![lit("foo")], vec![lit("bar")]]
        );

        let trailing_filter = parse_query("foo OR ext:rs", QueryOptions::default()).unwrap();
        assert_eq!(trailing_filter.extensions, vec!["rs"]);
        assert_eq!(
            trailing_filter.term_groups,
            vec![vec![lit("foo"), lit("OR")]]
        );

        let leading_filter = parse_query("ext:rs OR foo", QueryOptions::default()).unwrap();
        assert_eq!(leading_filter.extensions, vec!["rs"]);
        assert_eq!(
            leading_filter.term_groups,
            vec![vec![lit("OR"), lit("foo")]]
        );

        let excluded_or = parse_query("foo -OR bar", QueryOptions::default()).unwrap();
        assert_eq!(excluded_or.excluded_terms, vec!["OR"]);
        assert_eq!(excluded_or.term_groups, vec![vec![lit("foo"), lit("bar")]]);
    }

    #[test]
    fn terms_mirrors_first_group_and_regex_mode_populates_term_groups() {
        let empty = parse_query("", QueryOptions::default()).unwrap();
        assert!(empty.terms.is_empty());
        assert!(empty.term_groups.is_empty());

        let plain = parse_query("alpha beta", QueryOptions::default()).unwrap();
        assert_eq!(plain.term_groups.len(), 1);
        assert_eq!(plain.terms, plain.term_groups[0]);

        let opts = QueryOptions {
            regex: true,
            ..QueryOptions::default()
        };
        let rx = parse_query("foo|bar", opts).unwrap();
        assert_eq!(rx.term_groups.len(), 1);
        assert_eq!(rx.terms, rx.term_groups[0]);
    }

    #[test]
    fn size_prefix_parses_operators_units_and_ranges() {
        let q = parse_query(
            "size:100 size:100B size:>=1k size:>=1KB size:>=1KiB size:>2m size:>2MB size:>2MiB size:<=3g size:<=3GB size:<=3GiB size:<4t size:<4TB size:<4TiB size:10k..10m size:",
            QueryOptions::default(),
        )
        .unwrap();
        assert!(q.terms.is_empty());
        assert_eq!(
            q.size_filters,
            vec![
                SizeFilter::Eq(100),
                SizeFilter::Eq(100),
                SizeFilter::Ge(KIB),
                SizeFilter::Ge(KIB),
                SizeFilter::Ge(KIB),
                SizeFilter::Gt(2 * KIB * KIB),
                SizeFilter::Gt(2 * KIB * KIB),
                SizeFilter::Gt(2 * KIB * KIB),
                SizeFilter::Le(3 * KIB * KIB * KIB),
                SizeFilter::Le(3 * KIB * KIB * KIB),
                SizeFilter::Le(3 * KIB * KIB * KIB),
                SizeFilter::Lt(4 * KIB * KIB * KIB * KIB),
                SizeFilter::Lt(4 * KIB * KIB * KIB * KIB),
                SizeFilter::Lt(4 * KIB * KIB * KIB * KIB),
                SizeFilter::Range(10 * KIB, 10 * KIB * KIB),
            ]
        );
    }

    #[test]
    fn size_prefix_degrades_invalid_and_overflow_to_literal() {
        let inputs = [
            "size:abc",
            "size:>",
            "size:999999999999tb",
            "size:100xb",
            "size:1..",
            "size:..10",
            "size:100..10",
            "size:-5",
            "size:1..2..3",
        ];
        for input in inputs {
            let q = parse_query(input, QueryOptions::default()).unwrap();
            assert!(q.size_filters.is_empty(), "expected no filter for {input}");
            assert_eq!(q.terms, vec![lit(input)], "expected literal for {input}");
        }
    }

    #[test]
    fn days_from_civil_matches_known_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(1969, 12, 31), -1);
        assert_eq!(days_from_civil(2000, 1, 1), 10_957);
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
        assert_eq!(days_from_civil(2025, 3, 15), 20_162);
    }

    #[test]
    fn date_and_modified_iso_dates_and_operators() {
        let now_ms = days_from_civil(2025, 3, 15) * MS_PER_DAY + 14 * MS_PER_HOUR + 30 * 60_000;
        let jan10_start = days_from_civil(2025, 1, 10) * MS_PER_DAY;
        let jan10_end = jan10_start + MS_PER_DAY - 1;
        let jan1_start = days_from_civil(2025, 1, 1) * MS_PER_DAY;
        let jan31_end = days_from_civil(2025, 1, 31) * MS_PER_DAY + MS_PER_DAY - 1;

        let q = parse_query_at(
            "date:2025-01-10 modified:>=2025-01-10 date:>2025-01-10 date:<=2025-01-10 date:<2025-01-10 date:2025-01-01..2025-01-31 date:2024-02-29 date:2000-02-29 date:1969-12-31 date:1970-01-01 date: modified:",
            QueryOptions::default(),
            now_ms,
        )
        .unwrap();

        assert!(q.terms.is_empty());
        assert_eq!(
            q.date_filters,
            vec![
                DateFilter::Range(jan10_start, jan10_end),
                DateFilter::After(jan10_start),
                DateFilter::After(jan10_end + 1),
                DateFilter::Before(jan10_end),
                DateFilter::Before(jan10_start - 1),
                DateFilter::Range(jan1_start, jan31_end),
                DateFilter::Range(
                    days_from_civil(2024, 2, 29) * MS_PER_DAY,
                    days_from_civil(2024, 2, 29) * MS_PER_DAY + MS_PER_DAY - 1,
                ),
                DateFilter::Range(
                    days_from_civil(2000, 2, 29) * MS_PER_DAY,
                    days_from_civil(2000, 2, 29) * MS_PER_DAY + MS_PER_DAY - 1,
                ),
                DateFilter::Range(-MS_PER_DAY, -1),
                DateFilter::Range(0, MS_PER_DAY - 1),
            ]
        );
    }

    #[test]
    fn date_relative_shortcuts_and_invalid_degradation() {
        let today_start = days_from_civil(2025, 3, 15) * MS_PER_DAY;
        let today_end = today_start + MS_PER_DAY - 1;
        let yday_start = today_start - MS_PER_DAY;
        let yday_end = today_start - 1;
        let now_ms = today_start + 14 * MS_PER_HOUR + 30 * 60_000;

        let q = parse_query_at(
            "DATE:TODAY MODIFIED:Yesterday date:12H date:7d date:2W date:>=today date:<7d date:yesterday..today",
            QueryOptions::default(),
            now_ms,
        )
        .unwrap();
        assert!(q.terms.is_empty());
        assert_eq!(
            q.date_filters,
            vec![
                DateFilter::After(today_start),
                DateFilter::Range(yday_start, yday_end),
                DateFilter::After(now_ms - 12 * MS_PER_HOUR),
                DateFilter::After(now_ms - 7 * MS_PER_DAY),
                DateFilter::After(now_ms - 2 * MS_PER_WEEK),
                DateFilter::After(today_start),
                DateFilter::Before(now_ms - 7 * MS_PER_DAY - 1),
                DateFilter::Range(yday_start, today_end),
            ]
        );

        let invalid = [
            "date:2023-02-29",
            "date:1900-02-29",
            "date:2025-13-01",
            "date:2025-00-01",
            "date:2025-04-31",
            "date:2025-1-1",
            "date:abc",
            "date:7x",
            "date:2025-02-01..2025-01-01",
            "date:>",
            "date:99999999999999999d",
            "modified:notadate",
        ];
        for input in invalid {
            let parsed = parse_query_at(input, QueryOptions::default(), now_ms).unwrap();
            assert!(
                parsed.date_filters.is_empty(),
                "expected no filter for {input}"
            );
            assert_eq!(
                parsed.terms,
                vec![lit(input)],
                "expected literal for {input}"
            );
        }

        // Extreme now_ms values must not panic or overflow.
        let min_q = parse_query_at(
            "date:yesterday date:1d date:today",
            QueryOptions::default(),
            i64::MIN,
        )
        .unwrap();
        assert!(!min_q.raw.is_empty());
        let max_q =
            parse_query_at("date:>today date:1w", QueryOptions::default(), i64::MAX).unwrap();
        assert!(!max_q.raw.is_empty());
    }
}
