//! Plain-text-first query parser for Lode.

use lode_core::{Result, SourceKind};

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
    pub excluded_terms: Vec<String>,
    pub extensions: Vec<String>,
    pub path_filters: Vec<String>,
    pub source_filters: Vec<SourceKind>,
    pub case_sensitive: bool,
    pub whole_word: bool,
}

/// Parse a user query string into structured positive terms, exclusions, and filters.
pub fn parse_query(input: &str, opts: QueryOptions) -> Result<ParsedQuery> {
    let mut parsed = ParsedQuery {
        raw: input.to_string(),
        terms: Vec::new(),
        excluded_terms: Vec::new(),
        extensions: Vec::new(),
        path_filters: Vec::new(),
        source_filters: Vec::new(),
        case_sensitive: opts.case_sensitive,
        whole_word: opts.whole_word,
    };

    if opts.regex {
        if !input.is_empty() {
            parsed.terms.push(QueryTerm::Regex {
                pattern: input.to_string(),
                case_sensitive: opts.case_sensitive,
                whole_word: opts.whole_word,
            });
        }
        return Ok(parsed);
    }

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
                parsed.terms.push(QueryTerm::Phrase {
                    text: phrase.to_string(),
                    case_sensitive: opts.case_sensitive,
                });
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
                    apply_prefix(prefix, value, raw, opts, &mut parsed);
                }
            }
            Token::Plain(tok) => {
                if tok == "-" {
                    parsed.terms.push(QueryTerm::Literal {
                        text: "-".to_string(),
                        case_sensitive: opts.case_sensitive,
                        whole_word: opts.whole_word,
                    });
                } else if let Some(excluded) = tok.strip_prefix('-') {
                    parsed.excluded_terms.push(excluded.to_string());
                } else if let Some((prefix, value)) = tok.split_once(':') {
                    apply_prefix(prefix, value, tok, opts, &mut parsed);
                } else {
                    parsed.terms.push(QueryTerm::Literal {
                        text: tok.to_string(),
                        case_sensitive: opts.case_sensitive,
                        whole_word: opts.whole_word,
                    });
                }
            }
        }
    }

    Ok(parsed)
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
    parsed: &mut ParsedQuery,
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
                _ => parsed.terms.push(QueryTerm::Literal {
                    text: raw.to_string(),
                    case_sensitive: opts.case_sensitive,
                    whole_word: opts.whole_word,
                }),
            }
        }
        "regex" => {
            if !value.is_empty() {
                parsed.terms.push(QueryTerm::Regex {
                    pattern: value.to_string(),
                    case_sensitive: opts.case_sensitive,
                    whole_word: opts.whole_word,
                });
            }
        }
        "case" => {
            if !value.is_empty() {
                parsed.terms.push(QueryTerm::Literal {
                    text: value.to_string(),
                    case_sensitive: true,
                    whole_word: opts.whole_word,
                });
            }
        }
        "word" => {
            if !value.is_empty() {
                parsed.terms.push(QueryTerm::Literal {
                    text: value.to_string(),
                    case_sensitive: opts.case_sensitive,
                    whole_word: true,
                });
            }
        }
        _ => {
            parsed.terms.push(QueryTerm::Literal {
                text: raw.to_string(),
                case_sensitive: opts.case_sensitive,
                whole_word: opts.whole_word,
            });
        }
    }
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
}
