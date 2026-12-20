use std::collections::HashSet;

use lode_query::{QueryOptions, TrigramPlan, build_regex_plan, pack_trigram_lower, parse_query_at};
use proptest::prelude::*;
use regex::RegexBuilder;

/// Mirror `lode-content-index`'s `index_text` trigram extraction:
/// ASCII-lowercased trigrams over raw UTF-8 bytes, plus (for non-ASCII text)
/// ASCII-lowercased trigrams over `text.to_lowercase()` UTF-8 bytes.
fn extract_doc_trigrams(text: &str) -> HashSet<u32> {
    let mut set = HashSet::new();
    for w in text.as_bytes().windows(3) {
        set.insert(pack_trigram_lower(w[0], w[1], w[2]));
    }
    if !text.is_ascii() {
        let lower = text.to_lowercase();
        for w in lower.as_bytes().windows(3) {
            set.insert(pack_trigram_lower(w[0], w[1], w[2]));
        }
    }
    set
}

fn plan_matches(plan: &TrigramPlan, trigrams: &HashSet<u32>) -> bool {
    match plan {
        TrigramPlan::And(ts) => ts.iter().all(|t| trigrams.contains(t)),
        TrigramPlan::All(ps) => ps.iter().all(|p| plan_matches(p, trigrams)),
        TrigramPlan::Or(ps) => ps.iter().any(|p| plan_matches(p, trigrams)),
        TrigramPlan::MatchAll => true,
    }
}

fn arb_atom_piece() -> impl Strategy<Value = String> {
    prop_oneof![
        // ASCII literals (including fold-sensitive s/S/k/K)
        prop::sample::select(vec![
            "a", "b", "c", "s", "S", "k", "K", "abc", "foo", "bar", "set", "kel", "ASK", "Rust",
        ])
        .prop_map(str::to_string),
        // Unicode tricky literals
        prop::sample::select(vec![
            "café",
            "Café",
            "CAFÉ",
            "ß",
            "ẞ",
            "Straße",
            "\u{017F}",
            "\u{017F}et",
            "\u{212A}",
            "\u{212A}el",
            "日本語",
            "中文",
            "é",
            "É",
            "σ",
            "Σ",
            "ς",
        ])
        .prop_map(str::to_string),
        // Character classes
        prop::sample::select(vec![
            "[a-z]", "[aA]", "[bB]", "[sS]", "[kK]", "[ab]", "[éÉ]", "[0-9]", r"\d", r"\w", ".",
            "[cC][aA]",
        ])
        .prop_map(str::to_string),
    ]
}

fn arb_quantified_atom() -> impl Strategy<Value = String> {
    let base = prop_oneof![
        arb_atom_piece(),
        arb_atom_piece().prop_map(|a| format!("({a})")),
    ];
    (
        base,
        prop::sample::select(vec!["", "?", "*", "+", "{1,2}", "{0,2}"]),
    )
        .prop_map(|(a, q)| format!("{a}{q}"))
}

fn arb_branch() -> impl Strategy<Value = String> {
    prop::collection::vec(arb_quantified_atom(), 1..=4).prop_map(|parts| parts.join(""))
}

fn arb_regex_pattern() -> impl Strategy<Value = String> {
    prop_oneof![
        arb_branch(),
        (arb_branch(), arb_branch()).prop_map(|(a, b)| format!("{a}|{b}")),
        (arb_branch(), arb_branch(), arb_branch()).prop_map(|(a, b, c)| format!("{a}|{b}|{c}")),
        (arb_branch(), arb_branch(), arb_atom_piece())
            .prop_map(|(a, b, tail)| format!("(?:{a}|{b}){tail}")),
    ]
}

fn arb_haystack_chunk() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec![
            "a",
            "A",
            "b",
            "B",
            "c",
            "C",
            "s",
            "S",
            "k",
            "K",
            "0",
            "9",
            "_",
            " ",
            "abc",
            "ABC",
            "foo",
            "FOO",
            "bar",
            "BAR",
            "set",
            "SET",
            "kel",
            "KEL",
            "ask",
            "ASK",
            "rust",
            "RUST",
            "café",
            "Café",
            "CAFÉ",
            "ß",
            "ẞ",
            "strasse",
            "STRASSE",
            "Straße",
            "\u{017F}",
            "\u{017F}et",
            "\u{212A}",
            "\u{212A}el",
            "日本語",
            "中文",
            "é",
            "É",
            "σ",
            "Σ",
            "ς",
        ])
        .prop_map(str::to_string),
        "\\PC{0,3}",
    ]
}

fn arb_haystack() -> impl Strategy<Value = String> {
    prop::collection::vec(arb_haystack_chunk(), 0..=8).prop_map(|chunks| chunks.join(""))
}

fn arb_query_string() -> impl Strategy<Value = String> {
    let token = prop_oneof![
        any::<String>(),
        prop::sample::select(vec![
            "OR",
            "or",
            "Or",
            "size:",
            "size:>=10mb",
            "size:1..2",
            "size:999999999999999999999tb",
            "size:-5",
            "date:",
            "date:today",
            "date:yesterday",
            "date:7d",
            "date:24h",
            "date:2w",
            "date:2024-02-29",
            "date:2023-02-29",
            "date:>=2025-01-01..2025-02-01",
            "modified:2025-01-01..2025-12-31",
            "modified:99999999999999999999d",
            "ext:.rs,md",
            "path:\"C:\\Users\\test\"",
            "source:win",
            "regex:[unclosed",
            "\"",
            "-\"",
            "-",
            "café",
            "日本語",
            "\u{017F}",
            "\u{212A}",
            "ß",
        ])
        .prop_map(str::to_string),
    ];
    prop_oneof![
        any::<String>(),
        prop::collection::vec(token, 0..=8).prop_map(|ts| ts.join(" ")),
    ]
}

fn fold_mutate(s: &str, mode: u8) -> String {
    match mode % 4 {
        0 => s.to_string(),
        1 => s.to_uppercase(),
        2 => s.to_lowercase(),
        _ => s
            .chars()
            .flat_map(|c| match c {
                's' | 'S' => vec!['\u{017F}'],
                'k' | 'K' => vec!['\u{212A}'],
                'é' => vec!['É'],
                'É' => vec!['é'],
                'σ' | 'ς' => vec!['Σ'],
                'Σ' => vec!['ς'],
                'ẞ' => vec!['ß'],
                other => vec![other],
            })
            .collect(),
    }
}

/// Generate a `(regex_pattern, matching_haystack)` pair so the soundness
/// property exercises hundreds of actual regex matches per run.
fn arb_pattern_and_candidate() -> impl Strategy<Value = (String, String, bool)> {
    (
        prop::collection::vec(
            (
                prop::sample::select(vec![
                    "a",
                    "b",
                    "c",
                    "s",
                    "k",
                    "abc",
                    "foo",
                    "bar",
                    "set",
                    "kel",
                    "ask",
                    "café",
                    "Straße",
                    "日本語",
                    "中文",
                    "é",
                    "σ",
                    "ß",
                ])
                .prop_map(str::to_string),
                prop::sample::select(vec!["", "?", "*", "+", "{1,2}"]),
                any::<u8>(),
                any::<bool>(),
            ),
            1..=4,
        ),
        any::<bool>(),
        "\\PC{0,3}",
        "\\PC{0,3}",
        any::<bool>(),
    )
        .prop_map(|(atoms, wrap_alt, prefix, suffix, case_insensitive)| {
            let mut pat = String::new();
            let mut sample = String::from(&prefix);
            for (lit, quant, mutate, wrap_cap) in &atoms {
                if *wrap_cap {
                    pat.push('(');
                }
                pat.push_str(lit);
                if *wrap_cap {
                    pat.push(')');
                }
                pat.push_str(quant);

                let chosen = if case_insensitive {
                    fold_mutate(lit, *mutate)
                } else {
                    lit.clone()
                };
                match *quant {
                    "?" | "*" => {
                        if mutate & 1 == 0 {
                            sample.push_str(&chosen);
                        }
                    }
                    "+" | "{1,2}" => {
                        sample.push_str(&chosen);
                        if mutate & 1 == 0 {
                            sample.push_str(&chosen);
                        }
                    }
                    _ => sample.push_str(&chosen),
                }
            }
            sample.push_str(&suffix);
            if wrap_alt {
                pat = format!("(?:{pat}|zzz|\\d+)");
            }
            (pat, sample, case_insensitive)
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn parse_query_at_never_panics_on_arbitrary_input(
        input in arb_query_string(),
        case_sensitive in any::<bool>(),
        whole_word in any::<bool>(),
        regex_mode in any::<bool>(),
        now_ms in any::<i64>(),
    ) {
        let opts = QueryOptions {
            case_sensitive,
            whole_word,
            regex: regex_mode,
        };
        let _ = parse_query_at(&input, opts, now_ms);
    }

    #[test]
    fn hir_to_trigram_plan_has_zero_false_negatives(
        pattern in arb_regex_pattern(),
        haystack in arb_haystack(),
        case_insensitive in any::<bool>(),
    ) {
        let Ok(re) = RegexBuilder::new(&pattern)
            .case_insensitive(case_insensitive)
            .build()
        else {
            return Ok(());
        };
        let Ok(plan) = build_regex_plan(&pattern, case_insensitive) else {
            return Ok(());
        };

        if re.is_match(&haystack) {
            let tris = extract_doc_trigrams(&haystack);
            prop_assert!(
                plan_matches(&plan, &tris),
                "FALSE NEGATIVE!\npattern: {:?}\ncase_insensitive: {}\nhaystack: {:?}\nplan: {:?}",
                pattern,
                case_insensitive,
                haystack,
                plan,
            );
        }
    }

    #[test]
    fn guided_matching_regex_plan_has_zero_false_negatives(
        (pattern, haystack, case_insensitive) in arb_pattern_and_candidate(),
    ) {
        let re = RegexBuilder::new(&pattern)
            .case_insensitive(case_insensitive)
            .build()
            .unwrap();
        let plan = build_regex_plan(&pattern, case_insensitive).unwrap();
        if re.is_match(&haystack) {
            let tris = extract_doc_trigrams(&haystack);
            prop_assert!(
                plan_matches(&plan, &tris),
                "GUIDED FALSE NEGATIVE!\npattern: {:?}\ncase_insensitive: {}\nhaystack: {:?}\nplan: {:?}",
                pattern,
                case_insensitive,
                haystack,
                plan,
            );
        }
    }
}

#[test]
fn explicit_unicode_fold_cases_are_sound() {
    let cases = [
        ("café", "CAFÉ", true),
        ("CAFÉ", "café", true),
        ("Café", "café", true),
        ("Straße", "straße", true),
        ("set", "\u{017F}et", true),
        ("kel", "\u{212A}el", true),
        ("ask", "a\u{017F}\u{212A}", true),
        ("日本語", "xx日本語yy", false),
        ("日本語", "xx日本語yy", true),
        ("café|kel", "\u{212A}EL", true),
        ("σςσ", "ΣΣΣ", true),
    ];
    for (pattern, haystack, ci) in cases {
        let re = RegexBuilder::new(pattern)
            .case_insensitive(ci)
            .build()
            .unwrap();
        assert!(
            re.is_match(haystack),
            "expected regex {pattern:?} (ci={ci}) to match {haystack:?}"
        );
        let plan = build_regex_plan(pattern, ci).unwrap();
        let tris = extract_doc_trigrams(haystack);
        assert!(
            plan_matches(&plan, &tris),
            "FALSE NEGATIVE for pattern={pattern:?} ci={ci} haystack={haystack:?} plan={plan:?}"
        );
    }
}
