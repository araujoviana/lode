use std::collections::BTreeMap;

use lode_content_index::{CandidateSet, ContentIndex, ContentMatcher, ContentTerm};
use lode_core::{DocId, TrigramPlan, pack_trigram_lower};
use proptest::prelude::*;

const VOCAB: &[&str] = &[
    "alpha",
    "beta",
    "gamma",
    "delta",
    "invoice",
    "Invoice",
    "quarterly",
    "summary",
    "kernel",
    "driver",
    "café",
    "CAFÉ",
    "résumé",
    "forbidden",
    "hi",
];

#[derive(Debug, Clone)]
enum Op {
    IndexFresh { word_idxs: Vec<usize> },
    IndexOutOfOrder { id_seed: u32, word_idxs: Vec<usize> },
    AppendActive { slot: usize, word_idxs: Vec<usize> },
    RemoveActive { slot: usize },
    Flush,
    Compact,
    Reopen,
}

fn op_strategy() -> impl Strategy<Value = Op> {
    let words = prop::collection::vec(0..VOCAB.len(), 0..=4);
    prop_oneof![
        5 => words.clone().prop_map(|word_idxs| Op::IndexFresh { word_idxs }),
        2 => (0..200u32, words.clone())
            .prop_map(|(id_seed, word_idxs)| Op::IndexOutOfOrder { id_seed, word_idxs }),
        2 => (any::<usize>(), words).prop_map(|(slot, word_idxs)| Op::AppendActive { slot, word_idxs }),
        3 => any::<usize>().prop_map(|slot| Op::RemoveActive { slot }),
        2 => Just(Op::Flush),
        2 => Just(Op::Compact),
        1 => Just(Op::Reopen),
    ]
}

fn render_text(word_idxs: &[usize]) -> String {
    word_idxs
        .iter()
        .map(|&i| VOCAB[i])
        .collect::<Vec<_>>()
        .join(" ")
}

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

fn assert_oracle_parity(idx: &ContentIndex, oracle: &BTreeMap<DocId, String>) {
    let expected_docs: Vec<DocId> = oracle.keys().copied().collect();
    assert_eq!(idx.active_docs(), expected_docs, "active_docs mismatch");

    let queries: Vec<(TrigramPlan, ContentMatcher)> = vec![
        (
            TrigramPlan::And(trigrams_for("alpha")),
            ContentMatcher {
                terms: vec![ContentTerm::Literal {
                    text: "alpha".into(),
                    case_sensitive: false,
                    whole_word: true,
                }],
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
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
                ..Default::default()
            },
        ),
        (
            TrigramPlan::Or(vec![
                TrigramPlan::And(trigrams_for("kernel")),
                TrigramPlan::All(vec![
                    TrigramPlan::And(trigrams_for("gamma")),
                    TrigramPlan::And(trigrams_for("delta")),
                ]),
            ]),
            ContentMatcher {
                term_groups: vec![
                    vec![ContentTerm::Literal {
                        text: "kernel".into(),
                        case_sensitive: false,
                        whole_word: true,
                    }],
                    vec![
                        ContentTerm::Literal {
                            text: "gamma".into(),
                            case_sensitive: false,
                            whole_word: true,
                        },
                        ContentTerm::Literal {
                            text: "delta".into(),
                            case_sensitive: false,
                            whole_word: true,
                        },
                    ],
                ],
                excluded_terms: vec!["FORBIDDEN".into()],
                excluded_case_sensitive: true,
                ..Default::default()
            },
        ),
        (
            TrigramPlan::MatchAll,
            ContentMatcher {
                terms: vec![ContentTerm::Literal {
                    text: "hi".into(),
                    case_sensitive: false,
                    whole_word: true,
                }],
                ..Default::default()
            },
        ),
    ];

    for (qi, (plan, spec)) in queries.iter().enumerate() {
        let compiled = spec.compile().unwrap();
        let candidates: Vec<DocId> = match idx.candidates(plan) {
            CandidateSet::All => oracle.keys().copied().collect(),
            CandidateSet::Ids(ids) => ids.into_iter().map(DocId).collect(),
        };

        let mut got: Vec<DocId> = candidates
            .into_iter()
            .filter(|id| {
                let text = oracle
                    .get(id)
                    .expect("candidate must exist in oracle and not be tombstoned");
                !compiled.verify_text(text, 3).is_empty()
            })
            .collect();
        got.sort_unstable();

        let expected: Vec<DocId> = oracle
            .iter()
            .filter(|(_, text)| !compiled.verify_text(text, 3).is_empty())
            .map(|(&id, _)| id)
            .collect();

        assert_eq!(got, expected, "parity mismatch on query #{qi}");
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(40))]

    #[test]
    fn stateful_index_matches_btreemap_oracle(ops in prop::collection::vec(op_strategy(), 1..=40)) {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("content");

        let mut idx = ContentIndex::new();
        let mut oracle: BTreeMap<DocId, String> = BTreeMap::new();
        let mut next_id = 1000u32;

        for op in ops {
            match op {
                Op::IndexFresh { word_idxs } => {
                    let id = DocId(next_id);
                    next_id += 1;
                    let text = render_text(&word_idxs);
                    idx.index_text(id, &text);
                    oracle.insert(id, text);
                }
                Op::IndexOutOfOrder { id_seed, word_idxs } => {
                    let id = DocId(id_seed);
                    if idx.is_tombstoned(id) {
                        continue;
                    }
                    let text = render_text(&word_idxs);
                    idx.index_text(id, &text);
                    oracle
                        .entry(id)
                        .and_modify(|s| {
                            s.push('\n');
                            s.push_str(&text);
                        })
                        .or_insert(text);
                }
                Op::AppendActive { slot, word_idxs } => {
                    if oracle.is_empty() {
                        continue;
                    }
                    let keys: Vec<DocId> = oracle.keys().copied().collect();
                    let id = keys[slot % keys.len()];
                    let text = render_text(&word_idxs);
                    idx.index_text(id, &text);
                    if let Some(existing) = oracle.get_mut(&id) {
                        existing.push('\n');
                        existing.push_str(&text);
                    }
                }
                Op::RemoveActive { slot } => {
                    if oracle.is_empty() {
                        continue;
                    }
                    let keys: Vec<DocId> = oracle.keys().copied().collect();
                    let id = keys[slot % keys.len()];
                    idx.remove_doc(id);
                    oracle.remove(&id);
                }
                Op::Flush => {
                    idx.flush(&dir).unwrap();
                    assert_oracle_parity(&idx, &oracle);
                }
                Op::Compact => {
                    idx.compact(&dir).unwrap();
                    assert_oracle_parity(&idx, &oracle);
                }
                Op::Reopen => {
                    idx.flush(&dir).unwrap();
                    idx = ContentIndex::open(&dir).unwrap();
                    assert_oracle_parity(&idx, &oracle);
                }
            }
        }

        assert_oracle_parity(&idx, &oracle);
    }
}
