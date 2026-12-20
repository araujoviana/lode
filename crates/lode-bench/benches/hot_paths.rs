use std::hint::black_box;
use std::path::PathBuf;

use criterion::{Criterion, criterion_group, criterion_main};
use lode_content_index::ContentIndex;
use lode_core::varint::{intersect_sorted, intersect_sorted_with_encoded, write_varint};
use lode_core::{DocId, SourceId, SourceKind, VolumeRecord};
use lode_name_index::{NameIndex, NameQuery, NameTerm};
use lode_query::{QueryOptions, build_query_plan, parse_query};

fn bench_query_parse(c: &mut Criterion) {
    let queries = [
        "lode_needle_exact.rs",
        "ext:pdf quarterly_alpha quarterly_beta",
        "lode_or_left OR lode_or_right",
        r"ext:rs regex:fn\s+lode_regex_proc_\d+",
    ];
    c.bench_function("query_parse", |b| {
        b.iter(|| {
            for q in &queries {
                let parsed = parse_query(black_box(q), QueryOptions::default()).unwrap();
                black_box(parsed);
            }
        });
    });
}

fn bench_varint_intersect(c: &mut Criterion) {
    let mut encoded = Vec::new();
    let mut prev = 0u32;
    for i in 0..10_000u32 {
        let id = i * 3 + 1;
        write_varint(&mut encoded, id - prev);
        prev = id;
    }
    let sorted_probe: Vec<u32> = (0..1_000u32).map(|i| i * 30 + 1).collect();
    let sorted_dense: Vec<u32> = (0..10_000u32).map(|i| i * 3 + 1).collect();

    let mut group = c.benchmark_group("varint_intersect");
    group.bench_function("encoded_10k_vs_1k", |b| {
        b.iter(|| {
            let out = intersect_sorted_with_encoded(black_box(&sorted_probe), black_box(&encoded));
            black_box(out);
        });
    });
    group.bench_function("sorted_10k_vs_1k", |b| {
        b.iter(|| {
            let out = intersect_sorted(black_box(&sorted_dense), black_box(&sorted_probe));
            black_box(out);
        });
    });
    group.finish();
}

fn bench_name_query_10k(c: &mut Criterion) {
    let mut idx = NameIndex::new();
    for i in 0..10_000usize {
        let name = if i == 5_432 {
            "quarterly_report_2026.pdf".to_string()
        } else {
            format!("module_{i:05}_artifact.rs")
        };
        let path = PathBuf::from(format!("/bench/d{:02}/{name}", i / 1000));
        idx.insert_record(&VolumeRecord {
            path,
            parent_path: None,
            name,
            size: 1024,
            mtime_ms: 1_760_000_000_000,
            is_dir: false,
            is_reparse: false,
            source_id: SourceId(0),
            source_kind: SourceKind::Folder,
        });
    }

    let query = NameQuery {
        terms: vec![NameTerm::Literal {
            text: "quarterly_rep".to_string(),
            case_sensitive: false,
            whole_word: false,
        }],
        limit: 100,
        ..NameQuery::default()
    };

    c.bench_function("name_query_10k", |b| {
        b.iter(|| {
            let res = idx.search(black_box(&query)).unwrap();
            black_box(res);
        });
    });
}

fn bench_content_trigram_candidates(c: &mut Criterion) {
    let mut content = ContentIndex::new();
    for i in 0..1_000u32 {
        let text = if i % 50 == 0 {
            format!("document {i} quarterly_alpha quarterly_beta summary report")
        } else if i % 5 == 0 {
            format!("document {i} quarterly_alpha standalone notes")
        } else {
            format!("document {i} alpha bravo charlie delta echo foxtrot")
        };
        content.index_text(DocId(i), &text);
    }

    let parsed = parse_query("quarterly_alpha quarterly_beta", QueryOptions::default()).unwrap();
    let plan = build_query_plan(&parsed).unwrap();

    c.bench_function("content_trigram_candidates", |b| {
        b.iter(|| {
            let cands = content.candidates(black_box(&plan));
            black_box(cands);
        });
    });
}

criterion_group!(
    benches,
    bench_query_parse,
    bench_varint_intersect,
    bench_name_query_10k,
    bench_content_trigram_candidates
);
criterion_main!(benches);
