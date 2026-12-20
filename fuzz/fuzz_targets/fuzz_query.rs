#![no_main]

use libfuzzer_sys::fuzz_target;
use lode_query::{QueryOptions, build_query_plan, parse_query_at};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        for opts in [
            QueryOptions::default(),
            QueryOptions {
                case_sensitive: true,
                whole_word: true,
                regex: false,
            },
            QueryOptions {
                case_sensitive: false,
                whole_word: false,
                regex: true,
            },
        ] {
            if let Ok(parsed) = parse_query_at(s, opts, 1_765_000_000_000) {
                let _ = build_query_plan(&parsed);
            }
        }
    }
});
