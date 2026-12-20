#![no_main]

use libfuzzer_sys::fuzz_target;
use lode_core::ParserLimits;
use lode_extractors::{DocumentExtractor, PptxExtractor};

fuzz_target!(|data: &[u8]| {
    let limits = ParserLimits {
        max_input_bytes: 1024 * 1024,
        max_decompressed_entry_bytes: 2 * 1024 * 1024,
        max_decompressed_total_bytes: 4 * 1024 * 1024,
        ..ParserLimits::default()
    };
    let _ = PptxExtractor.extract(data, &limits);
});
