#![no_main]

use libfuzzer_sys::fuzz_target;
use lode_core::ParserLimits;
use lode_extractors::{DocumentExtractor, PlainTextExtractor};

fuzz_target!(|data: &[u8]| {
    let extractor = PlainTextExtractor;
    let limits = ParserLimits {
        max_input_bytes: 1024 * 1024,
        ..ParserLimits::default()
    };
    let _ = extractor.extract(data, &limits);
});
