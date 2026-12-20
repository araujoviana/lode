use std::path::PathBuf;
use std::sync::Arc;

use lode_core::{ExtractedDocument, ParserLimits, SkipReason};
use lode_extractors::{DocumentExtractor, ExtractorRegistry, PlainTextExtractor};

fn fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn default_limits() -> ParserLimits {
    ParserLimits::default()
}

#[test]
fn decodes_utf8_fixture() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("txt", &fixture("utf8.txt"), &default_limits())
        .unwrap();
    assert_eq!(doc.text, "Hello, UTF-8! café 日本語\n");
    assert!(doc.spans.is_empty());
}

#[test]
fn decodes_utf8_bom_fixture() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("txt", &fixture("utf8_bom.txt"), &default_limits())
        .unwrap();
    assert_eq!(doc.text, "Hello with BOM! café\n");
}

#[test]
fn decodes_utf16le_bom_fixture() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("txt", &fixture("utf16le_bom.txt"), &default_limits())
        .unwrap();
    assert_eq!(doc.text, "Hello UTF-16LE BOM café 日本語\n");
}

#[test]
fn decodes_utf16be_bom_fixture() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("txt", &fixture("utf16be_bom.txt"), &default_limits())
        .unwrap();
    assert_eq!(doc.text, "Hello UTF-16BE BOM café 日本語\n");
}

#[test]
fn decodes_utf16le_nobom_fixture() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("txt", &fixture("utf16le_nobom.txt"), &default_limits())
        .unwrap();
    assert_eq!(doc.text, "Hello UTF-16LE without BOM\nLine two\n");
}

#[test]
fn decodes_utf16be_nobom_bytes() {
    let input: Vec<u8> = "Hello UTF-16BE\n"
        .encode_utf16()
        .flat_map(u16::to_be_bytes)
        .collect();
    let doc = PlainTextExtractor
        .extract(&input, &default_limits())
        .unwrap();
    assert_eq!(doc.text, "Hello UTF-16BE\n");
}

#[test]
fn decodes_win1252_fixture() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("txt", &fixture("win1252.txt"), &default_limits())
        .unwrap();
    assert_eq!(doc.text, "Price: 10€ — “smart” quotes\n");
}

#[test]
fn decodes_latin1_fixture() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("txt", &fixture("latin1.txt"), &default_limits())
        .unwrap();
    assert_eq!(doc.text, "café résumé\n");
}

#[test]
fn decodes_shift_jis_fixture() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("txt", &fixture("shift_jis.txt"), &default_limits())
        .unwrap();
    assert_eq!(doc.text, "日本語テスト\n");
}

#[test]
fn decodes_empty_fixture() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("txt", &fixture("empty.txt"), &default_limits())
        .unwrap();
    assert_eq!(
        doc,
        ExtractedDocument {
            text: String::new(),
            spans: Vec::new(),
        }
    );
}

#[test]
fn rejects_binary_fixture() {
    let registry = ExtractorRegistry::with_defaults();
    let err = registry
        .extract("bin", &fixture("binary.bin"), &default_limits())
        .unwrap_err();
    assert_eq!(err, SkipReason::BinaryFile);
}

#[test]
fn rejects_input_exceeding_max_input_bytes() {
    let registry = ExtractorRegistry::with_defaults();
    let data = fixture("utf8.txt");
    let limits = ParserLimits {
        max_input_bytes: (data.len() as u64) - 1,
        ..ParserLimits::default()
    };
    let err = registry.extract("txt", &data, &limits).unwrap_err();
    assert_eq!(err, SkipReason::TooLarge);
}

#[test]
fn rejects_odd_length_utf16_like_bytes_with_trailing_nul() {
    let bytes = b"H\x00e\x00l\x00l\x00o\x00\x00";
    let err = PlainTextExtractor
        .extract(bytes, &default_limits())
        .unwrap_err();
    assert_eq!(err, SkipReason::BinaryFile);
}

#[test]
fn rejects_utf16_like_bytes_with_embedded_nul_char() {
    let bytes = b"H\x00i\x00\x00\x00!\x00";
    let err = PlainTextExtractor
        .extract(bytes, &default_limits())
        .unwrap_err();
    assert_eq!(err, SkipReason::BinaryFile);
}

#[test]
fn utf8_bom_with_invalid_utf8_falls_back_lossily() {
    let bytes = b"\xEF\xBB\xBFok\xFF!";
    let doc = PlainTextExtractor
        .extract(bytes, &default_limits())
        .unwrap();
    assert_eq!(doc.text, "ok\u{FFFD}!");
}

#[test]
fn falls_back_to_plain_text_for_unregistered_extension() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("custom_cfg", b"key=value\n", &default_limits())
        .unwrap();
    assert_eq!(doc.text, "key=value\n");
}

#[test]
fn rejects_nul_byte_inside_binary_sniff_window() {
    let mut bytes = vec![b'a'; 8 * 1024];
    bytes[8 * 1024 - 1] = 0x00;
    let err = PlainTextExtractor
        .extract(&bytes, &default_limits())
        .unwrap_err();
    assert_eq!(err, SkipReason::BinaryFile);
}

#[test]
fn custom_extractor_overrides_registered_extension_case_insensitively() {
    struct DummyExtractor;
    impl DocumentExtractor for DummyExtractor {
        fn id(&self) -> &'static str {
            "dummy"
        }
        fn extensions(&self) -> &'static [&'static str] {
            &["TXT"]
        }
        fn extract(
            &self,
            _input: &[u8],
            _limits: &ParserLimits,
        ) -> Result<ExtractedDocument, SkipReason> {
            Ok(ExtractedDocument {
                text: "override".into(),
                spans: vec![],
            })
        }
    }

    let mut registry = ExtractorRegistry::with_defaults();
    assert_eq!(
        registry.extractor_for_ext("TXT").map(|e| e.id()),
        Some("plain_text")
    );
    registry.register(Arc::new(DummyExtractor));
    assert_eq!(
        registry.extractor_for_ext("txt").map(|e| e.id()),
        Some("dummy")
    );
    assert_eq!(
        registry.extractor_for_ext(".TxT").map(|e| e.id()),
        Some("dummy")
    );
    let doc = registry
        .extract("TXT", b"ignored", &default_limits())
        .unwrap();
    assert_eq!(doc.text, "override");
}

#[test]
fn western_bytes_matching_sjis_range_do_not_corrupt_win1252() {
    // Contains 0x80 (euro), 0x93/0x94 (smart quotes), 0x97 (em dash)
    // and valid UTF-8 check fails, Shift_JIS fails, so Windows-1252 is used.
    let bytes = b"\x93hello\x94 \x97 10\x80";
    let doc = PlainTextExtractor
        .extract(bytes, &default_limits())
        .unwrap();
    assert_eq!(doc.text, "“hello” — 10€");
}

#[test]
fn exact_limit_boundary_is_allowed() {
    let data = fixture("utf8.txt");
    let limits = ParserLimits {
        max_input_bytes: data.len() as u64,
        ..ParserLimits::default()
    };
    let doc = PlainTextExtractor.extract(&data, &limits).unwrap();
    assert_eq!(doc.text, "Hello, UTF-8! café 日本語\n");
}

#[test]
fn western_accented_words_are_not_misread_as_shift_jis() {
    let ext = PlainTextExtractor;
    for (raw, expected) in [
        (&b"caf\xE9s"[..], "cafés"),
        (&b"m\xE1s"[..], "más"),
        (&b"s\xE3o"[..], "são"),
        (&b"p\xE8re"[..], "père"),
        (&b"\xEAtre"[..], "être"),
        (&b"m\xE4dchen"[..], "mädchen"),
    ] {
        let doc = ext.extract(raw, &ParserLimits::default()).unwrap();
        assert_eq!(doc.text, expected, "raw={raw:?}");
    }
}

#[test]
fn binary_starting_with_utf16_bom_is_rejected() {
    let ext = PlainTextExtractor;
    let bin_le = [0xFFu8, 0xFE, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00];
    assert_eq!(
        ext.extract(&bin_le, &ParserLimits::default()),
        Err(SkipReason::BinaryFile)
    );
    let bin_be = [0xFEu8, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03];
    assert_eq!(
        ext.extract(&bin_be, &ParserLimits::default()),
        Err(SkipReason::BinaryFile)
    );
}
