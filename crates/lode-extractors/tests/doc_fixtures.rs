use std::io::{Cursor, Write};
use std::path::PathBuf;

use lode_core::{MatchLocation, ParserLimits, SkipReason};
use lode_extractors::xlsx::col_to_excel_letters;
use lode_extractors::zip_guard::{
    OLE_MAGIC, is_ole_encrypted, list_zip_names, read_zip_entry_bounded, validate_zip_archive,
};
use lode_extractors::{
    DocumentExtractor, ExtractorRegistry, LegacyOfficeExtractor, is_structured_doc_ext,
};
use zip::ZipArchive;
use zip::write::SimpleFileOptions;

fn doc_fixture(name: &str) -> Vec<u8> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("docs")
        .join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
}

fn default_limits() -> ParserLimits {
    ParserLimits::default()
}

fn build_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(&mut buf));
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    buf
}

fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let mut writer = zip::ZipWriter::new(Cursor::new(&mut buf));
        let opts = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (name, data) in entries {
            writer.start_file(*name, opts).unwrap();
            writer.write_all(data).unwrap();
        }
        writer.finish().unwrap();
    }
    buf
}

/// Overwrites the declared uncompressed size in both the local file header and
/// central directory header for a single-entry zip, simulating a lying header.
fn spoof_single_entry_sizes(
    zip_bytes: &mut [u8],
    new_compressed: Option<u32>,
    new_uncompressed: Option<u32>,
) {
    // Local file header signature: PK\x03\x04
    assert_eq!(&zip_bytes[0..4], b"PK\x03\x04");
    if let Some(c) = new_compressed {
        zip_bytes[18..22].copy_from_slice(&c.to_le_bytes());
    }
    if let Some(u) = new_uncompressed {
        zip_bytes[22..26].copy_from_slice(&u.to_le_bytes());
    }
    // Central directory header signature: PK\x01\x02
    if let Some(cd_pos) = zip_bytes.windows(4).position(|w| w == b"PK\x01\x02") {
        if let Some(c) = new_compressed {
            zip_bytes[cd_pos + 20..cd_pos + 24].copy_from_slice(&c.to_le_bytes());
        }
        if let Some(u) = new_uncompressed {
            zip_bytes[cd_pos + 24..cd_pos + 28].copy_from_slice(&u.to_le_bytes());
        }
    }
}

/// Sets the general purpose bit 0 (encrypted) flag in both local and central headers.
fn set_single_entry_encrypted_flag(zip_bytes: &mut [u8]) {
    assert_eq!(&zip_bytes[0..4], b"PK\x03\x04");
    let local_flags = u16::from_le_bytes([zip_bytes[6], zip_bytes[7]]) | 0x0001;
    zip_bytes[6..8].copy_from_slice(&local_flags.to_le_bytes());
    if let Some(cd_pos) = zip_bytes.windows(4).position(|w| w == b"PK\x01\x02") {
        let cd_flags = u16::from_le_bytes([zip_bytes[cd_pos + 8], zip_bytes[cd_pos + 9]]) | 0x0001;
        zip_bytes[cd_pos + 8..cd_pos + 10].copy_from_slice(&cd_flags.to_le_bytes());
    }
}

#[test]
fn pdf_sample_extracts_per_page_spans() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("pdf", &doc_fixture("sample.pdf"), &default_limits())
        .unwrap();

    assert_eq!(doc.spans.len(), 2);
    assert_eq!(doc.spans[0].location, MatchLocation::PdfPage { page: 1 });
    assert_eq!(doc.spans[1].location, MatchLocation::PdfPage { page: 2 });
    assert_eq!(doc.spans[0].byte_offset, 0);

    let p1 = &doc.text[doc.spans[0].byte_offset..doc.spans[1].byte_offset];
    let p2 = &doc.text[doc.spans[1].byte_offset..];
    assert!(p1.contains("AlphaInvoice") && p1.contains("page one quartz"));
    assert!(p2.contains("BetaReceipt") && p2.contains("page two basalt"));
}

#[test]
fn pdf_empty_scanned_returns_no_extractable_text() {
    let registry = ExtractorRegistry::with_defaults();
    let err = registry
        .extract("PDF", &doc_fixture("empty_scanned.pdf"), &default_limits())
        .unwrap_err();
    assert_eq!(err, SkipReason::NoExtractableText);
}

#[test]
fn pdf_encrypted_returns_encrypted() {
    let registry = ExtractorRegistry::with_defaults();
    let err = registry
        .extract("pdf", &doc_fixture("encrypted.pdf"), &default_limits())
        .unwrap_err();
    assert_eq!(err, SkipReason::Encrypted);
}

#[test]
fn pdf_corrupt_returns_corrupt() {
    let registry = ExtractorRegistry::with_defaults();
    let err = registry
        .extract("pdf", &doc_fixture("corrupt.pdf"), &default_limits())
        .unwrap_err();
    assert_eq!(err, SkipReason::Corrupt);
}

#[test]
fn docx_sample_extracts_paragraphs_and_header() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("docx", &doc_fixture("sample.docx"), &default_limits())
        .unwrap();

    assert!(doc.text.contains("Quarterly budget summary"));
    assert!(doc.text.contains("Total variance:\t42 & rising"));
    assert!(doc.text.contains("Confidential Header"));
    assert!(
        !doc.text.contains("ignored_field"),
        "w:instrText should be skipped, got: {}",
        doc.text
    );

    assert_eq!(doc.spans.len(), 3);
    assert_eq!(doc.spans[0].location, MatchLocation::Paragraph { index: 1 });
    assert_eq!(doc.spans[1].location, MatchLocation::Paragraph { index: 2 });
    assert_eq!(doc.spans[2].location, MatchLocation::Paragraph { index: 3 });
    assert!(doc.text[doc.spans[0].byte_offset..].starts_with("Quarterly budget summary"));
    assert!(doc.text[doc.spans[1].byte_offset..].starts_with("Total variance:\t42 & rising"));
    assert!(doc.text[doc.spans[2].byte_offset..].starts_with("Confidential Header"));
}

#[test]
fn docx_zip_bomb_returns_too_large() {
    let registry = ExtractorRegistry::with_defaults();
    let err = registry
        .extract("docx", &doc_fixture("zip_bomb.docx"), &default_limits())
        .unwrap_err();
    assert_eq!(err, SkipReason::TooLarge);
}

#[test]
fn docx_corrupt_returns_corrupt() {
    let registry = ExtractorRegistry::with_defaults();
    let err = registry
        .extract("docx", &doc_fixture("corrupt.docx"), &default_limits())
        .unwrap_err();
    assert_eq!(err, SkipReason::Corrupt);
}

#[test]
fn docx_ole_encrypted_returns_encrypted() {
    let registry = ExtractorRegistry::with_defaults();
    let err = registry
        .extract(
            "docx",
            &doc_fixture("encrypted_office.docx"),
            &default_limits(),
        )
        .unwrap_err();
    assert_eq!(err, SkipReason::Encrypted);
}

#[test]
fn xlsx_sample_extracts_sheets_and_exact_cells() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("xlsx", &doc_fixture("sample.xlsx"), &default_limits())
        .unwrap();

    let find_cell = |sheet: &str, cell: &str| -> Option<&str> {
        let pos = doc.spans.iter().position(|s| {
            matches!(
                &s.location,
                MatchLocation::XlsxCell { sheet: sh, cell: c } if sh == sheet && c == cell
            )
        })?;
        let start = doc.spans[pos].byte_offset;
        let end = doc
            .spans
            .get(pos + 1)
            .map_or(doc.text.len(), |s| s.byte_offset);
        Some(doc.text[start..end].trim_end_matches('\n'))
    };

    assert_eq!(find_cell("Summary", "A1"), Some("Metric"));
    assert_eq!(find_cell("Summary", "B1"), Some("Value"));
    assert_eq!(find_cell("Summary", "A2"), Some("Revenue"));
    assert_eq!(find_cell("Summary", "B2"), Some("12500"));
    assert_eq!(find_cell("Expenses", "A1"), Some("Item"));
    assert_eq!(find_cell("Expenses", "B1"), Some("Cost"));
    assert_eq!(find_cell("Expenses", "A2"), Some("Hosting"));
    assert_eq!(find_cell("Expenses", "B2"), Some("350.5"));
    assert_eq!(find_cell("Expenses", "C2"), Some("true"));
}

#[test]
fn xlsx_rejects_non_a1_origin_offset_bug() {
    // First populated cell is at C5 (row index 4, col index 2).
    let xlsx = build_zip(&[
        (
            "[Content_Types].xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
  <Default Extension="xml" ContentType="application/xml"/>
  <Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
  <Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
</Types>"#,
        ),
        (
            "_rels/.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>"#,
        ),
        (
            "xl/workbook.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Offset" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#,
        ),
        (
            "xl/_rels/workbook.xml.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#,
        ),
        (
            "xl/worksheets/sheet1.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="5"><c r="C5" t="inlineStr"><is><t>Beacon</t></is></c></row>
  </sheetData>
</worksheet>"#,
        ),
    ]);

    let registry = ExtractorRegistry::with_defaults();
    let doc = registry.extract("xlsx", &xlsx, &default_limits()).unwrap();
    assert_eq!(doc.text, "Beacon");
    assert_eq!(
        doc.spans[0].location,
        MatchLocation::XlsxCell {
            sheet: "Offset".into(),
            cell: "C5".into()
        }
    );
}

#[test]
fn xlsx_zip_bomb_is_blocked_before_calamine() {
    let registry = ExtractorRegistry::with_defaults();
    let err = registry
        .extract("xlsx", &doc_fixture("zip_bomb.docx"), &default_limits())
        .unwrap_err();
    assert_eq!(err, SkipReason::TooLarge);
}

#[test]
fn pptx_sample_sorts_slides_numerically_and_includes_notes() {
    let registry = ExtractorRegistry::with_defaults();
    let doc = registry
        .extract("pptx", &doc_fixture("sample.pptx"), &default_limits())
        .unwrap();

    let slide_order: Vec<u32> = doc
        .spans
        .iter()
        .filter_map(|s| match s.location {
            MatchLocation::PptxSlide { slide } => Some(slide),
            _ => None,
        })
        .collect();
    assert_eq!(slide_order, vec![1, 2, 10]);

    let s1_pos = doc.text.find("Slide One Title").unwrap();
    let note1_pos = doc.text.find("Presenter note alpha").unwrap();
    let s2_pos = doc.text.find("Slide Two Details").unwrap();
    let s10_pos = doc.text.find("Slide Ten Conclusion").unwrap();
    assert!(s1_pos < s2_pos && s2_pos < s10_pos);
    assert!(note1_pos > s1_pos && note1_pos < s2_pos);
}

#[test]
fn legacy_office_returns_unsupported_format() {
    let registry = ExtractorRegistry::with_defaults();
    assert_eq!(LegacyOfficeExtractor.id(), "legacy-office");
    for ext in ["doc", "xls", "ppt", ".DOC", ".Xls", "PPT"] {
        assert_eq!(
            registry.extract(ext, b"anything", &default_limits()),
            Err(SkipReason::UnsupportedFormat),
            "ext={ext}"
        );
    }
}

#[test]
fn structured_doc_ext_classification() {
    for ext in [
        "pdf", "docx", "xlsx", "pptx", "doc", "xls", "ppt", ".PDF", "DocX",
    ] {
        assert!(is_structured_doc_ext(ext), "expected structured: {ext}");
    }
    for ext in ["txt", "rs", "md", "bin", "csv", ""] {
        assert!(
            !is_structured_doc_ext(ext),
            "expected non-structured: {ext}"
        );
    }
}

#[test]
fn excel_column_letters_edge_cases() {
    assert_eq!(col_to_excel_letters(0), "A");
    assert_eq!(col_to_excel_letters(25), "Z");
    assert_eq!(col_to_excel_letters(26), "AA");
    assert_eq!(col_to_excel_letters(27), "AB");
    assert_eq!(col_to_excel_letters(701), "ZZ");
    assert_eq!(col_to_excel_letters(702), "AAA");
}

#[test]
fn zip_guard_detects_ole_encrypted_magic() {
    assert!(is_ole_encrypted(OLE_MAGIC));
    assert!(is_ole_encrypted(&doc_fixture("encrypted_office.docx")));
    assert!(!is_ole_encrypted(&OLE_MAGIC[..7]));
    assert!(!is_ole_encrypted(b"PK\x03\x04rest"));
}

#[test]
fn zip_guard_returns_none_for_missing_entry_and_lists_names() {
    let zip = build_zip(&[("a.xml", b"<a/>"), ("b.xml", b"<b/>")]);
    let mut archive = ZipArchive::new(Cursor::new(zip.as_slice())).unwrap();
    let names = list_zip_names(&archive).unwrap();
    assert_eq!(names, vec!["a.xml", "b.xml"]);

    let mut total = 0u64;
    let missing =
        read_zip_entry_bounded(&mut archive, "missing.xml", &default_limits(), &mut total).unwrap();
    assert_eq!(missing, None);
    assert_eq!(total, 0);
}

#[test]
fn zip_guard_catches_spoofed_declared_size() {
    // Real payload is 16 KiB of zeros, compressed size is tiny (~60 bytes).
    let payload = vec![b'A'; 16 * 1024];
    let mut zip = build_zip(&[("word/document.xml", &payload)]);
    // Lie in header: claim uncompressed size is only 10 bytes.
    spoof_single_entry_sizes(&mut zip, None, Some(10));

    let limits = ParserLimits {
        max_decompressed_entry_bytes: 1024,
        max_decompressed_total_bytes: 1024 * 1024,
        max_compression_ratio: 1000,
        ..ParserLimits::default()
    };

    let mut archive = ZipArchive::new(Cursor::new(zip.as_slice())).unwrap();
    let mut total = 0u64;
    let err =
        read_zip_entry_bounded(&mut archive, "word/document.xml", &limits, &mut total).unwrap_err();
    assert_eq!(err, SkipReason::TooLarge);

    assert_eq!(
        validate_zip_archive(&zip, &limits),
        Err(SkipReason::TooLarge)
    );
}

#[test]
fn zip_guard_catches_encrypted_entry_flag() {
    let mut zip = build_stored_zip(&[("word/document.xml", b"<w:document/>")]);
    set_single_entry_encrypted_flag(&mut zip);

    let mut archive = ZipArchive::new(Cursor::new(zip.as_slice())).unwrap();
    let mut total = 0u64;
    let err = read_zip_entry_bounded(
        &mut archive,
        "word/document.xml",
        &default_limits(),
        &mut total,
    )
    .unwrap_err();
    assert_eq!(err, SkipReason::Encrypted);

    assert_eq!(
        validate_zip_archive(&zip, &default_limits()),
        Err(SkipReason::Encrypted)
    );
}

#[test]
fn zip_guard_catches_zero_compressed_size_anomaly() {
    let payload = vec![b'X'; 2048];
    let mut zip = build_stored_zip(&[("word/document.xml", &payload)]);
    spoof_single_entry_sizes(&mut zip, Some(0), None);

    let mut archive = ZipArchive::new(Cursor::new(zip.as_slice())).unwrap();
    let mut total = 0u64;
    let err = read_zip_entry_bounded(
        &mut archive,
        "word/document.xml",
        &default_limits(),
        &mut total,
    )
    .unwrap_err();
    assert_eq!(err, SkipReason::TooLarge);

    assert_eq!(
        validate_zip_archive(&zip, &default_limits()),
        Err(SkipReason::TooLarge)
    );
}

#[test]
fn zip_guard_enforces_total_decompressed_budget_across_entries() {
    let data = vec![b'z'; 600];
    let zip = build_stored_zip(&[("a.xml", &data), ("b.xml", &data)]);
    let limits = ParserLimits {
        max_decompressed_entry_bytes: 1000,
        max_decompressed_total_bytes: 1000,
        ..ParserLimits::default()
    };

    let mut archive = ZipArchive::new(Cursor::new(zip.as_slice())).unwrap();
    let mut total = 0u64;
    let a = read_zip_entry_bounded(&mut archive, "a.xml", &limits, &mut total)
        .unwrap()
        .unwrap();
    assert_eq!(a.len(), 600);
    assert_eq!(total, 600);

    let err = read_zip_entry_bounded(&mut archive, "b.xml", &limits, &mut total).unwrap_err();
    assert_eq!(err, SkipReason::TooLarge);

    assert_eq!(
        validate_zip_archive(&zip, &limits),
        Err(SkipReason::TooLarge)
    );
}

#[test]
fn structured_extractors_enforce_max_input_bytes() {
    let registry = ExtractorRegistry::with_defaults();
    let tiny = ParserLimits {
        max_input_bytes: 8,
        ..ParserLimits::default()
    };
    for (ext, file) in [
        ("pdf", "sample.pdf"),
        ("docx", "sample.docx"),
        ("xlsx", "sample.xlsx"),
        ("pptx", "sample.pptx"),
    ] {
        let err = registry
            .extract(ext, &doc_fixture(file), &tiny)
            .unwrap_err();
        assert_eq!(err, SkipReason::TooLarge, "ext={ext}");
    }
}

#[test]
fn xlsx_sparse_a1_and_xfd1048576_does_not_oom() {
    let xlsx = build_zip(&[
        (
            "xl/workbook.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Sparse" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#,
        ),
        (
            "xl/_rels/workbook.xml.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
</Relationships>"#,
        ),
        (
            "xl/worksheets/sheet1.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1"><c r="A1" t="inlineStr"><is><t>TopLeft</t></is></c></row>
    <row r="1048576"><c r="XFD1048576" t="inlineStr"><is><t>BottomRight</t></is></c></row>
  </sheetData>
</worksheet>"#,
        ),
    ]);

    let registry = ExtractorRegistry::with_defaults();
    let doc = registry.extract("xlsx", &xlsx, &default_limits()).unwrap();
    assert_eq!(doc.spans.len(), 2);
    assert_eq!(
        doc.spans[0].location,
        MatchLocation::XlsxCell {
            sheet: "Sparse".into(),
            cell: "A1".into()
        }
    );
    assert_eq!(
        doc.spans[1].location,
        MatchLocation::XlsxCell {
            sheet: "Sparse".into(),
            cell: "XFD1048576".into()
        }
    );
    assert!(doc.text.contains("TopLeft") && doc.text.contains("BottomRight"));
}

#[test]
fn xlsx_shared_strings_rich_text_and_booleans() {
    let xlsx = build_zip(&[
        (
            "xl/workbook.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"
          xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">
  <sheets><sheet name="Rich" sheetId="1" r:id="rId1"/></sheets>
</workbook>"#,
        ),
        (
            "xl/_rels/workbook.xml.rels",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
  <Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="/xl/worksheets/sheet1.xml"/>
</Relationships>"#,
        ),
        (
            "xl/sharedStrings.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <si><r><t>Hello </t></r><r><t>World &amp; Co</t></r><rPh><t>skip</t></rPh></si>
</sst>"#,
        ),
        (
            "xl/worksheets/sheet1.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
  <sheetData>
    <row r="1">
      <c r="A1" t="s"><v>0</v></c>
      <c r="B1" t="b"><v>1</v></c>
      <c r="C1" t="e"><v>#DIV/0!</v></c>
    </row>
  </sheetData>
</worksheet>"#,
        ),
    ]);

    let registry = ExtractorRegistry::with_defaults();
    let doc = registry.extract("xlsx", &xlsx, &default_limits()).unwrap();
    assert!(doc.text.contains("Hello World & Co"));
    assert!(doc.text.contains("true"));
    assert!(!doc.text.contains("skip"));
    assert!(!doc.text.contains("DIV/0"));
}

#[test]
fn docx_nested_paragraph_preserves_outer_text_and_dedups_headers() {
    let mut docx = build_zip(&[
        (
            "word/document.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:body>
    <w:p>
      <w:r><w:t>Outer start </w:t></w:r>
      <w:txbxContent><w:p><w:r><w:t>Inner textbox</w:t></w:r></w:p></w:txbxContent>
      <w:r><w:t>outer end</w:t></w:r>
    </w:p>
  </w:body>
</w:document>"#,
        ),
        (
            "word/header1.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:r><w:t>UniqueHeader</w:t></w:r></w:p>
</w:hdr>"#,
        ),
        (
            "word/header2.xml",
            br#"<?xml version="1.0" encoding="UTF-8"?>
<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
  <w:p><w:r><w:t>UniqueHeader</w:t></w:r></w:p>
</w:hdr>"#,
        ),
    ]);
    // Patch raw ZIP bytes so `word/header2.xml` becomes a duplicate `word/header1.xml`
    // in both local and central directory headers (same length, valid offsets).
    let needle = b"word/header2.xml";
    let replacement = b"word/header1.xml";
    let mut patched = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = docx[pos..].windows(needle.len()).position(|w| w == needle) {
        let idx = pos + rel;
        docx[idx..idx + needle.len()].copy_from_slice(replacement);
        pos = idx + needle.len();
        patched += 1;
    }
    assert_eq!(patched, 2);

    let registry = ExtractorRegistry::with_defaults();
    let doc = registry.extract("docx", &docx, &default_limits()).unwrap();
    assert!(doc.text.contains("Inner textbox"));
    assert!(doc.text.contains("Outer start outer end"));
    assert_eq!(doc.text.matches("UniqueHeader").count(), 1);
}

#[test]
fn xml_mismatched_tags_and_leading_zero_slides_handled() {
    let bad_docx = build_zip(&[(
        "word/document.xml",
        br#"<w:document><w:body><w:p><w:t>oops</w:p></w:t></w:body></w:document>"#,
    )]);
    let registry = ExtractorRegistry::with_defaults();
    assert_eq!(
        registry.extract("docx", &bad_docx, &default_limits()),
        Err(SkipReason::Corrupt)
    );

    let pptx = build_zip(&[
        (
            "ppt/slides/slide01.xml",
            br#"<p:sld><a:p><a:t>LeadingZeroIgnored</a:t></a:p></p:sld>"#,
        ),
        (
            "ppt/slides/slide1.xml",
            br#"<p:sld><a:p><a:t>RealSlideOne</a:t></a:p></p:sld>"#,
        ),
    ]);
    let doc = registry.extract("pptx", &pptx, &default_limits()).unwrap();
    assert!(doc.text.contains("RealSlideOne"));
    assert!(!doc.text.contains("LeadingZeroIgnored"));
}
