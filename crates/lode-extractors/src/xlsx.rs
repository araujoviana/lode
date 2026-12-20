use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use lode_core::{ExtractedDocument, ExtractedSpan, MatchLocation, ParserLimits, SkipReason};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use crate::DocumentExtractor;
use crate::zip_guard::{
    append_xml_general_ref, decode_xml_bytes, ensure_output_budget, read_zip_entry_bounded,
    validate_zip_archive,
};

const XLSX_EXTENSIONS: &[&str] = &["xlsx"];
const MAX_XLSX_CELLS: usize = 500_000;
const MAX_SHARED_STRINGS: usize = 1_000_000;
const MAX_XML_DEPTH: usize = 256;

/// OOXML `.xlsx` cell extractor using pre-flight ZIP bomb validation and
/// streaming `quick-xml` parsing (avoiding dense grid allocations on sparse
/// sheets such as `A1` + `XFD1048576`).
pub struct XlsxExtractor;

impl DocumentExtractor for XlsxExtractor {
    fn id(&self) -> &'static str {
        "xlsx"
    }

    fn extensions(&self) -> &'static [&'static str] {
        XLSX_EXTENSIONS
    }

    fn extract(
        &self,
        input: &[u8],
        limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason> {
        let result = catch_unwind(AssertUnwindSafe(|| {
            validate_zip_archive(input, limits)?;
            extract_xlsx_inner(input, limits)
        }));
        match result {
            Ok(inner) => inner,
            Err(_) => Err(SkipReason::Corrupt),
        }
    }
}

/// Converts a 0-based Excel column index to its column letters
/// (`0 -> "A"`, `25 -> "Z"`, `26 -> "AA"`, `701 -> "ZZ"`, `702 -> "AAA"`).
pub fn col_to_excel_letters(col_idx: u32) -> String {
    let mut n = u64::from(col_idx) + 1;
    let mut bytes = Vec::new();
    while n > 0 {
        let rem = ((n - 1) % 26) as u8;
        bytes.push(b'A' + rem);
        n = (n - 1) / 26;
    }
    bytes.reverse();
    String::from_utf8(bytes).unwrap_or_default()
}

fn extract_xlsx_inner(
    input: &[u8],
    limits: &ParserLimits,
) -> std::result::Result<ExtractedDocument, SkipReason> {
    let mut archive =
        zip::ZipArchive::new(std::io::Cursor::new(input)).map_err(|_| SkipReason::Corrupt)?;
    let mut total_decompressed = 0u64;

    let workbook_bytes = read_zip_entry_bounded(
        &mut archive,
        "xl/workbook.xml",
        limits,
        &mut total_decompressed,
    )?
    .ok_or(SkipReason::Corrupt)?;
    let workbook_xml = decode_xml_bytes(&workbook_bytes)?;
    let sheets = parse_workbook_sheets(&workbook_xml)?;

    let rels_bytes = read_zip_entry_bounded(
        &mut archive,
        "xl/_rels/workbook.xml.rels",
        limits,
        &mut total_decompressed,
    )?;
    let rels_map = match rels_bytes {
        Some(bytes) => parse_workbook_rels(&decode_xml_bytes(&bytes)?)?,
        None => HashMap::new(),
    };

    let shared_strings = match read_zip_entry_bounded(
        &mut archive,
        "xl/sharedStrings.xml",
        limits,
        &mut total_decompressed,
    )? {
        Some(bytes) => parse_shared_strings(&decode_xml_bytes(&bytes)?, limits)?,
        None => Vec::new(),
    };

    let mut text = String::new();
    let mut spans = Vec::new();
    let mut cell_count = 0usize;

    for (idx, (sheet_name, rel_id)) in sheets.into_iter().enumerate() {
        let part_path = match rel_id.as_deref().and_then(|id| rels_map.get(id)) {
            Some(path) => path.clone(),
            None => format!("xl/worksheets/sheet{}.xml", idx + 1),
        };
        let Some(sheet_bytes) =
            read_zip_entry_bounded(&mut archive, &part_path, limits, &mut total_decompressed)?
        else {
            continue;
        };
        let sheet_xml = decode_xml_bytes(&sheet_bytes)?;
        parse_worksheet(
            &sheet_xml,
            &sheet_name,
            &shared_strings,
            limits,
            &mut text,
            &mut spans,
            &mut cell_count,
        )?;
    }

    if text.is_empty() {
        return Err(SkipReason::NoExtractableText);
    }

    Ok(ExtractedDocument { text, spans })
}

fn push_tag(stack: &mut Vec<String>, local_name: &str) -> std::result::Result<(), SkipReason> {
    if stack.len() >= MAX_XML_DEPTH {
        return Err(SkipReason::Corrupt);
    }
    stack.push(local_name.to_owned());
    Ok(())
}

fn pop_matching_tag(
    stack: &mut Vec<String>,
    local_name: &str,
) -> std::result::Result<(), SkipReason> {
    match stack.pop() {
        Some(expected) if expected == local_name => Ok(()),
        _ => Err(SkipReason::Corrupt),
    }
}

fn attr_value(e: &BytesStart<'_>, target_local: &str) -> Option<String> {
    for attr in e.attributes().flatten() {
        let key = attr.key.local_name();
        if key.into_inner() == target_local
            && let Ok(val) = attr.normalized_value(quick_xml::XmlVersion::Explicit1_0)
        {
            return Some(val.into_owned());
        }
    }
    None
}

fn parse_workbook_sheets(
    xml: &str,
) -> std::result::Result<Vec<(String, Option<String>)>, SkipReason> {
    let mut reader = Reader::from_str(xml);
    let mut stack = Vec::new();
    let mut sheets = Vec::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name().into_inner().to_owned();
                if local == "sheet"
                    && let Some(name) = attr_value(&e, "name")
                {
                    let rid = attr_value(&e, "id");
                    sheets.push((name, rid));
                }
                push_tag(&mut stack, &local)?;
            }
            Ok(Event::Empty(e)) => {
                if e.local_name().into_inner() == "sheet"
                    && let Some(name) = attr_value(&e, "name")
                {
                    let rid = attr_value(&e, "id");
                    sheets.push((name, rid));
                }
            }
            Ok(Event::End(e)) => {
                pop_matching_tag(&mut stack, e.local_name().into_inner())?;
            }
            Ok(Event::Eof) => {
                if !stack.is_empty() {
                    return Err(SkipReason::Corrupt);
                }
                break;
            }
            Err(_) => return Err(SkipReason::Corrupt),
            _ => {}
        }
    }

    Ok(sheets)
}

fn normalize_workbook_target(target: &str) -> Option<String> {
    let trimmed = target.trim();
    if trimmed.is_empty() || trimmed.contains(':') || trimmed.contains('\\') {
        return None;
    }
    let without_leading = trimmed.trim_start_matches('/');
    let full = if without_leading.starts_with("xl/") {
        without_leading.to_owned()
    } else {
        format!("xl/{without_leading}")
    };
    if full.split('/').any(|seg| seg.is_empty() || seg == "..") {
        return None;
    }
    Some(full)
}

fn parse_workbook_rels(xml: &str) -> std::result::Result<HashMap<String, String>, SkipReason> {
    let mut reader = Reader::from_str(xml);
    let mut stack = Vec::new();
    let mut rels = HashMap::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name().into_inner().to_owned();
                if local == "Relationship"
                    && attr_value(&e, "TargetMode").as_deref() != Some("External")
                    && let (Some(id), Some(target)) =
                        (attr_value(&e, "Id"), attr_value(&e, "Target"))
                    && let Some(norm) = normalize_workbook_target(&target)
                {
                    rels.insert(id, norm);
                }
                push_tag(&mut stack, &local)?;
            }
            Ok(Event::Empty(e)) => {
                if e.local_name().into_inner() == "Relationship"
                    && attr_value(&e, "TargetMode").as_deref() != Some("External")
                    && let (Some(id), Some(target)) =
                        (attr_value(&e, "Id"), attr_value(&e, "Target"))
                    && let Some(norm) = normalize_workbook_target(&target)
                {
                    rels.insert(id, norm);
                }
            }
            Ok(Event::End(e)) => {
                pop_matching_tag(&mut stack, e.local_name().into_inner())?;
            }
            Ok(Event::Eof) => {
                if !stack.is_empty() {
                    return Err(SkipReason::Corrupt);
                }
                break;
            }
            Err(_) => return Err(SkipReason::Corrupt),
            _ => {}
        }
    }

    Ok(rels)
}

fn parse_shared_strings(
    xml: &str,
    limits: &ParserLimits,
) -> std::result::Result<Vec<String>, SkipReason> {
    let mut reader = Reader::from_str(xml);
    let mut stack = Vec::new();
    let mut strings = Vec::new();
    let mut current = String::new();
    let mut in_si = false;
    let mut in_t = false;
    let mut skip_phonetic_depth = 0usize;
    let mut total_bytes = 0usize;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name().into_inner().to_owned();
                match local.as_str() {
                    "si" => {
                        in_si = true;
                        current.clear();
                    }
                    "rPh" if in_si => {
                        skip_phonetic_depth = skip_phonetic_depth.saturating_add(1);
                    }
                    "t" if in_si && skip_phonetic_depth == 0 => {
                        in_t = true;
                    }
                    _ => {}
                }
                push_tag(&mut stack, &local)?;
            }
            Ok(Event::End(e)) => {
                let local = e.local_name().into_inner();
                pop_matching_tag(&mut stack, local)?;
                match local {
                    "t" => in_t = false,
                    "rPh" => skip_phonetic_depth = skip_phonetic_depth.saturating_sub(1),
                    "si" if in_si => {
                        in_si = false;
                        in_t = false;
                        skip_phonetic_depth = 0;
                        if strings.len() >= MAX_SHARED_STRINGS {
                            return Err(SkipReason::TooLarge);
                        }
                        strings.push(std::mem::take(&mut current));
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) if in_t && skip_phonetic_depth == 0 => {
                let s = e.xml10_content();
                ensure_output_budget(total_bytes, s.len(), limits)?;
                total_bytes = total_bytes.saturating_add(s.len());
                current.push_str(&s);
            }
            Ok(Event::CData(e)) if in_t && skip_phonetic_depth == 0 => {
                let s = e.xml10_content();
                ensure_output_budget(total_bytes, s.len(), limits)?;
                total_bytes = total_bytes.saturating_add(s.len());
                current.push_str(&s);
            }
            Ok(Event::GeneralRef(e)) if in_t && skip_phonetic_depth == 0 => {
                ensure_output_budget(total_bytes, 4, limits)?;
                let before = current.len();
                append_xml_general_ref(&mut current, &e)?;
                total_bytes = total_bytes.saturating_add(current.len().saturating_sub(before));
            }
            Ok(Event::Eof) => {
                if !stack.is_empty() {
                    return Err(SkipReason::Corrupt);
                }
                break;
            }
            Err(_) => return Err(SkipReason::Corrupt),
            _ => {}
        }
    }

    Ok(strings)
}

fn is_valid_cell_ref(s: &str) -> bool {
    if s.is_empty() || s.len() > 16 {
        return false;
    }
    let mut seen_digit = false;
    let mut seen_letter = false;
    for b in s.bytes() {
        if b.is_ascii_alphabetic() {
            if seen_digit {
                return false;
            }
            seen_letter = true;
        } else if b.is_ascii_digit() {
            if !seen_letter {
                return false;
            }
            seen_digit = true;
        } else {
            return false;
        }
    }
    seen_letter && seen_digit
}

fn parse_worksheet(
    xml: &str,
    sheet_name: &str,
    shared_strings: &[String],
    limits: &ParserLimits,
    text: &mut String,
    spans: &mut Vec<ExtractedSpan>,
    cell_count: &mut usize,
) -> std::result::Result<(), SkipReason> {
    let mut reader = Reader::from_str(xml);
    let mut stack = Vec::new();
    let mut current_row: u32 = 0;
    let mut current_col: u32 = 0;

    let mut in_cell = false;
    let mut cell_ref = String::new();
    let mut cell_type = String::new();
    let mut in_value = false;
    let mut in_inline_str = false;
    let mut in_inline_t = false;
    let mut cell_buf = String::new();

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name().into_inner().to_owned();
                match local.as_str() {
                    "row" => {
                        if let Some(r_str) = attr_value(&e, "r")
                            && let Ok(r) = r_str.parse::<u32>()
                        {
                            current_row = r;
                        } else {
                            current_row = current_row.saturating_add(1);
                        }
                        current_col = 0;
                    }
                    "c" => {
                        // Count EVERY `<c>` element (including empty/error cells)
                        // so sparse/empty-cell floods cannot bypass MAX_XLSX_CELLS.
                        *cell_count = cell_count.saturating_add(1);
                        if *cell_count > MAX_XLSX_CELLS {
                            return Err(SkipReason::TooLarge);
                        }
                        in_cell = true;
                        in_value = false;
                        in_inline_str = false;
                        in_inline_t = false;
                        cell_buf.clear();
                        cell_type = attr_value(&e, "t").unwrap_or_default();
                        cell_ref = match attr_value(&e, "r") {
                            Some(r) if is_valid_cell_ref(&r) => r.to_ascii_uppercase(),
                            _ => format!(
                                "{}{}",
                                col_to_excel_letters(current_col),
                                current_row.max(1)
                            ),
                        };
                        current_col = current_col.saturating_add(1);
                    }
                    "v" if in_cell => {
                        in_value = true;
                    }
                    "is" if in_cell => {
                        in_inline_str = true;
                    }
                    "t" if in_cell && in_inline_str => {
                        in_inline_t = true;
                    }
                    _ => {}
                }
                push_tag(&mut stack, &local)?;
            }
            Ok(Event::Empty(e)) => {
                if e.local_name().into_inner() == "c" {
                    *cell_count = cell_count.saturating_add(1);
                    if *cell_count > MAX_XLSX_CELLS {
                        return Err(SkipReason::TooLarge);
                    }
                    current_col = current_col.saturating_add(1);
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name().into_inner();
                pop_matching_tag(&mut stack, local)?;
                match local {
                    "v" => in_value = false,
                    "t" => in_inline_t = false,
                    "is" => in_inline_str = false,
                    "c" if in_cell => {
                        in_cell = false;
                        in_value = false;
                        in_inline_str = false;
                        in_inline_t = false;
                        emit_cell(
                            sheet_name,
                            &cell_ref,
                            &cell_type,
                            &cell_buf,
                            shared_strings,
                            limits,
                            text,
                            spans,
                        )?;
                        cell_buf.clear();
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) if in_cell && (in_value || in_inline_t) => {
                let s = e.xml10_content();
                ensure_output_budget(text.len(), cell_buf.len().saturating_add(s.len()), limits)?;
                cell_buf.push_str(&s);
            }
            Ok(Event::CData(e)) if in_cell && (in_value || in_inline_t) => {
                let s = e.xml10_content();
                ensure_output_budget(text.len(), cell_buf.len().saturating_add(s.len()), limits)?;
                cell_buf.push_str(&s);
            }
            Ok(Event::GeneralRef(e)) if in_cell && (in_value || in_inline_t) => {
                ensure_output_budget(text.len(), cell_buf.len().saturating_add(4), limits)?;
                append_xml_general_ref(&mut cell_buf, &e)?;
            }
            Ok(Event::Eof) => {
                if !stack.is_empty() {
                    return Err(SkipReason::Corrupt);
                }
                break;
            }
            Err(_) => return Err(SkipReason::Corrupt),
            _ => {}
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_cell(
    sheet_name: &str,
    cell_ref: &str,
    cell_type: &str,
    raw_value: &str,
    shared_strings: &[String],
    limits: &ParserLimits,
    text: &mut String,
    spans: &mut Vec<ExtractedSpan>,
) -> std::result::Result<(), SkipReason> {
    let resolved: &str = match cell_type {
        "e" => return Ok(()),
        "s" => {
            let Ok(idx) = raw_value.trim().parse::<usize>() else {
                return Ok(());
            };
            let Some(s) = shared_strings.get(idx) else {
                return Ok(());
            };
            s.as_str()
        }
        "b" => match raw_value.trim() {
            "1" => "true",
            "0" => "false",
            other => other,
        },
        _ => raw_value,
    };

    let trimmed = resolved.trim();
    if trimmed.is_empty() {
        return Ok(());
    }

    let sep = usize::from(!text.is_empty());
    ensure_output_budget(text.len(), sep.saturating_add(trimmed.len()), limits)?;
    if !text.is_empty() {
        text.push('\n');
    }
    let byte_offset = text.len();
    text.push_str(trimmed);
    spans.push(ExtractedSpan {
        byte_offset,
        location: MatchLocation::XlsxCell {
            sheet: sheet_name.to_owned(),
            cell: cell_ref.to_owned(),
        },
    });
    Ok(())
}
