use std::panic::{AssertUnwindSafe, catch_unwind};

use lode_core::{ExtractedDocument, ExtractedSpan, MatchLocation, ParserLimits, SkipReason};
use quick_xml::Reader;
use quick_xml::events::Event;

use crate::DocumentExtractor;
use crate::zip_guard::{
    append_xml_general_ref, decode_xml_bytes, ensure_output_budget, list_zip_names,
    open_zip_checked, read_zip_entry_bounded,
};

const DOCX_EXTENSIONS: &[&str] = &["docx"];
const MAX_XML_DEPTH: usize = 256;

/// OOXML `.docx` paragraph extractor using bounded ZIP reads and streaming XML parsing.
pub struct DocxExtractor;

impl DocumentExtractor for DocxExtractor {
    fn id(&self) -> &'static str {
        "docx"
    }

    fn extensions(&self) -> &'static [&'static str] {
        DOCX_EXTENSIONS
    }

    fn extract(
        &self,
        input: &[u8],
        limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason> {
        let result = catch_unwind(AssertUnwindSafe(|| extract_docx_inner(input, limits)));
        match result {
            Ok(inner) => inner,
            Err(_) => Err(SkipReason::Corrupt),
        }
    }
}

fn extract_docx_inner(
    input: &[u8],
    limits: &ParserLimits,
) -> std::result::Result<ExtractedDocument, SkipReason> {
    let mut archive = open_zip_checked(input, limits)?;
    let parts = collect_docx_parts(&archive)?;

    let mut total_decompressed = 0u64;
    let mut text = String::new();
    let mut spans = Vec::new();
    let mut paragraph_index = 0u32;

    for part in parts {
        let Some(bytes) =
            read_zip_entry_bounded(&mut archive, &part, limits, &mut total_decompressed)?
        else {
            continue;
        };
        let xml = decode_xml_bytes(&bytes)?;
        parse_docx_part(&xml, limits, &mut text, &mut spans, &mut paragraph_index)?;
    }

    if text.is_empty() {
        return Err(SkipReason::NoExtractableText);
    }

    Ok(ExtractedDocument { text, spans })
}

fn parse_numbered_docx_part(name: &str, prefix: &str) -> Option<u32> {
    let rest = name.strip_prefix(prefix)?.strip_suffix(".xml")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if rest.len() > 1 && rest.starts_with('0') {
        return None;
    }
    rest.parse::<u32>().ok()
}

fn collect_docx_parts(
    archive: &zip::ZipArchive<std::io::Cursor<&[u8]>>,
) -> std::result::Result<Vec<String>, SkipReason> {
    let names = list_zip_names(archive)?;
    let mut parts = Vec::new();

    if names.iter().any(|n| n == "word/document.xml") {
        parts.push("word/document.xml".to_owned());
    }

    let mut headers: Vec<(u32, String)> = names
        .iter()
        .filter_map(|n| parse_numbered_docx_part(n, "word/header").map(|idx| (idx, n.clone())))
        .collect();
    headers.sort_by_key(|(idx, _)| *idx);
    headers.dedup_by(|a, b| a.1 == b.1);
    parts.extend(headers.into_iter().map(|(_, n)| n));

    let mut footers: Vec<(u32, String)> = names
        .iter()
        .filter_map(|n| parse_numbered_docx_part(n, "word/footer").map(|idx| (idx, n.clone())))
        .collect();
    footers.sort_by_key(|(idx, _)| *idx);
    footers.dedup_by(|a, b| a.1 == b.1);
    parts.extend(footers.into_iter().map(|(_, n)| n));

    for extra in ["word/footnotes.xml", "word/endnotes.xml"] {
        if names.iter().any(|n| n == extra) {
            parts.push(extra.to_owned());
        }
    }

    Ok(parts)
}

fn buffered_len(stack: &[String]) -> usize {
    stack
        .iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.len()))
}

fn parse_docx_part(
    xml: &str,
    limits: &ParserLimits,
    text: &mut String,
    spans: &mut Vec<ExtractedSpan>,
    paragraph_index: &mut u32,
) -> std::result::Result<(), SkipReason> {
    let mut reader = Reader::from_str(xml);
    let mut tag_stack: Vec<String> = Vec::new();
    let mut para_stack: Vec<String> = Vec::new();
    let mut text_depth = 0usize;
    let mut skip_depth = 0usize;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let local = e.local_name().into_inner().to_owned();
                if tag_stack.len() >= MAX_XML_DEPTH {
                    return Err(SkipReason::Corrupt);
                }
                tag_stack.push(local.clone());
                match local.as_str() {
                    "p" => {
                        para_stack.push(String::new());
                    }
                    "instrText" | "delText" => {
                        skip_depth = skip_depth.saturating_add(1);
                    }
                    "t" if !para_stack.is_empty() && skip_depth == 0 => {
                        text_depth = text_depth.saturating_add(1);
                    }
                    "tab" if !para_stack.is_empty() && skip_depth == 0 => {
                        let extra = buffered_len(&para_stack).saturating_add(1);
                        ensure_output_budget(text.len(), extra, limits)?;
                        if let Some(buf) = para_stack.last_mut() {
                            buf.push('\t');
                        }
                    }
                    "br" if !para_stack.is_empty() && skip_depth == 0 => {
                        let extra = buffered_len(&para_stack).saturating_add(1);
                        ensure_output_budget(text.len(), extra, limits)?;
                        if let Some(buf) = para_stack.last_mut() {
                            buf.push('\n');
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) if !para_stack.is_empty() && skip_depth == 0 => {
                match e.local_name().into_inner() {
                    "tab" => {
                        let extra = buffered_len(&para_stack).saturating_add(1);
                        ensure_output_budget(text.len(), extra, limits)?;
                        if let Some(buf) = para_stack.last_mut() {
                            buf.push('\t');
                        }
                    }
                    "br" => {
                        let extra = buffered_len(&para_stack).saturating_add(1);
                        ensure_output_budget(text.len(), extra, limits)?;
                        if let Some(buf) = para_stack.last_mut() {
                            buf.push('\n');
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::End(e)) => {
                let local = e.local_name().into_inner();
                match tag_stack.pop() {
                    Some(expected) if expected == local => {}
                    _ => return Err(SkipReason::Corrupt),
                }
                match local {
                    "t" => {
                        text_depth = text_depth.saturating_sub(1);
                    }
                    "instrText" | "delText" => {
                        skip_depth = skip_depth.saturating_sub(1);
                    }
                    "p" => {
                        if let Some(para) = para_stack.pop() {
                            emit_paragraph(&para, limits, text, spans, paragraph_index)?;
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) if text_depth > 0 && skip_depth == 0 && !para_stack.is_empty() => {
                let s = e.xml10_content();
                let extra = buffered_len(&para_stack).saturating_add(s.len());
                ensure_output_budget(text.len(), extra, limits)?;
                if let Some(buf) = para_stack.last_mut() {
                    buf.push_str(&s);
                }
            }
            Ok(Event::CData(e)) if text_depth > 0 && skip_depth == 0 && !para_stack.is_empty() => {
                let s = e.xml10_content();
                let extra = buffered_len(&para_stack).saturating_add(s.len());
                ensure_output_budget(text.len(), extra, limits)?;
                if let Some(buf) = para_stack.last_mut() {
                    buf.push_str(&s);
                }
            }
            Ok(Event::GeneralRef(e))
                if text_depth > 0 && skip_depth == 0 && !para_stack.is_empty() =>
            {
                let extra = buffered_len(&para_stack).saturating_add(4);
                ensure_output_budget(text.len(), extra, limits)?;
                if let Some(buf) = para_stack.last_mut() {
                    append_xml_general_ref(buf, &e)?;
                }
            }
            Ok(Event::Eof) => {
                if !tag_stack.is_empty() {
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

fn emit_paragraph(
    raw: &str,
    limits: &ParserLimits,
    text: &mut String,
    spans: &mut Vec<ExtractedSpan>,
    paragraph_index: &mut u32,
) -> std::result::Result<(), SkipReason> {
    let trimmed = raw.trim();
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
    *paragraph_index = paragraph_index.saturating_add(1);
    spans.push(ExtractedSpan {
        byte_offset,
        location: MatchLocation::Paragraph {
            index: *paragraph_index,
        },
    });
    Ok(())
}
