use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};

use lode_core::{ExtractedDocument, ExtractedSpan, MatchLocation, ParserLimits, SkipReason};
use quick_xml::Reader;
use quick_xml::events::Event;

use crate::DocumentExtractor;
use crate::zip_guard::{
    append_xml_general_ref, decode_xml_bytes, ensure_output_budget, list_zip_names,
    open_zip_checked, read_zip_entry_bounded,
};

const PPTX_EXTENSIONS: &[&str] = &["pptx"];
const MAX_XML_DEPTH: usize = 256;

/// OOXML `.pptx` slide and notes extractor with numeric slide ordering.
pub struct PptxExtractor;

impl DocumentExtractor for PptxExtractor {
    fn id(&self) -> &'static str {
        "pptx"
    }

    fn extensions(&self) -> &'static [&'static str] {
        PPTX_EXTENSIONS
    }

    fn extract(
        &self,
        input: &[u8],
        limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason> {
        let result = catch_unwind(AssertUnwindSafe(|| extract_pptx_inner(input, limits)));
        match result {
            Ok(inner) => inner,
            Err(_) => Err(SkipReason::Corrupt),
        }
    }
}

fn extract_pptx_inner(
    input: &[u8],
    limits: &ParserLimits,
) -> std::result::Result<ExtractedDocument, SkipReason> {
    let mut archive = open_zip_checked(input, limits)?;
    let names = list_zip_names(&archive)?;

    let mut slides: BTreeMap<u32, String> = BTreeMap::new();
    let mut notes: BTreeMap<u32, String> = BTreeMap::new();

    for name in names {
        if let Some(n) = parse_numbered_part(&name, "ppt/slides/slide", ".xml") {
            slides.insert(n, name);
        } else if let Some(n) = parse_numbered_part(&name, "ppt/notesSlides/notesSlide", ".xml") {
            notes.insert(n, name);
        }
    }

    let mut all_numbers: Vec<u32> = slides.keys().chain(notes.keys()).copied().collect();
    all_numbers.sort_unstable();
    all_numbers.dedup();

    let mut total_decompressed = 0u64;
    let mut text = String::new();
    let mut spans = Vec::new();

    for slide_num in all_numbers {
        let mut slide_text = String::new();

        if let Some(part) = slides.get(&slide_num)
            && let Some(bytes) =
                read_zip_entry_bounded(&mut archive, part, limits, &mut total_decompressed)?
        {
            let xml = decode_xml_bytes(&bytes)?;
            extract_drawingml_text(&xml, limits, text.len(), &mut slide_text)?;
        }

        if let Some(part) = notes.get(&slide_num)
            && let Some(bytes) =
                read_zip_entry_bounded(&mut archive, part, limits, &mut total_decompressed)?
        {
            let xml = decode_xml_bytes(&bytes)?;
            extract_drawingml_text(&xml, limits, text.len(), &mut slide_text)?;
        }

        let trimmed = slide_text.trim();
        if trimmed.is_empty() {
            continue;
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
            location: MatchLocation::PptxSlide { slide: slide_num },
        });
    }

    if text.is_empty() {
        return Err(SkipReason::NoExtractableText);
    }

    Ok(ExtractedDocument { text, spans })
}

fn parse_numbered_part(name: &str, prefix: &str, suffix: &str) -> Option<u32> {
    let rest = name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Reject leading-zero variants (e.g. `slide01.xml`) so they cannot collide with `slide1.xml`.
    if rest.len() > 1 && rest.starts_with('0') {
        return None;
    }
    rest.parse::<u32>().ok()
}

fn buffered_len(stack: &[String]) -> usize {
    stack
        .iter()
        .fold(0usize, |acc, s| acc.saturating_add(s.len()))
}

fn extract_drawingml_text(
    xml: &str,
    limits: &ParserLimits,
    existing_len: usize,
    out: &mut String,
) -> std::result::Result<(), SkipReason> {
    let mut reader = Reader::from_str(xml);
    let mut tag_stack: Vec<String> = Vec::new();
    let mut para_stack: Vec<String> = Vec::new();
    let mut text_depth = 0usize;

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
                    "t" if !para_stack.is_empty() => {
                        text_depth = text_depth.saturating_add(1);
                    }
                    "br" if !para_stack.is_empty() => {
                        let extra = out
                            .len()
                            .saturating_add(buffered_len(&para_stack))
                            .saturating_add(1);
                        ensure_output_budget(existing_len, extra, limits)?;
                        if let Some(buf) = para_stack.last_mut() {
                            buf.push('\n');
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e))
                if !para_stack.is_empty() && e.local_name().into_inner() == "br" =>
            {
                let extra = out
                    .len()
                    .saturating_add(buffered_len(&para_stack))
                    .saturating_add(1);
                ensure_output_budget(existing_len, extra, limits)?;
                if let Some(buf) = para_stack.last_mut() {
                    buf.push('\n');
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
                    "p" => {
                        if let Some(para) = para_stack.pop() {
                            let trimmed = para.trim();
                            if !trimmed.is_empty() {
                                let sep = usize::from(!out.is_empty());
                                ensure_output_budget(
                                    existing_len,
                                    out.len().saturating_add(sep).saturating_add(trimmed.len()),
                                    limits,
                                )?;
                                if !out.is_empty() {
                                    out.push('\n');
                                }
                                out.push_str(trimmed);
                            }
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) if text_depth > 0 && !para_stack.is_empty() => {
                let s = e.xml10_content();
                let extra = out
                    .len()
                    .saturating_add(buffered_len(&para_stack))
                    .saturating_add(s.len());
                ensure_output_budget(existing_len, extra, limits)?;
                if let Some(buf) = para_stack.last_mut() {
                    buf.push_str(&s);
                }
            }
            Ok(Event::CData(e)) if text_depth > 0 && !para_stack.is_empty() => {
                let s = e.xml10_content();
                let extra = out
                    .len()
                    .saturating_add(buffered_len(&para_stack))
                    .saturating_add(s.len());
                ensure_output_budget(existing_len, extra, limits)?;
                if let Some(buf) = para_stack.last_mut() {
                    buf.push_str(&s);
                }
            }
            Ok(Event::GeneralRef(e)) if text_depth > 0 && !para_stack.is_empty() => {
                let extra = out
                    .len()
                    .saturating_add(buffered_len(&para_stack))
                    .saturating_add(4);
                ensure_output_budget(existing_len, extra, limits)?;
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
