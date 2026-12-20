use std::panic::{AssertUnwindSafe, catch_unwind};

use lode_core::{ExtractedDocument, ExtractedSpan, MatchLocation, ParserLimits, SkipReason};
use lopdf::{DecompressError, Document, Error as LopdfError, LoadOptions};

use crate::DocumentExtractor;

const PDF_EXTENSIONS: &[&str] = &["pdf"];
const MAX_PDF_PAGES: usize = 10_000;

/// PDF text extractor backed by `lopdf` with panic containment, encryption
/// detection, and per-stream decompression limits.
pub struct PdfExtractor;

impl DocumentExtractor for PdfExtractor {
    fn id(&self) -> &'static str {
        "pdf"
    }

    fn extensions(&self) -> &'static [&'static str] {
        PDF_EXTENSIONS
    }

    fn extract(
        &self,
        input: &[u8],
        limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason> {
        if (input.len() as u64) > limits.max_input_bytes {
            return Err(SkipReason::TooLarge);
        }

        let result = catch_unwind(AssertUnwindSafe(|| extract_pdf_inner(input, limits)));
        match result {
            Ok(inner) => inner,
            Err(_) => Err(SkipReason::Corrupt),
        }
    }
}

fn extract_pdf_inner(
    input: &[u8],
    limits: &ParserLimits,
) -> std::result::Result<ExtractedDocument, SkipReason> {
    let max_entry = usize::try_from(limits.max_decompressed_entry_bytes).unwrap_or(usize::MAX);
    let options = LoadOptions {
        max_decompressed_size: Some(max_entry),
        ..LoadOptions::default()
    };

    let doc = Document::load_mem_with_options(input, options).map_err(map_lopdf_error)?;
    if doc.is_encrypted() {
        return Err(SkipReason::Encrypted);
    }

    let pages = doc.get_pages();
    if pages.len() > MAX_PDF_PAGES {
        return Err(SkipReason::TooLarge);
    }
    let mut text = String::new();
    let mut spans = Vec::new();
    let mut total_bytes = 0u64;
    let mut pages_ok = 0usize;
    let mut pages_err = 0usize;

    for page_num in pages.into_keys() {
        let remaining = usize::try_from(
            limits
                .max_decompressed_total_bytes
                .saturating_sub(total_bytes),
        )
        .unwrap_or(usize::MAX);
        let page_limit = max_entry.min(remaining);
        if page_limit == 0 {
            return Err(SkipReason::TooLarge);
        }
        let page_text = match doc.extract_text_with_limit(&[page_num], page_limit) {
            Ok(s) => {
                pages_ok = pages_ok.saturating_add(1);
                s
            }
            Err(LopdfError::Decompress(DecompressError::MemoryLimitExceeded { .. })) => {
                return Err(SkipReason::TooLarge);
            }
            Err(err) if is_encrypted_error(&err) => return Err(SkipReason::Encrypted),
            Err(_) => {
                pages_err = pages_err.saturating_add(1);
                continue;
            }
        };

        let trimmed = page_text.trim();
        if trimmed.is_empty() {
            continue;
        }

        let sep = if text.is_empty() { 0 } else { 1 };
        total_bytes = total_bytes
            .saturating_add(sep)
            .saturating_add(trimmed.len() as u64);
        if total_bytes > limits.max_decompressed_total_bytes {
            return Err(SkipReason::TooLarge);
        }

        if !text.is_empty() {
            text.push('\n');
        }
        let byte_offset = text.len();
        text.push_str(trimmed);
        spans.push(ExtractedSpan {
            byte_offset,
            location: MatchLocation::PdfPage { page: page_num },
        });
    }

    if text.is_empty() {
        if pages_ok == 0 && pages_err > 0 {
            return Err(SkipReason::Corrupt);
        }
        return Err(SkipReason::NoExtractableText);
    }

    Ok(ExtractedDocument { text, spans })
}

fn map_lopdf_error(err: LopdfError) -> SkipReason {
    if is_encrypted_error(&err) {
        return SkipReason::Encrypted;
    }
    if matches!(
        err,
        LopdfError::Decompress(DecompressError::MemoryLimitExceeded { .. })
    ) {
        return SkipReason::TooLarge;
    }
    SkipReason::Corrupt
}

fn is_encrypted_error(err: &LopdfError) -> bool {
    if matches!(
        err,
        LopdfError::AlreadyEncrypted
            | LopdfError::InvalidPassword
            | LopdfError::Decryption(_)
            | LopdfError::UnsupportedSecurityHandler(_)
    ) {
        return true;
    }
    let msg = err.to_string().to_ascii_lowercase();
    msg.contains("encrypt") || msg.contains("password")
}
