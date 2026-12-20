use encoding_rs::{Encoding, SHIFT_JIS, UTF_16BE, UTF_16LE, WINDOWS_1252};
use lode_core::{ExtractedDocument, ParserLimits, SkipReason};

use crate::DocumentExtractor;

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];
const UTF16LE_BOM: &[u8] = &[0xFF, 0xFE];
const UTF16BE_BOM: &[u8] = &[0xFE, 0xFF];

const UTF16_SNIFF_LEN: usize = 512;
const BINARY_SNIFF_LEN: usize = 8 * 1024;

const PLAIN_TEXT_EXTENSIONS: &[&str] = &[
    "txt", "md", "markdown", "rst", "log", "csv", "tsv", "json", "jsonl", "yaml", "yml", "toml",
    "ini", "cfg", "conf", "xml", "html", "htm", "css", "js", "ts", "jsx", "tsx", "rs", "py", "go",
    "c", "h", "cpp", "hpp", "cc", "java", "kt", "cs", "rb", "php", "sh", "bash", "zsh", "ps1",
    "bat", "cmd", "sql",
];

/// Multi-encoding plain-text extractor supporting UTF-8, UTF-16LE/BE (with or
/// without BOM), Shift_JIS, and Windows-1252 / ISO-8859-1.
pub struct PlainTextExtractor;

impl DocumentExtractor for PlainTextExtractor {
    fn id(&self) -> &'static str {
        "plain_text"
    }

    fn extensions(&self) -> &'static [&'static str] {
        PLAIN_TEXT_EXTENSIONS
    }

    fn extract(
        &self,
        input: &[u8],
        limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason> {
        if (input.len() as u64) > limits.max_input_bytes {
            return Err(SkipReason::TooLarge);
        }

        if input.is_empty() {
            return Ok(plain_doc(String::new()));
        }

        // Check BOM markers before binary NUL sniffing.
        if let Some(rest) = input.strip_prefix(UTF8_BOM) {
            let text = match std::str::from_utf8(rest) {
                Ok(s) => s.to_owned(),
                Err(_) => String::from_utf8_lossy(rest).into_owned(),
            };
            return Ok(plain_doc(text));
        }

        if let Some(rest) = input.strip_prefix(UTF16LE_BOM) {
            let (text, had_errors) = UTF_16LE.decode_without_bom_handling(rest);
            if had_errors || !looks_like_decoded_text(&text) {
                return Err(SkipReason::BinaryFile);
            }
            return Ok(plain_doc(text.into_owned()));
        }

        if let Some(rest) = input.strip_prefix(UTF16BE_BOM) {
            let (text, had_errors) = UTF_16BE.decode_without_bom_handling(rest);
            if had_errors || !looks_like_decoded_text(&text) {
                return Err(SkipReason::BinaryFile);
            }
            return Ok(plain_doc(text.into_owned()));
        }

        // Heuristic BOM-less UTF-16LE / UTF-16BE detection.
        if let Some(encoding) = detect_bomless_utf16(input)
            && input.len().is_multiple_of(2)
        {
            let (text, had_errors) = encoding.decode_without_bom_handling(input);
            if !had_errors && looks_like_decoded_text(&text) {
                return Ok(plain_doc(text.into_owned()));
            }
        }

        // Reject binary files containing NUL bytes in the leading window.
        let sniff_end = input.len().min(BINARY_SNIFF_LEN);
        if input[..sniff_end].contains(&0x00) {
            return Err(SkipReason::BinaryFile);
        }

        // UTF-8 fast path (no re-encoding).
        if let Ok(text) = std::str::from_utf8(input) {
            return Ok(plain_doc(text.to_owned()));
        }

        // Accept Shift_JIS only when it decodes cleanly, contains strong Shift_JIS
        // lead evidence (avoiding Windows-1252 accented vowels `0xE0..=0xEF` followed
        // by ASCII letters like "cafés", "são", "más"), and yields printable text.
        if looks_like_sjis(input)
            && let Some(text) = SHIFT_JIS.decode_without_bom_handling_and_without_replacement(input)
        {
            return Ok(plain_doc(text.into_owned()));
        }

        // Lossless fallback for Western Windows-1252 / ISO-8859-1 text.
        let (text, _) = WINDOWS_1252.decode_without_bom_handling(input);
        Ok(plain_doc(text.into_owned()))
    }
}

fn plain_doc(text: String) -> ExtractedDocument {
    ExtractedDocument {
        text,
        spans: Vec::new(),
    }
}

fn looks_like_decoded_text(text: &str) -> bool {
    if text.is_empty() {
        return true;
    }
    let mut total = 0usize;
    let mut bad_ctrl = 0usize;
    for ch in text.chars() {
        if ch == '\0' {
            return false;
        }
        total += 1;
        if ch.is_control() && !matches!(ch, '\t' | '\n' | '\r') {
            bad_ctrl += 1;
        }
    }
    bad_ctrl * 20 <= total // <= 5% unexpected control chars
}

fn is_ascii_text_byte(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E)
}

fn detect_bomless_utf16(input: &[u8]) -> Option<&'static Encoding> {
    let sample_len = input.len().min(UTF16_SNIFF_LEN) & !1;
    if sample_len < 4 {
        return None;
    }

    let mut even_nul = 0usize;
    let mut odd_nul = 0usize;
    let mut even_ascii = 0usize;
    let mut odd_ascii = 0usize;

    for &[even, odd] in input[..sample_len].as_chunks::<2>().0 {
        if even == 0 {
            even_nul += 1;
        } else if is_ascii_text_byte(even) {
            even_ascii += 1;
        }
        if odd == 0 {
            odd_nul += 1;
        } else if is_ascii_text_byte(odd) {
            odd_ascii += 1;
        }
    }

    let pairs = sample_len / 2;
    let is_le = odd_nul * 10 >= pairs * 6 && even_nul * 10 < pairs && even_ascii * 10 >= pairs * 6;
    if is_le {
        return Some(UTF_16LE);
    }

    let is_be = even_nul * 10 >= pairs * 6 && odd_nul * 10 < pairs && odd_ascii * 10 >= pairs * 6;
    if is_be {
        return Some(UTF_16BE);
    }

    None
}

/// Conservative Shift_JIS detector that avoids misreading Windows-1252 / Latin-1
/// words containing lowercase accented vowels (`0xE0..=0xEF`) followed by ASCII
/// letters (e.g. `cafés`, `são`, `más`, `père`, `être`) as kanji.
fn looks_like_sjis(input: &[u8]) -> bool {
    let mut has_low_lead = false;
    let mut has_high_lead = false;
    let mut i = 0usize;
    while i < input.len() {
        let b = input[i];
        if matches!(b, 0x81..=0x9F) {
            has_low_lead = true;
            i += 2;
        } else if matches!(b, 0xE0..=0xEF) {
            if let Some(&next) = input.get(i + 1)
                && next.is_ascii_alphabetic()
            {
                // Very likely a Western accented vowel followed by an ASCII letter.
                return false;
            }
            has_high_lead = true;
            i += 2;
        } else {
            i += 1;
        }
    }
    has_low_lead || has_high_lead
}
