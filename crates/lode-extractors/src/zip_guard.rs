use std::borrow::Cow;
use std::io::{Cursor, Read};

use encoding_rs::{UTF_16BE, UTF_16LE};
use lode_core::{ParserLimits, SkipReason};
use quick_xml::events::BytesRef;
use zip::ZipArchive;
use zip::result::ZipError;

/// OLE Compound File Binary Format header used by encrypted OOXML containers.
pub const OLE_MAGIC: &[u8; 8] = &[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// Hard cap on central directory entries to guard against ZIP metadata DoS.
const MAX_ZIP_ENTRIES: usize = 20_000;

/// Maximum allowed uncompressed bytes when an entry claims `compressed_size == 0`.
const ZERO_COMPRESSED_MAX_BYTES: u64 = 1024;

const UTF8_BOM: &[u8] = &[0xEF, 0xBB, 0xBF];
const UTF16LE_BOM: &[u8] = &[0xFF, 0xFE];
const UTF16BE_BOM: &[u8] = &[0xFE, 0xFF];

/// Returns `true` when `input` begins with the OLE Compound File Binary magic,
/// which indicates an encrypted OOXML container (`.docx`/`.xlsx`/`.pptx`).
#[inline]
pub fn is_ole_encrypted(input: &[u8]) -> bool {
    input.starts_with(OLE_MAGIC)
}

/// Validates input size, rejects OLE-encrypted Office containers, and opens the
/// ZIP archive.
pub(crate) fn open_zip_checked<'a>(
    input: &'a [u8],
    limits: &ParserLimits,
) -> std::result::Result<ZipArchive<Cursor<&'a [u8]>>, SkipReason> {
    if (input.len() as u64) > limits.max_input_bytes {
        return Err(SkipReason::TooLarge);
    }
    if is_ole_encrypted(input) {
        return Err(SkipReason::Encrypted);
    }
    ZipArchive::new(Cursor::new(input)).map_err(|err| map_zip_error(&err))
}

/// Lists all entry names in `archive`, rejecting archives that exceed
/// [`MAX_ZIP_ENTRIES`].
pub fn list_zip_names(
    archive: &ZipArchive<Cursor<&[u8]>>,
) -> std::result::Result<Vec<String>, SkipReason> {
    let count = archive.len();
    if count > MAX_ZIP_ENTRIES {
        return Err(SkipReason::TooLarge);
    }
    let mut names = Vec::with_capacity(count);
    for idx in 0..count {
        let name = archive
            .name_for_index(idx)
            .ok_or(SkipReason::Corrupt)?
            .map_err(|err| map_zip_error(&err))?;
        names.push(name.into_owned());
    }
    Ok(names)
}

/// Reads a single named entry from `archive` while enforcing declared AND actual
/// decompressed size limits, compression ratio limits, and the shared
/// `total_decompressed` budget.
///
/// Returns `Ok(None)` if the entry does not exist.
pub fn read_zip_entry_bounded(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    name: &str,
    limits: &ParserLimits,
    total_decompressed: &mut u64,
) -> std::result::Result<Option<Vec<u8>>, SkipReason> {
    let entry = match archive.by_name(name) {
        Ok(entry) => entry,
        Err(ZipError::FileNotFound) => return Ok(None),
        Err(err) => return Err(map_zip_error(&err)),
    };

    let size = entry.size();
    let compressed = entry.compressed_size();
    check_entry_metadata(entry.encrypted(), size, compressed, limits)?;

    let remaining = limits
        .max_decompressed_total_bytes
        .saturating_sub(*total_decompressed);
    let allowed = limits.max_decompressed_entry_bytes.min(remaining);

    // Never trust declared header sizes alone: cap the real decompressed read.
    let mut buf = Vec::new();
    entry
        .take(allowed.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(map_io_error)?;

    let actual = buf.len() as u64;
    check_actual_size(actual, compressed, allowed, limits)?;

    *total_decompressed = total_decompressed.saturating_add(actual);
    Ok(Some(buf))
}

/// Validates every entry in a ZIP container by checking entry count, encryption
/// flags, declared sizes/ratios, and stream-draining real decompressed bytes
/// against `limits`.
///
/// Call this before handing OOXML bytes to third-party parsers such as
/// `calamine::Xlsx` so zip bombs cannot bypass [`ParserLimits`].
pub fn validate_zip_archive(
    input: &[u8],
    limits: &ParserLimits,
) -> std::result::Result<(), SkipReason> {
    let mut archive = open_zip_checked(input, limits)?;
    let count = archive.len();
    if count > MAX_ZIP_ENTRIES {
        return Err(SkipReason::TooLarge);
    }

    let mut total_decompressed = 0u64;
    let mut sink = std::io::sink();

    for idx in 0..count {
        let entry = archive.by_index(idx).map_err(|err| map_zip_error(&err))?;
        let size = entry.size();
        let compressed = entry.compressed_size();
        check_entry_metadata(entry.encrypted(), size, compressed, limits)?;

        let remaining = limits
            .max_decompressed_total_bytes
            .saturating_sub(total_decompressed);
        let allowed = limits.max_decompressed_entry_bytes.min(remaining);

        let actual = std::io::copy(&mut entry.take(allowed.saturating_add(1)), &mut sink)
            .map_err(map_io_error)?;

        check_actual_size(actual, compressed, allowed, limits)?;
        total_decompressed = total_decompressed.saturating_add(actual);
    }

    Ok(())
}

fn check_entry_metadata(
    encrypted: bool,
    size: u64,
    compressed: u64,
    limits: &ParserLimits,
) -> std::result::Result<(), SkipReason> {
    if encrypted {
        return Err(SkipReason::Encrypted);
    }
    if size > limits.max_decompressed_entry_bytes {
        return Err(SkipReason::TooLarge);
    }
    if compressed == 0 && size > ZERO_COMPRESSED_MAX_BYTES {
        return Err(SkipReason::TooLarge);
    }
    if compressed > 0 && size > compressed.saturating_mul(u64::from(limits.max_compression_ratio)) {
        return Err(SkipReason::TooLarge);
    }
    Ok(())
}

fn check_actual_size(
    actual: u64,
    compressed: u64,
    allowed: u64,
    limits: &ParserLimits,
) -> std::result::Result<(), SkipReason> {
    if actual > allowed {
        return Err(SkipReason::TooLarge);
    }
    if compressed == 0 && actual > ZERO_COMPRESSED_MAX_BYTES {
        return Err(SkipReason::TooLarge);
    }
    if compressed > 0 && actual > compressed.saturating_mul(u64::from(limits.max_compression_ratio))
    {
        return Err(SkipReason::TooLarge);
    }
    Ok(())
}

fn map_zip_error(err: &ZipError) -> SkipReason {
    match err {
        ZipError::UnsupportedArchive(ZipError::PASSWORD_REQUIRED) | ZipError::InvalidPassword => {
            SkipReason::Encrypted
        }
        _ => SkipReason::Corrupt,
    }
}

fn map_io_error(err: std::io::Error) -> SkipReason {
    if err.kind() == std::io::ErrorKind::InvalidData
        && err
            .to_string()
            .to_ascii_lowercase()
            .contains("larger than its declared uncompressed size")
    {
        return SkipReason::TooLarge;
    }
    SkipReason::Corrupt
}

/// Decodes raw OOXML XML bytes (UTF-8, UTF-8 with BOM, or UTF-16 with BOM) to UTF-8 text.
pub(crate) fn decode_xml_bytes(bytes: &[u8]) -> std::result::Result<Cow<'_, str>, SkipReason> {
    if let Some(rest) = bytes.strip_prefix(UTF8_BOM) {
        return std::str::from_utf8(rest)
            .map(Cow::Borrowed)
            .map_err(|_| SkipReason::Corrupt);
    }
    if let Some(rest) = bytes.strip_prefix(UTF16LE_BOM) {
        let (text, had_errors) = UTF_16LE.decode_without_bom_handling(rest);
        return if had_errors {
            Err(SkipReason::Corrupt)
        } else {
            Ok(text)
        };
    }
    if let Some(rest) = bytes.strip_prefix(UTF16BE_BOM) {
        let (text, had_errors) = UTF_16BE.decode_without_bom_handling(rest);
        return if had_errors {
            Err(SkipReason::Corrupt)
        } else {
            Ok(text)
        };
    }
    std::str::from_utf8(bytes)
        .map(Cow::Borrowed)
        .map_err(|_| SkipReason::Corrupt)
}

/// Appends a resolved XML general/character entity reference (from `quick-xml` 0.42).
pub(crate) fn append_xml_general_ref(
    out: &mut String,
    reference: &BytesRef<'_>,
) -> std::result::Result<(), SkipReason> {
    if let Some(ch) = reference
        .resolve_char_ref()
        .map_err(|_| SkipReason::Corrupt)?
    {
        out.push(ch);
        return Ok(());
    }
    let resolved =
        quick_xml::escape::resolve_predefined_entity(reference).ok_or(SkipReason::Corrupt)?;
    out.push_str(resolved);
    Ok(())
}

/// Ensures appending `addition_len` bytes (plus optional separator) does not
/// exceed `limits.max_decompressed_total_bytes`.
pub(crate) fn ensure_output_budget(
    current_len: usize,
    addition_len: usize,
    limits: &ParserLimits,
) -> std::result::Result<(), SkipReason> {
    let total = (current_len as u64).saturating_add(addition_len as u64);
    if total > limits.max_decompressed_total_bytes {
        return Err(SkipReason::TooLarge);
    }
    Ok(())
}
