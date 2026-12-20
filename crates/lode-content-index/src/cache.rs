//! LZ4-compressed extracted document text cache with BLAKE3-authenticated persistence.
//!
//! Binary file format (`*.ldc`):
//! - Header: `[b"LDC1" (4B)][version: u32 LE = 1][entry_count: u32 LE]`
//! - Entries (sorted by `doc_id.0` ascending):
//!   `[doc_id: u32 LE][compressed_len: u32 LE][compressed_text bytes]`
//!   `[spans_json_len: u32 LE][spans_json bytes (0 bytes when spans is empty)]`
//! - Trailer: `[blake3: 32B]` computed over all preceding bytes.

use std::collections::HashMap;
use std::io::Write;
use std::path::Path;

use lode_core::fs_util::atomic_write_file;
use lode_core::{DocId, ExtractedDocument, ExtractedSpan, LodeError, Result};
use roaring::RoaringBitmap;

use crate::segment::read_regular_bounded;

/// File format magic bytes for persisted [`TextCache`] snapshots.
pub const CACHE_MAGIC: &[u8; 4] = b"LDC1";

/// File format version for persisted [`TextCache`] snapshots.
pub const CACHE_VERSION: u32 = 1;

/// Default maximum size (in bytes) permitted when loading a persisted cache file.
pub const DEFAULT_MAX_CACHE_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Default maximum decompressed document size (in bytes) permitted per entry.
pub const DEFAULT_MAX_DECOMPRESSED_DOC_BYTES: usize = 128 * 1024 * 1024;

const HEADER_LEN: usize = 4 + 4 + 4; // magic + version + entry_count
const HASH_LEN: usize = 32; // BLAKE3 digest
const ENTRY_MIN_LEN: usize = 4 + 4 + 4; // doc_id + compressed_len + spans_json_len

#[derive(Debug, Clone)]
struct CachedEntry {
    compressed_text: Vec<u8>,
    spans: Vec<ExtractedSpan>,
}

fn read_u32_le(bytes: &[u8], cursor: &mut usize, ctx: &str) -> Result<u32> {
    let end = cursor.checked_add(4).ok_or_else(|| {
        LodeError::IndexCorrupt(format!("text cache offset overflow reading {ctx}"))
    })?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or_else(|| LodeError::IndexCorrupt(format!("text cache truncated reading {ctx}")))?;
    *cursor = end;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_slice<'a>(bytes: &'a [u8], cursor: &mut usize, len: usize, ctx: &str) -> Result<&'a [u8]> {
    let end = cursor.checked_add(len).ok_or_else(|| {
        LodeError::IndexCorrupt(format!("text cache length overflow reading {ctx}"))
    })?;
    let slice = bytes
        .get(*cursor..end)
        .ok_or_else(|| LodeError::IndexCorrupt(format!("text cache truncated reading {ctx}")))?;
    *cursor = end;
    Ok(slice)
}

/// In-memory LZ4-compressed cache of extracted document text and optional spans.
#[derive(Debug, Default)]
pub struct TextCache {
    entries: HashMap<DocId, CachedEntry>,
}

impl TextCache {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    #[inline]
    pub fn contains(&self, doc_id: DocId) -> bool {
        self.entries.contains_key(&doc_id)
    }

    pub fn insert_text(&mut self, doc_id: DocId, text: &str) {
        let compressed_text = lz4_flex::compress_prepend_size(text.as_bytes());
        self.entries.insert(
            doc_id,
            CachedEntry {
                compressed_text,
                spans: Vec::new(),
            },
        );
    }

    pub fn insert_document(&mut self, doc_id: DocId, doc: &ExtractedDocument) {
        let compressed_text = lz4_flex::compress_prepend_size(doc.text.as_bytes());
        self.entries.insert(
            doc_id,
            CachedEntry {
                compressed_text,
                spans: doc.spans.clone(),
            },
        );
    }

    pub fn remove(&mut self, doc_id: DocId) {
        self.entries.remove(&doc_id);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Drop any cached entries whose [`DocId`] is present in `tombstones`.
    pub fn retain_not_in(&mut self, tombstones: &RoaringBitmap) {
        self.entries
            .retain(|doc_id, _| !tombstones.contains(doc_id.0));
    }

    /// Decompress and return the cached document for `doc_id`, enforcing
    /// `max_decompressed_bytes` against the LZ4 size header before allocating.
    pub fn get_document(
        &self,
        doc_id: DocId,
        max_decompressed_bytes: usize,
    ) -> Result<Option<ExtractedDocument>> {
        let Some(entry) = self.entries.get(&doc_id) else {
            return Ok(None);
        };
        if entry.compressed_text.len() < 4 {
            return Err(LodeError::IndexCorrupt(format!(
                "text cache entry for doc {} truncated LZ4 size header ({} bytes)",
                doc_id.0,
                entry.compressed_text.len()
            )));
        }
        let declared_len = u32::from_le_bytes([
            entry.compressed_text[0],
            entry.compressed_text[1],
            entry.compressed_text[2],
            entry.compressed_text[3],
        ]) as usize;
        if declared_len > max_decompressed_bytes {
            return Err(LodeError::IndexCorrupt(format!(
                "text cache entry for doc {} declared size {declared_len} exceeds limit {max_decompressed_bytes}",
                doc_id.0
            )));
        }
        let raw = lz4_flex::decompress_size_prepended(&entry.compressed_text).map_err(|e| {
            LodeError::IndexCorrupt(format!(
                "text cache LZ4 decompression failed for doc {}: {e}",
                doc_id.0
            ))
        })?;
        if raw.len() > max_decompressed_bytes {
            return Err(LodeError::IndexCorrupt(format!(
                "text cache entry for doc {} decompressed size {} exceeds limit {max_decompressed_bytes}",
                doc_id.0,
                raw.len()
            )));
        }
        let text = String::from_utf8(raw).map_err(|e| {
            LodeError::IndexCorrupt(format!(
                "text cache entry for doc {} contains invalid UTF-8: {e}",
                doc_id.0
            ))
        })?;
        Ok(Some(ExtractedDocument {
            text,
            spans: entry.spans.clone(),
        }))
    }

    /// Persist this cache atomically with deterministic entry ordering and a
    /// trailing BLAKE3 digest.
    pub fn save(&self, path: &Path) -> Result<()> {
        let entry_count = u32::try_from(self.entries.len())
            .map_err(|_| LodeError::Other("text cache entry count exceeds u32::MAX".into()))?;
        let mut sorted: Vec<(DocId, &CachedEntry)> = self
            .entries
            .iter()
            .map(|(&id, entry)| (id, entry))
            .collect();
        sorted.sort_unstable_by_key(|(id, _)| id.0);

        atomic_write_file(path, |f| {
            let mut hasher = blake3::Hasher::new();
            let mut write_hashed = |bytes: &[u8]| -> Result<()> {
                hasher.update(bytes);
                f.write_all(bytes)?;
                Ok(())
            };

            write_hashed(CACHE_MAGIC)?;
            write_hashed(&CACHE_VERSION.to_le_bytes())?;
            write_hashed(&entry_count.to_le_bytes())?;

            for (doc_id, entry) in sorted {
                let comp_len = u32::try_from(entry.compressed_text.len()).map_err(|_| {
                    LodeError::Other(format!(
                        "compressed text for doc {} exceeds u32::MAX bytes",
                        doc_id.0
                    ))
                })?;
                let spans_json = if entry.spans.is_empty() {
                    Vec::new()
                } else {
                    serde_json::to_vec(&entry.spans).map_err(|e| {
                        LodeError::Other(format!(
                            "failed to serialize spans for doc {}: {e}",
                            doc_id.0
                        ))
                    })?
                };
                let spans_len = u32::try_from(spans_json.len()).map_err(|_| {
                    LodeError::Other(format!(
                        "serialized spans for doc {} exceed u32::MAX bytes",
                        doc_id.0
                    ))
                })?;

                write_hashed(&doc_id.0.to_le_bytes())?;
                write_hashed(&comp_len.to_le_bytes())?;
                write_hashed(&entry.compressed_text)?;
                write_hashed(&spans_len.to_le_bytes())?;
                if !spans_json.is_empty() {
                    write_hashed(&spans_json)?;
                }
            }

            let digest = hasher.finalize();
            f.write_all(digest.as_bytes())?;
            Ok(())
        })
    }

    /// Load and verify a persisted cache file, enforcing `max_file_bytes` and
    /// verifying the trailing BLAKE3 digest before parsing any fields.
    pub fn load(path: &Path, max_file_bytes: u64) -> Result<Self> {
        let bytes = read_regular_bounded(path, max_file_bytes)?;
        if bytes.len() < HEADER_LEN + HASH_LEN {
            return Err(LodeError::IndexCorrupt(format!(
                "text cache too short ({} bytes): {}",
                bytes.len(),
                path.display()
            )));
        }
        let split_at = bytes.len() - HASH_LEN;
        let payload = &bytes[..split_at];
        let stored_hash = &bytes[split_at..];
        let actual_hash = blake3::hash(payload);
        if actual_hash.as_bytes() != stored_hash {
            return Err(LodeError::IndexCorrupt(format!(
                "text cache BLAKE3 mismatch: {}",
                path.display()
            )));
        }

        if &payload[..4] != CACHE_MAGIC {
            return Err(LodeError::IndexCorrupt(format!(
                "text cache invalid magic: {}",
                path.display()
            )));
        }
        let mut cursor = 4usize;
        let version = read_u32_le(payload, &mut cursor, "version")?;
        if version != CACHE_VERSION {
            return Err(LodeError::IndexCorrupt(format!(
                "text cache unsupported version {version}: {}",
                path.display()
            )));
        }
        let entry_count = read_u32_le(payload, &mut cursor, "entry_count")? as usize;

        let remaining = payload.len().saturating_sub(cursor);
        let safe_cap = entry_count.min(remaining / ENTRY_MIN_LEN);
        let mut entries = HashMap::with_capacity(safe_cap);

        for _ in 0..entry_count {
            let doc_id = DocId(read_u32_le(payload, &mut cursor, "doc_id")?);
            let comp_len = read_u32_le(payload, &mut cursor, "compressed_len")? as usize;
            let comp_slice = read_slice(payload, &mut cursor, comp_len, "compressed_text")?;
            let spans_len = read_u32_le(payload, &mut cursor, "spans_json_len")? as usize;
            let spans_slice = read_slice(payload, &mut cursor, spans_len, "spans_json")?;

            if entries.contains_key(&doc_id) {
                return Err(LodeError::IndexCorrupt(format!(
                    "text cache duplicate doc_id {} in {}",
                    doc_id.0,
                    path.display()
                )));
            }
            let spans: Vec<ExtractedSpan> = if spans_slice.is_empty() {
                Vec::new()
            } else {
                serde_json::from_slice(spans_slice).map_err(|e| {
                    LodeError::IndexCorrupt(format!(
                        "text cache invalid spans JSON for doc {}: {e}",
                        doc_id.0
                    ))
                })?
            };
            entries.insert(
                doc_id,
                CachedEntry {
                    compressed_text: comp_slice.to_vec(),
                    spans,
                },
            );
        }

        if cursor != payload.len() {
            return Err(LodeError::IndexCorrupt(format!(
                "text cache has {} unexpected trailing bytes: {}",
                payload.len() - cursor,
                path.display()
            )));
        }

        Ok(Self { entries })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lode_core::{LodeError, MatchLocation};
    use std::fs;
    use tempfile::tempdir;

    fn sample_doc_with_spans() -> ExtractedDocument {
        ExtractedDocument {
            text: "Page one alpha.\nPage two beta gamma.".into(),
            spans: vec![
                ExtractedSpan {
                    byte_offset: 0,
                    location: MatchLocation::PdfPage { page: 1 },
                },
                ExtractedSpan {
                    byte_offset: 16,
                    location: MatchLocation::PdfPage { page: 2 },
                },
            ],
        }
    }

    fn build_raw_cache_file(
        magic: &[u8; 4],
        version: u32,
        entries: &[(u32, &[u8], &[u8])],
        trailing: &[u8],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(magic);
        buf.extend_from_slice(&version.to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for &(doc_id, compressed, spans_json) in entries {
            buf.extend_from_slice(&doc_id.to_le_bytes());
            buf.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            buf.extend_from_slice(compressed);
            buf.extend_from_slice(&(spans_json.len() as u32).to_le_bytes());
            buf.extend_from_slice(spans_json);
        }
        buf.extend_from_slice(trailing);
        let hash = blake3::hash(&buf);
        buf.extend_from_slice(hash.as_bytes());
        buf
    }

    #[test]
    fn roundtrip_text_and_document_save_load() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("text_cache.ldc");

        let mut cache = TextCache::new();
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);

        let doc_with_spans = sample_doc_with_spans();
        cache.insert_document(DocId(10), &doc_with_spans);
        cache.insert_text(DocId(2), "plain text entry with unicode: café 日本語");
        cache.insert_text(DocId(5), "");

        assert!(!cache.is_empty());
        assert_eq!(cache.len(), 3);
        assert!(cache.contains(DocId(2)));
        assert!(cache.contains(DocId(5)));
        assert!(cache.contains(DocId(10)));
        assert!(!cache.contains(DocId(99)));

        // Save twice to confirm deterministic output ordering.
        let path2 = dir.path().join("text_cache_2.ldc");
        cache.save(&path).unwrap();
        cache.save(&path2).unwrap();
        assert_eq!(fs::read(&path).unwrap(), fs::read(&path2).unwrap());

        let loaded = TextCache::load(&path, DEFAULT_MAX_CACHE_FILE_BYTES).unwrap();
        assert_eq!(loaded.len(), 3);

        assert_eq!(
            loaded
                .get_document(DocId(10), DEFAULT_MAX_DECOMPRESSED_DOC_BYTES)
                .unwrap(),
            Some(doc_with_spans)
        );
        assert_eq!(
            loaded
                .get_document(DocId(2), DEFAULT_MAX_DECOMPRESSED_DOC_BYTES)
                .unwrap(),
            Some(ExtractedDocument {
                text: "plain text entry with unicode: café 日本語".into(),
                spans: Vec::new(),
            })
        );
        assert_eq!(
            loaded
                .get_document(DocId(5), DEFAULT_MAX_DECOMPRESSED_DOC_BYTES)
                .unwrap(),
            Some(ExtractedDocument {
                text: String::new(),
                spans: Vec::new(),
            })
        );
        assert_eq!(
            loaded
                .get_document(DocId(99), DEFAULT_MAX_DECOMPRESSED_DOC_BYTES)
                .unwrap(),
            None
        );
    }

    #[test]
    fn remove_clear_and_retain_not_in() {
        let mut cache = TextCache::new();
        cache.insert_text(DocId(1), "one");
        cache.insert_text(DocId(2), "two");
        cache.insert_text(DocId(3), "three");
        cache.insert_text(DocId(4), "four");

        cache.remove(DocId(2));
        assert!(!cache.contains(DocId(2)));
        assert_eq!(cache.len(), 3);

        let mut tombstones = RoaringBitmap::new();
        tombstones.insert(1);
        tombstones.insert(4);
        tombstones.insert(99);
        cache.retain_not_in(&tombstones);

        assert_eq!(cache.len(), 1);
        assert!(!cache.contains(DocId(1)));
        assert!(cache.contains(DocId(3)));
        assert!(!cache.contains(DocId(4)));

        cache.clear();
        assert!(cache.is_empty());
        assert!(!cache.contains(DocId(3)));
    }

    #[test]
    fn oom_guard_rejects_oversized_lz4_header_before_decompress() {
        let mut cache = TextCache::new();
        // Craft a tiny payload claiming a huge decompressed size (u32::MAX).
        let mut fake = Vec::new();
        fake.extend_from_slice(&u32::MAX.to_le_bytes());
        fake.extend_from_slice(&[0u8; 4]);
        cache.entries.insert(
            DocId(7),
            CachedEntry {
                compressed_text: fake,
                spans: Vec::new(),
            },
        );

        let err = cache
            .get_document(DocId(7), 1024)
            .expect_err("must reject oversized LZ4 header");
        assert!(matches!(err, LodeError::IndexCorrupt(_)), "got {err:?}");

        // Also reject truncated (< 4 byte) compressed payload.
        cache.entries.insert(
            DocId(8),
            CachedEntry {
                compressed_text: vec![1, 2, 3],
                spans: Vec::new(),
            },
        );
        let err = cache
            .get_document(DocId(8), 1024)
            .expect_err("must reject truncated LZ4 header");
        assert!(matches!(err, LodeError::IndexCorrupt(_)), "got {err:?}");

        // Also enforce exact limit against a real compressed string.
        let text = "abcdefghij"; // 10 bytes
        cache.insert_text(DocId(9), text);
        assert!(matches!(
            cache.get_document(DocId(9), 9),
            Err(LodeError::IndexCorrupt(_))
        ));
        assert_eq!(
            cache.get_document(DocId(9), 10).unwrap().unwrap().text,
            text
        );
    }

    #[test]
    fn get_document_rejects_invalid_utf8() {
        let mut cache = TextCache::new();
        let compressed = lz4_flex::compress_prepend_size(&[0xFF, 0xFE, 0xFD]);
        cache.entries.insert(
            DocId(1),
            CachedEntry {
                compressed_text: compressed,
                spans: Vec::new(),
            },
        );
        let err = cache
            .get_document(DocId(1), 1024)
            .expect_err("must reject invalid utf-8");
        assert!(matches!(err, LodeError::IndexCorrupt(_)), "got {err:?}");
    }

    #[test]
    fn load_rejects_flipped_byte_bad_magic_truncated_invalid_json_duplicate_and_oversized_file() {
        let dir = tempdir().unwrap();

        let mut cache = TextCache::new();
        cache.insert_document(DocId(1), &sample_doc_with_spans());
        let good_path = dir.path().join("good.ldc");
        cache.save(&good_path).unwrap();
        let good_bytes = fs::read(&good_path).unwrap();

        // 1. Flipped byte fails BLAKE3.
        let mut flipped = good_bytes.clone();
        flipped[16] ^= 0x01;
        let flipped_path = dir.path().join("flipped.ldc");
        fs::write(&flipped_path, &flipped).unwrap();
        assert!(matches!(
            TextCache::load(&flipped_path, DEFAULT_MAX_CACHE_FILE_BYTES),
            Err(LodeError::IndexCorrupt(_))
        ));

        // 2. Bad magic (even with valid BLAKE3).
        let bad_magic = build_raw_cache_file(b"BAD!", CACHE_VERSION, &[], &[]);
        let bad_magic_path = dir.path().join("bad_magic.ldc");
        fs::write(&bad_magic_path, &bad_magic).unwrap();
        assert!(matches!(
            TextCache::load(&bad_magic_path, DEFAULT_MAX_CACHE_FILE_BYTES),
            Err(LodeError::IndexCorrupt(_))
        ));

        // 3. Bad version (even with valid BLAKE3).
        let bad_ver = build_raw_cache_file(CACHE_MAGIC, 99, &[], &[]);
        let bad_ver_path = dir.path().join("bad_ver.ldc");
        fs::write(&bad_ver_path, &bad_ver).unwrap();
        assert!(matches!(
            TextCache::load(&bad_ver_path, DEFAULT_MAX_CACHE_FILE_BYTES),
            Err(LodeError::IndexCorrupt(_))
        ));

        // 4. Truncated file fails.
        let trunc_path = dir.path().join("trunc.ldc");
        fs::write(&trunc_path, &good_bytes[..10]).unwrap();
        assert!(matches!(
            TextCache::load(&trunc_path, DEFAULT_MAX_CACHE_FILE_BYTES),
            Err(LodeError::IndexCorrupt(_))
        ));

        // 5. Invalid JSON in spans fails.
        let comp = lz4_flex::compress_prepend_size(b"hello");
        let bad_json =
            build_raw_cache_file(CACHE_MAGIC, CACHE_VERSION, &[(1, &comp, b"{bad")], &[]);
        let bad_json_path = dir.path().join("bad_json.ldc");
        fs::write(&bad_json_path, &bad_json).unwrap();
        assert!(matches!(
            TextCache::load(&bad_json_path, DEFAULT_MAX_CACHE_FILE_BYTES),
            Err(LodeError::IndexCorrupt(_))
        ));

        // 6. Duplicate doc_id fails.
        let dup = build_raw_cache_file(
            CACHE_MAGIC,
            CACHE_VERSION,
            &[(42, &comp, &[]), (42, &comp, &[])],
            &[],
        );
        let dup_path = dir.path().join("dup.ldc");
        fs::write(&dup_path, &dup).unwrap();
        assert!(matches!(
            TextCache::load(&dup_path, DEFAULT_MAX_CACHE_FILE_BYTES),
            Err(LodeError::IndexCorrupt(_))
        ));

        // 7. Trailing bytes before hash fail.
        let trailing = build_raw_cache_file(CACHE_MAGIC, CACHE_VERSION, &[], &[0xAA]);
        let trailing_path = dir.path().join("trailing.ldc");
        fs::write(&trailing_path, &trailing).unwrap();
        assert!(matches!(
            TextCache::load(&trailing_path, DEFAULT_MAX_CACHE_FILE_BYTES),
            Err(LodeError::IndexCorrupt(_))
        ));

        // 8. Oversized file exceeds max_file_bytes.
        let err = TextCache::load(&good_path, (good_bytes.len() - 1) as u64)
            .expect_err("must reject file exceeding max_file_bytes");
        assert!(matches!(err, LodeError::IndexCorrupt(_)), "got {err:?}");
    }
}
