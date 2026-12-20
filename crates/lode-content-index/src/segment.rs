//! Immutable mmap'd delta-varint trigram segments and atomic manifest.
//!
//! Directory layout under `dir`:
//! - `manifest.json` (`version = 1`, `next_gen`, `tombstones_blake3`, `segments`)
//! - `tombstones.roar` (serialized `RoaringBitmap`)
//! - `seg_<gen>/lookup.bin` (`b"LDTG"` + `version u32 LE = 1` + `count u32 LE` + sorted 20B entries)
//! - `seg_<gen>/postings.bin` (concatenated delta-varint posting lists)
//! - `seg_<gen>/docs.bin` (`count u32 LE` + sorted `u32` `DocId`s)
//!
//! The Windows-safe deferred deletion pattern (retaining unlinked segment paths
//! until handles close) is adapted from `microsoft/tgrep` (MIT License,
//! copyright Microsoft Corporation / Shengyu Fu).

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use lode_core::fs_util::{atomic_write_file, ensure_private_dir};
use lode_core::varint::{decode_postings, write_varint};
use lode_core::{DocId, LodeError, Result};
use memmap2::Mmap;
use serde::{Deserialize, Serialize};

use crate::BuildTrigramHasher;

pub const LOOKUP_MAGIC: &[u8; 4] = b"LDTG";
pub const LOOKUP_VERSION: u32 = 1;
pub const MANIFEST_VERSION: u32 = 1;

pub(crate) const LOOKUP_HEADER_LEN: usize = 4 + 4 + 4; // magic + version + count
pub(crate) const LOOKUP_ENTRY_LEN: usize = 4 + 8 + 4 + 4; // tri + off + byte_len + doc_count = 20
pub(crate) const DOCS_HEADER_LEN: usize = 4; // count

/// Metadata persisted in `manifest.json` for a single immutable segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentMeta {
    #[serde(rename = "gen")]
    pub generation: u64,
    pub lookup_blake3: String,
    pub postings_blake3: String,
    pub docs_blake3: String,
    pub doc_count: u32,
    pub trigram_count: u32,
}

/// Atomic directory manifest describing active segments and tombstones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    pub next_gen: u64,
    #[serde(default)]
    pub tombstones_gen: Option<u64>,
    pub tombstones_blake3: Option<String>,
    pub segments: Vec<SegmentMeta>,
}

/// Read-only memory-mapped bytes that safely represent 0-byte files without
/// calling `mmap(len=0)` (which fails with `EINVAL` on Unix).
#[derive(Debug)]
enum MappedBytes {
    Empty,
    Mapped(Mmap),
}

impl MappedBytes {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Empty => &[],
            Self::Mapped(m) => m.as_ref(),
        }
    }
}

fn mmap_readonly(file: &File) -> Result<MappedBytes> {
    let len = file.metadata()?.len();
    if len == 0 {
        return Ok(MappedBytes::Empty);
    }
    // SAFETY: Segment files are immutable once written via `atomic_write_file`
    // (temp file + `sync_all` + atomic rename) and are never modified in place.
    // Zero-length files are handled without calling `Mmap::map`. Full BLAKE3
    // hashes and structural bounds are verified before any lookup is performed.
    let mmap = unsafe { Mmap::map(file)? };
    Ok(MappedBytes::Mapped(mmap))
}

/// Verified, memory-mapped immutable trigram segment on disk.
#[derive(Debug)]
pub struct DiskSegment {
    meta: SegmentMeta,
    dir_path: PathBuf,
    lookup: MappedBytes,
    postings: MappedBytes,
    docs: MappedBytes,
}

impl DiskSegment {
    /// Open and fully verify a segment's three mmap'd files against `meta`.
    pub fn open(base_dir: &Path, meta: &SegmentMeta) -> Result<Self> {
        let seg_dir = segment_dir(base_dir, meta.generation);
        let dir_meta = fs::symlink_metadata(&seg_dir).map_err(|e| {
            LodeError::IndexCorrupt(format!("missing seg_{}: {e}", meta.generation))
        })?;
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return Err(LodeError::IndexCorrupt(format!(
                "seg_{} is not a regular directory",
                meta.generation
            )));
        }
        let open_regular = |name: &str| -> Result<File> {
            let p = seg_dir.join(name);
            let m = fs::symlink_metadata(&p).map_err(|e| {
                LodeError::IndexCorrupt(format!("missing seg_{}/{name}: {e}", meta.generation))
            })?;
            if m.file_type().is_symlink() || !m.file_type().is_file() {
                return Err(LodeError::IndexCorrupt(format!(
                    "seg_{}/{name} is not a regular file",
                    meta.generation
                )));
            }
            File::open(&p).map_err(|e| {
                LodeError::IndexCorrupt(format!("unreadable seg_{}/{name}: {e}", meta.generation))
            })
        };
        let lookup_file = open_regular("lookup.bin")?;
        let postings_file = open_regular("postings.bin")?;
        let docs_file = open_regular("docs.bin")?;

        let lookup = mmap_readonly(&lookup_file)?;
        let postings = mmap_readonly(&postings_file)?;
        let docs = mmap_readonly(&docs_file)?;

        verify_hash(
            lookup.as_slice(),
            &meta.lookup_blake3,
            meta.generation,
            "lookup.bin",
        )?;
        verify_hash(
            postings.as_slice(),
            &meta.postings_blake3,
            meta.generation,
            "postings.bin",
        )?;
        verify_hash(
            docs.as_slice(),
            &meta.docs_blake3,
            meta.generation,
            "docs.bin",
        )?;

        validate_lookup_and_postings(lookup.as_slice(), postings.as_slice(), meta)?;
        validate_docs(docs.as_slice(), meta)?;

        Ok(Self {
            meta: meta.clone(),
            dir_path: seg_dir,
            lookup,
            postings,
            docs,
        })
    }

    #[inline]
    pub fn meta(&self) -> &SegmentMeta {
        &self.meta
    }

    #[inline]
    pub fn dir_path(&self) -> &Path {
        &self.dir_path
    }

    /// Binary-search `lookup.bin` for `tri`, returning `(doc_count, encoded_postings)`.
    pub fn lookup_postings(&self, tri: u32) -> Option<(u32, &[u8])> {
        let lookup = self.lookup.as_slice();
        let count = self.meta.trigram_count as usize;
        if count == 0 {
            return None;
        }
        let entries = &lookup[LOOKUP_HEADER_LEN..];
        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let base = mid * LOOKUP_ENTRY_LEN;
            let mid_tri = u32::from_le_bytes([
                entries[base],
                entries[base + 1],
                entries[base + 2],
                entries[base + 3],
            ]);
            match mid_tri.cmp(&tri) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let off = u64::from_le_bytes([
                        entries[base + 4],
                        entries[base + 5],
                        entries[base + 6],
                        entries[base + 7],
                        entries[base + 8],
                        entries[base + 9],
                        entries[base + 10],
                        entries[base + 11],
                    ]) as usize;
                    let byte_len = u32::from_le_bytes([
                        entries[base + 12],
                        entries[base + 13],
                        entries[base + 14],
                        entries[base + 15],
                    ]) as usize;
                    let doc_count = u32::from_le_bytes([
                        entries[base + 16],
                        entries[base + 17],
                        entries[base + 18],
                        entries[base + 19],
                    ]);
                    let end = off.checked_add(byte_len)?;
                    let slice = self.postings.as_slice().get(off..end)?;
                    return Some((doc_count, slice));
                }
            }
        }
        None
    }

    /// Invoke `f` with every trigram key stored in this segment.
    pub fn for_each_trigram(&self, mut f: impl FnMut(u32)) {
        let entries = &self.lookup.as_slice()[LOOKUP_HEADER_LEN..];
        for chunk in entries.as_chunks::<LOOKUP_ENTRY_LEN>().0 {
            let tri = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            f(tri);
        }
    }

    #[inline]
    pub(crate) fn trigram_count(&self) -> usize {
        self.meta.trigram_count as usize
    }

    /// Return `(trigram, encoded_postings)` for the sorted entry at `idx`.
    pub(crate) fn entry_at(&self, idx: usize) -> Option<(u32, &[u8])> {
        if idx >= self.trigram_count() {
            return None;
        }
        let base = LOOKUP_HEADER_LEN + idx * LOOKUP_ENTRY_LEN;
        let chunk = self.lookup.as_slice().get(base..base + LOOKUP_ENTRY_LEN)?;
        let tri = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        let off = u64::from_le_bytes([
            chunk[4], chunk[5], chunk[6], chunk[7], chunk[8], chunk[9], chunk[10], chunk[11],
        ]) as usize;
        let byte_len = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]) as usize;
        let end = off.checked_add(byte_len)?;
        let slice = self.postings.as_slice().get(off..end)?;
        Some((tri, slice))
    }

    /// Return all sorted, unique raw `DocId`s stored in this segment.
    pub fn docs(&self) -> Vec<u32> {
        let body = &self.docs.as_slice()[DOCS_HEADER_LEN..];
        let mut out = Vec::with_capacity(self.meta.doc_count as usize);
        for &chunk in body.as_chunks::<4>().0 {
            out.push(u32::from_le_bytes(chunk));
        }
        out
    }
}

pub(crate) fn segment_dir(base_dir: &Path, generation: u64) -> PathBuf {
    base_dir.join(format!("seg_{generation}"))
}

fn verify_hash(bytes: &[u8], expected_hex: &str, generation: u64, file_name: &str) -> Result<()> {
    let actual = blake3::hash(bytes).to_hex();
    if actual.as_str() != expected_hex {
        return Err(LodeError::IndexCorrupt(format!(
            "BLAKE3 mismatch for seg_{generation}/{file_name}"
        )));
    }
    Ok(())
}

fn validate_lookup_and_postings(lookup: &[u8], postings: &[u8], meta: &SegmentMeta) -> Result<()> {
    if lookup.len() < LOOKUP_HEADER_LEN {
        return Err(LodeError::IndexCorrupt(format!(
            "seg_{}/lookup.bin truncated header",
            meta.generation
        )));
    }
    if &lookup[0..4] != LOOKUP_MAGIC {
        return Err(LodeError::IndexCorrupt(format!(
            "seg_{}/lookup.bin invalid magic",
            meta.generation
        )));
    }
    let version = u32::from_le_bytes([lookup[4], lookup[5], lookup[6], lookup[7]]);
    if version != LOOKUP_VERSION {
        return Err(LodeError::IndexCorrupt(format!(
            "seg_{}/lookup.bin unsupported version {version}",
            meta.generation
        )));
    }
    let count = u32::from_le_bytes([lookup[8], lookup[9], lookup[10], lookup[11]]);
    if count != meta.trigram_count {
        return Err(LodeError::IndexCorrupt(format!(
            "seg_{}/lookup.bin count {count} != manifest trigram_count {}",
            meta.generation, meta.trigram_count
        )));
    }

    let expected_len = (count as usize)
        .checked_mul(LOOKUP_ENTRY_LEN)
        .and_then(|n| n.checked_add(LOOKUP_HEADER_LEN))
        .ok_or_else(|| {
            LodeError::IndexCorrupt(format!("seg_{}/lookup.bin size overflow", meta.generation))
        })?;
    if lookup.len() != expected_len {
        return Err(LodeError::IndexCorrupt(format!(
            "seg_{}/lookup.bin length {} != expected {expected_len}",
            meta.generation,
            lookup.len()
        )));
    }

    let mut prev_tri: Option<u32> = None;
    for chunk in lookup[LOOKUP_HEADER_LEN..]
        .as_chunks::<LOOKUP_ENTRY_LEN>()
        .0
    {
        let tri = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        if let Some(prev) = prev_tri
            && tri <= prev
        {
            return Err(LodeError::IndexCorrupt(format!(
                "seg_{}/lookup.bin trigrams not strictly sorted",
                meta.generation
            )));
        }
        prev_tri = Some(tri);

        let off = u64::from_le_bytes([
            chunk[4], chunk[5], chunk[6], chunk[7], chunk[8], chunk[9], chunk[10], chunk[11],
        ]);
        let byte_len = u32::from_le_bytes([chunk[12], chunk[13], chunk[14], chunk[15]]) as u64;
        let end = off.checked_add(byte_len).ok_or_else(|| {
            LodeError::IndexCorrupt(format!(
                "seg_{}/lookup.bin posting offset overflow",
                meta.generation
            ))
        })?;
        if end > postings.len() as u64 {
            return Err(LodeError::IndexCorrupt(format!(
                "seg_{}/lookup.bin posting slice {off}..{end} exceeds postings.bin ({} bytes)",
                meta.generation,
                postings.len()
            )));
        }
    }

    Ok(())
}

fn validate_docs(docs: &[u8], meta: &SegmentMeta) -> Result<()> {
    if docs.len() < DOCS_HEADER_LEN {
        return Err(LodeError::IndexCorrupt(format!(
            "seg_{}/docs.bin truncated header",
            meta.generation
        )));
    }
    let count = u32::from_le_bytes([docs[0], docs[1], docs[2], docs[3]]);
    if count != meta.doc_count {
        return Err(LodeError::IndexCorrupt(format!(
            "seg_{}/docs.bin count {count} != manifest doc_count {}",
            meta.generation, meta.doc_count
        )));
    }
    let expected_len = (count as usize)
        .checked_mul(4)
        .and_then(|n| n.checked_add(DOCS_HEADER_LEN))
        .ok_or_else(|| {
            LodeError::IndexCorrupt(format!("seg_{}/docs.bin size overflow", meta.generation))
        })?;
    if docs.len() != expected_len {
        return Err(LodeError::IndexCorrupt(format!(
            "seg_{}/docs.bin length {} != expected {expected_len}",
            meta.generation,
            docs.len()
        )));
    }

    let mut prev_doc: Option<u32> = None;
    for &chunk in docs[DOCS_HEADER_LEN..].as_chunks::<4>().0 {
        let id = u32::from_le_bytes(chunk);
        if let Some(prev) = prev_doc
            && id <= prev
        {
            return Err(LodeError::IndexCorrupt(format!(
                "seg_{}/docs.bin doc IDs not strictly sorted",
                meta.generation
            )));
        }
        prev_doc = Some(id);
    }

    Ok(())
}

/// Write an immutable segment from the in-memory live buffer.
///
/// Guarantees strictly sorted unique trigram entries in `lookup.bin`, strictly
/// sorted unique `DocId`s in every posting list, and strictly sorted unique
/// `DocId`s in `docs.bin`.
pub(crate) fn write_segment(
    base_dir: &Path,
    generation: u64,
    postings: &HashMap<u32, Vec<u8>, BuildTrigramHasher>,
    indexed_docs: &[DocId],
) -> Result<SegmentMeta> {
    let mut sorted_tris: Vec<(u32, &[u8])> = postings
        .iter()
        .map(|(&tri, bytes)| (tri, bytes.as_slice()))
        .collect();
    sorted_tris.sort_unstable_by_key(|(tri, _)| *tri);

    let trigram_count = u32::try_from(sorted_tris.len())
        .map_err(|_| LodeError::Other("segment trigram count exceeds u32::MAX".into()))?;

    let mut lookup_buf =
        Vec::with_capacity(LOOKUP_HEADER_LEN + sorted_tris.len() * LOOKUP_ENTRY_LEN);
    lookup_buf.extend_from_slice(LOOKUP_MAGIC);
    lookup_buf.extend_from_slice(&LOOKUP_VERSION.to_le_bytes());
    lookup_buf.extend_from_slice(&trigram_count.to_le_bytes());

    let mut postings_buf = Vec::new();
    for (tri, raw_list) in sorted_tris {
        let mut ids = decode_postings(raw_list)
            .ok_or_else(|| LodeError::IndexCorrupt("corrupt live trigram postings".into()))?;
        ids.sort_unstable();
        ids.dedup();
        if ids.is_empty() {
            continue;
        }
        let off = postings_buf.len() as u64;
        let mut prev = 0u32;
        for &id in &ids {
            write_varint(&mut postings_buf, id - prev);
            prev = id;
        }
        let byte_len = u32::try_from(postings_buf.len() - off as usize)
            .map_err(|_| LodeError::Other("posting list exceeds u32::MAX bytes".into()))?;
        let doc_count = u32::try_from(ids.len())
            .map_err(|_| LodeError::Other("posting doc count exceeds u32::MAX".into()))?;

        lookup_buf.extend_from_slice(&tri.to_le_bytes());
        lookup_buf.extend_from_slice(&off.to_le_bytes());
        lookup_buf.extend_from_slice(&byte_len.to_le_bytes());
        lookup_buf.extend_from_slice(&doc_count.to_le_bytes());
    }

    // Recompute actual emitted trigram count in case any empty list was skipped.
    let actual_trigram_count = ((lookup_buf.len() - LOOKUP_HEADER_LEN) / LOOKUP_ENTRY_LEN) as u32;
    lookup_buf[8..12].copy_from_slice(&actual_trigram_count.to_le_bytes());

    let mut unique_docs: Vec<u32> = indexed_docs.iter().map(|d| d.0).collect();
    unique_docs.sort_unstable();
    unique_docs.dedup();
    let doc_count = u32::try_from(unique_docs.len())
        .map_err(|_| LodeError::Other("segment doc count exceeds u32::MAX".into()))?;

    let mut docs_buf = Vec::with_capacity(DOCS_HEADER_LEN + unique_docs.len() * 4);
    docs_buf.extend_from_slice(&doc_count.to_le_bytes());
    for id in unique_docs {
        docs_buf.extend_from_slice(&id.to_le_bytes());
    }

    let lookup_blake3 = blake3::hash(&lookup_buf).to_hex().to_string();
    let postings_blake3 = blake3::hash(&postings_buf).to_hex().to_string();
    let docs_blake3 = blake3::hash(&docs_buf).to_hex().to_string();

    let seg_dir = segment_dir(base_dir, generation);
    ensure_private_dir(&seg_dir)?;

    atomic_write_file(&seg_dir.join("lookup.bin"), |f| {
        f.write_all(&lookup_buf)?;
        Ok(())
    })?;
    atomic_write_file(&seg_dir.join("postings.bin"), |f| {
        f.write_all(&postings_buf)?;
        Ok(())
    })?;
    atomic_write_file(&seg_dir.join("docs.bin"), |f| {
        f.write_all(&docs_buf)?;
        Ok(())
    })?;

    Ok(SegmentMeta {
        generation,
        lookup_blake3,
        postings_blake3,
        docs_blake3,
        doc_count,
        trigram_count: actual_trigram_count,
    })
}

/// Best-effort Windows-safe cleanup of deferred segment directories.
///
/// Entries that cannot be removed right now (e.g. still memory-mapped on
/// Windows) are retained in `paths` for a subsequent flush or drop without
/// panicking.
pub(crate) fn try_cleanup_paths(paths: &mut Vec<PathBuf>) {
    paths.retain(|path| {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_type().is_symlink() {
            return false;
        }
        if meta.file_type().is_dir() {
            fs::remove_dir_all(path).is_err()
        } else {
            fs::remove_file(path).is_err()
        }
    });
}

/// Strictly parses a `prefix<u64>suffix` generation name (no leading zeros
/// ambiguity, no arbitrary strings like `seg_backup`).
pub(crate) fn parse_gen_name(name: &str, prefix: &str, suffix: &str) -> Option<u64> {
    let mid = name.strip_prefix(prefix)?.strip_suffix(suffix)?;
    let g = mid.parse::<u64>().ok()?;
    if format!("{prefix}{g}{suffix}") == name {
        Some(g)
    } else {
        None
    }
}

/// Reads a regular file up to `max_bytes` (refusing symlinks and special files).
pub(crate) fn read_regular_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(LodeError::IndexCorrupt(format!(
            "expected regular file: {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(LodeError::IndexCorrupt(format!(
            "file too large ({} > {max_bytes}): {}",
            meta.len(),
            path.display()
        )));
    }
    let f = fs::File::open(path)?;
    let mut buf = Vec::new();
    f.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(LodeError::IndexCorrupt(format!(
            "file exceeded {max_bytes} bytes while reading: {}",
            path.display()
        )));
    }
    Ok(buf)
}
