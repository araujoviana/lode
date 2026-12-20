//! Delta-varint trigram content index and exact match verifier for Lode.
//!
//! The multiply-xorshift [`TrigramHasher`] is adapted from `microsoft/tgrep`
//! (MIT License, copyright Microsoft Corporation / Shengyu Fu).

pub mod cache;
pub mod external;
pub mod segment;
pub mod verify;

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};

use lode_core::fs_util::{atomic_write_file, ensure_private_dir};
use lode_core::varint::{
    decode_postings, intersect_sorted, intersect_sorted_with_encoded, union_sorted,
};
pub use lode_core::varint::{read_varint, write_varint};
use lode_core::{DocId, LodeError, Result, TrigramPlan, pack_trigram_lower};
use roaring::RoaringBitmap;

use external::SegmentStreamWriter;
use segment::{
    DiskSegment, MANIFEST_VERSION, Manifest, parse_gen_name, read_regular_bounded, segment_dir,
    try_cleanup_paths, write_segment,
};

const MAX_MANIFEST_BYTES: u64 = 64 * 1024 * 1024;
const MAX_TOMBSTONES_BYTES: u64 = 128 * 1024 * 1024;

/// Default number of immutable segments at which [`ContentIndex::should_compact`]
/// recommends compaction.
pub const DEFAULT_COMPACTION_THRESHOLD: usize = 4;

pub use cache::{
    CACHE_MAGIC, CACHE_VERSION, DEFAULT_MAX_CACHE_FILE_BYTES, DEFAULT_MAX_DECOMPRESSED_DOC_BYTES,
    TextCache,
};
pub use external::{DEFAULT_MEMORY_BUDGET_BYTES, ExternalSegmentBuilder};
pub use segment::SegmentMeta;
pub use verify::{CompiledMatcher, ContentMatcher, ContentTerm};

/// Fast multiply-xorshift hasher tuned for 24-bit packed trigram keys.
///
/// Adapted from `microsoft/tgrep` (MIT License, copyright Microsoft Corporation
/// / Shengyu Fu).
#[derive(Debug, Default, Clone, Copy)]
pub struct TrigramHasher(u64);

impl Hasher for TrigramHasher {
    #[inline]
    fn write_u32(&mut self, i: u32) {
        let mixed = (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.0 = mixed ^ (mixed >> 32);
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.0;
        for &b in bytes {
            h = h.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (b as u64);
        }
        self.0 = h ^ (h >> 32);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

/// `BuildHasher` producing [`TrigramHasher`] instances.
#[derive(Debug, Default, Clone, Copy)]
pub struct BuildTrigramHasher;

impl BuildHasher for BuildTrigramHasher {
    type Hasher = TrigramHasher;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        TrigramHasher::default()
    }
}

fn encode_postings(ids: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ids.len());
    let mut prev = 0u32;
    for &id in ids {
        write_varint(&mut out, id - prev);
        prev = id;
    }
    out
}

fn extract_trigrams_into(bytes: &[u8], set: &mut HashSet<u32, BuildTrigramHasher>) {
    if bytes.len() < 3 {
        return;
    }
    for w in bytes.windows(3) {
        set.insert(pack_trigram_lower(w[0], w[1], w[2]));
    }
}

/// Extract unique ASCII-lowercased trigrams from `text` (plus full
/// Unicode-lowercased trigrams when `text` contains non-ASCII bytes).
pub(crate) fn extract_unique_trigrams_into(text: &str, set: &mut HashSet<u32, BuildTrigramHasher>) {
    extract_trigrams_into(text.as_bytes(), set);
    if !text.is_ascii() {
        let lower = text.to_lowercase();
        extract_trigrams_into(lower.as_bytes(), set);
    }
}

/// Result of querying the trigram index with a [`TrigramPlan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CandidateSet {
    All,
    Ids(Vec<u32>),
}

/// Delta-varint compressed trigram inverted index.
///
/// Documents are best indexed in strictly monotonic [`DocId`] order for O(1)
/// amortized appends, though duplicate or out-of-order IDs are handled safely.
#[derive(Debug, Default)]
pub struct ContentIndex {
    segments: Vec<DiskSegment>,
    postings: HashMap<u32, Vec<u8>, BuildTrigramHasher>,
    last_doc: HashMap<u32, u32, BuildTrigramHasher>,
    indexed_docs: Vec<DocId>,
    tombstones: RoaringBitmap,
    next_gen: u64,
    deferred_cleanup: Vec<PathBuf>,
}

impl Drop for ContentIndex {
    fn drop(&mut self) {
        self.segments.clear();
        try_cleanup_paths(&mut self.deferred_cleanup);
    }
}

impl ContentIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Extract unique ASCII-lowercased trigrams from `text` and record `doc_id`.
    ///
    /// For non-ASCII text, full Unicode-lowercased trigrams are also indexed so
    /// Unicode case-insensitive queries remain sound.
    pub fn index_text(&mut self, doc_id: DocId, text: &str) {
        let raw_id = doc_id.0;
        let mut tris: HashSet<u32, BuildTrigramHasher> = HashSet::default();
        extract_unique_trigrams_into(text, &mut tris);

        for tri in tris {
            match self.last_doc.get(&tri).copied() {
                None => {
                    let list = self.postings.entry(tri).or_default();
                    write_varint(list, raw_id);
                    self.last_doc.insert(tri, raw_id);
                }
                Some(prev) if raw_id > prev => {
                    let list = self.postings.entry(tri).or_default();
                    write_varint(list, raw_id - prev);
                    self.last_doc.insert(tri, raw_id);
                }
                Some(prev) if raw_id == prev => {
                    // Already indexed as the tail entry; skip duplicate.
                }
                Some(_prev) => {
                    // Out-of-order doc_id: decode, binary-insert if absent, re-encode.
                    let list = self.postings.entry(tri).or_default();
                    let mut ids = decode_postings(list).unwrap_or_default();
                    if let Err(pos) = ids.binary_search(&raw_id) {
                        ids.insert(pos, raw_id);
                        *list = encode_postings(&ids);
                    }
                }
            }
        }

        match self.indexed_docs.last().copied() {
            None => self.indexed_docs.push(doc_id),
            Some(last) if doc_id > last => self.indexed_docs.push(doc_id),
            Some(last) if doc_id == last => {}
            Some(_) => {
                if let Err(pos) = self.indexed_docs.binary_search(&doc_id) {
                    self.indexed_docs.insert(pos, doc_id);
                }
            }
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.active_docs().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn unique_trigrams(&self) -> usize {
        if self.segments.is_empty() {
            return self.postings.len();
        }
        let mut set: HashSet<u32, BuildTrigramHasher> = HashSet::default();
        for &tri in self.postings.keys() {
            set.insert(tri);
        }
        for seg in &self.segments {
            seg.for_each_trigram(|tri| {
                set.insert(tri);
            });
        }
        set.len()
    }

    /// Return the live (unflushed) buffer's indexed doc IDs.
    ///
    /// For all active docs across flushed segments and the live buffer with
    /// tombstones removed, call [`Self::active_docs`].
    #[inline]
    pub fn indexed_docs(&self) -> &[DocId] {
        &self.indexed_docs
    }

    pub fn contains_doc(&self, doc_id: DocId) -> bool {
        if self.indexed_docs.contains(&doc_id) {
            return true;
        }
        self.segments
            .iter()
            .any(|seg| seg.docs().binary_search(&doc_id.0).is_ok())
    }

    pub fn remove_doc(&mut self, doc_id: DocId) {
        // Avoid recording phantom tombstones for non-content docs (dirs, binaries, excluded).
        if self.contains_doc(doc_id) {
            self.tombstones.insert(doc_id.0);
        }
    }

    pub fn remove_docs(&mut self, doc_ids: &[DocId]) {
        for &doc_id in doc_ids {
            self.remove_doc(doc_id);
        }
    }

    #[inline]
    pub fn is_tombstoned(&self, doc_id: DocId) -> bool {
        self.tombstones.contains(doc_id.0)
    }

    /// Return all unique active (non-tombstoned) [`DocId`]s across flushed
    /// segments and the live buffer in sorted order.
    pub fn active_docs(&self) -> Vec<DocId> {
        let mut ids: Vec<u32> = self.indexed_docs.iter().map(|d| d.0).collect();
        for seg in &self.segments {
            let seg_docs = seg.docs();
            if ids.is_empty() {
                ids = seg_docs;
            } else if !seg_docs.is_empty() {
                ids = union_sorted(&ids, &seg_docs);
            }
        }
        ids.retain(|&id| !self.tombstones.contains(id));
        ids.into_iter().map(DocId).collect()
    }

    #[inline]
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Return the next unused generation counter for externally built segments.
    #[inline]
    pub fn next_generation(&self) -> u64 {
        self.next_gen
    }

    /// Open and attach an externally built immutable segment described by `meta`.
    ///
    /// Rejects duplicate segment generations and advances `next_gen` past
    /// `meta.generation`.
    pub fn ingest_segment(&mut self, dir: &Path, meta: &SegmentMeta) -> Result<()> {
        if self
            .segments
            .iter()
            .any(|s| s.meta().generation == meta.generation)
        {
            return Err(LodeError::IndexCorrupt(format!(
                "duplicate segment generation {}",
                meta.generation
            )));
        }
        let next = meta
            .generation
            .checked_add(1)
            .ok_or_else(|| LodeError::Other("segment generation space exhausted".into()))?;
        let seg = DiskSegment::open(dir, meta)?;
        self.next_gen = self.next_gen.max(next);
        self.segments.push(seg);
        Ok(())
    }

    /// Return `true` when compaction is recommended because the segment count
    /// reached [`DEFAULT_COMPACTION_THRESHOLD`] or tombstones are substantial
    /// relative to indexed document entries.
    pub fn should_compact(&self) -> bool {
        if self.segments.len() >= DEFAULT_COMPACTION_THRESHOLD {
            return true;
        }
        let tomb_count = self.tombstones.len() as usize;
        if tomb_count == 0 {
            return false;
        }
        let total_entries: usize = self
            .segments
            .iter()
            .map(|s| s.meta().doc_count as usize)
            .sum::<usize>()
            .saturating_add(self.indexed_docs.len());
        total_entries > 0 && tomb_count.saturating_mul(2) >= total_entries
    }

    fn write_tombstones_and_manifest(
        dir: &Path,
        tomb_gen: u64,
        next_gen: u64,
        tombstones: &RoaringBitmap,
        segments: &[SegmentMeta],
    ) -> Result<String> {
        let tomb_name = format!("tombstones_{tomb_gen}.roar");
        let mut tomb_bytes = Vec::new();
        tombstones
            .serialize_into(&mut tomb_bytes)
            .map_err(|e| LodeError::Other(format!("failed to serialize tombstones: {e}")))?;
        let tomb_hash = blake3::hash(&tomb_bytes).to_hex().to_string();
        atomic_write_file(&dir.join(&tomb_name), |f| {
            f.write_all(&tomb_bytes)?;
            Ok(())
        })?;

        let manifest = Manifest {
            version: MANIFEST_VERSION,
            next_gen,
            tombstones_gen: Some(tomb_gen),
            tombstones_blake3: Some(tomb_hash),
            segments: segments.to_vec(),
        };
        let manifest_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| LodeError::Other(format!("failed to serialize manifest: {e}")))?;
        atomic_write_file(&dir.join("manifest.json"), |f| {
            f.write_all(&manifest_bytes)?;
            Ok(())
        })?;
        Ok(tomb_name)
    }

    fn queue_and_cleanup_orphans(&mut self, dir: &Path, active_tomb_name: &str) {
        let active_dirs: HashSet<PathBuf> = self
            .segments
            .iter()
            .map(|s| segment_dir(dir, s.meta().generation))
            .collect();
        let active_tomb = dir.join(active_tomb_name);
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let path = entry.path();
                let fname = entry.file_name();
                let name = fname.to_string_lossy();
                let is_orphan_seg = ft.is_dir()
                    && parse_gen_name(&name, "seg_", "").is_some()
                    && !active_dirs.contains(&path);
                let is_orphan_tomb = ft.is_file()
                    && (parse_gen_name(&name, "tombstones_", ".roar").is_some()
                        || name == "tombstones.roar")
                    && path != active_tomb;
                if (is_orphan_seg || is_orphan_tomb) && !self.deferred_cleanup.contains(&path) {
                    self.deferred_cleanup.push(path);
                }
            }
        }
        try_cleanup_paths(&mut self.deferred_cleanup);
    }

    /// Compact all immutable segments and the live buffer into a single new
    /// segment (or zero segments if all docs are tombstoned), physically
    /// removing tombstoned [`DocId`]s and resetting tombstones.
    ///
    /// Returns `Ok(false)` when there is nothing to compact (empty index, or a
    /// single segment with empty live buffer and zero tombstones).
    pub fn compact(&mut self, dir: &Path) -> Result<bool> {
        let live_empty = self.indexed_docs.is_empty() && self.postings.is_empty();
        if self.segments.is_empty() && live_empty {
            return Ok(false);
        }
        if self.segments.len() == 1 && live_empty && self.tombstones.is_empty() {
            return Ok(false);
        }

        ensure_private_dir(dir)?;
        let active_docs: Vec<u32> = self.active_docs().into_iter().map(|d| d.0).collect();

        if active_docs.is_empty() {
            let tomb_gen = self.next_gen;
            let next_after = tomb_gen
                .checked_add(1)
                .ok_or_else(|| LodeError::Other("tombstone generation space exhausted".into()))?;
            let empty_tombs = RoaringBitmap::new();
            let tomb_name =
                Self::write_tombstones_and_manifest(dir, tomb_gen, next_after, &empty_tombs, &[])?;

            self.next_gen = next_after;
            self.segments.clear();
            self.postings.clear();
            self.last_doc.clear();
            self.indexed_docs.clear();
            self.tombstones.clear();
            self.queue_and_cleanup_orphans(dir, &tomb_name);
            return Ok(true);
        }

        let new_seg_gen = self.next_gen;
        let tomb_gen = new_seg_gen
            .checked_add(1)
            .ok_or_else(|| LodeError::Other("segment generation space exhausted".into()))?;
        let next_after = tomb_gen
            .checked_add(1)
            .ok_or_else(|| LodeError::Other("tombstone generation space exhausted".into()))?;

        // Stream k-way merge by trigram across all segments + sorted live postings.
        let new_meta = {
            let mut seg_cursors: Vec<usize> = vec![0; self.segments.len()];
            let mut live_entries: Vec<(u32, &[u8])> = self
                .postings
                .iter()
                .map(|(&tri, bytes)| (tri, bytes.as_slice()))
                .collect();
            live_entries.sort_unstable_by_key(|(tri, _)| *tri);
            let mut live_iter = live_entries.into_iter();
            let live_src_idx = self.segments.len();

            let mut current_slices: Vec<Option<&[u8]>> = vec![None; self.segments.len() + 1];
            let mut heap: BinaryHeap<Reverse<(u32, usize)>> =
                BinaryHeap::with_capacity(self.segments.len() + 1);

            for (src, seg) in self.segments.iter().enumerate() {
                if let Some((tri, slice)) = seg.entry_at(0) {
                    seg_cursors[src] = 1;
                    current_slices[src] = Some(slice);
                    heap.push(Reverse((tri, src)));
                }
            }
            if let Some((tri, slice)) = live_iter.next() {
                current_slices[live_src_idx] = Some(slice);
                heap.push(Reverse((tri, live_src_idx)));
            }

            let mut writer = SegmentStreamWriter::new(dir, new_seg_gen, &active_docs)?;
            let mut merged_ids: Vec<u32> = Vec::new();

            while let Some(Reverse((tri, first_src))) = heap.pop() {
                merged_ids.clear();

                let mut src = first_src;
                loop {
                    if let Some(raw) = current_slices[src].take() {
                        let ids = decode_postings(raw).ok_or_else(|| {
                            LodeError::IndexCorrupt("corrupt posting list during compaction".into())
                        })?;
                        for id in ids {
                            if !self.tombstones.contains(id) {
                                merged_ids.push(id);
                            }
                        }
                    }
                    if src == live_src_idx {
                        if let Some((next_tri, next_slice)) = live_iter.next() {
                            current_slices[src] = Some(next_slice);
                            heap.push(Reverse((next_tri, src)));
                        }
                    } else {
                        let next_idx = seg_cursors[src];
                        if let Some((next_tri, next_slice)) = self.segments[src].entry_at(next_idx)
                        {
                            seg_cursors[src] = next_idx + 1;
                            current_slices[src] = Some(next_slice);
                            heap.push(Reverse((next_tri, src)));
                        }
                    }

                    match heap.peek() {
                        Some(&Reverse((peek_tri, _))) if peek_tri == tri => {
                            let Reverse((_, other_src)) = heap.pop().unwrap();
                            src = other_src;
                        }
                        _ => break,
                    }
                }

                if !merged_ids.is_empty() {
                    merged_ids.sort_unstable();
                    merged_ids.dedup();
                    for &id in &merged_ids {
                        writer.push_posting(tri, id)?;
                    }
                }
            }

            writer.finish()?
        };

        let new_seg_path = segment_dir(dir, new_seg_gen);
        let new_seg = match DiskSegment::open(dir, &new_meta) {
            Ok(s) => s,
            Err(e) => {
                let _ = fs::remove_dir_all(&new_seg_path);
                return Err(e);
            }
        };

        let empty_tombs = RoaringBitmap::new();
        let tomb_name = match Self::write_tombstones_and_manifest(
            dir,
            tomb_gen,
            next_after,
            &empty_tombs,
            std::slice::from_ref(new_seg.meta()),
        ) {
            Ok(name) => name,
            Err(e) => {
                drop(new_seg);
                let _ = fs::remove_dir_all(&new_seg_path);
                return Err(e);
            }
        };

        self.next_gen = next_after;
        self.segments = vec![new_seg];
        self.postings.clear();
        self.last_doc.clear();
        self.indexed_docs.clear();
        self.tombstones.clear();
        self.queue_and_cleanup_orphans(dir, &tomb_name);

        Ok(true)
    }

    /// Flush the live buffer to a new immutable segment (if non-empty), persist
    /// versioned `tombstones_<gen>.roar` and commit `manifest.json` atomically,
    /// then clean up any unreferenced orphan `seg_<u64>` / `tombstones_<u64>.roar`
    /// entries under `dir`.
    ///
    /// Returns `Ok(true)` if a new segment was written, `Ok(false)` if only the
    /// manifest/tombstones were updated.
    pub fn flush(&mut self, dir: &Path) -> Result<bool> {
        ensure_private_dir(dir)?;

        let mut flushed_new_seg = false;
        if !self.indexed_docs.is_empty() || !self.postings.is_empty() {
            let generation = self.next_gen;
            let next = generation
                .checked_add(1)
                .ok_or_else(|| LodeError::Other("segment generation space exhausted".into()))?;
            let meta = write_segment(dir, generation, &self.postings, &self.indexed_docs)?;
            let seg = DiskSegment::open(dir, &meta)?;
            self.segments.push(seg);
            self.next_gen = next;
            self.postings.clear();
            self.last_doc.clear();
            self.indexed_docs.clear();
            flushed_new_seg = true;
        }

        // Write a NEW versioned tombstone file BEFORE updating manifest.json so
        // a crash between the two renames never bricks the previous manifest.
        let tomb_gen = self.next_gen;
        let next_after_tomb = tomb_gen
            .checked_add(1)
            .ok_or_else(|| LodeError::Other("tombstone generation space exhausted".into()))?;
        let seg_metas: Vec<SegmentMeta> = self.segments.iter().map(|s| s.meta().clone()).collect();
        let tomb_name = Self::write_tombstones_and_manifest(
            dir,
            tomb_gen,
            next_after_tomb,
            &self.tombstones,
            &seg_metas,
        )?;
        self.next_gen = next_after_tomb;

        self.queue_and_cleanup_orphans(dir, &tomb_name);

        Ok(flushed_new_seg)
    }

    /// Open a persisted content index directory, verifying `manifest.json`,
    /// its referenced tombstone snapshot, and every active immutable segment's
    /// BLAKE3 hashes and structural bounds. Unreferenced orphan entries are ignored.
    pub fn open(dir: &Path) -> Result<Self> {
        let manifest_bytes = read_regular_bounded(&dir.join("manifest.json"), MAX_MANIFEST_BYTES)?;
        let manifest: Manifest = serde_json::from_slice(&manifest_bytes)
            .map_err(|e| LodeError::IndexCorrupt(format!("corrupt manifest.json: {e}")))?;
        if manifest.version != MANIFEST_VERSION {
            return Err(LodeError::IndexCorrupt(format!(
                "unsupported manifest version {}",
                manifest.version
            )));
        }

        let tombstones = match manifest.tombstones_blake3 {
            Some(ref expected_hash) => {
                let tomb_filename = match manifest.tombstones_gen {
                    Some(g) => format!("tombstones_{g}.roar"),
                    None => "tombstones.roar".to_string(),
                };
                let tomb_bytes = read_regular_bounded(
                    &dir.join(&tomb_filename),
                    MAX_TOMBSTONES_BYTES,
                )
                .map_err(|e| {
                    LodeError::IndexCorrupt(format!("missing or unreadable {tomb_filename}: {e}"))
                })?;
                let actual_hash = blake3::hash(&tomb_bytes).to_hex();
                if actual_hash.as_str() != expected_hash.as_str() {
                    return Err(LodeError::IndexCorrupt(format!(
                        "BLAKE3 mismatch for {tomb_filename}"
                    )));
                }
                RoaringBitmap::deserialize_from(&tomb_bytes[..]).map_err(|e| {
                    LodeError::IndexCorrupt(format!("corrupt {tomb_filename} bitmap: {e}"))
                })?
            }
            None => RoaringBitmap::new(),
        };

        let mut seen_gens = HashSet::new();
        let mut next_gen = manifest.next_gen;
        if let Some(tg) = manifest.tombstones_gen {
            next_gen = next_gen.max(tg.checked_add(1).ok_or_else(|| {
                LodeError::IndexCorrupt("tombstones_gen overflows next_gen".into())
            })?);
        }
        let mut segments = Vec::with_capacity(manifest.segments.len());
        for meta in &manifest.segments {
            if !seen_gens.insert(meta.generation) {
                return Err(LodeError::IndexCorrupt(format!(
                    "duplicate segment generation {} in manifest",
                    meta.generation
                )));
            }
            let seg = DiskSegment::open(dir, meta)?;
            next_gen = next_gen.max(meta.generation.checked_add(1).ok_or_else(|| {
                LodeError::IndexCorrupt("segment generation overflows next_gen".into())
            })?);
            segments.push(seg);
        }

        Ok(Self {
            segments,
            postings: HashMap::default(),
            last_doc: HashMap::default(),
            indexed_docs: Vec::new(),
            tombstones,
            next_gen,
            deferred_cleanup: Vec::new(),
        })
    }

    fn gather_trigram_slices(&self, tri: u32) -> Vec<&[u8]> {
        let mut slices = Vec::new();
        for seg in &self.segments {
            if let Some((_, slice)) = seg.lookup_postings(tri) {
                slices.push(slice);
            }
        }
        if let Some(live) = self.postings.get(&tri)
            && !live.is_empty()
        {
            slices.push(live.as_slice());
        }
        slices
    }

    /// Evaluate a [`TrigramPlan`] across all flushed segments and the live
    /// buffer, excluding tombstoned [`DocId`]s from returned candidate lists.
    pub fn candidates(&self, plan: &TrigramPlan) -> CandidateSet {
        match plan {
            TrigramPlan::MatchAll => CandidateSet::All,
            TrigramPlan::And(tris) => {
                if tris.is_empty() {
                    return CandidateSet::All;
                }
                let mut per_tri: Vec<(usize, Vec<&[u8]>)> = Vec::with_capacity(tris.len());
                for &tri in tris {
                    let slices = self.gather_trigram_slices(tri);
                    if slices.is_empty() {
                        return CandidateSet::Ids(Vec::new());
                    }
                    let total_bytes: usize = slices.iter().map(|s| s.len()).sum();
                    per_tri.push((total_bytes, slices));
                }
                per_tri.sort_unstable_by_key(|(bytes, _)| *bytes);

                let mut acc = decode_union(&per_tri[0].1);
                for (_, slices) in &per_tri[1..] {
                    if acc.is_empty() {
                        break;
                    }
                    if slices.len() == 1 {
                        acc = intersect_sorted_with_encoded(&acc, slices[0]).unwrap_or_default();
                    } else {
                        let tri_ids = decode_union(slices);
                        acc = intersect_sorted(&acc, &tri_ids);
                    }
                }
                acc.retain(|&id| !self.tombstones.contains(id));
                CandidateSet::Ids(acc)
            }
            TrigramPlan::All(plans) => {
                let mut acc: Option<Vec<u32>> = None;
                for child in plans {
                    match self.candidates(child) {
                        CandidateSet::All => {}
                        CandidateSet::Ids(ids) => {
                            if ids.is_empty() {
                                return CandidateSet::Ids(Vec::new());
                            }
                            acc = match acc {
                                None => Some(ids),
                                Some(prev) => {
                                    let next = intersect_sorted(&prev, &ids);
                                    if next.is_empty() {
                                        return CandidateSet::Ids(Vec::new());
                                    }
                                    Some(next)
                                }
                            };
                        }
                    }
                }
                acc.map_or(CandidateSet::All, |mut ids| {
                    ids.retain(|&id| !self.tombstones.contains(id));
                    CandidateSet::Ids(ids)
                })
            }
            TrigramPlan::Or(plans) => {
                if plans.is_empty() {
                    return CandidateSet::Ids(Vec::new());
                }
                let mut acc = Vec::new();
                for child in plans {
                    match self.candidates(child) {
                        CandidateSet::All => return CandidateSet::All,
                        CandidateSet::Ids(ids) => {
                            if acc.is_empty() {
                                acc = ids;
                            } else if !ids.is_empty() {
                                acc = union_sorted(&acc, &ids);
                            }
                        }
                    }
                }
                acc.retain(|&id| !self.tombstones.contains(id));
                CandidateSet::Ids(acc)
            }
        }
    }
}

fn decode_union(slices: &[&[u8]]) -> Vec<u32> {
    let mut acc = Vec::new();
    for &slice in slices {
        let ids = decode_postings(slice).unwrap_or_default();
        if acc.is_empty() {
            acc = ids;
        } else if !ids.is_empty() {
            acc = union_sorted(&acc, &ids);
        }
    }
    acc
}

#[cfg(test)]
mod tests {
    use super::*;
    use lode_core::{LodeError, MatchLocation};

    fn trigrams_for(s: &str) -> Vec<u32> {
        let bytes = s.as_bytes();
        if bytes.len() < 3 {
            return Vec::new();
        }
        let mut tris: Vec<u32> = bytes
            .windows(3)
            .map(|w| pack_trigram_lower(w[0], w[1], w[2]))
            .collect();
        tris.sort_unstable();
        tris.dedup();
        tris
    }

    #[test]
    fn varint_roundtrip_and_corrupt_inputs() {
        let values = [
            0u32,
            1,
            127,
            128,
            16_383,
            16_384,
            2_097_151,
            2_097_152,
            268_435_455,
            268_435_456,
            u32::MAX - 1,
            u32::MAX,
        ];
        let mut buf = Vec::new();
        for &v in &values {
            write_varint(&mut buf, v);
        }
        let mut pos = 0;
        for &expected in &values {
            assert_eq!(read_varint(&buf, &mut pos), Some(expected));
        }
        assert_eq!(pos, buf.len());
        assert_eq!(read_varint(&buf, &mut pos), None);

        // Truncated continuation byte
        let mut pos = 0;
        assert_eq!(read_varint(&[0x80], &mut pos), None);

        // 5th byte overflow (> u32::MAX)
        let mut pos = 0;
        assert_eq!(read_varint(&[0xFF, 0xFF, 0xFF, 0xFF, 0x10], &mut pos), None);

        // 6 bytes of continuation
        let mut pos = 0;
        assert_eq!(
            read_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x01], &mut pos),
            None
        );
    }

    #[test]
    fn trigram_hasher_deterministic_and_mixed() {
        let mut h1 = TrigramHasher::default();
        h1.write_u32(pack_trigram_lower(b'a', b'b', b'c'));
        let mut h2 = TrigramHasher::default();
        h2.write_u32(pack_trigram_lower(b'A', b'B', b'C'));
        let mut h3 = TrigramHasher::default();
        h3.write_u32(pack_trigram_lower(b'a', b'b', b'd'));
        assert_eq!(h1.finish(), h2.finish());
        assert_ne!(h1.finish(), h3.finish());
    }

    #[test]
    fn candidates_and_all_or_match_all() {
        let mut idx = ContentIndex::new();
        idx.index_text(DocId(0), "alpha beta gamma");
        idx.index_text(DocId(1), "beta delta");
        idx.index_text(DocId(2), "gamma omega");
        idx.index_text(DocId(3), "alpha omega");

        assert_eq!(idx.len(), 4);
        assert!(!idx.is_empty());
        assert!(idx.unique_trigrams() > 0);
        assert_eq!(
            idx.indexed_docs(),
            &[DocId(0), DocId(1), DocId(2), DocId(3)]
        );

        assert_eq!(idx.candidates(&TrigramPlan::MatchAll), CandidateSet::All);

        let p_alpha = TrigramPlan::And(trigrams_for("alpha"));
        let p_omega = TrigramPlan::And(trigrams_for("omega"));
        let p_beta = TrigramPlan::And(trigrams_for("beta"));
        let p_missing = TrigramPlan::And(trigrams_for("zzzzz"));

        assert_eq!(idx.candidates(&p_alpha), CandidateSet::Ids(vec![0, 3]));
        assert_eq!(idx.candidates(&p_missing), CandidateSet::Ids(vec![]));

        assert_eq!(
            idx.candidates(&TrigramPlan::All(vec![
                p_alpha.clone(),
                p_omega.clone(),
                TrigramPlan::MatchAll,
            ])),
            CandidateSet::Ids(vec![3])
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::Or(vec![p_alpha.clone(), p_beta.clone()])),
            CandidateSet::Ids(vec![0, 1, 3])
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::Or(vec![p_alpha, TrigramPlan::MatchAll])),
            CandidateSet::All
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::Or(vec![])),
            CandidateSet::Ids(vec![])
        );
    }

    #[test]
    fn duplicate_and_out_of_order_doc_ids_handled_safely() {
        let mut idx = ContentIndex::new();
        idx.index_text(DocId(10), "hello world");
        idx.index_text(DocId(2), "hello rust");
        idx.index_text(DocId(10), "hello world again");
        idx.index_text(DocId(5), "world peace");

        assert_eq!(idx.len(), 3);
        assert_eq!(
            idx.candidates(&TrigramPlan::And(trigrams_for("hello"))),
            CandidateSet::Ids(vec![2, 10])
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::And(trigrams_for("world"))),
            CandidateSet::Ids(vec![5, 10])
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::And(trigrams_for("again"))),
            CandidateSet::Ids(vec![10])
        );
    }

    #[test]
    fn verify_utf8_snippet_slicing_emoji_cjk_accents() {
        let prefix = "日本語テスト🚀✨🔥 ".repeat(15);
        let suffix = " café naïve résumé 🎉🎯".repeat(15);
        let text = format!("{prefix}TARGET_TOKEN{suffix}");
        let matcher = ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: "target_token".into(),
                case_sensitive: false,
                whole_word: true,
            }],
            excluded_terms: vec![],
            ..Default::default()
        }
        .compile()
        .unwrap();

        let matches = matcher.verify_text(&text, 5);
        assert_eq!(matches.len(), 1);
        let m = &matches[0];
        assert!(m.snippet.chars().count() <= 200);
        assert_eq!(&m.snippet[m.match_start..m.match_end], "TARGET_TOKEN");
        assert!(matches!(m.location, MatchLocation::Line { line: 1, .. }));
    }

    #[test]
    fn verify_multi_term_and_phrase_negation_case_whole_word_regex() {
        let text = "Line one: alpha beta\nLine two: AlphaGamma\nLine three: exact phrase here\nLine four: num=42\n";

        // Multi-term AND across different lines
        let m = ContentMatcher {
            terms: vec![
                ContentTerm::Literal {
                    text: "alpha".into(),
                    case_sensitive: false,
                    whole_word: true,
                },
                ContentTerm::Literal {
                    text: "phrase".into(),
                    case_sensitive: true,
                    whole_word: true,
                },
            ],
            excluded_terms: vec![],
            ..Default::default()
        }
        .compile()
        .unwrap();
        let hits = m.verify_text(text, 10);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].location, MatchLocation::Line { line: 1, col: 11 });
        assert_eq!(
            &hits[0].snippet[hits[0].match_start..hits[0].match_end],
            "alpha"
        );
        assert_eq!(hits[1].location, MatchLocation::Line { line: 3, col: 19 });
        assert_eq!(
            &hits[1].snippet[hits[1].match_start..hits[1].match_end],
            "phrase"
        );

        // Negation rejects entire document
        let neg = ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: "alpha".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            excluded_terms: vec!["NUM=42".into()],
            ..Default::default()
        }
        .compile()
        .unwrap();
        assert!(neg.verify_text(text, 10).is_empty());

        // Case sensitive
        let cs = ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: "AlphaGamma".into(),
                case_sensitive: true,
                whole_word: false,
            }],
            excluded_terms: vec![],
            ..Default::default()
        }
        .compile()
        .unwrap();
        assert_eq!(cs.verify_text(text, 10).len(), 1);

        // Multi-line regex
        let re = ContentMatcher {
            terms: vec![ContentTerm::Regex {
                pattern: r"here\nLine four: num=\d+".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            excluded_terms: vec![],
            ..Default::default()
        }
        .compile()
        .unwrap();
        let hits = re.verify_text(text, 5);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].location, MatchLocation::Line { line: 3, col: 26 });
        assert!(hits[0].match_end <= hits[0].snippet.len());
        assert_eq!(
            &hits[0].snippet[hits[0].match_start..hits[0].match_end],
            "here\nLine four: num=42"
        );

        // Invalid regex returns LodeError::InvalidRegex
        let bad = ContentMatcher {
            terms: vec![ContentTerm::Regex {
                pattern: "(unclosed".into(),
                case_sensitive: false,
                whole_word: false,
            }],
            excluded_terms: vec![],
            ..Default::default()
        }
        .compile();
        assert!(matches!(bad, Err(LodeError::InvalidRegex { .. })));
    }

    #[test]
    fn parity_with_brute_force_over_500_docs() {
        let mut idx = ContentIndex::new();
        let mut docs: Vec<String> = Vec::with_capacity(500);

        let vocab = [
            "invoice",
            "Invoice",
            "quarterly",
            "summary",
            "alpha_beta",
            "alpha",
            "rust",
            "café",
            "CAFÉ",
            "🚀launch",
            "forbidden",
            "token123",
            "exact phrase",
            "kernel",
            "driver",
            "memory",
        ];

        let mut seed: u64 = 0xCAFE_BABE_9876_5432;
        let mut next_u64 = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        for i in 0..500u32 {
            let mut lines = Vec::new();
            let n_lines = 2 + (next_u64() % 5) as usize;
            for l in 0..n_lines {
                let w1 = vocab[(next_u64() as usize) % vocab.len()];
                let w2 = vocab[(next_u64() as usize) % vocab.len()];
                lines.push(format!("doc{i} line{l}: {w1} and {w2}"));
            }
            let text = lines.join("\n");
            idx.index_text(DocId(i), &text);
            docs.push(text);
        }

        let cases = [
            (
                TrigramPlan::And(trigrams_for("invoice")),
                ContentMatcher {
                    terms: vec![ContentTerm::Literal {
                        text: "invoice".into(),
                        case_sensitive: false,
                        whole_word: true,
                    }],
                    excluded_terms: vec![],
                    ..Default::default()
                },
            ),
            (
                TrigramPlan::And(trigrams_for("Invoice")),
                ContentMatcher {
                    terms: vec![ContentTerm::Literal {
                        text: "Invoice".into(),
                        case_sensitive: true,
                        whole_word: true,
                    }],
                    excluded_terms: vec![],
                    ..Default::default()
                },
            ),
            (
                TrigramPlan::All(vec![
                    TrigramPlan::And(trigrams_for("quarterly")),
                    TrigramPlan::And(trigrams_for("summary")),
                ]),
                ContentMatcher {
                    terms: vec![
                        ContentTerm::Literal {
                            text: "quarterly".into(),
                            case_sensitive: false,
                            whole_word: true,
                        },
                        ContentTerm::Literal {
                            text: "summary".into(),
                            case_sensitive: false,
                            whole_word: true,
                        },
                    ],
                    excluded_terms: vec!["forbidden".into()],
                    ..Default::default()
                },
            ),
            (
                TrigramPlan::And(trigrams_for("exact phrase")),
                ContentMatcher {
                    terms: vec![ContentTerm::Literal {
                        text: "exact phrase".into(),
                        case_sensitive: false,
                        whole_word: false,
                    }],
                    excluded_terms: vec![],
                    ..Default::default()
                },
            ),
            (
                TrigramPlan::And(trigrams_for("café")),
                ContentMatcher {
                    terms: vec![ContentTerm::Literal {
                        text: "café".into(),
                        case_sensitive: false,
                        whole_word: false,
                    }],
                    excluded_terms: vec![],
                    ..Default::default()
                },
            ),
            (
                TrigramPlan::Or(vec![
                    TrigramPlan::And(trigrams_for("kernel")),
                    TrigramPlan::And(trigrams_for("driver")),
                ]),
                ContentMatcher {
                    terms: vec![ContentTerm::Regex {
                        pattern: r"(kernel|driver)\s+and\s+\w+".into(),
                        case_sensitive: false,
                        whole_word: false,
                    }],
                    excluded_terms: vec![],
                    ..Default::default()
                },
            ),
        ];

        for (ci, (plan, matcher_spec)) in cases.iter().enumerate() {
            let compiled = matcher_spec.compile().unwrap();
            let candidate_ids: Vec<u32> = match idx.candidates(plan) {
                CandidateSet::All => (0..docs.len() as u32).collect(),
                CandidateSet::Ids(ids) => ids,
            };

            let mut indexed_hits: Vec<u32> = candidate_ids
                .into_iter()
                .filter(|&id| !compiled.verify_text(&docs[id as usize], 3).is_empty())
                .collect();
            indexed_hits.sort_unstable();

            let brute_hits: Vec<u32> = docs
                .iter()
                .enumerate()
                .filter(|(_, text)| !compiled.verify_text(text, 3).is_empty())
                .map(|(i, _)| i as u32)
                .collect();

            assert!(
                !brute_hits.is_empty(),
                "case #{ci} should match at least one doc"
            );
            assert_eq!(indexed_hits, brute_hits, "parity mismatch in case #{ci}");
        }
    }

    #[test]
    fn multi_segment_flush_reopen_and_search_parity() {
        let dir = tempfile::tempdir().unwrap();
        let seg_dir = dir.path().join("content");

        let mut idx = ContentIndex::new();
        let mut docs: std::collections::BTreeMap<u32, String> = std::collections::BTreeMap::new();

        // Batch 1 (with non-monotonic doc_ids)
        let batch1 = [
            (DocId(10), "alpha beta shared"),
            (DocId(2), "alpha gamma unique_b1"),
            (DocId(7), "omega delta"),
        ];
        for (id, text) in batch1 {
            idx.index_text(id, text);
            docs.insert(id.0, text.to_string());
        }
        assert!(idx.flush(&seg_dir).unwrap());
        assert_eq!(idx.segment_count(), 1);
        assert!(idx.indexed_docs().is_empty());

        // Batch 2 (including doc spanning two segments: DocId(10) gets extra text)
        let batch2 = [
            (DocId(1), "café alpha"),
            (DocId(15), "beta omega shared"),
            (DocId(10), "epsilon_seg2"),
        ];
        for (id, text) in batch2 {
            idx.index_text(id, text);
            docs.entry(id.0)
                .and_modify(|s| {
                    s.push('\n');
                    s.push_str(text);
                })
                .or_insert_with(|| text.to_string());
        }
        assert!(idx.flush(&seg_dir).unwrap());
        assert_eq!(idx.segment_count(), 2);

        // Live unflushed batch 3
        idx.index_text(DocId(20), "alpha live_only shared");
        docs.insert(20, "alpha live_only shared".to_string());

        // Flushing nothing returns Ok(false) when called on reopened empty live buffer.
        let mut reopened = ContentIndex::open(&seg_dir).unwrap();
        assert_eq!(reopened.segment_count(), 2);
        assert!(!reopened.flush(&seg_dir).unwrap());
        assert_eq!(
            reopened.active_docs(),
            vec![DocId(1), DocId(2), DocId(7), DocId(10), DocId(15)]
        );

        // Re-add live doc 20 to reopened and verify multi-segment + live parity.
        reopened.index_text(DocId(20), "alpha live_only shared");
        assert_eq!(reopened.len(), 6);
        assert_eq!(
            reopened.candidates(&TrigramPlan::And(trigrams_for("alpha"))),
            CandidateSet::Ids(vec![1, 2, 10, 20])
        );
        assert_eq!(
            reopened.candidates(&TrigramPlan::And(trigrams_for("shared"))),
            CandidateSet::Ids(vec![10, 15, 20])
        );
        // Cross-segment AND for DocId(10) ("alpha" in seg_0, "epsilon_seg2" in seg_1)
        assert_eq!(
            reopened.candidates(&TrigramPlan::All(vec![
                TrigramPlan::And(trigrams_for("alpha")),
                TrigramPlan::And(trigrams_for("epsilon_seg2")),
            ])),
            CandidateSet::Ids(vec![10])
        );
        assert_eq!(
            reopened.candidates(&TrigramPlan::Or(vec![
                TrigramPlan::And(trigrams_for("café")),
                TrigramPlan::And(trigrams_for("live_only")),
            ])),
            CandidateSet::Ids(vec![1, 20])
        );

        // Also flush batch 3 with empty text doc (< 3 bytes => 0 trigrams)
        reopened.index_text(DocId(99), "hi");
        assert!(reopened.flush(&seg_dir).unwrap());
        assert_eq!(reopened.segment_count(), 3);
        let reopened2 = ContentIndex::open(&seg_dir).unwrap();
        assert_eq!(reopened2.segment_count(), 3);
        assert!(reopened2.active_docs().contains(&DocId(99)));
        assert_eq!(reopened2.len(), 7);
    }

    #[test]
    fn tombstones_suppress_flushed_segments_after_edit_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let seg_dir = dir.path().join("content");

        let mut idx = ContentIndex::new();
        idx.index_text(DocId(1), "secret needle old_version");
        idx.index_text(DocId(2), "keep needle forever");
        idx.index_text(DocId(3), "remove me needle");
        assert!(idx.flush(&seg_dir).unwrap());

        // Edit doc 1 -> tombstone 1, index new DocId(4)
        idx.remove_doc(DocId(1));
        idx.index_text(DocId(4), "secret needle new_version");
        // Delete doc 3
        idx.remove_docs(&[DocId(3)]);

        assert!(idx.is_tombstoned(DocId(1)));
        assert!(!idx.is_tombstoned(DocId(2)));
        assert!(idx.is_tombstoned(DocId(3)));
        assert_eq!(idx.len(), 2);
        assert_eq!(idx.active_docs(), vec![DocId(2), DocId(4)]);

        assert_eq!(
            idx.candidates(&TrigramPlan::And(trigrams_for("needle"))),
            CandidateSet::Ids(vec![2, 4])
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::And(trigrams_for("old_version"))),
            CandidateSet::Ids(vec![])
        );
        assert_eq!(
            idx.candidates(&TrigramPlan::Or(vec![
                TrigramPlan::And(trigrams_for("old_version")),
                TrigramPlan::And(trigrams_for("new_version")),
            ])),
            CandidateSet::Ids(vec![4])
        );

        // Flush tombstones + new segment and reopen.
        assert!(idx.flush(&seg_dir).unwrap());
        let mut reopened = ContentIndex::open(&seg_dir).unwrap();
        assert!(reopened.is_tombstoned(DocId(1)));
        assert!(reopened.is_tombstoned(DocId(3)));
        assert_eq!(reopened.active_docs(), vec![DocId(2), DocId(4)]);
        assert_eq!(
            reopened.candidates(&TrigramPlan::And(trigrams_for("needle"))),
            CandidateSet::Ids(vec![2, 4])
        );
        assert_eq!(
            reopened.candidates(&TrigramPlan::And(trigrams_for("old_version"))),
            CandidateSet::Ids(vec![])
        );

        // Deleting remaining doc and flushing with empty live buffer persists tombstones.
        reopened.remove_doc(DocId(2));
        assert!(!reopened.flush(&seg_dir).unwrap());
        let reopened2 = ContentIndex::open(&seg_dir).unwrap();
        assert_eq!(reopened2.active_docs(), vec![DocId(4)]);
    }

    #[test]
    fn corrupt_or_truncated_segment_and_manifest_return_index_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let seg_dir = dir.path().join("content");

        let mut idx = ContentIndex::new();
        idx.index_text(DocId(1), "alpha beta gamma");
        idx.index_text(DocId(2), "beta gamma delta");
        idx.flush(&seg_dir).unwrap();
        drop(idx);

        // Corrupt postings.bin
        let postings_path = seg_dir.join("seg_0/postings.bin");
        let orig_postings = std::fs::read(&postings_path).unwrap();
        let mut bad_postings = orig_postings.clone();
        bad_postings[0] ^= 0xFF;
        std::fs::write(&postings_path, &bad_postings).unwrap();
        assert!(matches!(
            ContentIndex::open(&seg_dir),
            Err(LodeError::IndexCorrupt(_))
        ));
        std::fs::write(&postings_path, &orig_postings).unwrap();

        // Truncate lookup.bin
        let lookup_path = seg_dir.join("seg_0/lookup.bin");
        let orig_lookup = std::fs::read(&lookup_path).unwrap();
        std::fs::write(&lookup_path, &orig_lookup[..orig_lookup.len() - 4]).unwrap();
        assert!(matches!(
            ContentIndex::open(&seg_dir),
            Err(LodeError::IndexCorrupt(_))
        ));
        std::fs::write(&lookup_path, &orig_lookup).unwrap();

        // Corrupt docs.bin
        let docs_path = seg_dir.join("seg_0/docs.bin");
        let orig_docs = std::fs::read(&docs_path).unwrap();
        std::fs::write(&docs_path, &orig_docs[..2]).unwrap();
        assert!(matches!(
            ContentIndex::open(&seg_dir),
            Err(LodeError::IndexCorrupt(_))
        ));
        std::fs::write(&docs_path, &orig_docs).unwrap();

        // Corrupt versioned tombstones file referenced by manifest.json
        let tomb_name = {
            let m: Manifest =
                serde_json::from_slice(&std::fs::read(seg_dir.join("manifest.json")).unwrap())
                    .unwrap();
            format!("tombstones_{}.roar", m.tombstones_gen.unwrap())
        };
        let tomb_path = seg_dir.join(tomb_name);
        let orig_tomb = std::fs::read(&tomb_path).unwrap();
        std::fs::write(&tomb_path, b"corrupt").unwrap();
        assert!(matches!(
            ContentIndex::open(&seg_dir),
            Err(LodeError::IndexCorrupt(_))
        ));
        std::fs::write(&tomb_path, &orig_tomb).unwrap();

        // Corrupt manifest.json
        let manifest_path = seg_dir.join("manifest.json");
        let orig_manifest = std::fs::read(&manifest_path).unwrap();
        std::fs::write(&manifest_path, b"{not json").unwrap();
        assert!(matches!(
            ContentIndex::open(&seg_dir),
            Err(LodeError::IndexCorrupt(_))
        ));

        // Bad manifest version
        std::fs::write(
            &manifest_path,
            br#"{"version":999,"next_gen":1,"tombstones_blake3":null,"segments":[]}"#,
        )
        .unwrap();
        assert!(matches!(
            ContentIndex::open(&seg_dir),
            Err(LodeError::IndexCorrupt(_))
        ));
        std::fs::write(&manifest_path, &orig_manifest).unwrap();

        // Valid again once restored.
        assert!(ContentIndex::open(&seg_dir).is_ok());
    }

    #[test]
    fn crash_simulation_orphan_segment_ignored_and_cleaned_up() {
        let dir = tempfile::tempdir().unwrap();
        let seg_dir = dir.path().join("content");

        let mut idx = ContentIndex::new();
        idx.index_text(DocId(1), "survives crash cleanly");
        idx.flush(&seg_dir).unwrap();
        drop(idx);

        // Simulate crash leaving behind an unreferenced half-written seg_99/
        let orphan = seg_dir.join("seg_99");
        std::fs::create_dir_all(&orphan).unwrap();
        std::fs::write(orphan.join("lookup.bin"), b"partial garbage").unwrap();
        assert!(orphan.exists());

        // Reopen succeeds and ignores orphan completely.
        let mut reopened = ContentIndex::open(&seg_dir).unwrap();
        assert_eq!(reopened.segment_count(), 1);
        assert_eq!(
            reopened.candidates(&TrigramPlan::And(trigrams_for("survives"))),
            CandidateSet::Ids(vec![1])
        );
        assert!(orphan.exists());

        // Next flush removes unreferenced orphan directory.
        reopened.index_text(DocId(2), "after recovery");
        assert!(reopened.flush(&seg_dir).unwrap());
        assert!(!orphan.exists());
        assert_eq!(reopened.segment_count(), 2);
    }

    #[test]
    fn empty_trigram_segment_handles_zero_byte_postings() {
        let dir = tempfile::tempdir().unwrap();
        let seg_dir = dir.path().join("content");

        let mut idx = ContentIndex::new();
        idx.index_text(DocId(1), "ab");
        idx.index_text(DocId(2), "");
        assert!(idx.flush(&seg_dir).unwrap());
        assert_eq!(
            std::fs::metadata(seg_dir.join("seg_0/postings.bin"))
                .unwrap()
                .len(),
            0
        );

        let reopened = ContentIndex::open(&seg_dir).unwrap();
        assert_eq!(reopened.segment_count(), 1);
        assert_eq!(reopened.active_docs(), vec![DocId(1), DocId(2)]);
        assert_eq!(reopened.unique_trigrams(), 0);
    }

    #[test]
    fn external_segment_builder_forced_spills_exact_parity() {
        let dir = tempfile::tempdir().unwrap();
        let ext_dir = dir.path().join("external");
        let ref_dir = dir.path().join("reference");
        let work_dir = dir.path().join("work");

        // 0-doc builder returns Ok(None) and cleans up spill dir.
        let empty_builder = ExternalSegmentBuilder::new(&work_dir, 32 * 1024).unwrap();
        assert_eq!(empty_builder.finish(&ext_dir, 0).unwrap(), None);
        assert!(
            std::fs::read_dir(&work_dir).unwrap().next().is_none(),
            "spill directory must be cleaned up on drop"
        );

        let mut ext_idx = ContentIndex::new();
        let mut ref_idx = ContentIndex::new();
        let mut builder = ExternalSegmentBuilder::new(&work_dir, 32 * 1024).unwrap();

        let words = [
            "alpha",
            "beta",
            "gamma",
            "delta",
            "epsilon",
            "invoice",
            "quarterly",
            "summary",
            "kernel",
            "driver",
            "café",
            "résumé",
            "🚀launch",
            "storage",
            "compact",
            "trigram",
        ];
        for i in 0..300u32 {
            // Mix non-monotonic order + duplicate doc_id updates + short docs (< 3 bytes).
            let doc_id = DocId((i * 37) % 300);
            let text = if i % 50 == 0 {
                "hi".to_string()
            } else {
                let mut parts = Vec::with_capacity(24);
                for j in 0..24u32 {
                    let w =
                        words[((i.wrapping_mul(13) + j.wrapping_mul(7)) as usize) % words.len()];
                    parts.push(format!("{w}_{}_{j}", i % 97));
                }
                parts.join(" ")
            };
            builder.add_doc(doc_id, &text).unwrap();
            ref_idx.index_text(doc_id, &text);
        }
        assert!(
            builder.spill_count() >= 2,
            "expected multiple spills with 32 KiB budget, got {}",
            builder.spill_count()
        );

        let seg_gen = ext_idx.next_generation();
        let meta = builder
            .finish(&ext_dir, seg_gen)
            .unwrap()
            .expect("non-empty segment meta");
        assert!(
            std::fs::read_dir(&work_dir).unwrap().next().is_none(),
            "spill directory must be cleaned up after finish"
        );

        ext_idx.ingest_segment(&ext_dir, &meta).unwrap();
        // Duplicate generation must be rejected.
        assert!(matches!(
            ext_idx.ingest_segment(&ext_dir, &meta),
            Err(LodeError::IndexCorrupt(_))
        ));
        assert!(!ext_idx.flush(&ext_dir).unwrap());
        assert!(ref_idx.flush(&ref_dir).unwrap());

        let reopened_ext = ContentIndex::open(&ext_dir).unwrap();
        let reopened_ref = ContentIndex::open(&ref_dir).unwrap();

        assert_eq!(reopened_ext.active_docs(), reopened_ref.active_docs());
        assert_eq!(
            reopened_ext.unique_trigrams(),
            reopened_ref.unique_trigrams()
        );

        for q in [
            "alpha",
            "invoice",
            "café",
            "résumé",
            "🚀launch",
            "compact",
            "missing_zz",
        ] {
            let plan = TrigramPlan::And(trigrams_for(q));
            assert_eq!(
                reopened_ext.candidates(&plan),
                reopened_ref.candidates(&plan),
                "candidate mismatch for query={q}"
            );
        }
        let or_plan = TrigramPlan::Or(vec![
            TrigramPlan::And(trigrams_for("kernel")),
            TrigramPlan::And(trigrams_for("café")),
        ]);
        assert_eq!(
            reopened_ext.candidates(&or_plan),
            reopened_ref.candidates(&or_plan)
        );
    }

    #[test]
    fn compaction_merges_segments_removes_tombstones_and_cleans_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let seg_dir = dir.path().join("content");

        let mut idx = ContentIndex::new();
        assert!(!idx.should_compact());
        assert!(!idx.compact(&seg_dir).unwrap());

        let mut docs: std::collections::BTreeMap<u32, String> = std::collections::BTreeMap::new();
        for seg_i in 0..5u32 {
            for j in 0..10u32 {
                let id = seg_i * 10 + j;
                let text = format!("needle shared seg{seg_i} doc{id} café");
                idx.index_text(DocId(id), &text);
                docs.insert(id, text);
            }
            assert!(idx.flush(&seg_dir).unwrap());
        }
        assert_eq!(idx.segment_count(), 5);
        assert!(idx.should_compact());

        // Edits and deletions across multiple segments.
        for del_id in [0u32, 5, 11, 22, 33, 44] {
            idx.remove_doc(DocId(del_id));
            docs.remove(&del_id);
        }
        // Replace doc 10 with doc 100.
        idx.remove_doc(DocId(10));
        docs.remove(&10);
        idx.index_text(DocId(100), "needle replacement_token live_batch");
        docs.insert(100, "needle replacement_token live_batch".into());

        // Also keep a live unflushed doc (101) to ensure compaction merges live + disk.
        idx.index_text(DocId(101), "needle live_only_doc");
        docs.insert(101, "needle live_only_doc".into());

        assert!(idx.compact(&seg_dir).unwrap());
        assert_eq!(idx.segment_count(), 1);
        assert!(!idx.should_compact());
        assert!(idx.indexed_docs().is_empty());
        assert!(!idx.is_tombstoned(DocId(0))); // tombstones physically removed and reset!

        // Single clean segment -> compact() is a no-op.
        assert!(!idx.compact(&seg_dir).unwrap());

        // Old seg_* dirs are cleaned up; only one seg_* dir remains.
        let seg_dirs: Vec<String> = std::fs::read_dir(&seg_dir)
            .unwrap()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                if name.starts_with("seg_") {
                    Some(name)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(seg_dirs.len(), 1, "expected 1 seg dir, got {seg_dirs:?}");

        // Reopen and verify full search parity.
        let mut reopened = ContentIndex::open(&seg_dir).unwrap();
        assert_eq!(reopened.segment_count(), 1);
        let expected_docs: Vec<DocId> = docs.keys().copied().map(DocId).collect();
        assert_eq!(reopened.active_docs(), expected_docs);

        for q in [
            "needle",
            "seg0",
            "seg4",
            "café",
            "replacement_token",
            "live_only_doc",
            "doc11",
            "doc33",
        ] {
            let plan = TrigramPlan::And(trigrams_for(q));
            let expected: Vec<u32> = docs
                .iter()
                .filter(|(_, text)| text.to_lowercase().contains(q))
                .map(|(&id, _)| id)
                .collect();
            assert_eq!(
                reopened.candidates(&plan),
                CandidateSet::Ids(expected),
                "post-compact mismatch for {q}"
            );
        }

        // Delete all remaining docs -> compact produces 0 segments cleanly.
        let all: Vec<DocId> = reopened.active_docs();
        reopened.remove_docs(&all);
        assert!(reopened.should_compact());
        assert!(reopened.compact(&seg_dir).unwrap());
        assert_eq!(reopened.segment_count(), 0);
        assert!(reopened.active_docs().is_empty());

        let reopened_empty = ContentIndex::open(&seg_dir).unwrap();
        assert_eq!(reopened_empty.segment_count(), 0);
        assert!(reopened_empty.active_docs().is_empty());
    }

    #[test]
    fn verify_term_groups_or_and_excluded_case_sensitive() {
        let text = "alpha alpha alpha\nomega beta\nSECRET_TAG keep\n";

        // OR groups: group 0 (alpha AND missing) fails, group 1 (omega AND beta) wins.
        // Reserves one snippet per distinct term in the winning group!
        let m = ContentMatcher {
            terms: vec![],
            term_groups: vec![
                vec![
                    ContentTerm::Literal {
                        text: "alpha".into(),
                        case_sensitive: false,
                        whole_word: true,
                    },
                    ContentTerm::Literal {
                        text: "missing".into(),
                        case_sensitive: false,
                        whole_word: true,
                    },
                ],
                vec![
                    ContentTerm::Literal {
                        text: "omega".into(),
                        case_sensitive: false,
                        whole_word: true,
                    },
                    ContentTerm::Literal {
                        text: "beta".into(),
                        case_sensitive: false,
                        whole_word: true,
                    },
                ],
            ],
            excluded_terms: vec![],
            excluded_case_sensitive: false,
        }
        .compile()
        .unwrap();

        let hits = m.verify_text(text, 2);
        assert_eq!(hits.len(), 2);
        let matched: Vec<&str> = hits
            .iter()
            .map(|h| &h.snippet[h.match_start..h.match_end])
            .collect();
        assert_eq!(matched, vec!["omega", "beta"]);

        // excluded_case_sensitive = false excludes "SECRET_TAG" when searching -secret_tag.
        let excl_ci = ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: "keep".into(),
                case_sensitive: false,
                whole_word: true,
            }],
            excluded_terms: vec!["secret_tag".into()],
            excluded_case_sensitive: false,
            ..Default::default()
        }
        .compile()
        .unwrap();
        assert!(excl_ci.verify_text(text, 5).is_empty());

        // excluded_case_sensitive = true allows "SECRET_TAG" when excluding lowercase "secret_tag".
        let excl_cs_miss = ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: "keep".into(),
                case_sensitive: false,
                whole_word: true,
            }],
            excluded_terms: vec!["secret_tag".into()],
            excluded_case_sensitive: true,
            ..Default::default()
        }
        .compile()
        .unwrap();
        assert_eq!(excl_cs_miss.verify_text(text, 5).len(), 1);

        // excluded_case_sensitive = true rejects exact case "SECRET_TAG".
        let excl_cs_hit = ContentMatcher {
            terms: vec![ContentTerm::Literal {
                text: "keep".into(),
                case_sensitive: false,
                whole_word: true,
            }],
            excluded_terms: vec!["SECRET_TAG".into()],
            excluded_case_sensitive: true,
            ..Default::default()
        }
        .compile()
        .unwrap();
        assert!(excl_cs_hit.verify_text(text, 5).is_empty());
    }
}
