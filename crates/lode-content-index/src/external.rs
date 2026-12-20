//! Bounded-batch external merge sort for building immutable trigram segments.
//!
//! The bounded-batch spill-and-k-way-merge segment builder concept is adapted
//! from `microsoft/tgrep` (MIT License, copyright Microsoft Corporation /
//! Shengyu Fu).

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lode_core::fs_util::{atomic_write_file, ensure_private_dir};
use lode_core::varint::write_varint;
use lode_core::{DocId, LodeError, Result};

use crate::segment::{
    DOCS_HEADER_LEN, LOOKUP_ENTRY_LEN, LOOKUP_HEADER_LEN, LOOKUP_MAGIC, LOOKUP_VERSION,
    SegmentMeta, segment_dir,
};
use crate::{BuildTrigramHasher, extract_unique_trigrams_into};

/// Default in-memory buffer budget before spilling a sorted run to disk (64 MiB).
pub const DEFAULT_MEMORY_BUDGET_BYTES: usize = 64 * 1024 * 1024;

const MIN_MEMORY_BUDGET_BYTES: usize = 1024;
const SPILL_RECORD_BYTES: usize = 8; // (u32 tri LE, u32 doc_id LE)
const IO_BUF_BYTES: usize = 64 * 1024;

static NEXT_SPILL_DIR_ID: AtomicU64 = AtomicU64::new(0);

/// RAII temporary directory scoped under `work_dir` that always removes its
/// contents on drop or error.
///
/// Implemented with `std::fs` because `tempfile` is currently only in
/// `[dev-dependencies]` of `lode-content-index/Cargo.toml`.
struct SpillDir {
    path: PathBuf,
}

impl SpillDir {
    fn create_in(work_dir: &Path) -> Result<Self> {
        ensure_private_dir(work_dir)?;
        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());

        for _ in 0..64 {
            let seq = NEXT_SPILL_DIR_ID.fetch_add(1, Ordering::Relaxed);
            let candidate = work_dir.join(format!(".lode-ext-{pid}-{nanos}-{seq}"));
            #[cfg(unix)]
            let res = {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&candidate)
            };
            #[cfg(not(unix))]
            let res = fs::create_dir(&candidate);

            match res {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e.into()),
            }
        }

        Err(LodeError::Other(format!(
            "failed to create unique spill directory in {}",
            work_dir.display()
        )))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SpillDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Streaming writer producing an immutable `seg_<gen>/{lookup.bin, postings.bin, docs.bin}`
/// trio with exact BLAKE3 hashes and bounded memory usage.
pub(crate) struct SegmentStreamWriter {
    generation: u64,
    seg_dir: PathBuf,
    lookup_tmp: PathBuf,
    postings_tmp: PathBuf,
    lookup_writer: Option<BufWriter<File>>,
    postings_writer: Option<BufWriter<File>>,
    postings_hasher: blake3::Hasher,
    postings_offset: u64,
    cur_tri: Option<u32>,
    cur_start_off: u64,
    cur_last_doc: u32,
    cur_doc_count: u32,
    trigram_count: u32,
    doc_count: u32,
    docs_blake3: String,
    varint_buf: Vec<u8>,
    committed: bool,
}

impl SegmentStreamWriter {
    /// Start writing `seg_<generation>` for the given strictly sorted, unique raw `DocId`s.
    pub(crate) fn new(
        base_dir: &Path,
        generation: u64,
        sorted_unique_docs: &[u32],
    ) -> Result<Self> {
        let doc_count = u32::try_from(sorted_unique_docs.len())
            .map_err(|_| LodeError::Other("segment doc count exceeds u32::MAX".into()))?;

        ensure_private_dir(base_dir)?;
        let seg_dir = segment_dir(base_dir, generation);
        fs::create_dir(&seg_dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = fs::set_permissions(&seg_dir, fs::Permissions::from_mode(0o700)) {
                let _ = fs::remove_dir_all(&seg_dir);
                return Err(LodeError::Io(e));
            }
        }

        // Helper ensures we remove the freshly created directory if any setup step fails.
        let result = (|| -> Result<Self> {
            // Write docs.bin atomically while hashing.
            let mut docs_hasher = blake3::Hasher::new();
            let docs_path = seg_dir.join("docs.bin");
            atomic_write_file(&docs_path, |file| {
                let mut w = BufWriter::with_capacity(IO_BUF_BYTES, file);
                let hdr = doc_count.to_le_bytes();
                w.write_all(&hdr)?;
                docs_hasher.update(&hdr);
                for &id in sorted_unique_docs {
                    let bytes = id.to_le_bytes();
                    w.write_all(&bytes)?;
                    docs_hasher.update(&bytes);
                }
                w.flush()?;
                Ok(())
            })?;
            let docs_blake3 = docs_hasher.finalize().to_hex().to_string();
            debug_assert_eq!(
                DOCS_HEADER_LEN + sorted_unique_docs.len() * 4,
                DOCS_HEADER_LEN + (doc_count as usize) * 4
            );

            let lookup_tmp = seg_dir.join(".lookup.bin.tmp");
            let postings_tmp = seg_dir.join(".postings.bin.tmp");

            let lookup_file = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&lookup_tmp)?;
            let postings_file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .open(&postings_tmp)?;

            let mut lookup_writer = BufWriter::with_capacity(IO_BUF_BYTES, lookup_file);
            lookup_writer.write_all(LOOKUP_MAGIC)?;
            lookup_writer.write_all(&LOOKUP_VERSION.to_le_bytes())?;
            lookup_writer.write_all(&0u32.to_le_bytes())?; // patched on finish()

            Ok(Self {
                generation,
                seg_dir: seg_dir.clone(),
                lookup_tmp,
                postings_tmp,
                lookup_writer: Some(lookup_writer),
                postings_writer: Some(BufWriter::with_capacity(IO_BUF_BYTES, postings_file)),
                postings_hasher: blake3::Hasher::new(),
                postings_offset: 0,
                cur_tri: None,
                cur_start_off: 0,
                cur_last_doc: 0,
                cur_doc_count: 0,
                trigram_count: 0,
                doc_count,
                docs_blake3,
                varint_buf: Vec::with_capacity(8),
                committed: false,
            })
        })();
        if result.is_err() {
            let _ = fs::remove_dir_all(&seg_dir);
        }
        result
    }

    /// Push a `(tri, doc_id)` posting.
    ///
    /// Calls must arrive in non-decreasing `(tri, doc_id)` order. Duplicate
    /// `(tri, doc_id)` pairs are ignored automatically.
    pub(crate) fn push_posting(&mut self, tri: u32, doc_id: u32) -> Result<()> {
        match self.cur_tri {
            Some(cur) if cur == tri => {
                if doc_id == self.cur_last_doc {
                    return Ok(());
                }
                if doc_id < self.cur_last_doc {
                    return Err(LodeError::IndexCorrupt(format!(
                        "out-of-order doc_id {doc_id} < {} for trigram {tri:#x}",
                        self.cur_last_doc
                    )));
                }
                let delta = doc_id - self.cur_last_doc;
                self.write_delta(delta)?;
                self.cur_last_doc = doc_id;
                self.cur_doc_count = self
                    .cur_doc_count
                    .checked_add(1)
                    .ok_or_else(|| LodeError::Other("posting doc count exceeds u32::MAX".into()))?;
            }
            Some(cur) => {
                if tri < cur {
                    return Err(LodeError::IndexCorrupt(format!(
                        "out-of-order trigram {tri:#x} < {cur:#x}"
                    )));
                }
                self.flush_current_trigram()?;
                self.start_trigram(tri, doc_id)?;
            }
            None => {
                self.start_trigram(tri, doc_id)?;
            }
        }
        Ok(())
    }

    fn start_trigram(&mut self, tri: u32, first_doc: u32) -> Result<()> {
        self.cur_tri = Some(tri);
        self.cur_start_off = self.postings_offset;
        self.cur_last_doc = first_doc;
        self.cur_doc_count = 1;
        self.write_delta(first_doc)
    }

    fn write_delta(&mut self, delta: u32) -> Result<()> {
        self.varint_buf.clear();
        write_varint(&mut self.varint_buf, delta);
        let pw = self
            .postings_writer
            .as_mut()
            .ok_or_else(|| LodeError::Other("postings writer already closed".into()))?;
        pw.write_all(&self.varint_buf)?;
        self.postings_hasher.update(&self.varint_buf);
        self.postings_offset = self
            .postings_offset
            .checked_add(self.varint_buf.len() as u64)
            .ok_or_else(|| LodeError::Other("postings offset overflow".into()))?;
        Ok(())
    }

    fn flush_current_trigram(&mut self) -> Result<()> {
        let Some(tri) = self.cur_tri.take() else {
            return Ok(());
        };
        let byte_len = u32::try_from(self.postings_offset - self.cur_start_off)
            .map_err(|_| LodeError::Other("posting list exceeds u32::MAX bytes".into()))?;
        let mut entry = [0u8; LOOKUP_ENTRY_LEN];
        entry[0..4].copy_from_slice(&tri.to_le_bytes());
        entry[4..12].copy_from_slice(&self.cur_start_off.to_le_bytes());
        entry[12..16].copy_from_slice(&byte_len.to_le_bytes());
        entry[16..20].copy_from_slice(&self.cur_doc_count.to_le_bytes());

        let lw = self
            .lookup_writer
            .as_mut()
            .ok_or_else(|| LodeError::Other("lookup writer already closed".into()))?;
        lw.write_all(&entry)?;
        self.trigram_count = self
            .trigram_count
            .checked_add(1)
            .ok_or_else(|| LodeError::Other("segment trigram count exceeds u32::MAX".into()))?;
        Ok(())
    }

    /// Finalize header count, sync all files, compute final BLAKE3 digests, and
    /// commit `lookup.bin` and `postings.bin` into `seg_<gen>/`.
    pub(crate) fn finish(mut self) -> Result<SegmentMeta> {
        self.flush_current_trigram()?;

        let mut pw = self
            .postings_writer
            .take()
            .ok_or_else(|| LodeError::Other("postings writer already closed".into()))?;
        pw.flush()?;
        let postings_file = pw.into_inner().map_err(|e| LodeError::Io(e.into_error()))?;
        postings_file.sync_all()?;
        drop(postings_file);
        let postings_blake3 = self.postings_hasher.finalize().to_hex().to_string();

        let mut lw = self
            .lookup_writer
            .take()
            .ok_or_else(|| LodeError::Other("lookup writer already closed".into()))?;
        lw.flush()?;
        let mut lookup_file = lw.into_inner().map_err(|e| LodeError::Io(e.into_error()))?;
        lookup_file.seek(SeekFrom::Start(8))?;
        lookup_file.write_all(&self.trigram_count.to_le_bytes())?;
        lookup_file.flush()?;
        lookup_file.sync_all()?;

        lookup_file.seek(SeekFrom::Start(0))?;
        let mut lookup_hasher = blake3::Hasher::new();
        let mut chunk = vec![0u8; IO_BUF_BYTES];
        loop {
            let n = lookup_file.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            lookup_hasher.update(&chunk[..n]);
        }
        let lookup_blake3 = lookup_hasher.finalize().to_hex().to_string();
        drop(lookup_file);

        let expected_lookup_len =
            LOOKUP_HEADER_LEN as u64 + (self.trigram_count as u64) * (LOOKUP_ENTRY_LEN as u64);
        debug_assert_eq!(
            fs::metadata(&self.lookup_tmp).map(|m| m.len()).ok(),
            Some(expected_lookup_len)
        );

        fs::rename(&self.lookup_tmp, self.seg_dir.join("lookup.bin"))?;
        fs::rename(&self.postings_tmp, self.seg_dir.join("postings.bin"))?;
        #[cfg(unix)]
        if let Ok(dir) = File::open(&self.seg_dir) {
            let _ = dir.sync_all();
        }

        self.committed = true;
        Ok(SegmentMeta {
            generation: self.generation,
            lookup_blake3,
            postings_blake3,
            docs_blake3: self.docs_blake3.clone(),
            doc_count: self.doc_count,
            trigram_count: self.trigram_count,
        })
    }
}

impl Drop for SegmentStreamWriter {
    fn drop(&mut self) {
        if !self.committed {
            self.lookup_writer.take();
            self.postings_writer.take();
            let _ = fs::remove_file(&self.lookup_tmp);
            let _ = fs::remove_file(&self.postings_tmp);
            let _ = fs::remove_dir_all(&self.seg_dir);
        }
    }
}

fn read_spill_pair(reader: &mut BufReader<File>) -> Result<Option<(u32, u32)>> {
    let mut bytes = [0u8; SPILL_RECORD_BYTES];
    match reader.read_exact(&mut bytes) {
        Ok(()) => {
            let tri = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let doc = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            Ok(Some((tri, doc)))
        }
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Bounded-memory segment builder that spills sorted `(trigram, doc_id)` runs
/// to a temporary directory and k-way merges them directly into an immutable
/// `DiskSegment`.
pub struct ExternalSegmentBuilder {
    spill_dir: SpillDir,
    memory_budget_bytes: usize,
    buf: Vec<(u32, u32)>,
    docs: Vec<u32>,
    spills: Vec<PathBuf>,
    next_spill_id: usize,
    scratch_tris: HashSet<u32, BuildTrigramHasher>,
}

impl ExternalSegmentBuilder {
    /// Create a new builder that places temporary spill runs inside `work_dir`
    /// and spills whenever its buffered postings reach `memory_budget_bytes`
    /// (clamped to at least 1024 bytes).
    pub fn new(work_dir: &Path, memory_budget_bytes: usize) -> Result<Self> {
        let spill_dir = SpillDir::create_in(work_dir)?;
        Ok(Self {
            spill_dir,
            memory_budget_bytes: memory_budget_bytes.max(MIN_MEMORY_BUDGET_BYTES),
            buf: Vec::new(),
            docs: Vec::new(),
            spills: Vec::new(),
            next_spill_id: 0,
            scratch_tris: HashSet::default(),
        })
    }

    /// Number of spill runs written to disk so far.
    #[inline]
    pub fn spill_count(&self) -> usize {
        self.spills.len()
    }

    /// Extract unique trigrams from `text` using the exact same logic as
    /// [`crate::ContentIndex::index_text`] and append them for `doc_id`.
    pub fn add_doc(&mut self, doc_id: DocId, text: &str) -> Result<()> {
        let raw_id = doc_id.0;
        self.docs.push(raw_id);
        self.scratch_tris.clear();
        extract_unique_trigrams_into(text, &mut self.scratch_tris);

        self.buf.reserve(self.scratch_tris.len());
        for &tri in &self.scratch_tris {
            self.buf.push((tri, raw_id));
        }

        let estimated = self.buf.len().saturating_mul(SPILL_RECORD_BYTES);
        if estimated >= self.memory_budget_bytes && !self.buf.is_empty() {
            self.spill_buf()?;
        }
        Ok(())
    }

    fn spill_buf(&mut self) -> Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        self.buf.sort_unstable();
        self.buf.dedup();

        let spill_path = self
            .spill_dir
            .path()
            .join(format!("spill_{}.bin", self.next_spill_id));
        self.next_spill_id += 1;

        let file = File::create(&spill_path)?;
        let mut writer = BufWriter::with_capacity(IO_BUF_BYTES, file);
        for &(tri, doc_id) in &self.buf {
            let mut rec = [0u8; SPILL_RECORD_BYTES];
            rec[0..4].copy_from_slice(&tri.to_le_bytes());
            rec[4..8].copy_from_slice(&doc_id.to_le_bytes());
            writer.write_all(&rec)?;
        }
        writer.flush()?;
        self.spills.push(spill_path);
        self.buf.clear();
        Ok(())
    }

    /// K-way merge all spill runs plus the residual in-memory buffer directly
    /// into `content_dir/seg_<generation>`.
    ///
    /// Returns `Ok(None)` if zero documents were added. All temporary spill
    /// files are deleted when this method returns (whether `Ok` or `Err`).
    pub fn finish(mut self, content_dir: &Path, generation: u64) -> Result<Option<SegmentMeta>> {
        if self.docs.is_empty() {
            return Ok(None);
        }

        self.docs.sort_unstable();
        self.docs.dedup();

        self.buf.sort_unstable();
        self.buf.dedup();

        let mut readers: Vec<BufReader<File>> = Vec::with_capacity(self.spills.len());
        for path in &self.spills {
            let file = File::open(path)?;
            readers.push(BufReader::with_capacity(IO_BUF_BYTES, file));
        }

        let buf_src_idx = readers.len();
        let mut buf_iter = self.buf.iter().copied();
        let mut heap: BinaryHeap<Reverse<(u32, u32, usize)>> =
            BinaryHeap::with_capacity(readers.len() + 1);

        for (idx, reader) in readers.iter_mut().enumerate() {
            if let Some((tri, doc)) = read_spill_pair(reader)? {
                heap.push(Reverse((tri, doc, idx)));
            }
        }
        if let Some((tri, doc)) = buf_iter.next() {
            heap.push(Reverse((tri, doc, buf_src_idx)));
        }

        let mut writer = SegmentStreamWriter::new(content_dir, generation, &self.docs)?;
        while let Some(Reverse((tri, doc, src))) = heap.pop() {
            writer.push_posting(tri, doc)?;
            if src == buf_src_idx {
                if let Some((next_tri, next_doc)) = buf_iter.next() {
                    heap.push(Reverse((next_tri, next_doc, src)));
                }
            } else if let Some((next_tri, next_doc)) = read_spill_pair(&mut readers[src])? {
                heap.push(Reverse((next_tri, next_doc, src)));
            }
        }

        let meta = writer.finish()?;
        Ok(Some(meta))
    }
}
