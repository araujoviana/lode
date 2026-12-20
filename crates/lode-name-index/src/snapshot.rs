//! Binary mmap'd snapshot persistence for [`NameIndex`].
//!
//! File layout:
//! `[magic b"LDNM" (4B)][version u32 LE = 1][payload_len u64 LE][payload][blake3 (32B)]`
//!
//! The trailing 32-byte BLAKE3 hash covers the entire preceding buffer
//! (`magic`, `version`, `payload_len`, and `payload`).

use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};

use lode_core::fs_util::atomic_write_file;
use lode_core::{Checkpoint, DocId, LodeError, Result, SourceId, SourceKind};
use memmap2::Mmap;
use roaring::RoaringBitmap;

use crate::{NO_EXT, NO_PARENT, NameIndex};

pub const SNAPSHOT_MAGIC: &[u8; 4] = b"LDNM";
pub const SNAPSHOT_VERSION: u32 = 1;
const HEADER_LEN: usize = 4 + 4 + 8; // magic + version + payload_len
const HASH_LEN: usize = 32;

fn source_kind_to_u8(kind: SourceKind) -> u8 {
    match kind {
        SourceKind::Ntfs => 0,
        SourceKind::Folder => 1,
        SourceKind::Wsl => 2,
        SourceKind::Network => 3,
    }
}

fn source_kind_from_u8(tag: u8) -> Result<SourceKind> {
    match tag {
        0 => Ok(SourceKind::Ntfs),
        1 => Ok(SourceKind::Folder),
        2 => Ok(SourceKind::Wsl),
        3 => Ok(SourceKind::Network),
        other => Err(LodeError::IndexCorrupt(format!(
            "invalid SourceKind tag {other} in snapshot"
        ))),
    }
}

fn path_to_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().into_owned().into_bytes()
}

fn bytes_to_path(bytes: &[u8]) -> Result<PathBuf> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| LodeError::IndexCorrupt("non-UTF-8 path in snapshot".into()))?;
    Ok(PathBuf::from(s))
}

fn write_u16_slice(out: &mut Vec<u8>, vals: &[u16]) {
    out.reserve(vals.len() * 2);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn write_u32_slice(out: &mut Vec<u8>, vals: &[u32]) {
    out.reserve(vals.len() * 4);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn write_u64_slice(out: &mut Vec<u8>, vals: &[u64]) {
    out.reserve(vals.len() * 8);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn write_i64_slice(out: &mut Vec<u8>, vals: &[i64]) {
    out.reserve(vals.len() * 8);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn write_len_bytes_u32(out: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| LodeError::Other("snapshot field exceeds u32::MAX bytes".into()))?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn write_len_bytes_u64(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|&e| e <= self.data.len())
            .ok_or_else(|| LodeError::IndexCorrupt("snapshot payload truncated".into()))?;
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u16(&mut self) -> Result<u16> {
        let b: [u8; 2] = self
            .read_bytes(2)?
            .try_into()
            .map_err(|_| LodeError::IndexCorrupt("snapshot payload truncated".into()))?;
        Ok(u16::from_le_bytes(b))
    }

    fn read_u32(&mut self) -> Result<u32> {
        let b: [u8; 4] = self
            .read_bytes(4)?
            .try_into()
            .map_err(|_| LodeError::IndexCorrupt("snapshot payload truncated".into()))?;
        Ok(u32::from_le_bytes(b))
    }

    fn read_u64(&mut self) -> Result<u64> {
        let b: [u8; 8] = self
            .read_bytes(8)?
            .try_into()
            .map_err(|_| LodeError::IndexCorrupt("snapshot payload truncated".into()))?;
        Ok(u64::from_le_bytes(b))
    }

    fn read_len_bytes_u32(&mut self) -> Result<&'a [u8]> {
        let len = self.read_u32()? as usize;
        self.read_bytes(len)
    }

    fn read_len_bytes_u64(&mut self) -> Result<&'a [u8]> {
        let raw_len = self.read_u64()?;
        let len = usize::try_from(raw_len)
            .map_err(|_| LodeError::IndexCorrupt("snapshot field length overflow".into()))?;
        self.read_bytes(len)
    }

    fn read_vec_u16(&mut self, count: usize) -> Result<Vec<u16>> {
        let bytes =
            self.read_bytes(count.checked_mul(2).ok_or_else(|| {
                LodeError::IndexCorrupt("snapshot array length overflow".into())
            })?)?;
        let mut out = Vec::with_capacity(count);
        for &chunk in bytes.as_chunks::<2>().0 {
            out.push(u16::from_le_bytes(chunk));
        }
        Ok(out)
    }

    fn read_vec_u32(&mut self, count: usize) -> Result<Vec<u32>> {
        let bytes =
            self.read_bytes(count.checked_mul(4).ok_or_else(|| {
                LodeError::IndexCorrupt("snapshot array length overflow".into())
            })?)?;
        let mut out = Vec::with_capacity(count);
        for &chunk in bytes.as_chunks::<4>().0 {
            out.push(u32::from_le_bytes(chunk));
        }
        Ok(out)
    }

    fn read_vec_u64(&mut self, count: usize) -> Result<Vec<u64>> {
        let bytes =
            self.read_bytes(count.checked_mul(8).ok_or_else(|| {
                LodeError::IndexCorrupt("snapshot array length overflow".into())
            })?)?;
        let mut out = Vec::with_capacity(count);
        for &chunk in bytes.as_chunks::<8>().0 {
            out.push(u64::from_le_bytes(chunk));
        }
        Ok(out)
    }

    fn read_vec_i64(&mut self, count: usize) -> Result<Vec<i64>> {
        let bytes =
            self.read_bytes(count.checked_mul(8).ok_or_else(|| {
                LodeError::IndexCorrupt("snapshot array length overflow".into())
            })?)?;
        let mut out = Vec::with_capacity(count);
        for &chunk in bytes.as_chunks::<8>().0 {
            out.push(i64::from_le_bytes(chunk));
        }
        Ok(out)
    }
}

fn encode_payload(idx: &NameIndex, checkpoints: &[Checkpoint]) -> Result<Vec<u8>> {
    let doc_count = u32::try_from(idx.parent_id.len())
        .map_err(|_| LodeError::Other("name index exceeds u32::MAX docs".into()))?;
    let mut out = Vec::new();

    out.extend_from_slice(&doc_count.to_le_bytes());
    write_len_bytes_u64(&mut out, &idx.names_lower);
    write_len_bytes_u64(&mut out, &idx.names_orig);
    write_u32_slice(&mut out, &idx.parent_id);
    write_u32_slice(&mut out, &idx.lower_offset);
    write_u32_slice(&mut out, &idx.lower_len);
    write_u32_slice(&mut out, &idx.orig_offset);
    write_u32_slice(&mut out, &idx.orig_len);
    write_u16_slice(&mut out, &idx.ext_id);

    let ext_count = u32::try_from(idx.exts.len())
        .map_err(|_| LodeError::Other("ext table exceeds u32::MAX entries".into()))?;
    out.extend_from_slice(&ext_count.to_le_bytes());
    for ext in &idx.exts {
        write_len_bytes_u32(&mut out, ext.as_bytes())?;
    }

    write_u64_slice(&mut out, &idx.size);
    write_i64_slice(&mut out, &idx.mtime_ms);
    write_u16_slice(&mut out, &idx.flags);
    write_u16_slice(&mut out, &idx.source_id);

    out.reserve(idx.source_kind.len());
    for &sk in &idx.source_kind {
        out.push(source_kind_to_u8(sk));
    }

    // Sort root_paths by DocId for deterministic snapshots.
    let mut roots: Vec<(u32, Vec<u8>)> = idx
        .root_paths
        .iter()
        .map(|(&id, p)| (id, path_to_bytes(p)))
        .collect();
    roots.sort_unstable_by_key(|(id, _)| *id);
    let root_count = u32::try_from(roots.len())
        .map_err(|_| LodeError::Other("root_paths exceeds u32::MAX entries".into()))?;
    out.extend_from_slice(&root_count.to_le_bytes());
    for (id, pb) in roots {
        out.extend_from_slice(&id.to_le_bytes());
        write_len_bytes_u32(&mut out, &pb)?;
    }

    // Sort path_to_id by (source_id, path bytes) for deterministic snapshots.
    let mut path_entries: Vec<(u16, Vec<u8>, u32)> = idx
        .path_to_id
        .iter()
        .map(|((sid, p), &did)| (sid.0, path_to_bytes(p), did.0))
        .collect();
    path_entries.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let path_count = u32::try_from(path_entries.len())
        .map_err(|_| LodeError::Other("path_to_id exceeds u32::MAX entries".into()))?;
    out.extend_from_slice(&path_count.to_le_bytes());
    for (sid, pb, did) in path_entries {
        out.extend_from_slice(&sid.to_le_bytes());
        write_len_bytes_u32(&mut out, &pb)?;
        out.extend_from_slice(&did.to_le_bytes());
    }

    let mut tomb_bytes = Vec::new();
    idx.tombstones
        .serialize_into(&mut tomb_bytes)
        .map_err(|e| LodeError::Other(format!("failed to serialize tombstones: {e}")))?;
    write_len_bytes_u64(&mut out, &tomb_bytes);

    // Sort trigram postings by trigram key for deterministic snapshots.
    let mut posting_entries: Vec<(u32, &[u8])> = idx
        .postings
        .iter()
        .map(|(&tri, bytes)| (tri, bytes.as_slice()))
        .collect();
    posting_entries.sort_unstable_by_key(|(tri, _)| *tri);
    let post_count = u32::try_from(posting_entries.len())
        .map_err(|_| LodeError::Other("postings exceeds u32::MAX entries".into()))?;
    out.extend_from_slice(&post_count.to_le_bytes());
    for (tri, bytes) in posting_entries {
        out.extend_from_slice(&tri.to_le_bytes());
        write_len_bytes_u32(&mut out, bytes)?;
    }

    // Sort last_doc by trigram key for deterministic snapshots.
    let mut last_doc_entries: Vec<(u32, u32)> =
        idx.last_doc.iter().map(|(&tri, &doc)| (tri, doc)).collect();
    last_doc_entries.sort_unstable_by_key(|(tri, _)| *tri);
    let last_count = u32::try_from(last_doc_entries.len())
        .map_err(|_| LodeError::Other("last_doc exceeds u32::MAX entries".into()))?;
    out.extend_from_slice(&last_count.to_le_bytes());
    for (tri, doc) in last_doc_entries {
        out.extend_from_slice(&tri.to_le_bytes());
        out.extend_from_slice(&doc.to_le_bytes());
    }

    let cp_json = serde_json::to_vec(checkpoints)
        .map_err(|e| LodeError::Other(format!("failed to serialize checkpoints: {e}")))?;
    write_len_bytes_u32(&mut out, &cp_json)?;

    Ok(out)
}

fn validate_slab_ranges(slab_len: usize, offsets: &[u32], lens: &[u32], label: &str) -> Result<()> {
    for (&off, &len) in offsets.iter().zip(lens.iter()) {
        let end = (off as usize)
            .checked_add(len as usize)
            .ok_or_else(|| LodeError::IndexCorrupt(format!("{label} range overflow")))?;
        if end > slab_len {
            return Err(LodeError::IndexCorrupt(format!(
                "{label} range {off}..{end} exceeds slab size {slab_len}"
            )));
        }
    }
    Ok(())
}

fn decode_payload(payload: &[u8]) -> Result<(NameIndex, Vec<Checkpoint>)> {
    let mut c = Cursor::new(payload);
    let doc_count = c.read_u32()? as usize;

    let names_lower = c.read_len_bytes_u64()?.to_vec();
    let names_orig = c.read_len_bytes_u64()?.to_vec();
    let parent_id = c.read_vec_u32(doc_count)?;
    let lower_offset = c.read_vec_u32(doc_count)?;
    let lower_len = c.read_vec_u32(doc_count)?;
    let orig_offset = c.read_vec_u32(doc_count)?;
    let orig_len = c.read_vec_u32(doc_count)?;
    let ext_id = c.read_vec_u16(doc_count)?;

    validate_slab_ranges(names_lower.len(), &lower_offset, &lower_len, "names_lower")?;
    validate_slab_ranges(names_orig.len(), &orig_offset, &orig_len, "names_orig")?;

    let ext_count = c.read_u32()? as usize;
    if ext_count > c.remaining() / 4 {
        return Err(LodeError::IndexCorrupt(
            "snapshot ext count too large".into(),
        ));
    }
    let mut exts = Vec::with_capacity(ext_count);
    let mut ext_map = HashMap::with_capacity(ext_count);
    for i in 0..ext_count {
        let raw = c.read_len_bytes_u32()?;
        let s = std::str::from_utf8(raw)
            .map_err(|_| LodeError::IndexCorrupt("non-UTF-8 extension in snapshot".into()))?
            .to_owned();
        if i < NO_EXT as usize {
            ext_map.insert(s.clone(), i as u16);
        }
        exts.push(s);
    }

    for &eid in &ext_id {
        if eid != NO_EXT && (eid as usize) >= exts.len() {
            return Err(LodeError::IndexCorrupt(format!(
                "ext_id {eid} out of range (len={})",
                exts.len()
            )));
        }
    }

    let size = c.read_vec_u64(doc_count)?;
    let mtime_ms = c.read_vec_i64(doc_count)?;
    let flags = c.read_vec_u16(doc_count)?;
    let source_id = c.read_vec_u16(doc_count)?;

    let sk_bytes = c.read_bytes(doc_count)?;
    let mut source_kind = Vec::with_capacity(doc_count);
    for &tag in sk_bytes {
        source_kind.push(source_kind_from_u8(tag)?);
    }

    let root_count = c.read_u32()? as usize;
    if root_count > c.remaining() / 8 {
        return Err(LodeError::IndexCorrupt(
            "snapshot root count too large".into(),
        ));
    }
    let mut root_paths = HashMap::with_capacity(root_count);
    for _ in 0..root_count {
        let id = c.read_u32()?;
        let pb = c.read_len_bytes_u32()?;
        root_paths.insert(id, bytes_to_path(pb)?);
    }

    // Validate parent_id bounds and detect cycles even if BLAKE3 matches.
    let mut visited = vec![0u8; doc_count]; // 0 = unvisited, 1 = visiting, 2 = done
    for start in 0..doc_count {
        if visited[start] == 2 {
            continue;
        }
        let mut cur = start;
        let mut chain = Vec::new();
        while cur != NO_PARENT as usize {
            if cur >= doc_count {
                return Err(LodeError::IndexCorrupt(
                    "snapshot parent_id out of bounds".into(),
                ));
            }
            match visited[cur] {
                2 => break,
                1 => {
                    return Err(LodeError::IndexCorrupt(
                        "snapshot parent_id contains cycle".into(),
                    ));
                }
                _ => {
                    visited[cur] = 1;
                    chain.push(cur);
                    let next = parent_id[cur];
                    cur = if next == NO_PARENT {
                        NO_PARENT as usize
                    } else {
                        next as usize
                    };
                }
            }
        }
        for node in chain {
            visited[node] = 2;
        }
    }

    let path_count = c.read_u32()? as usize;
    if path_count > c.remaining() / 10 {
        return Err(LodeError::IndexCorrupt(
            "snapshot path count too large".into(),
        ));
    }
    let mut path_to_id = HashMap::with_capacity(path_count);
    for _ in 0..path_count {
        let sid = SourceId(c.read_u16()?);
        let pb = c.read_len_bytes_u32()?;
        let did = DocId(c.read_u32()?);
        if did.index() >= doc_count {
            return Err(LodeError::IndexCorrupt(
                "snapshot path_to_id DocId out of bounds".into(),
            ));
        }
        path_to_id.insert((sid, bytes_to_path(pb)?), did);
    }

    let tomb_bytes = c.read_len_bytes_u64()?;
    let tombstones = RoaringBitmap::deserialize_from(tomb_bytes)
        .map_err(|e| LodeError::IndexCorrupt(format!("corrupt tombstones bitmap: {e}")))?;

    let post_count = c.read_u32()? as usize;
    if post_count > c.remaining() / 8 {
        return Err(LodeError::IndexCorrupt(
            "snapshot postings count too large".into(),
        ));
    }
    let mut postings = HashMap::with_capacity(post_count);
    for _ in 0..post_count {
        let tri = c.read_u32()?;
        let list = c.read_len_bytes_u32()?.to_vec();
        postings.insert(tri, list);
    }

    let last_count = c.read_u32()? as usize;
    if last_count > c.remaining() / 8 {
        return Err(LodeError::IndexCorrupt(
            "snapshot last_doc count too large".into(),
        ));
    }
    let mut last_doc = HashMap::with_capacity(last_count);
    for _ in 0..last_count {
        let tri = c.read_u32()?;
        let doc = c.read_u32()?;
        last_doc.insert(tri, doc);
    }

    let cp_bytes = c.read_len_bytes_u32()?;
    let checkpoints: Vec<Checkpoint> = serde_json::from_slice(cp_bytes)
        .map_err(|e| LodeError::IndexCorrupt(format!("corrupt checkpoints JSON: {e}")))?;

    if c.remaining() != 0 {
        return Err(LodeError::IndexCorrupt(format!(
            "unexpected {} trailing bytes in snapshot payload",
            c.remaining()
        )));
    }

    Ok((
        NameIndex {
            names_lower,
            names_orig,
            parent_id,
            lower_offset,
            lower_len,
            orig_offset,
            orig_len,
            ext_id,
            exts,
            ext_map,
            size,
            mtime_ms,
            flags,
            source_id,
            source_kind,
            path_to_id,
            root_paths,
            tombstones,
            postings,
            last_doc,
        },
        checkpoints,
    ))
}

impl NameIndex {
    /// Atomically serialize this index and its sync checkpoints to `path`.
    pub fn save_snapshot(&self, path: &Path, checkpoints: &[Checkpoint]) -> Result<()> {
        let payload = encode_payload(self, checkpoints)?;
        let payload_len = payload.len() as u64;

        let mut header = [0u8; HEADER_LEN];
        header[0..4].copy_from_slice(SNAPSHOT_MAGIC);
        header[4..8].copy_from_slice(&SNAPSHOT_VERSION.to_le_bytes());
        header[8..16].copy_from_slice(&payload_len.to_le_bytes());

        let mut hasher = blake3::Hasher::new();
        hasher.update(&header);
        hasher.update(&payload);
        let digest = hasher.finalize();

        atomic_write_file(path, |file| {
            file.write_all(&header)?;
            file.write_all(&payload)?;
            file.write_all(digest.as_bytes())?;
            Ok(())
        })
    }

    /// Memory-map and verify a snapshot at `path`, returning `(index, checkpoints)`.
    ///
    /// Verifies magic bytes, version, exact file length, and the full BLAKE3
    /// checksum before decoding any field.
    pub fn load_snapshot(path: &Path) -> Result<(Self, Vec<Checkpoint>)> {
        let meta = std::fs::symlink_metadata(path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(LodeError::IndexCorrupt(format!(
                "snapshot path is not a regular file: {}",
                path.display()
            )));
        }
        let file = File::open(path)?;
        let file_len = file.metadata()?.len();
        if file_len < (HEADER_LEN + HASH_LEN) as u64 {
            return Err(LodeError::IndexCorrupt(format!(
                "snapshot file too small ({file_len} bytes)"
            )));
        }

        // SAFETY: Snapshots are only written via `atomic_write_file` (write to
        // temp file, `sync_all`, atomic rename) and are never mutated in place.
        // The file length is verified non-empty before mapping, and the full
        // BLAKE3 hash is verified before interpreting any payload bytes.
        let mmap = unsafe { Mmap::map(&file)? };
        let bytes: &[u8] = &mmap;
        if bytes.len() < HEADER_LEN + HASH_LEN {
            return Err(LodeError::IndexCorrupt("snapshot file truncated".into()));
        }

        if &bytes[0..4] != SNAPSHOT_MAGIC {
            return Err(LodeError::IndexCorrupt("invalid snapshot magic".into()));
        }
        let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if version != SNAPSHOT_VERSION {
            return Err(LodeError::IndexCorrupt(format!(
                "unsupported snapshot version {version}"
            )));
        }
        let payload_len = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);
        let expected_total = payload_len
            .checked_add((HEADER_LEN + HASH_LEN) as u64)
            .ok_or_else(|| LodeError::IndexCorrupt("snapshot payload_len overflow".into()))?;
        if expected_total != bytes.len() as u64 {
            return Err(LodeError::IndexCorrupt(format!(
                "snapshot length mismatch: header declares {expected_total} bytes, file has {}",
                bytes.len()
            )));
        }

        let body_end = bytes.len() - HASH_LEN;
        let expected_hash = &bytes[body_end..];
        let actual_hash = blake3::hash(&bytes[..body_end]);
        if actual_hash.as_bytes() != expected_hash {
            return Err(LodeError::IndexCorrupt(
                "snapshot BLAKE3 checksum mismatch".into(),
            ));
        }

        let payload = &bytes[HEADER_LEN..body_end];
        decode_payload(payload)
    }
}
