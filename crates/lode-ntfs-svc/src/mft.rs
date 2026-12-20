//! Pure-Rust NTFS boot sector, USA fixup, and MFT record parsing.
//!
//! Safety note: this module never opens block devices or host Windows partitions.
//! All parsing operates strictly on caller-supplied byte buffers or validated
//! regular files capped by `max_bytes`.

use std::collections::{HashMap, HashSet};
use std::fs::{File, symlink_metadata};
use std::io::Read;
use std::path::Path;

use lode_core::{LodeError, Result};
use lode_ipc::ntfs::NtfsWireRecord;

pub const NTFS_ROOT_FRN: u128 = 5;
pub const FRN_MASK_48: u128 = 0x0000_FFFF_FFFF_FFFF;
pub const MAX_MFT_RECORDS: u64 = 1_000_000;
pub const MAX_PATH_DEPTH: usize = 512;

pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_TERMINATOR: u32 = 0xFFFF_FFFF;

const NAMESPACE_DOS_ONLY: u8 = 2;

const WINDOWS_TO_UNIX_EPOCH_TICKS: i64 = 116_444_736_000_000_000;
const TICKS_PER_MS: i64 = 10_000;

const MIN_RECORD_SIZE: usize = 256;
const MAX_RECORD_SIZE: usize = 65_536;
const MFT_HEADER_MIN_LEN: usize = 48;

/// Parsed fields from an NTFS volume boot sector (sector 0).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtfsBootSector {
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub mft_lcn: u64,
    pub mft_offset: u64,
    pub record_size: usize,
}

impl NtfsBootSector {
    pub fn parse(sector: &[u8]) -> Result<Self> {
        if sector.len() < 512 {
            return Err(LodeError::IndexCorrupt(format!(
                "NTFS boot sector too short: {} bytes (expected >= 512)",
                sector.len()
            )));
        }
        if &sector[3..11] != b"NTFS    " {
            return Err(LodeError::IndexCorrupt(
                "invalid NTFS OEM identifier".into(),
            ));
        }

        let bytes_per_sector = u16::from_le_bytes([sector[11], sector[12]]);
        if !(512..=4096).contains(&bytes_per_sector) || !bytes_per_sector.is_power_of_two() {
            return Err(LodeError::IndexCorrupt(format!(
                "invalid bytes_per_sector: {bytes_per_sector}"
            )));
        }

        let sectors_per_cluster = sector[13];
        if sectors_per_cluster == 0 {
            return Err(LodeError::IndexCorrupt(
                "sectors_per_cluster cannot be zero".into(),
            ));
        }

        let mft_lcn = read_u64_le(sector, 48)?;

        let clusters_per_record = sector[64] as i8;
        let record_size = if clusters_per_record < 0 {
            let shift = (-(i16::from(clusters_per_record))) as u32;
            let raw = if shift >= 16 {
                MAX_RECORD_SIZE
            } else {
                1usize << shift
            };
            raw.clamp(MIN_RECORD_SIZE, MAX_RECORD_SIZE)
        } else if clusters_per_record == 0 {
            return Err(LodeError::IndexCorrupt(
                "clusters_per_file_record cannot be zero".into(),
            ));
        } else {
            let cluster_size = usize::from(bytes_per_sector)
                .checked_mul(usize::from(sectors_per_cluster))
                .ok_or_else(|| LodeError::IndexCorrupt("cluster size overflow".into()))?;
            (clusters_per_record as usize)
                .checked_mul(cluster_size)
                .ok_or_else(|| LodeError::IndexCorrupt("MFT record size overflow".into()))?
                .clamp(MIN_RECORD_SIZE, MAX_RECORD_SIZE)
        };

        let mft_offset = mft_lcn
            .checked_mul(u64::from(bytes_per_sector))
            .and_then(|v| v.checked_mul(u64::from(sectors_per_cluster)))
            .ok_or_else(|| LodeError::IndexCorrupt("MFT byte offset overflow".into()))?;

        Ok(Self {
            bytes_per_sector,
            sectors_per_cluster,
            mft_lcn,
            mft_offset,
            record_size,
        })
    }
}

/// A parsed non-DOS `$FILE_NAME` attribute from an MFT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFileName {
    pub parent_frn: u128,
    pub name: String,
    pub namespace: u8,
    pub mtime_ms: i64,
    pub file_attributes: u32,
}

/// Parsed metadata for a single active (in-use) MFT record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMftRecord {
    pub frn: u128,
    pub flags: u16,
    pub is_dir: bool,
    pub is_reparse: bool,
    pub mtime_ms: i64,
    pub size: u64,
    pub names: Vec<ParsedFileName>,
}

/// Converts a Windows FILETIME (100-ns intervals since 1601-01-01) to Unix epoch ms.
pub fn filetime_to_unix_ms(filetime: i64) -> i64 {
    filetime.saturating_sub(WINDOWS_TO_UNIX_EPOCH_TICKS) / TICKS_PER_MS
}

/// Applies the NTFS Update Sequence Array (USA) fixup to an MFT record buffer
/// using the NTFS 512-byte update-sequence stride (independent of physical 4Kn
/// sector size).
///
/// Validates all 512-byte block trailer sequence numbers before mutating any
/// bytes so torn writes are detected cleanly.
pub fn apply_usa_fixup(record: &mut [u8], _bytes_per_sector: usize) -> Result<()> {
    const USA_STRIDE: usize = 512;
    if record.len() < 8 {
        return Err(LodeError::IndexCorrupt(
            "MFT record too short for USA header".into(),
        ));
    }

    let usa_offset = usize::from(u16::from_le_bytes([record[4], record[5]]));
    let usa_count = usize::from(u16::from_le_bytes([record[6], record[7]]));
    if usa_count < 1 {
        return Err(LodeError::IndexCorrupt(
            "USA count must be at least 1".into(),
        ));
    }

    let usa_byte_len = usa_count
        .checked_mul(2)
        .ok_or_else(|| LodeError::IndexCorrupt("USA byte length overflow".into()))?;
    let usa_end = usa_offset
        .checked_add(usa_byte_len)
        .ok_or_else(|| LodeError::IndexCorrupt("USA offset overflow".into()))?;
    if usa_end > record.len() {
        return Err(LodeError::IndexCorrupt(format!(
            "USA array [{usa_offset}..{usa_end}] exceeds record length {}",
            record.len()
        )));
    }

    let seq = [record[usa_offset], record[usa_offset + 1]];

    // Pass 1: validate every 512-byte stride end matches the USA sequence number.
    for i in 1..usa_count {
        let sector_end = i
            .checked_mul(USA_STRIDE)
            .ok_or_else(|| LodeError::IndexCorrupt("USA sector offset overflow".into()))?;
        if sector_end > record.len() {
            return Err(LodeError::IndexCorrupt(format!(
                "USA sector end {sector_end} exceeds record length {}",
                record.len()
            )));
        }
        let trailer = [record[sector_end - 2], record[sector_end - 1]];
        if trailer != seq {
            return Err(LodeError::IndexCorrupt(format!(
                "USA fixup mismatch at sector {i}: expected {seq:02x?}, got {trailer:02x?}"
            )));
        }
    }

    // Pass 2: restore the original bytes at the end of each 512-byte stride.
    for i in 1..usa_count {
        let sector_end = i * USA_STRIDE;
        let repl_pos = usa_offset + i * 2;
        let repl = [record[repl_pos], record[repl_pos + 1]];
        record[sector_end - 2] = repl[0];
        record[sector_end - 1] = repl[1];
    }

    Ok(())
}

/// Parses a single MFT record.
///
/// Returns `Ok(None)` for unused/deleted records or records without `FILE` magic.
/// Returns `Err` for truncated buffers, torn writes (USA mismatch), or corrupt attributes.
pub fn parse_mft_record(
    raw: &[u8],
    record_num: u64,
    bytes_per_sector: usize,
) -> Result<Option<ParsedMftRecord>> {
    if raw.len() < MFT_HEADER_MIN_LEN {
        return Err(LodeError::IndexCorrupt(format!(
            "MFT record {record_num} too short: {} bytes",
            raw.len()
        )));
    }
    if &raw[0..4] != b"FILE" {
        return Ok(None);
    }

    let flags = u16::from_le_bytes([raw[22], raw[23]]);
    if flags & 0x0001 == 0 {
        return Ok(None);
    }

    let mut buf = raw.to_vec();
    apply_usa_fixup(&mut buf, bytes_per_sector)?;

    let first_attr_offset = usize::from(u16::from_le_bytes([buf[20], buf[21]]));
    if first_attr_offset < 24 || first_attr_offset > buf.len() {
        return Err(LodeError::IndexCorrupt(format!(
            "invalid first_attr_offset {first_attr_offset} in record {record_num}"
        )));
    }

    let is_dir = (flags & 0x0002) != 0;
    let mut is_reparse = false;
    let mut mtime_ms = 0i64;
    let mut has_si_mtime = false;
    let mut size = 0u64;
    let mut names = Vec::new();

    let mut pos = first_attr_offset;
    while pos + 4 <= buf.len() {
        let attr_type = u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]);
        if attr_type == ATTR_TERMINATOR {
            break;
        }
        if pos + 16 > buf.len() {
            return Err(LodeError::IndexCorrupt(format!(
                "truncated attribute header in record {record_num} at offset {pos}"
            )));
        }

        let attr_len =
            u32::from_le_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]) as usize;
        if attr_len < 16 {
            return Err(LodeError::IndexCorrupt(format!(
                "invalid attribute length {attr_len} in record {record_num} at offset {pos}"
            )));
        }
        let attr_end = pos.checked_add(attr_len).ok_or_else(|| {
            LodeError::IndexCorrupt(format!("attribute offset overflow in record {record_num}"))
        })?;
        if attr_end > buf.len() {
            return Err(LodeError::IndexCorrupt(format!(
                "attribute [{pos}..{attr_end}] exceeds record length {} in record {record_num}",
                buf.len()
            )));
        }

        let attr = &buf[pos..attr_end];
        let non_resident = attr[8];
        let attr_name_len = attr[9];

        match attr_type {
            ATTR_STANDARD_INFORMATION if non_resident == 0 => {
                if let Some(val) = resident_value(attr)
                    && val.len() >= 36
                {
                    let raw_mtime = read_i64_le(val, 8)?;
                    mtime_ms = filetime_to_unix_ms(raw_mtime);
                    has_si_mtime = true;
                    let file_attrs = read_u32_le(val, 32)?;
                    if (file_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        is_reparse = true;
                    }
                }
            }
            ATTR_FILE_NAME if non_resident == 0 => {
                if let Some(val) = resident_value(attr)
                    && val.len() >= 66
                {
                    let namespace = val[65];
                    if namespace != NAMESPACE_DOS_ONLY {
                        let parent_frn = u128::from(read_u64_le(val, 0)?) & FRN_MASK_48;
                        let fn_mtime = filetime_to_unix_ms(read_i64_le(val, 16)?);
                        let file_attributes = read_u32_le(val, 56)?;
                        let name_len = usize::from(val[64]);
                        let name_bytes_len = name_len.checked_mul(2).ok_or_else(|| {
                            LodeError::IndexCorrupt("filename length overflow".into())
                        })?;
                        let name_end = 66usize.checked_add(name_bytes_len).ok_or_else(|| {
                            LodeError::IndexCorrupt("filename offset overflow".into())
                        })?;
                        let name_bytes = val.get(66..name_end).ok_or_else(|| {
                            LodeError::IndexCorrupt(format!(
                                "truncated UTF-16 filename in record {record_num}"
                            ))
                        })?;
                        let name = decode_utf16le_lossy(name_bytes);
                        if (file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                            is_reparse = true;
                        }
                        names.push(ParsedFileName {
                            parent_frn,
                            name,
                            namespace,
                            mtime_ms: fn_mtime,
                            file_attributes,
                        });
                    }
                }
            }
            ATTR_DATA if attr_name_len == 0 => {
                if non_resident == 0 {
                    if attr.len() >= 20 {
                        size = u64::from(read_u32_le(attr, 16)?);
                    }
                } else if non_resident == 1 && attr.len() >= 56 {
                    size = read_u64_le(attr, 48)?;
                }
            }
            _ => {}
        }

        pos = attr_end;
    }

    if !has_si_mtime && let Some(first) = names.first() {
        mtime_ms = first.mtime_ms;
    }

    Ok(Some(ParsedMftRecord {
        frn: u128::from(record_num) & FRN_MASK_48,
        flags,
        is_dir,
        is_reparse,
        mtime_ms,
        size,
        names,
    }))
}

/// Parses an in-memory NTFS image into metadata records, emitting one
/// `NtfsWireRecord` per non-DOS hard-link alias.
pub fn parse_ntfs_image(image_bytes: &[u8], volume_letter: char) -> Result<Vec<NtfsWireRecord>> {
    if !volume_letter.is_ascii_alphabetic() {
        return Err(LodeError::Other(format!(
            "invalid volume letter '{volume_letter}'"
        )));
    }
    let vol = volume_letter.to_ascii_uppercase();
    let boot = NtfsBootSector::parse(image_bytes)?;
    let bytes_per_sector = usize::from(boot.bytes_per_sector);
    let record_size = boot.record_size;

    let mut records = Vec::new();
    for record_num in 0..MAX_MFT_RECORDS {
        let Some(offset_u64) = record_num
            .checked_mul(record_size as u64)
            .and_then(|rel| boot.mft_offset.checked_add(rel))
        else {
            break;
        };
        let Ok(offset) = usize::try_from(offset_u64) else {
            break;
        };
        let Some(end) = offset.checked_add(record_size) else {
            break;
        };
        let Some(raw) = image_bytes.get(offset..end) else {
            break;
        };
        if raw.len() < 4 || &raw[0..4] != b"FILE" {
            continue;
        }
        if let Some(parsed) = parse_mft_record(raw, record_num, bytes_per_sector)? {
            records.push(parsed);
        }
    }

    let mut dir_map: HashMap<u128, (u128, String)> = HashMap::new();
    for rec in &records {
        if rec.is_dir && rec.frn != NTFS_ROOT_FRN && !rec.names.is_empty() {
            // Prefer Win32 / Win32+DOS name over POSIX when multiple exist for a dir.
            let chosen = rec
                .names
                .iter()
                .find(|n| n.namespace == 1 || n.namespace == 3)
                .unwrap_or(&rec.names[0]);
            dir_map.insert(rec.frn, (chosen.parent_frn, chosen.name.clone()));
        }
    }

    let mut out = Vec::new();
    for rec in records {
        let hardlink_count = u32::try_from(rec.names.len()).unwrap_or(u32::MAX);
        for name_entry in &rec.names {
            let path = if rec.frn == NTFS_ROOT_FRN && name_entry.name == "." {
                format!("{vol}:\\")
            } else {
                match resolve_mft_path(vol, &dir_map, name_entry.parent_frn, &name_entry.name) {
                    Some(p) => p,
                    None => continue,
                }
            };
            out.push(NtfsWireRecord {
                frn: rec.frn,
                parent_frn: name_entry.parent_frn,
                path,
                name: name_entry.name.clone(),
                size: rec.size,
                mtime_ms: rec.mtime_ms,
                is_dir: rec.is_dir,
                is_reparse: rec.is_reparse,
                hardlink_count,
            });
        }
    }

    Ok(out)
}

/// Reads and parses a disposable regular-file NTFS image safely.
///
/// Rejects symlinks, directories, FIFOs, and block devices; enforces `max_bytes`
/// both before opening and while reading.
pub fn read_ntfs_image_file(
    path: &Path,
    volume_letter: char,
    max_bytes: u64,
) -> Result<Vec<NtfsWireRecord>> {
    let meta = symlink_metadata(path)?;
    if !meta.file_type().is_file() {
        return Err(LodeError::Other(format!(
            "NTFS image path '{}' must be a regular file",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(LodeError::Other(format!(
            "NTFS image size {} bytes exceeds limit {max_bytes}",
            meta.len()
        )));
    }

    let file = File::open(path)?;
    let mut bytes = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_bytes {
        return Err(LodeError::Other(format!(
            "NTFS image exceeded limit {max_bytes} bytes while reading"
        )));
    }

    parse_ntfs_image(&bytes, volume_letter)
}

fn resolve_mft_path(
    vol: char,
    dir_map: &HashMap<u128, (u128, String)>,
    parent_frn: u128,
    leaf_name: &str,
) -> Option<String> {
    let mut parts = vec![leaf_name];
    let mut visited = HashSet::new();
    let mut cur = parent_frn;

    for _ in 0..MAX_PATH_DEPTH {
        if cur == NTFS_ROOT_FRN {
            parts.reverse();
            return Some(format!("{vol}:\\{}", parts.join("\\")));
        }
        if !visited.insert(cur) {
            return None;
        }
        let (next_parent, dir_name) = dir_map.get(&cur)?;
        if *next_parent == cur {
            return None;
        }
        parts.push(dir_name.as_str());
        cur = *next_parent;
    }

    None
}

fn resident_value(attr: &[u8]) -> Option<&[u8]> {
    if attr.len() < 24 {
        return None;
    }
    let val_len = u32::from_le_bytes([attr[16], attr[17], attr[18], attr[19]]) as usize;
    let val_off = usize::from(u16::from_le_bytes([attr[20], attr[21]]));
    let val_end = val_off.checked_add(val_len)?;
    attr.get(val_off..val_end)
}

fn decode_utf16le_lossy(bytes: &[u8]) -> String {
    let units = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]));
    char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32> {
    let end = offset
        .checked_add(4)
        .ok_or_else(|| LodeError::IndexCorrupt("u32 offset overflow".into()))?;
    let s = buf
        .get(offset..end)
        .ok_or_else(|| LodeError::IndexCorrupt("truncated u32 field".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64> {
    let end = offset
        .checked_add(8)
        .ok_or_else(|| LodeError::IndexCorrupt("u64 offset overflow".into()))?;
    let s = buf
        .get(offset..end)
        .ok_or_else(|| LodeError::IndexCorrupt("truncated u64 field".into()))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_i64_le(buf: &[u8], offset: usize) -> Result<i64> {
    Ok(read_u64_le(buf, offset)? as i64)
}

/// Builds a valid minimal synthetic NTFS regular-file image for testing.
///
/// Contains:
/// - Root directory (FRN 5)
/// - `Work` (FRN 6) and `Secret` (FRN 7) subdirectories
/// - `Junction` reparse-point directory (FRN 8, `FILE_ATTRIBUTE_REPARSE_POINT`)
/// - Regular file `readme.txt` (FRN 9)
/// - Hard-linked file `shared.docx` (FRN 10, two `$FILE_NAME` links: root & `Work`)
/// - Unicode file `relatório_日本語.txt` (FRN 11, inside `Work`)
/// - Deleted record `deleted.tmp` (FRN 12, flags = 0)
/// - Deep nested directories (>300 chars) + file `deep_note.pdf` (FRN 13..17)
/// - Restricted file `passwords.txt` (FRN 18, inside `Secret`)
pub fn build_synthetic_ntfs_image() -> Vec<u8> {
    const BYTES_PER_SECTOR: usize = 512;
    const SECTORS_PER_CLUSTER: u8 = 8;
    const MFT_LCN: u64 = 1;
    const RECORD_SIZE: usize = 1024;
    const NUM_RECORDS: usize = 19;

    let mft_offset = (MFT_LCN as usize) * BYTES_PER_SECTOR * usize::from(SECTORS_PER_CLUSTER);
    let total_size = mft_offset + NUM_RECORDS * RECORD_SIZE;
    let mut image = vec![0u8; total_size];

    // Boot sector
    image[3..11].copy_from_slice(b"NTFS    ");
    image[11..13].copy_from_slice(&(BYTES_PER_SECTOR as u16).to_le_bytes());
    image[13] = SECTORS_PER_CLUSTER;
    image[48..56].copy_from_slice(&MFT_LCN.to_le_bytes());
    // -10 => 2^10 = 1024-byte MFT records.
    image[64] = (-10i8) as u8;

    let sample_ft = 1_760_000_000_000i64 * TICKS_PER_MS + WINDOWS_TO_UNIX_EPOCH_TICKS;

    let write_rec = |img: &mut [u8], rec_num: usize, rec: &[u8]| {
        let off = mft_offset + rec_num * RECORD_SIZE;
        img[off..off + RECORD_SIZE].copy_from_slice(rec);
    };

    // FRN 0..4: inactive placeholders with FILE magic so contiguous scan continues.
    for r in 0..5 {
        let rec = build_synthetic_mft_record(RECORD_SIZE, BYTES_PER_SECTOR, 0, &[], r as u16 + 1);
        write_rec(&mut image, r, &rec);
    }

    // FRN 5: Root dir "."
    write_rec(
        &mut image,
        5,
        &build_synthetic_mft_record(
            RECORD_SIZE,
            BYTES_PER_SECTOR,
            0x03,
            &[
                si_attr(sample_ft, FILE_ATTRIBUTE_DIRECTORY),
                fn_attr(5, ".", 3, sample_ft, FILE_ATTRIBUTE_DIRECTORY),
            ],
            1,
        ),
    );

    // FRN 6: Work dir
    write_rec(
        &mut image,
        6,
        &build_synthetic_mft_record(
            RECORD_SIZE,
            BYTES_PER_SECTOR,
            0x03,
            &[
                si_attr(sample_ft, FILE_ATTRIBUTE_DIRECTORY),
                fn_attr(5, "Work", 1, sample_ft, FILE_ATTRIBUTE_DIRECTORY),
                fn_attr(5, "WORK~1", 2, sample_ft, FILE_ATTRIBUTE_DIRECTORY),
            ],
            2,
        ),
    );

    // FRN 7: Secret dir
    write_rec(
        &mut image,
        7,
        &build_synthetic_mft_record(
            RECORD_SIZE,
            BYTES_PER_SECTOR,
            0x03,
            &[
                si_attr(sample_ft, FILE_ATTRIBUTE_DIRECTORY),
                fn_attr(5, "Secret", 1, sample_ft, FILE_ATTRIBUTE_DIRECTORY),
            ],
            3,
        ),
    );

    // FRN 8: Reparse / junction dir
    write_rec(
        &mut image,
        8,
        &build_synthetic_mft_record(
            RECORD_SIZE,
            BYTES_PER_SECTOR,
            0x03,
            &[
                si_attr(
                    sample_ft,
                    FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
                ),
                fn_attr(
                    5,
                    "Junction",
                    1,
                    sample_ft,
                    FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT,
                ),
            ],
            4,
        ),
    );

    // FRN 9: Regular file with resident $DATA
    write_rec(
        &mut image,
        9,
        &build_synthetic_mft_record(
            RECORD_SIZE,
            BYTES_PER_SECTOR,
            0x01,
            &[
                si_attr(sample_ft, 0x20),
                fn_attr(5, "readme.txt", 1, sample_ft, 0x20),
                resident_data_attr(b"ignored-content-bytes-123456"),
            ],
            5,
        ),
    );

    // FRN 10: Hard-linked file (2 non-DOS $FILE_NAME links + 1 DOS-only alias ignored)
    write_rec(
        &mut image,
        10,
        &build_synthetic_mft_record(
            RECORD_SIZE,
            BYTES_PER_SECTOR,
            0x01,
            &[
                si_attr(sample_ft, 0x20),
                fn_attr(6, "shared.docx", 1, sample_ft, 0x20),
                fn_attr(5, "shared_root.docx", 1, sample_ft, 0x20),
                fn_attr(6, "SHARED~1.DOC", 2, sample_ft, 0x20),
                non_resident_data_attr(40_960),
            ],
            6,
        ),
    );

    // FRN 11: Unicode filename inside Work
    write_rec(
        &mut image,
        11,
        &build_synthetic_mft_record(
            RECORD_SIZE,
            BYTES_PER_SECTOR,
            0x01,
            &[
                si_attr(sample_ft, 0x20),
                fn_attr(6, "relatório_日本語.txt", 1, sample_ft, 0x20),
                resident_data_attr(&[0u8; 48]),
            ],
            7,
        ),
    );

    // FRN 12: Deleted file (flags = 0)
    write_rec(
        &mut image,
        12,
        &build_synthetic_mft_record(
            RECORD_SIZE,
            BYTES_PER_SECTOR,
            0x00,
            &[
                si_attr(sample_ft, 0x20),
                fn_attr(5, "deleted.tmp", 1, sample_ft, 0x20),
            ],
            8,
        ),
    );

    // FRN 13..16: Deep nested directories totaling >360 chars
    let seg_names = [
        "segment_alpha_".to_string() + &"a".repeat(76),
        "segment_bravo_".to_string() + &"b".repeat(76),
        "segment_charlie_".to_string() + &"c".repeat(74),
        "segment_delta_".to_string() + &"d".repeat(76),
    ];
    for (i, seg) in seg_names.iter().enumerate() {
        let frn = 13 + i;
        let parent = if i == 0 { 5u64 } else { (13 + i - 1) as u64 };
        write_rec(
            &mut image,
            frn,
            &build_synthetic_mft_record(
                RECORD_SIZE,
                BYTES_PER_SECTOR,
                0x03,
                &[
                    si_attr(sample_ft, FILE_ATTRIBUTE_DIRECTORY),
                    fn_attr(parent, seg, 1, sample_ft, FILE_ATTRIBUTE_DIRECTORY),
                ],
                10 + i as u16,
            ),
        );
    }

    // FRN 17: File inside the >360-char nested directory
    write_rec(
        &mut image,
        17,
        &build_synthetic_mft_record(
            RECORD_SIZE,
            BYTES_PER_SECTOR,
            0x01,
            &[
                si_attr(sample_ft, 0x20),
                fn_attr(16, "deep_note.pdf", 1, sample_ft, 0x20),
                non_resident_data_attr(8_192),
            ],
            15,
        ),
    );

    // FRN 18: Secret file inside Secret dir
    write_rec(
        &mut image,
        18,
        &build_synthetic_mft_record(
            RECORD_SIZE,
            BYTES_PER_SECTOR,
            0x01,
            &[
                si_attr(sample_ft, 0x20),
                fn_attr(7, "passwords.txt", 1, sample_ft, 0x20),
                resident_data_attr(b"secret"),
            ],
            16,
        ),
    );

    image
}

fn build_synthetic_mft_record(
    record_size: usize,
    bytes_per_sector: usize,
    flags: u16,
    attrs: &[Vec<u8>],
    usa_seq: u16,
) -> Vec<u8> {
    let mut rec = vec![0u8; record_size];
    let num_sectors = record_size / bytes_per_sector;
    let usa_offset = 48usize;
    let usa_count = 1 + num_sectors;
    let first_attr_offset = (usa_offset + usa_count * 2).next_multiple_of(8);

    rec[0..4].copy_from_slice(b"FILE");
    rec[4..6].copy_from_slice(&(usa_offset as u16).to_le_bytes());
    rec[6..8].copy_from_slice(&(usa_count as u16).to_le_bytes());
    rec[20..22].copy_from_slice(&(first_attr_offset as u16).to_le_bytes());
    rec[22..24].copy_from_slice(&flags.to_le_bytes());

    let mut pos = first_attr_offset;
    for attr in attrs {
        assert!(
            pos + attr.len() + 4 <= record_size,
            "synthetic MFT record overflow"
        );
        rec[pos..pos + attr.len()].copy_from_slice(attr);
        pos += attr.len();
    }
    rec[pos..pos + 4].copy_from_slice(&ATTR_TERMINATOR.to_le_bytes());

    // Place non-zero marker words at sector ends so fixup tests verify real restoration.
    rec[usa_offset..usa_offset + 2].copy_from_slice(&usa_seq.to_le_bytes());
    for i in 1..=num_sectors {
        let sector_end = i * bytes_per_sector;
        let orig = [rec[sector_end - 2], rec[sector_end - 1]];
        let slot = usa_offset + i * 2;
        rec[slot..slot + 2].copy_from_slice(&orig);
        rec[sector_end - 2..sector_end].copy_from_slice(&usa_seq.to_le_bytes());
    }

    rec
}

fn resident_attr(attr_type: u32, value: &[u8]) -> Vec<u8> {
    let val_off = 24usize;
    let total = (val_off + value.len()).next_multiple_of(8);
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&attr_type.to_le_bytes());
    out[4..8].copy_from_slice(&(total as u32).to_le_bytes());
    out[8] = 0; // resident
    out[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
    out[20..22].copy_from_slice(&(val_off as u16).to_le_bytes());
    out[val_off..val_off + value.len()].copy_from_slice(value);
    out
}

fn si_attr(mtime_ft: i64, file_attributes: u32) -> Vec<u8> {
    let mut val = vec![0u8; 48];
    val[8..16].copy_from_slice(&mtime_ft.to_le_bytes());
    val[32..36].copy_from_slice(&file_attributes.to_le_bytes());
    resident_attr(ATTR_STANDARD_INFORMATION, &val)
}

fn fn_attr(
    parent_frn: u64,
    name: &str,
    namespace: u8,
    mtime_ft: i64,
    file_attributes: u32,
) -> Vec<u8> {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let mut val = vec![0u8; 66 + utf16.len() * 2];
    val[0..8].copy_from_slice(&parent_frn.to_le_bytes());
    val[16..24].copy_from_slice(&mtime_ft.to_le_bytes());
    val[56..60].copy_from_slice(&file_attributes.to_le_bytes());
    val[64] = utf16.len() as u8;
    val[65] = namespace;
    for (i, unit) in utf16.iter().enumerate() {
        val[66 + i * 2..68 + i * 2].copy_from_slice(&unit.to_le_bytes());
    }
    resident_attr(ATTR_FILE_NAME, &val)
}

fn resident_data_attr(data: &[u8]) -> Vec<u8> {
    resident_attr(ATTR_DATA, data)
}

fn non_resident_data_attr(real_size: u64) -> Vec<u8> {
    let mut out = vec![0u8; 64];
    out[0..4].copy_from_slice(&ATTR_DATA.to_le_bytes());
    out[4..8].copy_from_slice(&(64u32).to_le_bytes());
    out[8] = 1; // non-resident
    out[48..56].copy_from_slice(&real_size.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boot_sector_validation() {
        let img = build_synthetic_ntfs_image();
        let boot = NtfsBootSector::parse(&img[..512]).unwrap();
        assert_eq!(boot.bytes_per_sector, 512);
        assert_eq!(boot.sectors_per_cluster, 8);
        assert_eq!(boot.mft_lcn, 1);
        assert_eq!(boot.mft_offset, 4096);
        assert_eq!(boot.record_size, 1024);

        // Short slice rejected.
        assert!(NtfsBootSector::parse(&img[..100]).is_err());

        // Bad OEM ID rejected.
        let mut bad_oem = img[..512].to_vec();
        bad_oem[3..7].copy_from_slice(b"FAT3");
        assert!(NtfsBootSector::parse(&bad_oem).is_err());

        // Non-power-of-two bytes_per_sector rejected.
        let mut bad_bps = img[..512].to_vec();
        bad_bps[11..13].copy_from_slice(&600u16.to_le_bytes());
        assert!(NtfsBootSector::parse(&bad_bps).is_err());

        // Zero sectors_per_cluster rejected.
        let mut bad_spc = img[..512].to_vec();
        bad_spc[13] = 0;
        assert!(NtfsBootSector::parse(&bad_spc).is_err());

        // Zero clusters_per_file_record rejected.
        let mut bad_cfr = img[..512].to_vec();
        bad_cfr[64] = 0;
        assert!(NtfsBootSector::parse(&bad_cfr).is_err());

        // Positive clusters_per_file_record uses cluster size.
        let mut pos_cfr = img[..512].to_vec();
        pos_cfr[64] = 2;
        assert_eq!(NtfsBootSector::parse(&pos_cfr).unwrap().record_size, 8192);
    }

    #[test]
    fn usa_fixup_restores_bytes_and_rejects_torn_writes() {
        let mut rec = vec![0xAAu8; 1024];
        rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_offset
        rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // 1 seq + 2 sectors
        // Sequence number 0x1234
        rec[48..50].copy_from_slice(&0x1234u16.to_le_bytes());
        // Original words for sector 0 and sector 1
        rec[50..52].copy_from_slice(&0xBEEFu16.to_le_bytes());
        rec[52..54].copy_from_slice(&0xCAFEu16.to_le_bytes());
        // Stamp sequence number at sector ends
        rec[510..512].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&0x1234u16.to_le_bytes());

        let mut torn = rec.clone();
        torn[1022] ^= 0xFF;
        assert!(apply_usa_fixup(&mut torn, 512).is_err());
        // First sector must remain untouched when pass 1 fails.
        assert_eq!(&torn[510..512], &0x1234u16.to_le_bytes());

        apply_usa_fixup(&mut rec, 512).unwrap();
        assert_eq!(&rec[510..512], &0xBEEFu16.to_le_bytes());
        assert_eq!(&rec[1022..1024], &0xCAFEu16.to_le_bytes());
    }

    #[test]
    fn parse_mft_record_guards_zero_attr_len_and_deleted_records() {
        let sample_ft = 1_760_000_000_000i64 * TICKS_PER_MS + WINDOWS_TO_UNIX_EPOCH_TICKS;
        let deleted = build_synthetic_mft_record(
            1024,
            512,
            0x00,
            &[fn_attr(5, "gone.txt", 1, sample_ft, 0x20)],
            1,
        );
        assert_eq!(parse_mft_record(&deleted, 42, 512).unwrap(), None);

        // Short slice rejected.
        assert!(parse_mft_record(&[0u8; 16], 1, 512).is_err());

        // Non-FILE magic returns Ok(None).
        let mut bad_magic = deleted.clone();
        bad_magic[0..4].copy_from_slice(b"BAAD");
        assert_eq!(parse_mft_record(&bad_magic, 42, 512).unwrap(), None);

        // attr_len == 0 must error immediately without looping.
        let mut zero_attr =
            build_synthetic_mft_record(1024, 512, 0x01, &[si_attr(sample_ft, 0x20)], 2);
        let first_attr = u16::from_le_bytes([zero_attr[20], zero_attr[21]]) as usize;
        zero_attr[first_attr + 4..first_attr + 8].copy_from_slice(&0u32.to_le_bytes());
        assert!(parse_mft_record(&zero_attr, 42, 512).is_err());
    }

    #[test]
    fn synthetic_ntfs_image_roundtrip_via_regular_file() {
        let img = build_synthetic_ntfs_image();
        let dir = tempfile::tempdir().unwrap();
        let img_path = dir.path().join("synthetic.ntfs");
        std::fs::write(&img_path, &img).unwrap();

        let records = read_ntfs_image_file(&img_path, 'c', 1024 * 1024).unwrap();

        // Deleted record must be absent.
        assert!(!records.iter().any(|r| r.name == "deleted.tmp"));

        // Hard-linked file emits 2 records (DOS alias skipped!) with hardlink_count == 2.
        let links: Vec<_> = records.iter().filter(|r| r.frn == 10).collect();
        assert_eq!(links.len(), 2);
        assert!(
            links
                .iter()
                .all(|r| r.hardlink_count == 2 && r.size == 40_960)
        );
        let link_paths: HashSet<_> = links.iter().map(|r| r.path.as_str()).collect();
        assert!(link_paths.contains(r"C:\Work\shared.docx"));
        assert!(link_paths.contains(r"C:\shared_root.docx"));

        // Unicode filename preserved intact.
        let uni = records
            .iter()
            .find(|r| r.name == "relatório_日本語.txt")
            .expect("unicode file");
        assert_eq!(uni.path, r"C:\Work\relatório_日本語.txt");
        assert_eq!(uni.size, 48);

        // Reparse point directory flagged accurately.
        let junction = records
            .iter()
            .find(|r| r.name == "Junction")
            .expect("junction dir");
        assert!(junction.is_dir);
        assert!(junction.is_reparse);

        // Long path (>260 chars) preserved without truncation.
        let deep = records
            .iter()
            .find(|r| r.name == "deep_note.pdf")
            .expect("deep file");
        assert!(deep.path.len() > 300, "path len was {}", deep.path.len());
        assert_eq!(deep.size, 8_192);

        // Enforce max_bytes guard.
        assert!(read_ntfs_image_file(&img_path, 'C', 100).is_err());

        // Reject directory path (not a regular file).
        assert!(read_ntfs_image_file(dir.path(), 'C', 1024 * 1024).is_err());
    }
}
