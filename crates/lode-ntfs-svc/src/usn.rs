//! Pure-Rust USN journal record (v2/v3) parsing and incremental state tracker.

use std::collections::{HashMap, HashSet};

use lode_core::{LodeError, Result};
use lode_ipc::ntfs::{NtfsWireChange, NtfsWireRecord};

use crate::mft::{
    FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FRN_MASK_48, MAX_PATH_DEPTH,
    NTFS_ROOT_FRN, filetime_to_unix_ms,
};

const USN_RECORD_V2_MIN_LEN: usize = 60;
const USN_RECORD_V3_MIN_LEN: usize = 76;

/// Win32 `USN_REASON_*` bit flags.
#[allow(non_snake_case)]
pub mod UsnReason {
    pub const DATA_OVERWRITE: u32 = 0x0000_0001;
    pub const DATA_EXTEND: u32 = 0x0000_0002;
    pub const DATA_TRUNCATION: u32 = 0x0000_0004;
    pub const FILE_CREATE: u32 = 0x0000_0100;
    pub const FILE_DELETE: u32 = 0x0000_0200;
    pub const SECURITY_CHANGE: u32 = 0x0000_0800;
    pub const RENAME_OLD_NAME: u32 = 0x0000_1000;
    pub const RENAME_NEW_NAME: u32 = 0x0000_2000;
    pub const HARD_LINK_CHANGE: u32 = 0x0004_0000;
    pub const CLOSE: u32 = 0x8000_0000;
}

/// Parsed fields from a `USN_RECORD_V2` or `USN_RECORD_V3` structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUsnRecord {
    pub major_version: u16,
    pub frn: u128,
    pub parent_frn: u128,
    pub usn: i64,
    pub timestamp_ms: i64,
    pub reason: u32,
    pub file_attributes: u32,
    pub file_name: String,
}

impl ParsedUsnRecord {
    pub fn is_dir(&self) -> bool {
        (self.file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0
    }

    pub fn is_reparse(&self) -> bool {
        (self.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
}

/// Parses the buffer returned by `FSCTL_ENUM_USN_DATA`.
///
/// The first 8 bytes hold the next starting FRN (`u64` LE), followed by
/// zero or more `USN_RECORD_V2` / `USN_RECORD_V3` entries.
pub fn parse_usn_enum_buffer(buf: &[u8]) -> Result<(u64, Vec<ParsedUsnRecord>)> {
    if buf.len() < 8 {
        return Err(LodeError::IndexCorrupt(format!(
            "USN enum buffer too short: {} bytes (expected >= 8)",
            buf.len()
        )));
    }
    let next_frn = u64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let records = parse_usn_records(&buf[8..])?;
    Ok((next_frn, records))
}

/// Parses the buffer returned by `FSCTL_READ_USN_JOURNAL`.
///
/// The first 8 bytes hold the next `USN` cursor (`i64` LE), followed by
/// zero or more `USN_RECORD_V2` / `USN_RECORD_V3` entries.
pub fn parse_usn_journal_buffer(buf: &[u8]) -> Result<(i64, Vec<ParsedUsnRecord>)> {
    if buf.len() < 8 {
        return Err(LodeError::IndexCorrupt(format!(
            "USN journal buffer too short: {} bytes (expected >= 8)",
            buf.len()
        )));
    }
    let next_usn = i64::from_le_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    let records = parse_usn_records(&buf[8..])?;
    Ok((next_usn, records))
}

fn parse_usn_records(buf: &[u8]) -> Result<Vec<ParsedUsnRecord>> {
    let mut out = Vec::new();
    let mut pos = 0usize;

    while pos + 4 <= buf.len() {
        let record_len =
            u32::from_le_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as usize;
        if record_len == 0 {
            break;
        }
        if record_len < USN_RECORD_V2_MIN_LEN {
            return Err(LodeError::IndexCorrupt(format!(
                "USN record length {record_len} smaller than minimum {USN_RECORD_V2_MIN_LEN}"
            )));
        }
        let end = pos
            .checked_add(record_len)
            .ok_or_else(|| LodeError::IndexCorrupt("USN record offset overflow".into()))?;
        let slice = buf.get(pos..end).ok_or_else(|| {
            LodeError::IndexCorrupt(format!(
                "USN record [{pos}..{end}] exceeds buffer length {}",
                buf.len()
            ))
        })?;
        out.push(parse_single_usn_record(slice)?);
        pos = end;
    }

    Ok(out)
}

fn parse_single_usn_record(rec: &[u8]) -> Result<ParsedUsnRecord> {
    let major_version = u16::from_le_bytes([rec[4], rec[5]]);
    let (frn, parent_frn, usn, timestamp_raw, reason, file_attributes, fn_len, fn_offset, min_hdr) =
        match major_version {
            2 => {
                if rec.len() < USN_RECORD_V2_MIN_LEN {
                    return Err(LodeError::IndexCorrupt(
                        "truncated USN_RECORD_V2 header".into(),
                    ));
                }
                let frn = u128::from(read_u64_le(rec, 8)?);
                let parent_frn = u128::from(read_u64_le(rec, 16)?);
                let usn = read_u64_le(rec, 24)? as i64;
                let ts = read_u64_le(rec, 32)? as i64;
                let reason = read_u32_le(rec, 40)?;
                let attrs = read_u32_le(rec, 52)?;
                let fn_len = usize::from(read_u16_le(rec, 56)?);
                let fn_off = usize::from(read_u16_le(rec, 58)?);
                (
                    frn,
                    parent_frn,
                    usn,
                    ts,
                    reason,
                    attrs,
                    fn_len,
                    fn_off,
                    USN_RECORD_V2_MIN_LEN,
                )
            }
            3 => {
                if rec.len() < USN_RECORD_V3_MIN_LEN {
                    return Err(LodeError::IndexCorrupt(
                        "truncated USN_RECORD_V3 header".into(),
                    ));
                }
                let frn = read_u128_le(rec, 8)?;
                let parent_frn = read_u128_le(rec, 24)?;
                let usn = read_u64_le(rec, 40)? as i64;
                let ts = read_u64_le(rec, 48)? as i64;
                let reason = read_u32_le(rec, 56)?;
                let attrs = read_u32_le(rec, 68)?;
                let fn_len = usize::from(read_u16_le(rec, 72)?);
                let fn_off = usize::from(read_u16_le(rec, 74)?);
                (
                    frn,
                    parent_frn,
                    usn,
                    ts,
                    reason,
                    attrs,
                    fn_len,
                    fn_off,
                    USN_RECORD_V3_MIN_LEN,
                )
            }
            other => {
                return Err(LodeError::IndexCorrupt(format!(
                    "unsupported USN record major version {other}"
                )));
            }
        };

    if fn_len % 2 != 0 {
        return Err(LodeError::IndexCorrupt(format!(
            "odd UTF-16LE filename byte length {fn_len} in USN record"
        )));
    }
    if fn_offset < min_hdr {
        return Err(LodeError::IndexCorrupt(format!(
            "USN filename offset {fn_offset} overlaps header ({min_hdr} bytes)"
        )));
    }
    let fn_end = fn_offset
        .checked_add(fn_len)
        .ok_or_else(|| LodeError::IndexCorrupt("USN filename offset overflow".into()))?;
    let name_bytes = rec.get(fn_offset..fn_end).ok_or_else(|| {
        LodeError::IndexCorrupt(format!(
            "USN filename [{fn_offset}..{fn_end}] exceeds record length {}",
            rec.len()
        ))
    })?;

    let units = name_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]));
    let file_name = char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();

    Ok(ParsedUsnRecord {
        major_version,
        frn,
        parent_frn,
        usn,
        timestamp_ms: filetime_to_unix_ms(timestamp_raw),
        reason,
        file_attributes,
        file_name,
    })
}

#[derive(Debug, Clone)]
struct TrackedEntry {
    parent_frn: u128,
    name: String,
    is_dir: bool,
}

/// Tracks known FRN-to-parent relationships and pairs `RENAME_OLD_NAME` /
/// `RENAME_NEW_NAME` events into `NtfsWireChange` messages.
#[derive(Debug, Clone)]
pub struct UsnTracker {
    entries: HashMap<u128, TrackedEntry>,
    pending_renames: HashMap<u128, String>,
    root_frn: u128,
}

impl Default for UsnTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl UsnTracker {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            pending_renames: HashMap::new(),
            root_frn: NTFS_ROOT_FRN,
        }
    }

    pub fn with_root_frn(mut self, root_frn: u128) -> Self {
        self.root_frn = root_frn;
        self
    }

    pub fn insert_entry(
        &mut self,
        frn: u128,
        parent_frn: u128,
        name: String,
        is_dir: bool,
        _is_reparse: bool,
    ) {
        self.entries.insert(
            frn,
            TrackedEntry {
                parent_frn,
                name,
                is_dir,
            },
        );
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub fn resolve_path(
        &self,
        volume_prefix: &str,
        parent_frn: u128,
        name: &str,
    ) -> Option<String> {
        let prefix = volume_prefix.trim_end_matches(['\\', '/']);
        if self.is_root_frn(parent_frn) && name == "." {
            return Some(format!("{prefix}\\"));
        }

        let mut parts = vec![name];
        let mut visited = HashSet::new();
        let mut cur = parent_frn;

        for _ in 0..MAX_PATH_DEPTH {
            if self.is_root_frn(cur) {
                parts.reverse();
                return Some(format!("{prefix}\\{}", parts.join("\\")));
            }
            if !visited.insert(cur) {
                return None;
            }
            let entry = self.entries.get(&cur)?;
            if !entry.is_dir || entry.parent_frn == cur {
                return None;
            }
            parts.push(entry.name.as_str());
            cur = entry.parent_frn;
        }

        None
    }

    pub fn process_record(
        &mut self,
        volume_prefix: &str,
        rec: &ParsedUsnRecord,
    ) -> Vec<NtfsWireChange> {
        let mut events = Vec::new();
        let reason = rec.reason;

        if (reason & UsnReason::RENAME_OLD_NAME) != 0 {
            let old_path = self
                .resolve_path(volume_prefix, rec.parent_frn, &rec.file_name)
                .or_else(|| {
                    self.entries
                        .get(&rec.frn)
                        .and_then(|e| self.resolve_path(volume_prefix, e.parent_frn, &e.name))
                });
            if let Some(p) = old_path {
                self.pending_renames.insert(rec.frn, p);
            }
            if (reason & !UsnReason::RENAME_OLD_NAME) == 0 {
                return events;
            }
        }

        if (reason & UsnReason::FILE_DELETE) != 0 {
            let del_path = self
                .resolve_path(volume_prefix, rec.parent_frn, &rec.file_name)
                .or_else(|| {
                    self.entries
                        .get(&rec.frn)
                        .and_then(|e| self.resolve_path(volume_prefix, e.parent_frn, &e.name))
                });
            self.entries.remove(&rec.frn);
            self.pending_renames.remove(&rec.frn);
            if let Some(path) = del_path {
                events.push(NtfsWireChange::Delete { path });
            }
            return events;
        }

        self.insert_entry(
            rec.frn,
            rec.parent_frn,
            rec.file_name.clone(),
            rec.is_dir(),
            rec.is_reparse(),
        );
        let current_path = self.resolve_path(volume_prefix, rec.parent_frn, &rec.file_name);

        let build_record = |path: String| NtfsWireRecord {
            frn: rec.frn,
            parent_frn: rec.parent_frn,
            path,
            name: rec.file_name.clone(),
            size: 0,
            mtime_ms: rec.timestamp_ms,
            is_dir: rec.is_dir(),
            is_reparse: rec.is_reparse(),
            hardlink_count: 1,
        };

        let is_rename_new = (reason & UsnReason::RENAME_NEW_NAME) != 0;
        if is_rename_new {
            let old_path = self.pending_renames.remove(&rec.frn);
            if let Some(path) = current_path.clone() {
                let new_record = build_record(path);
                if let Some(old) = old_path {
                    events.push(NtfsWireChange::Rename {
                        old_path: old,
                        new_record,
                    });
                } else {
                    events.push(NtfsWireChange::Upsert(new_record));
                }
            }
        }

        if (reason & UsnReason::SECURITY_CHANGE) != 0
            && let Some(path) = current_path.clone()
        {
            events.push(NtfsWireChange::SecurityChanged { path });
        }

        const UPSERT_MASK: u32 = UsnReason::FILE_CREATE
            | UsnReason::DATA_OVERWRITE
            | UsnReason::DATA_EXTEND
            | UsnReason::DATA_TRUNCATION
            | UsnReason::HARD_LINK_CHANGE
            | UsnReason::CLOSE;

        if !is_rename_new
            && (reason & UPSERT_MASK) != 0
            && let Some(path) = current_path
        {
            events.push(NtfsWireChange::Upsert(build_record(path)));
        }

        events
    }

    fn is_root_frn(&self, frn: u128) -> bool {
        frn == self.root_frn || (frn & FRN_MASK_48) == self.root_frn
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> Result<u16> {
    let s = buf
        .get(off..off + 2)
        .ok_or_else(|| LodeError::IndexCorrupt("truncated u16 in USN record".into()))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Result<u32> {
    let s = buf
        .get(off..off + 4)
        .ok_or_else(|| LodeError::IndexCorrupt("truncated u32 in USN record".into()))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Result<u64> {
    let s = buf
        .get(off..off + 8)
        .ok_or_else(|| LodeError::IndexCorrupt("truncated u64 in USN record".into()))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_u128_le(buf: &[u8], off: usize) -> Result<u128> {
    let s = buf
        .get(off..off + 16)
        .ok_or_else(|| LodeError::IndexCorrupt("truncated u128 in USN record".into()))?;
    Ok(u128::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9], s[10], s[11], s[12], s[13],
        s[14], s[15],
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_usn_v2(
        frn: u64,
        parent_frn: u64,
        usn: i64,
        reason: u32,
        attrs: u32,
        name: &str,
    ) -> Vec<u8> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let fn_len = utf16.len() * 2;
        let rec_len = (USN_RECORD_V2_MIN_LEN + fn_len).next_multiple_of(8);
        let mut buf = vec![0u8; rec_len];
        buf[0..4].copy_from_slice(&(rec_len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&2u16.to_le_bytes());
        buf[8..16].copy_from_slice(&frn.to_le_bytes());
        buf[16..24].copy_from_slice(&parent_frn.to_le_bytes());
        buf[24..32].copy_from_slice(&usn.to_le_bytes());
        buf[40..44].copy_from_slice(&reason.to_le_bytes());
        buf[52..56].copy_from_slice(&attrs.to_le_bytes());
        buf[56..58].copy_from_slice(&(fn_len as u16).to_le_bytes());
        buf[58..60].copy_from_slice(&(USN_RECORD_V2_MIN_LEN as u16).to_le_bytes());
        for (i, u) in utf16.iter().enumerate() {
            buf[USN_RECORD_V2_MIN_LEN + i * 2..USN_RECORD_V2_MIN_LEN + i * 2 + 2]
                .copy_from_slice(&u.to_le_bytes());
        }
        buf
    }

    fn encode_usn_v3(
        frn: u128,
        parent_frn: u128,
        usn: i64,
        reason: u32,
        attrs: u32,
        name: &str,
    ) -> Vec<u8> {
        let utf16: Vec<u16> = name.encode_utf16().collect();
        let fn_len = utf16.len() * 2;
        let rec_len = (USN_RECORD_V3_MIN_LEN + fn_len).next_multiple_of(8);
        let mut buf = vec![0u8; rec_len];
        buf[0..4].copy_from_slice(&(rec_len as u32).to_le_bytes());
        buf[4..6].copy_from_slice(&3u16.to_le_bytes());
        buf[8..24].copy_from_slice(&frn.to_le_bytes());
        buf[24..40].copy_from_slice(&parent_frn.to_le_bytes());
        buf[40..48].copy_from_slice(&usn.to_le_bytes());
        buf[56..60].copy_from_slice(&reason.to_le_bytes());
        buf[68..72].copy_from_slice(&attrs.to_le_bytes());
        buf[72..74].copy_from_slice(&(fn_len as u16).to_le_bytes());
        buf[74..76].copy_from_slice(&(USN_RECORD_V3_MIN_LEN as u16).to_le_bytes());
        for (i, u) in utf16.iter().enumerate() {
            buf[USN_RECORD_V3_MIN_LEN + i * 2..USN_RECORD_V3_MIN_LEN + i * 2 + 2]
                .copy_from_slice(&u.to_le_bytes());
        }
        buf
    }

    #[test]
    fn parse_enum_and_journal_buffers_v2_and_v3() {
        let mut enum_buf = 99u64.to_le_bytes().to_vec();
        enum_buf.extend_from_slice(&encode_usn_v2(
            10,
            5,
            100,
            UsnReason::FILE_CREATE,
            0x20,
            "doc.txt",
        ));
        enum_buf.extend_from_slice(&encode_usn_v3(
            0x0001_0000_0000_0000_0000_0000_0000_000B,
            5,
            200,
            UsnReason::FILE_CREATE | UsnReason::CLOSE,
            FILE_ATTRIBUTE_DIRECTORY,
            "café",
        ));
        // Zero RecordLength acts as terminator.
        enum_buf.extend_from_slice(&0u32.to_le_bytes());

        let (next_frn, recs) = parse_usn_enum_buffer(&enum_buf).unwrap();
        assert_eq!(next_frn, 99);
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0].file_name, "doc.txt");
        assert_eq!(recs[0].major_version, 2);
        assert_eq!(recs[1].file_name, "café");
        assert_eq!(recs[1].major_version, 3);
        assert!(recs[1].is_dir());

        let mut jrnl_buf = 4096i64.to_le_bytes().to_vec();
        jrnl_buf.extend_from_slice(&encode_usn_v2(
            12,
            5,
            300,
            UsnReason::DATA_EXTEND,
            0x20,
            "log.txt",
        ));
        let (next_usn, jrecs) = parse_usn_journal_buffer(&jrnl_buf).unwrap();
        assert_eq!(next_usn, 4096);
        assert_eq!(jrecs.len(), 1);
        assert_eq!(jrecs[0].usn, 300);
    }

    #[test]
    fn reject_corrupt_and_odd_utf16_usn_buffers() {
        assert!(parse_usn_enum_buffer(&[0u8; 4]).is_err());
        assert!(parse_usn_journal_buffer(&[0u8; 7]).is_err());

        // Truncated record beyond buffer end.
        let mut trunc = 0u64.to_le_bytes().to_vec();
        trunc.extend_from_slice(&encode_usn_v2(
            1,
            5,
            1,
            UsnReason::FILE_CREATE,
            0x20,
            "abc.txt",
        ));
        trunc.pop();
        assert!(parse_usn_enum_buffer(&trunc).is_err());

        // Odd UTF-16LE filename byte length rejected.
        let mut odd = 0u64.to_le_bytes().to_vec();
        let mut rec = encode_usn_v2(1, 5, 1, UsnReason::FILE_CREATE, 0x20, "abcd");
        rec[56..58].copy_from_slice(&5u16.to_le_bytes());
        odd.extend_from_slice(&rec);
        assert!(parse_usn_journal_buffer(&odd).is_err());
    }

    #[test]
    fn tracker_handles_create_rename_security_hardlink_and_delete() {
        let mut tracker = UsnTracker::new();
        tracker.insert_entry(5, 5, ".".into(), true, false);
        tracker.insert_entry(6, 5, "Work".into(), true, false);

        // Create
        let evs = tracker.process_record(
            r"C:\",
            &ParsedUsnRecord {
                major_version: 2,
                frn: 20,
                parent_frn: 6,
                usn: 1,
                timestamp_ms: 1000,
                reason: UsnReason::FILE_CREATE,
                file_attributes: 0x20,
                file_name: "draft.txt".into(),
            },
        );
        assert_eq!(evs.len(), 1);
        assert!(matches!(
            &evs[0],
            NtfsWireChange::Upsert(r) if r.path == r"C:\Work\draft.txt"
        ));

        // Rename old -> new pairing
        let old_evs = tracker.process_record(
            r"C:\",
            &ParsedUsnRecord {
                major_version: 2,
                frn: 20,
                parent_frn: 6,
                usn: 2,
                timestamp_ms: 1001,
                reason: UsnReason::RENAME_OLD_NAME,
                file_attributes: 0x20,
                file_name: "draft.txt".into(),
            },
        );
        assert!(old_evs.is_empty());

        let new_evs = tracker.process_record(
            r"C:\",
            &ParsedUsnRecord {
                major_version: 2,
                frn: 20,
                parent_frn: 5,
                usn: 3,
                timestamp_ms: 1002,
                reason: UsnReason::RENAME_NEW_NAME | UsnReason::CLOSE,
                file_attributes: 0x20,
                file_name: "final.txt".into(),
            },
        );
        assert_eq!(new_evs.len(), 1);
        assert!(matches!(
            &new_evs[0],
            NtfsWireChange::Rename { old_path, new_record }
                if old_path == r"C:\Work\draft.txt" && new_record.path == r"C:\final.txt"
        ));

        // Security change
        let sec_evs = tracker.process_record(
            r"C:\",
            &ParsedUsnRecord {
                major_version: 2,
                frn: 6,
                parent_frn: 5,
                usn: 4,
                timestamp_ms: 1003,
                reason: UsnReason::SECURITY_CHANGE,
                file_attributes: FILE_ATTRIBUTE_DIRECTORY,
                file_name: "Work".into(),
            },
        );
        assert_eq!(
            sec_evs,
            vec![NtfsWireChange::SecurityChanged {
                path: r"C:\Work".into()
            }]
        );

        // Hard-link change emits Upsert
        let hl_evs = tracker.process_record(
            r"C:\",
            &ParsedUsnRecord {
                major_version: 2,
                frn: 20,
                parent_frn: 6,
                usn: 5,
                timestamp_ms: 1004,
                reason: UsnReason::HARD_LINK_CHANGE,
                file_attributes: 0x20,
                file_name: "alias.txt".into(),
            },
        );
        assert_eq!(hl_evs.len(), 1);
        assert!(matches!(
            &hl_evs[0],
            NtfsWireChange::Upsert(r) if r.path == r"C:\Work\alias.txt"
        ));

        // Delete
        let del_evs = tracker.process_record(
            r"C:\",
            &ParsedUsnRecord {
                major_version: 2,
                frn: 20,
                parent_frn: 6,
                usn: 6,
                timestamp_ms: 1005,
                reason: UsnReason::FILE_DELETE,
                file_attributes: 0x20,
                file_name: "alias.txt".into(),
            },
        );
        assert_eq!(
            del_evs,
            vec![NtfsWireChange::Delete {
                path: r"C:\Work\alias.txt".into()
            }]
        );
    }
}
