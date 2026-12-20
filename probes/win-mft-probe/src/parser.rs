use std::collections::{HashMap, HashSet};
use std::hash::Hash;

pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
pub const USN_REASON_FILE_CREATE: u32 = 0x0000_0100;
pub const USN_REASON_FILE_DELETE: u32 = 0x0000_0200;
pub const USN_REASON_RENAME_OLD_NAME: u32 = 0x0000_1000;
pub const USN_REASON_RENAME_NEW_NAME: u32 = 0x0000_2000;

const USN_RECORD_V2_HEADER_LEN: usize = 60;
const USN_RECORD_V3_HEADER_LEN: usize = 76;
const MAX_PATH_DEPTH: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUsnRecord {
    pub frn: u128,
    pub parent_frn: u128,
    pub usn: i64,
    pub reason: u32,
    pub file_attributes: u32,
    pub name: String,
    pub is_dir: bool,
    pub major_version: u16,
}

#[derive(Debug, Default)]
pub struct DirAclCache<K: Eq + Hash> {
    entries: HashMap<K, bool>,
    checked: u64,
    hits: u64,
    denied: u64,
}

impl<K: Eq + Hash> DirAclCache<K> {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            checked: 0,
            hits: 0,
            denied: 0,
        }
    }

    pub fn get_or_check<F>(&mut self, key: K, check: F) -> bool
    where
        F: FnOnce() -> bool,
    {
        if let Some(&allowed) = self.entries.get(&key) {
            self.hits += 1;
            return allowed;
        }
        let allowed = check();
        self.checked += 1;
        if !allowed {
            self.denied += 1;
        }
        self.entries.insert(key, allowed);
        allowed
    }

    pub fn checked(&self) -> u64 {
        self.checked
    }

    pub fn hits(&self) -> u64 {
        self.hits
    }

    pub fn denied(&self) -> u64 {
        self.denied
    }

    #[allow(dead_code)]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn hit_rate(&self) -> f64 {
        let total = self.checked + self.hits;
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

fn read_u16_le(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes: [u8; 2] = buf.get(offset..offset + 2)?.try_into().ok()?;
    Some(u16::from_le_bytes(bytes))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Option<u32> {
    let bytes: [u8; 4] = buf.get(offset..offset + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Option<u64> {
    let bytes: [u8; 8] = buf.get(offset..offset + 8)?.try_into().ok()?;
    Some(u64::from_le_bytes(bytes))
}

fn read_i64_le(buf: &[u8], offset: usize) -> Option<i64> {
    let bytes: [u8; 8] = buf.get(offset..offset + 8)?.try_into().ok()?;
    Some(i64::from_le_bytes(bytes))
}

fn read_u128_le(buf: &[u8], offset: usize) -> Option<u128> {
    let bytes: [u8; 16] = buf.get(offset..offset + 16)?.try_into().ok()?;
    Some(u128::from_le_bytes(bytes))
}

fn decode_utf16le_name(
    rec: &[u8],
    name_offset: usize,
    name_len: usize,
    min_header_len: usize,
) -> Option<String> {
    if name_offset < min_header_len || !name_len.is_multiple_of(2) {
        return None;
    }
    let end = name_offset.checked_add(name_len)?;
    let name_bytes = rec.get(name_offset..end)?;
    let utf16 = name_bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk));
    Some(String::from_utf16_lossy(&utf16.collect::<Vec<u16>>()))
}

fn parse_single_record(rec: &[u8]) -> Option<ParsedUsnRecord> {
    let major = read_u16_le(rec, 4)?;
    match major {
        2 => {
            if rec.len() < USN_RECORD_V2_HEADER_LEN {
                return None;
            }
            let frn = u128::from(read_u64_le(rec, 8)?);
            let parent_frn = u128::from(read_u64_le(rec, 16)?);
            let usn = read_i64_le(rec, 24)?;
            let reason = read_u32_le(rec, 40)?;
            let file_attributes = read_u32_le(rec, 52)?;
            let name_len = usize::from(read_u16_le(rec, 56)?);
            let name_offset = usize::from(read_u16_le(rec, 58)?);
            let name = decode_utf16le_name(rec, name_offset, name_len, USN_RECORD_V2_HEADER_LEN)?;
            Some(ParsedUsnRecord {
                frn,
                parent_frn,
                usn,
                reason,
                file_attributes,
                name,
                is_dir: (file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
                major_version: 2,
            })
        }
        3 => {
            if rec.len() < USN_RECORD_V3_HEADER_LEN {
                return None;
            }
            let frn = read_u128_le(rec, 8)?;
            let parent_frn = read_u128_le(rec, 24)?;
            let usn = read_i64_le(rec, 40)?;
            let reason = read_u32_le(rec, 56)?;
            let file_attributes = read_u32_le(rec, 68)?;
            let name_len = usize::from(read_u16_le(rec, 72)?);
            let name_offset = usize::from(read_u16_le(rec, 74)?);
            let name = decode_utf16le_name(rec, name_offset, name_len, USN_RECORD_V3_HEADER_LEN)?;
            Some(ParsedUsnRecord {
                frn,
                parent_frn,
                usn,
                reason,
                file_attributes,
                name,
                is_dir: (file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0,
                major_version: 3,
            })
        }
        _ => None,
    }
}

fn parse_usn_buffer(buf: &[u8]) -> (i64, Vec<ParsedUsnRecord>) {
    let Some(next_token) = read_i64_le(buf, 0) else {
        return (0, Vec::new());
    };

    let mut records = Vec::new();
    let mut offset = 8usize;

    while offset < buf.len() {
        let Some(rec_len_u32) = read_u32_le(buf, offset) else {
            break;
        };
        let rec_len = rec_len_u32 as usize;
        if rec_len < 8 {
            break;
        }
        let Some(end) = offset.checked_add(rec_len) else {
            break;
        };
        let Some(rec) = buf.get(offset..end) else {
            break;
        };
        if let Some(parsed) = parse_single_record(rec) {
            records.push(parsed);
        }
        offset = end;
    }

    (next_token, records)
}

/// Parses a buffer returned by `FSCTL_ENUM_USN_DATA` (leading 8-byte next FRN token
/// followed by packed `USN_RECORD_V2` / `USN_RECORD_V3` entries).
pub fn parse_usn_enum_buffer(buf: &[u8]) -> (i64, Vec<ParsedUsnRecord>) {
    parse_usn_buffer(buf)
}

/// Parses a buffer returned by `FSCTL_READ_USN_JOURNAL` (leading 8-byte next USN
/// followed by packed `USN_RECORD_V2` / `USN_RECORD_V3` entries).
pub fn parse_usn_journal_buffer(buf: &[u8]) -> (i64, Vec<ParsedUsnRecord>) {
    parse_usn_buffer(buf)
}

/// Resolves an FRN into a full path using `frn_map` (`frn -> (parent_frn, name, is_dir)`).
///
/// Returns `None` if `frn` is missing, if a cycle is encountered, or if depth exceeds 512.
pub fn resolve_path(
    frn_map: &HashMap<u128, (u128, String, bool)>,
    volume_prefix: &str,
    frn: u128,
) -> Option<String> {
    if !frn_map.contains_key(&frn) {
        return None;
    }

    let mut visited = HashSet::new();
    let mut parts = Vec::new();
    let mut current = frn;

    let prefix = volume_prefix.trim_end_matches('\\');
    while let Some((parent, name, _is_dir)) = frn_map.get(&current) {
        if *parent == current {
            // Self-parenting NTFS root directory (e.g. FRN 5) terminates path resolution.
            if parts.is_empty() {
                return Some(format!("{prefix}\\"));
            }
            break;
        }
        if parts.len() >= MAX_PATH_DEPTH {
            return None;
        }
        if !visited.insert(current) {
            return None;
        }
        parts.push(name.as_str());
        current = *parent;
    }

    parts.reverse();
    Some(format!("{prefix}\\{}", parts.join("\\")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode_utf16le(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for unit in s.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    fn build_v2_record(
        frn: u64,
        parent_frn: u64,
        usn: i64,
        reason: u32,
        attrs: u32,
        name: &str,
    ) -> Vec<u8> {
        let name_bytes = encode_utf16le(name);
        let raw_len = USN_RECORD_V2_HEADER_LEN + name_bytes.len();
        let aligned_len = (raw_len + 7) & !7;
        let mut rec = vec![0u8; aligned_len];
        rec[0..4].copy_from_slice(&(aligned_len as u32).to_le_bytes());
        rec[4..6].copy_from_slice(&2u16.to_le_bytes());
        rec[6..8].copy_from_slice(&0u16.to_le_bytes());
        rec[8..16].copy_from_slice(&frn.to_le_bytes());
        rec[16..24].copy_from_slice(&parent_frn.to_le_bytes());
        rec[24..32].copy_from_slice(&usn.to_le_bytes());
        rec[40..44].copy_from_slice(&reason.to_le_bytes());
        rec[52..56].copy_from_slice(&attrs.to_le_bytes());
        rec[56..58].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        rec[58..60].copy_from_slice(&(USN_RECORD_V2_HEADER_LEN as u16).to_le_bytes());
        rec[USN_RECORD_V2_HEADER_LEN..raw_len].copy_from_slice(&name_bytes);
        rec
    }

    fn build_v3_record(
        frn: u128,
        parent_frn: u128,
        usn: i64,
        reason: u32,
        attrs: u32,
        name: &str,
    ) -> Vec<u8> {
        let name_bytes = encode_utf16le(name);
        let raw_len = USN_RECORD_V3_HEADER_LEN + name_bytes.len();
        let aligned_len = (raw_len + 7) & !7;
        let mut rec = vec![0u8; aligned_len];
        rec[0..4].copy_from_slice(&(aligned_len as u32).to_le_bytes());
        rec[4..6].copy_from_slice(&3u16.to_le_bytes());
        rec[6..8].copy_from_slice(&0u16.to_le_bytes());
        rec[8..24].copy_from_slice(&frn.to_le_bytes());
        rec[24..40].copy_from_slice(&parent_frn.to_le_bytes());
        rec[40..48].copy_from_slice(&usn.to_le_bytes());
        rec[56..60].copy_from_slice(&reason.to_le_bytes());
        rec[68..72].copy_from_slice(&attrs.to_le_bytes());
        rec[72..74].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        rec[74..76].copy_from_slice(&(USN_RECORD_V3_HEADER_LEN as u16).to_le_bytes());
        rec[USN_RECORD_V3_HEADER_LEN..raw_len].copy_from_slice(&name_bytes);
        rec
    }

    #[test]
    fn parses_mixed_v2_and_v3_enum_buffer_with_unicode_names() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&0x1234_5678i64.to_le_bytes());
        buf.extend_from_slice(&build_v2_record(
            42,
            5,
            1000,
            USN_REASON_FILE_CREATE,
            FILE_ATTRIBUTE_DIRECTORY,
            "Projetos",
        ));
        buf.extend_from_slice(&build_v3_record(
            0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
            42,
            2048,
            USN_REASON_RENAME_NEW_NAME,
            0x20,
            "café-日本語.txt",
        ));

        let (next, records) = parse_usn_enum_buffer(&buf);
        assert_eq!(next, 0x1234_5678);
        assert_eq!(records.len(), 2);

        assert_eq!(
            records[0],
            ParsedUsnRecord {
                frn: 42,
                parent_frn: 5,
                usn: 1000,
                reason: USN_REASON_FILE_CREATE,
                file_attributes: FILE_ATTRIBUTE_DIRECTORY,
                name: "Projetos".to_string(),
                is_dir: true,
                major_version: 2,
            }
        );
        assert_eq!(
            records[1],
            ParsedUsnRecord {
                frn: 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
                parent_frn: 42,
                usn: 2048,
                reason: USN_REASON_RENAME_NEW_NAME,
                file_attributes: 0x20,
                name: "café-日本語.txt".to_string(),
                is_dir: false,
                major_version: 3,
            }
        );
    }

    #[test]
    fn parses_journal_buffer_and_skips_bad_offsets_and_unknown_versions() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&999_999i64.to_le_bytes());

        // Bad offset (points inside header).
        let mut bad_offset = build_v2_record(1, 5, 10, USN_REASON_FILE_CREATE, 0, "bad");
        bad_offset[58..60].copy_from_slice(&12u16.to_le_bytes());
        buf.extend_from_slice(&bad_offset);

        // Name length extends past record end.
        let mut bad_len = build_v3_record(2, 5, 11, USN_REASON_FILE_DELETE, 0, "oob");
        bad_len[72..74].copy_from_slice(&400u16.to_le_bytes());
        buf.extend_from_slice(&bad_len);

        // Odd UTF-16 byte length.
        let mut odd_len = build_v2_record(3, 5, 12, USN_REASON_FILE_CREATE, 0, "odd!");
        odd_len[56..58].copy_from_slice(&3u16.to_le_bytes());
        buf.extend_from_slice(&odd_len);

        // Unknown major version 4.
        let mut unknown = vec![0u8; 32];
        unknown[0..4].copy_from_slice(&32u32.to_le_bytes());
        unknown[4..6].copy_from_slice(&4u16.to_le_bytes());
        buf.extend_from_slice(&unknown);

        // Valid trailing record must still parse cleanly.
        buf.extend_from_slice(&build_v2_record(
            4,
            5,
            13,
            USN_REASON_FILE_DELETE,
            0,
            "good.rs",
        ));

        let (next_usn, records) = parse_usn_journal_buffer(&buf);
        assert_eq!(next_usn, 999_999);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "good.rs");
        assert_eq!(records[0].frn, 4);
    }

    #[test]
    fn handles_empty_and_truncated_buffers_safely() {
        assert_eq!(parse_usn_enum_buffer(&[]), (0, Vec::new()));
        assert_eq!(parse_usn_enum_buffer(&[1, 2, 3, 4]), (0, Vec::new()));

        let mut buf = Vec::new();
        buf.extend_from_slice(&77i64.to_le_bytes());
        let valid = build_v2_record(10, 5, 50, USN_REASON_FILE_CREATE, 0, "ok.txt");
        buf.extend_from_slice(&valid);
        // Append truncated second record.
        let truncated = build_v3_record(11, 5, 51, USN_REASON_FILE_CREATE, 0, "truncated.txt");
        buf.extend_from_slice(&truncated[..truncated.len() - 4]);

        let (next, records) = parse_usn_enum_buffer(&buf);
        assert_eq!(next, 77);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].name, "ok.txt");

        // Zero record length must break instead of looping forever.
        let mut zero_len = Vec::new();
        zero_len.extend_from_slice(&88i64.to_le_bytes());
        zero_len.extend_from_slice(&0u32.to_le_bytes());
        zero_len.extend_from_slice(&[0u8; 16]);
        assert_eq!(parse_usn_journal_buffer(&zero_len), (88, Vec::new()));
    }

    #[test]
    fn resolves_paths_and_protects_against_cycles_and_excess_depth() {
        let mut map = HashMap::new();
        map.insert(10, (5, "Users".to_string(), true));
        map.insert(20, (10, "Alice".to_string(), true));
        map.insert(30, (20, "notes.txt".to_string(), false));

        assert_eq!(
            resolve_path(&map, "C:\\", 30).as_deref(),
            Some("C:\\Users\\Alice\\notes.txt")
        );
        assert_eq!(
            resolve_path(&map, "C:", 30).as_deref(),
            Some("C:\\Users\\Alice\\notes.txt")
        );
        assert_eq!(resolve_path(&map, "C:", 999), None);

        // Self-parenting NTFS root directory terminates cleanly (does not fail as cycle).
        map.insert(100, (100, ".".to_string(), true));
        map.insert(101, (100, "Users".to_string(), true));
        assert_eq!(resolve_path(&map, "C:", 100), Some("C:\\".to_string()));
        assert_eq!(resolve_path(&map, "C:", 101), Some("C:\\Users".to_string()));

        // Multi-node cycle.
        map.insert(200, (201, "a".to_string(), true));
        map.insert(201, (202, "b".to_string(), true));
        map.insert(202, (200, "c".to_string(), true));
        assert_eq!(resolve_path(&map, "C:", 200), None);

        // Depth > 512.
        let mut deep = HashMap::new();
        for i in 1u128..=513 {
            deep.insert(i, (i - 1, format!("d{i}"), true));
        }
        assert_eq!(resolve_path(&deep, "C:", 513), None);
        assert!(resolve_path(&deep, "C:", 512).is_some());
    }

    #[test]
    fn dir_acl_cache_memoizes_and_tracks_stats() {
        let mut cache = DirAclCache::new();
        assert_eq!(cache.hit_rate(), 0.0);

        let mut calls = 0u32;
        assert!(cache.get_or_check(10u128, || {
            calls += 1;
            true
        }));
        assert!(!cache.get_or_check(20u128, || {
            calls += 1;
            false
        }));
        assert!(cache.get_or_check(10u128, || {
            calls += 1;
            false
        }));
        assert!(!cache.get_or_check(20u128, || {
            calls += 1;
            true
        }));

        assert_eq!(calls, 2);
        assert_eq!(cache.len(), 2);
        assert!(!cache.is_empty());
        assert_eq!(cache.checked(), 2);
        assert_eq!(cache.hits(), 2);
        assert_eq!(cache.denied(), 1);
        assert!((cache.hit_rate() - 0.5).abs() < f64::EPSILON);
    }
}
