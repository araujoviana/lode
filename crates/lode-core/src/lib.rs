pub mod error;
pub mod fs_util;
pub mod text;
pub mod traits;
pub mod trigram;
pub mod types;
pub mod varint;

pub use error::{LodeError, Result};
pub use fs_util::{atomic_write_file, ensure_private_dir};
pub use text::{
    REGEX_DFA_SIZE_LIMIT, REGEX_NEST_LIMIT, REGEX_SIZE_LIMIT, has_whole_word_boundary, is_word_char,
};
pub use traits::{
    AclChecker, AllowAllAclChecker, AlwaysAcPowerMonitor, ChangeStream, ParserSandbox,
    PowerMonitor, VolumeSource,
};
pub use trigram::{TrigramPlan, fold_ascii_lower, pack_trigram, pack_trigram_lower};
pub use types::{
    CatchUpResult, ChangeEvent, Checkpoint, ContentHit, ContentMatch, DateFilter, DocId,
    ExtractedDocument, ExtractedSpan, FileMeta, MatchLocation, NameHit, ParserLimits, PowerStatus,
    SearchResponse, SizeFilter, SkipReason, SkippedEntry, SourceId, SourceKind, VolumeRecord,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn doc_id_sentinel_helpers() {
        assert!(DocId::NONE.is_none());
        assert!(!DocId::NONE.is_some());
        let id = DocId(42);
        assert!(id.is_some());
        assert_eq!(id.index(), 42);
    }

    #[test]
    fn source_kind_windows_local() {
        assert!(SourceKind::Ntfs.is_windows_local());
        assert!(SourceKind::Folder.is_windows_local());
        assert!(!SourceKind::Wsl.is_windows_local());
        assert!(!SourceKind::Network.is_windows_local());
    }

    #[test]
    fn trigram_packing_and_ascii_folding() {
        assert_eq!(pack_trigram(b'a', b'b', b'c'), 0x0061_6263);
        assert_eq!(
            pack_trigram_lower(b'A', b'B', b'C'),
            pack_trigram(b'a', b'b', b'c')
        );
        // Non-ASCII bytes remain unchanged
        assert_eq!(fold_ascii_lower(0xC3), 0xC3);
    }

    #[test]
    fn trigram_plan_combinators() {
        assert_eq!(TrigramPlan::and_all(vec![]), TrigramPlan::MatchAll);
        assert_eq!(
            TrigramPlan::and_all(vec![TrigramPlan::MatchAll, TrigramPlan::And(vec![1])]),
            TrigramPlan::And(vec![1])
        );
        assert_eq!(
            TrigramPlan::or_all(vec![TrigramPlan::And(vec![1]), TrigramPlan::MatchAll]),
            TrigramPlan::MatchAll
        );
    }

    #[test]
    fn search_response_serde_roundtrip() {
        let resp = SearchResponse {
            query: "invoice".into(),
            name_hits: vec![NameHit {
                doc_id: DocId(1),
                path: PathBuf::from("docs/invoice.pdf"),
                name: "invoice.pdf".into(),
                ext: "pdf".into(),
                size: 1024,
                mtime_ms: 1_760_000_000_000,
                is_dir: false,
                is_stale: false,
                source_kind: SourceKind::Folder,
                score: 100,
            }],
            name_total: 1,
            content_hits: vec![ContentHit {
                doc_id: DocId(2),
                path: PathBuf::from("notes.txt"),
                name: "notes.txt".into(),
                ext: "txt".into(),
                size: 256,
                mtime_ms: 1_760_000_000_000,
                is_stale: false,
                source_kind: SourceKind::Folder,
                score: 50,
                matches: vec![ContentMatch {
                    location: MatchLocation::Line { line: 3, col: 5 },
                    snippet: "see invoice total".into(),
                    match_start: 4,
                    match_end: 11,
                }],
            }],
            content_total: 1,
            elapsed_ms: 1.25,
        };
        let json = serde_json::to_string(&resp).expect("serialize");
        let back: SearchResponse = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, resp);
    }

    #[test]
    fn default_mocks_behave_as_expected() {
        let acl = AllowAllAclChecker;
        assert!(acl.can_list_dir("C:\\").unwrap());
        assert!(acl.can_read_file("C:\\a.txt").unwrap());
        let pwr = AlwaysAcPowerMonitor;
        assert_eq!(pwr.status(), PowerStatus::Ac);
    }

    #[test]
    fn varint_roundtrip_and_corruption_guards() {
        use crate::varint::*;
        let mut buf = Vec::new();
        for &v in &[0u32, 1, 127, 128, 16_384, u32::MAX - 1, u32::MAX] {
            write_varint(&mut buf, v);
        }
        let mut pos = 0;
        for &v in &[0u32, 1, 127, 128, 16_384, u32::MAX - 1, u32::MAX] {
            assert_eq!(read_varint(&buf, &mut pos), Some(v));
        }
        assert_eq!(pos, buf.len());
        // Truncated varint
        assert_eq!(read_varint(&[0x80], &mut 0), None);
        // Overflowing 32-bit varint
        assert_eq!(read_varint(&[0xFF, 0xFF, 0xFF, 0xFF, 0x10], &mut 0), None);
        // Delta decode + intersect + union
        let mut enc = Vec::new();
        write_varint(&mut enc, 2);
        write_varint(&mut enc, 3); // 5
        write_varint(&mut enc, 5); // 10
        assert_eq!(decode_postings(&enc), Some(vec![2, 5, 10]));
        assert_eq!(
            intersect_sorted_with_encoded(&[1, 5, 10, 99], &enc),
            Some(vec![5, 10])
        );
        assert_eq!(intersect_sorted(&[1, 3, 5], &[3, 4, 5, 6]), vec![3, 5]);
        assert_eq!(union_sorted(&[1, 3, 5], &[3, 4, 6]), vec![1, 3, 4, 5, 6]);
    }

    #[test]
    fn word_boundary_and_atomic_write() {
        assert!(has_whole_word_boundary("a index b", 2, 7));
        assert!(!has_whole_word_boundary("reindex", 2, 7));
        assert!(!has_whole_word_boundary("index_1", 0, 5));

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("snap.bin");
        use std::io::Write;
        atomic_write_file(&target, |f| {
            f.write_all(b"v1")?;
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read(&target).unwrap(), b"v1");

        // Failing write leaves previous file completely intact
        let res = atomic_write_file(&target, |f| {
            f.write_all(b"partial")?;
            Err(LodeError::Other("simulated crash".into()))
        });
        assert!(res.is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"v1");

        let priv_dir = dir.path().join("private");
        ensure_private_dir(&priv_dir).unwrap();
        assert!(priv_dir.is_dir());
    }

    #[test]
    fn size_and_date_filter_predicates() {
        assert!(SizeFilter::Eq(10).matches(10));
        assert!(!SizeFilter::Eq(10).matches(11));
        assert!(SizeFilter::Gt(10).matches(11));
        assert!(SizeFilter::Ge(10).matches(10));
        assert!(SizeFilter::Lt(10).matches(9));
        assert!(SizeFilter::Le(10).matches(10));
        assert!(SizeFilter::Range(5, 10).matches(7));
        assert!(!SizeFilter::Range(5, 10).matches(11));

        assert!(DateFilter::After(100).matches(100));
        assert!(!DateFilter::After(100).matches(99));
        assert!(DateFilter::Before(100).matches(100));
        assert!(DateFilter::Range(50, 100).matches(75));
        assert!(!DateFilter::Range(50, 100).matches(101));
    }
}
