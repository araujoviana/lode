pub mod error;
pub mod traits;
pub mod trigram;
pub mod types;

pub use error::{LodeError, Result};
pub use traits::{
    AclChecker, AllowAllAclChecker, AlwaysAcPowerMonitor, ChangeStream, ParserSandbox,
    PowerMonitor, VolumeSource,
};
pub use trigram::{TrigramPlan, fold_ascii_lower, pack_trigram, pack_trigram_lower};
pub use types::{
    CatchUpResult, ChangeEvent, Checkpoint, ContentHit, ContentMatch, DocId, ExtractedDocument,
    ExtractedSpan, FileMeta, MatchLocation, NameHit, ParserLimits, PowerStatus, SearchResponse,
    SkipReason, SkippedEntry, SourceId, SourceKind, VolumeRecord,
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
}
