use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Dense internal document/file identifier shared between name and content indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct DocId(pub u32);

impl DocId {
    pub const NONE: Self = Self(u32::MAX);

    #[inline]
    pub fn is_none(self) -> bool {
        self.0 == u32::MAX
    }

    #[inline]
    pub fn is_some(self) -> bool {
        self.0 != u32::MAX
    }

    #[inline]
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

/// Identifies a configured index root / volume / WSL distro / network share.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SourceId(pub u16);

/// Origin kind of an indexed file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    Ntfs,
    Folder,
    Wsl,
    Network,
}

impl SourceKind {
    /// Returns true if this source counts as Windows-local (`source:win`).
    #[inline]
    pub fn is_windows_local(self) -> bool {
        matches!(self, Self::Ntfs | Self::Folder)
    }
}

/// Metadata stored per record in the name index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub doc_id: DocId,
    pub path: PathBuf,
    pub name: String,
    pub ext: String,
    pub size: u64,
    /// Modification time as Unix epoch milliseconds (signed for pre-1970 files).
    pub mtime_ms: i64,
    pub is_dir: bool,
    pub is_reparse: bool,
    pub is_stale: bool,
    pub source_id: SourceId,
    pub source_kind: SourceKind,
}

/// Raw record yielded by a `VolumeSource` or folder walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VolumeRecord {
    pub path: PathBuf,
    pub parent_path: Option<PathBuf>,
    pub name: String,
    pub size: u64,
    pub mtime_ms: i64,
    pub is_dir: bool,
    pub is_reparse: bool,
    pub source_id: SourceId,
    pub source_kind: SourceKind,
}

/// Location of a match within a file or extracted document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MatchLocation {
    Line { line: u32, col: u32 },
    PdfPage { page: u32 },
    XlsxCell { sheet: String, cell: String },
    PptxSlide { slide: u32 },
    Paragraph { index: u32 },
}

/// A single filename/path search hit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NameHit {
    pub doc_id: DocId,
    pub path: PathBuf,
    pub name: String,
    pub ext: String,
    pub size: u64,
    pub mtime_ms: i64,
    pub is_dir: bool,
    pub is_stale: bool,
    pub source_kind: SourceKind,
    pub score: u32,
}

/// One matching snippet inside a file's content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentMatch {
    pub location: MatchLocation,
    pub snippet: String,
    /// Byte offset inside `snippet` where the primary match starts.
    pub match_start: usize,
    /// Byte offset inside `snippet` where the primary match ends.
    pub match_end: usize,
}

/// A file matching a content query with one or more context snippets.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContentHit {
    pub doc_id: DocId,
    pub path: PathBuf,
    pub name: String,
    pub ext: String,
    pub size: u64,
    pub mtime_ms: i64,
    pub is_stale: bool,
    pub source_kind: SourceKind,
    pub score: u32,
    pub matches: Vec<ContentMatch>,
}

/// Combined search output with strictly separated Name and Content results.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SearchResponse {
    pub query: String,
    pub name_hits: Vec<NameHit>,
    pub name_total: usize,
    pub content_hits: Vec<ContentHit>,
    pub content_total: usize,
    pub elapsed_ms: f64,
}

/// Explicit reason a file was skipped or failed content extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    ExcludedByRule,
    BinaryFile,
    Encrypted,
    NoExtractableText,
    UnsupportedFormat,
    TooLarge,
    PermissionDenied,
    ParserTimeout,
    ParserCrash,
    Corrupt,
    SymlinkOrJunction,
    IoError,
}

/// Entry recorded in the diagnostics skip ledger so no missing result is a mystery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedEntry {
    pub path: PathBuf,
    pub reason: SkipReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Power state reported by `PowerMonitor` for background throttling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum PowerStatus {
    Ac,
    Battery { percent: u8 },
    Saver,
}

/// Incremental sync cursor persisted alongside snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub volume_id: String,
    pub journal_id: u64,
    pub cursor: u64,
}

/// Incremental filesystem change event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeEvent {
    Upsert(VolumeRecord),
    Rename {
        old_path: PathBuf,
        new_record: VolumeRecord,
    },
    Delete {
        path: PathBuf,
    },
    SecurityChanged {
        path: PathBuf,
    },
}

/// Outcome of attempting incremental catch-up from a saved `Checkpoint`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatchUpResult {
    UpToDate(Checkpoint),
    RescanRequired { reason: String },
}

/// Hard safety limits passed to document extractors and sandboxed parser workers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParserLimits {
    pub max_input_bytes: u64,
    pub max_decompressed_entry_bytes: u64,
    pub max_decompressed_total_bytes: u64,
    pub max_compression_ratio: u32,
    pub timeout_ms: u64,
    pub max_memory_bytes: u64,
}

impl Default for ParserLimits {
    fn default() -> Self {
        Self {
            max_input_bytes: 64 * 1024 * 1024,
            max_decompressed_entry_bytes: 64 * 1024 * 1024,
            max_decompressed_total_bytes: 128 * 1024 * 1024,
            max_compression_ratio: 100,
            timeout_ms: 10_000,
            max_memory_bytes: 256 * 1024 * 1024,
        }
    }
}

/// Extracted text span anchored to a logical document location.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedSpan {
    pub byte_offset: usize,
    pub location: MatchLocation,
}

/// Normalized output of extracting text from a file or document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedDocument {
    pub text: String,
    pub spans: Vec<ExtractedSpan>,
}

/// File size filter predicate (`size:` query filter).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SizeFilter {
    Eq(u64),
    Gt(u64),
    Ge(u64),
    Lt(u64),
    Le(u64),
    Range(u64, u64),
}

impl SizeFilter {
    #[inline]
    pub fn matches(self, size: u64) -> bool {
        match self {
            Self::Eq(v) => size == v,
            Self::Gt(v) => size > v,
            Self::Ge(v) => size >= v,
            Self::Lt(v) => size < v,
            Self::Le(v) => size <= v,
            Self::Range(lo, hi) => size >= lo && size <= hi,
        }
    }
}

/// File modification time filter predicate (`date:` / `modified:` query filter),
/// expressed in signed Unix epoch milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DateFilter {
    After(i64),
    Before(i64),
    Range(i64, i64),
}

impl DateFilter {
    #[inline]
    pub fn matches(self, mtime_ms: i64) -> bool {
        match self {
            Self::After(ts) => mtime_ms >= ts,
            Self::Before(ts) => mtime_ms <= ts,
            Self::Range(lo, hi) => mtime_ms >= lo && mtime_ms <= hi,
        }
    }
}
