use std::collections::HashMap;
use std::sync::Arc;

use lode_core::{ExtractedDocument, ParserLimits, SkipReason};

pub mod docx;
pub mod pdf;
pub mod plain_text;
pub mod pptx;
pub mod xlsx;
pub mod zip_guard;

pub use docx::DocxExtractor;
pub use pdf::PdfExtractor;
pub use plain_text::PlainTextExtractor;
pub use pptx::PptxExtractor;
pub use xlsx::XlsxExtractor;

const LEGACY_OFFICE_EXTENSIONS: &[&str] = &["doc", "xls", "ppt"];

/// Extensible contract for extracting searchable text from a file format.
pub trait DocumentExtractor: Send + Sync {
    fn id(&self) -> &'static str;
    fn extensions(&self) -> &'static [&'static str];
    fn extract(
        &self,
        input: &[u8],
        limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason>;
}

/// Explicitly rejects legacy binary Office formats (`.doc`, `.xls`, `.ppt`)
/// with [`SkipReason::UnsupportedFormat`].
pub struct LegacyOfficeExtractor;

impl DocumentExtractor for LegacyOfficeExtractor {
    fn id(&self) -> &'static str {
        "legacy-office"
    }

    fn extensions(&self) -> &'static [&'static str] {
        LEGACY_OFFICE_EXTENSIONS
    }

    fn extract(
        &self,
        _input: &[u8],
        _limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason> {
        Err(SkipReason::UnsupportedFormat)
    }
}

/// Returns `true` for structured document extensions handled by dedicated
/// extractors (PDF, OOXML, and legacy Office formats).
pub fn is_structured_doc_ext(ext: &str) -> bool {
    matches!(
        normalize_ext(ext).as_str(),
        "pdf" | "docx" | "xlsx" | "pptx" | "doc" | "xls" | "ppt"
    )
}

/// Maps normalized lowercase file extensions (without leading dot) to extractors.
pub struct ExtractorRegistry {
    by_ext: HashMap<String, Arc<dyn DocumentExtractor>>,
}

impl Default for ExtractorRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ExtractorRegistry {
    pub fn new() -> Self {
        Self {
            by_ext: HashMap::new(),
        }
    }

    pub fn with_defaults() -> Self {
        let mut registry = Self::new();
        registry.register(Arc::new(PlainTextExtractor));
        registry.register(Arc::new(PdfExtractor));
        registry.register(Arc::new(DocxExtractor));
        registry.register(Arc::new(XlsxExtractor));
        registry.register(Arc::new(PptxExtractor));
        registry.register(Arc::new(LegacyOfficeExtractor));
        registry
    }

    /// Registers an extractor for each of its declared extensions.
    ///
    /// Extensions are normalized case-insensitively without a leading dot.
    /// Later registrations override earlier ones for the same extension.
    pub fn register(&mut self, extractor: Arc<dyn DocumentExtractor>) {
        for ext in extractor.extensions() {
            self.by_ext
                .insert(normalize_ext(ext), Arc::clone(&extractor));
        }
    }

    pub fn extractor_for_ext(&self, ext: &str) -> Option<&dyn DocumentExtractor> {
        self.by_ext
            .get(&normalize_ext(ext))
            .map(|extractor| extractor.as_ref())
    }

    /// Extracts text using the registered extractor for `ext`, falling back to
    /// [`PlainTextExtractor`] for unregistered extensions.
    pub fn extract(
        &self,
        ext: &str,
        bytes: &[u8],
        limits: &ParserLimits,
    ) -> std::result::Result<ExtractedDocument, SkipReason> {
        match self.extractor_for_ext(ext) {
            Some(extractor) => extractor.extract(bytes, limits),
            None => PlainTextExtractor.extract(bytes, limits),
        }
    }
}

fn normalize_ext(ext: &str) -> String {
    ext.trim_start_matches('.').to_ascii_lowercase()
}
