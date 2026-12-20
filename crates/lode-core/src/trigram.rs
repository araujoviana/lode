//! Shared trigram packing and query-plan primitives used by both `lode-query`
//! and `lode-content-index`.
//!
//! The `TrigramPlan` decomposition concept is adapted from `microsoft/tgrep`
//! (MIT License, copyright Microsoft Corporation / Shengyu Fu).

/// Pack three bytes into a collision-free 24-bit trigram packed into a `u32`.
#[inline]
pub fn pack_trigram(a: u8, b: u8, c: u8) -> u32 {
    ((a as u32) << 16) | ((b as u32) << 8) | (c as u32)
}

/// ASCII-only lowercase fold matching index-time trigram extraction.
///
/// Non-ASCII bytes are left untouched so UTF-8 byte sequences remain intact
/// and case-insensitive index lookups are always sound (never drop matches).
#[inline]
pub fn fold_ascii_lower(b: u8) -> u8 {
    b.to_ascii_lowercase()
}

/// Pack three bytes into an ASCII-lowercased trigram.
#[inline]
pub fn pack_trigram_lower(a: u8, b: u8, c: u8) -> u32 {
    pack_trigram(
        fold_ascii_lower(a),
        fold_ascii_lower(b),
        fold_ascii_lower(c),
    )
}

/// Boolean plan over packed trigrams used to narrow candidate documents before
/// exact verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrigramPlan {
    /// Every trigram in the list must be present in the document.
    And(Vec<u32>),
    /// Every child plan must match the document.
    All(Vec<TrigramPlan>),
    /// At least one child plan must match the document.
    Or(Vec<TrigramPlan>),
    /// No safe trigram narrowing is possible; caller must scan all documents.
    MatchAll,
}

impl TrigramPlan {
    #[inline]
    pub fn is_match_all(&self) -> bool {
        matches!(self, Self::MatchAll)
    }

    /// Combine plans with logical AND, dropping redundant `MatchAll` clauses.
    pub fn and_all(plans: Vec<TrigramPlan>) -> Self {
        let mut out = Vec::new();
        for p in plans {
            if !p.is_match_all() {
                out.push(p);
            }
        }
        match out.len() {
            0 => Self::MatchAll,
            1 => out.pop().unwrap(),
            _ => Self::All(out),
        }
    }

    /// Combine plans with logical OR; any `MatchAll` absorbs the whole plan.
    pub fn or_all(plans: Vec<TrigramPlan>) -> Self {
        let mut out = Vec::new();
        for p in plans {
            if p.is_match_all() {
                return Self::MatchAll;
            }
            out.push(p);
        }
        match out.len() {
            0 => Self::MatchAll,
            1 => out.pop().unwrap(),
            _ => Self::Or(out),
        }
    }
}
