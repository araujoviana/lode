//! Shared word-boundary and regex safety constants.

/// Maximum compiled NFA size per regex pattern (2 MiB).
pub const REGEX_SIZE_LIMIT: usize = 2 * 1024 * 1024;

/// Maximum lazy DFA cache size per regex pattern (512 KiB).
pub const REGEX_DFA_SIZE_LIMIT: usize = 512 * 1024;

/// Maximum AST nesting depth accepted by `regex-syntax`.
pub const REGEX_NEST_LIMIT: u32 = 64;

/// Returns true if `c` is an identifier/word character.
#[inline]
pub fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Returns true if `text[start..end]` starts and ends on whole-word boundaries.
///
/// Assumes `start` and `end` lie on valid UTF-8 character boundaries.
#[inline]
pub fn has_whole_word_boundary(text: &str, start: usize, end: usize) -> bool {
    let left_ok = text[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !is_word_char(c));
    let right_ok = text[end..].chars().next().is_none_or(|c| !is_word_char(c));
    left_ok && right_ok
}
