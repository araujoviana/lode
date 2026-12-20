use crate::types::SkipReason;

#[derive(Debug, thiserror::Error)]
pub enum LodeError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("query parse error: {0}")]
    QueryParse(String),

    #[error("invalid regex pattern '{pattern}': {message}")]
    InvalidRegex { pattern: String, message: String },

    #[error("index is corrupt: {0}")]
    IndexCorrupt(String),

    #[error("skipped: {0:?}")]
    Skipped(SkipReason),

    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, LodeError>;
