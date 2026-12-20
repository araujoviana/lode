//! Pure-Rust formatting helpers for file sizes, UTC timestamps, source/location
//! badges, and preview models.

use lode_core::{ContentHit, MatchLocation, NameHit, SourceKind};

const MS_PER_DAY: i128 = 86_400_000;
const MS_PER_MINUTE: i128 = 60_000;

/// Formats a byte count into a human-readable IEC unit (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
#[must_use]
pub fn format_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    if bytes < 1024 {
        format!("{bytes} B")
    } else {
        let val = bytes as f64;
        if val < MIB {
            format!("{:.1} KiB", val / KIB)
        } else if val < GIB {
            format!("{:.1} MiB", val / MIB)
        } else if val < TIB {
            format!("{:.1} GiB", val / GIB)
        } else {
            format!("{:.1} TiB", val / TIB)
        }
    }
}

/// Formats signed Unix epoch milliseconds as UTC `YYYY-MM-DD HH:MM` using
/// Howard Hinnant's `civil_from_days` algorithm without external date crates.
///
/// Safely handles zero, negative (pre-1970), and extreme `i64::MIN`/`i64::MAX`
/// timestamps without panicking or overflowing.
#[must_use]
pub fn format_timestamp_ms(ms: i64) -> String {
    let ms128 = i128::from(ms);
    let days = ms128.div_euclid(MS_PER_DAY);
    let rem_ms = ms128.rem_euclid(MS_PER_DAY);
    let total_minutes = rem_ms / MS_PER_MINUTE;
    let hour = (total_minutes / 60) as u32;
    let minute = (total_minutes % 60) as u32;

    let (year, month, day) = civil_from_days(days);
    if year < 0 {
        format!("-{:04}-{month:02}-{day:02} {hour:02}:{minute:02}", -year)
    } else {
        format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}")
    }
}

/// Converts days since `1970-01-01` to `(year, month, day)` in the proleptic
/// Gregorian calendar (Howard Hinnant's `civil_from_days`).
fn civil_from_days(days: i128) -> (i128, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    (year, m as u32, d as u32)
}

/// Formats a [`MatchLocation`] into a concise UI badge label.
#[must_use]
pub fn format_location_badge(loc: &MatchLocation) -> String {
    match loc {
        MatchLocation::Line { line, col } => format!("Line {line}:{col}"),
        MatchLocation::PdfPage { page } => format!("Page {page}"),
        MatchLocation::XlsxCell { sheet, cell } => format!("{sheet}!{cell}"),
        MatchLocation::PptxSlide { slide } => format!("Slide {slide}"),
        MatchLocation::Paragraph { index } => format!("¶ {index}"),
    }
}

/// Formats a [`SourceKind`] and staleness flag into a source badge (`Win`, `WSL`, `Net` + optional ` (stale)`).
#[must_use]
pub fn format_source_badge(kind: SourceKind, is_stale: bool) -> String {
    let base = match kind {
        SourceKind::Ntfs | SourceKind::Folder => "Win",
        SourceKind::Wsl => "WSL",
        SourceKind::Network => "Net",
    };
    if is_stale {
        format!("{base} (stale)")
    } else {
        base.to_string()
    }
}

/// Byte offset range `[start, end)` within a [`PreviewLine`]'s UTF-8 `text`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HighlightRange {
    pub start: usize,
    pub end: usize,
}

impl HighlightRange {
    /// Clamps `[start, end)` to valid UTF-8 char boundaries inside `text`.
    /// Returns `None` if the resulting range is empty.
    #[must_use]
    pub fn bounded(text: &str, start: usize, end: usize) -> Option<Self> {
        let len = text.len();
        let mut s = start.min(len);
        let mut e = end.min(len);
        while s > 0 && !text.is_char_boundary(s) {
            s -= 1;
        }
        while e < len && !text.is_char_boundary(e) {
            e += 1;
        }
        (s < e).then_some(Self { start: s, end: e })
    }
}

/// Single line inside a [`PreviewModel`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewLine {
    pub badge: Option<String>,
    pub text: String,
    pub highlights: Vec<HighlightRange>,
}

/// Structured preview data rendered in the right-hand preview pane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewModel {
    pub title: String,
    pub path: String,
    pub metadata: String,
    pub lines: Vec<PreviewLine>,
}

impl PreviewModel {
    /// Renders the preview into plain text for clipboard/diagnostics or headless assertions.
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.title);
        out.push('\n');
        out.push_str(&self.path);
        out.push('\n');
        out.push_str(&self.metadata);
        for line in &self.lines {
            out.push('\n');
            if let Some(ref badge) = line.badge {
                out.push('[');
                out.push_str(badge);
                out.push_str("] ");
            }
            out.push_str(&line.text);
        }
        out
    }
}

/// Builds a [`PreviewModel`] for a content search hit.
#[must_use]
pub fn format_content_preview(hit: &ContentHit) -> PreviewModel {
    let source = format_source_badge(hit.source_kind, hit.is_stale);
    let size = format_size(hit.size);
    let mtime = format_timestamp_ms(hit.mtime_ms);
    let match_label = if hit.matches.len() == 1 {
        "1 match".to_string()
    } else {
        format!("{} matches", hit.matches.len())
    };
    let metadata = format!("{source} | {size} | {mtime} | {match_label}");

    let lines = hit
        .matches
        .iter()
        .map(|m| {
            let highlights = HighlightRange::bounded(&m.snippet, m.match_start, m.match_end)
                .into_iter()
                .collect();
            PreviewLine {
                badge: Some(format_location_badge(&m.location)),
                text: m.snippet.clone(),
                highlights,
            }
        })
        .collect();

    PreviewModel {
        title: hit.name.clone(),
        path: hit.path.to_string_lossy().into_owned(),
        metadata,
        lines,
    }
}

/// Builds a [`PreviewModel`] for a file/folder name search hit.
#[must_use]
pub fn format_name_preview(hit: &NameHit) -> PreviewModel {
    let source = format_source_badge(hit.source_kind, hit.is_stale);
    let kind_or_size = if hit.is_dir {
        "Folder".to_string()
    } else {
        format_size(hit.size)
    };
    let mtime = format_timestamp_ms(hit.mtime_ms);
    let ext_label = if hit.is_dir {
        "dir"
    } else if hit.ext.is_empty() {
        "file"
    } else {
        hit.ext.as_str()
    };
    let metadata = format!("{source} | {kind_or_size} | {mtime} | {ext_label}");

    let mut lines = vec![
        PreviewLine {
            badge: Some("Type".to_string()),
            text: if hit.is_dir {
                "Directory".to_string()
            } else if hit.ext.is_empty() {
                "File".to_string()
            } else {
                format!(".{} file", hit.ext)
            },
            highlights: Vec::new(),
        },
        PreviewLine {
            badge: Some("Source".to_string()),
            text: source,
            highlights: Vec::new(),
        },
        PreviewLine {
            badge: Some("Modified".to_string()),
            text: mtime,
            highlights: Vec::new(),
        },
    ];
    if !hit.is_dir {
        lines.push(PreviewLine {
            badge: Some("Size".to_string()),
            text: format!("{} ({} bytes)", format_size(hit.size), hit.size),
            highlights: Vec::new(),
        });
    }
    if hit.is_stale {
        lines.push(PreviewLine {
            badge: Some("Status".to_string()),
            text: "Offline / stale cached index entry".to_string(),
            highlights: Vec::new(),
        });
    }

    PreviewModel {
        title: hit.name.clone(),
        path: hit.path.to_string_lossy().into_owned(),
        metadata,
        lines,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    use lode_core::{ContentMatch, DocId};

    #[test]
    fn format_size_covers_all_units() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(1024), "1.0 KiB");
        assert_eq!(format_size(1536), "1.5 KiB");
        assert_eq!(format_size(1024 * 1024), "1.0 MiB");
        assert_eq!(format_size(1024 * 1024 * 1024), "1.0 GiB");
        assert_eq!(format_size(2 * 1024 * 1024 * 1024 * 1024), "2.0 TiB");
    }

    #[test]
    fn format_timestamp_ms_handles_epoch_negative_leap_and_extremes() {
        assert_eq!(format_timestamp_ms(0), "1970-01-01 00:00");
        assert_eq!(format_timestamp_ms(-1), "1969-12-31 23:59");
        // 2024-02-29 14:35 UTC (leap day): days = 19782
        let leap_day_ms = (19_782i64 * 86_400 + 14 * 3_600 + 35 * 60) * 1_000;
        assert_eq!(format_timestamp_ms(leap_day_ms), "2024-02-29 14:35");

        // Must never panic on extreme values.
        let min_s = format_timestamp_ms(i64::MIN);
        let max_s = format_timestamp_ms(i64::MAX);
        assert!(!min_s.is_empty());
        assert!(!max_s.is_empty());
    }

    #[test]
    fn format_location_badge_covers_all_variants() {
        assert_eq!(
            format_location_badge(&MatchLocation::Line { line: 12, col: 4 }),
            "Line 12:4"
        );
        assert_eq!(
            format_location_badge(&MatchLocation::PdfPage { page: 7 }),
            "Page 7"
        );
        assert_eq!(
            format_location_badge(&MatchLocation::XlsxCell {
                sheet: "Budget".into(),
                cell: "C14".into()
            }),
            "Budget!C14"
        );
        assert_eq!(
            format_location_badge(&MatchLocation::PptxSlide { slide: 3 }),
            "Slide 3"
        );
        assert_eq!(
            format_location_badge(&MatchLocation::Paragraph { index: 9 }),
            "¶ 9"
        );
    }

    #[test]
    fn format_source_badge_formats_kind_and_stale() {
        assert_eq!(format_source_badge(SourceKind::Ntfs, false), "Win");
        assert_eq!(format_source_badge(SourceKind::Folder, false), "Win");
        assert_eq!(format_source_badge(SourceKind::Wsl, false), "WSL");
        assert_eq!(format_source_badge(SourceKind::Network, false), "Net");

        assert_eq!(format_source_badge(SourceKind::Wsl, true), "WSL (stale)");
        assert_eq!(
            format_source_badge(SourceKind::Network, true),
            "Net (stale)"
        );
    }

    #[test]
    fn format_content_and_name_previews_produce_safe_ranges_and_plain_text() {
        let content_hit = ContentHit {
            doc_id: DocId(1),
            path: PathBuf::from(r"\\fileserver\docs\q4.xlsx"),
            name: "q4.xlsx".into(),
            ext: "xlsx".into(),
            size: 2048,
            mtime_ms: 0,
            is_stale: true,
            source_kind: SourceKind::Network,
            score: 150,
            matches: vec![
                ContentMatch {
                    location: MatchLocation::XlsxCell {
                        sheet: "Summary".into(),
                        cell: "B2".into(),
                    },
                    snippet: "Total invoice €100".into(),
                    match_start: 6,
                    match_end: 13,
                },
                ContentMatch {
                    location: MatchLocation::Line { line: 1, col: 1 },
                    snippet: "abc".into(),
                    match_start: 99,
                    match_end: 120, // out-of-bounds clamped safely
                },
            ],
        };
        let preview = format_content_preview(&content_hit);
        assert_eq!(preview.title, "q4.xlsx");
        assert!(preview.metadata.contains("Net (stale)"));
        assert!(preview.metadata.contains("2.0 KiB"));
        assert!(preview.metadata.contains("1970-01-01 00:00"));
        assert!(preview.metadata.contains("2 matches"));
        assert_eq!(preview.lines.len(), 2);
        assert_eq!(preview.lines[0].badge.as_deref(), Some("Summary!B2"));
        assert_eq!(
            preview.lines[0].highlights,
            vec![HighlightRange { start: 6, end: 13 }]
        );
        assert!(preview.lines[1].highlights.is_empty());
        let plain = preview.to_plain_text();
        assert!(plain.contains("[Summary!B2] Total invoice €100"));

        let name_hit = NameHit {
            doc_id: DocId(2),
            path: PathBuf::from(r"\\wsl.localhost\Ubuntu\home\notes"),
            name: "notes".into(),
            ext: String::new(),
            size: 0,
            mtime_ms: 0,
            is_dir: true,
            is_stale: true,
            source_kind: SourceKind::Wsl,
            score: 100,
        };
        let name_preview = format_name_preview(&name_hit);
        assert_eq!(name_preview.title, "notes");
        assert!(name_preview.metadata.contains("WSL (stale)"));
        assert!(name_preview.metadata.contains("Folder"));
        let plain_name = name_preview.to_plain_text();
        assert!(plain_name.contains("Directory"));
        assert!(plain_name.contains("Offline / stale"));
    }
}
