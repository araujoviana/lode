//! Headless UI state machine and view-model for the Lode tray application.

use std::path::PathBuf;

use lode_core::{ContentHit, NameHit, SearchResponse, SkipReason, SkippedEntry};
use lode_engine::{EngineStatus, NetworkFolderState, OperatingMode, SearchOptions};

use crate::config::TraySettings;
use crate::format::{
    PreviewModel, format_content_preview, format_name_preview, format_timestamp_ms,
};

const PAGE_STEP: usize = 10;

/// Currently focused UI pane for keyboard navigation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActivePane {
    #[default]
    SearchBox,
    NameResults,
    ContentResults,
    Preview,
    Diagnostics,
}

/// Source-kind filter chip in the query filter bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SourceFilter {
    #[default]
    All,
    Windows,
    Wsl,
    Network,
}

impl SourceFilter {
    /// Advances to the next filter option in cycle order (`All -> Windows -> Wsl -> Network -> All`).
    pub fn cycle_next(&mut self) -> Self {
        *self = match *self {
            Self::All => Self::Windows,
            Self::Windows => Self::Wsl,
            Self::Wsl => Self::Network,
            Self::Network => Self::All,
        };
        *self
    }

    /// Short display label for the filter chip.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Windows => "Win",
            Self::Wsl => "WSL",
            Self::Network => "Net",
        }
    }
}

/// Toggleable query modifiers and filter chips above the results view.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryFilterBar {
    pub regex: bool,
    pub case_sensitive: bool,
    pub whole_word: bool,
    pub source_filter: SourceFilter,
    pub ext_filter: String,
}

impl QueryFilterBar {
    /// Composes the effective query passed to `Engine::search`.
    ///
    /// When `regex` is enabled, `lode-query` interprets the entire input as a
    /// raw regex pattern, so `source:` / `ext:` prefix tokens are not injected.
    #[must_use]
    pub fn effective_query(&self, raw: &str) -> String {
        let trimmed = raw.trim();
        if self.regex {
            return trimmed.to_string();
        }

        let mut parts: Vec<String> = Vec::new();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_string());
        }
        match self.source_filter {
            SourceFilter::All => {}
            SourceFilter::Windows => parts.push("source:win".to_string()),
            SourceFilter::Wsl => parts.push("source:wsl".to_string()),
            SourceFilter::Network => parts.push("source:network".to_string()),
        }
        let exts = normalize_ext_filter(&self.ext_filter);
        if !exts.is_empty() {
            parts.push(format!("ext:{exts}"));
        }
        parts.join(" ")
    }

    /// Builds [`SearchOptions`] matching the filter bar flags and `max_results`.
    #[must_use]
    pub fn search_options(&self, max_results: usize) -> SearchOptions {
        SearchOptions {
            case_sensitive: self.case_sensitive,
            whole_word: self.whole_word,
            regex: self.regex,
            limit: max_results.max(1),
            max_matches_per_file: 3,
        }
    }
}

fn normalize_ext_filter(raw: &str) -> String {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("ext:")
        .or_else(|| trimmed.strip_prefix("EXT:"))
        .unwrap_or(trimmed);
    stripped
        .split(',')
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(",")
}

/// High-level keyboard actions translated by the platform window layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    MoveUp,
    MoveDown,
    PageUp,
    PageDown,
    Tab,
    BackTab,
    Enter,
    RevealInExplorer,
    CopyPath,
    Escape,
    ToggleTheme,
    ToggleDiagnostics,
    RequestDeleteAllIndexes,
    ConfirmDeleteAllIndexes,
    CancelDeleteAllIndexes,
}

/// Side effects emitted by [`TrayViewModel`] for the UI host and worker.
#[derive(Debug, Clone)]
pub enum UiEffect {
    None,
    HideWindow,
    OpenPath(PathBuf),
    RevealInExplorer(PathBuf),
    CopyToClipboard(String),
    RequestSearch {
        seq: u64,
        query: String,
        options: SearchOptions,
    },
    RequestPurgeAllIndexes,
    SaveSettings,
    ConfirmDeletePrompt,
    StatusMessage(String),
}

impl PartialEq for UiEffect {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::None, Self::None)
            | (Self::HideWindow, Self::HideWindow)
            | (Self::RequestPurgeAllIndexes, Self::RequestPurgeAllIndexes)
            | (Self::SaveSettings, Self::SaveSettings)
            | (Self::ConfirmDeletePrompt, Self::ConfirmDeletePrompt) => true,
            (Self::OpenPath(a), Self::OpenPath(b))
            | (Self::RevealInExplorer(a), Self::RevealInExplorer(b)) => a == b,
            (Self::CopyToClipboard(a), Self::CopyToClipboard(b))
            | (Self::StatusMessage(a), Self::StatusMessage(b)) => a == b,
            (
                Self::RequestSearch {
                    seq: s1,
                    query: q1,
                    options: o1,
                },
                Self::RequestSearch {
                    seq: s2,
                    query: q2,
                    options: o2,
                },
            ) => {
                s1 == s2
                    && q1 == q2
                    && o1.case_sensitive == o2.case_sensitive
                    && o1.whole_word == o2.whole_word
                    && o1.regex == o2.regex
                    && o1.limit == o2.limit
                    && o1.max_matches_per_file == o2.max_matches_per_file
            }
            _ => false,
        }
    }
}

/// Connectivity status of the privileged `lode-ntfs-svc` named pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceStatus {
    Connected,
    Unavailable(String),
    DisabledPortable,
}

impl Default for ServiceStatus {
    fn default() -> Self {
        Self::Unavailable("not probed".to_string())
    }
}

/// Status of an observed or registered WSL2 distro.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WslDistroStatus {
    pub name: String,
    pub running: bool,
    pub stale: bool,
}

/// Background indexing progress reported by [`crate::worker::EngineWorker`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IndexingProgress {
    pub active: bool,
    pub current_root: Option<PathBuf>,
    pub files_done: u64,
    pub message: String,
}

/// Diagnostics drawer model showing operating mode, limitations, sources, and skip ledger.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiagnosticsModel {
    pub mode: OperatingMode,
    pub limitations: Vec<String>,
    pub service_status: ServiceStatus,
    pub wsl_distros: Vec<WslDistroStatus>,
    pub network_folders: Vec<NetworkFolderState>,
    pub engine_status: Option<EngineStatus>,
    pub progress: IndexingProgress,
    pub skip_reason_filter: Option<SkipReason>,
    pub skip_text_filter: String,
}

impl DiagnosticsModel {
    /// Returns skipped entries matching both `skip_reason_filter` and `skip_text_filter`.
    #[must_use]
    pub fn filtered_skipped(&self) -> Vec<&SkippedEntry> {
        let Some(entries) = self
            .engine_status
            .as_ref()
            .and_then(|s| s.skipped.as_deref())
        else {
            return Vec::new();
        };
        let text_needle = self.skip_text_filter.trim().to_ascii_lowercase();
        entries
            .iter()
            .filter(|entry| {
                if let Some(reason) = self.skip_reason_filter
                    && entry.reason != reason
                {
                    return false;
                }
                if !text_needle.is_empty() {
                    let path_matches = entry
                        .path
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(&text_needle);
                    let detail_matches = entry
                        .detail
                        .as_deref()
                        .is_some_and(|d| d.to_ascii_lowercase().contains(&text_needle));
                    if !path_matches && !detail_matches {
                        return false;
                    }
                }
                true
            })
            .collect()
    }

    /// Formats the diagnostics snapshot as human-readable plain text.
    #[must_use]
    pub fn to_plain_text(&self) -> String {
        let mut lines = Vec::new();
        let mode_str = match self.mode {
            OperatingMode::Full => "Full",
            OperatingMode::Portable => "Portable",
        };
        lines.push(format!("Operating mode: {mode_str}"));

        let svc_str = match &self.service_status {
            ServiceStatus::Connected => "Connected".to_string(),
            ServiceStatus::Unavailable(reason) => format!("Unavailable ({reason})"),
            ServiceStatus::DisabledPortable => "Disabled in portable mode".to_string(),
        };
        lines.push(format!("NTFS service: {svc_str}"));

        if !self.limitations.is_empty() {
            lines.push("Limitations:".to_string());
            for lim in &self.limitations {
                lines.push(format!("  - {lim}"));
            }
        }

        if let Some(ref st) = self.engine_status {
            lines.push(format!(
                "Index: {} root(s), {} name records, {} content docs, {} segment(s), {} skipped",
                st.roots.len(),
                st.name_records,
                st.content_docs,
                st.content_segments,
                st.skipped_count
            ));
        }

        if !self.wsl_distros.is_empty() {
            lines.push("WSL distros:".to_string());
            for d in &self.wsl_distros {
                let state = if d.running { "running" } else { "stopped" };
                let stale = if d.stale { ", stale" } else { "" };
                lines.push(format!("  - {} ({state}{stale})", d.name));
            }
        }

        if !self.network_folders.is_empty() {
            lines.push("Network folders:".to_string());
            for nf in &self.network_folders {
                let state = if nf.is_offline { "offline" } else { "online" };
                let updated = nf
                    .last_updated_ms
                    .map_or_else(|| "never".to_string(), format_timestamp_ms);
                lines.push(format!(
                    "  - {} [{state}, updated {updated}]",
                    nf.path.display()
                ));
            }
        }

        if self.progress.active || !self.progress.message.is_empty() {
            lines.push(format!(
                "Progress: {} ({})",
                self.progress.message, self.progress.files_done
            ));
        }

        let skipped = self.filtered_skipped();
        if !skipped.is_empty() {
            lines.push(format!("Skipped entries ({}):", skipped.len()));
            for entry in skipped {
                match &entry.detail {
                    Some(d) => lines.push(format!(
                        "  [{:?}] {} ({d})",
                        entry.reason,
                        entry.path.display()
                    )),
                    None => lines.push(format!("  [{:?}] {}", entry.reason, entry.path.display())),
                }
            }
        }

        lines.join("\n")
    }
}

/// Complete headless state for the Lode search & diagnostics UI.
#[derive(Debug, Clone)]
pub struct TrayViewModel {
    pub settings: TraySettings,
    pub active_pane: ActivePane,
    pub query: String,
    pub filter_bar: QueryFilterBar,
    pub search_seq: u64,
    pub name_hits: Vec<NameHit>,
    pub content_hits: Vec<ContentHit>,
    pub name_total: usize,
    pub content_total: usize,
    pub elapsed_ms: f64,
    pub selected_name: Option<usize>,
    pub selected_content: Option<usize>,
    pub diagnostics_open: bool,
    pub pending_delete_confirm: bool,
    pub status_banner: String,
    pub diagnostics: DiagnosticsModel,
    pub last_error: Option<String>,
    last_result_pane: Option<ActivePane>,
}

impl TrayViewModel {
    #[must_use]
    pub fn new(settings: TraySettings) -> Self {
        Self {
            settings,
            active_pane: ActivePane::SearchBox,
            query: String::new(),
            filter_bar: QueryFilterBar::default(),
            search_seq: 0,
            name_hits: Vec::new(),
            content_hits: Vec::new(),
            name_total: 0,
            content_total: 0,
            elapsed_ms: 0.0,
            selected_name: None,
            selected_content: None,
            diagnostics_open: false,
            pending_delete_confirm: false,
            status_banner: String::new(),
            diagnostics: DiagnosticsModel::default(),
            last_error: None,
            last_result_pane: None,
        }
    }

    fn emit_search(&mut self) -> Vec<UiEffect> {
        self.search_seq = self.search_seq.saturating_add(1);
        vec![UiEffect::RequestSearch {
            seq: self.search_seq,
            query: self.filter_bar.effective_query(&self.query),
            options: self
                .filter_bar
                .search_options(self.settings.clamped_max_results()),
        }]
    }

    /// Updates the raw query string and requests a new search.
    pub fn set_query(&mut self, query: impl Into<String>) -> Vec<UiEffect> {
        self.query = query.into();
        self.emit_search()
    }

    /// Applies a search response if `seq >= self.search_seq`, ignoring stale results.
    pub fn apply_search_response(&mut self, seq: u64, response: SearchResponse) -> bool {
        if seq < self.search_seq {
            return false;
        }
        self.name_hits = response.name_hits;
        self.content_hits = response.content_hits;
        self.name_total = response.name_total;
        self.content_total = response.content_total;
        self.elapsed_ms = response.elapsed_ms;
        self.last_error = None;
        self.selected_name = (!self.name_hits.is_empty()).then_some(0);
        self.selected_content = (!self.content_hits.is_empty()).then_some(0);
        true
    }

    /// Applies a search error if `seq >= self.search_seq`, ignoring stale errors.
    pub fn apply_search_error(&mut self, seq: u64, msg: impl Into<String>) -> bool {
        if seq < self.search_seq {
            return false;
        }
        self.last_error = Some(msg.into());
        true
    }

    /// Applies a background indexing progress update, clearing `last_error` when
    /// indexing completes cleanly without errors.
    pub fn apply_progress(&mut self, progress: IndexingProgress, had_error: bool) {
        let finished_cleanly = !progress.active
            && !had_error
            && !progress.message.starts_with("Indexing failed:")
            && !progress.message.contains("with errors");
        self.diagnostics.progress = progress;
        if finished_cleanly {
            self.last_error = None;
        }
    }

    /// Selects a name result index (clamped to `name_hits.len()`).
    pub fn select_name(&mut self, idx: Option<usize>) {
        self.selected_name = idx.and_then(|i| {
            (!self.name_hits.is_empty()).then(|| i.min(self.name_hits.len().saturating_sub(1)))
        });
        if self.selected_name.is_some() {
            self.last_result_pane = Some(ActivePane::NameResults);
        }
    }

    /// Selects a content result index (clamped to `content_hits.len()`).
    pub fn select_content(&mut self, idx: Option<usize>) {
        self.selected_content = idx.and_then(|i| {
            (!self.content_hits.is_empty())
                .then(|| i.min(self.content_hits.len().saturating_sub(1)))
        });
        if self.selected_content.is_some() {
            self.last_result_pane = Some(ActivePane::ContentResults);
        }
    }

    /// Builds a [`PreviewModel`] for the currently selected result, if any.
    #[must_use]
    pub fn active_preview(&self) -> Option<PreviewModel> {
        let prefer_content = match self.active_pane {
            ActivePane::ContentResults => true,
            ActivePane::NameResults => false,
            _ => self.last_result_pane == Some(ActivePane::ContentResults),
        };

        if prefer_content {
            if let Some(hit) = self
                .selected_content
                .and_then(|idx| self.content_hits.get(idx))
            {
                return Some(format_content_preview(hit));
            }
            if let Some(hit) = self.selected_name.and_then(|idx| self.name_hits.get(idx)) {
                return Some(format_name_preview(hit));
            }
        } else {
            if let Some(hit) = self.selected_name.and_then(|idx| self.name_hits.get(idx)) {
                return Some(format_name_preview(hit));
            }
            if let Some(hit) = self
                .selected_content
                .and_then(|idx| self.content_hits.get(idx))
            {
                return Some(format_content_preview(hit));
            }
        }
        None
    }

    /// Returns the filesystem path of the currently selected result, if any.
    #[must_use]
    pub fn selected_path(&self) -> Option<&PathBuf> {
        let prefer_content = match self.active_pane {
            ActivePane::ContentResults => true,
            ActivePane::NameResults => false,
            _ => self.last_result_pane == Some(ActivePane::ContentResults),
        };

        if prefer_content {
            self.selected_content
                .and_then(|idx| self.content_hits.get(idx))
                .map(|h| &h.path)
                .or_else(|| {
                    self.selected_name
                        .and_then(|idx| self.name_hits.get(idx))
                        .map(|h| &h.path)
                })
        } else {
            self.selected_name
                .and_then(|idx| self.name_hits.get(idx))
                .map(|h| &h.path)
                .or_else(|| {
                    self.selected_content
                        .and_then(|idx| self.content_hits.get(idx))
                        .map(|h| &h.path)
                })
        }
    }

    /// Toggles the color theme and requests settings persistence.
    pub fn toggle_theme(&mut self) -> Vec<UiEffect> {
        let theme = self.settings.theme.toggle();
        let label = match theme {
            crate::config::ThemeMode::Dark => "Dark",
            crate::config::ThemeMode::Light => "Light",
        };
        let msg = format!("Theme switched to {label}");
        self.status_banner = msg.clone();
        vec![UiEffect::SaveSettings, UiEffect::StatusMessage(msg)]
    }

    pub fn toggle_regex(&mut self) -> Vec<UiEffect> {
        self.filter_bar.regex = !self.filter_bar.regex;
        self.emit_search()
    }

    pub fn toggle_case_sensitive(&mut self) -> Vec<UiEffect> {
        self.filter_bar.case_sensitive = !self.filter_bar.case_sensitive;
        self.emit_search()
    }

    pub fn toggle_whole_word(&mut self) -> Vec<UiEffect> {
        self.filter_bar.whole_word = !self.filter_bar.whole_word;
        self.emit_search()
    }

    pub fn cycle_source_filter(&mut self) -> Vec<UiEffect> {
        self.filter_bar.source_filter.cycle_next();
        self.emit_search()
    }

    pub fn set_ext_filter(&mut self, ext: impl Into<String>) -> Vec<UiEffect> {
        self.filter_bar.ext_filter = ext.into();
        self.emit_search()
    }

    /// Processes a keyboard action and returns resulting [`UiEffect`]s.
    pub fn handle_key(&mut self, action: KeyAction) -> Vec<UiEffect> {
        match action {
            KeyAction::Escape => {
                if self.pending_delete_confirm {
                    self.pending_delete_confirm = false;
                    let msg = "Delete all indexes cancelled".to_string();
                    self.status_banner = msg.clone();
                    vec![UiEffect::StatusMessage(msg)]
                } else if self.diagnostics_open {
                    self.diagnostics_open = false;
                    if self.active_pane == ActivePane::Diagnostics {
                        self.active_pane = ActivePane::SearchBox;
                    }
                    Vec::new()
                } else if !self.query.is_empty() {
                    self.set_query("")
                } else {
                    vec![UiEffect::HideWindow]
                }
            }
            KeyAction::Tab => {
                self.active_pane = match self.active_pane {
                    ActivePane::SearchBox => ActivePane::NameResults,
                    ActivePane::NameResults => ActivePane::ContentResults,
                    ActivePane::ContentResults => ActivePane::Preview,
                    ActivePane::Preview => {
                        if self.diagnostics_open {
                            ActivePane::Diagnostics
                        } else {
                            ActivePane::SearchBox
                        }
                    }
                    ActivePane::Diagnostics => ActivePane::SearchBox,
                };
                Vec::new()
            }
            KeyAction::BackTab => {
                self.active_pane = match self.active_pane {
                    ActivePane::SearchBox => {
                        if self.diagnostics_open {
                            ActivePane::Diagnostics
                        } else {
                            ActivePane::Preview
                        }
                    }
                    ActivePane::NameResults => ActivePane::SearchBox,
                    ActivePane::ContentResults => ActivePane::NameResults,
                    ActivePane::Preview => ActivePane::ContentResults,
                    ActivePane::Diagnostics => ActivePane::Preview,
                };
                Vec::new()
            }
            KeyAction::MoveUp => {
                self.move_selection(-1);
                Vec::new()
            }
            KeyAction::MoveDown => {
                self.move_selection(1);
                Vec::new()
            }
            KeyAction::PageUp => {
                self.move_selection(-(PAGE_STEP as isize));
                Vec::new()
            }
            KeyAction::PageDown => {
                self.move_selection(PAGE_STEP as isize);
                Vec::new()
            }
            KeyAction::Enter => match self.selected_path().cloned() {
                Some(path) => vec![UiEffect::OpenPath(path)],
                None => Vec::new(),
            },
            KeyAction::RevealInExplorer => match self.selected_path().cloned() {
                Some(path) => vec![UiEffect::RevealInExplorer(path)],
                None => Vec::new(),
            },
            KeyAction::CopyPath => match self.selected_path() {
                Some(path) => vec![UiEffect::CopyToClipboard(
                    path.to_string_lossy().into_owned(),
                )],
                None => Vec::new(),
            },
            KeyAction::ToggleTheme => self.toggle_theme(),
            KeyAction::ToggleDiagnostics => {
                self.diagnostics_open = !self.diagnostics_open;
                if !self.diagnostics_open {
                    self.pending_delete_confirm = false;
                    if self.active_pane == ActivePane::Diagnostics {
                        self.active_pane = ActivePane::SearchBox;
                    }
                }
                Vec::new()
            }
            KeyAction::RequestDeleteAllIndexes => {
                self.pending_delete_confirm = true;
                vec![UiEffect::ConfirmDeletePrompt]
            }
            KeyAction::ConfirmDeleteAllIndexes => {
                if self.pending_delete_confirm {
                    self.pending_delete_confirm = false;
                    vec![UiEffect::RequestPurgeAllIndexes]
                } else {
                    Vec::new()
                }
            }
            KeyAction::CancelDeleteAllIndexes => {
                if self.pending_delete_confirm {
                    self.pending_delete_confirm = false;
                    let msg = "Delete all indexes cancelled".to_string();
                    self.status_banner = msg.clone();
                    vec![UiEffect::StatusMessage(msg)]
                } else {
                    Vec::new()
                }
            }
        }
    }

    fn move_selection(&mut self, delta: isize) {
        let target_content = match self.active_pane {
            ActivePane::ContentResults => true,
            ActivePane::NameResults => false,
            ActivePane::SearchBox => {
                if self.last_result_pane == Some(ActivePane::ContentResults)
                    && !self.content_hits.is_empty()
                {
                    true
                } else if !self.name_hits.is_empty() {
                    false
                } else {
                    !self.content_hits.is_empty()
                }
            }
            ActivePane::Preview | ActivePane::Diagnostics => return,
        };

        if target_content {
            if let Some(next) = step_index(self.selected_content, self.content_hits.len(), delta) {
                self.selected_content = Some(next);
                self.last_result_pane = Some(ActivePane::ContentResults);
            }
        } else if let Some(next) = step_index(self.selected_name, self.name_hits.len(), delta) {
            self.selected_name = Some(next);
            self.last_result_pane = Some(ActivePane::NameResults);
        }
    }

    /// Formats a concise one-line status bar summary.
    #[must_use]
    pub fn status_bar_text(&self) -> String {
        let mode_str = match self.diagnostics.mode {
            OperatingMode::Full => "Full",
            OperatingMode::Portable => "Portable",
        };
        let base = format!(
            "{mode_str} | Names: {}/{} | Content: {}/{} | {:.1} ms",
            self.name_hits.len(),
            self.name_total,
            self.content_hits.len(),
            self.content_total,
            self.elapsed_ms
        );
        if let Some(ref err) = self.last_error {
            format!("{base} | Error: {err}")
        } else if self.diagnostics.progress.active && !self.diagnostics.progress.message.is_empty()
        {
            format!("{base} | {}", self.diagnostics.progress.message)
        } else if !self.status_banner.is_empty() {
            format!("{base} | {}", self.status_banner)
        } else {
            base
        }
    }
}

fn step_index(current: Option<usize>, len: usize, delta: isize) -> Option<usize> {
    if len == 0 {
        return None;
    }
    let max_idx = len - 1;
    let cur = current.unwrap_or(0).min(max_idx);
    let next = if delta >= 0 {
        cur.saturating_add(delta as usize).min(max_idx)
    } else {
        cur.saturating_sub(delta.unsigned_abs())
    };
    Some(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ThemeMode;
    use lode_core::{ContentMatch, DocId, MatchLocation, SourceKind};

    fn make_name_hit(id: u32, path: &str, name: &str) -> NameHit {
        NameHit {
            doc_id: DocId(id),
            path: PathBuf::from(path),
            name: name.into(),
            ext: "txt".into(),
            size: 128,
            mtime_ms: 0,
            is_dir: false,
            is_stale: false,
            source_kind: SourceKind::Folder,
            score: 100,
        }
    }

    fn make_content_hit(id: u32, path: &str, name: &str, snippet: &str) -> ContentHit {
        ContentHit {
            doc_id: DocId(id),
            path: PathBuf::from(path),
            name: name.into(),
            ext: "txt".into(),
            size: 256,
            mtime_ms: 0,
            is_stale: false,
            source_kind: SourceKind::Folder,
            score: 110,
            matches: vec![ContentMatch {
                location: MatchLocation::Line { line: 4, col: 1 },
                snippet: snippet.into(),
                match_start: 0,
                match_end: snippet.len().min(5),
            }],
        }
    }

    fn sample_response(query: &str, names: usize, contents: usize) -> SearchResponse {
        let name_hits = (0..names)
            .map(|i| make_name_hit(i as u32, &format!("/docs/n{i}.txt"), &format!("n{i}.txt")))
            .collect();
        let content_hits = (0..contents)
            .map(|i| {
                make_content_hit(
                    100 + i as u32,
                    &format!("/docs/c{i}.txt"),
                    &format!("c{i}.txt"),
                    "match line",
                )
            })
            .collect();
        SearchResponse {
            query: query.into(),
            name_hits,
            name_total: names,
            content_hits,
            content_total: contents,
            elapsed_ms: 1.5,
        }
    }

    #[test]
    fn query_filter_bar_composes_queries_and_respects_regex_mode() {
        let mut bar = QueryFilterBar::default();
        assert_eq!(bar.effective_query("  invoice  "), "invoice");

        bar.source_filter.cycle_next();
        assert_eq!(bar.source_filter, SourceFilter::Windows);
        assert_eq!(bar.source_filter.label(), "Win");
        bar.ext_filter = ".rs, .md ".into();
        assert_eq!(
            bar.effective_query("invoice"),
            "invoice source:win ext:rs,md"
        );

        bar.source_filter.cycle_next();
        assert_eq!(bar.source_filter, SourceFilter::Wsl);
        assert_eq!(bar.effective_query(""), "source:wsl ext:rs,md");

        bar.source_filter.cycle_next();
        assert_eq!(bar.source_filter, SourceFilter::Network);
        assert_eq!(
            bar.effective_query("budget"),
            "budget source:network ext:rs,md"
        );

        bar.source_filter.cycle_next();
        assert_eq!(bar.source_filter, SourceFilter::All);

        // In regex mode, raw pattern must not be altered with `source:`/`ext:`.
        bar.regex = true;
        bar.case_sensitive = true;
        bar.whole_word = true;
        assert_eq!(bar.effective_query(r"foo\s+bar"), r"foo\s+bar");
        let opts = bar.search_options(150);
        assert!(opts.regex);
        assert!(opts.case_sensitive);
        assert!(opts.whole_word);
        assert_eq!(opts.limit, 150);
    }

    #[test]
    fn stale_search_response_and_error_are_ignored() {
        let mut vm = TrayViewModel::new(TraySettings::default());
        let _ = vm.set_query("a");
        assert_eq!(vm.search_seq, 1);
        let _ = vm.set_query("ab");
        assert_eq!(vm.search_seq, 2);

        // Stale seq=1 response rejected
        assert!(!vm.apply_search_response(1, sample_response("a", 3, 2)));
        assert!(vm.name_hits.is_empty());
        assert!(!vm.apply_search_error(1, "stale error"));
        assert!(vm.last_error.is_none());

        // Current seq=2 error and response accepted
        assert!(vm.apply_search_error(2, "regex error"));
        assert_eq!(vm.last_error.as_deref(), Some("regex error"));
        assert!(vm.apply_search_response(2, sample_response("ab", 2, 1)));
        assert!(vm.last_error.is_none());
        assert_eq!(vm.name_hits.len(), 2);
        assert_eq!(vm.selected_name, Some(0));
        assert_eq!(vm.selected_content, Some(0));
    }

    #[test]
    fn two_stage_escape_and_tab_cycling() {
        let mut vm = TrayViewModel::new(TraySettings::default());
        vm.diagnostics_open = false;

        // Tab cycles skipping Diagnostics when closed
        assert_eq!(vm.active_pane, ActivePane::SearchBox);
        vm.handle_key(KeyAction::Tab);
        assert_eq!(vm.active_pane, ActivePane::NameResults);
        vm.handle_key(KeyAction::Tab);
        assert_eq!(vm.active_pane, ActivePane::ContentResults);
        vm.handle_key(KeyAction::Tab);
        assert_eq!(vm.active_pane, ActivePane::Preview);
        vm.handle_key(KeyAction::Tab);
        assert_eq!(vm.active_pane, ActivePane::SearchBox);

        // BackTab reverse cycle
        vm.handle_key(KeyAction::BackTab);
        assert_eq!(vm.active_pane, ActivePane::Preview);
        vm.handle_key(KeyAction::BackTab);
        assert_eq!(vm.active_pane, ActivePane::ContentResults);

        // Open diagnostics -> Tab visits Diagnostics
        vm.handle_key(KeyAction::ToggleDiagnostics);
        assert!(vm.diagnostics_open);
        vm.active_pane = ActivePane::Preview;
        vm.handle_key(KeyAction::Tab);
        assert_eq!(vm.active_pane, ActivePane::Diagnostics);

        // Escape stage 1: pending delete confirm
        vm.handle_key(KeyAction::RequestDeleteAllIndexes);
        assert!(vm.pending_delete_confirm);
        let eff = vm.handle_key(KeyAction::Escape);
        assert!(!vm.pending_delete_confirm);
        assert!(matches!(eff.as_slice(), [UiEffect::StatusMessage(_)]));
        assert!(vm.diagnostics_open);

        // Escape stage 2: closes diagnostics
        let eff = vm.handle_key(KeyAction::Escape);
        assert!(eff.is_empty());
        assert!(!vm.diagnostics_open);
        assert_eq!(vm.active_pane, ActivePane::SearchBox);

        // Escape stage 3: clears non-empty query
        let _ = vm.set_query("invoice");
        let eff = vm.handle_key(KeyAction::Escape);
        assert_eq!(vm.query, "");
        assert!(matches!(
            eff.as_slice(),
            [UiEffect::RequestSearch { query, .. }] if query.is_empty()
        ));

        // Escape stage 4: empty query hides window
        let eff = vm.handle_key(KeyAction::Escape);
        assert_eq!(eff, vec![UiEffect::HideWindow]);
    }

    #[test]
    fn navigation_and_item_actions() {
        let mut vm = TrayViewModel::new(TraySettings::default());
        vm.apply_search_response(0, sample_response("q", 15, 12));

        vm.active_pane = ActivePane::NameResults;
        assert_eq!(vm.selected_name, Some(0));
        vm.handle_key(KeyAction::MoveDown);
        assert_eq!(vm.selected_name, Some(1));
        vm.handle_key(KeyAction::PageDown);
        assert_eq!(vm.selected_name, Some(11));
        vm.handle_key(KeyAction::PageDown);
        assert_eq!(vm.selected_name, Some(14));
        vm.handle_key(KeyAction::PageUp);
        assert_eq!(vm.selected_name, Some(4));
        vm.handle_key(KeyAction::MoveUp);
        assert_eq!(vm.selected_name, Some(3));

        assert_eq!(
            vm.handle_key(KeyAction::Enter),
            vec![UiEffect::OpenPath(PathBuf::from("/docs/n3.txt"))]
        );
        assert_eq!(
            vm.handle_key(KeyAction::RevealInExplorer),
            vec![UiEffect::RevealInExplorer(PathBuf::from("/docs/n3.txt"))]
        );
        assert_eq!(
            vm.handle_key(KeyAction::CopyPath),
            vec![UiEffect::CopyToClipboard("/docs/n3.txt".into())]
        );
        let name_preview = vm.active_preview().unwrap();
        assert_eq!(name_preview.title, "n3.txt");

        // Switch to ContentResults
        vm.active_pane = ActivePane::ContentResults;
        vm.handle_key(KeyAction::MoveDown);
        assert_eq!(vm.selected_content, Some(1));
        assert_eq!(
            vm.handle_key(KeyAction::Enter),
            vec![UiEffect::OpenPath(PathBuf::from("/docs/c1.txt"))]
        );
        let content_preview = vm.active_preview().unwrap();
        assert_eq!(content_preview.title, "c1.txt");
    }

    #[test]
    fn delete_all_indexes_requires_confirmation_gate() {
        let mut vm = TrayViewModel::new(TraySettings::default());

        // Confirm without prior request is ignored.
        assert!(vm.handle_key(KeyAction::ConfirmDeleteAllIndexes).is_empty());

        // Request sets pending gate and prompts.
        assert_eq!(
            vm.handle_key(KeyAction::RequestDeleteAllIndexes),
            vec![UiEffect::ConfirmDeletePrompt]
        );
        assert!(vm.pending_delete_confirm);

        // Cancel clears gate without purging.
        let cancel_eff = vm.handle_key(KeyAction::CancelDeleteAllIndexes);
        assert!(!vm.pending_delete_confirm);
        assert!(matches!(
            cancel_eff.as_slice(),
            [UiEffect::StatusMessage(_)]
        ));
        assert!(vm.handle_key(KeyAction::ConfirmDeleteAllIndexes).is_empty());

        // Request + Confirm emits RequestPurgeAllIndexes once.
        assert_eq!(
            vm.handle_key(KeyAction::RequestDeleteAllIndexes),
            vec![UiEffect::ConfirmDeletePrompt]
        );
        assert_eq!(
            vm.handle_key(KeyAction::ConfirmDeleteAllIndexes),
            vec![UiEffect::RequestPurgeAllIndexes]
        );
        assert!(!vm.pending_delete_confirm);
    }

    #[test]
    fn theme_toggle_and_diagnostics_filtered_skipped() {
        let mut vm = TrayViewModel::new(TraySettings::default());
        assert_eq!(vm.settings.theme, ThemeMode::Dark);
        let eff = vm.handle_key(KeyAction::ToggleTheme);
        assert_eq!(vm.settings.theme, ThemeMode::Light);
        assert_eq!(eff[0], UiEffect::SaveSettings);

        vm.diagnostics.engine_status = Some(EngineStatus {
            roots: vec![PathBuf::from("/work")],
            name_records: 10,
            content_docs: 8,
            unique_content_trigrams: 50,
            unique_name_trigrams: 20,
            content_segments: 1,
            skipped_count: 3,
            skipped: Some(vec![
                SkippedEntry {
                    path: PathBuf::from("/work/secret.pdf"),
                    reason: SkipReason::Encrypted,
                    detail: Some("password protected".into()),
                },
                SkippedEntry {
                    path: PathBuf::from("/work/bin.dat"),
                    reason: SkipReason::BinaryFile,
                    detail: None,
                },
                SkippedEntry {
                    path: PathBuf::from("/work/other.pdf"),
                    reason: SkipReason::Corrupt,
                    detail: Some("bad xref".into()),
                },
            ]),
            mode: OperatingMode::Portable,
            limitations: vec!["Portable limitation".into()],
            network_folders: Vec::new(),
        });

        assert_eq!(vm.diagnostics.filtered_skipped().len(), 3);
        vm.diagnostics.skip_reason_filter = Some(SkipReason::Encrypted);
        assert_eq!(vm.diagnostics.filtered_skipped().len(), 1);
        vm.diagnostics.skip_reason_filter = None;
        vm.diagnostics.skip_text_filter = "XREF".into();
        let filtered = vm.diagnostics.filtered_skipped();
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].path, PathBuf::from("/work/other.pdf"));

        let text = vm.diagnostics.to_plain_text();
        assert!(text.contains("bad xref"));
        assert!(vm.status_bar_text().contains("Names:"));
    }

    #[test]
    fn apply_progress_clears_last_error_only_on_clean_completion() {
        let mut vm = TrayViewModel::new(TraySettings::default());
        vm.last_error = Some("previous error".into());

        // Active progress keeps error until completion.
        vm.apply_progress(
            IndexingProgress {
                active: true,
                current_root: None,
                files_done: 5,
                message: "Indexing...".into(),
            },
            false,
        );
        assert_eq!(vm.last_error.as_deref(), Some("previous error"));

        // Failed completion preserves error.
        vm.apply_progress(
            IndexingProgress {
                active: false,
                current_root: None,
                files_done: 0,
                message: "Indexing failed: access denied".into(),
            },
            false,
        );
        assert_eq!(vm.last_error.as_deref(), Some("previous error"));

        // Completion with batch error preserves error.
        vm.apply_progress(
            IndexingProgress {
                active: false,
                current_root: None,
                files_done: 1,
                message: "Network rescan complete".into(),
            },
            true,
        );
        assert_eq!(vm.last_error.as_deref(), Some("previous error"));

        // Clean completion clears error.
        vm.apply_progress(
            IndexingProgress {
                active: false,
                current_root: None,
                files_done: 10,
                message: "Indexed 10 records (4 content docs)".into(),
            },
            false,
        );
        assert!(vm.last_error.is_none());
    }
}
