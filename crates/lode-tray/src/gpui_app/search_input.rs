//! Single-line GPU-rendered search input modeled on GPUI 0.3's `EntityInputHandler`.

use std::ops::Range;
use std::rc::Rc;

use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, ElementId, ElementInputHandler,
    EntityInputHandler, FocusHandle, Focusable, GlobalElementId, Hsla, KeyBinding, LayoutId,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point,
    ShapedLine, SharedString, Style, TextAlign, TextRun, UTF16Selection, UnderlineStyle, Window,
    actions, div, fill, point, prelude::*, px, relative, size,
};
use unicode_segmentation::UnicodeSegmentation;

actions!(
    lode_search_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        SelectLeft,
        SelectRight,
        SelectAll,
        Home,
        End,
        Paste,
        Cut,
        Copy,
    ]
);

pub const SEARCH_INPUT_KEY_CONTEXT: &str = "LodeSearchInput";
const MAX_QUERY_BYTES: usize = 4096;

/// Strips `\r` and `\n` from single-line text input (optionally replacing newlines with spaces).
fn sanitize_single_line(text: &str, replace_with_space: bool) -> String {
    if replace_with_space {
        text.replace(['\r', '\n'], " ")
    } else {
        text.chars().filter(|&c| c != '\r' && c != '\n').collect()
    }
}

/// Truncates `text` to at most `max_bytes` on a valid UTF-8 character boundary.
fn truncate_utf8_bytes(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// Normalizes a UTF-16 range so `start <= end`.
fn normalize_range(range: &Range<usize>) -> Range<usize> {
    if range.start <= range.end {
        range.clone()
    } else {
        range.end..range.start
    }
}

/// Registers standard Windows text-editing key bindings scoped to [`SEARCH_INPUT_KEY_CONTEXT`].
pub fn bind_keys(cx: &mut App) {
    cx.bind_keys([
        KeyBinding::new("backspace", Backspace, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("delete", Delete, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("left", Left, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("right", Right, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("shift-left", SelectLeft, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("shift-right", SelectRight, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("home", Home, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("end", End, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("ctrl-a", SelectAll, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("ctrl-v", Paste, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("ctrl-c", Copy, Some(SEARCH_INPUT_KEY_CONTEXT)),
        KeyBinding::new("ctrl-x", Cut, Some(SEARCH_INPUT_KEY_CONTEXT)),
    ]);
}

type ChangeCallback = Rc<dyn Fn(&str, &mut Window, &mut App)>;
type FocusCallback = Rc<dyn Fn(&mut Window, &mut App)>;

/// Single-line text input entity supporting IME, caret, selection, clipboard, and placeholder text.
pub struct SearchInput {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    scroll_offset_x: Pixels,
    is_selecting: bool,
    text_color: Hsla,
    placeholder_color: Hsla,
    cursor_color: Hsla,
    selection_color: Hsla,
    on_change: Option<ChangeCallback>,
    on_focus_click: Option<FocusCallback>,
}

impl SearchInput {
    #[must_use]
    pub fn new(
        cx: &mut Context<Self>,
        placeholder: impl Into<SharedString>,
        text_color: Hsla,
        placeholder_color: Hsla,
        cursor_color: Hsla,
        selection_color: Hsla,
    ) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            content: SharedString::default(),
            placeholder: placeholder.into(),
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            scroll_offset_x: px(0.0),
            is_selecting: false,
            text_color,
            placeholder_color,
            cursor_color,
            selection_color,
            on_change: None,
            on_focus_click: None,
        }
    }

    pub fn on_change(&mut self, cb: impl Fn(&str, &mut Window, &mut App) + 'static) {
        self.on_change = Some(Rc::new(cb));
    }

    pub fn on_focus_click(&mut self, cb: impl Fn(&mut Window, &mut App) + 'static) {
        self.on_focus_click = Some(Rc::new(cb));
    }

    pub fn set_colors(
        &mut self,
        text_color: Hsla,
        placeholder_color: Hsla,
        cursor_color: Hsla,
        selection_color: Hsla,
    ) {
        self.text_color = text_color;
        self.placeholder_color = placeholder_color;
        self.cursor_color = cursor_color;
        self.selection_color = selection_color;
    }

    #[allow(dead_code)]
    #[must_use]
    pub fn text(&self) -> &str {
        self.content.as_ref()
    }

    #[must_use]
    pub fn has_selection(&self) -> bool {
        !self.selected_range.is_empty()
    }

    #[must_use]
    pub fn has_marked_text(&self) -> bool {
        self.marked_range.is_some()
    }

    pub fn select_all_text(&mut self, window: &Window, cx: &mut Context<Self>) {
        self.selected_range = 0..self.content.len();
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    pub fn clear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.content.is_empty() {
            return;
        }
        self.content = SharedString::default();
        self.selected_range = 0..0;
        self.selection_reversed = false;
        self.marked_range = None;
        self.last_layout = None;
        self.last_bounds = None;
        self.scroll_offset_x = px(0.0);
        self.is_selecting = false;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn emit_change(&self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(cb) = self.on_change.clone() {
            let text = self.content.to_string();
            cb(&text, window, cx);
        }
    }

    fn left(&mut self, _: &Left, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.start, window, cx);
        }
    }

    fn right(&mut self, _: &Right, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), window, cx);
        } else {
            self.move_to(self.selected_range.end, window, cx);
        }
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.select_all_text(window, cx);
    }

    fn home(&mut self, _: &Home, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), window, cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let prev = self.previous_boundary(self.cursor_offset());
            if self.cursor_offset() == prev {
                return;
            }
            self.select_to(prev, window, cx);
        }
        let target = self.range_to_utf16(&self.selected_range);
        self.replace_text_in_range(Some(target), "", window, cx);
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let next = self.next_boundary(self.cursor_offset());
            if self.cursor_offset() == next {
                return;
            }
            self.select_to(next, window, cx);
        }
        let target = self.range_to_utf16(&self.selected_range);
        self.replace_text_in_range(Some(target), "", window, cx);
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            let sanitized = sanitize_single_line(&text, true);
            let target = self.range_to_utf16(&self.selected_range);
            self.replace_text_in_range(Some(target), &sanitized, window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        } else {
            // Propagate so parent can copy the selected file path when nothing is selected.
            cx.propagate();
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
            let target = self.range_to_utf16(&self.selected_range);
            self.replace_text_in_range(Some(target), "", window, cx);
        }
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.is_selecting = true;
        self.marked_range = None;
        self.focus_handle.focus(window, cx);
        if let Some(cb) = self.on_focus_click.clone() {
            cb(window, cx);
        }
        if event.click_count >= 3 {
            self.select_all_text(window, cx);
            return;
        }
        if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _window: &mut Window, _: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }

    fn move_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        self.selected_range = offset..offset;
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }
        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return 0;
        };
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        line.closest_index_for_x(position.x - bounds.left() + self.scroll_offset_x)
    }

    fn select_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        self.marked_range = None;
        if self.selection_reversed {
            self.selected_range.start = offset;
        } else {
            self.selected_range.end = offset;
        }
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;
        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }
        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;
        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }
        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        let norm = normalize_range(range_utf16);
        let start = self.offset_from_utf16(norm.start);
        let end = self.offset_from_utf16(norm.end);
        start.min(end)..start.max(end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }
}

impl EntityInputHandler for SearchInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_range = self.range_from_utf16(&range_utf16);
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.content.encode_utf16().count())
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|r| self.range_from_utf16(r))
            .or_else(|| self.marked_range.clone())
            .unwrap_or_else(|| self.selected_range.clone());

        let cleaned = sanitize_single_line(new_text, false);
        let kept_len = self.content.len().saturating_sub(range.end - range.start);
        let allowed_new = MAX_QUERY_BYTES.saturating_sub(kept_len);
        let sanitized = truncate_utf8_bytes(&cleaned, allowed_new);

        let mut next = String::with_capacity(kept_len + sanitized.len());
        next.push_str(&self.content[0..range.start]);
        next.push_str(sanitized);
        next.push_str(&self.content[range.end..]);

        self.content = next.into();
        let caret = range.start + sanitized.len();
        self.selected_range = caret..caret;
        self.selection_reversed = false;
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        self.emit_change(window, cx);
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|r| self.range_from_utf16(r))
            .or_else(|| self.marked_range.clone())
            .unwrap_or_else(|| self.selected_range.clone());

        let cleaned = sanitize_single_line(new_text, false);
        let kept_len = self.content.len().saturating_sub(range.end - range.start);
        let allowed_new = MAX_QUERY_BYTES.saturating_sub(kept_len);
        let sanitized = truncate_utf8_bytes(&cleaned, allowed_new);

        let mut next = String::with_capacity(kept_len + sanitized.len());
        next.push_str(&self.content[0..range.start]);
        next.push_str(sanitized);
        next.push_str(&self.content[range.end..]);
        self.content = next.into();

        self.marked_range =
            (!sanitized.is_empty()).then_some(range.start..range.start + sanitized.len());
        let insertion_start_utf16 = self.offset_to_utf16(range.start);
        let inserted_len_utf16 = sanitized.encode_utf16().count();
        self.selected_range = new_selected_range_utf16
            .map(|sel| {
                let norm = normalize_range(&sel);
                self.range_from_utf16(
                    &(insertion_start_utf16 + norm.start.min(inserted_len_utf16)
                        ..insertion_start_utf16 + norm.end.min(inserted_len_utf16)),
                )
            })
            .unwrap_or_else(|| range.start + sanitized.len()..range.start + sanitized.len());
        self.selection_reversed = false;
        window.notify_text_input_changed(&self.focus_handle);
        self.emit_change(window, cx);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        if last_layout.text != self.content {
            return None;
        }
        let range = self.range_from_utf16(&range_utf16);
        Some(Bounds::from_corners(
            point(
                bounds.left() + last_layout.x_for_index(range.start),
                bounds.top(),
            ),
            point(
                bounds.left() + last_layout.x_for_index(range.end),
                bounds.bottom(),
            ),
        ))
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(range_utf16, bounds, window, cx)
            .into_iter()
            .collect()
    }

    fn character_index_for_point(
        &mut self,
        pt: Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let line_point = self.last_bounds?.localize(&pt)?;
        let last_layout = self.last_layout.as_ref()?;
        if last_layout.text != self.content {
            return None;
        }
        let utf8_index = last_layout.closest_index_for_x(line_point.x);
        Some(self.offset_to_utf16(utf8_index))
    }
}

struct SearchTextElement {
    input: gpui::Entity<SearchInput>,
}

struct PrepaintState {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
    scroll_offset_x: Pixels,
}

impl Element for SearchTextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let content = input.content.clone();
        let selected_range = input.selected_range.clone();
        let cursor_idx = input.cursor_offset();
        let style = window.text_style();
        let cursor_color = input.cursor_color;
        let selection_color = input.selection_color;

        let (display_text, text_color) = if content.is_empty() {
            (input.placeholder.clone(), input.placeholder_color)
        } else {
            (content, input.text_color)
        };

        let base_run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if let Some(marked) = input.marked_range.as_ref()
            && marked.end <= display_text.len()
        {
            vec![
                TextRun {
                    len: marked.start,
                    ..base_run.clone()
                },
                TextRun {
                    len: marked.end - marked.start,
                    underline: Some(UnderlineStyle {
                        color: Some(base_run.color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                    ..base_run.clone()
                },
                TextRun {
                    len: display_text.len() - marked.end,
                    ..base_run
                },
            ]
            .into_iter()
            .filter(|r| r.len > 0)
            .collect()
        } else {
            vec![base_run]
        };

        let font_size = style.font_size.to_pixels(window.rem_size());
        let line = window
            .text_system()
            .shape_line(display_text, font_size, &runs, None);

        let caret_x = if input.content.is_empty() {
            px(0.0)
        } else {
            line.x_for_index(cursor_idx.min(input.content.len()))
        };

        // Keep caret horizontally visible within `bounds` for long single-line queries.
        let view_w = (bounds.right() - bounds.left()).max(px(1.0));
        let pad_x = px(4.0);
        let mut scroll_offset_x = input.scroll_offset_x;
        if input.content.is_empty() {
            scroll_offset_x = px(0.0);
        } else {
            if caret_x < scroll_offset_x {
                scroll_offset_x = (caret_x - pad_x).max(px(0.0));
            } else if caret_x > scroll_offset_x + view_w - pad_x {
                scroll_offset_x = (caret_x - view_w + pad_x).max(px(0.0));
            }
            let max_scroll = (line.width - view_w + pad_x).max(px(0.0));
            if scroll_offset_x > max_scroll {
                scroll_offset_x = max_scroll;
            }
        }

        let (selection, cursor) = if selected_range.is_empty() || input.content.is_empty() {
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(
                            bounds.left() + caret_x - scroll_offset_x,
                            bounds.top() + px(2.0),
                        ),
                        size(
                            px(2.0),
                            (bounds.bottom() - bounds.top() - px(4.0)).max(px(12.0)),
                        ),
                    ),
                    cursor_color,
                )),
            )
        } else {
            (
                Some(fill(
                    Bounds::from_corners(
                        point(
                            bounds.left() + line.x_for_index(selected_range.start)
                                - scroll_offset_x,
                            bounds.top() + px(1.0),
                        ),
                        point(
                            bounds.left() + line.x_for_index(selected_range.end) - scroll_offset_x,
                            bounds.bottom() - px(1.0),
                        ),
                    ),
                    selection_color,
                )),
                None,
            )
        };

        PrepaintState {
            line: Some(line),
            cursor,
            selection,
            scroll_offset_x,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        let scroll_offset_x = prepaint.scroll_offset_x;
        if let Some(selection) = prepaint.selection.take() {
            window.paint_quad(selection);
        }
        if let Some(line) = prepaint.line.take() {
            let origin = point(bounds.origin.x - scroll_offset_x, bounds.origin.y);
            let _ = line.paint(
                origin,
                window.line_height(),
                TextAlign::Left,
                None,
                window,
                cx,
            );
            if focus_handle.is_focused(window)
                && let Some(cursor) = prepaint.cursor.take()
            {
                window.paint_quad(cursor);
            }
            self.input.update(cx, |input, _cx| {
                input.last_layout = Some(line);
                input.last_bounds = Some(bounds);
                input.scroll_offset_x = scroll_offset_x;
            });
        }
    }
}

impl Render for SearchInput {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_1()
            .items_center()
            .overflow_hidden()
            .key_context(SEARCH_INPUT_KEY_CONTEXT)
            .track_focus(&self.focus_handle)
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .text_size(px(16.0))
            .line_height(px(24.0))
            .child(SearchTextElement { input: cx.entity() })
    }
}

impl Focusable for SearchInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_single_line_strips_or_replaces_newlines() {
        assert_eq!(sanitize_single_line("a\r\nb\nc", false), "abc");
        assert_eq!(sanitize_single_line("a\r\nb\nc", true), "a  b c");
    }

    #[test]
    fn truncate_utf8_bytes_preserves_char_boundaries() {
        let s = "a😀b"; // bytes: 1 + 4 + 1 = 6
        assert_eq!(truncate_utf8_bytes(s, 6), "a😀b");
        assert_eq!(truncate_utf8_bytes(s, 4), "a");
        assert_eq!(truncate_utf8_bytes(s, 5), "a😀");
        assert_eq!(truncate_utf8_bytes(s, 0), "");
    }

    #[test]
    #[allow(clippy::reversed_empty_ranges)]
    fn normalize_range_swaps_inverted_bounds() {
        assert_eq!(normalize_range(&(5..2)), 2..5);
        assert_eq!(normalize_range(&(2..5)), 2..5);
        assert_eq!(normalize_range(&(3..3)), 3..3);
    }
}
