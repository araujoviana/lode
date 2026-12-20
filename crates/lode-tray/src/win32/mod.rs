//! Native Win32 search window, virtualized ListViews, system tray icon,
//! global hotkey, dark/light theming, and HKCU Run autostart management.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::Arc;
use std::sync::atomic::{AtomicIsize, Ordering};

use lode_engine::{EngineConfig, OperatingMode};
use lode_tray::config::{HotkeySpec, SettingsStore, ThemeMode};
use lode_tray::format::{
    format_location_badge, format_size, format_source_badge, format_timestamp_ms,
};
use lode_tray::viewmodel::{ActivePane, KeyAction, TrayViewModel, UiEffect};
use lode_tray::worker::{EngineWorker, WorkerCommand, WorkerConfig, WorkerEvent};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, GlobalFree, HANDLE, HINSTANCE, HWND, LPARAM,
    LRESULT, POINT, RECT, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows_sys::Win32::Graphics::Gdi::{
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, CreateFontW, CreateSolidBrush, DEFAULT_CHARSET,
    DEFAULT_PITCH, DeleteObject, FF_SWISS, FW_NORMAL, FillRect, HBRUSH, HDC, HFONT, InvalidateRect,
    OUT_DEFAULT_PRECIS, SetBkColor, SetTextColor, UpdateWindow,
};
use windows_sys::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegDeleteValueW, RegOpenKeyExW,
    RegSetValueExW,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Controls::{
    BST_UNCHECKED, EM_SETSEL, ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx,
    LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW, LVIF_STATE, LVIF_TEXT, LVIS_FOCUSED, LVIS_SELECTED, LVITEMW,
    LVM_ENSUREVISIBLE, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW, LVM_REDRAWITEMS, LVM_SETBKCOLOR,
    LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMCOUNT, LVM_SETITEMSTATE, LVM_SETTEXTBKCOLOR,
    LVM_SETTEXTCOLOR, LVN_GETDISPINFOW, LVN_ITEMCHANGED, LVNI_SELECTED, LVS_EX_DOUBLEBUFFER,
    LVS_EX_FULLROWSELECT, LVS_OWNERDATA, LVS_REPORT, LVS_SHOWSELALWAYS, LVS_SINGLESEL,
    LVSICF_NOINVALIDATEALL, LVSICF_NOSCROLL, NM_DBLCLK, NM_SETFOCUS, NMHDR, NMLISTVIEW,
    NMLVDISPINFOW, WC_LISTVIEWW,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    GetFocus, GetKeyState, MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN, RegisterHotKey,
    SetFocus, UnregisterHotKey, VK_CONTROL, VK_DOWN, VK_ESCAPE, VK_F1, VK_NEXT, VK_PRIOR,
    VK_RETURN, VK_SHIFT, VK_SPACE, VK_TAB, VK_UP,
};
use windows_sys::Win32::UI::Shell::{
    BIF_NEWDIALOGSTYLE, BIF_RETURNONLYFSDIRS, BROWSEINFOW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD,
    NIM_DELETE, NOTIFYICONDATAW, SHBrowseForFolderW, SHGetPathFromIDListW, Shell_NotifyIconW,
    ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BM_SETCHECK, BS_AUTOCHECKBOX, BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW,
    CW_USEDEFAULT, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, EN_CHANGE, EN_SETFOCUS, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_READONLY, FindWindowW, GWLP_USERDATA, GetClientRect, GetCursorPos, GetForegroundWindow,
    GetMessageW, GetWindowLongPtrW, GetWindowTextLengthW, GetWindowTextW, HICON, IDC_ARROW,
    IDI_APPLICATION, IDYES, IsChild, IsWindowVisible, LoadCursorW, LoadIconW, MB_DEFBUTTON2,
    MB_ICONWARNING, MB_YESNO, MF_CHECKED, MF_ENABLED, MF_GRAYED, MF_SEPARATOR, MF_STRING,
    MF_UNCHECKED, MSG, MessageBoxW, MoveWindow, PostMessageW, PostQuitMessage, RegisterClassExW,
    SW_HIDE, SW_SHOW, SW_SHOWNORMAL, SendMessageW, SetForegroundWindow, SetWindowLongPtrW,
    SetWindowTextW, ShowWindow, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu,
    TranslateMessage, WM_APP, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_CTLCOLORBTN,
    WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_ERASEBKGND, WM_HOTKEY, WM_KEYDOWN,
    WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NOTIFY, WM_RBUTTONUP, WM_SETFONT, WM_SIZE, WNDCLASSEXW,
    WS_BORDER, WS_CHILD, WS_EX_CLIENTEDGE, WS_OVERLAPPEDWINDOW, WS_VISIBLE, WS_VSCROLL,
};

use crate::LaunchConfig;

const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_SHOW: u32 = WM_APP + 2;
const WM_APP_WORKER_EVENT: u32 = WM_APP + 3;

const TRAY_ICON_ID: u32 = 1;
const HOTKEY_ID: i32 = 1;
const CF_UNICODETEXT_FORMAT: u32 = 13;
const ERROR_FILE_NOT_FOUND_CODE: u32 = 2;
const SS_LEFT_STYLE: u32 = 0x0000;
const SS_ENDELLIPSIS_STYLE: u32 = 0x4000;

const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE_NAME: &str = "Lode";

// Child control IDs
const ID_SEARCH: usize = 1001;
const ID_CHK_REGEX: usize = 1002;
const ID_CHK_CASE: usize = 1003;
const ID_CHK_WORD: usize = 1004;
const ID_BTN_SOURCE: usize = 1005;
const ID_BTN_DIAG: usize = 1006;
const ID_BTN_THEME: usize = 1007;
const ID_LBL_NAMES: usize = 1008;
const ID_LIST_NAMES: usize = 1009;
const ID_LBL_CONTENT: usize = 1010;
const ID_LIST_CONTENT: usize = 1011;
const ID_LBL_PREVIEW: usize = 1012;
const ID_PREVIEW: usize = 1013;
const ID_BTN_ADD_FOLDER: usize = 1014;
const ID_BTN_DELETE_ALL: usize = 1015;
const ID_STATUS: usize = 1016;

// Tray menu command IDs
const ID_TRAY_SHOW: usize = 2001;
const ID_TRAY_DIAGNOSTICS: usize = 2002;
const ID_TRAY_THEME: usize = 2003;
const ID_TRAY_AUTOSTART: usize = 2004;
const ID_TRAY_EXIT: usize = 2005;

// Layout constants
const PADDING: i32 = 8;
const TOP_BAR_H: i32 = 28;
const LABEL_H: i32 = 18;
const STATUS_H: i32 = 22;
const ACTION_ROW_H: i32 = 28;

// Theme palette (COLORREF = 0x00BB_GGRR)
#[derive(Clone, Copy)]
struct Palette {
    win_bg: u32,
    ctrl_bg: u32,
    text_fg: u32,
    muted_fg: u32,
}

fn palette_for(theme: ThemeMode) -> Palette {
    match theme {
        ThemeMode::Dark => Palette {
            win_bg: 0x0020_1E1E,
            ctrl_bg: 0x002A_2827,
            text_fg: 0x00F0_F0F0,
            muted_fg: 0x00C8_C8C8,
        },
        ThemeMode::Light => Palette {
            win_bg: 0x00F5_F5F5,
            ctrl_bg: 0x00FF_FFFF,
            text_fg: 0x001E_1E1E,
            muted_fg: 0x0045_4545,
        },
    }
}

/// Computes a deterministic 64-bit FNV-1a hash for portable instance isolation.
#[must_use]
pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut hash = FNV_OFFSET;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

fn instance_names(mode: OperatingMode, portable_root: Option<&Path>) -> (String, String) {
    if mode == OperatingMode::Portable {
        let root_str = portable_root
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        let suffix = format!("{:016x}", fnv1a_64(root_str.as_bytes()));
        (
            format!("Local\\LodeTraySingleInstance_{suffix}"),
            format!("LodeTrayMainWindow_{suffix}"),
        )
    } else {
        (
            "Local\\LodeTraySingleInstance".to_string(),
            "LodeTrayMainWindow".to_string(),
        )
    }
}

/// Converts a [`HotkeySpec`] into Win32 `(modifiers, vk_code)` suitable for `RegisterHotKey`.
pub(crate) fn hotkey_to_win32(spec: &HotkeySpec) -> Result<(u32, u32), String> {
    spec.validate()?;
    let mut mods = MOD_NOREPEAT;
    if spec.alt {
        mods |= MOD_ALT;
    }
    if spec.ctrl {
        mods |= MOD_CONTROL;
    }
    if spec.shift {
        mods |= MOD_SHIFT;
    }
    if spec.win {
        mods |= MOD_WIN;
    }

    let trimmed = spec.key.trim();
    let vk = if trimmed.eq_ignore_ascii_case("space") {
        u32::from(VK_SPACE)
    } else if trimmed.len() == 1 {
        let ch = trimmed
            .chars()
            .next()
            .ok_or_else(|| "empty hotkey key".to_string())?;
        if ch.is_ascii_alphabetic() {
            u32::from(ch.to_ascii_uppercase() as u8)
        } else if ch.is_ascii_digit() {
            u32::from(ch as u8)
        } else {
            return Err(format!("unsupported hotkey key '{trimmed}'"));
        }
    } else if let Some(rest) = trimmed.strip_prefix(['f', 'F'])
        && let Ok(num) = rest.parse::<u8>()
        && (1..=12).contains(&num)
    {
        u32::from(VK_F1) + u32::from(num - 1)
    } else {
        return Err(format!("unsupported hotkey key '{trimmed}'"));
    };

    Ok((mods, vk))
}

/// Formats an `explorer.exe /select,"<path>"` argument while rejecting embedded quotes,
/// NULs, control characters, trailing backslashes (to prevent `\"` quote-escaping), and roots.
pub(crate) fn escape_explorer_select_arg(path: &Path) -> Result<String, String> {
    let raw = path.to_string_lossy();
    if raw.is_empty() {
        return Err("cannot reveal empty path".to_string());
    }
    if raw.chars().any(|c| c == '"' || c == '\0' || c.is_control()) {
        return Err("path contains disallowed quote, NUL, or control character".to_string());
    }
    let trimmed = raw.trim_end_matches('\\');
    if trimmed.is_empty() || trimmed.ends_with(':') {
        return Err("cannot reveal filesystem root in explorer".to_string());
    }
    Ok(format!("/select,\"{trimmed}\""))
}

/// Validates a target path before passing it to `ShellExecuteW("open", ...)`.
pub(crate) fn validate_shell_open_path(path: &Path) -> Result<String, String> {
    if !path.is_absolute() {
        return Err("refusing to open non-absolute path".to_string());
    }
    let raw = path.to_string_lossy();
    if raw.is_empty() || raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("path contains disallowed NUL or control character".to_string());
    }
    Ok(raw.into_owned())
}

fn explorer_exe_path_from(system_root: Option<&OsStr>) -> PathBuf {
    match system_root {
        Some(root) if !root.is_empty() => PathBuf::from(root).join("explorer.exe"),
        _ => PathBuf::from(r"C:\Windows\explorer.exe"),
    }
}

/// Formats the HKCU Run autostart command `"<exe>" --minimized`, rejecting quotes, NULs,
/// or control characters.
pub(crate) fn build_autostart_command(exe_path: &Path) -> Result<String, String> {
    let raw = exe_path.to_string_lossy();
    if raw.is_empty() {
        return Err("executable path is empty".to_string());
    }
    if raw.chars().any(|c| c == '"' || c == '\0' || c.is_control()) {
        return Err(
            "executable path contains disallowed quote, NUL, or control character".to_string(),
        );
    }
    Ok(format!("\"{raw}\" --minimized"))
}

/// Normalizes `\n` to `\r\n` for Win32 multiline `EDIT` controls without doubling `\r\n`.
#[must_use]
pub(crate) fn to_crlf(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 16);
    let mut prev_cr = false;
    for ch in input.chars() {
        if ch == '\n' && !prev_cr {
            out.push_str("\r\n");
        } else {
            out.push(ch);
        }
        prev_cr = ch == '\r';
    }
    out
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Writes UTF-16 code units into `dst`, truncating cleanly at `max_chars - 1` and NUL-terminating.
fn write_wide_trunc(dst: *mut u16, max_chars: i32, text: &str) {
    if dst.is_null() || max_chars <= 0 {
        return;
    }
    let cap = (max_chars - 1) as usize;
    let mut units: Vec<u16> = Vec::with_capacity(cap.min(text.len()));
    for unit in text.encode_utf16() {
        if units.len() >= cap {
            break;
        }
        units.push(unit);
    }
    if units.len() == cap
        && let Some(&last) = units.last()
        && (0xD800..=0xDBFF).contains(&last)
    {
        // Avoid leaving an unpaired leading surrogate at the truncation boundary.
        units.pop();
    }
    // SAFETY: Caller (`LVN_GETDISPINFOW` buffer or test harness) guarantees `dst`
    // points to a writable buffer of at least `max_chars` `u16` elements.
    unsafe {
        for (i, unit) in units.iter().enumerate() {
            *dst.add(i) = *unit;
        }
        *dst.add(units.len()) = 0;
    }
}

fn read_window_text(hwnd: HWND) -> String {
    // SAFETY: `hwnd` is a valid window handle owned by this thread.
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len <= 0 {
        return String::new();
    }
    let mut buf = vec![0u16; (len as usize) + 1];
    let max_count = i32::try_from(buf.len()).unwrap_or(i32::MAX);
    // SAFETY: `buf` has capacity `len + 1` UTF-16 code units.
    let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), max_count) };
    if copied <= 0 {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..copied as usize])
}

struct MutexGuard {
    handle: HANDLE,
}

impl Drop for MutexGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was returned by `CreateMutexW` and is closed once on drop.
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = null_mut();
        }
    }
}

struct TrayIconGuard {
    hwnd: HWND,
    active: bool,
}

impl TrayIconGuard {
    fn add(hwnd: HWND) -> Result<Self, String> {
        let mut nid = build_notify_icon_data(hwnd);
        // SAFETY: `nid` is initialized with `cbSize`, valid `hwnd`, icon, message, and tooltip.
        let ok = unsafe { Shell_NotifyIconW(NIM_ADD, &raw mut nid) };
        if ok == 0 {
            return Err("Shell_NotifyIconW(NIM_ADD) failed".to_string());
        }
        Ok(Self { hwnd, active: true })
    }

    fn remove(&mut self) {
        if self.active {
            let mut nid = build_notify_icon_data(self.hwnd);
            // SAFETY: Removes the previously registered tray icon identified by `(hWnd, uID)`.
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &raw mut nid);
            }
            self.active = false;
        }
    }
}

impl Drop for TrayIconGuard {
    fn drop(&mut self) {
        self.remove();
    }
}

fn build_notify_icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    // SAFETY: `NOTIFYICONDATAW` is a Win32 C POD struct where zeroed memory is valid prior to field setup.
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY;
    // SAFETY: Standard Win32 system application icon handle; does not require destruction.
    nid.hIcon = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };
    let tip = to_wide("Lode Search");
    let count = tip.len().min(nid.szTip.len());
    nid.szTip[..count].copy_from_slice(&tip[..count]);
    nid
}

#[derive(Clone, Copy)]
struct Controls {
    hwnd_search: HWND,
    hwnd_chk_regex: HWND,
    hwnd_chk_case: HWND,
    hwnd_chk_word: HWND,
    hwnd_btn_source: HWND,
    hwnd_btn_diag: HWND,
    hwnd_btn_theme: HWND,
    hwnd_lbl_names: HWND,
    hwnd_list_names: HWND,
    hwnd_lbl_content: HWND,
    hwnd_list_content: HWND,
    hwnd_lbl_preview: HWND,
    hwnd_preview: HWND,
    hwnd_btn_add_folder: HWND,
    hwnd_btn_delete_all: HWND,
    hwnd_status: HWND,
}

struct AppState {
    hwnd_atomic: Arc<AtomicIsize>,
    controls: Controls,
    vm: TrayViewModel,
    settings_store: SettingsStore,
    mode: OperatingMode,
    worker: Option<EngineWorker>,
    tray: TrayIconGuard,
    bg_brush: HBRUSH,
    ctrl_brush: HBRUSH,
    ui_font: HFONT,
    suppress_search_change: bool,
    suppress_list_change: bool,
    in_modal: bool,
    pending_exit: bool,
    hotkey_registered: bool,
}

fn live_state_ptr(hwnd: HWND) -> *mut AppState {
    // SAFETY: Reads `GWLP_USERDATA` for `hwnd` on the UI thread.
    unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState }
}

fn exit_modal_and_check_alive(hwnd: HWND) -> Option<*mut AppState> {
    let ptr = live_state_ptr(hwnd);
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `ptr` is non-null in `GWLP_USERDATA` on the UI thread.
    let should_destroy = unsafe {
        let s = &mut *ptr;
        s.in_modal = false;
        let pending = s.pending_exit;
        s.pending_exit = false;
        pending
    };
    if should_destroy {
        // SAFETY: Deferred exit requested while modal loop was active.
        unsafe {
            DestroyWindow(hwnd);
        }
        return None;
    }
    Some(ptr)
}

struct ListChangeSuppressGuard(*mut AppState);

impl Drop for ListChangeSuppressGuard {
    fn drop(&mut self) {
        // SAFETY: Always resets `suppress_list_change` on the UI thread when leaving scope.
        unsafe {
            (*self.0).suppress_list_change = false;
        }
    }
}

impl AppState {
    fn destroy_gdi(&mut self) {
        // SAFETY: Any non-null HBRUSH / HFONT stored in `AppState` was created via
        // `CreateSolidBrush` / `CreateFontW` and is deleted at most once here.
        unsafe {
            if !self.bg_brush.is_null() {
                DeleteObject(self.bg_brush);
                self.bg_brush = null_mut();
            }
            if !self.ctrl_brush.is_null() {
                DeleteObject(self.ctrl_brush);
                self.ctrl_brush = null_mut();
            }
            if !self.ui_font.is_null() {
                DeleteObject(self.ui_font);
                self.ui_font = null_mut();
            }
        }
    }
}

fn layout_controls(c: &Controls, hwnd: HWND) {
    let mut rc = RECT::default();
    // SAFETY: `hwnd` is the main window handle and `rc` is stack-allocated.
    unsafe {
        GetClientRect(hwnd, &raw mut rc);
    }
    let w = (rc.right - rc.left).max(480);
    let h = (rc.bottom - rc.top).max(320);

    let chk_w = 64;
    let src_w = 72;
    let diag_w = 92;
    let theme_w = 64;
    let fixed_right = (chk_w * 3) + src_w + diag_w + theme_w + (PADDING * 6);
    let search_w = (w - PADDING * 2 - fixed_right).max(140);

    let mut x = PADDING;
    let y = PADDING;
    // SAFETY: All child HWNDs belong to `hwnd` and coordinates are clamped positive.
    unsafe {
        MoveWindow(c.hwnd_search, x, y, search_w, TOP_BAR_H, 1);
        x += search_w + PADDING;
        MoveWindow(c.hwnd_chk_regex, x, y, chk_w, TOP_BAR_H, 1);
        x += chk_w + PADDING;
        MoveWindow(c.hwnd_chk_case, x, y, chk_w, TOP_BAR_H, 1);
        x += chk_w + PADDING;
        MoveWindow(c.hwnd_chk_word, x, y, chk_w, TOP_BAR_H, 1);
        x += chk_w + PADDING;
        MoveWindow(c.hwnd_btn_source, x, y, src_w, TOP_BAR_H, 1);
        x += src_w + PADDING;
        MoveWindow(c.hwnd_btn_diag, x, y, diag_w, TOP_BAR_H, 1);
        x += diag_w + PADDING;
        MoveWindow(c.hwnd_btn_theme, x, y, theme_w, TOP_BAR_H, 1);

        let body_y = PADDING * 2 + TOP_BAR_H;
        let status_y = h - PADDING - STATUS_H;
        let body_h = (status_y - PADDING - body_y).max(120);

        let inner_w = (w - PADDING * 3).max(200);
        let left_w = ((inner_w * 55) / 100).max(200);
        let right_w = (inner_w - left_w).max(160);
        let right_x = PADDING * 2 + left_w;

        // Left pane: two stacked virtual ListViews
        let half_list_h = ((body_h - LABEL_H * 2 - PADDING * 3) / 2).max(40);
        MoveWindow(c.hwnd_lbl_names, PADDING, body_y, left_w, LABEL_H, 1);
        let names_list_y = body_y + LABEL_H + 4;
        MoveWindow(
            c.hwnd_list_names,
            PADDING,
            names_list_y,
            left_w,
            half_list_h,
            1,
        );

        let content_lbl_y = names_list_y + half_list_h + PADDING;
        MoveWindow(
            c.hwnd_lbl_content,
            PADDING,
            content_lbl_y,
            left_w,
            LABEL_H,
            1,
        );
        let content_list_y = content_lbl_y + LABEL_H + 4;
        let content_list_h = (body_y + body_h - content_list_y).max(40);
        MoveWindow(
            c.hwnd_list_content,
            PADDING,
            content_list_y,
            left_w,
            content_list_h,
            1,
        );

        // Right pane: preview/diagnostics + bottom action row
        MoveWindow(c.hwnd_lbl_preview, right_x, body_y, right_w, LABEL_H, 1);
        let preview_y = body_y + LABEL_H + 4;
        let preview_h = (body_h - LABEL_H - 4 - ACTION_ROW_H - PADDING).max(60);
        MoveWindow(c.hwnd_preview, right_x, preview_y, right_w, preview_h, 1);

        let action_y = preview_y + preview_h + PADDING;
        let btn_w = ((right_w - PADDING) / 2).max(70);
        MoveWindow(
            c.hwnd_btn_add_folder,
            right_x,
            action_y,
            btn_w,
            ACTION_ROW_H,
            1,
        );
        MoveWindow(
            c.hwnd_btn_delete_all,
            right_x + btn_w + PADDING,
            action_y,
            right_w - btn_w - PADDING,
            ACTION_ROW_H,
            1,
        );

        // Bottom status bar
        MoveWindow(
            c.hwnd_status,
            PADDING,
            status_y,
            w - PADDING * 2,
            STATUS_H,
            1,
        );
    }
}

fn apply_theme(state: *mut AppState, hwnd: HWND) {
    let (controls, theme) = {
        // SAFETY: Called on UI thread with valid `state` pointer; borrow ends before Win32 calls.
        let s = unsafe { &*state };
        (s.controls, s.vm.settings.theme)
    };
    let pal = palette_for(theme);
    let is_dark = theme == ThemeMode::Dark;

    // SAFETY: Creates new solid brushes for the active theme palette.
    let (new_bg, new_ctrl) =
        unsafe { (CreateSolidBrush(pal.win_bg), CreateSolidBrush(pal.ctrl_bg)) };

    let (old_bg, old_ctrl) = {
        // SAFETY: Short exclusive borrow to swap brush handles only.
        let s = unsafe { &mut *state };
        let ob = std::mem::replace(&mut s.bg_brush, new_bg);
        let oc = std::mem::replace(&mut s.ctrl_brush, new_ctrl);
        (ob, oc)
    };

    // SAFETY: Deletes replaced GDI brush handles that are no longer referenced in `AppState`.
    unsafe {
        if !old_bg.is_null() {
            DeleteObject(old_bg);
        }
        if !old_ctrl.is_null() {
            DeleteObject(old_ctrl);
        }
    }

    let dark_val: i32 = i32::from(is_dark);
    let theme_label = to_wide(if is_dark { "Light" } else { "Dark" });

    // SAFETY: Updates DWM dark mode attribute, ListView colors, theme button text, and repaints.
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
            (&raw const dark_val).cast(),
            std::mem::size_of::<i32>() as u32,
        );
        for lv in [controls.hwnd_list_names, controls.hwnd_list_content] {
            SendMessageW(lv, LVM_SETBKCOLOR, 0, pal.ctrl_bg as LPARAM);
            SendMessageW(lv, LVM_SETTEXTBKCOLOR, 0, pal.ctrl_bg as LPARAM);
            SendMessageW(lv, LVM_SETTEXTCOLOR, 0, pal.text_fg as LPARAM);
            InvalidateRect(lv, null(), 1);
        }
        SetWindowTextW(controls.hwnd_btn_theme, theme_label.as_ptr());
        InvalidateRect(hwnd, null(), 1);
    }
}

fn sync_listview_selection(
    state: *mut AppState,
    hwnd_list: HWND,
    selected: Option<usize>,
    count: usize,
) {
    let desired = selected.filter(|&i| i < count);
    // SAFETY: Queries currently selected row index in virtual ListView (`LVS_SINGLESEL`).
    let current_sel = unsafe {
        SendMessageW(
            hwnd_list,
            LVM_GETNEXTITEM,
            usize::MAX,
            LVNI_SELECTED as LPARAM,
        )
    };
    let desired_sel = desired.map_or(-1isize, |i| i as isize);

    if current_sel != desired_sel {
        // SAFETY: Suppresses `LVN_ITEMCHANGED` during programmatic selection sync;
        // `_guard` resets `suppress_list_change` unconditionally when leaving scope.
        unsafe {
            (*state).suppress_list_change = true;
        }
        let _guard = ListChangeSuppressGuard(state);

        let clear = LVITEMW {
            mask: LVIF_STATE,
            state: 0,
            stateMask: LVIS_SELECTED | LVIS_FOCUSED,
            // SAFETY: Unused fields in LVITEMW are valid when zero-initialized.
            ..unsafe { std::mem::zeroed() }
        };
        // SAFETY: `hwnd_list` is a valid virtual ListView handle; `clear` lives for the call.
        unsafe {
            SendMessageW(
                hwnd_list,
                LVM_SETITEMSTATE,
                usize::MAX,
                (&raw const clear) as LPARAM,
            );
        }
        if let Some(idx) = desired {
            let select = LVITEMW {
                mask: LVIF_STATE,
                state: LVIS_SELECTED | LVIS_FOCUSED,
                stateMask: LVIS_SELECTED | LVIS_FOCUSED,
                // SAFETY: Unused fields in LVITEMW are valid when zero-initialized.
                ..unsafe { std::mem::zeroed() }
            };
            // SAFETY: `hwnd_list` is valid and `idx < count`.
            unsafe {
                SendMessageW(
                    hwnd_list,
                    LVM_SETITEMSTATE,
                    idx,
                    (&raw const select) as LPARAM,
                );
            }
        }
    }

    if let Some(idx) = desired {
        // SAFETY: Ensures selected item is scrolled into view without triggering `LVN_ITEMCHANGED`.
        unsafe {
            SendMessageW(hwnd_list, LVM_ENSUREVISIBLE, idx, 0);
        }
    }
}

fn refresh_results_ui(state: *mut AppState) {
    let (controls, name_count, name_total, content_count, content_total, sel_name, sel_content) = {
        // SAFETY: Valid `state` pointer; borrow ends before any `SendMessageW` / `SetWindowTextW`.
        let s = unsafe { &*state };
        (
            s.controls,
            s.vm.name_hits.len(),
            s.vm.name_total,
            s.vm.content_hits.len(),
            s.vm.content_total,
            s.vm.selected_name,
            s.vm.selected_content,
        )
    };

    let names_lbl = to_wide(&format!("Name Matches ({name_count}/{name_total})"));
    let content_lbl = to_wide(&format!(
        "Content Matches ({content_count}/{content_total})"
    ));

    // SAFETY: Child window handles are valid; no `&mut AppState` borrow is held.
    unsafe {
        SetWindowTextW(controls.hwnd_lbl_names, names_lbl.as_ptr());
        SetWindowTextW(controls.hwnd_lbl_content, content_lbl.as_ptr());

        SendMessageW(
            controls.hwnd_list_names,
            LVM_SETITEMCOUNT,
            name_count,
            (LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL) as LPARAM,
        );
        if name_count > 0 {
            SendMessageW(
                controls.hwnd_list_names,
                LVM_REDRAWITEMS,
                0,
                (name_count - 1) as LPARAM,
            );
        }
        InvalidateRect(controls.hwnd_list_names, null(), 1);

        SendMessageW(
            controls.hwnd_list_content,
            LVM_SETITEMCOUNT,
            content_count,
            (LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL) as LPARAM,
        );
        if content_count > 0 {
            SendMessageW(
                controls.hwnd_list_content,
                LVM_REDRAWITEMS,
                0,
                (content_count - 1) as LPARAM,
            );
        }
        InvalidateRect(controls.hwnd_list_content, null(), 1);
    }

    sync_listview_selection(state, controls.hwnd_list_names, sel_name, name_count);
    sync_listview_selection(
        state,
        controls.hwnd_list_content,
        sel_content,
        content_count,
    );
    refresh_preview_and_status(state);
}

fn refresh_preview_and_status(state: *mut AppState) {
    let (controls, preview_lbl, preview_text, status_text, src_label, diag_open) = {
        // SAFETY: Short shared borrow of `AppState`; dropped before Win32 calls.
        let s = unsafe { &*state };
        let diag_open = s.vm.diagnostics_open;
        let (lbl, body) = if diag_open {
            ("Diagnostics", to_crlf(&s.vm.diagnostics.to_plain_text()))
        } else {
            let body =
                s.vm.active_preview()
                    .map(|p| to_crlf(&p.to_plain_text()))
                    .unwrap_or_default();
            ("Preview", body)
        };
        (
            s.controls,
            lbl,
            body,
            s.vm.status_bar_text(),
            format!("Src: {}", s.vm.filter_bar.source_filter.label()),
            diag_open,
        )
    };

    let w_lbl = to_wide(preview_lbl);
    let w_body = to_wide(&preview_text);
    let w_status = to_wide(&status_text);
    let w_src = to_wide(&src_label);
    let w_diag = to_wide(if diag_open {
        "Close Diag"
    } else {
        "Diagnostics"
    });

    // SAFETY: All child handles are valid on the UI thread; `&mut AppState` is not borrowed.
    unsafe {
        SetWindowTextW(controls.hwnd_lbl_preview, w_lbl.as_ptr());
        SetWindowTextW(controls.hwnd_preview, w_body.as_ptr());
        SetWindowTextW(controls.hwnd_status, w_status.as_ptr());
        SetWindowTextW(controls.hwnd_btn_source, w_src.as_ptr());
        SetWindowTextW(controls.hwnd_btn_diag, w_diag.as_ptr());
    }
}

fn refresh_status_only(state: *mut AppState) {
    let (hwnd_status, status_text) = {
        // SAFETY: Short shared borrow of `AppState`.
        let s = unsafe { &*state };
        (s.controls.hwnd_status, s.vm.status_bar_text())
    };
    let w_status = to_wide(&status_text);
    // SAFETY: `hwnd_status` is a valid STATIC control handle.
    unsafe {
        SetWindowTextW(hwnd_status, w_status.as_ptr());
    }
}

fn show_and_focus_search(state: *mut AppState, hwnd: HWND) {
    let hwnd_search = {
        // SAFETY: Sets active pane to `SearchBox` and reads `hwnd_search` before Win32 calls.
        let s = unsafe { &mut *state };
        s.vm.active_pane = ActivePane::SearchBox;
        s.controls.hwnd_search
    };
    // SAFETY: Shows the main window, brings it to the foreground, focuses search box, selects all.
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        SetFocus(hwnd_search);
        SendMessageW(hwnd_search, EM_SETSEL, 0, -1);
    }
}

fn send_worker_cmd(state: *mut AppState, cmd: WorkerCommand) {
    let err_msg = {
        // SAFETY: Sends command over mpsc channel without invoking Win32 calls.
        let s = unsafe { &mut *state };
        match s.worker.as_ref() {
            Some(w) => w.send(cmd).err(),
            None => Some("worker unavailable".to_string()),
        }
    };
    if let Some(msg) = err_msg {
        {
            // SAFETY: Updates error state before refreshing status bar.
            let s = unsafe { &mut *state };
            s.vm.last_error = Some(msg);
        }
        refresh_status_only(state);
    }
}

fn save_current_settings(state: *mut AppState) {
    let (store, settings) = {
        // SAFETY: Clones store and settings snapshot before dispatching to background worker.
        let s = unsafe { &*state };
        (s.settings_store.clone(), s.vm.settings.clone())
    };
    send_worker_cmd(state, WorkerCommand::SaveSettings { store, settings });
}

fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> Result<(), String> {
    let wide = to_wide(text);
    let byte_len = wide
        .len()
        .checked_mul(2)
        .ok_or("clipboard text too large")?;
    // SAFETY: Allocates movable global memory for CF_UNICODETEXT clipboard transfer.
    let hmem = unsafe { GlobalAlloc(GMEM_MOVEABLE, byte_len) };
    if hmem.is_null() {
        return Err("GlobalAlloc failed".to_string());
    }
    // SAFETY: `hmem` was just allocated with `byte_len` bytes.
    let locked = unsafe { GlobalLock(hmem) };
    if locked.is_null() {
        // SAFETY: Free `hmem` on lock failure before ownership passes to clipboard.
        unsafe {
            GlobalFree(hmem);
        }
        return Err("GlobalLock failed".to_string());
    }
    // SAFETY: `locked` points to `byte_len` writable bytes and `wide` has `wide.len()` u16 elements.
    unsafe {
        std::ptr::copy_nonoverlapping(wide.as_ptr(), locked.cast::<u16>(), wide.len());
        GlobalUnlock(hmem);
    }
    // SAFETY: Opens clipboard owned by `hwnd`, empties it, transfers `hmem` on success, and closes.
    unsafe {
        if OpenClipboard(hwnd) == 0 {
            GlobalFree(hmem);
            return Err("OpenClipboard failed".to_string());
        }
        EmptyClipboard();
        let set_res = SetClipboardData(CF_UNICODETEXT_FORMAT, hmem as HANDLE);
        CloseClipboard();
        if set_res.is_null() {
            GlobalFree(hmem);
            return Err("SetClipboardData failed".to_string());
        }
    }
    Ok(())
}

fn open_path_in_shell(hwnd: HWND, path: &Path) -> Result<(), String> {
    let validated = validate_shell_open_path(path)?;
    let wide_op = to_wide("open");
    let wide_path = to_wide(&validated);
    // SAFETY: `ShellExecuteW` opens `path` with the default shell verb; no `&mut AppState` held.
    let res = unsafe {
        ShellExecuteW(
            hwnd,
            wide_op.as_ptr(),
            wide_path.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    let code = res as isize;
    if code <= 32 {
        return Err(format!("Failed to open path (ShellExecuteW error {code})"));
    }
    Ok(())
}

fn reveal_path_in_explorer(hwnd: HWND, path: &Path) -> Result<(), String> {
    let args = escape_explorer_select_arg(path)?;
    let explorer = explorer_exe_path_from(std::env::var_os("SystemRoot").as_deref());
    let wide_op = to_wide("open");
    let wide_exe = to_wide(&explorer.to_string_lossy());
    let wide_args = to_wide(&args);
    // SAFETY: Launches `%SystemRoot%\explorer.exe /select,"<path>"` with validated path; no `&mut AppState` held.
    let res = unsafe {
        ShellExecuteW(
            hwnd,
            wide_op.as_ptr(),
            wide_exe.as_ptr(),
            wide_args.as_ptr(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    let code = res as isize;
    if code <= 32 {
        return Err(format!(
            "Failed to reveal path in Explorer (ShellExecuteW error {code})"
        ));
    }
    Ok(())
}

fn browse_for_folder(hwnd: HWND) -> Option<PathBuf> {
    // SAFETY: Initializes STA COM for `SHBrowseForFolderW` with `BIF_NEWDIALOGSTYLE`.
    let co_hr = unsafe { CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32) };
    let should_uninit = co_hr >= 0;

    let title = to_wide("Select a folder to index in Lode");
    // SAFETY: `BROWSEINFOW` is a Win32 POD struct; zero-initialization is valid before setting fields.
    let mut bi: BROWSEINFOW = unsafe { std::mem::zeroed() };
    bi.hwndOwner = hwnd;
    bi.lpszTitle = title.as_ptr();
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;

    // SAFETY: Modal folder picker; caller holds no `&mut AppState` borrow.
    let pidl = unsafe { SHBrowseForFolderW(&raw const bi) };
    let mut chosen = None;
    if !pidl.is_null() {
        let mut buf = [0u16; 1024];
        // SAFETY: `pidl` is non-null from `SHBrowseForFolderW` and `buf` holds at least MAX_PATH chars.
        let ok = unsafe { SHGetPathFromIDListW(pidl, buf.as_mut_ptr()) };
        if ok != 0 {
            let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let s = String::from_utf16_lossy(&buf[..len]);
            if !s.is_empty() {
                chosen = Some(PathBuf::from(s));
            }
        }
        // SAFETY: Frees shell PIDL allocated by `SHBrowseForFolderW`.
        unsafe {
            CoTaskMemFree(pidl.cast::<c_void>());
        }
    }

    if should_uninit {
        // SAFETY: Matches successful `CoInitializeEx` call above.
        unsafe {
            CoUninitialize();
        }
    }
    chosen
}

fn apply_autostart_registry(mode: OperatingMode, enabled: bool) -> Result<(), String> {
    if mode == OperatingMode::Portable {
        // Strictly refuse any registry write in Portable mode.
        return Err("autostart is disabled in portable mode".to_string());
    }
    let exe_path = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let subkey = to_wide(RUN_KEY_PATH);
    let value_name = to_wide(AUTOSTART_VALUE_NAME);
    let mut hkey: HKEY = null_mut();

    // SAFETY: Opens HKCU Run key with write access; always closed before returning.
    let open_rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_SET_VALUE,
            &raw mut hkey,
        )
    };
    if open_rc != 0 {
        return Err(format!("RegOpenKeyExW failed with code {open_rc}"));
    }

    let op_res = if enabled {
        match build_autostart_command(&exe_path) {
            Ok(cmd) => {
                let cmd_wide = to_wide(&cmd);
                let byte_len = u32::try_from(cmd_wide.len().saturating_mul(2))
                    .map_err(|_| "autostart command too long".to_string());
                match byte_len {
                    Ok(len) => {
                        // SAFETY: `hkey` is open and `cmd_wide` is NUL-terminated UTF-16 of `len` bytes.
                        let rc = unsafe {
                            RegSetValueExW(
                                hkey,
                                value_name.as_ptr(),
                                0,
                                REG_SZ,
                                cmd_wide.as_ptr().cast::<u8>(),
                                len,
                            )
                        };
                        if rc == 0 {
                            Ok(())
                        } else {
                            Err(format!("RegSetValueExW failed with code {rc}"))
                        }
                    }
                    Err(e) => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    } else {
        // SAFETY: `hkey` is open; deleting missing value is treated as success.
        let rc = unsafe { RegDeleteValueW(hkey, value_name.as_ptr()) };
        if rc == 0 || rc == ERROR_FILE_NOT_FOUND_CODE {
            Ok(())
        } else {
            Err(format!("RegDeleteValueW failed with code {rc}"))
        }
    };

    // SAFETY: Closes `hkey` opened by `RegOpenKeyExW`.
    unsafe {
        RegCloseKey(hkey);
    }
    op_res
}

fn is_folder_tracked(tracked: &[PathBuf], candidate: &Path) -> bool {
    let cand_norm = candidate.to_string_lossy();
    tracked
        .iter()
        .any(|p| p == candidate || p.to_string_lossy().eq_ignore_ascii_case(&cand_norm))
}

fn track_and_index_folder(state: *mut AppState, folder: PathBuf) {
    let should_save = {
        // SAFETY: Short borrow to update `indexed_folders` and status banner.
        let s = unsafe { &mut *state };
        s.vm.status_banner = format!("Indexing {}...", folder.display());
        if !is_folder_tracked(&s.vm.settings.indexed_folders, &folder) {
            s.vm.settings.indexed_folders.push(folder.clone());
            true
        } else {
            false
        }
    };
    if should_save {
        save_current_settings(state);
    }
    send_worker_cmd(state, WorkerCommand::IndexFolder { path: folder });
    refresh_status_only(state);
}

fn apply_effects(state: *mut AppState, hwnd: HWND, effects: Vec<UiEffect>) {
    for effect in effects {
        match effect {
            UiEffect::None => {}
            UiEffect::HideWindow => {
                // SAFETY: Hides window to tray; no `&mut AppState` held.
                unsafe {
                    ShowWindow(hwnd, SW_HIDE);
                }
            }
            UiEffect::OpenPath(path) => {
                if let Err(err) = open_path_in_shell(hwnd, &path) {
                    {
                        // SAFETY: Records open error before updating status bar.
                        let s = unsafe { &mut *state };
                        s.vm.last_error = Some(err);
                    }
                    refresh_status_only(state);
                }
            }
            UiEffect::RevealInExplorer(path) => {
                if let Err(err) = reveal_path_in_explorer(hwnd, &path) {
                    {
                        // SAFETY: Records error before updating status bar.
                        let s = unsafe { &mut *state };
                        s.vm.last_error = Some(err);
                    }
                    refresh_status_only(state);
                }
            }
            UiEffect::CopyToClipboard(text) => {
                let res = copy_text_to_clipboard(hwnd, &text);
                {
                    // SAFETY: Records clipboard copy outcome in `TrayViewModel`.
                    let s = unsafe { &mut *state };
                    match res {
                        Ok(()) => {
                            s.vm.last_error = None;
                            s.vm.status_banner = format!("Copied: {text}");
                        }
                        Err(err) => {
                            s.vm.last_error = Some(err);
                        }
                    }
                }
                refresh_status_only(state);
            }
            UiEffect::RequestSearch {
                seq,
                query,
                options,
            } => {
                send_worker_cmd(
                    state,
                    WorkerCommand::Search {
                        seq,
                        query,
                        options,
                    },
                );
            }
            UiEffect::RequestPurgeAllIndexes => {
                send_worker_cmd(state, WorkerCommand::PurgeAllIndexes);
            }
            UiEffect::SaveSettings => {
                save_current_settings(state);
                apply_theme(state, hwnd);
                refresh_status_only(state);
            }
            UiEffect::ConfirmDeletePrompt => {
                if unsafe { (*state).in_modal } {
                    continue;
                }
                // SAFETY: Marks modal dialog active before entering `MessageBoxW` modal loop.
                unsafe {
                    (*state).in_modal = true;
                }
                let prompt = to_wide("Delete all Lode index files? This cannot be undone.");
                let caption = to_wide("Confirm Delete All Indexes");
                // SAFETY: Modal confirmation box; no `&mut AppState` borrow is held across this call.
                let resp = unsafe {
                    MessageBoxW(
                        hwnd,
                        prompt.as_ptr(),
                        caption.as_ptr(),
                        MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
                    )
                };
                let Some(live_ptr) = exit_modal_and_check_alive(hwnd) else {
                    return;
                };
                let follow = {
                    // SAFETY: Dispatches confirmation or cancellation into `TrayViewModel`.
                    let s = unsafe { &mut *live_ptr };
                    if resp == IDYES {
                        s.vm.handle_key(KeyAction::ConfirmDeleteAllIndexes)
                    } else {
                        s.vm.handle_key(KeyAction::CancelDeleteAllIndexes)
                    }
                };
                apply_effects(live_ptr, hwnd, follow);
                if live_state_ptr(hwnd).is_null() {
                    return;
                }
            }
            UiEffect::StatusMessage(msg) => {
                {
                    // SAFETY: Updates status banner before updating the status bar control.
                    let s = unsafe { &mut *state };
                    s.vm.status_banner = msg;
                }
                refresh_status_only(state);
            }
        }
    }
}

fn drain_worker_events(state: *mut AppState) {
    let events = {
        // SAFETY: Drains pending `WorkerEvent`s from the non-blocking channel and drops borrow.
        let s = unsafe { &*state };
        s.worker
            .as_ref()
            .map(EngineWorker::drain_events)
            .unwrap_or_default()
    };
    if events.is_empty() {
        return;
    }

    let mut need_results_refresh = false;
    let mut need_preview_refresh = false;
    let mut need_status_refresh = false;
    let mut post_index_refresh = false;
    let mut post_purge_save = false;
    let mut post_purge_refresh = false;
    let mut saw_error_in_batch = false;

    for ev in events {
        match ev {
            WorkerEvent::SearchResult { seq, response } => {
                // SAFETY: Applies latest search response inside `TrayViewModel`.
                let applied = unsafe { (*state).vm.apply_search_response(seq, response) };
                if applied {
                    need_results_refresh = true;
                }
            }
            WorkerEvent::SearchError { seq, error } => {
                // SAFETY: Applies search error inside `TrayViewModel`.
                let applied = unsafe { (*state).vm.apply_search_error(seq, error) };
                if applied {
                    saw_error_in_batch = true;
                    need_status_refresh = true;
                }
            }
            WorkerEvent::Progress(progress) => {
                let finished = !progress.active;
                // SAFETY: Updates indexing progress and clears stale error on clean completion.
                let diag_open = unsafe {
                    let s = &mut *state;
                    s.vm.apply_progress(progress, saw_error_in_batch);
                    s.vm.diagnostics_open
                };
                need_status_refresh = true;
                if finished {
                    post_index_refresh = true;
                }
                if diag_open {
                    need_preview_refresh = true;
                }
            }
            WorkerEvent::StatusUpdated {
                engine_status,
                service_status,
                wsl_distros,
                network_folders,
            } => {
                // SAFETY: Updates diagnostics snapshot fields via a single mutable reference.
                unsafe {
                    let s = &mut *state;
                    s.vm.diagnostics.engine_status = Some(engine_status);
                    s.vm.diagnostics.service_status = service_status;
                    s.vm.diagnostics.wsl_distros = wsl_distros;
                    s.vm.diagnostics.network_folders = network_folders;
                    if s.vm.diagnostics.engine_status.is_some() && s.vm.diagnostics_open {
                        need_preview_refresh = true;
                    }
                }
                need_status_refresh = true;
            }
            WorkerEvent::PurgeComplete(res) => {
                // SAFETY: Clears cached search results and updates status after purge.
                unsafe {
                    let s = &mut *state;
                    s.vm.name_hits.clear();
                    s.vm.content_hits.clear();
                    s.vm.name_total = 0;
                    s.vm.content_total = 0;
                    s.vm.selected_name = None;
                    s.vm.selected_content = None;
                    match res {
                        Ok(()) => {
                            s.vm.last_error = None;
                            s.vm.status_banner = "All indexes deleted".to_string();
                            s.vm.settings.indexed_folders.clear();
                            post_purge_save = true;
                        }
                        Err(e) => {
                            saw_error_in_batch = true;
                            s.vm.last_error = Some(format!("Purge failed: {e}"));
                        }
                    }
                }
                post_purge_refresh = true;
                need_results_refresh = true;
            }
            WorkerEvent::SettingsSaveError(err) => {
                saw_error_in_batch = true;
                // SAFETY: Records settings save failure in `TrayViewModel`.
                unsafe {
                    (*state).vm.last_error = Some(format!("Settings save failed: {err}"));
                }
                need_status_refresh = true;
            }
            WorkerEvent::Error(err) => {
                saw_error_in_batch = true;
                // SAFETY: Records worker error in `TrayViewModel`.
                unsafe {
                    (*state).vm.last_error = Some(err);
                }
                need_status_refresh = true;
            }
        }
    }

    if post_purge_save {
        save_current_settings(state);
    }
    if post_purge_refresh {
        send_worker_cmd(state, WorkerCommand::RefreshStatus);
    }

    if post_index_refresh {
        send_worker_cmd(state, WorkerCommand::RefreshStatus);
        let re_search = {
            // SAFETY: Checks whether a query is currently active so newly indexed files appear.
            let s = unsafe { &mut *state };
            if s.vm.query.is_empty() {
                None
            } else {
                let q = s.vm.query.clone();
                Some(s.vm.set_query(q))
            }
        };
        if let Some(effects) = re_search {
            let hwnd = {
                // SAFETY: Reads main window HWND from atomic.
                unsafe { (*state).hwnd_atomic.load(Ordering::Acquire) as HWND }
            };
            if !hwnd.is_null() {
                apply_effects(state, hwnd, effects);
            }
        }
    }

    if need_results_refresh {
        refresh_results_ui(state);
    } else if need_preview_refresh {
        refresh_preview_and_status(state);
    } else if need_status_refresh {
        refresh_status_only(state);
    }
}

fn show_tray_context_menu(state: *mut AppState, hwnd: HWND) {
    let (already_modal, autostart, is_portable) = {
        // SAFETY: Short shared borrow to read modal & menu item flags; dropped before `TrackPopupMenu`.
        let s = unsafe { &*state };
        (
            s.in_modal,
            s.vm.settings.autostart,
            s.mode == OperatingMode::Portable,
        )
    };
    if already_modal {
        return;
    }

    // SAFETY: Creates popup menu; resets `in_modal` cleanly if menu creation fails.
    let hmenu = unsafe { CreatePopupMenu() };
    if hmenu.is_null() {
        return;
    }

    // SAFETY: Marks modal loop active before entering `TrackPopupMenu`.
    unsafe {
        (*state).in_modal = true;
    }

    // SAFETY: Populates items, tracks synchronously, and destroys menu.
    let cmd = unsafe {
        let lbl_show = to_wide("Show Lode");
        let lbl_diag = to_wide("Diagnostics");
        let lbl_theme = to_wide("Toggle Dark/Light Theme");
        let lbl_auto = to_wide("Start at Login");
        let lbl_exit = to_wide("Exit");

        AppendMenuW(hmenu, MF_STRING, ID_TRAY_SHOW, lbl_show.as_ptr());
        AppendMenuW(hmenu, MF_STRING, ID_TRAY_DIAGNOSTICS, lbl_diag.as_ptr());
        AppendMenuW(hmenu, MF_STRING, ID_TRAY_THEME, lbl_theme.as_ptr());
        let auto_flags = MF_STRING
            | if is_portable { MF_GRAYED } else { MF_ENABLED }
            | if autostart && !is_portable {
                MF_CHECKED
            } else {
                MF_UNCHECKED
            };
        AppendMenuW(hmenu, auto_flags, ID_TRAY_AUTOSTART, lbl_auto.as_ptr());
        AppendMenuW(hmenu, MF_SEPARATOR, 0, null());
        AppendMenuW(hmenu, MF_STRING, ID_TRAY_EXIT, lbl_exit.as_ptr());

        let mut pt = POINT::default();
        GetCursorPos(&raw mut pt);
        SetForegroundWindow(hwnd);
        let picked = TrackPopupMenu(
            hmenu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        DestroyMenu(hmenu);
        picked as usize
    };

    let Some(live_ptr) = exit_modal_and_check_alive(hwnd) else {
        return;
    };

    match cmd {
        ID_TRAY_SHOW => show_and_focus_search(live_ptr, hwnd),
        ID_TRAY_DIAGNOSTICS => {
            {
                // SAFETY: Opens diagnostics view before showing window.
                let s = unsafe { &mut *live_ptr };
                s.vm.diagnostics_open = true;
            }
            send_worker_cmd(live_ptr, WorkerCommand::RefreshStatus);
            refresh_preview_and_status(live_ptr);
            show_and_focus_search(live_ptr, hwnd);
        }
        ID_TRAY_THEME => {
            let effects = {
                // SAFETY: Toggles theme in `TrayViewModel`.
                let s = unsafe { &mut *live_ptr };
                s.vm.handle_key(KeyAction::ToggleTheme)
            };
            apply_effects(live_ptr, hwnd, effects);
        }
        ID_TRAY_AUTOSTART => {
            let (mode, target_enabled) = {
                // SAFETY: Checks mode and computes next autostart boolean.
                let s = unsafe { &*live_ptr };
                (s.mode, !s.vm.settings.autostart)
            };
            if mode == OperatingMode::Portable {
                return;
            }
            match apply_autostart_registry(mode, target_enabled) {
                Ok(()) => {
                    {
                        // SAFETY: Stores new autostart state and status message.
                        let s = unsafe { &mut *live_ptr };
                        s.vm.settings.autostart = target_enabled;
                        s.vm.last_error = None;
                        s.vm.status_banner = if target_enabled {
                            "Start at login enabled".to_string()
                        } else {
                            "Start at login disabled".to_string()
                        };
                    }
                    save_current_settings(live_ptr);
                    refresh_status_only(live_ptr);
                }
                Err(err) => {
                    {
                        // SAFETY: Records registry error in status bar.
                        let s = unsafe { &mut *live_ptr };
                        s.vm.last_error = Some(err);
                    }
                    refresh_status_only(live_ptr);
                }
            }
        }
        ID_TRAY_EXIT => {
            let defer = unsafe {
                let s = &mut *live_ptr;
                if s.in_modal {
                    s.pending_exit = true;
                    true
                } else {
                    false
                }
            };
            if !defer {
                // SAFETY: Exits application cleanly via `WM_DESTROY`.
                unsafe {
                    DestroyWindow(hwnd);
                }
            }
        }
        _ => {}
    }
}

fn handle_key_action_from_loop(state: *mut AppState, hwnd: HWND, action: KeyAction) {
    let was_query_nonempty = {
        // SAFETY: Reads whether query was non-empty prior to `Escape`.
        let s = unsafe { &*state };
        !s.vm.query.is_empty()
    };
    let (effects, prev_pane, next_pane, should_clear_search_box, diag_toggled) = {
        // SAFETY: Processes `KeyAction` in `TrayViewModel` and drops borrow before Win32 calls.
        let s = unsafe { &mut *state };
        let prev_diag = s.vm.diagnostics_open;
        let prev_pane = s.vm.active_pane;
        let eff = s.vm.handle_key(action);
        let clear_box = action == KeyAction::Escape && was_query_nonempty && s.vm.query.is_empty();
        (
            eff,
            prev_pane,
            s.vm.active_pane,
            clear_box,
            prev_diag != s.vm.diagnostics_open,
        )
    };

    if should_clear_search_box {
        let hwnd_search = {
            // SAFETY: Reads `hwnd_search` handle.
            let s = unsafe { &mut *state };
            s.suppress_search_change = true;
            s.controls.hwnd_search
        };
        let empty = to_wide("");
        // SAFETY: Clears search `EDIT` text without triggering a duplicate `EN_CHANGE` search.
        unsafe {
            SetWindowTextW(hwnd_search, empty.as_ptr());
        }
        // SAFETY: Re-enables `EN_CHANGE` handling.
        unsafe {
            (*state).suppress_search_change = false;
        }
    }

    if matches!(action, KeyAction::Tab | KeyAction::BackTab) {
        let target_hwnd = {
            // SAFETY: Maps `ActivePane` to its corresponding child HWND.
            let c = unsafe { &(*state).controls };
            match next_pane {
                ActivePane::SearchBox => c.hwnd_search,
                ActivePane::NameResults => c.hwnd_list_names,
                ActivePane::ContentResults => c.hwnd_list_content,
                ActivePane::Preview | ActivePane::Diagnostics => c.hwnd_preview,
            }
        };
        // SAFETY: Moves keyboard focus to the cycled pane.
        unsafe {
            SetFocus(target_hwnd);
        }
        if next_pane == ActivePane::SearchBox {
            // SAFETY: Selects existing search text when returning focus to the search box.
            unsafe {
                SendMessageW(target_hwnd, EM_SETSEL, 0, -1);
            }
        }
        refresh_preview_and_status(state);
    }

    if prev_pane == ActivePane::Diagnostics
        && next_pane == ActivePane::SearchBox
        && matches!(action, KeyAction::Escape | KeyAction::ToggleDiagnostics)
    {
        let hwnd_search = {
            // SAFETY: Reads `hwnd_search` handle.
            unsafe { (*state).controls.hwnd_search }
        };
        // SAFETY: Restores focus to search box when closing Diagnostics.
        unsafe {
            SetFocus(hwnd_search);
        }
    }

    if matches!(
        action,
        KeyAction::MoveUp | KeyAction::MoveDown | KeyAction::PageUp | KeyAction::PageDown
    ) {
        let (c, sel_name, name_count, sel_content, content_count) = {
            // SAFETY: Reads selection indices after `move_selection`.
            let s = unsafe { &*state };
            (
                s.controls,
                s.vm.selected_name,
                s.vm.name_hits.len(),
                s.vm.selected_content,
                s.vm.content_hits.len(),
            )
        };
        sync_listview_selection(state, c.hwnd_list_names, sel_name, name_count);
        sync_listview_selection(state, c.hwnd_list_content, sel_content, content_count);
        refresh_preview_and_status(state);
    }

    if diag_toggled {
        // SAFETY: Reads `diagnostics_open` after toggle.
        if unsafe { (*state).vm.diagnostics_open } {
            send_worker_cmd(state, WorkerCommand::RefreshStatus);
        }
        refresh_preview_and_status(state);
    } else if action == KeyAction::Escape {
        refresh_preview_and_status(state);
    }

    apply_effects(state, hwnd, effects);
}

fn try_intercept_keydown(hwnd: HWND, msg: &MSG) -> bool {
    if msg.message != WM_KEYDOWN {
        return false;
    }
    // SAFETY: Checks whether `msg.hwnd` is the main window or one of its child controls.
    let is_ours = msg.hwnd == hwnd || unsafe { IsChild(hwnd, msg.hwnd) != 0 };
    if !is_ours {
        return false;
    }
    // SAFETY: `hwnd` stores the heap-allocated `AppState` pointer in `GWLP_USERDATA`.
    let state = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState };
    if state.is_null() {
        return false;
    }
    if unsafe { (*state).in_modal } {
        return false;
    }

    // SAFETY: Queries key state on UI thread.
    let ctrl = unsafe { (GetKeyState(i32::from(VK_CONTROL)) as u16 & 0x8000) != 0 };
    // SAFETY: Queries key state on UI thread.
    let shift = unsafe { (GetKeyState(i32::from(VK_SHIFT)) as u16 & 0x8000) != 0 };
    let vk = msg.wParam as u16;

    let (controls, focused) = {
        // SAFETY: Short borrow of `AppState` controls before `GetFocus`.
        let s = unsafe { &*state };
        // SAFETY: Queries focused child HWND.
        (s.controls, unsafe { GetFocus() })
    };

    let action = if vk == VK_ESCAPE {
        Some(KeyAction::Escape)
    } else if vk == VK_TAB {
        Some(if shift {
            KeyAction::BackTab
        } else {
            KeyAction::Tab
        })
    } else if vk == VK_RETURN
        && (focused == controls.hwnd_search
            || focused == controls.hwnd_list_names
            || focused == controls.hwnd_list_content)
    {
        Some(KeyAction::Enter)
    } else if vk == VK_UP && focused != controls.hwnd_preview {
        Some(KeyAction::MoveUp)
    } else if vk == VK_DOWN && focused != controls.hwnd_preview {
        Some(KeyAction::MoveDown)
    } else if vk == VK_PRIOR && focused != controls.hwnd_preview {
        Some(KeyAction::PageUp)
    } else if vk == VK_NEXT && focused != controls.hwnd_preview {
        Some(KeyAction::PageDown)
    } else if ctrl && shift && vk == b'E' as u16 {
        Some(KeyAction::RevealInExplorer)
    } else if ctrl
        && !shift
        && vk == b'C' as u16
        && focused != controls.hwnd_search
        && focused != controls.hwnd_preview
    {
        Some(KeyAction::CopyPath)
    } else {
        None
    };

    if let Some(act) = action {
        handle_key_action_from_loop(state, hwnd, act);
        return true;
    }
    false
}

/// Main Win32 window procedure.
///
/// # Safety
/// Invoked by Windows message dispatch with a valid `hwnd` and message arguments.
/// `GWLP_USERDATA` is either `0` or a valid `*mut AppState` owned until `WM_DESTROY`.
unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: Reads `GWLP_USERDATA` associated with `hwnd`.
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState };

    match msg {
        WM_SIZE => {
            if !ptr.is_null() {
                let controls = {
                    // SAFETY: `ptr` is non-null and valid on the UI thread; borrow ends before `MoveWindow`.
                    unsafe { (*ptr).controls }
                };
                layout_controls(&controls, hwnd);
            }
            0
        }
        WM_ERASEBKGND => {
            if !ptr.is_null() && wparam != 0 {
                let brush = {
                    // SAFETY: Reads current theme background brush.
                    unsafe { (*ptr).bg_brush }
                };
                if !brush.is_null() {
                    let mut rc = RECT::default();
                    // SAFETY: Paints client area with `bg_brush` so theme toggles repaint cleanly.
                    unsafe {
                        GetClientRect(hwnd, &raw mut rc);
                        FillRect(wparam as HDC, &raw const rc, brush);
                    }
                    return 1;
                }
            }
            // SAFETY: Falls back to default background erase when `AppState` is not yet attached.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CTLCOLOREDIT => {
            if !ptr.is_null() {
                let (theme, brush) = {
                    // SAFETY: Reads active palette and edit brush.
                    let s = unsafe { &*ptr };
                    (s.vm.settings.theme, s.ctrl_brush)
                };
                let pal = palette_for(theme);
                // SAFETY: Configures HDC text and background colors for EDIT controls.
                unsafe {
                    SetTextColor(wparam as HDC, pal.text_fg);
                    SetBkColor(wparam as HDC, pal.ctrl_bg);
                }
                return brush as LRESULT;
            }
            // SAFETY: Default handling if `AppState` is null.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            if !ptr.is_null() {
                let (theme, brush) = {
                    // SAFETY: Reads active palette and window background brush.
                    let s = unsafe { &*ptr };
                    (s.vm.settings.theme, s.bg_brush)
                };
                let pal = palette_for(theme);
                // SAFETY: Configures HDC text and background colors for STATIC/BUTTON controls.
                unsafe {
                    SetTextColor(wparam as HDC, pal.muted_fg);
                    SetBkColor(wparam as HDC, pal.win_bg);
                }
                return brush as LRESULT;
            }
            // SAFETY: Default handling if `AppState` is null.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_COMMAND => {
            if !ptr.is_null() {
                let id = wparam & 0xFFFF;
                let code = ((wparam >> 16) & 0xFFFF) as u32;
                if id == ID_SEARCH && code == EN_CHANGE {
                    let (hwnd_search, suppress) = {
                        // SAFETY: Reads search HWND and re-entrancy suppression flag.
                        let s = unsafe { &*ptr };
                        (s.controls.hwnd_search, s.suppress_search_change)
                    };
                    if !suppress {
                        let query = read_window_text(hwnd_search);
                        let effects = {
                            // SAFETY: Dispatches updated query into `TrayViewModel`.
                            let s = unsafe { &mut *ptr };
                            if s.vm.query == query {
                                Vec::new()
                            } else {
                                s.vm.set_query(query)
                            }
                        };
                        apply_effects(ptr, hwnd, effects);
                    }
                    return 0;
                }
                if id == ID_SEARCH && code == EN_SETFOCUS {
                    let changed = {
                        // SAFETY: Updates `active_pane` when user focuses the search box.
                        let s = unsafe { &mut *ptr };
                        let diff = s.vm.active_pane != ActivePane::SearchBox;
                        s.vm.active_pane = ActivePane::SearchBox;
                        diff
                    };
                    if changed {
                        refresh_preview_and_status(ptr);
                    }
                    return 0;
                }
                if id == ID_PREVIEW && code == EN_SETFOCUS {
                    let changed = {
                        // SAFETY: Updates `active_pane` when user focuses the preview/diagnostics pane.
                        let s = unsafe { &mut *ptr };
                        let target = if s.vm.diagnostics_open {
                            ActivePane::Diagnostics
                        } else {
                            ActivePane::Preview
                        };
                        let diff = s.vm.active_pane != target;
                        s.vm.active_pane = target;
                        diff
                    };
                    if changed {
                        refresh_preview_and_status(ptr);
                    }
                    return 0;
                }
                if code == 0 {
                    match id {
                        ID_CHK_REGEX => {
                            let effects = {
                                // SAFETY: Toggles regex filter flag.
                                unsafe { (*ptr).vm.toggle_regex() }
                            };
                            apply_effects(ptr, hwnd, effects);
                            return 0;
                        }
                        ID_CHK_CASE => {
                            let effects = {
                                // SAFETY: Toggles case-sensitivity filter flag.
                                unsafe { (*ptr).vm.toggle_case_sensitive() }
                            };
                            apply_effects(ptr, hwnd, effects);
                            return 0;
                        }
                        ID_CHK_WORD => {
                            let effects = {
                                // SAFETY: Toggles whole-word filter flag.
                                unsafe { (*ptr).vm.toggle_whole_word() }
                            };
                            apply_effects(ptr, hwnd, effects);
                            return 0;
                        }
                        ID_BTN_SOURCE => {
                            let effects = {
                                // SAFETY: Cycles source filter (`All -> Win -> WSL -> Net`).
                                unsafe { (*ptr).vm.cycle_source_filter() }
                            };
                            refresh_preview_and_status(ptr);
                            apply_effects(ptr, hwnd, effects);
                            return 0;
                        }
                        ID_BTN_DIAG => {
                            handle_key_action_from_loop(ptr, hwnd, KeyAction::ToggleDiagnostics);
                            return 0;
                        }
                        ID_BTN_THEME => {
                            let effects = {
                                // SAFETY: Toggles dark/light theme.
                                unsafe { (*ptr).vm.handle_key(KeyAction::ToggleTheme) }
                            };
                            apply_effects(ptr, hwnd, effects);
                            return 0;
                        }
                        ID_BTN_ADD_FOLDER => {
                            if unsafe { (*ptr).in_modal } {
                                return 0;
                            }
                            // SAFETY: Guards against modal re-entrancy during `SHBrowseForFolderW`.
                            unsafe {
                                (*ptr).in_modal = true;
                            }
                            let chosen = browse_for_folder(hwnd);
                            let Some(live_ptr) = exit_modal_and_check_alive(hwnd) else {
                                return 0;
                            };
                            if let Some(folder) = chosen {
                                track_and_index_folder(live_ptr, folder);
                            }
                            return 0;
                        }
                        ID_BTN_DELETE_ALL => {
                            if unsafe { (*ptr).in_modal } {
                                return 0;
                            }
                            let effects = {
                                // SAFETY: Requests confirmation before purging indexes.
                                unsafe { (*ptr).vm.handle_key(KeyAction::RequestDeleteAllIndexes) }
                            };
                            apply_effects(ptr, hwnd, effects);
                            return 0;
                        }
                        _ => {}
                    }
                }
            }
            // SAFETY: Unhandled `WM_COMMAND` forwarded to default window proc.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_NOTIFY => {
            if !ptr.is_null() && lparam != 0 {
                // SAFETY: `lparam` points to an `NMHDR` header for `WM_NOTIFY`.
                let hdr_ptr = lparam as *const NMHDR;
                // SAFETY: Reads `idFrom` and `code` from `NMHDR`.
                let id_from = unsafe { std::ptr::addr_of!((*hdr_ptr).idFrom).read() };
                // SAFETY: Reads `code` from `NMHDR`.
                let code = unsafe { std::ptr::addr_of!((*hdr_ptr).code).read() };

                if code == LVN_GETDISPINFOW
                    && (id_from == ID_LIST_NAMES || id_from == ID_LIST_CONTENT)
                {
                    // SAFETY: `lparam` is `*mut NMLVDISPINFOW` when `code == LVN_GETDISPINFOW`.
                    let disp = unsafe { &mut *(lparam as *mut NMLVDISPINFOW) };
                    if (disp.item.mask & LVIF_TEXT) != 0 && disp.item.iItem >= 0 {
                        let idx = disp.item.iItem as usize;
                        // SAFETY: Shared read-only borrow of `AppState` to format virtual cell text.
                        let state = unsafe { &*ptr };
                        if id_from == ID_LIST_NAMES {
                            if let Some(hit) = state.vm.name_hits.get(idx) {
                                match disp.item.iSubItem {
                                    0 => write_wide_trunc(
                                        disp.item.pszText,
                                        disp.item.cchTextMax,
                                        &hit.name,
                                    ),
                                    1 => write_wide_trunc(
                                        disp.item.pszText,
                                        disp.item.cchTextMax,
                                        &hit.path.to_string_lossy(),
                                    ),
                                    2 => {
                                        let sz = if hit.is_dir {
                                            "Folder".to_string()
                                        } else {
                                            format_size(hit.size)
                                        };
                                        write_wide_trunc(
                                            disp.item.pszText,
                                            disp.item.cchTextMax,
                                            &sz,
                                        );
                                    }
                                    3 => write_wide_trunc(
                                        disp.item.pszText,
                                        disp.item.cchTextMax,
                                        &format_timestamp_ms(hit.mtime_ms),
                                    ),
                                    4 => write_wide_trunc(
                                        disp.item.pszText,
                                        disp.item.cchTextMax,
                                        &format_source_badge(hit.source_kind, hit.is_stale),
                                    ),
                                    _ => write_wide_trunc(
                                        disp.item.pszText,
                                        disp.item.cchTextMax,
                                        "",
                                    ),
                                }
                            } else {
                                write_wide_trunc(disp.item.pszText, disp.item.cchTextMax, "");
                            }
                        } else if let Some(hit) = state.vm.content_hits.get(idx) {
                            match disp.item.iSubItem {
                                0 => write_wide_trunc(
                                    disp.item.pszText,
                                    disp.item.cchTextMax,
                                    &hit.name,
                                ),
                                1 => {
                                    let loc = hit
                                        .matches
                                        .first()
                                        .map(|m| format_location_badge(&m.location))
                                        .unwrap_or_default();
                                    write_wide_trunc(disp.item.pszText, disp.item.cchTextMax, &loc);
                                }
                                2 => {
                                    let snip = hit
                                        .matches
                                        .first()
                                        .map(|m| m.snippet.as_str())
                                        .unwrap_or("");
                                    write_wide_trunc(disp.item.pszText, disp.item.cchTextMax, snip);
                                }
                                3 => write_wide_trunc(
                                    disp.item.pszText,
                                    disp.item.cchTextMax,
                                    &format_source_badge(hit.source_kind, hit.is_stale),
                                ),
                                _ => write_wide_trunc(disp.item.pszText, disp.item.cchTextMax, ""),
                            }
                        } else {
                            write_wide_trunc(disp.item.pszText, disp.item.cchTextMax, "");
                        }
                    }
                    return 0;
                }

                if code == LVN_ITEMCHANGED
                    && (id_from == ID_LIST_NAMES || id_from == ID_LIST_CONTENT)
                {
                    // SAFETY: Ignore programmatic selection changes from `sync_listview_selection`.
                    if unsafe { (*ptr).suppress_list_change } {
                        return 0;
                    }
                    // SAFETY: `lparam` points to `NMLISTVIEW` when `code == LVN_ITEMCHANGED`.
                    let nmlv = unsafe { &*(lparam as *const NMLISTVIEW) };
                    if (nmlv.uNewState & LVIS_SELECTED) != 0 && nmlv.iItem >= 0 {
                        let idx = nmlv.iItem as usize;
                        let changed = {
                            // SAFETY: Updates selected row in `TrayViewModel` and drops borrow before preview update.
                            let s = unsafe { &mut *ptr };
                            if id_from == ID_LIST_NAMES {
                                let diff = s.vm.selected_name != Some(idx)
                                    || s.vm.active_pane != ActivePane::NameResults;
                                s.vm.select_name(Some(idx));
                                s.vm.active_pane = ActivePane::NameResults;
                                diff
                            } else {
                                let diff = s.vm.selected_content != Some(idx)
                                    || s.vm.active_pane != ActivePane::ContentResults;
                                s.vm.select_content(Some(idx));
                                s.vm.active_pane = ActivePane::ContentResults;
                                diff
                            }
                        };
                        if changed {
                            refresh_preview_and_status(ptr);
                        }
                    }
                    return 0;
                }

                if code == NM_SETFOCUS && (id_from == ID_LIST_NAMES || id_from == ID_LIST_CONTENT) {
                    let target_pane = if id_from == ID_LIST_NAMES {
                        ActivePane::NameResults
                    } else {
                        ActivePane::ContentResults
                    };
                    let changed = {
                        // SAFETY: Updates `active_pane` when user focuses a result ListView.
                        let s = unsafe { &mut *ptr };
                        let diff = s.vm.active_pane != target_pane;
                        s.vm.active_pane = target_pane;
                        diff
                    };
                    if changed {
                        refresh_preview_and_status(ptr);
                    }
                    return 0;
                }

                if code == NM_DBLCLK && (id_from == ID_LIST_NAMES || id_from == ID_LIST_CONTENT) {
                    let path_opt = {
                        // SAFETY: Resolves currently selected hit path before opening in shell.
                        let s = unsafe { &mut *ptr };
                        s.vm.active_pane = if id_from == ID_LIST_NAMES {
                            ActivePane::NameResults
                        } else {
                            ActivePane::ContentResults
                        };
                        s.vm.selected_path().cloned()
                    };
                    if let Some(path) = path_opt
                        && let Err(err) = open_path_in_shell(hwnd, &path)
                    {
                        {
                            // SAFETY: Records open error before updating status bar.
                            let s = unsafe { &mut *ptr };
                            s.vm.last_error = Some(err);
                        }
                        refresh_status_only(ptr);
                    }
                    return 0;
                }
            }
            // SAFETY: Default handling for other notifications.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
        WM_HOTKEY => {
            if !ptr.is_null() && wparam == HOTKEY_ID as WPARAM && !unsafe { (*ptr).in_modal } {
                show_and_focus_search(ptr, hwnd);
            }
            0
        }
        WM_APP_SHOW => {
            if !ptr.is_null() && !unsafe { (*ptr).in_modal } {
                show_and_focus_search(ptr, hwnd);
            }
            0
        }
        WM_APP_WORKER_EVENT => {
            if !ptr.is_null() {
                drain_worker_events(ptr);
            }
            0
        }
        WM_APP_TRAY => {
            if !ptr.is_null() {
                // SAFETY: Ignore tray clicks/menus while a modal loop is active on this thread.
                if unsafe { (*ptr).in_modal } {
                    return 0;
                }
                let tray_msg = lparam as u32;
                match tray_msg {
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                        // SAFETY: Checks current visibility and foreground status of `hwnd`.
                        let (visible, fg) =
                            unsafe { (IsWindowVisible(hwnd) != 0, GetForegroundWindow()) };
                        if !visible || fg != hwnd {
                            show_and_focus_search(ptr, hwnd);
                        } else {
                            // SAFETY: Hides window back to system tray.
                            unsafe {
                                ShowWindow(hwnd, SW_HIDE);
                            }
                        }
                    }
                    WM_RBUTTONUP | WM_CONTEXTMENU => {
                        show_tray_context_menu(ptr, hwnd);
                    }
                    _ => {}
                }
            }
            0
        }
        WM_CLOSE => {
            // Hide to tray instead of exiting; Tray -> Exit destroys the window.
            // SAFETY: Hides main window without destroying state or tray icon.
            unsafe {
                ShowWindow(hwnd, SW_HIDE);
            }
            0
        }
        WM_DESTROY => {
            if !ptr.is_null() {
                // VERY FIRST STEP: clear atomic HWND and GWLP_USERDATA so the worker thread
                // or late re-entrant messages can never access a destroyed window.
                // `Box<AppState>` and GDI handles (`ui_font` / brushes) are freed by `win32::run`
                // after the `GetMessageW` loop exits and all children have been destroyed.
                // SAFETY: `ptr` is valid on the UI thread and owned by `win32::run` until loop exit.
                unsafe {
                    (*ptr).hwnd_atomic.store(0, Ordering::Release);
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                }
                // SAFETY: Exclusive UI-thread access to `AppState` for resource teardown.
                let s = unsafe { &mut *ptr };
                s.tray.remove();
                if s.hotkey_registered {
                    // SAFETY: Unregisters the hotkey registered on startup.
                    unsafe {
                        let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
                    }
                    s.hotkey_registered = false;
                }
                if let Some(worker) = s.worker.take() {
                    worker.shutdown();
                }
            }
            // SAFETY: Posts quit message to terminate the message loop.
            unsafe {
                PostQuitMessage(0);
            }
            0
        }
        _ => {
            // SAFETY: Default Win32 message processing.
            unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
        }
    }
}

fn insert_column(hwnd_list: HWND, index: i32, title: &str, width: i32) {
    let mut wide = to_wide(title);
    let col = LVCOLUMNW {
        mask: LVCF_TEXT | LVCF_WIDTH,
        fmt: 0,
        cx: width,
        pszText: wide.as_mut_ptr(),
        cchTextMax: i32::try_from(wide.len()).unwrap_or(i32::MAX),
        iSubItem: index,
        iImage: 0,
        iOrder: 0,
        cxMin: 0,
        cxDefault: 0,
        cxIdeal: 0,
    };
    // SAFETY: `hwnd_list` is a valid ListView control and `wide` outlives `SendMessageW`.
    unsafe {
        SendMessageW(
            hwnd_list,
            LVM_INSERTCOLUMNW,
            index as WPARAM,
            (&raw const col) as LPARAM,
        );
    }
}

fn create_child(
    hinst: HINSTANCE,
    parent: HWND,
    class_name: *const u16,
    text: &str,
    ex_style: u32,
    style: u32,
    id: usize,
) -> Result<HWND, String> {
    let wide_text = to_wide(text);
    // SAFETY: Creates a child control attached to valid `parent` window.
    let child = unsafe {
        CreateWindowExW(
            ex_style,
            class_name,
            wide_text.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            0,
            0,
            100,
            24,
            parent,
            id as _,
            hinst,
            null(),
        )
    };
    if child.is_null() {
        return Err(format!("CreateWindowExW failed for child control id {id}"));
    }
    Ok(child)
}

fn create_controls(hinst: HINSTANCE, hwnd: HWND) -> Result<Controls, String> {
    let edit_cls = to_wide("EDIT");
    let btn_cls = to_wide("BUTTON");
    let static_cls = to_wide("STATIC");

    let hwnd_search = create_child(
        hinst,
        hwnd,
        edit_cls.as_ptr(),
        "",
        WS_EX_CLIENTEDGE,
        WS_BORDER | ES_AUTOHSCROLL as u32,
        ID_SEARCH,
    )?;
    let hwnd_chk_regex = create_child(
        hinst,
        hwnd,
        btn_cls.as_ptr(),
        "Regex",
        0,
        BS_AUTOCHECKBOX as u32,
        ID_CHK_REGEX,
    )?;
    let hwnd_chk_case = create_child(
        hinst,
        hwnd,
        btn_cls.as_ptr(),
        "Case",
        0,
        BS_AUTOCHECKBOX as u32,
        ID_CHK_CASE,
    )?;
    let hwnd_chk_word = create_child(
        hinst,
        hwnd,
        btn_cls.as_ptr(),
        "Word",
        0,
        BS_AUTOCHECKBOX as u32,
        ID_CHK_WORD,
    )?;
    let hwnd_btn_source = create_child(
        hinst,
        hwnd,
        btn_cls.as_ptr(),
        "Src: All",
        0,
        BS_PUSHBUTTON as u32,
        ID_BTN_SOURCE,
    )?;
    let hwnd_btn_diag = create_child(
        hinst,
        hwnd,
        btn_cls.as_ptr(),
        "Diagnostics",
        0,
        BS_PUSHBUTTON as u32,
        ID_BTN_DIAG,
    )?;
    let hwnd_btn_theme = create_child(
        hinst,
        hwnd,
        btn_cls.as_ptr(),
        "Light",
        0,
        BS_PUSHBUTTON as u32,
        ID_BTN_THEME,
    )?;

    let hwnd_lbl_names = create_child(
        hinst,
        hwnd,
        static_cls.as_ptr(),
        "Name Matches (0/0)",
        0,
        SS_LEFT_STYLE,
        ID_LBL_NAMES,
    )?;
    let hwnd_list_names = create_child(
        hinst,
        hwnd,
        WC_LISTVIEWW,
        "",
        WS_EX_CLIENTEDGE,
        WS_BORDER | LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
        ID_LIST_NAMES,
    )?;
    let hwnd_lbl_content = create_child(
        hinst,
        hwnd,
        static_cls.as_ptr(),
        "Content Matches (0/0)",
        0,
        SS_LEFT_STYLE,
        ID_LBL_CONTENT,
    )?;
    let hwnd_list_content = create_child(
        hinst,
        hwnd,
        WC_LISTVIEWW,
        "",
        WS_EX_CLIENTEDGE,
        WS_BORDER | LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL | LVS_SHOWSELALWAYS,
        ID_LIST_CONTENT,
    )?;

    let hwnd_lbl_preview = create_child(
        hinst,
        hwnd,
        static_cls.as_ptr(),
        "Preview",
        0,
        SS_LEFT_STYLE,
        ID_LBL_PREVIEW,
    )?;
    let hwnd_preview = create_child(
        hinst,
        hwnd,
        edit_cls.as_ptr(),
        "",
        WS_EX_CLIENTEDGE,
        WS_BORDER | WS_VSCROLL | (ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32,
        ID_PREVIEW,
    )?;
    let hwnd_btn_add_folder = create_child(
        hinst,
        hwnd,
        btn_cls.as_ptr(),
        "Add Folder...",
        0,
        BS_PUSHBUTTON as u32,
        ID_BTN_ADD_FOLDER,
    )?;
    let hwnd_btn_delete_all = create_child(
        hinst,
        hwnd,
        btn_cls.as_ptr(),
        "Delete All Indexes",
        0,
        BS_PUSHBUTTON as u32,
        ID_BTN_DELETE_ALL,
    )?;
    let hwnd_status = create_child(
        hinst,
        hwnd,
        static_cls.as_ptr(),
        "",
        0,
        SS_LEFT_STYLE | SS_ENDELLIPSIS_STYLE,
        ID_STATUS,
    )?;

    // SAFETY: Configures extended ListView styles and inserts columns on newly created controls.
    unsafe {
        let ex_style = (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as LPARAM;
        SendMessageW(hwnd_list_names, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, ex_style);
        SendMessageW(hwnd_list_content, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, ex_style);
    }

    insert_column(hwnd_list_names, 0, "Name", 170);
    insert_column(hwnd_list_names, 1, "Path", 230);
    insert_column(hwnd_list_names, 2, "Size", 75);
    insert_column(hwnd_list_names, 3, "Modified", 115);
    insert_column(hwnd_list_names, 4, "Src", 65);

    insert_column(hwnd_list_content, 0, "File", 140);
    insert_column(hwnd_list_content, 1, "Location", 95);
    insert_column(hwnd_list_content, 2, "Snippet", 260);
    insert_column(hwnd_list_content, 3, "Src", 65);

    Ok(Controls {
        hwnd_search,
        hwnd_chk_regex,
        hwnd_chk_case,
        hwnd_chk_word,
        hwnd_btn_source,
        hwnd_btn_diag,
        hwnd_btn_theme,
        hwnd_lbl_names,
        hwnd_list_names,
        hwnd_lbl_content,
        hwnd_list_content,
        hwnd_lbl_preview,
        hwnd_preview,
        hwnd_btn_add_folder,
        hwnd_btn_delete_all,
        hwnd_status,
    })
}

fn create_ui_font() -> HFONT {
    let face = to_wide("Segoe UI");
    // SAFETY: Creates a standard UI font; caller frees it in `WM_DESTROY` via `DeleteObject`.
    unsafe {
        CreateFontW(
            -15,
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32,
            CLEARTYPE_QUALITY as u32,
            (DEFAULT_PITCH | FF_SWISS) as u32,
            face.as_ptr(),
        )
    }
}

fn apply_font_to_controls(c: &Controls, font: HFONT) {
    if font.is_null() {
        return;
    }
    let hwnds = [
        c.hwnd_search,
        c.hwnd_chk_regex,
        c.hwnd_chk_case,
        c.hwnd_chk_word,
        c.hwnd_btn_source,
        c.hwnd_btn_diag,
        c.hwnd_btn_theme,
        c.hwnd_lbl_names,
        c.hwnd_list_names,
        c.hwnd_lbl_content,
        c.hwnd_list_content,
        c.hwnd_lbl_preview,
        c.hwnd_preview,
        c.hwnd_btn_add_folder,
        c.hwnd_btn_delete_all,
        c.hwnd_status,
    ];
    for h in hwnds {
        // SAFETY: Sets UI font on each child control.
        unsafe {
            SendMessageW(h, WM_SETFONT, font as WPARAM, 1);
        }
    }
}

/// Runs the native Win32 desktop UI and tray event loop.
pub(crate) fn run(launch: LaunchConfig) -> Result<(), String> {
    let (mutex_name, class_name) =
        instance_names(launch.caps.mode, launch.caps.portable_root.as_deref());
    let mutex_wide = to_wide(&mutex_name);
    let class_wide = to_wide(&class_name);

    // SAFETY: Creates a named local mutex for single-instance enforcement.
    let mutex_handle = unsafe { CreateMutexW(null(), 0, mutex_wide.as_ptr()) };
    if mutex_handle.is_null() {
        return Err("CreateMutexW failed".to_string());
    }
    let _mutex_guard = MutexGuard {
        handle: mutex_handle,
    };

    // SAFETY: Checks `GetLastError()` immediately after `CreateMutexW`.
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        // SAFETY: Finds the existing main window for this mode/portable root and brings it to front.
        let existing = unsafe { FindWindowW(class_wide.as_ptr(), null()) };
        if !existing.is_null() {
            // SAFETY: Posts custom show message to existing instance.
            unsafe {
                PostMessageW(existing, WM_APP_SHOW, 0, 0);
            }
        }
        return Ok(());
    }

    let icc = INITCOMMONCONTROLSEX {
        dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
        dwICC: ICC_LISTVIEW_CLASSES,
    };
    // SAFETY: Initializes ListView common controls before creating `WC_LISTVIEWW`.
    unsafe {
        InitCommonControlsEx(&raw const icc);
    }

    // SAFETY: Retrieves module HINSTANCE for window class registration.
    let hinst: HINSTANCE = unsafe { GetModuleHandleW(null()) };
    // SAFETY: Loads default arrow cursor.
    let hcursor = unsafe { LoadCursorW(null_mut(), IDC_ARROW) };
    // SAFETY: Loads standard application icon.
    let hicon: HICON = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };

    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: hicon,
        hCursor: hcursor,
        hbrBackground: null_mut(),
        lpszMenuName: null(),
        lpszClassName: class_wide.as_ptr(),
        hIconSm: hicon,
    };
    // SAFETY: Registers main window class with unique `class_wide`.
    if unsafe { RegisterClassExW(&raw const wc) } == 0 {
        return Err("RegisterClassExW failed".to_string());
    }

    let title = if launch.caps.mode == OperatingMode::Portable {
        "Lode Search (Portable)"
    } else {
        "Lode Search"
    };
    let title_wide = to_wide(title);
    // SAFETY: Creates the top-level main window initially hidden until `--minimized` check completes.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_wide.as_ptr(),
            title_wide.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1060,
            680,
            null_mut(),
            null_mut(),
            hinst,
            null(),
        )
    };
    if hwnd.is_null() {
        return Err("CreateWindowExW failed for main window".to_string());
    }

    let controls = match create_controls(hinst, hwnd) {
        Ok(c) => c,
        Err(err) => {
            // SAFETY: Cleans up `hwnd` if child control creation fails.
            unsafe {
                DestroyWindow(hwnd);
            }
            return Err(err);
        }
    };

    let ui_font = create_ui_font();
    apply_font_to_controls(&controls, ui_font);

    let hwnd_atomic = Arc::new(AtomicIsize::new(0));
    let wake_hwnd = Arc::clone(&hwnd_atomic);
    let wake_callback: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let raw = wake_hwnd.load(Ordering::Acquire);
        if raw != 0 {
            // SAFETY: `raw` is a live main window HWND cleared to 0 as the first step of `WM_DESTROY`.
            unsafe {
                PostMessageW(raw as HWND, WM_APP_WORKER_EVENT, 0, 0);
            }
        }
    });

    let engine_config = EngineConfig {
        index_dir: Some(launch.caps.index_dir.clone()),
        mode: launch.caps.mode,
        portable_root: launch.caps.portable_root.clone(),
        limitations: launch.caps.limitations.clone(),
        ..EngineConfig::default()
    };

    let worker = match EngineWorker::spawn(WorkerConfig {
        engine_config,
        wake_callback: Some(wake_callback),
        worker_binary: None,
    }) {
        Ok(w) => w,
        Err(err) => {
            // SAFETY: Cleans up `hwnd` (and child controls) before deleting `ui_font`.
            unsafe {
                DestroyWindow(hwnd);
                if !ui_font.is_null() {
                    DeleteObject(ui_font);
                }
            }
            return Err(err);
        }
    };

    let tray = match TrayIconGuard::add(hwnd) {
        Ok(t) => t,
        Err(err) => {
            worker.shutdown();
            // SAFETY: Cleans up `hwnd` (and child controls) before deleting `ui_font`.
            unsafe {
                DestroyWindow(hwnd);
                if !ui_font.is_null() {
                    DeleteObject(ui_font);
                }
            }
            return Err(err);
        }
    };

    let mut vm = TrayViewModel::new(launch.settings);
    vm.diagnostics.mode = launch.caps.mode;
    vm.diagnostics.limitations = launch.caps.limitations;

    let mut hotkey_registered = false;
    match hotkey_to_win32(&vm.settings.hotkey) {
        Ok((mods, vk)) => {
            // SAFETY: Registers global show/focus hotkey for `hwnd`.
            if unsafe { RegisterHotKey(hwnd, HOTKEY_ID, mods, vk) } != 0 {
                hotkey_registered = true;
            } else {
                vm.status_banner = format!(
                    "Global hotkey {} unavailable (in use by another app)",
                    vm.settings.hotkey
                );
            }
        }
        Err(err) => {
            vm.status_banner = format!("Invalid hotkey: {err}");
        }
    }

    let pal = palette_for(vm.settings.theme);
    // SAFETY: Creates initial theme brushes stored in `AppState` and freed after message loop exits.
    let (bg_brush, ctrl_brush) =
        unsafe { (CreateSolidBrush(pal.win_bg), CreateSolidBrush(pal.ctrl_bg)) };

    let state = Box::into_raw(Box::new(AppState {
        hwnd_atomic,
        controls,
        vm,
        settings_store: launch.settings_store,
        mode: launch.caps.mode,
        worker: Some(worker),
        tray,
        bg_brush,
        ctrl_brush,
        ui_font,
        suppress_search_change: false,
        suppress_list_change: false,
        in_modal: false,
        pending_exit: false,
        hotkey_registered,
    }));

    // SAFETY: Attaches heap-allocated `AppState` to `hwnd` and publishes `hwnd_atomic` once ready;
    // `win32::run` retains ownership and frees `Box<AppState>` after the message loop exits.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state as isize);
        (*state).hwnd_atomic.store(hwnd as isize, Ordering::Release);
    }

    // Sync checkbox initial state (unchecked by default) and theme/layout.
    // SAFETY: Sets initial unchecked state on filter checkboxes.
    unsafe {
        SendMessageW(
            controls.hwnd_chk_regex,
            BM_SETCHECK,
            BST_UNCHECKED as WPARAM,
            0,
        );
        SendMessageW(
            controls.hwnd_chk_case,
            BM_SETCHECK,
            BST_UNCHECKED as WPARAM,
            0,
        );
        SendMessageW(
            controls.hwnd_chk_word,
            BM_SETCHECK,
            BST_UNCHECKED as WPARAM,
            0,
        );
    }
    layout_controls(&controls, hwnd);
    apply_theme(state, hwnd);
    refresh_results_ui(state);

    // Queue initial status probe, custom exclusions, and any `--add-root` folders.
    let exclusions = {
        // SAFETY: Reads configured exclusion globs from `AppState`.
        unsafe { (*state).vm.settings.exclusions.clone() }
    };
    for pattern in exclusions {
        send_worker_cmd(state, WorkerCommand::AddExclusion { pattern });
    }
    for root in launch.add_roots {
        let already_tracked = {
            // SAFETY: Checks whether `--add-root` path is already tracked in settings.
            let s = unsafe { &*state };
            is_folder_tracked(&s.vm.settings.indexed_folders, &root)
        };
        if !already_tracked {
            track_and_index_folder(state, root);
        }
    }
    send_worker_cmd(state, WorkerCommand::RefreshStatus);

    if !launch.minimized {
        show_and_focus_search(state, hwnd);
        // SAFETY: Paints initial window frame promptly.
        unsafe {
            UpdateWindow(hwnd);
        }
    }

    let mut msg = MSG::default();
    // SAFETY: Standard Win32 message loop until `PostQuitMessage(0)` in `WM_DESTROY`.
    while unsafe { GetMessageW(&raw mut msg, null_mut(), 0, 0) } > 0 {
        if try_intercept_keydown(hwnd, &msg) {
            continue;
        }
        // SAFETY: Translates virtual-key messages into character messages and dispatches to `wnd_proc`.
        unsafe {
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }

    // SAFETY: The message loop has exited and `WM_DESTROY` / child `WM_NCDESTROY` have finished;
    // `win32::run` reclaims unique ownership of `AppState` and drops GDI handles safely.
    let mut app = unsafe { Box::from_raw(state) };
    app.hwnd_atomic.store(0, Ordering::Release);
    app.tray.remove();
    if app.hotkey_registered {
        // SAFETY: Defensive cleanup if the loop exited without `WM_DESTROY`.
        unsafe {
            let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
        }
        app.hotkey_registered = false;
    }
    if let Some(worker) = app.worker.take() {
        worker.shutdown();
    }
    app.destroy_gdi();
    drop(app);

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv1a_64_is_deterministic_and_distinct() {
        let a = fnv1a_64(br"C:\Portable\LodeA");
        let b = fnv1a_64(br"C:\Portable\LodeB");
        assert_eq!(a, fnv1a_64(br"C:\Portable\LodeA"));
        assert_ne!(a, b);
    }

    #[test]
    fn hotkey_to_win32_maps_modifiers_and_keys() {
        let def = HotkeySpec::default();
        assert_eq!(
            hotkey_to_win32(&def).unwrap(),
            (MOD_NOREPEAT | MOD_ALT, u32::from(VK_SPACE))
        );

        let f12 = HotkeySpec::parse("Ctrl+Shift+F12").unwrap();
        assert_eq!(
            hotkey_to_win32(&f12).unwrap(),
            (
                MOD_NOREPEAT | MOD_CONTROL | MOD_SHIFT,
                u32::from(VK_F1) + 11
            )
        );

        let win_num = HotkeySpec::parse("Win+9").unwrap();
        assert_eq!(
            hotkey_to_win32(&win_num).unwrap(),
            (MOD_NOREPEAT | MOD_WIN, u32::from(b'9'))
        );

        let letter = HotkeySpec::parse("Ctrl+Alt+k").unwrap();
        assert_eq!(
            hotkey_to_win32(&letter).unwrap(),
            (MOD_NOREPEAT | MOD_CONTROL | MOD_ALT, u32::from(b'K'))
        );

        let bad = HotkeySpec {
            ctrl: false,
            alt: false,
            shift: false,
            win: false,
            key: "Space".into(),
        };
        assert!(hotkey_to_win32(&bad).is_err());
    }

    #[test]
    fn escape_explorer_select_arg_quotes_safe_paths_and_rejects_unsafe_inputs() {
        assert_eq!(
            escape_explorer_select_arg(Path::new(r"C:\Work\report.pdf")).unwrap(),
            r#"/select,"C:\Work\report.pdf""#
        );
        assert_eq!(
            escape_explorer_select_arg(Path::new(r"C:\Work\dir\")).unwrap(),
            r#"/select,"C:\Work\dir""#
        );
        assert_eq!(
            escape_explorer_select_arg(Path::new(r"\\fileserver\docs\q4.xlsx")).unwrap(),
            r#"/select,"\\fileserver\docs\q4.xlsx""#
        );
        assert!(escape_explorer_select_arg(Path::new("")).is_err());
        assert!(escape_explorer_select_arg(Path::new(r"C:\")).is_err());
        assert!(escape_explorer_select_arg(Path::new(r"\")).is_err());
        assert!(escape_explorer_select_arg(Path::new(r#"C:\bad"path\a.txt"#)).is_err());
        assert!(escape_explorer_select_arg(Path::new("C:\\bad\0path")).is_err());
        assert!(escape_explorer_select_arg(Path::new("C:\\bad\npath")).is_err());
        assert!(escape_explorer_select_arg(Path::new("C:\\bad\tpath")).is_err());
    }

    #[test]
    fn validate_shell_open_path_enforces_absolute_and_rejects_control_chars() {
        assert_eq!(
            validate_shell_open_path(Path::new(r"C:\Work\report.pdf")).unwrap(),
            r"C:\Work\report.pdf"
        );
        assert!(validate_shell_open_path(Path::new(r"Work\report.pdf")).is_err());
        assert!(validate_shell_open_path(Path::new("")).is_err());
        assert!(validate_shell_open_path(Path::new("C:\\Work\\a\0b.txt")).is_err());
        assert!(validate_shell_open_path(Path::new("C:\\Work\\a\nb.txt")).is_err());
    }

    #[test]
    fn explorer_exe_path_from_uses_system_root_or_fallback() {
        assert_eq!(
            explorer_exe_path_from(Some(OsStr::new(r"D:\Windows"))),
            PathBuf::from(r"D:\Windows\explorer.exe")
        );
        assert_eq!(
            explorer_exe_path_from(None),
            PathBuf::from(r"C:\Windows\explorer.exe")
        );
        assert_eq!(
            explorer_exe_path_from(Some(OsStr::new(""))),
            PathBuf::from(r"C:\Windows\explorer.exe")
        );
    }

    #[test]
    fn build_autostart_command_quotes_exe_and_rejects_unsafe_chars() {
        assert_eq!(
            build_autostart_command(Path::new(r"C:\Program Files\Lode\lode-tray.exe")).unwrap(),
            r#""C:\Program Files\Lode\lode-tray.exe" --minimized"#
        );
        assert!(build_autostart_command(Path::new("")).is_err());
        assert!(build_autostart_command(Path::new(r#"C:\bad"\lode.exe"#)).is_err());
        assert!(build_autostart_command(Path::new("C:\\bad\0\\lode.exe")).is_err());
        assert!(build_autostart_command(Path::new("C:\\bad\n\\lode.exe")).is_err());
    }

    #[test]
    fn apply_autostart_registry_returns_err_in_portable_mode() {
        assert!(apply_autostart_registry(OperatingMode::Portable, true).is_err());
        assert!(apply_autostart_registry(OperatingMode::Portable, false).is_err());
    }

    #[test]
    fn to_crlf_converts_lf_without_doubling_existing_crlf() {
        assert_eq!(to_crlf("a\nb\r\nc\n"), "a\r\nb\r\nc\r\n");
    }

    #[test]
    fn write_wide_trunc_terminates_and_avoids_split_surrogates() {
        let mut buf = [0xFFFFu16; 4];
        write_wide_trunc(buf.as_mut_ptr(), 4, "hello");
        assert_eq!(&buf, &[b'h' as u16, b'e' as u16, b'l' as u16, 0]);

        // Surrogate pair '😀' (U+1F600) takes 2 UTF-16 code units; with max_chars=3 (cap=2)
        // after 'a' (1 unit), the leading surrogate must be dropped so it's not unpaired.
        let mut emoji_buf = [0xFFFFu16; 3];
        write_wide_trunc(emoji_buf.as_mut_ptr(), 3, "a😀");
        assert_eq!(&emoji_buf[..2], &[b'a' as u16, 0]);
    }
}
