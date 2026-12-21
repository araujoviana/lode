//! Lean Win32 OS integration shell for the GPUI Lode desktop app:
//! single-instance mutex, system tray icon & context menu on a message-only
//! host window, global hotkey registration, HKCU Run autostart, DWM dark mode,
//! and validated Explorer / Shell launching.

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

use lode_engine::OperatingMode;
use lode_tray::config::HotkeySpec;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT,
    POINT, WPARAM,
};
use windows_sys::Win32::Graphics::Dwm::{DWMWA_USE_IMMERSIVE_DARK_MODE, DwmSetWindowAttribute};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_SZ, RegCloseKey, RegDeleteValueW, RegOpenKeyExW,
    RegSetValueExW,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, MOD_WIN, RegisterHotKey, UnregisterHotKey,
    VK_F1, VK_SPACE,
};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
    ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AllowSetForegroundWindow, AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowExW, FindWindowW, GWLP_USERDATA,
    GetCursorPos, GetMessageW, GetWindowLongPtrW, GetWindowThreadProcessId, HICON, IDI_APPLICATION,
    IsIconic, IsWindowVisible, LoadIconW, MB_ICONERROR, MB_OK, MF_CHECKED, MF_ENABLED, MF_GRAYED,
    MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG, MessageBoxW, PostMessageW, PostQuitMessage,
    RegisterClassExW, SW_HIDE, SW_RESTORE, SW_SHOW, SW_SHOWNORMAL, SetForegroundWindow,
    SetWindowLongPtrW, ShowWindow, TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu,
    TranslateMessage, WM_APP, WM_CANCELMODE, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY, WM_HOTKEY,
    WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSEXW,
};

const WM_APP_TRAY: u32 = WM_APP + 1;
const WM_APP_SHOW: u32 = WM_APP + 2;

const TRAY_ICON_ID: u32 = 1;
const HOTKEY_ID: i32 = 1;
const ERROR_FILE_NOT_FOUND_CODE: u32 = 2;

const RUN_KEY_PATH: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_VALUE_NAME: &str = "Lode";

// Tray context menu command IDs
const ID_TRAY_SHOW: usize = 2001;
const ID_TRAY_DIAGNOSTICS: usize = 2002;
const ID_TRAY_THEME: usize = 2003;
const ID_TRAY_AUTOSTART: usize = 2004;
const ID_TRAY_EXIT: usize = 2005;

/// Commands sent from the Win32 tray/hotkey host thread to the GPUI app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayShellCommand {
    ToggleOrShow,
    Show,
    ToggleDiagnostics,
    ToggleTheme,
    ToggleAutostart,
    Exit,
}

/// RAII guard for the named single-instance Win32 mutex.
pub struct SingleInstanceGuard {
    handle: HANDLE,
}

impl Drop for SingleInstanceGuard {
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

/// Normalizes a portable root string for deterministic case-insensitive mutex scoping.
fn normalize_portable_root_key(root: &Path) -> String {
    let resolved = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let raw = resolved.to_string_lossy();
    let stripped = strip_verbatim_prefix(&raw);
    let trimmed = stripped.trim_end_matches(['\\', '/']);
    let base = if trimmed.is_empty() {
        stripped.as_str()
    } else {
        trimmed
    };
    base.to_ascii_lowercase()
}

/// Builds deterministic `(mutex_name, host_window_class)` for a mode & optional portable root.
#[must_use]
pub fn instance_names(mode: OperatingMode, portable_root: Option<&Path>) -> (String, String) {
    if mode == OperatingMode::Portable {
        let key = portable_root
            .map(normalize_portable_root_key)
            .unwrap_or_default();
        let suffix = format!("{:016x}", fnv1a_64(key.as_bytes()));
        (
            format!("Local\\LodeTraySingleInstance_{suffix}"),
            format!("LodeTrayHostClass_{suffix}"),
        )
    } else {
        (
            "Local\\LodeTraySingleInstance".to_string(),
            "LodeTrayHostClass".to_string(),
        )
    }
}

/// Acquires the single-instance mutex. Returns `Ok(None)` if another instance already holds it.
pub fn acquire_single_instance_mutex(name: &str) -> Result<Option<SingleInstanceGuard>, String> {
    let wide = to_wide(name);
    // SAFETY: Creates or opens a local named mutex for single-instance enforcement.
    let handle = unsafe { CreateMutexW(null(), 0, wide.as_ptr()) };
    if handle.is_null() {
        return Err("CreateMutexW failed".to_string());
    }
    // SAFETY: `GetLastError` must be checked immediately after `CreateMutexW`.
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        // SAFETY: Closes duplicate handle to existing mutex before returning `Ok(None)`.
        unsafe {
            CloseHandle(handle);
        }
        return Ok(None);
    }
    Ok(Some(SingleInstanceGuard { handle }))
}

/// Signals an already-running instance's message-only host window to surface its search window.
pub fn signal_existing_instance(class_name: &str) {
    let wide = to_wide(class_name);
    // SAFETY: Looks up the existing instance's message-only host window (`HWND_MESSAGE = -3`) by class name.
    let existing = unsafe { FindWindowExW((-3isize) as HWND, null_mut(), wide.as_ptr(), null()) };
    let target = if existing.is_null() {
        // SAFETY: Fallback lookup across all top-level windows.
        unsafe { FindWindowW(wide.as_ptr(), null()) }
    } else {
        existing
    };
    if !target.is_null() {
        let mut pid: u32 = 0;
        // SAFETY: Queries owning process ID of existing window to transfer foreground permission.
        unsafe {
            GetWindowThreadProcessId(target, &raw mut pid);
            if pid != 0 {
                let _ = AllowSetForegroundWindow(pid);
            }
            PostMessageW(target, WM_APP_SHOW, 0, 0);
        }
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

/// Strips Windows verbatim prefixes (`\\?\UNC\` or `\\?\`) for Shell/Explorer APIs.
fn strip_verbatim_prefix(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.to_string()
    }
}

/// Formats an `explorer.exe /select,"<path>"` argument while rejecting relative paths,
/// embedded quotes, NULs, control characters, trailing backslashes (to prevent `\"`
/// quote-escaping), and filesystem roots.
pub(crate) fn escape_explorer_select_arg(path: &Path) -> Result<String, String> {
    if !path.is_absolute() {
        return Err("refusing to reveal non-absolute path".to_string());
    }
    let raw_cow = path.to_string_lossy();
    let raw = strip_verbatim_prefix(&raw_cow);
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
    let raw_cow = path.to_string_lossy();
    let raw = strip_verbatim_prefix(&raw_cow);
    if raw.is_empty() || raw.chars().any(|c| c == '\0' || c.is_control()) {
        return Err("path contains disallowed NUL or control character".to_string());
    }
    Ok(raw)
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

/// Displays a native modal error dialog so `windows_subsystem = "windows"` startup
/// errors are never silently dropped.
pub fn show_error_dialog(title: &str, message: &str) {
    let wide_title = to_wide(title);
    let wide_msg = to_wide(message);
    // SAFETY: Both strings are NUL-terminated UTF-16 buffers live for the duration of `MessageBoxW`.
    unsafe {
        MessageBoxW(
            null_mut(),
            wide_msg.as_ptr(),
            wide_title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

/// Opens a validated absolute path with the default Windows shell verb.
pub fn open_path_in_shell(hwnd: HWND, path: &Path) -> Result<(), String> {
    let validated = validate_shell_open_path(path)?;
    let wide_op = to_wide("open");
    let wide_path = to_wide(&validated);
    // SAFETY: `ShellExecuteW` opens `path` with the default shell verb using NUL-terminated UTF-16 buffers.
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

/// Reveals a validated path in `%SystemRoot%\explorer.exe /select,"<path>"`.
pub fn reveal_in_explorer(hwnd: HWND, path: &Path) -> Result<(), String> {
    let args = escape_explorer_select_arg(path)?;
    let explorer = explorer_exe_path_from(std::env::var_os("SystemRoot").as_deref());
    let wide_op = to_wide("open");
    let wide_exe = to_wide(&explorer.to_string_lossy());
    let wide_args = to_wide(&args);
    // SAFETY: Launches `%SystemRoot%\explorer.exe /select,"<path>"` with validated path buffers.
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

/// Enables or disables `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Lode`.
/// Always returns `Err` in Portable mode.
pub fn apply_autostart_registry(mode: OperatingMode, enabled: bool) -> Result<(), String> {
    if mode == OperatingMode::Portable {
        return Err("autostart is disabled in portable mode".to_string());
    }
    let exe_path = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let subkey = to_wide(RUN_KEY_PATH);
    let value_name = to_wide(AUTOSTART_VALUE_NAME);
    let mut hkey: HKEY = null_mut();

    // SAFETY: Opens HKCU Run key with write access; closed before returning.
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
                        // SAFETY: `hkey` is valid and `cmd_wide` is NUL-terminated UTF-16 of `len` bytes.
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
        // SAFETY: `hkey` is open; missing value is treated as success.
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

/// Extracts the raw Win32 `HWND` backing a `gpui::Window`.
#[must_use]
pub fn hwnd_from_window(window: &gpui::Window) -> Option<HWND> {
    let handle = HasWindowHandle::window_handle(window).ok()?;
    match handle.as_raw() {
        RawWindowHandle::Win32(win32) => Some(win32.hwnd.get() as HWND),
        _ => None,
    }
}

/// Queries actual Win32 visibility instead of relying on a cached toolkit flag.
#[must_use]
pub fn is_window_visible_hwnd(hwnd: HWND) -> bool {
    if hwnd.is_null() {
        return false;
    }
    // SAFETY: Queries current visibility state of the live GPUI window handle.
    unsafe { IsWindowVisible(hwnd) != 0 }
}

/// Hides a Win32 window to the system tray.
pub fn hide_window_hwnd(hwnd: HWND) {
    if !hwnd.is_null() {
        // SAFETY: Hides the live GPUI window without destroying it.
        unsafe {
            ShowWindow(hwnd, SW_HIDE);
        }
    }
}

/// Shows, restores (if minimized), and brings a Win32 window to the foreground.
pub fn show_and_focus_window_hwnd(hwnd: HWND) {
    if !hwnd.is_null() {
        // SAFETY: Restores/shows and raises the live GPUI window.
        unsafe {
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else {
                ShowWindow(hwnd, SW_SHOW);
            }
            SetForegroundWindow(hwnd);
        }
    }
}

/// Applies the Windows 10/11 DWM immersive dark mode titlebar attribute.
pub fn apply_dwm_dark_mode(hwnd: HWND, dark: bool) {
    if !hwnd.is_null() {
        let dark_val: i32 = i32::from(dark);
        // SAFETY: Updates `DWMWA_USE_IMMERSIVE_DARK_MODE` on the live GPUI window handle.
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE as u32,
                (&raw const dark_val).cast(),
                std::mem::size_of::<i32>() as u32,
            );
        }
    }
}

fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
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
    // SAFETY: `NOTIFYICONDATAW` is a Win32 POD struct where zeroed memory is valid before field setup.
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd;
    nid.uID = TRAY_ICON_ID;
    nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    nid.uCallbackMessage = WM_APP_TRAY;
    // SAFETY: Standard system icon handle; does not require destruction.
    nid.hIcon = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };
    let tip = to_wide("Lode Search");
    let count = tip.len().min(nid.szTip.len());
    nid.szTip[..count].copy_from_slice(&tip[..count]);
    nid
}

struct HostState {
    cmd_tx: async_channel::Sender<TrayShellCommand>,
    is_portable: bool,
    autostart_checked: Arc<AtomicBool>,
    tray: TrayIconGuard,
    hotkey_registered: bool,
    in_menu: bool,
    pending_close: bool,
    destroyed: bool,
}

/// Handle to the background Win32 tray icon & global hotkey host thread.
pub struct TrayShellHandle {
    host_hwnd: Arc<AtomicIsize>,
    autostart_checked: Arc<AtomicBool>,
    join_handle: Option<JoinHandle<()>>,
}

impl TrayShellHandle {
    /// Spawns the background message-only Win32 host thread owning the tray icon and global hotkey.
    ///
    /// Returns `(handle, hotkey_warning)` where `hotkey_warning` is `Some(...)` if global hotkey
    /// registration failed (e.g. already bound by another app) without preventing startup.
    pub fn spawn(
        class_name: String,
        hotkey: HotkeySpec,
        is_portable: bool,
        autostart_enabled: bool,
        cmd_tx: async_channel::Sender<TrayShellCommand>,
    ) -> Result<(Self, Option<String>), String> {
        let host_hwnd = Arc::new(AtomicIsize::new(0));
        let autostart_checked = Arc::new(AtomicBool::new(autostart_enabled));

        let thread_hwnd = Arc::clone(&host_hwnd);
        let thread_auto = Arc::clone(&autostart_checked);
        let (init_tx, init_rx) = mpsc::sync_channel::<Result<Option<String>, String>>(1);

        let handle = thread::Builder::new()
            .name("lode-win-shell".to_string())
            .spawn(move || {
                host_thread_main(
                    class_name,
                    hotkey,
                    is_portable,
                    cmd_tx,
                    thread_hwnd,
                    thread_auto,
                    init_tx,
                );
            })
            .map_err(|e| format!("failed to spawn Win32 tray host thread: {e}"))?;

        match init_rx.recv() {
            Ok(Ok(warning)) => Ok((
                Self {
                    host_hwnd,
                    autostart_checked,
                    join_handle: Some(handle),
                },
                warning,
            )),
            Ok(Err(err)) => {
                let _ = handle.join();
                Err(err)
            }
            Err(_) => {
                let _ = handle.join();
                Err("Win32 tray host thread exited before initialization".to_string())
            }
        }
    }

    /// Updates the checked state shown for "Start at Login" in the tray context menu.
    pub fn set_autostart_checked(&self, checked: bool) {
        self.autostart_checked.store(checked, Ordering::Release);
    }

    /// Cleanly tears down the tray icon, unregisters the hotkey, and joins the host thread.
    pub fn shutdown(&mut self) {
        let raw = self.host_hwnd.swap(0, Ordering::AcqRel);
        if raw != 0 {
            // SAFETY: Posts `WM_CLOSE` to the live message-only host window; `WM_DESTROY` exits its loop.
            unsafe {
                PostMessageW(raw as HWND, WM_CLOSE, 0, 0);
            }
        }
        if let Some(handle) = self.join_handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for TrayShellHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn host_thread_main(
    class_name: String,
    hotkey: HotkeySpec,
    is_portable: bool,
    cmd_tx: async_channel::Sender<TrayShellCommand>,
    host_hwnd_atomic: Arc<AtomicIsize>,
    autostart_checked: Arc<AtomicBool>,
    init_tx: mpsc::SyncSender<Result<Option<String>, String>>,
) {
    let class_wide = to_wide(&class_name);
    // SAFETY: Retrieves current executable module handle for window class registration.
    let hinst: HINSTANCE = unsafe { GetModuleHandleW(null()) };
    // SAFETY: Standard system icon handle.
    let hicon: HICON = unsafe { LoadIconW(null_mut(), IDI_APPLICATION) };

    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: 0,
        lpfnWndProc: Some(host_wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: hicon,
        hCursor: null_mut(),
        hbrBackground: null_mut(),
        lpszMenuName: null(),
        lpszClassName: class_wide.as_ptr(),
        hIconSm: hicon,
    };
    // SAFETY: Registers a unique window class for this tray host thread.
    if unsafe { RegisterClassExW(&raw const wc) } == 0 {
        let _ = init_tx.send(Err("RegisterClassExW failed for tray host".to_string()));
        return;
    }

    // SAFETY: Creates a message-only window (`HWND_MESSAGE = -3`) to receive tray & hotkey messages.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_wide.as_ptr(),
            class_wide.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            (-3isize) as HWND,
            null_mut(),
            hinst,
            null(),
        )
    };
    if hwnd.is_null() {
        let _ = init_tx.send(Err("CreateWindowExW failed for tray host".to_string()));
        return;
    }

    let tray = match TrayIconGuard::add(hwnd) {
        Ok(t) => t,
        Err(err) => {
            // SAFETY: Cleans up message-only window on tray creation failure.
            unsafe {
                DestroyWindow(hwnd);
            }
            let _ = init_tx.send(Err(err));
            return;
        }
    };

    let mut hotkey_registered = false;
    let mut warning = None;
    match hotkey_to_win32(&hotkey) {
        Ok((mods, vk)) => {
            // SAFETY: Registers global show/focus hotkey bound to `hwnd`.
            if unsafe { RegisterHotKey(hwnd, HOTKEY_ID, mods, vk) } != 0 {
                hotkey_registered = true;
            } else {
                warning = Some(format!(
                    "Global hotkey {hotkey} unavailable (in use by another app)"
                ));
            }
        }
        Err(err) => {
            warning = Some(format!("Invalid hotkey: {err}"));
        }
    }

    let mut state = Box::new(HostState {
        cmd_tx,
        is_portable,
        autostart_checked,
        tray,
        hotkey_registered,
        in_menu: false,
        pending_close: false,
        destroyed: false,
    });
    let state_ptr = (&raw mut *state) as isize;

    // SAFETY: Attaches stack-owned `HostState` pointer to `hwnd`; cleared in `WM_DESTROY`
    // and `state` stays alive until after the message loop returns.
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, state_ptr);
    }
    host_hwnd_atomic.store(hwnd as isize, Ordering::Release);
    let _ = init_tx.send(Ok(warning));

    let mut msg = MSG::default();
    // SAFETY: Standard Win32 message loop for the message-only host window.
    while unsafe { GetMessageW(&raw mut msg, null_mut(), 0, 0) } > 0 {
        // SAFETY: Translates and dispatches queued messages to `host_wnd_proc`.
        unsafe {
            TranslateMessage(&raw const msg);
            DispatchMessageW(&raw const msg);
        }
    }

    host_hwnd_atomic.store(0, Ordering::Release);
    if !state.destroyed {
        // SAFETY: Window was not destroyed via `WM_DESTROY`; clear pointer and unregister hotkey defensively.
        unsafe {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        }
        state.tray.remove();
        if state.hotkey_registered {
            // SAFETY: Defensive hotkey cleanup for a still-valid `hwnd`.
            unsafe {
                let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
            }
            state.hotkey_registered = false;
        }
    }
}

fn show_tray_context_menu(hwnd: HWND, state: *mut HostState) {
    let (in_menu, is_portable, autostart) = {
        // SAFETY: Short read-only borrow on the host thread before entering `TrackPopupMenu`.
        let s = unsafe { &*state };
        (
            s.in_menu,
            s.is_portable,
            s.autostart_checked.load(Ordering::Acquire),
        )
    };
    if in_menu {
        return;
    }

    // SAFETY: Creates popup menu destroyed before returning.
    let hmenu = unsafe { CreatePopupMenu() };
    if hmenu.is_null() {
        return;
    }

    // SAFETY: Guards against re-entrant tray clicks while popup menu runs its modal loop.
    unsafe {
        (*state).in_menu = true;
    }

    // SAFETY: Builds menu items, calls `TrackPopupMenu` synchronously, and destroys menu.
    let picked = unsafe {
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
        let cmd = TrackPopupMenu(
            hmenu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        );
        DestroyMenu(hmenu);
        cmd as usize
    };

    // SAFETY: Checks `GWLP_USERDATA` is still live (in case `WM_DESTROY` ran inside modal loop).
    let live_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut HostState };
    if live_ptr.is_null() {
        return;
    }
    // SAFETY: Clears re-entrancy guard and checks whether shutdown arrived while the menu was open.
    let (tx, should_close) = unsafe {
        (*live_ptr).in_menu = false;
        let close = (*live_ptr).pending_close;
        (*live_ptr).pending_close = false;
        ((*live_ptr).cmd_tx.clone(), close)
    };

    if should_close {
        // SAFETY: Unwound from `TrackPopupMenu`; now safe to destroy window and exit outer loop.
        unsafe {
            DestroyWindow(hwnd);
        }
        return;
    }

    let cmd = match picked {
        ID_TRAY_SHOW => Some(TrayShellCommand::Show),
        ID_TRAY_DIAGNOSTICS => Some(TrayShellCommand::ToggleDiagnostics),
        ID_TRAY_THEME => Some(TrayShellCommand::ToggleTheme),
        ID_TRAY_AUTOSTART if !is_portable => Some(TrayShellCommand::ToggleAutostart),
        ID_TRAY_EXIT => Some(TrayShellCommand::Exit),
        _ => None,
    };
    if let Some(cmd) = cmd {
        let _ = tx.try_send(cmd);
    }
}

/// Message-only Win32 host window procedure.
///
/// # Safety
/// Invoked by Windows message dispatch with a valid `hwnd`. `GWLP_USERDATA` is either `0`
/// or a valid `*mut HostState` owned on `host_thread_main`'s stack until after `GetMessageW` exits.
unsafe extern "system" fn host_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    // SAFETY: Reads `GWLP_USERDATA` on the host thread.
    let ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut HostState };

    match msg {
        WM_HOTKEY => {
            if !ptr.is_null() && wparam == HOTKEY_ID as WPARAM {
                // SAFETY: Sends wake command over thread-safe `async_channel`.
                let tx = unsafe { (*ptr).cmd_tx.clone() };
                let _ = tx.try_send(TrayShellCommand::ToggleOrShow);
            }
            0
        }
        WM_APP_SHOW => {
            if !ptr.is_null() {
                // SAFETY: Signals GPUI to show the window when a second instance starts.
                let tx = unsafe { (*ptr).cmd_tx.clone() };
                let _ = tx.try_send(TrayShellCommand::Show);
            }
            0
        }
        WM_APP_TRAY => {
            if !ptr.is_null() {
                match lparam as u32 {
                    WM_LBUTTONUP => {
                        // SAFETY: Dispatches tray click toggle to GPUI.
                        let tx = unsafe { (*ptr).cmd_tx.clone() };
                        let _ = tx.try_send(TrayShellCommand::ToggleOrShow);
                    }
                    WM_RBUTTONUP | WM_CONTEXTMENU => {
                        show_tray_context_menu(hwnd, ptr);
                    }
                    _ => {}
                }
            }
            0
        }
        WM_CLOSE => {
            if !ptr.is_null() {
                // SAFETY: Defer `DestroyWindow` until `TrackPopupMenu` unwinds so `WM_QUIT`
                // cannot be swallowed by the nested modal menu loop.
                let in_menu = unsafe {
                    if (*ptr).in_menu {
                        (*ptr).pending_close = true;
                        true
                    } else {
                        false
                    }
                };
                if in_menu {
                    // SAFETY: Dismisses the active popup menu cleanly.
                    unsafe {
                        PostMessageW(hwnd, WM_CANCELMODE, 0, 0);
                    }
                    return 0;
                }
            }
            // SAFETY: Initiates clean host shutdown via `WM_DESTROY`.
            unsafe {
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            if !ptr.is_null() {
                // SAFETY: Removes tray icon, unregisters hotkey, clears pointer, marks destroyed, and quits loop.
                unsafe {
                    (*ptr).destroyed = true;
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    (*ptr).tray.remove();
                    if (*ptr).hotkey_registered {
                        let _ = UnregisterHotKey(hwnd, HOTKEY_ID);
                        (*ptr).hotkey_registered = false;
                    }
                    PostQuitMessage(0);
                }
            } else {
                // SAFETY: Ensures message loop exits cleanly even if destroyed before state attach.
                unsafe {
                    PostQuitMessage(0);
                }
            }
            0
        }
        // SAFETY: Delegates all other messages to default window procedure.
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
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
    fn instance_names_isolate_and_normalize_portable_roots() {
        let (full_m, full_c) = instance_names(OperatingMode::Full, None);
        let (p1_m, p1_c) = instance_names(OperatingMode::Portable, Some(Path::new(r"C:\PortA")));
        let (p1_alt_m, p1_alt_c) =
            instance_names(OperatingMode::Portable, Some(Path::new(r"c:\porta\")));
        let (p2_m, p2_c) = instance_names(OperatingMode::Portable, Some(Path::new(r"C:\PortB")));
        assert_ne!(full_m, p1_m);
        assert_ne!(full_c, p1_c);
        assert_eq!(p1_m, p1_alt_m);
        assert_eq!(p1_c, p1_alt_c);
        assert_ne!(p1_m, p2_m);
        assert_ne!(p1_c, p2_c);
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
        assert_eq!(
            escape_explorer_select_arg(Path::new(r"\\?\C:\Work\long.txt")).unwrap(),
            r#"/select,"C:\Work\long.txt""#
        );
        assert_eq!(
            escape_explorer_select_arg(Path::new(r"\\?\UNC\fileserver\docs\q4.xlsx")).unwrap(),
            r#"/select,"\\fileserver\docs\q4.xlsx""#
        );
        assert!(escape_explorer_select_arg(Path::new("relative\\file.txt")).is_err());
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
        assert_eq!(
            validate_shell_open_path(Path::new(r"\\?\C:\Work\report.pdf")).unwrap(),
            r"C:\Work\report.pdf"
        );
        assert_eq!(
            validate_shell_open_path(Path::new(r"\\?\UNC\srv\share\a.pdf")).unwrap(),
            r"\\srv\share\a.pdf"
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
}
