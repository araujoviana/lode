#[cfg_attr(not(windows), allow(dead_code))]
mod bench;

use bench::{Config, parse_args};

const TOOLKIT: &str = "win32-d2d";

fn main() {
    let cfg = match parse_args(std::env::args()) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };

    if let Err(err) = run(&cfg) {
        eprintln!("gui-win32-d2d error: {err}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn run(cfg: &Config) -> Result<(), String> {
    if cfg.auto_bench {
        bench::BenchReport::unsupported(TOOLKIT, cfg, "gui-win32-d2d requires Windows")
            .print_json()?;
    } else {
        eprintln!("gui-win32-d2d requires Windows (run on Windows hardware or with --auto-bench).");
    }
    Ok(())
}

#[cfg(windows)]
fn run(cfg: &Config) -> Result<(), String> {
    win::run_win32(cfg)
}

#[cfg(windows)]
mod win {
    use super::TOOLKIT;
    use crate::bench::{
        BENCH_QUERIES, BenchReport, Config, FilterBackend, ROW_COUNT, Row, compute_stats,
        generate_rows, round3, sample_memory_mib,
    };
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        GetStockObject, InvalidateRect, UpdateWindow, WHITE_BRUSH,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Controls::{
        ICC_LISTVIEW_CLASSES, INITCOMMONCONTROLSEX, InitCommonControlsEx, LVCF_TEXT, LVCF_WIDTH,
        LVCOLUMNW, LVIF_TEXT, LVM_INSERTCOLUMNW, LVM_REDRAWITEMS, LVM_SETBKCOLOR,
        LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMCOUNT, LVM_SETTEXTBKCOLOR, LVM_SETTEXTCOLOR,
        LVN_GETDISPINFOW, LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_OWNERDATA, LVS_REPORT,
        LVS_SINGLESEL, LVSICF_NOINVALIDATEALL, LVSICF_NOSCROLL, NMHDR, NMLVDISPINFOW, WC_LISTVIEWW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        BS_PUSHBUTTON, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW,
        DestroyWindow, DispatchMessageW, EN_CHANGE, ES_AUTOHSCROLL, GWLP_USERDATA, GetClientRect,
        GetMessageW, GetWindowLongPtrW, GetWindowTextW, IDC_ARROW, LoadCursorW, MSG, MoveWindow,
        PM_REMOVE, PeekMessageW, PostQuitMessage, RegisterClassExW, SW_HIDE, SW_SHOW, SendMessageW,
        SetWindowLongPtrW, SetWindowTextW, ShowWindow, TranslateMessage, WM_COMMAND, WM_DESTROY,
        WM_NOTIFY, WM_SIZE, WNDCLASSEXW, WS_BORDER, WS_CHILD, WS_EX_CLIENTEDGE,
        WS_OVERLAPPEDWINDOW, WS_VISIBLE,
    };

    const ID_SEARCH: usize = 1001;
    const ID_THEME_BTN: usize = 1002;
    const ID_LISTVIEW: usize = 1003;

    const SEARCH_HEIGHT: i32 = 28;
    const PADDING: i32 = 8;
    const THEME_BTN_WIDTH: i32 = 104;

    struct AppState {
        rows: Vec<Row>,
        filtered: Vec<usize>,
        backend: FilterBackend,
        hwnd_search: HWND,
        hwnd_theme: HWND,
        hwnd_list: HWND,
        dark_mode: bool,
    }

    impl AppState {
        fn apply_filter(state: *mut AppState, query: &str) {
            // Release `&mut AppState` before calling synchronous Win32 `SendMessageW`
            // so any re-entrant `WM_NOTIFY`/`LVN_GETDISPINFOW` cannot alias `&mut`.
            let (hwnd_list, count) = unsafe {
                let s = &mut *state;
                s.filtered = s.backend.filter(&s.rows, query);
                (s.hwnd_list, s.filtered.len())
            };
            unsafe {
                SendMessageW(
                    hwnd_list,
                    LVM_SETITEMCOUNT,
                    count,
                    (LVSICF_NOINVALIDATEALL | LVSICF_NOSCROLL) as LPARAM,
                );
                if count > 0 {
                    SendMessageW(hwnd_list, LVM_REDRAWITEMS, 0, (count - 1) as LPARAM);
                }
                InvalidateRect(hwnd_list, null(), 1);
            }
        }

        fn apply_theme(state: *mut AppState) {
            let (hwnd_list, hwnd_theme, dark_mode) = unsafe {
                let s = &*state;
                (s.hwnd_list, s.hwnd_theme, s.dark_mode)
            };
            let (bg, fg) = if dark_mode {
                // BGR COLORREF
                (0x0024_201Eu32, 0x00F2_F2F2u32)
            } else {
                (0x00FF_FFFFu32, 0x001E_1E1Eu32)
            };
            unsafe {
                SendMessageW(hwnd_list, LVM_SETBKCOLOR, 0, bg as LPARAM);
                SendMessageW(hwnd_list, LVM_SETTEXTBKCOLOR, 0, bg as LPARAM);
                SendMessageW(hwnd_list, LVM_SETTEXTCOLOR, 0, fg as LPARAM);
                InvalidateRect(hwnd_list, null(), 1);
                let label = to_wide(if dark_mode {
                    "Light theme"
                } else {
                    "Dark theme"
                });
                SetWindowTextW(hwnd_theme, label.as_ptr());
            }
        }

        fn layout(&self, hwnd: HWND) {
            unsafe {
                let mut rc = RECT::default();
                GetClientRect(hwnd, &raw mut rc);
                let w = (rc.right - rc.left).max(100);
                let h = (rc.bottom - rc.top).max(100);
                let search_w = (w - PADDING * 3 - THEME_BTN_WIDTH).max(80);
                MoveWindow(
                    self.hwnd_search,
                    PADDING,
                    PADDING,
                    search_w,
                    SEARCH_HEIGHT,
                    1,
                );
                MoveWindow(
                    self.hwnd_theme,
                    PADDING * 2 + search_w,
                    PADDING,
                    THEME_BTN_WIDTH,
                    SEARCH_HEIGHT,
                    1,
                );
                let list_y = PADDING * 2 + SEARCH_HEIGHT;
                let list_h = (h - list_y - PADDING).max(40);
                MoveWindow(self.hwnd_list, PADDING, list_y, w - PADDING * 2, list_h, 1);
            }
        }
    }

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn write_wide_trunc(dst: *mut u16, max_chars: i32, text: &str) {
        if dst.is_null() || max_chars <= 0 {
            return;
        }
        let cap = (max_chars - 1) as usize;
        let mut written = 0usize;
        unsafe {
            for unit in text.encode_utf16() {
                if written >= cap {
                    break;
                }
                *dst.add(written) = unit;
                written += 1;
            }
            *dst.add(written) = 0;
        }
    }

    fn read_window_text(hwnd: HWND) -> String {
        let mut buf = [0u16; 512];
        unsafe {
            let len = GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32);
            if len <= 0 {
                return String::new();
            }
            String::from_utf16_lossy(&buf[..len as usize])
        }
    }

    unsafe extern "system" fn wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        unsafe {
            let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState;
            match msg {
                WM_SIZE => {
                    if !ptr.is_null() {
                        (*ptr).layout(hwnd);
                    }
                    0
                }
                WM_COMMAND => {
                    if !ptr.is_null() {
                        let id = wparam & 0xFFFF;
                        let code = ((wparam >> 16) & 0xFFFF) as u32;
                        if id == ID_SEARCH && code == EN_CHANGE {
                            let query = read_window_text((*ptr).hwnd_search);
                            AppState::apply_filter(ptr, &query);
                            return 0;
                        }
                        if id == ID_THEME_BTN && code == 0 {
                            (*ptr).dark_mode = !(*ptr).dark_mode;
                            AppState::apply_theme(ptr);
                            return 0;
                        }
                    }
                    DefWindowProcW(hwnd, msg, wparam, lparam)
                }
                WM_NOTIFY => {
                    if !ptr.is_null() && lparam != 0 {
                        let hdr_ptr = lparam as *const NMHDR;
                        let id_from = std::ptr::addr_of!((*hdr_ptr).idFrom).read();
                        let code = std::ptr::addr_of!((*hdr_ptr).code).read();
                        if id_from == ID_LISTVIEW && code == LVN_GETDISPINFOW {
                            let disp = &mut *(lparam as *mut NMLVDISPINFOW);
                            if (disp.item.mask & LVIF_TEXT) != 0 && disp.item.iItem >= 0 {
                                let state = &*ptr;
                                let idx = disp.item.iItem as usize;
                                if let Some(&row_idx) = state.filtered.get(idx) {
                                    let row = &state.rows[row_idx];
                                    match disp.item.iSubItem {
                                        0 => write_wide_trunc(
                                            disp.item.pszText,
                                            disp.item.cchTextMax,
                                            &row.name,
                                        ),
                                        1 => write_wide_trunc(
                                            disp.item.pszText,
                                            disp.item.cchTextMax,
                                            row.ext,
                                        ),
                                        2 => {
                                            let sz = format!("{} B", row.size_bytes);
                                            write_wide_trunc(
                                                disp.item.pszText,
                                                disp.item.cchTextMax,
                                                &sz,
                                            );
                                        }
                                        3 => write_wide_trunc(
                                            disp.item.pszText,
                                            disp.item.cchTextMax,
                                            &row.path,
                                        ),
                                        _ => {}
                                    }
                                }
                            }
                            return 0;
                        }
                    }
                    DefWindowProcW(hwnd, msg, wparam, lparam)
                }
                WM_DESTROY => {
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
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
            cchTextMax: wide.len() as i32,
            iSubItem: index,
            iImage: 0,
            iOrder: 0,
            cxMin: 0,
            cxDefault: 0,
            cxIdeal: 0,
        };
        unsafe {
            SendMessageW(
                hwnd_list,
                LVM_INSERTCOLUMNW,
                index as WPARAM,
                (&raw const col) as LPARAM,
            );
        }
    }

    fn pump_pending_messages() {
        unsafe {
            let mut msg = MSG::default();
            while PeekMessageW(&raw mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&raw const msg);
                DispatchMessageW(&raw const msg);
            }
        }
    }

    pub fn run_win32(cfg: &Config) -> Result<(), String> {
        let start = Instant::now();
        let rows = generate_rows(ROW_COUNT);
        let backend_rows = match cfg.mode {
            crate::bench::Mode::SingleProcess => Vec::new(),
            crate::bench::Mode::SeparateGui => rows.clone(),
        };
        let backend = FilterBackend::new(cfg.mode, backend_rows);
        let filtered: Vec<usize> = (0..rows.len()).collect();

        unsafe {
            let icc = INITCOMMONCONTROLSEX {
                dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
                dwICC: ICC_LISTVIEW_CLASSES,
            };
            InitCommonControlsEx(&raw const icc);

            let hinst = GetModuleHandleW(null());
            let class_name = to_wide("LodeGuiWin32D2dProbe");
            let wc = WNDCLASSEXW {
                cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinst,
                hIcon: null_mut(),
                hCursor: LoadCursorW(null_mut(), IDC_ARROW),
                hbrBackground: GetStockObject(WHITE_BRUSH),
                lpszMenuName: null(),
                lpszClassName: class_name.as_ptr(),
                hIconSm: null_mut(),
            };
            if RegisterClassExW(&raw const wc) == 0 {
                return Err("RegisterClassExW failed".to_string());
            }

            let title = to_wide("Lode Probe — Win32 Virtual ListView");
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                title.as_ptr(),
                WS_OVERLAPPEDWINDOW,
                CW_USEDEFAULT,
                CW_USEDEFAULT,
                960,
                640,
                null_mut(),
                null_mut(),
                hinst,
                null(),
            );
            if hwnd.is_null() {
                return Err("CreateWindowExW failed for main window".to_string());
            }

            let edit_class = to_wide("EDIT");
            let empty = to_wide("");
            let hwnd_search = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                edit_class.as_ptr(),
                empty.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL as u32,
                PADDING,
                PADDING,
                780,
                SEARCH_HEIGHT,
                hwnd,
                ID_SEARCH as _,
                hinst,
                null(),
            );
            if hwnd_search.is_null() {
                DestroyWindow(hwnd);
                return Err("CreateWindowExW failed for EDIT".to_string());
            }

            let btn_class = to_wide("BUTTON");
            let btn_text = to_wide("Dark theme");
            let hwnd_theme = CreateWindowExW(
                0,
                btn_class.as_ptr(),
                btn_text.as_ptr(),
                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON as u32,
                800,
                PADDING,
                THEME_BTN_WIDTH,
                SEARCH_HEIGHT,
                hwnd,
                ID_THEME_BTN as _,
                hinst,
                null(),
            );
            if hwnd_theme.is_null() {
                DestroyWindow(hwnd);
                return Err("CreateWindowExW failed for BUTTON".to_string());
            }

            let hwnd_list = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                WC_LISTVIEWW,
                empty.as_ptr(),
                WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT | LVS_OWNERDATA | LVS_SINGLESEL,
                PADDING,
                PADDING * 2 + SEARCH_HEIGHT,
                920,
                560,
                hwnd,
                ID_LISTVIEW as _,
                hinst,
                null(),
            );
            if hwnd_list.is_null() {
                DestroyWindow(hwnd);
                return Err("CreateWindowExW failed for WC_LISTVIEWW".to_string());
            }

            SendMessageW(
                hwnd_list,
                LVM_SETEXTENDEDLISTVIEWSTYLE,
                0,
                (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as LPARAM,
            );
            insert_column(hwnd_list, 0, "Name", 220);
            insert_column(hwnd_list, 1, "Ext", 80);
            insert_column(hwnd_list, 2, "Size", 120);
            insert_column(hwnd_list, 3, "Path", 480);

            let mut state = Box::new(AppState {
                rows,
                filtered,
                backend,
                hwnd_search,
                hwnd_theme,
                hwnd_list,
                dark_mode: false,
            });
            SendMessageW(hwnd_list, LVM_SETITEMCOUNT, state.filtered.len(), 0);
            AppState::apply_theme(&raw mut *state);
            state.layout(hwnd);

            SetWindowLongPtrW(hwnd, GWLP_USERDATA, (&raw mut *state) as isize);

            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            pump_pending_messages();
            let cold_start_ms = round3(start.elapsed().as_secs_f64() * 1000.0);

            if !cfg.auto_bench {
                let mut msg = MSG::default();
                while GetMessageW(&raw mut msg, null_mut(), 0, 0) > 0 {
                    TranslateMessage(&raw const msg);
                    DispatchMessageW(&raw const msg);
                }
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                return Ok(());
            }

            let mut hotkey_samples = Vec::with_capacity(cfg.hotkey_trials);
            let mut keystroke_samples = Vec::with_capacity(cfg.hotkey_trials);

            for trial in 0..cfg.hotkey_trials {
                ShowWindow(hwnd, SW_HIDE);
                pump_pending_messages();

                let t_show = Instant::now();
                ShowWindow(hwnd, SW_SHOW);
                UpdateWindow(hwnd);
                pump_pending_messages();
                hotkey_samples.push(t_show.elapsed().as_secs_f64() * 1000.0);

                let q = BENCH_QUERIES[trial % BENCH_QUERIES.len()];
                let q_wide = to_wide(q);
                let t_key = Instant::now();
                SetWindowTextW(hwnd_search, q_wide.as_ptr());
                UpdateWindow(hwnd_list);
                pump_pending_messages();
                keystroke_samples.push(t_key.elapsed().as_secs_f64() * 1000.0);
            }

            state.dark_mode = !state.dark_mode;
            AppState::apply_theme(&raw mut *state);
            UpdateWindow(hwnd);
            pump_pending_messages();

            ShowWindow(hwnd, SW_HIDE);
            pump_pending_messages();

            let idle_deadline = Instant::now() + Duration::from_secs(cfg.idle_sec);
            while Instant::now() < idle_deadline {
                let remaining = idle_deadline.saturating_duration_since(Instant::now());
                std::thread::sleep(remaining.min(Duration::from_millis(100)));
                pump_pending_messages();
            }

            let mem = sample_memory_mib();

            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DestroyWindow(hwnd);
            pump_pending_messages();

            let report = BenchReport {
                toolkit: TOOLKIT,
                mode: cfg.mode.as_str(),
                platform: std::env::consts::OS,
                supported: true,
                reason: None,
                rows_total: ROW_COUNT,
                cold_start_ms,
                hotkey_trials: cfg.hotkey_trials,
                hotkey_to_usable_ms: compute_stats(&hotkey_samples),
                keystroke_to_paint_ms: compute_stats(&keystroke_samples),
                idle_sec: cfg.idle_sec,
                idle_private_ws_mib: mem.private_ws_mib,
                idle_working_set_mib: mem.working_set_mib,
                theme_toggle_tested: true,
                error: None,
            };
            report.print_json()?;
            Ok(())
        }
    }
}
