//! Modern GPU-accelerated GPUI 0.3 frontend for Lode on Windows.
//!
//! Renders a sleek Spotlight/Zed-inspired command palette using DirectX 11 +
//! DirectWrite + Windows 11 Mica backdrop while delegating tray icon, global
//! hotkey, single-instance mutex, and Explorer/Shell launch to `win_shell`.

mod search_input;
mod theme;

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gpui::{
    App, Application, Bounds, ClipboardItem, Context, Entity, FocusHandle, Focusable,
    HighlightStyle, KeyDownEvent, MouseButton, PathPromptOptions, Render, ScrollStrategy,
    SharedString, StyledText, TitlebarOptions, UniformListScrollHandle, Window,
    WindowBackgroundAppearance, WindowBounds, WindowHandle, WindowOptions, div, prelude::*, px,
    size, uniform_list,
};
use lode_core::SourceKind;
use lode_engine::{EngineConfig, OperatingMode};
use lode_tray::config::SettingsStore;
use lode_tray::format::{
    format_location_badge, format_size, format_source_badge, format_timestamp_ms,
};
use lode_tray::viewmodel::{ActivePane, KeyAction, ServiceStatus, TrayViewModel, UiEffect};
use lode_tray::worker::{EngineWorker, WorkerCommand, WorkerConfig, WorkerEvent};

use crate::LaunchConfig;
use crate::win_shell::{
    TrayShellCommand, TrayShellHandle, acquire_single_instance_mutex, apply_autostart_registry,
    apply_dwm_dark_mode, hide_window_hwnd, hwnd_from_window, instance_names,
    is_window_visible_hwnd, open_path_in_shell, reveal_in_explorer, show_and_focus_window_hwnd,
    signal_existing_instance,
};

use search_input::SearchInput;
use theme::ThemePalette;

/// Launches the GPUI desktop UI and background Win32 tray/hotkey host.
pub(crate) fn run(launch: LaunchConfig) -> Result<(), String> {
    let (mutex_name, host_class) =
        instance_names(launch.caps.mode, launch.caps.portable_root.as_deref());
    let Some(_instance_guard) = acquire_single_instance_mutex(&mutex_name)? else {
        signal_existing_instance(&host_class);
        return Ok(());
    };

    let (worker_wake_tx, worker_wake_rx) = async_channel::bounded::<()>(1);
    let wake_callback: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let _ = worker_wake_tx.try_send(());
    });

    let engine_config = EngineConfig {
        index_dir: Some(launch.caps.index_dir.clone()),
        mode: launch.caps.mode,
        portable_root: launch.caps.portable_root.clone(),
        limitations: launch.caps.limitations.clone(),
        ..EngineConfig::default()
    };

    let worker = EngineWorker::spawn(WorkerConfig {
        engine_config,
        wake_callback: Some(wake_callback),
        worker_binary: None,
    })?;

    // Queue persisted exclusions, initial `--add-root` folders, and status probe.
    for pattern in &launch.settings.exclusions {
        let _ = worker.send(WorkerCommand::AddExclusion {
            pattern: pattern.clone(),
        });
    }
    let mut initial_settings = launch.settings.clone();
    let mut settings_dirty = false;
    for root in &launch.add_roots {
        if !is_folder_tracked(&initial_settings.indexed_folders, root) {
            initial_settings.indexed_folders.push(root.clone());
            settings_dirty = true;
        }
        let _ = worker.send(WorkerCommand::IndexFolder { path: root.clone() });
    }
    if settings_dirty {
        let _ = worker.send(WorkerCommand::SaveSettings {
            store: launch.settings_store.clone(),
            settings: initial_settings.clone(),
        });
    }
    let _ = worker.send(WorkerCommand::RefreshStatus);
    if launch.caps.mode == OperatingMode::Full {
        let _ = worker.send(WorkerCommand::AutoIndexNtfsVolumes);
    }

    let (tray_cmd_tx, tray_cmd_rx) = async_channel::unbounded::<TrayShellCommand>();
    let is_portable = launch.caps.mode == OperatingMode::Portable;
    let initial_autostart = !is_portable && initial_settings.autostart;
    let (tray_shell, hotkey_warning) = match TrayShellHandle::spawn(
        host_class,
        initial_settings.hotkey.clone(),
        is_portable,
        initial_autostart,
        tray_cmd_tx,
    ) {
        Ok(res) => res,
        Err(err) => {
            worker.shutdown();
            return Err(err);
        }
    };

    let platform = match gpui_platform_windows::WindowsPlatform::new(false) {
        Ok(p) => Rc::new(p),
        Err(err) => {
            let mut ts = tray_shell;
            ts.shutdown();
            worker.shutdown();
            return Err(format!("Failed to initialize GPUI Windows platform: {err}"));
        }
    };

    let exiting_flag = Arc::new(AtomicBool::new(false));
    let worker_cell: Rc<std::cell::RefCell<Option<EngineWorker>>> =
        Rc::new(std::cell::RefCell::new(Some(worker)));
    let tray_cell: Rc<std::cell::RefCell<Option<TrayShellHandle>>> =
        Rc::new(std::cell::RefCell::new(Some(tray_shell)));

    let app_worker = Rc::clone(&worker_cell);
    let app_tray = Rc::clone(&tray_cell);
    let app_exiting = Arc::clone(&exiting_flag);
    let mode = launch.caps.mode;
    let limitations = launch.caps.limitations;
    let settings_store = launch.settings_store;
    let minimized = launch.minimized;
    let has_add_roots = !launch.add_roots.is_empty();

    Application::with_platform(platform).run(move |cx: &mut App| {
        search_input::bind_keys(cx);

        let palette = ThemePalette::for_mode(initial_settings.theme);
        let bounds = Bounds::centered(None, size(px(1080.0), px(700.0)), cx);
        let title = if mode == OperatingMode::Portable {
            "Lode (Portable)"
        } else {
            "Lode"
        };

        let task_worker = Rc::clone(&app_worker);
        let task_tray = Rc::clone(&app_tray);
        let open_task = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some(title.into()),
                    appears_transparent: true,
                    traffic_light_position: None,
                }),
                window_background: WindowBackgroundAppearance::MicaBackdrop,
                focus: !minimized,
                show: !minimized,
                is_resizable: true,
                is_minimizable: true,
                ..Default::default()
            },
            move |window, cx| {
                let raw_hwnd = hwnd_from_window(window).map(|h| h as isize);
                if let Some(h) = raw_hwnd {
                    apply_dwm_dark_mode(h as _, palette.is_dark);
                }

                let view_handle = cx.new(|cx| {
                    let mut vm = TrayViewModel::new(initial_settings);
                    vm.diagnostics.mode = mode;
                    vm.diagnostics.limitations = limitations;
                    if let Some(warn) = hotkey_warning {
                        vm.status_banner = warn;
                    } else if mode == OperatingMode::Portable
                        && vm.settings.indexed_folders.is_empty()
                        && !has_add_roots
                    {
                        vm.status_banner =
                            "Portable mode — click + Folder to index a directory".to_string();
                    }

                    let search_input = cx.new(|cx| {
                        SearchInput::new(
                            cx,
                            "Search files, code, PDFs, Office docs, and WSL2...",
                            palette.text_primary,
                            palette.text_muted,
                            palette.accent,
                            palette.accent_soft,
                        )
                    });

                    LodeAppView {
                        focus_handle: cx.focus_handle(),
                        search_input,
                        name_scroll: UniformListScrollHandle::new(),
                        content_scroll: UniformListScrollHandle::new(),
                        vm,
                        settings_store,
                        mode,
                        worker: Rc::clone(&app_worker),
                        tray_shell: Rc::clone(&app_tray),
                        exiting: Arc::clone(&app_exiting),
                        window_hwnd: raw_hwnd,
                        search_focused_on_open: false,
                    }
                });

                // Wire search input changes directly into TrayViewModel + EngineWorker.
                let view_weak = view_handle.downgrade();
                let focus_weak = view_handle.downgrade();
                view_handle.update(cx, |view, cx| {
                    view.search_input.update(cx, |input, _cx| {
                        input.on_change(move |text, window, cx| {
                            if let Some(v) = view_weak.upgrade() {
                                let text = text.to_string();
                                v.update(cx, |this, cx| {
                                    if this.vm.query != text {
                                        let effects = this.vm.set_query(text);
                                        this.apply_effects(effects, window, cx);
                                        cx.notify();
                                    }
                                });
                            }
                        });
                        input.on_focus_click(move |_window, cx| {
                            if let Some(v) = focus_weak.upgrade() {
                                v.update(cx, |this, cx| {
                                    if this.vm.active_pane != ActivePane::SearchBox {
                                        this.vm.active_pane = ActivePane::SearchBox;
                                        cx.notify();
                                    }
                                });
                            }
                        });
                    });
                });

                // Intercept window close button so closing hides to the tray unless exiting.
                let close_exiting = Arc::clone(&app_exiting);
                window.on_window_should_close(cx, move |window, _cx| {
                    if close_exiting.load(Ordering::Acquire) {
                        true
                    } else {
                        if let Some(hwnd) = hwnd_from_window(window) {
                            hide_window_hwnd(hwnd);
                        }
                        false
                    }
                });

                // Focus the search box immediately when not starting minimized.
                if !minimized {
                    let focus = view_handle.read(cx).search_input.read(cx).focus_handle(cx);
                    focus.focus(window, cx);
                }

                view_handle
            },
        );

        cx.spawn(async move |cx| {
            let Ok(win_handle): gpui::Result<WindowHandle<LodeAppView>> = open_task.await else {
                if let Some(mut ts) = task_tray.borrow_mut().take() {
                    ts.shutdown();
                }
                if let Some(w) = task_worker.borrow_mut().take() {
                    w.shutdown();
                }
                cx.update(|cx| cx.quit());
                return;
            };

            // Drain worker events reactively whenever the background thread signals `wake_callback`.
            let wake_handle = win_handle;
            cx.update(|cx| {
                cx.spawn(async move |cx| {
                    while worker_wake_rx.recv().await.is_ok() {
                        let res = wake_handle.update(cx, |view, _window, cx| {
                            view.drain_worker_events(cx);
                        });
                        if res.is_err() {
                            break;
                        }
                    }
                })
                .detach();

                // Dispatch tray icon / global hotkey commands reactively with zero polling.
                let tray_handle = win_handle;
                cx.spawn(async move |cx| {
                    while let Ok(cmd) = tray_cmd_rx.recv().await {
                        let res = tray_handle.update(cx, |view, window, cx| {
                            view.handle_tray_command(cmd, window, cx);
                        });
                        if res.is_err() {
                            break;
                        }
                    }
                })
                .detach();
            });
        })
        .detach();
    });

    // Defensive cleanup after `Application::run` returns.
    if let Some(mut ts) = tray_cell.borrow_mut().take() {
        ts.shutdown();
    }
    if let Some(w) = worker_cell.borrow_mut().take() {
        w.shutdown();
    }
    Ok(())
}

struct LodeAppView {
    focus_handle: FocusHandle,
    search_input: Entity<SearchInput>,
    name_scroll: UniformListScrollHandle,
    content_scroll: UniformListScrollHandle,
    vm: TrayViewModel,
    settings_store: SettingsStore,
    mode: OperatingMode,
    worker: Rc<std::cell::RefCell<Option<EngineWorker>>>,
    tray_shell: Rc<std::cell::RefCell<Option<TrayShellHandle>>>,
    exiting: Arc<AtomicBool>,
    window_hwnd: Option<isize>,
    search_focused_on_open: bool,
}

impl Focusable for LodeAppView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl LodeAppView {
    fn palette(&self) -> ThemePalette {
        ThemePalette::for_mode(self.vm.settings.theme)
    }

    fn hwnd(&self) -> windows_sys::Win32::Foundation::HWND {
        self.window_hwnd.map_or(std::ptr::null_mut(), |h| {
            h as windows_sys::Win32::Foundation::HWND
        })
    }

    fn send_worker(&self, cmd: WorkerCommand) {
        if let Some(ref w) = *self.worker.borrow() {
            let _ = w.send(cmd);
        }
    }

    fn save_settings(&self) {
        self.send_worker(WorkerCommand::SaveSettings {
            store: self.settings_store.clone(),
            settings: self.vm.settings.clone(),
        });
    }

    fn sync_input_theme(&self, cx: &mut Context<Self>) {
        let p = self.palette();
        self.search_input.update(cx, |input, cx| {
            input.set_colors(p.text_primary, p.text_muted, p.accent, p.accent_soft);
            cx.notify();
        });
        if let Some(h) = self.window_hwnd {
            apply_dwm_dark_mode(h as _, p.is_dark);
        }
    }

    fn drain_worker_events(&mut self, cx: &mut Context<Self>) {
        let events = self
            .worker
            .borrow()
            .as_ref()
            .map(EngineWorker::drain_events)
            .unwrap_or_default();

        if events.is_empty() {
            return;
        }

        let mut had_batch_error = false;
        let mut results_changed = false;
        for evt in events {
            match evt {
                WorkerEvent::SearchResult { seq, response } => {
                    if self.vm.apply_search_response(seq, response) {
                        results_changed = true;
                    }
                }
                WorkerEvent::SearchError { seq, error } => {
                    let _ = self.vm.apply_search_error(seq, error);
                }
                WorkerEvent::Progress(progress) => {
                    self.vm.apply_progress(progress, had_batch_error);
                }
                WorkerEvent::StatusUpdated {
                    engine_status,
                    service_status,
                    wsl_distros,
                    network_folders,
                } => {
                    self.vm.diagnostics.mode = engine_status.mode;
                    self.vm.diagnostics.limitations = engine_status.limitations.clone();
                    self.vm.diagnostics.engine_status = Some(engine_status);
                    self.vm.diagnostics.service_status = service_status;
                    self.vm.diagnostics.wsl_distros = wsl_distros;
                    self.vm.diagnostics.network_folders = network_folders;
                }
                WorkerEvent::PurgeComplete(res) => match res {
                    Ok(()) => {
                        self.vm.name_hits.clear();
                        self.vm.content_hits.clear();
                        self.vm.name_total = 0;
                        self.vm.content_total = 0;
                        self.vm.selected_name = None;
                        self.vm.selected_content = None;
                        self.vm.last_error = None;
                        self.vm.status_banner = "All indexes deleted".to_string();
                        self.send_worker(WorkerCommand::RefreshStatus);
                    }
                    Err(err) => {
                        had_batch_error = true;
                        self.vm.last_error = Some(format!("Purge failed: {err}"));
                        self.send_worker(WorkerCommand::RefreshStatus);
                    }
                },
                WorkerEvent::SettingsSaveError(err) => {
                    had_batch_error = true;
                    self.vm.last_error = Some(format!("Settings save failed: {err}"));
                }
                WorkerEvent::Error(err) => {
                    had_batch_error = true;
                    self.vm.last_error = Some(err);
                }
            }
        }

        if results_changed {
            if self.vm.selected_name.is_some() {
                self.name_scroll.scroll_to_item(0, ScrollStrategy::Top);
            }
            if self.vm.selected_content.is_some() {
                self.content_scroll.scroll_to_item(0, ScrollStrategy::Top);
            }
        }
        cx.notify();
    }

    fn show_and_focus(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(h) = self.window_hwnd {
            show_and_focus_window_hwnd(h as _);
        }
        window.activate_window();
        self.vm.active_pane = ActivePane::SearchBox;
        let search_focus = self.search_input.read(cx).focus_handle(cx);
        search_focus.focus(window, cx);
        self.search_input.update(cx, |input, cx| {
            input.select_all_text(window, cx);
        });
        cx.notify();
    }

    fn handle_tray_command(
        &mut self,
        cmd: TrayShellCommand,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match cmd {
            TrayShellCommand::Show => {
                self.show_and_focus(window, cx);
            }
            TrayShellCommand::ToggleOrShow => {
                let visible = self
                    .window_hwnd
                    .is_some_and(|h| is_window_visible_hwnd(h as _));
                let active = window.is_window_active();
                if !visible || !active {
                    self.show_and_focus(window, cx);
                } else if let Some(h) = self.window_hwnd {
                    hide_window_hwnd(h as _);
                }
            }
            TrayShellCommand::ToggleDiagnostics => {
                self.vm.diagnostics_open = true;
                self.send_worker(WorkerCommand::RefreshStatus);
                self.show_and_focus(window, cx);
            }
            TrayShellCommand::ToggleTheme => {
                let effects = self.vm.handle_key(KeyAction::ToggleTheme);
                self.sync_input_theme(cx);
                self.apply_effects(effects, window, cx);
                cx.notify();
            }
            TrayShellCommand::ToggleAutostart => {
                if self.mode == OperatingMode::Portable {
                    return;
                }
                let target = !self.vm.settings.autostart;
                match apply_autostart_registry(self.mode, target) {
                    Ok(()) => {
                        self.vm.settings.autostart = target;
                        self.vm.last_error = None;
                        self.vm.status_banner = if target {
                            "Start at login enabled".to_string()
                        } else {
                            "Start at login disabled".to_string()
                        };
                        if let Some(ref ts) = *self.tray_shell.borrow() {
                            ts.set_autostart_checked(target);
                        }
                        self.save_settings();
                    }
                    Err(err) => {
                        self.vm.last_error = Some(err);
                    }
                }
                cx.notify();
            }
            TrayShellCommand::Exit => {
                if let Some(h) = self.window_hwnd {
                    hide_window_hwnd(h as _);
                }
                self.exiting.store(true, Ordering::Release);
                cx.quit();
            }
        }
    }

    fn apply_effects(
        &mut self,
        effects: Vec<UiEffect>,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        for effect in effects {
            match effect {
                UiEffect::None | UiEffect::ConfirmDeletePrompt => {}
                UiEffect::HideWindow => {
                    if let Some(h) = self.window_hwnd {
                        hide_window_hwnd(h as _);
                    }
                }
                UiEffect::OpenPath(path) => {
                    if let Err(err) = open_path_in_shell(self.hwnd(), &path) {
                        self.vm.last_error = Some(err);
                    }
                }
                UiEffect::RevealInExplorer(path) => {
                    if let Err(err) = reveal_in_explorer(self.hwnd(), &path) {
                        self.vm.last_error = Some(err);
                    }
                }
                UiEffect::CopyToClipboard(text) => {
                    cx.write_to_clipboard(ClipboardItem::new_string(text.clone()));
                    self.vm.last_error = None;
                    self.vm.status_banner = format!("Copied path: {text}");
                }
                UiEffect::RequestSearch {
                    seq,
                    query,
                    options,
                } => {
                    self.send_worker(WorkerCommand::Search {
                        seq,
                        query,
                        options,
                    });
                }
                UiEffect::RequestPurgeAllIndexes => {
                    self.vm.status_banner = "Deleting indexes...".to_string();
                    self.send_worker(WorkerCommand::PurgeAllIndexes);
                }
                UiEffect::SaveSettings => {
                    self.save_settings();
                }
                UiEffect::StatusMessage(msg) => {
                    self.vm.status_banner = msg;
                }
            }
        }
    }

    fn dispatch_key_action(
        &mut self,
        action: KeyAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let had_query = !self.vm.query.is_empty();
        let prev_diag = self.vm.diagnostics_open;
        let prev_name = self.vm.selected_name;
        let prev_content = self.vm.selected_content;
        let effects = self.vm.handle_key(action);

        if action == KeyAction::Escape && had_query && self.vm.query.is_empty() {
            self.search_input.update(cx, |input, cx| {
                input.clear(window, cx);
            });
        }

        if prev_diag != self.vm.diagnostics_open && self.vm.diagnostics_open {
            self.send_worker(WorkerCommand::RefreshStatus);
        }

        if action == KeyAction::ToggleTheme {
            self.sync_input_theme(cx);
        }

        if matches!(
            action,
            KeyAction::MoveUp | KeyAction::MoveDown | KeyAction::PageUp | KeyAction::PageDown
        ) {
            if self.vm.selected_name != prev_name
                && let Some(ix) = self.vm.selected_name
            {
                self.name_scroll.scroll_to_item(ix, ScrollStrategy::Center);
            }
            if self.vm.selected_content != prev_content
                && let Some(ix) = self.vm.selected_content
            {
                self.content_scroll
                    .scroll_to_item(ix, ScrollStrategy::Center);
            }
        }

        if matches!(action, KeyAction::Tab | KeyAction::BackTab) {
            if self.vm.active_pane == ActivePane::SearchBox {
                let focus = self.search_input.read(cx).focus_handle(cx);
                focus.focus(window, cx);
            } else {
                self.focus_handle.focus(window, cx);
            }
        }

        self.apply_effects(effects, window, cx);
        cx.notify();
    }

    fn handle_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let key = event.keystroke.key.as_str();
        let mods = &event.keystroke.modifiers;
        let input_focused = self
            .search_input
            .read(cx)
            .focus_handle(cx)
            .is_focused(window);
        let has_marked = input_focused && self.search_input.read(cx).has_marked_text();

        let action = match (key, mods.control, mods.shift, mods.alt) {
            ("escape", false, false, false) if !has_marked => Some(KeyAction::Escape),
            ("tab", false, false, false) => Some(KeyAction::Tab),
            ("tab", false, true, false) => Some(KeyAction::BackTab),
            ("up", false, false, false) => Some(KeyAction::MoveUp),
            ("down", false, false, false) => Some(KeyAction::MoveDown),
            ("pageup", false, false, false) => Some(KeyAction::PageUp),
            ("pagedown", false, false, false) => Some(KeyAction::PageDown),
            ("enter", false, false, false) if !has_marked => Some(KeyAction::Enter),
            ("f1", false, false, false) => Some(KeyAction::ToggleDiagnostics),
            ("e" | "E", true, true, false) => Some(KeyAction::RevealInExplorer),
            ("t" | "T", true, true, false) => Some(KeyAction::ToggleTheme),
            ("c" | "C", true, false, false) => {
                if !(input_focused && self.search_input.read(cx).has_selection()) {
                    Some(KeyAction::CopyPath)
                } else {
                    None
                }
            }
            _ => None,
        };

        if let Some(act) = action {
            cx.stop_propagation();
            self.dispatch_key_action(act, window, cx);
        }
    }

    fn pick_and_index_folder(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some("Add Folder".into()),
        });
        let entity = cx.entity().downgrade();
        window
            .spawn(cx, async move |cx| {
                if let Ok(Ok(Some(paths))) = rx.await
                    && let Some(folder) = paths.into_iter().next()
                {
                    let _ = entity.update(cx, |this, cx| {
                        if !is_folder_tracked(&this.vm.settings.indexed_folders, &folder) {
                            this.vm.settings.indexed_folders.push(folder.clone());
                            this.save_settings();
                        }
                        this.vm.status_banner = format!("Indexing {}...", folder.display());
                        this.send_worker(WorkerCommand::IndexFolder { path: folder });
                        this.send_worker(WorkerCommand::RefreshStatus);
                        cx.notify();
                    });
                }
            })
            .detach();
    }

    fn render_header(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let is_portable = self.mode == OperatingMode::Portable;
        let mode_label = if is_portable {
            "Portable · Folder Scan"
        } else {
            match self.vm.diagnostics.service_status {
                ServiceStatus::Connected => "Full · NTFS Live",
                ServiceStatus::Unavailable(_) => "Full · Folder Scan",
                ServiceStatus::DisabledPortable => "Portable · Folder Scan",
            }
        };
        let (mode_bg, mode_fg) = if is_portable {
            (p.warn_soft, p.warn)
        } else if self.vm.diagnostics.service_status == ServiceStatus::Connected {
            (p.success_soft, p.success)
        } else {
            (p.badge_loc_bg, p.badge_loc_fg)
        };

        let progress_pill = if self.vm.diagnostics.progress.active {
            Some(
                div()
                    .px_2()
                    .py(px(2.0))
                    .rounded_full()
                    .bg(p.accent_soft)
                    .text_xs()
                    .text_color(p.accent_text)
                    .child(format!(
                        "Indexing… {} files",
                        self.vm.diagnostics.progress.files_done
                    )),
            )
        } else {
            None
        };

        div()
            .id("lode-header")
            .h(px(40.0))
            .px_4()
            .flex()
            .items_center()
            .justify_between()
            .on_mouse_down(MouseButton::Left, |_, window, _| {
                window.start_window_move();
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(
                        div()
                            .size(px(22.0))
                            .rounded_md()
                            .bg(p.accent)
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_xs()
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(gpui::white())
                            .child("L"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child("Lode"),
                    )
                    .child(
                        div()
                            .px_2()
                            .py(px(2.0))
                            .rounded_full()
                            .bg(mode_bg)
                            .text_xs()
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(mode_fg)
                            .child(mode_label),
                    )
                    .children(progress_pill),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    // Right-side header controls stop drag propagation so clicks work reliably.
                    .child(self.header_button(
                        "btn-add-folder",
                        "+ Folder",
                        false,
                        p,
                        cx,
                        |this, window, cx| {
                            this.pick_and_index_folder(window, cx);
                        },
                    ))
                    .child(self.header_button(
                        "btn-diag",
                        "Diagnostics",
                        self.vm.diagnostics_open,
                        p,
                        cx,
                        |this, window, cx| {
                            this.dispatch_key_action(KeyAction::ToggleDiagnostics, window, cx);
                        },
                    ))
                    .child(self.header_button(
                        "btn-theme",
                        if p.is_dark { "Light" } else { "Dark" },
                        false,
                        p,
                        cx,
                        |this, window, cx| {
                            this.dispatch_key_action(KeyAction::ToggleTheme, window, cx);
                        },
                    ))
                    .child(div().w(px(1.0)).h(px(16.0)).bg(p.border_strong))
                    .child(
                        div()
                            .id("btn-minimize")
                            .w(px(28.0))
                            .h(px(24.0))
                            .rounded_md()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_sm()
                            .text_color(p.text_secondary)
                            .hover(move |s| {
                                s.bg(p.surface_hover)
                                    .text_color(p.text_primary)
                                    .cursor_pointer()
                            })
                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .on_click(cx.listener(|_this, _, window, _cx| {
                                window.minimize_window();
                            }))
                            .child("−"),
                    )
                    .child(
                        div()
                            .id("btn-close")
                            .w(px(28.0))
                            .h(px(24.0))
                            .rounded_md()
                            .flex()
                            .items_center()
                            .justify_center()
                            .text_sm()
                            .text_color(p.text_secondary)
                            .hover(move |s| {
                                s.bg(p.danger).text_color(gpui::white()).cursor_pointer()
                            })
                            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                                cx.stop_propagation();
                            })
                            .on_click(cx.listener(|this, _, _window, _cx| {
                                if let Some(h) = this.window_hwnd {
                                    hide_window_hwnd(h as _);
                                }
                            }))
                            .child("×"),
                    ),
            )
    }

    fn header_button(
        &self,
        id: &'static str,
        label: &'static str,
        active: bool,
        p: ThemePalette,
        cx: &mut Context<Self>,
        on_press: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        div()
            .id(id)
            .px_2p5()
            .py_1()
            .rounded_md()
            .border_1()
            .border_color(if active {
                p.row_selected_border
            } else {
                p.border
            })
            .bg(if active { p.accent_soft } else { p.surface_bg })
            .hover(move |s| s.bg(p.surface_hover).cursor_pointer())
            .text_xs()
            .font_weight(gpui::FontWeight::MEDIUM)
            .text_color(if active {
                p.accent_text
            } else {
                p.text_secondary
            })
            .on_mouse_down(MouseButton::Left, |_, _, cx| {
                cx.stop_propagation();
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                on_press(this, window, cx);
            }))
            .child(label)
    }

    fn render_search_bar(
        &self,
        window: &Window,
        p: ThemePalette,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let input_focused = self
            .search_input
            .read(cx)
            .focus_handle(cx)
            .is_focused(window);
        let has_query = !self.vm.query.is_empty();
        let total = self.vm.name_total + self.vm.content_total;
        let timing = if has_query || total > 0 {
            format!("{total} hits · {:.1} ms", self.vm.elapsed_ms)
        } else {
            "Ready".to_string()
        };

        div()
            .mx_4()
            .mt_1()
            .h(px(48.0))
            .px_3p5()
            .rounded_xl()
            .border_1()
            .border_color(if input_focused {
                p.accent
            } else {
                p.border_strong
            })
            .bg(p.panel_bg)
            .shadow_md()
            .flex()
            .items_center()
            .gap_3()
            .child(
                div()
                    .text_lg()
                    .text_color(if input_focused {
                        p.accent_text
                    } else {
                        p.text_muted
                    })
                    .child("⌕"),
            )
            .child(self.search_input.clone())
            .children(has_query.then(|| {
                div()
                    .id("btn-clear-query")
                    .px_1p5()
                    .py(px(2.0))
                    .rounded_md()
                    .text_xs()
                    .text_color(p.text_muted)
                    .hover(move |s| {
                        s.bg(p.surface_hover)
                            .text_color(p.text_primary)
                            .cursor_pointer()
                    })
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.search_input
                            .update(cx, |input, cx| input.clear(window, cx));
                        let effects = this.vm.set_query("");
                        this.apply_effects(effects, window, cx);
                        cx.notify();
                    }))
                    .child("Clear")
            }))
            .child(
                div()
                    .px_2()
                    .py(px(3.0))
                    .rounded_md()
                    .bg(p.surface_bg)
                    .border_1()
                    .border_color(p.border)
                    .text_xs()
                    .text_color(p.text_muted)
                    .child(timing),
            )
    }

    fn render_filter_strip(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let fb = &self.vm.filter_bar;
        let source_label = format!("Source: {}", fb.source_filter.label());

        div()
            .mx_4()
            .mt_2p5()
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(self.filter_chip(
                        "chip-regex",
                        "Regex",
                        fb.regex,
                        p,
                        cx,
                        |this, window, cx| {
                            let eff = this.vm.toggle_regex();
                            this.apply_effects(eff, window, cx);
                            cx.notify();
                        },
                    ))
                    .child(self.filter_chip(
                        "chip-case",
                        "Case",
                        fb.case_sensitive,
                        p,
                        cx,
                        |this, window, cx| {
                            let eff = this.vm.toggle_case_sensitive();
                            this.apply_effects(eff, window, cx);
                            cx.notify();
                        },
                    ))
                    .child(self.filter_chip(
                        "chip-word",
                        "Word",
                        fb.whole_word,
                        p,
                        cx,
                        |this, window, cx| {
                            let eff = this.vm.toggle_whole_word();
                            this.apply_effects(eff, window, cx);
                            cx.notify();
                        },
                    ))
                    .child(self.filter_chip(
                        "chip-source",
                        source_label,
                        fb.source_filter != lode_tray::viewmodel::SourceFilter::All,
                        p,
                        cx,
                        |this, window, cx| {
                            let eff = this.vm.cycle_source_filter();
                            this.apply_effects(eff, window, cx);
                            cx.notify();
                        },
                    )),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child("Syntax: ext:pdf  path:src  size:>1mb  source:wsl"),
            )
    }

    fn filter_chip(
        &self,
        id: &'static str,
        label: impl Into<SharedString>,
        active: bool,
        p: ThemePalette,
        cx: &mut Context<Self>,
        on_press: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        div()
            .id(id)
            .px_2p5()
            .py(px(4.0))
            .rounded_full()
            .border_1()
            .border_color(if active {
                p.row_selected_border
            } else {
                p.border
            })
            .bg(if active { p.accent_soft } else { p.surface_bg })
            .hover(move |s| s.bg(p.surface_hover).cursor_pointer())
            .text_xs()
            .font_weight(if active {
                gpui::FontWeight::SEMIBOLD
            } else {
                gpui::FontWeight::MEDIUM
            })
            .text_color(if active {
                p.accent_text
            } else {
                p.text_secondary
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                on_press(this, window, cx);
            }))
            .child(label.into())
    }

    fn source_badge(&self, kind: SourceKind, is_stale: bool, p: ThemePalette) -> impl IntoElement {
        let (bg, fg) = if is_stale {
            (p.warn_soft, p.warn)
        } else {
            match kind {
                SourceKind::Ntfs | SourceKind::Folder => (p.badge_win_bg, p.badge_win_fg),
                SourceKind::Wsl => (p.badge_wsl_bg, p.badge_wsl_fg),
                SourceKind::Network => (p.badge_net_bg, p.badge_net_fg),
            }
        };
        div()
            .flex_none()
            .px_1p5()
            .py(px(1.0))
            .rounded_sm()
            .bg(bg)
            .text_xs()
            .font_weight(gpui::FontWeight::MEDIUM)
            .text_color(fg)
            .child(format_source_badge(kind, is_stale))
    }

    fn render_results_column(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let name_count = self.vm.name_hits.len();
        let content_count = self.vm.content_hits.len();
        let name_active = self.vm.active_pane == ActivePane::NameResults;
        let content_active = self.vm.active_pane == ActivePane::ContentResults;

        let name_section = div()
            .flex_1()
            .min_h(px(120.0))
            .rounded_xl()
            .border_1()
            .border_color(if name_active { p.row_selected_border } else { p.border })
            .bg(p.panel_bg)
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(self.section_header("FILE NAMES", self.vm.name_total, name_active, p))
            .child(if name_count == 0 {
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child(if self.vm.query.is_empty() {
                        "Type to search indexed file and folder names"
                    } else {
                        "No name matches"
                    })
                    .into_any_element()
            } else {
                uniform_list(
                    "lode-name-results",
                    name_count,
                    cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                        let p = this.palette();
                        let selected = this.vm.selected_name;
                        range
                            .filter_map(|ix| {
                                let hit = this.vm.name_hits.get(ix)?;
                                let is_sel = selected == Some(ix);
                                let parent = hit
                                    .path
                                    .parent()
                                    .map(|d| d.to_string_lossy().into_owned())
                                    .unwrap_or_default();
                                let size_label = if hit.is_dir {
                                    "Folder".to_string()
                                } else {
                                    format_size(hit.size)
                                };
                                let path_for_open = hit.path.clone();

                                Some(
                                    div()
                                        .id(("name-row", ix))
                                        .h(px(40.0))
                                        .px_3()
                                        .flex()
                                        .items_center()
                                        .justify_between()
                                        .gap_2()
                                        .border_b_1()
                                        .border_color(p.border)
                                        .bg(if is_sel {
                                            p.row_selected_bg
                                        } else {
                                            p.panel_bg
                                        })
                                        .hover(move |s| {
                                            s.bg(if is_sel {
                                                p.row_selected_bg
                                            } else {
                                                p.surface_hover
                                            })
                                            .cursor_pointer()
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                                this.vm.select_name(Some(ix));
                                                this.vm.active_pane = ActivePane::NameResults;
                                                this.focus_handle.focus(window, cx);
                                                if ev.click_count >= 2 {
                                                    let eff = vec![UiEffect::OpenPath(path_for_open.clone())];
                                                    this.apply_effects(eff, window, cx);
                                                }
                                                cx.notify();
                                            }),
                                        )
                                        .child(
                                            div()
                                                .flex_1()
                                                .min_w_0()
                                                .flex()
                                                .flex_col()
                                                .child(
                                                    div()
                                                        .truncate()
                                                        .text_sm()
                                                        .font_weight(gpui::FontWeight::MEDIUM)
                                                        .text_color(p.text_primary)
                                                        .child(hit.name.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .truncate()
                                                        .text_xs()
                                                        .text_color(p.text_muted)
                                                        .child(parent),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .flex_none()
                                                .flex()
                                                .items_center()
                                                .gap_2()
                                                .child(this.source_badge(hit.source_kind, hit.is_stale, p))
                                                .child(
                                                    div()
                                                        .w(px(62.0))
                                                        .flex()
                                                        .justify_end()
                                                        .text_xs()
                                                        .text_color(p.text_muted)
                                                        .child(size_label),
                                                ),
                                        ),
                                )
                            })
                            .collect()
                    }),
                )
                .track_scroll(&self.name_scroll)
                .flex_1()
                .into_any_element()
            });

        let content_section = div()
            .flex_1()
            .min_h(px(120.0))
            .rounded_xl()
            .border_1()
            .border_color(if content_active {
                p.row_selected_border
            } else {
                p.border
            })
            .bg(p.panel_bg)
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(self.section_header("FILE CONTENTS", self.vm.content_total, content_active, p))
            .child(if content_count == 0 {
                div()
                    .flex_1()
                    .flex()
                    .items_center()
                    .justify_center()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child(if self.vm.query.is_empty() {
                        "Indexed text, code, PDF, DOCX, XLSX, and PPTX matches appear here"
                    } else {
                        "No content matches"
                    })
                    .into_any_element()
            } else {
                uniform_list(
                    "lode-content-results",
                    content_count,
                    cx.processor(move |this, range: std::ops::Range<usize>, _window, cx| {
                        let p = this.palette();
                        let selected = this.vm.selected_content;
                        range
                            .filter_map(|ix| {
                                let hit = this.vm.content_hits.get(ix)?;
                                let is_sel = selected == Some(ix);
                                let first = hit.matches.first();
                                let loc = first
                                    .map(|m| format_location_badge(&m.location))
                                    .unwrap_or_default();
                                let snippet = first
                                    .map(|m| m.snippet.trim().to_string())
                                    .unwrap_or_default();
                                let path_for_open = hit.path.clone();

                                Some(
                                    div()
                                        .id(("content-row", ix))
                                        .h(px(50.0))
                                        .px_3()
                                        .flex()
                                        .flex_col()
                                        .justify_center()
                                        .gap(px(2.0))
                                        .border_b_1()
                                        .border_color(p.border)
                                        .bg(if is_sel {
                                            p.row_selected_bg
                                        } else {
                                            p.panel_bg
                                        })
                                        .hover(move |s| {
                                            s.bg(if is_sel {
                                                p.row_selected_bg
                                            } else {
                                                p.surface_hover
                                            })
                                            .cursor_pointer()
                                        })
                                        .on_mouse_down(
                                            MouseButton::Left,
                                            cx.listener(move |this, ev: &gpui::MouseDownEvent, window, cx| {
                                                this.vm.select_content(Some(ix));
                                                this.vm.active_pane = ActivePane::ContentResults;
                                                this.focus_handle.focus(window, cx);
                                                if ev.click_count >= 2 {
                                                    let eff = vec![UiEffect::OpenPath(path_for_open.clone())];
                                                    this.apply_effects(eff, window, cx);
                                                }
                                                cx.notify();
                                            }),
                                        )
                                        .child(
                                            div()
                                                .flex()
                                                .items_center()
                                                .justify_between()
                                                .gap_2()
                                                .child(
                                                    div()
                                                        .truncate()
                                                        .flex_1()
                                                        .text_sm()
                                                        .font_weight(gpui::FontWeight::MEDIUM)
                                                        .text_color(p.text_primary)
                                                        .child(hit.name.clone()),
                                                )
                                                .child(
                                                    div()
                                                        .flex_none()
                                                        .flex()
                                                        .items_center()
                                                        .gap_1p5()
                                                        .children((!loc.is_empty()).then(|| {
                                                            div()
                                                                .px_1p5()
                                                                .py(px(1.0))
                                                                .rounded_sm()
                                                                .bg(p.badge_loc_bg)
                                                                .text_xs()
                                                                .text_color(p.badge_loc_fg)
                                                                .child(loc)
                                                        }))
                                                        .child(this.source_badge(hit.source_kind, hit.is_stale, p)),
                                                ),
                                        )
                                        .child(
                                            div()
                                                .truncate()
                                                .text_xs()
                                                .text_color(p.text_secondary)
                                                .child(snippet),
                                        ),
                                )
                            })
                            .collect()
                    }),
                )
                .track_scroll(&self.content_scroll)
                .flex_1()
                .into_any_element()
            });

        div()
            .w(gpui::relative(0.54))
            .h_full()
            .flex()
            .flex_col()
            .gap_3()
            .child(name_section)
            .child(content_section)
    }

    fn section_header(
        &self,
        title: &'static str,
        total: usize,
        active: bool,
        p: ThemePalette,
    ) -> impl IntoElement {
        div()
            .h(px(30.0))
            .px_3()
            .flex_none()
            .border_b_1()
            .border_color(p.border)
            .bg(p.surface_bg)
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(div().size(px(6.0)).rounded_full().bg(if active {
                        p.accent
                    } else {
                        p.text_muted
                    }))
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(if active {
                                p.text_primary
                            } else {
                                p.text_secondary
                            })
                            .child(title),
                    ),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child(format!("{total}")),
            )
    }

    fn render_right_pane(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        if self.vm.diagnostics_open {
            self.render_diagnostics_pane(p, cx).into_any_element()
        } else {
            self.render_preview_pane(p, cx).into_any_element()
        }
    }

    fn render_preview_pane(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let preview = self.vm.active_preview();
        let pane_active = self.vm.active_pane == ActivePane::Preview;

        div()
            .flex_1()
            .h_full()
            .rounded_xl()
            .border_1()
            .border_color(if pane_active {
                p.row_selected_border
            } else {
                p.border
            })
            .bg(p.panel_bg)
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(self.section_header(
                "PREVIEW",
                preview.as_ref().map_or(0, |m| m.lines.len()),
                pane_active,
                p,
            ))
            .child(match preview {
                None => div()
                    .flex_1()
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap_2()
                    .px_6()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .text_color(p.text_secondary)
                            .child("Select a result to preview"),
                    )
                    .child(div().text_xs().text_color(p.text_muted).child(
                        "Matching text snippets, PDF pages, Excel cells, and slides appear here.",
                    ))
                    .into_any_element(),
                Some(model) => {
                    let highlight_style = HighlightStyle {
                        background_color: Some(p.match_bg),
                        color: Some(p.match_fg),
                        font_weight: Some(gpui::FontWeight::SEMIBOLD),
                        ..Default::default()
                    };

                    div()
                        .flex_1()
                        .p_4()
                        .flex()
                        .flex_col()
                        .gap_3()
                        .overflow_hidden()
                        .child(
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .child(
                                    div()
                                        .text_base()
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(p.text_primary)
                                        .truncate()
                                        .child(model.title),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(p.text_muted)
                                        .truncate()
                                        .child(model.path),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(p.text_secondary)
                                        .child(model.metadata),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_2()
                                .child(self.action_button(
                                    "act-open",
                                    "Open",
                                    true,
                                    p,
                                    cx,
                                    |this, window, cx| {
                                        this.dispatch_key_action(KeyAction::Enter, window, cx);
                                    },
                                ))
                                .child(self.action_button(
                                    "act-reveal",
                                    "Reveal in Explorer",
                                    false,
                                    p,
                                    cx,
                                    |this, window, cx| {
                                        this.dispatch_key_action(
                                            KeyAction::RevealInExplorer,
                                            window,
                                            cx,
                                        );
                                    },
                                ))
                                .child(self.action_button(
                                    "act-copy",
                                    "Copy Path",
                                    false,
                                    p,
                                    cx,
                                    |this, window, cx| {
                                        this.dispatch_key_action(KeyAction::CopyPath, window, cx);
                                    },
                                )),
                        )
                        .child(
                            div()
                                .id("preview-scroll")
                                .flex_1()
                                .p_3()
                                .rounded_lg()
                                .border_1()
                                .border_color(p.border)
                                .bg(p.surface_bg)
                                .overflow_y_scroll()
                                .flex()
                                .flex_col()
                                .gap_2()
                                .children(model.lines.into_iter().map(|line| {
                                    let highlights: Vec<(std::ops::Range<usize>, HighlightStyle)> =
                                        line.highlights
                                            .into_iter()
                                            .filter(|h| {
                                                h.start < h.end
                                                    && h.end <= line.text.len()
                                                    && line.text.is_char_boundary(h.start)
                                                    && line.text.is_char_boundary(h.end)
                                            })
                                            .map(|h| (h.start..h.end, highlight_style))
                                            .collect();

                                    div()
                                        .flex()
                                        .flex_col()
                                        .gap_1()
                                        .pb_2()
                                        .border_b_1()
                                        .border_color(p.border)
                                        .children(line.badge.map(|b| {
                                            div()
                                                .self_start()
                                                .px_1p5()
                                                .py(px(1.0))
                                                .rounded_sm()
                                                .bg(p.badge_loc_bg)
                                                .text_xs()
                                                .font_weight(gpui::FontWeight::MEDIUM)
                                                .text_color(p.badge_loc_fg)
                                                .child(b)
                                        }))
                                        .child(
                                            div()
                                                .text_xs()
                                                .line_height(px(18.0))
                                                .text_color(p.text_primary)
                                                .child(
                                                    StyledText::new(line.text)
                                                        .with_highlights(highlights),
                                                ),
                                        )
                                })),
                        )
                        .into_any_element()
                }
            })
    }

    fn render_diagnostics_pane(&self, p: ThemePalette, cx: &mut Context<Self>) -> impl IntoElement {
        let diag = &self.vm.diagnostics;
        let mode_label = match diag.mode {
            OperatingMode::Full => "Full Mode",
            OperatingMode::Portable => "Portable Mode",
        };
        let svc_label = match &diag.service_status {
            ServiceStatus::Connected => "Connected".to_string(),
            ServiceStatus::Unavailable(r) => format!("Unavailable ({r})"),
            ServiceStatus::DisabledPortable => "Disabled in portable mode".to_string(),
        };
        let skipped = diag.filtered_skipped();
        let summary_line = diag.engine_status.as_ref().map(|st| {
            format!(
                "{} roots · {} names · {} content docs · {} segments · {} skipped",
                st.roots.len(),
                st.name_records,
                st.content_docs,
                st.content_segments,
                st.skipped_count
            )
        });

        div()
            .flex_1()
            .h_full()
            .rounded_xl()
            .border_1()
            .border_color(p.row_selected_border)
            .bg(p.panel_bg)
            .overflow_hidden()
            .flex()
            .flex_col()
            .child(self.section_header("DIAGNOSTICS & INDEX HEALTH", skipped.len(), true, p))
            .child(
                div()
                    .id("diag-scroll")
                    .flex_1()
                    .p_4()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        self.diag_card(
                            "Mode & NTFS Service",
                            p,
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .text_xs()
                                .child(
                                    div()
                                        .text_color(p.text_primary)
                                        .child(format!("{mode_label} · NTFS service: {svc_label}")),
                                )
                                .children(
                                    summary_line
                                        .map(|s| div().text_color(p.text_secondary).child(s)),
                                )
                                .children(
                                    diag.limitations.iter().map(|lim| {
                                        div().text_color(p.warn).child(format!("• {lim}"))
                                    }),
                                ),
                        ),
                    )
                    .children((!diag.wsl_distros.is_empty()).then(|| {
                        self.diag_card(
                            "WSL2 Distros",
                            p,
                            div().flex().flex_col().gap_1().text_xs().children(
                                diag.wsl_distros.iter().map(|d| {
                                    let state = if d.running { "running" } else { "stopped" };
                                    let stale = if d.stale { " · stale" } else { "" };
                                    div()
                                        .text_color(if d.stale { p.warn } else { p.text_secondary })
                                        .child(format!("{} — {state}{stale}", d.name))
                                }),
                            ),
                        )
                    }))
                    .children((!diag.network_folders.is_empty()).then(|| {
                        self.diag_card(
                            "Network Folders",
                            p,
                            div().flex().flex_col().gap_1().text_xs().children(
                                diag.network_folders.iter().map(|nf| {
                                    let state = if nf.is_offline { "offline" } else { "online" };
                                    let updated = nf
                                        .last_updated_ms
                                        .map_or_else(|| "never".to_string(), format_timestamp_ms);
                                    div()
                                        .text_color(if nf.is_offline {
                                            p.warn
                                        } else {
                                            p.text_secondary
                                        })
                                        .child(format!(
                                            "{} [{state}, updated {updated}]",
                                            nf.path.display()
                                        ))
                                }),
                            ),
                        )
                    }))
                    .child(self.diag_card(
                        "Skipped Entries",
                        p,
                        if skipped.is_empty() {
                            div()
                                .text_xs()
                                .text_color(p.text_muted)
                                .child("No skipped entries.")
                        } else {
                            div()
                                .flex()
                                .flex_col()
                                .gap_1()
                                .text_xs()
                                .children(skipped.iter().take(120).map(|entry| {
                                    let detail = entry.detail.as_deref().unwrap_or("");
                                    div()
                                        .flex()
                                        .flex_col()
                                        .child(div().text_color(p.text_primary).truncate().child(
                                            format!(
                                                "[{:?}] {}",
                                                entry.reason,
                                                entry.path.display()
                                            ),
                                        ))
                                        .children((!detail.is_empty()).then(|| {
                                            div().text_color(p.text_muted).child(detail.to_string())
                                        }))
                                }))
                                .children((skipped.len() > 120).then(|| {
                                    div().text_color(p.text_muted).child(format!(
                                        "... and {} more skipped entries",
                                        skipped.len() - 120
                                    ))
                                }))
                        },
                    )),
            )
            .child(
                div()
                    .px_4()
                    .py_3()
                    .border_t_1()
                    .border_color(p.border)
                    .bg(p.surface_bg)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(if self.vm.pending_delete_confirm {
                        div()
                            .flex_1()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(p.danger)
                                    .child("Delete all saved indexes? This cannot be undone."),
                            )
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2()
                                    .child(self.action_button(
                                        "del-cancel",
                                        "Cancel",
                                        false,
                                        p,
                                        cx,
                                        |this, window, cx| {
                                            this.dispatch_key_action(
                                                KeyAction::CancelDeleteAllIndexes,
                                                window,
                                                cx,
                                            );
                                        },
                                    ))
                                    .child(
                                        div()
                                            .id("del-confirm")
                                            .px_2p5()
                                            .py_1()
                                            .rounded_md()
                                            .bg(p.danger)
                                            .hover(|s| s.opacity(0.9).cursor_pointer())
                                            .text_xs()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(gpui::white())
                                            .on_click(cx.listener(|this, _, window, cx| {
                                                this.dispatch_key_action(
                                                    KeyAction::ConfirmDeleteAllIndexes,
                                                    window,
                                                    cx,
                                                );
                                            }))
                                            .child("Confirm Delete"),
                                    ),
                            )
                            .into_any_element()
                    } else {
                        div()
                            .flex_1()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(p.text_muted)
                                    .child("Indexes stay strictly local on this PC."),
                            )
                            .child(
                                div()
                                    .id("btn-delete-all")
                                    .px_2p5()
                                    .py_1()
                                    .rounded_md()
                                    .border_1()
                                    .border_color(p.danger)
                                    .bg(p.danger_soft)
                                    .hover(|s| s.opacity(0.9).cursor_pointer())
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::MEDIUM)
                                    .text_color(p.danger)
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.dispatch_key_action(
                                            KeyAction::RequestDeleteAllIndexes,
                                            window,
                                            cx,
                                        );
                                    }))
                                    .child("Delete All Indexes"),
                            )
                            .into_any_element()
                    }),
            )
    }

    fn diag_card(
        &self,
        title: &'static str,
        p: ThemePalette,
        body: impl IntoElement,
    ) -> impl IntoElement {
        div()
            .p_3()
            .rounded_lg()
            .border_1()
            .border_color(p.border)
            .bg(p.surface_bg)
            .flex()
            .flex_col()
            .gap_1p5()
            .child(
                div()
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(p.text_primary)
                    .child(title),
            )
            .child(body)
    }

    fn action_button(
        &self,
        id: &'static str,
        label: &'static str,
        primary: bool,
        p: ThemePalette,
        cx: &mut Context<Self>,
        on_press: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) -> impl IntoElement {
        div()
            .id(id)
            .px_2p5()
            .py_1()
            .rounded_md()
            .border_1()
            .border_color(if primary { p.accent } else { p.border_strong })
            .bg(if primary {
                p.accent
            } else {
                p.surface_elevated
            })
            .hover(|s| s.opacity(0.9).cursor_pointer())
            .text_xs()
            .font_weight(gpui::FontWeight::MEDIUM)
            .text_color(if primary {
                gpui::white()
            } else {
                p.text_primary
            })
            .on_click(cx.listener(move |this, _, window, cx| {
                on_press(this, window, cx);
            }))
            .child(label)
    }

    fn render_footer(&self, p: ThemePalette) -> impl IntoElement {
        let status_color = if self.vm.last_error.is_some() {
            p.danger
        } else {
            p.text_muted
        };
        let status_text = self
            .vm
            .last_error
            .clone()
            .unwrap_or_else(|| self.vm.status_bar_text());

        div()
            .h(px(30.0))
            .px_4()
            .flex_none()
            .border_t_1()
            .border_color(p.border)
            .bg(p.surface_bg)
            .flex()
            .items_center()
            .justify_between()
            .gap_4()
            .child(
                div()
                    .flex_none()
                    .text_xs()
                    .text_color(p.text_muted)
                    .child("↑↓ Navigate  ·  Enter Open  ·  Ctrl+Shift+E Reveal  ·  Ctrl+C Copy  ·  F1 Diagnostics  ·  Esc Clear/Hide"),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_xs()
                    .text_color(status_color)
                    .child(status_text),
            )
    }
}

impl Render for LodeAppView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.search_focused_on_open && window.is_visible() {
            self.search_focused_on_open = true;
            let focus = self.search_input.read(cx).focus_handle(cx);
            focus.focus(window, cx);
        }

        let p = self.palette();

        div()
            .size_full()
            .bg(p.window_bg)
            .text_color(p.text_primary)
            .font_family("Segoe UI")
            .track_focus(&self.focus_handle)
            .capture_key_down(cx.listener(Self::handle_key_down))
            .flex()
            .flex_col()
            .overflow_hidden()
            .child(self.render_header(p, cx))
            .child(self.render_search_bar(window, p, cx))
            .child(self.render_filter_strip(p, cx))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .px_4()
                    .py_3()
                    .flex()
                    .gap_3()
                    .child(self.render_results_column(p, cx))
                    .child(self.render_right_pane(p, cx)),
            )
            .child(self.render_footer(p))
    }
}

fn normalize_folder_key(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        raw.chars()
            .next()
            .map_or_else(String::new, |c| c.to_string())
    } else {
        trimmed.to_string()
    }
}

fn is_folder_tracked(tracked: &[PathBuf], candidate: &Path) -> bool {
    let cand_norm = normalize_folder_key(candidate);
    tracked
        .iter()
        .any(|p| p == candidate || normalize_folder_key(p).eq_ignore_ascii_case(&cand_norm))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_folder_tracked_ignores_case_and_trailing_separators() {
        let tracked = vec![PathBuf::from(r"C:\Projects\Lode\")];
        assert!(is_folder_tracked(&tracked, Path::new(r"c:\projects\lode")));
        assert!(is_folder_tracked(&tracked, Path::new(r"C:\Projects\Lode/")));
        assert!(is_folder_tracked(
            &tracked,
            Path::new(r"C:\Projects\Lode\\")
        ));
        assert!(!is_folder_tracked(
            &tracked,
            Path::new(r"C:\Projects\Other")
        ));
    }

    #[test]
    fn is_folder_tracked_preserves_bare_root_separators() {
        let tracked = vec![PathBuf::from("/")];
        assert!(is_folder_tracked(&tracked, Path::new("/")));
        assert!(is_folder_tracked(&tracked, Path::new("///")));
    }
}
