mod bench;

use bench::{
    BENCH_QUERIES, BenchReport, Config, FilterBackend, Mode, ROW_COUNT, Row, compute_stats,
    generate_rows, parse_args, round3, sample_memory_mib,
};
use iced::widget::{button, column, container, row, scrollable, text, text_input};
use iced::{Element, Length, Subscription, Task, Theme, window};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const TOOLKIT: &str = "iced";
const ROW_HEIGHT_PX: f32 = 22.0;
const VISIBLE_ROWS: usize = 30;

static START_TIME: OnceLock<Instant> = OnceLock::new();
static APP_CONFIG: OnceLock<Config> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenchPhase {
    AwaitFirstFrame,
    HideAndShow,
    AwaitKeystrokeFrame,
    ToggleTheme,
    IdleWait,
    Done,
}

#[derive(Debug, Clone)]
enum Message {
    QueryChanged(String),
    ToggleTheme,
    Scrolled(scrollable::Viewport),
    WindowId(Option<window::Id>),
    Frame,
    IdleDone,
}

struct ShootoutApp {
    cfg: Config,
    start: Instant,
    rows: Vec<Row>,
    filtered: Vec<usize>,
    backend: FilterBackend,
    query: String,
    dark_mode: bool,
    scroll_row_offset: usize,
    window_id: Option<window::Id>,

    // auto-bench state
    phase: BenchPhase,
    cold_start_ms: f64,
    trial_idx: usize,
    pending_show_start: Option<Instant>,
    pending_key_start: Option<Instant>,
    hotkey_samples: Vec<f64>,
    keystroke_samples: Vec<f64>,
    theme_toggle_tested: bool,
    report_printed: bool,
}

impl ShootoutApp {
    fn boot() -> (Self, Task<Message>) {
        let start = *START_TIME.get_or_init(Instant::now);
        let cfg = APP_CONFIG.get().cloned().unwrap_or_default();
        let rows = generate_rows(ROW_COUNT);
        let backend_rows = match cfg.mode {
            Mode::SingleProcess => Vec::new(),
            Mode::SeparateGui => rows.clone(),
        };
        let backend = FilterBackend::new(cfg.mode, backend_rows);
        let filtered = (0..rows.len()).collect();
        let phase = if cfg.auto_bench {
            BenchPhase::AwaitFirstFrame
        } else {
            BenchPhase::Done
        };

        let app = Self {
            cfg,
            start,
            rows,
            filtered,
            backend,
            query: String::new(),
            dark_mode: true,
            scroll_row_offset: 0,
            window_id: None,
            phase,
            cold_start_ms: 0.0,
            trial_idx: 0,
            pending_show_start: None,
            pending_key_start: None,
            hotkey_samples: Vec::new(),
            keystroke_samples: Vec::new(),
            theme_toggle_tested: false,
            report_printed: false,
        };
        (app, window::oldest().map(Message::WindowId))
    }

    fn apply_filter(&mut self) {
        self.filtered = self.backend.filter(&self.rows, &self.query);
        self.scroll_row_offset = 0;
    }

    fn emit_report(&mut self) {
        if self.report_printed {
            return;
        }
        self.report_printed = true;
        let mem = sample_memory_mib();
        let report = BenchReport {
            toolkit: TOOLKIT,
            mode: self.cfg.mode.as_str(),
            platform: std::env::consts::OS,
            supported: true,
            reason: None,
            rows_total: ROW_COUNT,
            cold_start_ms: self.cold_start_ms,
            hotkey_trials: self.cfg.hotkey_trials,
            hotkey_to_usable_ms: compute_stats(&self.hotkey_samples),
            keystroke_to_paint_ms: compute_stats(&self.keystroke_samples),
            idle_sec: self.cfg.idle_sec,
            idle_private_ws_mib: mem.private_ws_mib,
            idle_working_set_mib: mem.working_set_mib,
            theme_toggle_tested: self.theme_toggle_tested,
            error: None,
        };
        if let Err(err) = report.print_json() {
            eprintln!("gui-iced error: {err}");
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::QueryChanged(q) => {
                self.query = q;
                self.apply_filter();
                Task::none()
            }
            Message::ToggleTheme => {
                self.dark_mode = !self.dark_mode;
                Task::none()
            }
            Message::Scrolled(vp) => {
                let y = vp.absolute_offset().y.max(0.0);
                let max_off = self.filtered.len().saturating_sub(VISIBLE_ROWS);
                self.scroll_row_offset = ((y / ROW_HEIGHT_PX).floor() as usize).min(max_off);
                Task::none()
            }
            Message::WindowId(id) => {
                self.window_id = id;
                Task::none()
            }
            Message::Frame => {
                if !self.cfg.auto_bench {
                    return Task::none();
                }
                self.step_bench()
            }
            Message::IdleDone => {
                self.emit_report();
                self.phase = BenchPhase::Done;
                iced::exit()
            }
        }
    }

    fn step_bench(&mut self) -> Task<Message> {
        match self.phase {
            BenchPhase::AwaitFirstFrame => {
                self.cold_start_ms = round3(self.start.elapsed().as_secs_f64() * 1000.0);
                self.phase = BenchPhase::HideAndShow;
                if let Some(id) = self.window_id {
                    let hide = window::set_mode(id, window::Mode::Hidden);
                    self.pending_show_start = Some(Instant::now());
                    let show = window::set_mode(id, window::Mode::Windowed);
                    return Task::batch([hide, show]);
                }
                self.pending_show_start = Some(Instant::now());
                Task::none()
            }
            BenchPhase::HideAndShow => {
                if let Some(t0) = self.pending_show_start.take() {
                    self.hotkey_samples
                        .push(t0.elapsed().as_secs_f64() * 1000.0);
                }
                let q = BENCH_QUERIES[self.trial_idx % BENCH_QUERIES.len()];
                self.query.clear();
                self.query.push_str(q);
                self.pending_key_start = Some(Instant::now());
                self.apply_filter();
                self.phase = BenchPhase::AwaitKeystrokeFrame;
                Task::none()
            }
            BenchPhase::AwaitKeystrokeFrame => {
                if let Some(t0) = self.pending_key_start.take() {
                    self.keystroke_samples
                        .push(t0.elapsed().as_secs_f64() * 1000.0);
                }
                self.trial_idx += 1;
                if self.trial_idx >= self.cfg.hotkey_trials {
                    self.dark_mode = !self.dark_mode;
                    self.phase = BenchPhase::ToggleTheme;
                    return Task::none();
                }
                self.phase = BenchPhase::HideAndShow;
                if let Some(id) = self.window_id {
                    let hide = window::set_mode(id, window::Mode::Hidden);
                    self.pending_show_start = Some(Instant::now());
                    let show = window::set_mode(id, window::Mode::Windowed);
                    return Task::batch([hide, show]);
                }
                self.pending_show_start = Some(Instant::now());
                Task::none()
            }
            BenchPhase::ToggleTheme => {
                self.theme_toggle_tested = true;
                self.phase = BenchPhase::IdleWait;
                let idle_sec = self.cfg.idle_sec;
                let hide_task = match self.window_id {
                    Some(id) => window::set_mode(id, window::Mode::Hidden),
                    None => Task::none(),
                };
                let (tx, rx) = iced::futures::channel::oneshot::channel();
                std::thread::spawn(move || {
                    std::thread::sleep(Duration::from_secs(idle_sec));
                    let _ = tx.send(());
                });
                let wait_task = Task::perform(
                    async move {
                        let _ = rx.await;
                    },
                    |()| Message::IdleDone,
                );
                Task::batch([hide_task, wait_task])
            }
            BenchPhase::IdleWait | BenchPhase::Done => Task::none(),
        }
    }

    fn view(&self) -> Element<'_, Message> {
        let theme_label = if self.dark_mode {
            "Light theme"
        } else {
            "Dark theme"
        };

        let header = row![
            text_input("Search 10,000 synthetic files...", &self.query)
                .on_input(Message::QueryChanged)
                .width(Length::Fill),
            button(theme_label).on_press(Message::ToggleTheme),
        ]
        .spacing(8);

        let status = text(format!(
            "Matches: {} / {}  |  mode: {}",
            self.filtered.len(),
            self.rows.len(),
            self.cfg.mode.as_str()
        ))
        .size(13);

        // Windowed slice: only build widgets for the visible range plus small buffer.
        let total = self.filtered.len();
        let start = self.scroll_row_offset.min(total);
        let end = (start + VISIBLE_ROWS + 8).min(total);
        let top_spacer = start as f32 * ROW_HEIGHT_PX;
        let bottom_spacer = (total.saturating_sub(end)) as f32 * ROW_HEIGHT_PX;

        let mut list_col = column![container(text("")).height(Length::Fixed(top_spacer))];
        for &row_idx in &self.filtered[start..end] {
            let item = &self.rows[row_idx];
            let line = row![
                text(&item.name).width(Length::Fixed(180.0)),
                text(item.ext).width(Length::Fixed(60.0)),
                text(format!("{} B", item.size_bytes)).width(Length::Fixed(110.0)),
                text(&item.path).width(Length::Fill),
            ]
            .spacing(8)
            .height(Length::Fixed(ROW_HEIGHT_PX));
            list_col = list_col.push(line);
        }
        list_col = list_col.push(container(text("")).height(Length::Fixed(bottom_spacer)));

        let list = scrollable(list_col)
            .height(Length::Fill)
            .on_scroll(Message::Scrolled);

        container(column![header, status, list].spacing(8).padding(10))
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
    }

    fn subscription(&self) -> Subscription<Message> {
        if self.cfg.auto_bench && !matches!(self.phase, BenchPhase::IdleWait | BenchPhase::Done) {
            window::frames().map(|_| Message::Frame)
        } else {
            Subscription::none()
        }
    }

    fn theme(&self) -> Theme {
        if self.dark_mode {
            Theme::Dark
        } else {
            Theme::Light
        }
    }
}

fn main() {
    let start = Instant::now();
    let cfg = match parse_args(std::env::args()) {
        Ok(cfg) => cfg,
        Err(msg) => {
            eprintln!("{msg}");
            std::process::exit(2);
        }
    };

    let auto_bench = cfg.auto_bench;
    let cfg_for_err = cfg.clone();
    let _ = START_TIME.set(start);
    let _ = APP_CONFIG.set(cfg);

    let res = iced::application(ShootoutApp::boot, ShootoutApp::update, ShootoutApp::view)
        .title("Lode Probe — iced Virtual List")
        .theme(ShootoutApp::theme)
        .subscription(ShootoutApp::subscription)
        .window_size((960.0, 640.0))
        .run();

    if let Err(err) = res {
        if auto_bench {
            let mut report = BenchReport::unsupported(
                TOOLKIT,
                &cfg_for_err,
                "failed to initialize iced native window",
            );
            report.error = Some(err.to_string());
            let _ = report.print_json();
        } else {
            eprintln!("gui-iced error: {err}");
            std::process::exit(1);
        }
    }
}
