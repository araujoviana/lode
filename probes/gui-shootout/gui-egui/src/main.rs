mod bench;

use bench::{
    BENCH_QUERIES, BenchReport, Config, FilterBackend, Mode, ROW_COUNT, Row, compute_stats,
    generate_rows, parse_args, round3, sample_memory_mib,
};
use eframe::egui;
use std::time::{Duration, Instant};

const TOOLKIT: &str = "egui";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BenchPhase {
    AwaitFirstFrame,
    HideForTrial,
    WaitShown,
    AwaitKeystrokePaint,
    ToggleTheme,
    IdleWait,
    Done,
}

struct ShootoutApp {
    cfg: Config,
    start: Instant,
    rows: Vec<Row>,
    filtered: Vec<usize>,
    backend: FilterBackend,
    query: String,
    dark_mode: bool,

    // auto-bench state
    phase: BenchPhase,
    cold_start_ms: f64,
    trial_idx: usize,
    pending_show_start: Option<Instant>,
    pending_key_start: Option<Instant>,
    idle_deadline: Option<Instant>,
    hotkey_samples: Vec<f64>,
    keystroke_samples: Vec<f64>,
    theme_toggle_tested: bool,
    report_printed: bool,
}

impl ShootoutApp {
    fn new(cfg: Config, start: Instant) -> Self {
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
        Self {
            cfg,
            start,
            rows,
            filtered,
            backend,
            query: String::new(),
            dark_mode: true,
            phase,
            cold_start_ms: 0.0,
            trial_idx: 0,
            pending_show_start: None,
            pending_key_start: None,
            idle_deadline: None,
            hotkey_samples: Vec::new(),
            keystroke_samples: Vec::new(),
            theme_toggle_tested: false,
            report_printed: false,
        }
    }

    fn apply_filter(&mut self) {
        self.filtered = self.backend.filter(&self.rows, &self.query);
    }

    fn apply_theme(&self, ctx: &egui::Context) {
        let visuals = if self.dark_mode {
            egui::Visuals::dark()
        } else {
            egui::Visuals::light()
        };
        ctx.set_visuals(visuals);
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
            eprintln!("gui-egui error: {err}");
        }
    }
}

impl eframe::App for ShootoutApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if !self.cfg.auto_bench {
            return;
        }

        match self.phase {
            BenchPhase::HideForTrial => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                self.pending_show_start = Some(Instant::now());
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                self.phase = BenchPhase::WaitShown;
                ctx.request_repaint();
            }
            BenchPhase::IdleWait => {
                let deadline = match self.idle_deadline {
                    Some(d) => d,
                    None => {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                        let d = Instant::now() + Duration::from_secs(self.cfg.idle_sec);
                        self.idle_deadline = Some(d);
                        d
                    }
                };
                let now = Instant::now();
                if now >= deadline {
                    self.emit_report();
                    self.phase = BenchPhase::Done;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                } else {
                    let wait = deadline.saturating_duration_since(now);
                    ctx.request_repaint_after(wait.min(Duration::from_millis(250)));
                }
            }
            BenchPhase::Done => {}
            _ => {}
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.apply_theme(&ctx);

        egui::CentralPanel::default_margins().show(ui, |ui| {
            ui.horizontal(|ui| {
                let edit = egui::TextEdit::singleline(&mut self.query)
                    .hint_text("Search 10,000 synthetic files...")
                    .desired_width((ui.available_width() - 120.0).max(120.0));
                if ui.add(edit).changed() {
                    self.apply_filter();
                }

                let btn_label = if self.dark_mode {
                    "Light theme"
                } else {
                    "Dark theme"
                };
                if ui.button(btn_label).clicked() {
                    self.dark_mode = !self.dark_mode;
                    self.apply_theme(&ctx);
                }
            });

            ui.separator();
            ui.label(format!(
                "Matches: {} / {}  |  mode: {}",
                self.filtered.len(),
                self.rows.len(),
                self.cfg.mode.as_str()
            ));
            ui.separator();

            let row_height = 20.0;
            let total = self.filtered.len();
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show_rows(ui, row_height, total, |ui, range| {
                    for i in range {
                        let row = &self.rows[self.filtered[i]];
                        ui.horizontal(|ui| {
                            ui.monospace(&row.name);
                            ui.label(row.ext);
                            ui.label(format!("{} B", row.size_bytes));
                            ui.label(&row.path);
                        });
                    }
                });
        });

        if !self.cfg.auto_bench {
            return;
        }

        match self.phase {
            BenchPhase::AwaitFirstFrame => {
                self.cold_start_ms = round3(self.start.elapsed().as_secs_f64() * 1000.0);
                self.phase = BenchPhase::HideForTrial;
                ctx.request_repaint();
            }
            BenchPhase::WaitShown => {
                if let Some(t0) = self.pending_show_start.take() {
                    self.hotkey_samples
                        .push(t0.elapsed().as_secs_f64() * 1000.0);
                }
                let q = BENCH_QUERIES[self.trial_idx % BENCH_QUERIES.len()];
                self.query.clear();
                self.query.push_str(q);
                self.pending_key_start = Some(Instant::now());
                self.apply_filter();
                self.phase = BenchPhase::AwaitKeystrokePaint;
                ctx.request_repaint();
            }
            BenchPhase::AwaitKeystrokePaint => {
                if let Some(t0) = self.pending_key_start.take() {
                    self.keystroke_samples
                        .push(t0.elapsed().as_secs_f64() * 1000.0);
                }
                self.trial_idx += 1;
                if self.trial_idx >= self.cfg.hotkey_trials {
                    self.dark_mode = !self.dark_mode;
                    self.apply_theme(&ctx);
                    self.phase = BenchPhase::ToggleTheme;
                } else {
                    self.phase = BenchPhase::HideForTrial;
                }
                ctx.request_repaint();
            }
            BenchPhase::ToggleTheme => {
                self.theme_toggle_tested = true;
                self.phase = BenchPhase::IdleWait;
                ctx.request_repaint();
            }
            _ => {}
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
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 640.0])
            .with_title("Lode Probe — egui Virtual List"),
        ..Default::default()
    };

    let cfg_for_err = cfg.clone();
    let res = eframe::run_native(
        "Lode Probe — egui",
        options,
        Box::new(move |_cc| Ok(Box::new(ShootoutApp::new(cfg, start)))),
    );

    if let Err(err) = res {
        if auto_bench {
            let mut report = BenchReport::unsupported(
                TOOLKIT,
                &cfg_for_err,
                "failed to initialize egui native window",
            );
            report.error = Some(err.to_string());
            let _ = report.print_json();
        } else {
            eprintln!("gui-egui error: {err}");
            std::process::exit(1);
        }
    }
}
