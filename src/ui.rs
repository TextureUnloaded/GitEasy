use crate::analyzer::{analyze_project, ProjectAnalysis};
use crate::downloader::{
    default_workspace_dir, download_from_url, prepare_local_target, show_in_folder,
    start_downloads_watcher,
};
use crate::history::{HistoryEntry, HistoryManager};
use crate::installer::{run_install_steps, InstallEvent};
use crate::license::{check_and_update_key_status, load_saved_license, KeyStatus};
use crate::os_check::{detect_current_os, OsInfo};
use crate::quarantine::{QuarantineEntry, QuarantineManager};
use crate::sandbox::{
    has_windows_sandbox, run_sandbox_verification, strategy_to_install_steps, InstallStrategy,
    SandboxEvent,
};
use crate::scanner::{scan_directory, RiskLevel, ScanReport, Severity};
use crate::wallpaper::WallpaperEngine;
use eframe::egui::{self, Color32, RichText, Rounding, Stroke, Vec2};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;

#[derive(PartialEq, Eq, Clone)]
enum AppScreen {
    UnsupportedOs(String),
    EnterKey,
    KeyRevoked(String),
    Idle,
    Skimming(String),
    PromptSafe,
    PromptMalicious,
    TestingSandbox,
    InstallingReal,
    Done(String),
    Failed(String),
}

struct SkimResult {
    target: PathBuf,
    report: ScanReport,
    analysis: ProjectAnalysis,
}

fn hero_glass_card() -> egui::Frame {
    egui::Frame::none()
        .fill(Color32::from_rgba_unmultiplied(12, 18, 34, 218))
        .stroke(Stroke::new(
            1.0_f32,
            Color32::from_rgba_unmultiplied(99, 102, 241, 80),
        ))
        .rounding(Rounding::same(16.0))
        .inner_margin(egui::Margin::same(26.0))
}

fn danger_glass_card() -> egui::Frame {
    egui::Frame::none()
        .fill(Color32::from_rgba_unmultiplied(30, 12, 18, 228))
        .stroke(Stroke::new(
            1.5_f32,
            Color32::from_rgba_unmultiplied(239, 68, 68, 180),
        ))
        .rounding(Rounding::same(16.0))
        .inner_margin(egui::Margin::same(26.0))
}

fn success_glass_card() -> egui::Frame {
    egui::Frame::none()
        .fill(Color32::from_rgba_unmultiplied(8, 32, 26, 224))
        .stroke(Stroke::new(
            1.5_f32,
            Color32::from_rgba_unmultiplied(16, 185, 129, 165),
        ))
        .rounding(Rounding::same(16.0))
        .inner_margin(egui::Margin::same(26.0))
}

pub struct GitEasyApp {
    screen: AppScreen,
    url_input: String,
    key_input: String,
    status_line: String,

    key_check_rx: Option<mpsc::Receiver<(String, KeyStatus)>>,

    current_target: Option<PathBuf>,
    current_source_url: Option<String>,
    current_report: Option<ScanReport>,
    current_analysis: Option<ProjectAnalysis>,
    verified_strategy: Option<InstallStrategy>,

    current_os: OsInfo,
    os_change_prompt: Option<(String, String)>,

    quarantine_mgr: QuarantineManager,
    quarantine_entries: Vec<QuarantineEntry>,
    history_mgr: HistoryManager,
    history_entries: Vec<HistoryEntry>,

    logo_texture: Option<egui::TextureHandle>,
    wallpaper: WallpaperEngine,

    show_wallpaper_panel: bool,
    show_settings_panel: bool,
    show_history_panel: bool,
    show_quarantine_panel: bool,
    show_findings_details: bool,
    show_readme_preview: bool,
    show_live_log: bool,

    watch_enabled: Arc<AtomicBool>,
    downloads_rx: mpsc::Receiver<PathBuf>,

    skim_rx: Option<mpsc::Receiver<Result<SkimResult, String>>>,
    sandbox_rx: Option<mpsc::Receiver<SandboxEvent>>,
    install_rx: Option<mpsc::Receiver<InstallEvent>>,
    cancel_flag: Arc<AtomicBool>,

    live_log: String,
    notice_popup: Option<String>,
}

impl GitEasyApp {
    pub fn new(cc: &eframe::CreationContext<'_>, initial_target: Option<PathBuf>) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.extreme_bg_color = Color32::from_rgba_unmultiplied(15, 23, 42, 238);
        visuals.override_text_color = Some(Color32::from_rgb(241, 245, 249));
        visuals.window_fill = Color32::from_rgba_unmultiplied(12, 18, 34, 246);
        visuals.window_stroke =
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(99, 102, 241, 120));
        visuals.window_rounding = Rounding::same(14.0);
        visuals.widgets.inactive.bg_fill = Color32::from_rgba_unmultiplied(24, 34, 56, 225);
        visuals.widgets.inactive.bg_stroke =
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(99, 102, 241, 85));
        visuals.widgets.inactive.rounding = Rounding::same(8.0);
        visuals.widgets.hovered.bg_fill = Color32::from_rgba_unmultiplied(40, 54, 84, 240);
        visuals.widgets.hovered.bg_stroke =
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(129, 140, 248, 160));
        visuals.widgets.hovered.rounding = Rounding::same(8.0);
        visuals.widgets.active.bg_fill = Color32::from_rgb(59, 130, 246);
        visuals.widgets.active.rounding = Rounding::same(8.0);
        cc.egui_ctx.set_visuals(visuals);

        let watch_enabled = Arc::new(AtomicBool::new(true));
        let downloads_rx = start_downloads_watcher(Arc::clone(&watch_enabled));
        let quarantine_mgr = QuarantineManager::new();
        let quarantine_entries = quarantine_mgr.list_entries();
        let history_mgr = HistoryManager::new();
        let history_entries = history_mgr.list();
        let mut wallpaper = WallpaperEngine::new();

        // Check OS on every startup: enforce Windows 11 Home / 10 Pro / 11 Pro and detect OS changes
        let current_os = detect_current_os();
        let mut os_change_prompt = None;
        if let Some(prev_os) = wallpaper.config.last_os.clone() {
            if prev_os != current_os.display_name {
                os_change_prompt = Some((prev_os, current_os.display_name.clone()));
            }
        } else {
            wallpaper.config.last_os = Some(current_os.display_name.clone());
            crate::wallpaper::save_config(&wallpaper.config);
        }

        let mut key_check_rx = None;
        let initial_screen = if !current_os.supported {
            AppScreen::UnsupportedOs(format!(
                "Detected {}. GitEasy only runs on Windows 11 Home, Windows 10 Pro, or Windows 11 Pro.",
                current_os.display_name
            ))
        } else if let Some(saved) = load_saved_license() {
            if saved.status == KeyStatus::Disabled {
                AppScreen::KeyRevoked(saved.key)
            } else {
                // Re-verify saved key in the background on every launch
                let (tx, rx) = mpsc::channel();
                let key_clone = saved.key.clone();
                thread::spawn(move || {
                    let st = check_and_update_key_status(&key_clone);
                    let _ = tx.send((key_clone, st));
                });
                key_check_rx = Some(rx);
                AppScreen::Idle
            }
        } else {
            AppScreen::EnterKey
        };
        let logo_texture = image::load_from_memory(include_bytes!("../assets/icon.png"))
            .ok()
            .map(|img| {
                let rgba = img.to_rgba8();
                let size = [rgba.width() as usize, rgba.height() as usize];
                let color_img = egui::ColorImage::from_rgba_unmultiplied(size, &rgba.into_raw());
                cc.egui_ctx
                    .load_texture("giteasy_logo", color_img, egui::TextureOptions::LINEAR)
            });

        let mut app = Self {
            screen: initial_screen,
            url_input: String::new(),
            key_input: String::new(),
            status_line: "Watching your Downloads folder automatically...".into(),
            key_check_rx,
            current_target: None,
            current_source_url: None,
            current_report: None,
            current_analysis: None,
            verified_strategy: None,
            current_os,
            os_change_prompt,
            quarantine_mgr,
            quarantine_entries,
            history_mgr,
            history_entries,
            logo_texture,
            wallpaper,
            show_wallpaper_panel: false,
            show_settings_panel: false,
            show_history_panel: false,
            show_quarantine_panel: false,
            show_findings_details: false,
            show_readme_preview: false,
            show_live_log: false,
            watch_enabled,
            downloads_rx,
            skim_rx: None,
            sandbox_rx: None,
            install_rx: None,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            live_log: String::new(),
            notice_popup: None,
        };

        if let Some(path) = initial_target {
            if app.screen == AppScreen::Idle {
                app.start_local_skim(path);
            }
        }

        app
    }

    fn show_in_folder_label() -> &'static str {
        if cfg!(target_os = "macos") {
            "Show in Finder"
        } else {
            "Show in Folder"
        }
    }

    fn reset_to_idle(&mut self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        self.screen = AppScreen::Idle;
        self.current_target = None;
        self.current_source_url = None;
        self.current_report = None;
        self.current_analysis = None;
        self.verified_strategy = None;
        self.show_findings_details = false;
        self.show_readme_preview = false;
        self.show_live_log = false;
        self.live_log.clear();
        self.status_line = "Watching your Downloads folder automatically...".into();
    }

    fn start_url_skim(&mut self) {
        let url = self.url_input.trim().to_string();
        if url.is_empty() {
            return;
        }
        self.current_source_url = Some(url.clone());
        self.screen = AppScreen::Skimming(format!(
            "McAfee-style pre-scanning {} for clear malware signs & reading README.md...",
            url
        ));
        self.show_findings_details = false;
        let (tx, rx) = mpsc::channel();
        self.skim_rx = Some(rx);

        thread::spawn(move || {
            let res = download_from_url(&url).map(|dir| {
                let report = scan_directory(&dir);
                let analysis = analyze_project(&dir);
                SkimResult {
                    target: dir,
                    report,
                    analysis,
                }
            });
            let _ = tx.send(res);
        });
    }

    fn start_local_skim(&mut self, path: PathBuf) {
        if QuarantineManager::is_protected_system_dir(&path) {
            self.notice_popup = Some(format!(
                "Please select a specific downloaded project folder or file — not your entire '{}' folder.",
                path.file_name().unwrap_or_default().to_string_lossy()
            ));
            return;
        }
        self.current_source_url = None;
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        self.screen = AppScreen::Skimming(format!(
            "McAfee-style pre-scanning {} for clear malware signs & reading README.md...",
            name
        ));
        self.show_findings_details = false;
        let (tx, rx) = mpsc::channel();
        self.skim_rx = Some(rx);

        thread::spawn(move || {
            let res = prepare_local_target(&path).map(|dir| {
                let report = scan_directory(&dir);
                let analysis = analyze_project(&dir);
                SkimResult {
                    target: dir,
                    report,
                    analysis,
                }
            });
            let _ = tx.send(res);
        });
    }

    fn begin_sandbox_test(&mut self) {
        let Some(target) = self.current_target.clone() else {
            return;
        };
        let Some(analysis) = self.current_analysis.clone() else {
            return;
        };
        self.cancel_flag.store(false, Ordering::Relaxed);
        self.live_log.clear();
        self.status_line = if has_windows_sandbox() {
            "Opening Windows 11 Sandbox to test safely...".into()
        } else {
            "Testing in GitEasy Isolated Sandbox until a working method succeeds...".into()
        };
        self.screen = AppScreen::TestingSandbox;
        self.sandbox_rx = Some(run_sandbox_verification(
            target,
            analysis,
            self.current_source_url.clone(),
            self.wallpaper.config.require_windows_sandbox,
            Arc::clone(&self.cancel_flag),
        ));
    }

    fn begin_real_install(&mut self, strategy: InstallStrategy) {
        let Some(target) = self.current_target.clone() else {
            return;
        };
        self.verified_strategy = Some(strategy.clone());

        if strategy.commands.is_empty() {
            self.screen = AppScreen::Done(format!(
                "'{}' is ready to use! No extra build commands were required.",
                self.current_analysis
                    .as_ref()
                    .map(|a| a.project_name.as_str())
                    .unwrap_or("Project")
            ));
            return;
        }

        let steps = strategy_to_install_steps(&strategy);
        self.cancel_flag.store(false, Ordering::Relaxed);
        self.status_line = format!("Applying verified method ({}) onto your PC...", strategy.name);
        self.live_log
            .push_str(&format!("\n=== Carrying out working method on real PC: {} ===\n", strategy.name));
        self.screen = AppScreen::InstallingReal;
        self.install_rx = Some(run_install_steps(
            target,
            steps,
            Arc::clone(&self.cancel_flag),
        ));
    }

    fn quarantine_current(&mut self) {
        if let Some(target) = self.current_target.clone() {
            match self
                .quarantine_mgr
                .quarantine_path(&target, self.current_report.as_ref(), true)
            {
                Ok(entry) => {
                    self.quarantine_entries = self.quarantine_mgr.list_entries();
                    self.notice_popup = Some(format!(
                        "'{}' was safely moved to the Quarantine Vault and removed from disk.",
                        entry.name
                    ));
                    self.reset_to_idle();
                }
                Err(e) => {
                    self.notice_popup = Some(format!("Could not quarantine: {}", e));
                }
            }
        }
    }

    fn pick_wallpaper_dialog(&mut self) {
        if let Some(file) = rfd::FileDialog::new()
            .set_title("Choose Wallpaper (.mp4, .mov, .webm, .gif, .png, .jpg)")
            .add_filter(
                "Video & Image Wallpapers",
                &["mp4", "mov", "webm", "mkv", "gif", "png", "jpg", "jpeg", "webp"],
            )
            .pick_file()
        {
            if let Err(e) = self.wallpaper.load_wallpaper(&file, true) {
                self.notice_popup = Some(e);
            }
        }
    }

    fn submit_license_key(&mut self) {
        let key = self.key_input.trim().to_string();
        if key.is_empty() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.key_check_rx = Some(rx);
        self.status_line = "Verifying key...".into();
        thread::spawn(move || {
            let st = check_and_update_key_status(&key);
            let _ = tx.send((key, st));
        });
    }

    fn poll_events(&mut self) {
        if let Some(rx) = &self.key_check_rx {
            if let Ok((key, status)) = rx.try_recv() {
                self.key_check_rx = None;
                match status {
                    KeyStatus::Disabled => {
                        self.screen = AppScreen::KeyRevoked(key);
                    }
                    KeyStatus::Valid => {
                        if self.screen == AppScreen::EnterKey {
                            self.screen = AppScreen::Idle;
                        }
                    }
                }
            }
        }

        // Auto-detect new downloads when Idle and immediately skim + show prompt!
        while let Ok(new_dl) = self.downloads_rx.try_recv() {
            if self.screen == AppScreen::Idle {
                self.start_local_skim(new_dl);
            }
        }

        if let Some(rx) = &self.skim_rx {
            if let Ok(res) = rx.try_recv() {
                self.skim_rx = None;
                match res {
                    Ok(skim) => {
                        let flagged = skim.report.risk_level == RiskLevel::Inconclusive
                            || skim.report.is_dangerous()
                            || (!has_windows_sandbox() && skim.report.has_any_malicious_intent());
                        self.history_entries = self.history_mgr.record(
                            &skim.analysis.project_name,
                            &skim.target,
                            skim.report.risk_level.label(),
                            false,
                            skim.report.sha256.clone(),
                        );
                        self.current_target = Some(skim.target);
                        self.current_report = Some(skim.report);
                        self.current_analysis = Some(skim.analysis);
                        self.screen = if flagged {
                            AppScreen::PromptMalicious
                        } else {
                            AppScreen::PromptSafe
                        };
                    }
                    Err(msg) => {
                        self.screen = AppScreen::Idle;
                        self.notice_popup = Some(msg);
                    }
                }
            }
        }

        if let Some(rx) = &self.sandbox_rx {
            let mut next_strategy: Option<InstallStrategy> = None;
            let mut clear_rx = false;

            while let Ok(ev) = rx.try_recv() {
                match ev {
                    SandboxEvent::Status(s) => self.status_line = s,
                    SandboxEvent::Log(l) => self.live_log.push_str(&l),
                    SandboxEvent::SandboxPassed { working_strategy } => {
                        next_strategy = Some(working_strategy);
                        clear_rx = true;
                    }
                    SandboxEvent::SandboxBroken { reason } => {
                        self.screen = AppScreen::Failed(format!(
                            "Sandbox safety check failed! GitEasy blocked installation to protect your PC.\n\nReason: {}",
                            reason
                        ));
                        clear_rx = true;
                    }
                    SandboxEvent::Failed { reason } => {
                        self.screen = AppScreen::Failed(reason);
                        clear_rx = true;
                    }
                }
            }

            if clear_rx {
                self.sandbox_rx = None;
            }
            if let Some(strat) = next_strategy {
                self.begin_real_install(strat);
            }
        }

        if let Some(rx) = &self.install_rx {
            let mut finished = false;
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    InstallEvent::Output(line) => self.live_log.push_str(&line),
                    InstallEvent::Finished(ok, msg) => {
                        finished = true;
                        if ok {
                            if let (Some(t), Some(a), Some(r)) = (
                                &self.current_target,
                                &self.current_analysis,
                                &self.current_report,
                            ) {
                                self.history_entries = self.history_mgr.record(
                                    &a.project_name,
                                    t,
                                    r.risk_level.label(),
                                    true,
                                    r.sha256.clone(),
                                );
                            }
                            self.screen = AppScreen::Done(msg);
                        } else {
                            self.screen = AppScreen::Failed(msg);
                        }
                    }
                }
            }
            if finished {
                self.install_rx = None;
            }
        }
    }
}

impl eframe::App for GitEasyApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();
        self.wallpaper.paint_background(ctx);

        let repaint_ms =
            if self.wallpaper.is_playing_video || self.wallpaper.config.wallpaper_path.is_none() {
                33
            } else {
                200
            };
        ctx.request_repaint_after(std::time::Duration::from_millis(repaint_ms));

        // Esc closes any open overlay drawers cleanly
        if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.show_wallpaper_panel = false;
            self.show_settings_panel = false;
            self.show_history_panel = false;
            self.show_quarantine_panel = false;
        }

        // Drag & drop: .mp4/image sets wallpaper, any repo folder/archive/file starts skim + prompt!
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if let Some(first) = dropped.into_iter().next() {
            let ext = first
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_lowercase())
                .unwrap_or_default();
            if matches!(
                ext.as_str(),
                "mp4" | "mov" | "webm" | "mkv" | "png" | "jpg" | "jpeg" | "webp"
            ) {
                if let Err(e) = self.wallpaper.load_wallpaper(&first, true) {
                    self.notice_popup = Some(e);
                }
            } else {
                self.start_local_skim(first);
            }
        }

        // Ultra-minimal floating top bar (just logo + subtle corner Wallpaper / Quarantine buttons)
        egui::TopBottomPanel::top("minimal_top")
            .frame(
                egui::Frame::none()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(egui::Margin::symmetric(16.0, 12.0)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(logo) = &self.logo_texture {
                        ui.add(egui::Image::new(logo).fit_to_exact_size(Vec2::new(26.0, 26.0)));
                    }
                    ui.label(
                        RichText::new("GitEasy")
                            .size(18.0)
                            .strong()
                            .color(Color32::WHITE),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(RichText::new("Settings").size(12.0).color(Color32::from_rgb(226, 232, 240)))
                            .clicked()
                        {
                            self.show_settings_panel = !self.show_settings_panel;
                            self.show_wallpaper_panel = false;
                            self.show_history_panel = false;
                            self.show_quarantine_panel = false;
                        }
                        if ui
                            .button(RichText::new("Wallpaper").size(12.0).color(Color32::from_rgb(226, 232, 240)))
                            .clicked()
                        {
                            self.show_wallpaper_panel = !self.show_wallpaper_panel;
                            self.show_settings_panel = false;
                            self.show_history_panel = false;
                            self.show_quarantine_panel = false;
                        }
                        if ui
                            .button(RichText::new("History").size(12.0).color(Color32::from_rgb(226, 232, 240)))
                            .clicked()
                        {
                            self.show_history_panel = !self.show_history_panel;
                            self.show_wallpaper_panel = false;
                            self.show_settings_panel = false;
                            self.show_quarantine_panel = false;
                        }
                        if !self.quarantine_entries.is_empty() {
                            if ui
                                .button(
                                    RichText::new(format!(
                                        "Quarantine ({})",
                                        self.quarantine_entries.len()
                                    ))
                                    .size(12.0)
                                    .color(Color32::from_rgb(252, 165, 165)),
                                )
                                .clicked()
                            {
                                self.show_quarantine_panel = !self.show_quarantine_panel;
                                self.show_wallpaper_panel = false;
                                self.show_settings_panel = false;
                            }
                        }
                    });
                });
            });

        // Centered single-prompt canvas
        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(egui::Margin::same(24.0)),
            )
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space((ui.available_height() * 0.14).max(16.0));
                    ui.set_max_width(600.0);

                    match self.screen.clone() {
                        AppScreen::UnsupportedOs(msg) => self.render_unsupported_os(ui, ctx, &msg),
                        AppScreen::EnterKey => self.render_enter_key(ui),
                        AppScreen::KeyRevoked(key) => self.render_key_revoked(ui, ctx, &key),
                        AppScreen::Idle => self.render_idle(ui),
                        AppScreen::Skimming(msg) => self.render_skimming(ui, &msg),
                        AppScreen::PromptSafe => self.render_prompt_safe(ui),
                        AppScreen::PromptMalicious => self.render_prompt_malicious(ui),
                        AppScreen::TestingSandbox => self.render_progress_card(
                            ui,
                            "Testing Safely in Sandbox...",
                            Color32::from_rgb(96, 165, 250),
                        ),
                        AppScreen::InstallingReal => self.render_progress_card(
                            ui,
                            "Installing on Your Computer...",
                            Color32::from_rgb(52, 211, 153),
                        ),
                        AppScreen::Done(msg) => self.render_done(ui, &msg),
                        AppScreen::Failed(msg) => self.render_failed(ui, &msg),
                    }
                });
            });

        // Subtle Settings Overlay Drawer
        if self.show_settings_panel {
            egui::Window::new(RichText::new("Settings").strong().color(Color32::WHITE))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::RIGHT_TOP, Vec2::new(-16.0, 52.0))
                .show(ctx, |ui| {
                    ui.set_min_width(270.0);
                    let mut watch_ui = self.watch_enabled.load(Ordering::Relaxed);
                    if ui
                        .checkbox(
                            &mut watch_ui,
                            RichText::new("Auto-prompt on browser downloads")
                                .color(Color32::from_rgb(226, 232, 240)),
                        )
                        .changed()
                    {
                        self.watch_enabled.store(watch_ui, Ordering::Relaxed);
                    }
                    ui.add_space(6.0);
                    let mut strict_sb = self.wallpaper.config.require_windows_sandbox;
                    if ui
                        .checkbox(
                            &mut strict_sb,
                            RichText::new("Require Windows Sandbox VM (strict isolation)")
                                .color(Color32::from_rgb(226, 232, 240)),
                        )
                        .changed()
                    {
                        self.wallpaper.config.require_windows_sandbox = strict_sb;
                        crate::wallpaper::save_config(&self.wallpaper.config);
                    }
                    ui.add_space(4.0);
                    let sb_text = if has_windows_sandbox() {
                        "Status: Windows 11 Sandbox VM Available"
                    } else if self.wallpaper.config.require_windows_sandbox {
                        "Status: Windows Sandbox Disabled (strictly blocked)"
                    } else {
                        "Status: Isolated Staging Mode (opt-in)"
                    };
                    ui.label(
                        RichText::new(sb_text)
                            .size(12.0)
                            .color(Color32::from_rgb(147, 197, 253)),
                    );
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        if ui.button("Projects Folder").clicked() {
                            show_in_folder(&default_workspace_dir());
                        }
                        if ui.button("Quarantine Vault").clicked() {
                            self.show_quarantine_panel = true;
                            self.show_settings_panel = false;
                        }
                    });
                    ui.add_space(6.0);
                    ui.separator();
                    ui.label(
                        RichText::new("GitEasy v1.1.0  •  Rust Native")
                            .size(11.0)
                            .color(Color32::from_rgb(148, 163, 184)),
                    );
                });
        }

        // Subtle Scan History Overlay Drawer
        if self.show_history_panel {
            let mut rescan_path: Option<PathBuf> = None;
            egui::Window::new(RichText::new("Recent Scans & Installs").strong().color(Color32::WHITE))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::RIGHT_TOP, Vec2::new(-16.0, 52.0))
                .show(ctx, |ui| {
                    ui.set_min_width(360.0);
                    if self.history_entries.is_empty() {
                        ui.label(
                            RichText::new("No scans recorded yet.")
                                .color(Color32::from_rgb(148, 163, 184)),
                        );
                    } else {
                        egui::ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                            for h in &self.history_entries {
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        let status = if h.installed { "Installed" } else { "Scanned" };
                                        ui.label(
                                            RichText::new(format!("{}  •  {} ({})", h.name, h.risk_level, status))
                                                .strong()
                                                .size(12.0),
                                        );
                                        ui.label(
                                            RichText::new(&h.scanned_at)
                                                .size(10.5)
                                                .color(Color32::from_rgb(148, 163, 184)),
                                        );
                                    });
                                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                        let p = PathBuf::from(&h.path);
                                        if p.exists() && ui.small_button("Re-scan").clicked() {
                                            rescan_path = Some(p.clone());
                                        }
                                        if p.exists() && ui.small_button("Folder").clicked() {
                                            show_in_folder(&p);
                                        }
                                    });
                                });
                                ui.separator();
                            }
                        });
                        ui.add_space(6.0);
                        if ui.small_button("Clear History").clicked() {
                            self.history_mgr.clear();
                            self.history_entries.clear();
                        }
                    }
                });
            if let Some(p) = rescan_path {
                self.show_history_panel = false;
                self.start_local_skim(p);
            }
        }

        // Subtle Wallpaper Overlay Drawer
        if self.show_wallpaper_panel {
            egui::Window::new(RichText::new("Wallpaper (.mp4 / Image)").strong())
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::RIGHT_TOP, Vec2::new(-16.0, 52.0))
                .show(ctx, |ui| {
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Button::new("Choose .MP4 / Image")
                                    .fill(Color32::from_rgb(59, 130, 246)),
                            )
                            .clicked()
                        {
                            self.pick_wallpaper_dialog();
                        }
                        if ui.button("Reset Aurora").clicked() {
                            self.wallpaper.clear_wallpaper();
                        }
                    });
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        ui.label("Dim:");
                        let mut dim = self.wallpaper.config.dim_opacity;
                        if ui
                            .add(egui::Slider::new(&mut dim, 0.15..=0.88).show_value(false))
                            .changed()
                        {
                            self.wallpaper.set_dim_opacity(dim);
                        }
                    });
                });
        }

        // Subtle Quarantine Vault Overlay
        if self.show_quarantine_panel {
            let mut restore_id = None;
            let mut delete_id = None;
            egui::Window::new(RichText::new("Quarantine Vault").strong())
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_min_width(420.0);
                    if self.quarantine_entries.is_empty() {
                        ui.label("Vault is empty.");
                    } else {
                        for e in &self.quarantine_entries {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&e.name).strong());
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new("Delete")
                                                    .fill(Color32::from_rgb(220, 38, 38)),
                                            )
                                            .clicked()
                                        {
                                            delete_id = Some(e.entry_id.clone());
                                        }
                                        if ui.button("Restore").clicked() {
                                            restore_id = Some(e.entry_id.clone());
                                        }
                                    },
                                );
                            });
                            ui.separator();
                        }
                    }
                    ui.add_space(6.0);
                    if ui.button("Close").clicked() {
                        self.show_quarantine_panel = false;
                    }
                });

            if let Some(id) = restore_id {
                let _ = self.quarantine_mgr.restore_entry(&id);
                self.quarantine_entries = self.quarantine_mgr.list_entries();
            }
            if let Some(id) = delete_id {
                self.quarantine_mgr.delete_entry(&id);
                self.quarantine_entries = self.quarantine_mgr.list_entries();
            }
        }

        // OS-Change Detection Prompt on Startup
        if let Some((prev_os, new_os)) = self.os_change_prompt.clone() {
            egui::Window::new(RichText::new("Operating System Change Detected").strong().color(Color32::WHITE))
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_max_width(440.0);
                    ui.label(
                        RichText::new(format!(
                            "Have you changed your OS from {} to {}?",
                            prev_os, new_os
                        ))
                        .size(14.5)
                        .strong()
                        .color(Color32::from_rgb(226, 232, 240)),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new("GitEasy will automatically adjust Windows Sandbox / Deep Threat Shield settings to match your new OS.")
                            .size(12.0)
                            .color(Color32::from_rgb(148, 163, 184)),
                    );
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Yes, Update for New OS")
                                        .strong()
                                        .color(Color32::WHITE),
                                )
                                .fill(Color32::from_rgb(16, 185, 129)),
                            )
                            .clicked()
                        {
                            self.wallpaper.config.last_os = Some(new_os);
                            self.wallpaper.config.require_windows_sandbox =
                                self.current_os.is_pro_or_higher && has_windows_sandbox();
                            crate::wallpaper::save_config(&self.wallpaper.config);
                            self.os_change_prompt = None;
                        }
                        if ui.button("Dismiss").clicked() {
                            self.os_change_prompt = None;
                        }
                    });
                });
        }

        // Clean Notice Modal
        if let Some(msg) = self.notice_popup.clone() {
            egui::Window::new(RichText::new("GitEasy").strong())
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                .show(ctx, |ui| {
                    ui.set_max_width(420.0);
                    ui.label(msg);
                    ui.add_space(10.0);
                    if ui.button("OK").clicked() {
                        self.notice_popup = None;
                    }
                });
        }
    }
}

impl GitEasyApp {
    fn render_enter_key(&mut self, ui: &mut egui::Ui) {
        hero_glass_card().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                if let Some(logo) = &self.logo_texture {
                    ui.add(egui::Image::new(logo).fit_to_exact_size(Vec2::new(56.0, 56.0)));
                    ui.add_space(10.0);
                }
                ui.label(
                    RichText::new("Activate GitEasy")
                        .size(22.0)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new("Enter your GitEasy key to continue. Your key is saved locally and checked automatically on every launch.")
                        .size(12.5)
                        .color(Color32::from_rgb(148, 163, 184)),
                );
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    let resp = ui.add_sized(
                        Vec2::new((ui.available_width() - 125.0).max(220.0), 38.0),
                        egui::TextEdit::singleline(&mut self.key_input)
                            .text_color(Color32::from_rgb(248, 250, 252))
                            .hint_text(
                                RichText::new("Enter your key...")
                                    .color(Color32::from_rgb(148, 163, 184)),
                            ),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        self.submit_license_key();
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Verify Key").strong().color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(59, 130, 246))
                            .min_size(Vec2::new(110.0, 38.0)),
                        )
                        .clicked()
                    {
                        self.submit_license_key();
                    }
                });
            });
        });
    }

    fn render_key_revoked(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, key: &str) {
        danger_glass_card().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("  ⛔ KEY DISABLED (REVOKED)  ")
                        .background_color(Color32::from_rgb(185, 28, 28))
                        .color(Color32::WHITE)
                        .strong()
                        .size(12.5),
                );
                ui.add_space(12.0);
                ui.label(
                    RichText::new("This GitEasy key has been revoked and is disabled.")
                        .size(18.0)
                        .strong()
                        .color(Color32::from_rgb(254, 202, 202)),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!("Key: {}  •  Status: disabled", key))
                        .size(12.0)
                        .color(Color32::from_rgb(203, 213, 225)),
                );
                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new("Enter Different Key").min_size(Vec2::new(150.0, 38.0)))
                        .clicked()
                    {
                        self.key_input.clear();
                        self.screen = AppScreen::EnterKey;
                    }
                    ui.add_space(8.0);
                    if ui
                        .add(egui::Button::new("Close").min_size(Vec2::new(90.0, 38.0)))
                        .clicked()
                    {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
        });
    }

    fn render_unsupported_os(&self, ui: &mut egui::Ui, ctx: &egui::Context, msg: &str) {
        danger_glass_card().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("Unsupported Operating System")
                        .size(20.0)
                        .strong()
                        .color(Color32::from_rgb(252, 165, 165)),
                );
                ui.add_space(10.0);
                ui.label(
                    RichText::new(msg)
                        .size(13.5)
                        .color(Color32::from_rgb(226, 232, 240)),
                );
                ui.add_space(18.0);
                if ui
                    .add(egui::Button::new("Close").min_size(Vec2::new(110.0, 38.0)))
                    .clicked()
                {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            });
        });
    }

    fn render_idle(&mut self, ui: &mut egui::Ui) {
        hero_glass_card().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                if let Some(logo) = &self.logo_texture {
                    ui.add(egui::Image::new(logo).fit_to_exact_size(Vec2::new(64.0, 64.0)));
                    ui.add_space(10.0);
                }
                ui.label(
                    RichText::new("GitEasy")
                        .size(28.0)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.add_space(4.0);
                ui.label(
                    RichText::new("Download a project. Test it in isolation. Install with confidence.")
                        .size(13.5)
                        .color(Color32::from_rgb(203, 213, 225)),
                );
                ui.add_space(10.0);

                // Sandbox / Deep-Scan availability indicator pill
                let (sb_badge, sb_bg, sb_fg) = if has_windows_sandbox() {
                    (
                        "  ● Windows 11 Sandbox VM: Ready  ",
                        Color32::from_rgba_unmultiplied(6, 95, 70, 215),
                        Color32::from_rgb(167, 243, 208),
                    )
                } else if self.wallpaper.config.require_windows_sandbox {
                    (
                        "  ● Windows Sandbox: Disabled (Strict Isolation On)  ",
                        Color32::from_rgba_unmultiplied(120, 53, 15, 220),
                        Color32::from_rgb(253, 230, 138),
                    )
                } else {
                    (
                        "  ● Deep Threat Shield (Home Mode): Active  ",
                        Color32::from_rgba_unmultiplied(30, 58, 138, 215),
                        Color32::from_rgb(191, 219, 254),
                    )
                };
                ui.label(
                    RichText::new(sb_badge)
                        .background_color(sb_bg)
                        .color(sb_fg)
                        .size(11.5)
                        .strong(),
                );
                ui.add_space(16.0);

                ui.horizontal(|ui| {
                    let resp = ui.add_sized(
                        Vec2::new((ui.available_width() - 216.0).max(200.0), 38.0),
                        egui::TextEdit::singleline(&mut self.url_input)
                            .text_color(Color32::from_rgb(248, 250, 252))
                            .hint_text(
                                RichText::new("Paste GitHub, itch.io, Modrinth, Thunderstore URL...")
                                    .color(Color32::from_rgb(148, 163, 184)),
                            ),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        self.start_url_skim();
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Analyse & Test")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(59, 130, 246))
                            .min_size(Vec2::new(124.0, 38.0)),
                        )
                        .clicked()
                    {
                        self.start_url_skim();
                    }
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Browse").color(Color32::from_rgb(226, 232, 240)),
                            )
                            .min_size(Vec2::new(76.0, 38.0)),
                        )
                        .clicked()
                    {
                        if let Some(file) = rfd::FileDialog::new()
                            .add_filter(
                                "Downloads & Archives",
                                &[
                                    "zip", "gz", "tgz", "jar", "whl", "mrpack", "exe", "msi",
                                    "dmg", "pkg", "ps1", "sh", "py", "js",
                                ],
                            )
                            .pick_file()
                        {
                            self.start_local_skim(file);
                        }
                    }
                });

                ui.add_space(14.0);
                let mut watch_ui = self.watch_enabled.load(Ordering::Relaxed);
                ui.horizontal(|ui| {
                    if ui
                        .checkbox(
                            &mut watch_ui,
                            RichText::new("Auto-prompt on browser downloads")
                                .size(13.0)
                                .color(Color32::from_rgb(241, 245, 249)),
                        )
                        .changed()
                    {
                        self.watch_enabled.store(watch_ui, Ordering::Relaxed);
                    }
                });
            });
        });
    }

    fn render_stage_stepper(ui: &mut egui::Ui, active_stage: usize) {
        let stages = ["1. Analyse", "2. Sandbox Test", "3. Install", "4. Done"];
        ui.horizontal(|ui| {
            for (idx, label) in stages.iter().enumerate() {
                let (text, color) = if idx < active_stage {
                    (format!("✓ {}", label), Color32::from_rgb(52, 211, 153))
                } else if idx == active_stage {
                    (format!("● {}", label), Color32::from_rgb(96, 165, 250))
                } else {
                    (label.to_string(), Color32::from_rgb(100, 116, 139))
                };
                ui.label(RichText::new(text).size(12.0).strong().color(color));
                if idx + 1 < stages.len() {
                    ui.label(
                        RichText::new("→")
                            .size(12.0)
                            .color(Color32::from_rgb(71, 85, 105)),
                    );
                }
            }
        });
    }

    fn render_skimming(&mut self, ui: &mut egui::Ui, msg: &str) {
        hero_glass_card().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                Self::render_stage_stepper(ui, 0);
                ui.add_space(14.0);
                ui.add(egui::Spinner::new().size(34.0));
                ui.add_space(14.0);
                ui.label(
                    RichText::new(msg)
                        .size(15.0)
                        .strong()
                        .color(Color32::WHITE),
                );
            });
        });
    }

    fn render_prompt_safe(&mut self, ui: &mut egui::Ui) {
        let (name, stack, summary) = self
            .current_analysis
            .as_ref()
            .map(|a| (a.project_name.clone(), a.project_type.clone(), a.summary.clone()))
            .unwrap_or_else(|| ("Download".into(), "Project".into(), String::new()));

        hero_glass_card().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                let tier = self
                    .current_report
                    .as_ref()
                    .map(|r| r.risk_level.label())
                    .unwrap_or("Very Low");
                ui.label(
                    RichText::new(format!("  ✓ RISK LEVEL: {}  ", tier.to_uppercase()))
                        .background_color(Color32::from_rgb(6, 95, 70))
                        .color(Color32::from_rgb(167, 243, 208))
                        .strong()
                        .size(12.0),
                );
                ui.add_space(10.0);
                ui.label(
                    RichText::new("Would you like GitEasy to install this for you?")
                        .size(21.0)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(format!("{}  •  {}", name, stack))
                        .size(14.0)
                        .color(Color32::from_rgb(147, 197, 253)),
                );
                if !summary.is_empty() {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(summary)
                            .size(12.0)
                            .color(Color32::from_rgb(148, 163, 184)),
                    );
                }
                let has_readme = self
                    .current_analysis
                    .as_ref()
                    .map(|a| !a.readme_preview.trim().is_empty())
                    .unwrap_or(false);
                if has_readme {
                    ui.add_space(6.0);
                    let r_lbl = if self.show_readme_preview {
                        "Hide README.md ▲"
                    } else {
                        "Read README.md ▼"
                    };
                    if ui.small_button(r_lbl).clicked() {
                        self.show_readme_preview = !self.show_readme_preview;
                    }
                    if self.show_readme_preview {
                        if let Some(a) = &self.current_analysis {
                            ui.add_space(4.0);
                            egui::ScrollArea::vertical().max_height(110.0).show(ui, |ui| {
                                ui.label(
                                    RichText::new(&a.readme_preview)
                                        .monospace()
                                        .size(11.0)
                                        .color(Color32::from_rgb(203, 213, 225)),
                                );
                            });
                        }
                    }
                }
                ui.add_space(18.0);

                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Yes, Install for Me")
                                    .size(14.0)
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(16, 185, 129))
                            .min_size(Vec2::new(175.0, 40.0)),
                        )
                        .clicked()
                    {
                        self.begin_sandbox_test();
                    }
                    ui.add_space(8.0);
                    if ui
                        .add(egui::Button::new("No, Dismiss").min_size(Vec2::new(115.0, 40.0)))
                        .clicked()
                    {
                        self.reset_to_idle();
                    }
                    ui.add_space(8.0);
                    if ui
                        .add(
                            egui::Button::new(Self::show_in_folder_label())
                                .min_size(Vec2::new(120.0, 40.0)),
                        )
                        .clicked()
                    {
                        if let Some(t) = &self.current_target {
                            show_in_folder(t);
                        }
                    }
                });
            });
        });
    }

    fn render_prompt_malicious(&mut self, ui: &mut egui::Ui) {
        let name = self
            .current_analysis
            .as_ref()
            .map(|a| a.project_name.clone())
            .unwrap_or_else(|| "This file".into());

        danger_glass_card().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                let (tier_label, badge_bg, badge_fg) = self
                    .current_report
                    .as_ref()
                    .map(|r| match r.risk_level {
                        RiskLevel::Inconclusive => (
                            "Inconclusive",
                            Color32::from_rgb(71, 85, 105),
                            Color32::WHITE,
                        ),
                        RiskLevel::VeryLow => (
                            "Very Low Risk",
                            Color32::from_rgb(16, 185, 129), // Green
                            Color32::from_rgb(6, 24, 18),
                        ),
                        RiskLevel::Unlikely => (
                            "Unlikely Risk",
                            Color32::from_rgb(132, 204, 22), // Lime
                            Color32::from_rgb(20, 32, 6),
                        ),
                        RiskLevel::Moderate => (
                            "Moderate Risk",
                            Color32::from_rgb(234, 179, 8), // Yellow
                            Color32::from_rgb(36, 26, 4),
                        ),
                        RiskLevel::High => (
                            "High Risk",
                            Color32::from_rgb(249, 115, 22), // Orange
                            Color32::WHITE,
                        ),
                        RiskLevel::XTreme => (
                            "xTreme Risk",
                            Color32::from_rgb(239, 68, 68), // Red
                            Color32::WHITE,
                        ),
                        RiskLevel::Fatal => (
                            "Fatal Risk",
                            Color32::from_rgb(88, 28, 135), // Dark purple
                            Color32::from_rgb(243, 232, 255),
                        ),
                    })
                    .unwrap_or(("High Risk", Color32::from_rgb(239, 68, 68), Color32::WHITE));

                ui.label(
                    RichText::new(format!("  ● {}  ", tier_label))
                        .background_color(badge_bg)
                        .color(badge_fg)
                        .strong()
                        .size(13.5),
                );
                ui.add_space(10.0);

                let is_inconclusive = self
                    .current_report
                    .as_ref()
                    .map(|r| r.risk_level == RiskLevel::Inconclusive)
                    .unwrap_or(false);

                if is_inconclusive {
                    ui.label(
                        RichText::new(
                            "GitEasy could not adequately inspect this download (no readable source code or recognized binary headers). Only proceed if you trust the creator.",
                        )
                        .size(14.5)
                        .strong()
                        .color(Color32::from_rgb(226, 232, 240)),
                    );
                } else {
                    ui.label(
                        RichText::new(
                            "Are you sure you want to install this? GitEasy deems this file as potentially malicious- we recommend only installing it if you trust the creator.",
                        )
                        .size(15.0)
                        .strong()
                        .color(Color32::from_rgb(254, 202, 202)),
                    );
                }
                ui.add_space(6.0);
                if let Some(report) = &self.current_report {
                    ui.label(
                        RichText::new(format!("Target: {}", name))
                            .size(12.0)
                            .color(Color32::from_rgb(203, 213, 225)),
                    );

                    // Risk Assessment breakdown of potential threats
                    let impacts = report.risk_assessment_impacts();
                    if !impacts.is_empty() {
                        ui.add_space(8.0);
                        egui::Frame::none()
                            .fill(Color32::from_rgba_unmultiplied(15, 23, 42, 210))
                            .stroke(Stroke::new(
                                1.0_f32,
                                Color32::from_rgba_unmultiplied(239, 68, 68, 110),
                            ))
                            .rounding(Rounding::same(8.0))
                            .inner_margin(egui::Margin::same(10.0))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("Potential Threats of Running This:")
                                        .strong()
                                        .size(12.5)
                                        .color(Color32::from_rgb(253, 230, 138)),
                                );
                                ui.add_space(4.0);
                                for (title, impact) in impacts.iter().take(4) {
                                    ui.label(
                                        RichText::new(format!("• {}: {}", title, impact))
                                            .size(11.5)
                                            .color(Color32::from_rgb(241, 245, 249)),
                                    );
                                }
                            });
                    }
                }

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let toggle_lbl = if self.show_findings_details {
                        "Hide findings ▲"
                    } else {
                        "View findings ▼"
                    };
                    if ui.small_button(toggle_lbl).clicked() {
                        self.show_findings_details = !self.show_findings_details;
                    }
                    if let Some(report) = &self.current_report {
                        if ui.small_button("Copy Security Report").clicked() {
                            ui.ctx().copy_text(report.to_markdown_report());
                            self.notice_popup =
                                Some("Security report copied to clipboard (Markdown).".into());
                        }
                    }
                });

                if self.show_findings_details {
                    if let Some(report) = &self.current_report {
                        ui.add_space(6.0);
                        egui::ScrollArea::vertical().max_height(110.0).show(ui, |ui| {
                            for f in &report.findings {
                                if matches!(
                                    f.severity,
                                    Severity::Critical | Severity::High | Severity::Medium
                                ) {
                                    ui.label(
                                        RichText::new(format!(
                                            "• [{}] {} ({})",
                                            f.severity.label(),
                                            f.title,
                                            f.file_path
                                        ))
                                        .size(11.0)
                                        .color(Color32::from_rgb(252, 165, 165)),
                                    );
                                }
                            }
                        });
                    }
                }

                ui.add_space(8.0);
                ui.label(
                    RichText::new("Heuristic risk index — not a statistically verified probability of malware.")
                        .size(10.5)
                        .color(Color32::from_rgb(148, 163, 184)),
                );

                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Quarantine (Recommended)")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(220, 38, 38))
                            .min_size(Vec2::new(190.0, 40.0)),
                        )
                        .clicked()
                    {
                        self.quarantine_current();
                    }
                    ui.add_space(8.0);
                    if ui
                        .add(
                            egui::Button::new("Yes, I Trust the Creator")
                                .min_size(Vec2::new(170.0, 40.0)),
                        )
                        .clicked()
                    {
                        self.begin_sandbox_test();
                    }
                    ui.add_space(8.0);
                    if ui
                        .add(egui::Button::new("Cancel").min_size(Vec2::new(80.0, 40.0)))
                        .clicked()
                    {
                        self.reset_to_idle();
                    }
                });
            });
        });
    }

    fn render_progress_card(&mut self, ui: &mut egui::Ui, heading: &str, accent: Color32) {
        let stage = if self.screen == AppScreen::TestingSandbox {
            1
        } else {
            2
        };
        hero_glass_card().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                Self::render_stage_stepper(ui, stage);
                ui.add_space(14.0);
                ui.add(egui::Spinner::new().size(32.0).color(accent));
                ui.add_space(12.0);
                ui.label(
                    RichText::new(heading)
                        .size(19.0)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.add_space(6.0);
                ui.label(
                    RichText::new(&self.status_line)
                        .size(13.0)
                        .color(Color32::from_rgb(148, 163, 184)),
                );
                ui.add_space(12.0);

                ui.horizontal(|ui| {
                    let lbl = if self.show_live_log {
                        "Hide Log ▲"
                    } else {
                        "Show Live Log ▼"
                    };
                    if ui.small_button(lbl).clicked() {
                        self.show_live_log = !self.show_live_log;
                    }
                    ui.add_space(10.0);
                    if ui
                        .add(
                            egui::Button::new("Cancel")
                                .fill(Color32::from_rgb(185, 28, 28)),
                        )
                        .clicked()
                    {
                        self.reset_to_idle();
                    }
                });

                if self.show_live_log {
                    ui.add_space(8.0);
                    egui::ScrollArea::vertical()
                        .max_height(170.0)
                        .stick_to_bottom(true)
                        .show(ui, |ui| {
                            ui.add_sized(
                                Vec2::new(ui.available_width(), 160.0),
                                egui::TextEdit::multiline(&mut self.live_log)
                                    .font(egui::TextStyle::Monospace)
                                    .interactive(false),
                            );
                        });
                }
            });
        });
    }

    fn render_done(&mut self, ui: &mut egui::Ui, msg: &str) {
        success_glass_card().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                Self::render_stage_stepper(ui, 4);
                ui.add_space(14.0);
                ui.label(
                    RichText::new("✓ Installed & Verified!")
                        .size(22.0)
                        .strong()
                        .color(Color32::from_rgb(110, 231, 183)),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(msg)
                        .size(13.0)
                        .color(Color32::from_rgb(226, 232, 240)),
                );
                ui.add_space(18.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new(Self::show_in_folder_label())
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(16, 185, 129))
                            .min_size(Vec2::new(145.0, 38.0)),
                        )
                        .clicked()
                    {
                        if let Some(t) = &self.current_target {
                            show_in_folder(t);
                        }
                    }
                    ui.add_space(10.0);
                    if ui
                        .add(egui::Button::new("Done").min_size(Vec2::new(100.0, 38.0)))
                        .clicked()
                    {
                        self.reset_to_idle();
                    }
                });
            });
        });
    }

    fn render_failed(&mut self, ui: &mut egui::Ui, msg: &str) {
        danger_glass_card().show(ui, |ui| {
            ui.vertical_centered(|ui| {
                ui.label(
                    RichText::new("Installation Stopped")
                        .size(20.0)
                        .strong()
                        .color(Color32::from_rgb(252, 165, 165)),
                );
                ui.add_space(8.0);
                ui.label(
                    RichText::new(msg)
                        .size(13.0)
                        .color(Color32::from_rgb(226, 232, 240)),
                );
                ui.add_space(14.0);
                ui.horizontal(|ui| {
                    if ui
                        .add(egui::Button::new("Back").min_size(Vec2::new(100.0, 36.0)))
                        .clicked()
                    {
                        self.reset_to_idle();
                    }
                    if ui
                        .add(
                            egui::Button::new(Self::show_in_folder_label())
                                .min_size(Vec2::new(130.0, 36.0)),
                        )
                        .clicked()
                    {
                        if let Some(t) = &self.current_target {
                            show_in_folder(t);
                        }
                    }
                });
            });
        });
    }
}
