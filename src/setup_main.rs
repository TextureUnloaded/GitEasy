#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{self, Color32, RichText, Rounding, Stroke, Vec2};
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{mpsc, Arc};
use std::thread;

const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");
const APP_ICON_ICO: &[u8] = include_bytes!("../assets/icon.ico");
const GITEASY_EXE_BYTES: &[u8] = include_bytes!("../dist/GitEasy.exe");
const README_BYTES: &[u8] = include_bytes!("../README.md");
const LICENSE_BYTES: &[u8] = include_bytes!("../LICENSE");

#[derive(Debug, Clone)]
struct SystemCheck {
    os_name: String,
    os_supported: bool,
    os_reason: String,
    sandbox_enabled: bool,
    sandbox_supported_by_edition: bool,
    virtualization_enabled: bool,
    ffmpeg_installed: bool,
    git_installed: bool,
}

#[derive(Debug, Clone)]
struct MissingComponent {
    id: &'static str,
    name: &'static str,
    reason: &'static str,
    #[allow(dead_code)]
    requires_restart: bool,
}

#[derive(PartialEq, Eq, Clone)]
enum SetupStep {
    Scanning,
    Unsupported(String),
    PermissionPrompt,
    Installing,
    Finished,
    Failed(String),
}

enum InstallProgress {
    Status(String),
    Log(String),
    Done {
        install_dir: PathBuf,
        restart_required: bool,
        restart_reason: String,
    },
    Error(String),
}

fn load_window_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(APP_ICON_PNG).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

fn run_ps_capture(script: &str) -> String {
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd.output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn inspect_system() -> SystemCheck {
    let raw = run_ps_capture(
        r#"$k = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'; "$($k.ProductName)|$($k.EditionID)|$($k.CurrentBuildNumber)""#,
    );
    let parts: Vec<&str> = raw.split('|').collect();
    let raw_product = parts.first().copied().unwrap_or("Windows").to_string();
    let edition_id = parts.get(1).copied().unwrap_or("Unknown").to_string();
    let build_number: u32 = parts.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);

    let is_win11 = build_number >= 22000;
    let is_win10 = (10240..22000).contains(&build_number);
    let ed_lower = edition_id.to_lowercase();
    let is_pro_or_higher = ed_lower.contains("professional")
        || ed_lower.contains("enterprise")
        || ed_lower.contains("education");
    let is_home = ed_lower.contains("core") || ed_lower.contains("home");

    let os_name = if is_win11 {
        if is_pro_or_higher {
            format!("Windows 11 Pro (Build {})", build_number)
        } else if is_home {
            format!("Windows 11 Home (Build {})", build_number)
        } else {
            format!("Windows 11 {} (Build {})", edition_id, build_number)
        }
    } else if is_win10 {
        if is_pro_or_higher {
            format!("Windows 10 Pro (Build {})", build_number)
        } else if is_home {
            format!("Windows 10 Home (Build {})", build_number)
        } else {
            format!("{} (Build {})", raw_product, build_number)
        }
    } else {
        format!("{} (Build {})", raw_product, build_number)
    };

    let (os_supported, os_reason) = if is_win11 && (is_home || is_pro_or_higher) {
        (true, "Compatible".into())
    } else if is_win10 && is_pro_or_higher {
        (true, "Compatible".into())
    } else {
        (
            false,
            format!(
                "Detected {}. GitEasy requires Windows 11 Home, Windows 10 Pro, or Windows 11 Pro.",
                os_name
            ),
        )
    };

    let sandbox_enabled =
        std::path::Path::new(r"C:\Windows\System32\WindowsSandbox.exe").is_file();
    let sandbox_supported_by_edition = is_pro_or_higher;
    let virt_raw = run_ps_capture(
        "(Get-CimInstance Win32_Processor | Select-Object -First 1 -ExpandProperty VirtualizationFirmwareEnabled)",
    );
    let virtualization_enabled = virt_raw.eq_ignore_ascii_case("true") || sandbox_enabled;
    let ffmpeg_installed = which::which("ffmpeg").is_ok();
    let git_installed = which::which("git").is_ok();

    SystemCheck {
        os_name,
        os_supported,
        os_reason,
        sandbox_enabled,
        sandbox_supported_by_edition,
        virtualization_enabled,
        ffmpeg_installed,
        git_installed,
    }
}

fn missing_components(sys: &SystemCheck) -> Vec<MissingComponent> {
    let mut list = Vec::new();
    if sys.sandbox_supported_by_edition && !sys.sandbox_enabled {
        list.push(MissingComponent {
            id: "sandbox",
            name: "Windows Sandbox (VM Isolation)",
            reason: "Required to test untrusted projects in an isolated VM.",
            requires_restart: true,
        });
    }
    if !sys.ffmpeg_installed {
        list.push(MissingComponent {
            id: "ffmpeg",
            name: "FFmpeg",
            reason: "Required for live .mp4 video wallpapers.",
            requires_restart: false,
        });
    }
    if !sys.git_installed {
        list.push(MissingComponent {
            id: "git",
            name: "Git for Windows",
            reason: "Required for repository operations.",
            requires_restart: false,
        });
    }
    list
}

struct GitEasySetupApp {
    sys: Option<SystemCheck>,
    missing: Vec<MissingComponent>,
    step: SetupStep,

    scan_rx: Option<mpsc::Receiver<SystemCheck>>,
    install_rx: Option<mpsc::Receiver<InstallProgress>>,

    status_text: String,
    log_text: String,
    show_log: bool,

    installed_dir: Option<PathBuf>,
    restart_required: bool,
    restart_reason: String,
    logo_texture: Option<egui::TextureHandle>,
}

impl GitEasySetupApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.extreme_bg_color = Color32::from_rgb(15, 23, 42);
        visuals.override_text_color = Some(Color32::from_rgb(241, 245, 249));
        visuals.window_fill = Color32::from_rgb(15, 23, 42);
        visuals.window_stroke =
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(99, 102, 241, 130));
        visuals.window_rounding = Rounding::same(12.0);
        visuals.widgets.inactive.bg_fill = Color32::from_rgb(30, 41, 59);
        visuals.widgets.inactive.rounding = Rounding::same(8.0);
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(51, 65, 85);
        visuals.widgets.hovered.rounding = Rounding::same(8.0);
        cc.egui_ctx.set_visuals(visuals);

        let logo_texture = image::load_from_memory(APP_ICON_PNG).ok().map(|img| {
            let rgba = img.to_rgba8();
            let size = [rgba.width() as usize, rgba.height() as usize];
            let ci = egui::ColorImage::from_rgba_unmultiplied(size, &rgba.into_raw());
            cc.egui_ctx
                .load_texture("setup_logo", ci, egui::TextureOptions::LINEAR)
        });

        // Start quiet background system scan immediately on launch
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let check = inspect_system();
            let _ = tx.send(check);
        });

        Self {
            sys: None,
            missing: Vec::new(),
            step: SetupStep::Scanning,
            scan_rx: Some(rx),
            install_rx: None,
            status_text: "Quietly scanning your system & sandbox support...".into(),
            log_text: String::new(),
            show_log: false,
            installed_dir: None,
            restart_required: false,
            restart_reason: String::new(),
            logo_texture,
        }
    }

    fn begin_install(&mut self, enable_autostart: bool) {
        self.step = SetupStep::Installing;
        self.log_text.clear();
        self.status_text = "Installing GitEasy and required components...".into();

        let missing = self.missing.clone();
        let (tx, rx) = mpsc::channel();
        self.install_rx = Some(rx);

        thread::spawn(move || {
            let mut restart_required = false;
            let mut restart_reasons = Vec::new();

            // 1. Install all missing required components
            for comp in &missing {
                let _ = tx.send(InstallProgress::Status(format!(
                    "Installing {}...",
                    comp.name
                )));
                let _ = tx.send(InstallProgress::Log(format!(
                    "=== Installing {} ===\n",
                    comp.name
                )));

                match comp.id {
                    "sandbox" => {
                        let out = run_ps_capture(
                            r#"Start-Process powershell -Verb RunAs -Wait -ArgumentList '-NoProfile -ExecutionPolicy Bypass -Command "Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All -NoRestart"'; Write-Output "Requested Windows Sandbox enable""#,
                        );
                        let _ = tx.send(InstallProgress::Log(format!("{}\n", out)));
                        restart_required = true;
                        restart_reasons.push(
                            "Windows Sandbox was enabled and requires a PC restart so Windows can initialize virtualization before GitEasy runs VM-isolated tests.",
                        );
                    }
                    "ffmpeg" => {
                        let out = run_ps_capture(
                            "winget install --id Gyan.FFmpeg -e --accept-package-agreements --accept-source-agreements --silent",
                        );
                        let _ = tx.send(InstallProgress::Log(format!("{}\n", out)));
                    }
                    "git" => {
                        let out = run_ps_capture(
                            "winget install --id Git.Git -e --accept-package-agreements --accept-source-agreements --silent",
                        );
                        let _ = tx.send(InstallProgress::Log(format!("{}\n", out)));
                    }
                    _ => {}
                }
            }

            // 2. Install GitEasy.exe, icon.ico, README.md, LICENSE
            let _ = tx.send(InstallProgress::Status("Installing GitEasy...".into()));
            let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
            let install_dir = base.join("Programs").join("GitEasy");
            if let Err(e) = fs::create_dir_all(&install_dir) {
                let _ = tx.send(InstallProgress::Error(format!(
                    "Could not create install folder: {}",
                    e
                )));
                return;
            }

            let _ = run_ps_capture(
                "Get-Process -Name 'GitEasy' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Milliseconds 400",
            );

            let exe_path = install_dir.join("GitEasy.exe");
            let ico_path = install_dir.join("icon.ico");
            if let Err(e) = fs::write(&exe_path, GITEASY_EXE_BYTES) {
                let _ = tx.send(InstallProgress::Error(format!(
                    "Failed to write GitEasy.exe: {}",
                    e
                )));
                return;
            }
            let _ = fs::write(&ico_path, APP_ICON_ICO);
            let _ = fs::write(install_dir.join("README.md"), README_BYTES);
            let _ = fs::write(install_dir.join("LICENSE"), LICENSE_BYTES);
            let _ = tx.send(InstallProgress::Log(format!(
                "Installed GitEasy.exe to {}\n",
                exe_path.display()
            )));

            // 3. Create Desktop & Start Menu shortcuts, Explorer right-click menu, Installed Apps, and optional Auto-Startup
            let _ = tx.send(InstallProgress::Status(
                "Creating shortcuts & configuring Windows integration...".into(),
            ));

            let exe_s = exe_path.display().to_string();
            let ico_s = ico_path.display().to_string();
            let dir_s = install_dir.display().to_string();

            let mut ps = format!(
                r#"$Wsh = New-Object -ComObject WScript.Shell
$Exe = "{exe}"
$Ico = "{ico}"
$Dir = "{dir}"
$StartLnk = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\GitEasy.lnk"
$DeskLnk = Join-Path ([Environment]::GetFolderPath("Desktop")) "GitEasy.lnk"

foreach ($lnk in @($StartLnk, $DeskLnk)) {{
    $sc = $Wsh.CreateShortcut($lnk)
    $sc.TargetPath = $Exe
    $sc.WorkingDirectory = $Dir
    $sc.IconLocation = "$Ico,0"
    $sc.Description = "GitEasy"
    $sc.Save()
}}

reg add "HKCU\Software\Classes\Directory\shell\GitEasy" /ve /d "Install with GitEasy" /f | Out-Null
reg add "HKCU\Software\Classes\Directory\shell\GitEasy" /v "Icon" /d "`"$Ico`",0" /f | Out-Null
reg add "HKCU\Software\Classes\Directory\shell\GitEasy\command" /ve /d "`"$Exe`" `"%1`"" /f | Out-Null
reg add "HKCU\Software\Classes\SystemFileAssociations\.zip\shell\GitEasy" /ve /d "Install with GitEasy" /f | Out-Null
reg add "HKCU\Software\Classes\SystemFileAssociations\.zip\shell\GitEasy" /v "Icon" /d "`"$Ico`",0" /f | Out-Null
reg add "HKCU\Software\Classes\SystemFileAssociations\.zip\shell\GitEasy\command" /ve /d "`"$Exe`" `"%1`"" /f | Out-Null
"#,
                exe = exe_s,
                ico = ico_s,
                dir = dir_s
            );

            if enable_autostart {
                ps.push_str(
                    r#"reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "GitEasy" /d "`"$Exe`"" /f | Out-Null
"#,
                );
            } else {
                ps.push_str(
                    r#"reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "GitEasy" /f 2>$null | Out-Null
"#,
                );
            }

            ps.push_str(
                r#"$UninstallScript = Join-Path $Dir "Uninstall.ps1"
@"
Remove-Item -Force -ErrorAction SilentlyContinue "$StartLnk", "$DeskLnk"
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "GitEasy" /f 2>`$null
reg delete "HKCU\Software\Classes\Directory\shell\GitEasy" /f 2>`$null
reg delete "HKCU\Software\Classes\SystemFileAssociations\.zip\shell\GitEasy" /f 2>`$null
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\GitEasy" /f 2>`$null
Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$Dir"
"@ | Set-Content -Path $UninstallScript -Encoding UTF8
$Key = "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\GitEasy"
reg add $Key /v "DisplayName" /d "GitEasy" /f | Out-Null
reg add $Key /v "DisplayVersion" /d "1.1.0" /f | Out-Null
reg add $Key /v "Publisher" /d "GitEasy" /f | Out-Null
reg add $Key /v "InstallLocation" /d "$Dir" /f | Out-Null
reg add $Key /v "DisplayIcon" /d "$Ico" /f | Out-Null
reg add $Key /v "UninstallString" /d "powershell -ExecutionPolicy Bypass -File `"$UninstallScript`"" /f | Out-Null
Write-Output "Shortcuts and Windows integration completed."
"#,
            );

            let out = run_ps_capture(&ps);
            let _ = tx.send(InstallProgress::Log(format!("{}\n", out)));

            let _ = tx.send(InstallProgress::Done {
                install_dir,
                restart_required,
                restart_reason: restart_reasons.join("\n"),
            });
        });
    }
}

impl eframe::App for GitEasySetupApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if let Some(rx) = &self.scan_rx {
            if let Ok(check) = rx.try_recv() {
                self.scan_rx = None;
                let missing = missing_components(&check);
                let supported = check.os_supported;
                let reason = check.os_reason.clone();
                self.sys = Some(check);
                self.missing = missing;
                self.step = if supported {
                    SetupStep::PermissionPrompt
                } else {
                    SetupStep::Unsupported(reason)
                };
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }

        if let Some(rx) = &self.install_rx {
            let mut done = false;
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    InstallProgress::Status(s) => self.status_text = s,
                    InstallProgress::Log(l) => self.log_text.push_str(&l),
                    InstallProgress::Done {
                        install_dir,
                        restart_required,
                        restart_reason,
                    } => {
                        self.installed_dir = Some(install_dir);
                        self.restart_required = restart_required;
                        self.restart_reason = restart_reason;
                        self.step = SetupStep::Finished;
                        done = true;
                    }
                    InstallProgress::Error(e) => {
                        self.step = SetupStep::Failed(e);
                        done = true;
                    }
                }
            }
            if done {
                self.install_rx = None;
            }
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(Color32::from_rgb(9, 14, 28))
                    .inner_margin(egui::Margin::same(26.0)),
            )
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    if let Some(logo) = &self.logo_texture {
                        ui.add(egui::Image::new(logo).fit_to_exact_size(Vec2::new(52.0, 52.0)));
                        ui.add_space(8.0);
                    }
                    ui.label(
                        RichText::new("GitEasy Setup")
                            .size(22.0)
                            .strong()
                            .color(Color32::WHITE),
                    );
                    ui.label(
                        RichText::new("Download a project. Test it in isolation. Install with confidence.")
                            .size(12.0)
                            .color(Color32::from_rgb(148, 163, 184)),
                    );
                });

                ui.add_space(18.0);

                match self.step.clone() {
                    SetupStep::Scanning => self.render_scanning(ui),
                    SetupStep::Unsupported(msg) => self.render_unsupported(ui, ctx, &msg),
                    SetupStep::PermissionPrompt => self.render_permission_prompt(ui, ctx),
                    SetupStep::Installing => self.render_installing(ui),
                    SetupStep::Finished => self.render_finished(ui, ctx),
                    SetupStep::Failed(err) => self.render_failed(ui, ctx, &err),
                }
            });
    }
}

impl GitEasySetupApp {
    fn render_scanning(&self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(40.0);
            ui.add(egui::Spinner::new().size(34.0));
            ui.add_space(14.0);
            ui.label(
                RichText::new(&self.status_text)
                    .size(14.0)
                    .color(Color32::from_rgb(203, 213, 225)),
            );
        });
    }

    fn render_unsupported(&self, ui: &mut egui::Ui, ctx: &egui::Context, msg: &str) {
        egui::Frame::none()
            .fill(Color32::from_rgb(42, 14, 20))
            .stroke(Stroke::new(1.5_f32, Color32::from_rgb(239, 68, 68)))
            .rounding(Rounding::same(12.0))
            .inner_margin(egui::Margin::same(18.0))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(
                        RichText::new("Unsupported Operating System")
                            .size(17.0)
                            .strong()
                            .color(Color32::from_rgb(252, 165, 165)),
                    );
                    ui.add_space(8.0);
                    ui.label(RichText::new(msg).size(13.0));
                    ui.add_space(16.0);
                    if ui
                        .add(egui::Button::new("Close").min_size(Vec2::new(110.0, 36.0)))
                        .clicked()
                    {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
    }

    fn render_permission_prompt(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::Frame::none()
            .fill(Color32::from_rgb(17, 25, 45))
            .stroke(Stroke::new(
                1.0_f32,
                Color32::from_rgba_unmultiplied(99, 102, 241, 100),
            ))
            .rounding(Rounding::same(12.0))
            .inner_margin(egui::Margin::same(18.0))
            .show(ui, |ui| {
                if let Some(sys) = &self.sys {
                    let sb_note = if sys.sandbox_enabled {
                        "Windows Sandbox VM: Ready"
                    } else if sys.sandbox_supported_by_edition && !sys.virtualization_enabled {
                        "Windows Sandbox VM: Enable CPU Virtualization (VT-x/AMD-V) in BIOS"
                    } else if sys.sandbox_supported_by_edition {
                        "Windows Sandbox VM: Will be enabled (restart required)"
                    } else {
                        "Deep Threat Shield & Risk Assessment Mode Ready"
                    };
                    ui.label(
                        RichText::new(format!("✓ {}  •  {}", sys.os_name, sb_note))
                            .size(12.0)
                            .color(Color32::from_rgb(147, 197, 253)),
                    );
                    ui.add_space(10.0);
                }

                ui.label(
                    RichText::new("Permission to Install Everything")
                        .size(16.0)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.add_space(6.0);

                if self.missing.is_empty() {
                    ui.label(
                        RichText::new(
                            "All required components (FFmpeg & Git) are already on your PC. GitEasy Setup will install GitEasy, create Desktop & Start Menu shortcuts, and add Explorer right-click integration.",
                        )
                        .size(12.5)
                        .color(Color32::from_rgb(203, 213, 225)),
                    );
                } else {
                    ui.label(
                        RichText::new(
                            "GitEasy requires the following missing components and will not work properly without them:",
                        )
                        .size(12.5)
                        .color(Color32::from_rgb(253, 230, 138)),
                    );
                    ui.add_space(6.0);
                    for comp in &self.missing {
                        ui.label(
                            RichText::new(format!("• {} — {}", comp.name, comp.reason))
                                .size(12.0)
                                .color(Color32::from_rgb(226, 232, 240)),
                        );
                    }
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "Setup will also install GitEasy, create Desktop & Start Menu shortcuts, and add Explorer right-click integration.",
                        )
                        .size(12.0)
                        .color(Color32::from_rgb(148, 163, 184)),
                    );
                }

                ui.add_space(16.0);
                ui.label(
                    RichText::new("Do you grant permission to install everything now?")
                        .size(13.0)
                        .strong()
                        .color(Color32::WHITE),
                );
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Install + Auto-Startup")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(16, 185, 129))
                            .min_size(Vec2::new(175.0, 38.0)),
                        )
                        .clicked()
                    {
                        self.begin_install(true);
                    }
                    ui.add_space(8.0);
                    if ui
                        .add(
                            egui::Button::new(
                                RichText::new("Install Only")
                                    .strong()
                                    .color(Color32::WHITE),
                            )
                            .fill(Color32::from_rgb(59, 130, 246))
                            .min_size(Vec2::new(125.0, 38.0)),
                        )
                        .clicked()
                    {
                        self.begin_install(false);
                    }
                    ui.add_space(8.0);
                    if ui
                        .add(egui::Button::new("Cancel").min_size(Vec2::new(80.0, 38.0)))
                        .clicked()
                    {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
            });
    }

    fn render_installing(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space(14.0);
            ui.add(egui::Spinner::new().size(34.0));
            ui.add_space(12.0);
            ui.label(
                RichText::new(&self.status_text)
                    .size(15.0)
                    .strong()
                    .color(Color32::WHITE),
            );
            ui.add_space(10.0);
            let lbl = if self.show_log {
                "Hide Details ▲"
            } else {
                "Show Details ▼"
            };
            if ui.small_button(lbl).clicked() {
                self.show_log = !self.show_log;
            }
        });

        if self.show_log {
            ui.add_space(8.0);
            egui::ScrollArea::vertical()
                .max_height(155.0)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.add_sized(
                        Vec2::new(ui.available_width(), 145.0),
                        egui::TextEdit::multiline(&mut self.log_text)
                            .font(egui::TextStyle::Monospace)
                            .interactive(false),
                    );
                });
        }
    }

    fn render_finished(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        egui::Frame::none()
            .fill(Color32::from_rgb(8, 36, 28))
            .stroke(Stroke::new(1.5_f32, Color32::from_rgb(16, 185, 129)))
            .rounding(Rounding::same(12.0))
            .inner_margin(egui::Margin::same(18.0))
            .show(ui, |ui| {
                ui.label(
                    RichText::new("✓ GitEasy is Ready!")
                        .size(19.0)
                        .strong()
                        .color(Color32::from_rgb(110, 231, 183)),
                );
                ui.add_space(6.0);
                if let Some(dir) = &self.installed_dir {
                    ui.label(
                        RichText::new(format!("Installed to: {}", dir.display()))
                            .size(12.0)
                            .color(Color32::from_rgb(203, 213, 225)),
                    );
                }

                if self.restart_required {
                    ui.add_space(12.0);
                    egui::Frame::none()
                        .fill(Color32::from_rgb(66, 32, 6))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(245, 158, 11)))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(egui::Margin::same(12.0))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("⚠ PC Restart Required")
                                    .strong()
                                    .size(14.0)
                                    .color(Color32::from_rgb(253, 230, 138)),
                            );
                            ui.add_space(4.0);
                            ui.label(
                                RichText::new(&self.restart_reason)
                                    .size(12.0)
                                    .color(Color32::from_rgb(254, 243, 199)),
                            );
                        });
                } else {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("No restart needed — you can launch GitEasy right now!")
                            .size(13.0)
                            .color(Color32::from_rgb(226, 232, 240)),
                    );
                }

                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    if self.restart_required {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Restart PC Now").strong().color(Color32::WHITE),
                                )
                                .fill(Color32::from_rgb(245, 158, 11))
                                .min_size(Vec2::new(145.0, 38.0)),
                            )
                            .clicked()
                        {
                            let _ = Command::new("shutdown").args(["/r", "/t", "5"]).spawn();
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        ui.add_space(8.0);
                        if ui
                            .add(egui::Button::new("Restart Later").min_size(Vec2::new(120.0, 38.0)))
                            .clicked()
                        {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    } else {
                        if ui
                            .add(
                                egui::Button::new(
                                    RichText::new("Launch GitEasy").strong().color(Color32::WHITE),
                                )
                                .fill(Color32::from_rgb(16, 185, 129))
                                .min_size(Vec2::new(145.0, 38.0)),
                            )
                            .clicked()
                        {
                            if let Some(dir) = &self.installed_dir {
                                let exe = dir.join("GitEasy.exe");
                                let _ = Command::new("explorer.exe").arg(exe).spawn();
                            }
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                        ui.add_space(8.0);
                        if ui
                            .add(egui::Button::new("Finish").min_size(Vec2::new(95.0, 38.0)))
                            .clicked()
                        {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                        }
                    }
                });
            });
    }

    fn render_failed(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, err: &str) {
        ui.label(
            RichText::new("Setup Failed")
                .size(18.0)
                .strong()
                .color(Color32::from_rgb(248, 113, 113)),
        );
        ui.add_space(8.0);
        ui.label(err);
        ui.add_space(12.0);
        if ui.button("Close").clicked() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

fn main() -> eframe::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("GitEasy Setup")
        .with_inner_size([560.0, 400.0])
        .with_resizable(false);

    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "GitEasy Setup",
        options,
        Box::new(|cc| Ok(Box::new(GitEasySetupApp::new(cc)))),
    )
}
