use eframe::egui::{self, Color32, ColorImage, Pos2, Rect, TextureHandle, TextureOptions};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

const VIDEO_W: usize = 960;
const VIDEO_H: usize = 540;
const VIDEO_FRAME_BYTES: usize = VIDEO_W * VIDEO_H * 3;

fn default_strict_sandbox() -> bool {
    // On Pro/Enterprise with Windows Sandbox available, require VM; on Home, use Heavy Deep-Code Scan + Risk Assessment
    crate::sandbox::has_windows_sandbox()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WallpaperConfig {
    pub wallpaper_path: Option<String>,
    pub dim_opacity: f32,
    #[serde(default = "default_strict_sandbox")]
    pub require_windows_sandbox: bool,
    #[serde(default)]
    pub last_os: Option<String>,
}

impl Default for WallpaperConfig {
    fn default() -> Self {
        Self {
            wallpaper_path: None,
            dim_opacity: 0.52,
            require_windows_sandbox: default_strict_sandbox(),
            last_os: None,
        }
    }
}

fn config_path() -> PathBuf {
    let base = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from("."));
    let dir = base.join("GitEasy");
    let _ = fs::create_dir_all(&dir);
    dir.join("config.json")
}

pub fn load_config() -> WallpaperConfig {
    fs::read_to_string(config_path())
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

pub fn save_config(cfg: &WallpaperConfig) {
    if let Ok(json) = serde_json::to_string_pretty(cfg) {
        let _ = fs::write(config_path(), json);
    }
}

pub fn is_video_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_lowercase())
        .unwrap_or_default();
    matches!(ext.as_str(), "mp4" | "mov" | "webm" | "mkv" | "avi" | "m4v")
}

pub struct WallpaperEngine {
    pub config: WallpaperConfig,
    texture: Option<TextureHandle>,
    latest_frame: Arc<Mutex<Option<ColorImage>>>,
    stop_flag: Arc<AtomicBool>,
    ffmpeg_child: Arc<Mutex<Option<Child>>>,
    pub is_playing_video: bool,
    pub status_message: Option<String>,
}

impl WallpaperEngine {
    pub fn new() -> Self {
        let config = load_config();
        let mut engine = Self {
            config: config.clone(),
            texture: None,
            latest_frame: Arc::new(Mutex::new(None)),
            stop_flag: Arc::new(AtomicBool::new(false)),
            ffmpeg_child: Arc::new(Mutex::new(None)),
            is_playing_video: false,
            status_message: None,
        };
        if let Some(ref p) = config.wallpaper_path {
            let path = PathBuf::from(p);
            if path.exists() {
                let _ = engine.load_wallpaper(&path, false);
            }
        }
        engine
    }

    pub fn stop_video(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Ok(mut guard) = self.ffmpeg_child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        self.is_playing_video = false;
    }

    pub fn clear_wallpaper(&mut self) {
        self.stop_video();
        self.texture = None;
        if let Ok(mut guard) = self.latest_frame.lock() {
            *guard = None;
        }
        self.config.wallpaper_path = None;
        self.status_message = None;
        save_config(&self.config);
    }

    pub fn set_dim_opacity(&mut self, value: f32) {
        self.config.dim_opacity = value.clamp(0.15, 0.90);
        save_config(&self.config);
    }

    pub fn load_wallpaper(&mut self, path: &Path, persist: bool) -> Result<(), String> {
        if !path.exists() {
            return Err(format!("Wallpaper file not found: {}", path.display()));
        }
        self.stop_video();
        self.texture = None;
        self.status_message = None;

        if is_video_path(path) {
            self.start_video_stream(path)?;
        } else {
            let img = image::open(path)
                .map_err(|e| format!("Could not load image wallpaper: {}", e))?
                .to_rgba8();
            let size = [img.width() as usize, img.height() as usize];
            let pixels = img.into_raw();
            let color_img = ColorImage::from_rgba_unmultiplied(size, &pixels);
            if let Ok(mut guard) = self.latest_frame.lock() {
                *guard = Some(color_img);
            }
        }

        if persist {
            self.config.wallpaper_path = Some(path.display().to_string());
            save_config(&self.config);
        }
        Ok(())
    }

    fn start_video_stream(&mut self, path: &Path) -> Result<(), String> {
        let ffmpeg_bin = which::which("ffmpeg").map_err(|_| {
            "FFmpeg is required for .mp4 video wallpapers. Install FFmpeg (macOS: `brew install ffmpeg`, Windows: `winget install Gyan.FFmpeg`) or select a PNG/JPG image."
                .to_string()
        })?;

        self.stop_flag = Arc::new(AtomicBool::new(false));
        let stop = Arc::clone(&self.stop_flag);
        let frame_slot = Arc::clone(&self.latest_frame);
        let child_slot = Arc::clone(&self.ffmpeg_child);

        let vf = format!(
            "scale={}:{}:force_original_aspect_ratio=increase,crop={}:{},fps=24",
            VIDEO_W, VIDEO_H, VIDEO_W, VIDEO_H
        );

        let mut cmd = Command::new(ffmpeg_bin);
        cmd.args([
            "-stream_loop",
            "-1",
            "-re",
            "-i",
            &path.display().to_string(),
            "-vf",
            &vf,
            "-f",
            "rawvideo",
            "-pix_fmt",
            "rgb24",
            "-v",
            "quiet",
            "pipe:1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x08000000;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to start FFmpeg for .mp4 wallpaper: {}", e))?;

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Failed to capture FFmpeg video stream.".to_string())?;

        if let Ok(mut guard) = child_slot.lock() {
            *guard = Some(child);
        }
        self.is_playing_video = true;

        thread::spawn(move || {
            let mut buf = vec![0u8; VIDEO_FRAME_BYTES];
            while !stop.load(Ordering::Relaxed) {
                if stdout.read_exact(&mut buf).is_err() {
                    break;
                }
                let color_img = ColorImage::from_rgb([VIDEO_W, VIDEO_H], &buf);
                if let Ok(mut guard) = frame_slot.lock() {
                    *guard = Some(color_img);
                }
            }
        });

        Ok(())
    }

    /// Paint the active wallpaper (live .mp4, static image, or procedural Aurora) behind the entire UI.
    pub fn paint_background(&mut self, ctx: &egui::Context) {
        // Upload any newly decoded frame to GPU texture
        if let Ok(mut guard) = self.latest_frame.lock() {
            if let Some(frame) = guard.take() {
                if let Some(tex) = &mut self.texture {
                    tex.set(frame, TextureOptions::LINEAR);
                } else {
                    self.texture =
                        Some(ctx.load_texture("custom_wallpaper", frame, TextureOptions::LINEAR));
                }
            }
        }

        let screen_rect = ctx.screen_rect();
        let painter = ctx.layer_painter(egui::LayerId::background());

        if let Some(tex) = &self.texture {
            // Aspect-fill (cover) calculation so wallpaper never stretches
            let tex_size = tex.size_vec2();
            let scale = (screen_rect.width() / tex_size.x).max(screen_rect.height() / tex_size.y);
            let draw_size = tex_size * scale;
            let offset = (screen_rect.size() - draw_size) * 0.5;
            let draw_rect = Rect::from_min_size(screen_rect.min + offset, draw_size);

            painter.image(
                tex.id(),
                draw_rect,
                Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
                Color32::WHITE,
            );
        } else {
            // Built-in animated cyber-aurora wallpaper when no custom .mp4/image is set
            Self::paint_aurora_fallback(&painter, screen_rect, ctx.input(|i| i.time));
        }

        // Frosted dark dim overlay so glassmorphic cards and text stay crisp
        let alpha = (self.config.dim_opacity * 255.0).round() as u8;
        painter.rect_filled(
            screen_rect,
            0.0,
            Color32::from_rgba_unmultiplied(8, 12, 24, alpha),
        );
    }

    fn paint_aurora_fallback(painter: &egui::Painter, rect: Rect, time: f64) {
        painter.rect_filled(rect, 0.0, Color32::from_rgb(7, 11, 22));

        let t = time as f32;
        let w = rect.width();
        let h = rect.height();

        // Three slowly drifting neon aurora orbs
        let orbs = [
            (
                Pos2::new(
                    rect.min.x + w * (0.25 + 0.14 * (t * 0.35).sin()),
                    rect.min.y + h * (0.28 + 0.10 * (t * 0.27).cos()),
                ),
                w.max(h) * 0.42,
                Color32::from_rgba_unmultiplied(59, 130, 246, 46), // electric blue
            ),
            (
                Pos2::new(
                    rect.min.x + w * (0.75 + 0.12 * (t * 0.29 + 1.5).cos()),
                    rect.min.y + h * (0.35 + 0.14 * (t * 0.31).sin()),
                ),
                w.max(h) * 0.44,
                Color32::from_rgba_unmultiplied(139, 92, 246, 44), // neon violet
            ),
            (
                Pos2::new(
                    rect.min.x + w * (0.52 + 0.16 * (t * 0.22 + 3.0).sin()),
                    rect.min.y + h * (0.78 + 0.08 * (t * 0.25).cos()),
                ),
                w.max(h) * 0.40,
                Color32::from_rgba_unmultiplied(16, 185, 129, 34), // emerald glow
            ),
        ];

        for (center, radius, color) in orbs {
            // Layered soft glow circles
            for step in 0..4 {
                let frac = 1.0 - (step as f32 * 0.22);
                let a = (color.a() as f32 * (0.45 + step as f32 * 0.22)).min(255.0) as u8;
                let c = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), a);
                painter.circle_filled(center, radius * frac, c);
            }
        }

        // Subtle futuristic perspective grid lines
        let grid_color = Color32::from_rgba_unmultiplied(148, 163, 184, 14);
        let spacing = 48.0;
        let mut x = rect.min.x;
        while x < rect.max.x {
            painter.line_segment(
                [Pos2::new(x, rect.min.y), Pos2::new(x, rect.max.y)],
                egui::Stroke::new(1.0_f32, grid_color),
            );
            x += spacing;
        }
        let mut y = rect.min.y;
        while y < rect.max.y {
            painter.line_segment(
                [Pos2::new(rect.min.x, y), Pos2::new(rect.max.x, y)],
                egui::Stroke::new(1.0_f32, grid_color),
            );
            y += spacing;
        }
    }
}

impl Drop for WallpaperEngine {
    fn drop(&mut self) {
        self.stop_video();
    }
}
