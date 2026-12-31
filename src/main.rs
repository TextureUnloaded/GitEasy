#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod analyzer;
mod downloader;
mod history;
mod installer;
mod license;
mod os_check;
mod quarantine;
mod sandbox;
mod scanner;
mod ui;
mod wallpaper;

use eframe::egui;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use ui::GitEasyApp;

const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

fn load_window_icon() -> Option<egui::IconData> {
    let img = image::load_from_memory(APP_ICON_PNG).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
}

fn log_crash(msg: &str) {
    if let Some(base) = dirs::data_local_dir() {
        let dir = base.join("GitEasy");
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(dir.join("crash.log"), msg);
    }
}

fn main() -> eframe::Result<()> {
    std::panic::set_hook(Box::new(|info| {
        log_crash(&format!("GitEasy panic:\n{}\n", info));
    }));

    let initial_target = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .filter(|p| p.exists());

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("GitEasy")
        .with_inner_size([760.0, 540.0])
        .with_min_inner_size([600.0, 440.0]);

    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    let res = eframe::run_native(
        "GitEasy",
        options,
        Box::new(move |cc| Ok(Box::new(GitEasyApp::new(cc, initial_target)))),
    );

    if let Err(ref e) = res {
        log_crash(&format!("eframe error: {}\n", e));
    }
    res
}
