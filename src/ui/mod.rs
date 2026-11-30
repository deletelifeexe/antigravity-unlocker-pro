pub mod app;

use std::path::Path;

use anyhow::{anyhow, Result};
use eframe::egui;

// ---------------------------------------------------------------------------
// Theme palette
// ---------------------------------------------------------------------------

pub const BG_CARD: egui::Color32 = egui::Color32::from_rgb(28, 31, 38);
pub const BG_PANEL: egui::Color32 = egui::Color32::from_rgb(20, 22, 27);
pub const BORDER_SUBTLE: egui::Color32 = egui::Color32::from_rgb(52, 58, 70);

pub const COLOR_GREEN: egui::Color32 = egui::Color32::from_rgb(46, 204, 113);
pub const COLOR_YELLOW: egui::Color32 = egui::Color32::from_rgb(241, 196, 15);
pub const COLOR_RED: egui::Color32 = egui::Color32::from_rgb(231, 76, 60);
pub const COLOR_ACCENT: egui::Color32 = egui::Color32::from_rgb(66, 133, 244);
pub const COLOR_MUTED: egui::Color32 = egui::Color32::from_rgb(154, 162, 175);

// ---------------------------------------------------------------------------
// Launch entry point
// ---------------------------------------------------------------------------

pub fn launch_gui() -> Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([900.0, 720.0])
            .with_min_inner_size([740.0, 580.0])
            .with_title("Antigravity Unlocker Pro"),
        ..Default::default()
    };

    eframe::run_native(
        "Antigravity Unlocker Pro",
        options,
        Box::new(|cc| {
            configure_fonts(&cc.egui_ctx);
            configure_dark_theme(&cc.egui_ctx);
            Ok(Box::new(app::UnlockerApp::new(cc.egui_ctx.clone())))
        }),
    )
    .map_err(|e| anyhow!("Failed to start GUI: {}", e))?;

    Ok(())
}

/// Load system fonts covering Latin, Cyrillic and CJK so EN, RU, and ZH render cleanly
/// on both Windows (`segoeui.ttf` / `msyh.ttc`) and Linux (`NotoSans` / `DejaVuSans` / `NotoSansCJK`).
fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    #[cfg(target_os = "windows")]
    let latin_cyr_candidates: &[&str] = &[
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
    ];
    #[cfg(target_os = "windows")]
    let cjk_candidates: &[&str] = &[
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
    ];

    #[cfg(target_os = "linux")]
    let latin_cyr_candidates: &[&str] = &[
        "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/noto/NotoSans-Regular.ttf",
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf",
        "/usr/share/fonts/liberation/LiberationSans-Regular.ttf",
    ];
    #[cfg(target_os = "linux")]
    let cjk_candidates: &[&str] = &[
        "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    ];

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    let latin_cyr_candidates: &[&str] = &[];
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    let cjk_candidates: &[&str] = &[];

    let mut insert_pos = 0usize;

    if let Some(bytes) = latin_cyr_candidates
        .iter()
        .find_map(|p| std::fs::read(Path::new(p)).ok())
    {
        fonts.font_data.insert(
            "system_latin_cyr".to_owned(),
            egui::FontData::from_owned(bytes),
        );
        if let Some(prop) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            prop.insert(insert_pos, "system_latin_cyr".to_owned());
            insert_pos += 1;
        }
        if let Some(mono) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            mono.push("system_latin_cyr".to_owned());
        }
    }

    if let Some(bytes) = cjk_candidates
        .iter()
        .find_map(|p| std::fs::read(Path::new(p)).ok())
    {
        fonts
            .font_data
            .insert("system_cjk".to_owned(), egui::FontData::from_owned(bytes));
        if let Some(prop) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            prop.insert(insert_pos, "system_cjk".to_owned());
        }
        if let Some(mono) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            mono.push("system_cjk".to_owned());
        }
    }

    ctx.set_fonts(fonts);
}

/// Apply clean dark theme styling.
fn configure_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_PANEL;
    visuals.window_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = egui::Stroke::new(1.0_f32, BORDER_SUBTLE);
    visuals.widgets.inactive.bg_fill = egui::Color32::from_rgb(40, 44, 54);
    visuals.widgets.hovered.bg_fill = egui::Color32::from_rgb(54, 60, 74);
    visuals.widgets.active.bg_fill = COLOR_ACCENT;
    visuals.selection.bg_fill = COLOR_ACCENT.linear_multiply(0.5);

    let rounding = egui::Rounding::same(6.0);
    visuals.window_rounding = egui::Rounding::same(8.0);
    visuals.widgets.noninteractive.rounding = rounding;
    visuals.widgets.inactive.rounding = rounding;
    visuals.widgets.hovered.rounding = rounding;
    visuals.widgets.active.rounding = rounding;

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 8.0);
    style.spacing.button_padding = egui::vec2(12.0, 6.0);
    ctx.set_style(style);
}
