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

/// Load Windows system fonts covering Latin, Cyrillic (`segoeui.ttf` / `arial.ttf` / `tahoma.ttf`)
/// and CJK (`msyh.ttc` / `simhei.ttf` / `simsun.ttc`) so EN, RU, and ZH render cleanly.
fn configure_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();

    let latin_cyr_candidates = [
        r"C:\Windows\Fonts\segoeui.ttf",
        r"C:\Windows\Fonts\arial.ttf",
        r"C:\Windows\Fonts\tahoma.ttf",
    ];
    let cjk_candidates = [
        r"C:\Windows\Fonts\msyh.ttc",
        r"C:\Windows\Fonts\simhei.ttf",
        r"C:\Windows\Fonts\simsun.ttc",
    ];

    let mut insert_pos = 0usize;

    if let Some(bytes) = latin_cyr_candidates
        .iter()
        .find_map(|p| std::fs::read(Path::new(p)).ok())
    {
        fonts.font_data.insert(
            "windows_latin_cyr".to_owned(),
            egui::FontData::from_owned(bytes),
        );
        if let Some(prop) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            prop.insert(insert_pos, "windows_latin_cyr".to_owned());
            insert_pos += 1;
        }
        if let Some(mono) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            mono.push("windows_latin_cyr".to_owned());
        }
    }

    if let Some(bytes) = cjk_candidates
        .iter()
        .find_map(|p| std::fs::read(Path::new(p)).ok())
    {
        fonts
            .font_data
            .insert("windows_cjk".to_owned(), egui::FontData::from_owned(bytes));
        if let Some(prop) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            prop.insert(insert_pos, "windows_cjk".to_owned());
        }
        if let Some(mono) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            mono.push("windows_cjk".to_owned());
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
