use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use eframe::egui;

use crate::core::discovery::{self, BinaryInfo, SigStatus};
use crate::core::{cache, patcher, process};
use crate::diagnostics::e2e::{self, E2eReport, Verdict};
use crate::diagnostics::log_watcher::{self, LogObservation};
use crate::diagnostics::{report, self_heal};
use crate::i18n::{self, tr, Lang, TextKey};
use crate::net::detector;
use crate::net::dns_forwarder::{self, DnsForwarderConfig, DnsForwarderHandle};
use crate::net::proxy::{self, ProxyHandle};
use crate::system::{conflicts, rollback, uac};
use crate::ui::{
    BG_CARD, BORDER_SUBTLE, COLOR_ACCENT, COLOR_GREEN, COLOR_MUTED, COLOR_RED, COLOR_YELLOW,
};

// ---------------------------------------------------------------------------
// UI Enums & Worker Messages
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Home,
    Diagnostics,
    Logs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UiNetMode {
    Auto,
    Vpn,
    Proxy,
    SmartDns,
}

struct DiagSnapshot {
    e2e: E2eReport,
    logs: LogObservation,
    binaries: Vec<BinaryInfo>,
}

fn collect_diag_snapshot(extra_path: Option<&Path>) -> DiagSnapshot {
    DiagSnapshot {
        e2e: e2e::run_e2e_diagnostics(),
        logs: log_watcher::inspect_latest_logs(),
        binaries: discovery::discover_binaries(extra_path).unwrap_or_default(),
    }
}

enum WorkerResult {
    DiagFinished {
        snapshot: Box<DiagSnapshot>,
        status_note: Option<String>,
    },
    ActionFinished {
        logs: Vec<String>,
        snapshot: Option<Box<DiagSnapshot>>,
        new_proxy: Option<ProxyHandle>,
        new_dns: Option<DnsForwarderHandle>,
        clear_active_services: bool,
        restart_antigravity_needed: bool,
    },
    ActionFailed {
        title: String,
        error: String,
        needs_uac: bool,
    },
}

// ---------------------------------------------------------------------------
// Application State
// ---------------------------------------------------------------------------

pub struct UnlockerApp {
    ctx: egui::Context,
    lang: Lang,
    tab: ActiveTab,

    // Worker channel
    tx: Sender<WorkerResult>,
    rx: Receiver<WorkerResult>,
    busy_label: Option<String>,

    // Diagnostics & Discovery state
    e2e_report: Option<E2eReport>,
    log_observation: Option<LogObservation>,
    binaries: Vec<BinaryInfo>,
    is_admin: bool,

    // Client block inputs
    manual_path: String,
    check_patch_on_start: bool,

    // Network block inputs
    selected_mode: UiNetMode,
    proxy_url_input: String,
    smartdns_doh_input: String,
    smartdns_ip_input: String,

    // Live handles for background relays started inside GUI
    active_proxy: Option<ProxyHandle>,
    active_dns: Option<DnsForwarderHandle>,

    // Session log & UI banners/modals
    session_logs: Vec<String>,
    show_rollback_confirm: bool,
    uac_banner_error: Option<String>,
    restart_antigravity_banner: bool,
    copied_notice: Option<String>,
}

impl UnlockerApp {
    pub fn new(ctx: egui::Context) -> Self {
        let (tx, rx) = mpsc::channel();
        let is_admin = uac::is_admin();
        let lang = i18n::load_or_detect_language();

        let mut app = Self {
            ctx,
            lang,
            tab: ActiveTab::Home,
            tx,
            rx,
            busy_label: None,
            e2e_report: None,
            log_observation: None,
            binaries: Vec::new(),
            is_admin,
            manual_path: String::new(),
            check_patch_on_start: true,
            selected_mode: UiNetMode::Auto,
            proxy_url_input: String::new(),
            smartdns_doh_input: "https://dns.google/dns-query".into(),
            smartdns_ip_input: String::new(),
            active_proxy: None,
            active_dns: None,
            session_logs: vec![format!(
                "Antigravity Unlocker Pro v{} ({}: {})",
                env!("CARGO_PKG_VERSION"),
                if cfg!(target_os = "linux") {
                    "Privilege"
                } else {
                    "UAC"
                },
                if is_admin {
                    if cfg!(target_os = "linux") {
                        "root"
                    } else {
                        "admin"
                    }
                } else {
                    "standard"
                }
            )],
            show_rollback_confirm: false,
            uac_banner_error: None,
            restart_antigravity_banner: false,
            copied_notice: None,
        };

        app.trigger_refresh();
        app
    }

    fn t(&self, key: TextKey) -> &'static str {
        tr(self.lang, key)
    }

    fn push_log(&mut self, msg: impl Into<String>) {
        self.session_logs.push(msg.into());
    }

    fn poll_worker(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            self.busy_label = None;
            match msg {
                WorkerResult::DiagFinished {
                    snapshot,
                    status_note,
                } => {
                    let unpatched = snapshot
                        .binaries
                        .iter()
                        .filter(|b| b.status == SigStatus::Original)
                        .count();
                    self.push_log(format!(
                        "[E2E] {} | {} | {}",
                        snapshot.e2e.verdict, snapshot.e2e.active_route, snapshot.logs.status
                    ));
                    if self.check_patch_on_start && unpatched > 0 {
                        self.push_log(format!(
                            "[Client] Unpatched binaries detected: {}",
                            unpatched
                        ));
                    }
                    if let Some(note) = status_note {
                        self.push_log(note);
                    }
                    self.e2e_report = Some(snapshot.e2e);
                    self.log_observation = Some(snapshot.logs);
                    self.binaries = snapshot.binaries;
                    self.ctx.request_repaint();
                }
                WorkerResult::ActionFinished {
                    logs,
                    snapshot,
                    new_proxy,
                    new_dns,
                    clear_active_services,
                    restart_antigravity_needed,
                } => {
                    self.uac_banner_error = None;
                    if restart_antigravity_needed {
                        self.restart_antigravity_banner = true;
                    }
                    if clear_active_services {
                        if let Some(p) = self.active_proxy.take() {
                            p.stop();
                        }
                        if let Some(d) = self.active_dns.take() {
                            d.stop();
                        }
                    }
                    if let Some(p) = new_proxy {
                        if let Some(old) = self.active_proxy.take() {
                            old.stop();
                        }
                        self.active_proxy = Some(p);
                    }
                    if let Some(d) = new_dns {
                        if let Some(old) = self.active_dns.take() {
                            old.stop();
                        }
                        self.active_dns = Some(d);
                    }
                    for line in logs {
                        self.push_log(line);
                    }
                    if let Some(snap) = snapshot {
                        self.e2e_report = Some(snap.e2e);
                        self.log_observation = Some(snap.logs);
                        self.binaries = snap.binaries;
                    }
                    self.ctx.request_repaint();
                }
                WorkerResult::ActionFailed {
                    title,
                    error,
                    needs_uac,
                } => {
                    if needs_uac && !self.is_admin {
                        self.uac_banner_error = Some(format!("{}: {}", title, error));
                    }
                    self.push_log(format!("ERROR [{}]: {}", title, error));
                    self.ctx.request_repaint();
                }
            }
        }
    }

    fn spawn_task<F>(&mut self, label: &str, f: F)
    where
        F: FnOnce() -> WorkerResult + Send + 'static,
    {
        if self.busy_label.is_some() {
            return;
        }
        self.busy_label = Some(label.to_string());
        self.copied_notice = None;
        let tx = self.tx.clone();
        let ctx = self.ctx.clone();
        thread::spawn(move || {
            let res = f();
            let _ = tx.send(res);
            ctx.request_repaint();
        });
    }

    fn trigger_refresh(&mut self) {
        let extra = self.manual_path_opt();
        let label = self.t(TextKey::BusyDiagnose).to_string();
        self.spawn_task(&label, move || {
            let snapshot = Box::new(collect_diag_snapshot(extra.as_deref()));
            WorkerResult::DiagFinished {
                snapshot,
                status_note: None,
            }
        });
    }

    fn trigger_scan_only(&mut self) {
        let extra = self.manual_path_opt();
        let label = self.t(TextKey::BusyScan).to_string();
        self.spawn_task(&label, move || {
            let snapshot = Box::new(collect_diag_snapshot(extra.as_deref()));
            let count = snapshot.binaries.len();
            WorkerResult::DiagFinished {
                snapshot,
                status_note: Some(format!("Scan finished, binaries found: {}", count)),
            }
        });
    }

    fn trigger_patch(&mut self) {
        let extra = self.manual_path_opt();
        let label = self.t(TextKey::BusyPatch).to_string();
        let err_no_bin = self.t(TextKey::ErrNoBinaries).to_string();
        let title = self.t(TextKey::TitlePatch).to_string();

        self.spawn_task(&label, move || {
            let binaries = match discovery::discover_binaries(extra.as_deref()) {
                Ok(b) => b,
                Err(e) => {
                    return WorkerResult::ActionFailed {
                        title,
                        error: format!("{:#}", e),
                        needs_uac: false,
                    };
                }
            };
            if binaries.is_empty() {
                return WorkerResult::ActionFailed {
                    title,
                    error: err_no_bin,
                    needs_uac: false,
                };
            }
            let mut logs = Vec::new();
            let mut restart_needed = false;
            match process::kill_all_target_processes() {
                Ok(n) if n > 0 => {
                    restart_needed = true;
                    logs.push(format!("Terminated Antigravity processes: {}", n));
                }
                Ok(_) => {}
                Err(e) => logs.push(format!("Warning killing processes: {:#}", e)),
            }
            for b in &binaries {
                match patcher::patch_binary(&b.path, false) {
                    Ok(res) => {
                        if !res.skipped {
                            restart_needed = true;
                        }
                        logs.push(format!("{} -> {}", b.path.display(), res.message));
                    }
                    Err(e) => logs.push(format!("Patch error {}: {:#}", b.path.display(), e)),
                }
            }
            let snapshot = Some(Box::new(collect_diag_snapshot(extra.as_deref())));
            WorkerResult::ActionFinished {
                logs,
                snapshot,
                new_proxy: None,
                new_dns: None,
                clear_active_services: false,
                restart_antigravity_needed: restart_needed,
            }
        });
    }

    fn trigger_apply_network(&mut self) {
        let mode = self.selected_mode;
        let proxy_url = self.proxy_url_input.trim().to_string();
        let doh_url = self.smartdns_doh_input.trim().to_string();
        let dns_ip = self.smartdns_ip_input.trim().to_string();
        let extra = self.manual_path_opt();
        let label = self.t(TextKey::BusyApplyNet).to_string();
        let err_proxy_empty = self.t(TextKey::ErrProxyEmpty).to_string();
        let t_vpn = self.t(TextKey::TitleNetVpn).to_string();
        let t_proxy = self.t(TextKey::TitleCustomProxy).to_string();
        let t_dns = self.t(TextKey::TitleSmartDns).to_string();

        self.spawn_task(&label, move || {
            let status = detector::full_net_status();
            let eff = match mode {
                UiNetMode::Auto => detector::select_auto_mode(&status),
                UiNetMode::Vpn => detector::NetMode::Vpn,
                UiNetMode::Proxy => detector::NetMode::Proxy,
                UiNetMode::SmartDns => detector::NetMode::SmartDns,
            };

            match eff {
                detector::NetMode::Vpn => match conflicts::apply_vpn_routing(&status) {
                    Ok(outcome) => WorkerResult::ActionFinished {
                        logs: outcome.logs,
                        snapshot: Some(Box::new(collect_diag_snapshot(extra.as_deref()))),
                        new_proxy: None,
                        new_dns: None,
                        clear_active_services: true,
                        restart_antigravity_needed: outcome.restart_needed,
                    },
                    Err(e) => WorkerResult::ActionFailed {
                        title: t_vpn,
                        error: format!("{:#}", e),
                        needs_uac: !uac::is_admin(),
                    },
                },
                detector::NetMode::Proxy => {
                    if proxy_url.is_empty() {
                        return WorkerResult::ActionFailed {
                            title: t_proxy,
                            error: err_proxy_empty,
                            needs_uac: false,
                        };
                    }
                    let mut cfg = match proxy::parse_proxy_url(&proxy_url) {
                        Ok(c) => c,
                        Err(e) => {
                            return WorkerResult::ActionFailed {
                                title: t_proxy,
                                error: format!("{:#}", e),
                                needs_uac: false,
                            };
                        }
                    };
                    cfg.local_port = 0;
                    match proxy::start_relay(&cfg) {
                        Ok((handle, port)) => {
                            let val = detector::ag_ls_proxy_value(port);
                            let no_proxy = detector::build_no_proxy_value(
                                std::env::var("NO_PROXY").ok().as_deref(),
                            );
                            if let Err(e) = detector::set_user_env("AG_LS_PROXY", &val) {
                                return WorkerResult::ActionFailed {
                                    title: "AG_LS_PROXY".into(),
                                    error: format!("{:#}", e),
                                    needs_uac: false,
                                };
                            }
                            let _ = detector::set_user_env("NO_PROXY", &no_proxy);
                            WorkerResult::ActionFinished {
                                logs: vec![
                                    format!(
                                        "Local HTTP CONNECT relay started on 127.0.0.1:{}",
                                        port
                                    ),
                                    format!("AG_LS_PROXY={} (NO_PROXY={})", val, no_proxy),
                                ],
                                snapshot: Some(Box::new(collect_diag_snapshot(extra.as_deref()))),
                                new_proxy: Some(handle),
                                new_dns: None,
                                clear_active_services: true,
                                restart_antigravity_needed: true,
                            }
                        }
                        Err(e) => WorkerResult::ActionFailed {
                            title: t_proxy,
                            error: format!("{:#}", e),
                            needs_uac: false,
                        },
                    }
                }
                detector::NetMode::SmartDns => {
                    let perm_label = if cfg!(target_os = "linux") {
                        "SmartDNS / systemd-resolved"
                    } else {
                        "SmartDNS / NRPT"
                    };
                    if let Err(e) = uac::require_admin(perm_label) {
                        return WorkerResult::ActionFailed {
                            title: t_dns,
                            error: format!("{:#}", e),
                            needs_uac: true,
                        };
                    }
                    let cfg = if !dns_ip.is_empty() {
                        DnsForwarderConfig {
                            doh_url: None,
                            upstream_dns: Some(dns_ip),
                            listen_port: 53,
                        }
                    } else {
                        let url = if doh_url.is_empty() {
                            "https://dns.google/dns-query".to_string()
                        } else {
                            doh_url
                        };
                        DnsForwarderConfig {
                            doh_url: Some(url),
                            upstream_dns: None,
                            listen_port: 53,
                        }
                    };

                    match dns_forwarder::start_forwarder(&cfg) {
                        Ok(handle) => {
                            let state = *handle.state.lock().unwrap();
                            WorkerResult::ActionFinished {
                                logs: vec![format!(
                                    "SmartDNS forwarder started with Dead-Man's Switch (state: {})",
                                    state
                                )],
                                snapshot: Some(Box::new(collect_diag_snapshot(extra.as_deref()))),
                                new_proxy: None,
                                new_dns: Some(handle),
                                clear_active_services: true,
                                restart_antigravity_needed: false,
                            }
                        }
                        Err(e) => WorkerResult::ActionFailed {
                            title: t_dns,
                            error: format!("{:#}", e),
                            needs_uac: false,
                        },
                    }
                }
            }
        });
    }

    fn trigger_self_heal(&mut self) {
        let extra = self.manual_path_opt();
        let label = self.t(TextKey::BusySelfHeal).to_string();
        let title = self.t(TextKey::TitleSelfHeal).to_string();

        self.spawn_task(&label, move || match self_heal::run_self_heal(false) {
            Ok(rep) => {
                let mut logs = rep.execution_log;
                if let Some(ref e2e_rep) = rep.final_e2e {
                    logs.push(format!(
                        "[Self-Heal] {} - {}",
                        e2e_rep.verdict, e2e_rep.reason
                    ));
                }
                let snapshot = if extra.is_none() {
                    if let Some(e2e_rep) = rep.final_e2e {
                        Box::new(DiagSnapshot {
                            e2e: e2e_rep,
                            logs: log_watcher::inspect_latest_logs(),
                            binaries: discovery::discover_binaries(None).unwrap_or_default(),
                        })
                    } else {
                        Box::new(collect_diag_snapshot(None))
                    }
                } else {
                    Box::new(collect_diag_snapshot(extra.as_deref()))
                };
                WorkerResult::ActionFinished {
                    logs,
                    snapshot: Some(snapshot),
                    new_proxy: None,
                    new_dns: None,
                    clear_active_services: false,
                    restart_antigravity_needed: rep.antigravity_restart_needed,
                }
            }
            Err(e) => WorkerResult::ActionFailed {
                title,
                error: format!("{:#}", e),
                needs_uac: !uac::is_admin(),
            },
        });
    }

    fn trigger_clear_cache(&mut self) {
        let extra = self.manual_path_opt();
        let label = self.t(TextKey::BusyClearCache).to_string();
        let title = self.t(TextKey::TitleClearCache).to_string();

        self.spawn_task(&label, move || match cache::clear_cache() {
            Ok(bytes) => WorkerResult::ActionFinished {
                logs: vec![format!(
                    "Session cache cleared: {}",
                    cache::format_bytes(bytes)
                )],
                snapshot: Some(Box::new(collect_diag_snapshot(extra.as_deref()))),
                new_proxy: None,
                new_dns: None,
                clear_active_services: false,
                restart_antigravity_needed: false,
            },
            Err(e) => WorkerResult::ActionFailed {
                title,
                error: format!("{:#}", e),
                needs_uac: false,
            },
        });
    }

    fn trigger_full_rollback(&mut self) {
        let extra = self.manual_path_opt();
        let label = self.t(TextKey::BusyRollback).to_string();
        let title = self.t(TextKey::TitleRollback).to_string();

        self.spawn_task(&label, move || match rollback::full_rollback() {
            Ok(logs) => WorkerResult::ActionFinished {
                logs,
                snapshot: Some(Box::new(collect_diag_snapshot(extra.as_deref()))),
                new_proxy: None,
                new_dns: None,
                clear_active_services: true,
                restart_antigravity_needed: true,
            },
            Err(e) => WorkerResult::ActionFailed {
                title,
                error: format!("{:#}", e),
                needs_uac: !uac::is_admin(),
            },
        });
    }

    fn trigger_kill_antigravity(&mut self) {
        let extra = self.manual_path_opt();
        self.spawn_task(
            "Closing Antigravity…",
            move || match process::kill_all_target_processes() {
                Ok(n) => WorkerResult::ActionFinished {
                    logs: vec![format!("Closed Antigravity processes: {}", n)],
                    snapshot: Some(Box::new(collect_diag_snapshot(extra.as_deref()))),
                    new_proxy: None,
                    new_dns: None,
                    clear_active_services: false,
                    restart_antigravity_needed: false,
                },
                Err(e) => WorkerResult::ActionFailed {
                    title: "Antigravity".into(),
                    error: format!("{:#}", e),
                    needs_uac: false,
                },
            },
        );
        self.restart_antigravity_banner = false;
    }

    fn manual_path_opt(&self) -> Option<PathBuf> {
        let p = self.manual_path.trim();
        if p.is_empty() {
            None
        } else {
            Some(PathBuf::from(p))
        }
    }
}

// ---------------------------------------------------------------------------
// eframe::App implementation
// ---------------------------------------------------------------------------

impl eframe::App for UnlockerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();

        egui::TopBottomPanel::top("header_panel")
            .frame(egui::Frame::none().inner_margin(egui::Margin::same(12.0)))
            .show(ctx, |ui| {
                self.render_status_card(ui);
                if self.uac_banner_error.is_some() && !self.is_admin {
                    ui.add_space(8.0);
                    self.render_uac_banner(ui);
                }
                if self.restart_antigravity_banner {
                    ui.add_space(8.0);
                    self.render_restart_banner(ui);
                }
                ui.add_space(10.0);
                self.render_tabs_bar(ui);
            });

        egui::CentralPanel::default()
            .frame(egui::Frame::none().inner_margin(egui::Margin::symmetric(12.0, 6.0)))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical().show(ui, |ui| match self.tab {
                    ActiveTab::Home => self.render_home_tab(ui),
                    ActiveTab::Diagnostics => self.render_diagnostics_tab(ui),
                    ActiveTab::Logs => self.render_logs_tab(ui),
                });
            });

        if self.show_rollback_confirm {
            self.render_rollback_modal(ctx);
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        if let Some(p) = self.active_proxy.take() {
            p.stop();
        }
        if let Some(d) = self.active_dns.take() {
            d.stop();
        }
    }
}

// ---------------------------------------------------------------------------
// Rendering sections
// ---------------------------------------------------------------------------

impl UnlockerApp {
    fn render_status_card(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let (title, accent, subtitle, needs_fix) = match &self.e2e_report {
            Some(rep) => {
                let title = i18n::format_verdict(lang, rep.verdict);
                match rep.verdict {
                    Verdict::Healthy => (
                        title,
                        COLOR_GREEN,
                        format!(
                            "{}: {}   |   {}: {}",
                            tr(lang, TextKey::RoutePrefix),
                            rep.active_route,
                            tr(lang, TextKey::ModelLogsPrefix),
                            self.log_observation
                                .as_ref()
                                .map(|l| i18n::format_log_status(lang, &l.status))
                                .unwrap_or_else(|| tr(lang, TextKey::CheckingEllipsis).into())
                        ),
                        false,
                    ),
                    Verdict::Warning => (
                        title,
                        COLOR_YELLOW,
                        i18n::format_verdict_reason(lang, rep),
                        true,
                    ),
                    Verdict::Error => (
                        title,
                        COLOR_RED,
                        i18n::format_verdict_reason(lang, rep),
                        true,
                    ),
                }
            }
            None => (
                tr(lang, TextKey::StatusChecking),
                COLOR_ACCENT,
                tr(lang, TextKey::StatusCheckingSubtitle).to_string(),
                false,
            ),
        };

        egui::Frame::none()
            .fill(BG_CARD)
            .stroke(egui::Stroke::new(1.5_f32, accent))
            .rounding(egui::Rounding::same(8.0))
            .inner_margin(egui::Margin::same(12.0))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    let (rect, _) =
                        ui.allocate_exact_size(egui::vec2(14.0, 14.0), egui::Sense::hover());
                    ui.painter().circle_filled(rect.center(), 6.5, accent);

                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new(title).size(17.0).strong().color(accent));
                            if let Some(ref busy) = self.busy_label {
                                ui.add_space(8.0);
                                ui.spinner();
                                ui.label(egui::RichText::new(busy).color(COLOR_MUTED).small());
                            }
                        });
                        ui.label(egui::RichText::new(subtitle).color(egui::Color32::LIGHT_GRAY));
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let busy = self.busy_label.is_some();
                        if ui
                            .add_enabled(!busy, egui::Button::new(tr(lang, TextKey::BtnRefresh)))
                            .clicked()
                        {
                            self.trigger_refresh();
                        }
                        if needs_fix
                            && ui
                                .add_enabled(
                                    !busy,
                                    egui::Button::new(
                                        egui::RichText::new(tr(lang, TextKey::BtnFixAuto))
                                            .color(egui::Color32::BLACK)
                                            .strong(),
                                    )
                                    .fill(accent),
                                )
                                .clicked()
                        {
                            self.trigger_self_heal();
                        }
                    });
                });
            });
    }

    fn render_uac_banner(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let err_detail = self.uac_banner_error.clone().unwrap_or_default();

        egui::Frame::none()
            .fill(COLOR_YELLOW.linear_multiply(0.12))
            .stroke(egui::Stroke::new(1.2_f32, COLOR_YELLOW))
            .rounding(egui::Rounding::same(6.0))
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new(tr(lang, TextKey::UacBannerTitle))
                                .color(COLOR_YELLOW)
                                .strong(),
                        );
                        ui.label(egui::RichText::new(tr(lang, TextKey::UacBannerDesc)).small());
                        if !err_detail.is_empty() {
                            ui.label(egui::RichText::new(err_detail).color(COLOR_MUTED).small());
                        }
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .button(
                                egui::RichText::new(tr(lang, TextKey::BtnRelaunchAdmin))
                                    .color(egui::Color32::BLACK)
                                    .strong(),
                            )
                            .clicked()
                        {
                            match uac::relaunch_as_admin() {
                                Ok(()) => std::process::exit(0),
                                Err(e) => self.push_log(format!("UAC error: {:#}", e)),
                            }
                        }
                    });
                });
            });
    }

    fn render_restart_banner(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        egui::Frame::none()
            .fill(COLOR_ACCENT.linear_multiply(0.14))
            .stroke(egui::Stroke::new(1.2_f32, COLOR_ACCENT))
            .rounding(egui::Rounding::same(6.0))
            .inner_margin(egui::Margin::same(10.0))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            egui::RichText::new(tr(lang, TextKey::RestartBannerTitle))
                                .color(COLOR_ACCENT)
                                .strong(),
                        );
                        ui.label(egui::RichText::new(tr(lang, TextKey::RestartBannerDesc)).small());
                    });

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("✕").clicked() {
                            self.restart_antigravity_banner = false;
                        }
                        if ui.button(tr(lang, TextKey::BtnKillAntigravity)).clicked() {
                            self.trigger_kill_antigravity();
                        }
                    });
                });
            });
    }

    fn render_tabs_bar(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, ActiveTab::Home, tr(lang, TextKey::TabHome));
            ui.selectable_value(
                &mut self.tab,
                ActiveTab::Diagnostics,
                tr(lang, TextKey::TabDiagnostics),
            );
            ui.selectable_value(&mut self.tab, ActiveTab::Logs, tr(lang, TextKey::TabLogs));

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                // Compact language switcher: EN | RU | 中文
                let prev_lang = self.lang;
                ui.selectable_value(&mut self.lang, Lang::Zh, "中文");
                ui.selectable_value(&mut self.lang, Lang::Ru, "RU");
                ui.selectable_value(&mut self.lang, Lang::En, "EN");
                if self.lang != prev_lang {
                    i18n::save_language(self.lang);
                }

                ui.separator();

                let role_text = if self.is_admin {
                    egui::RichText::new(tr(lang, TextKey::RoleAdmin))
                        .color(COLOR_GREEN)
                        .small()
                } else {
                    egui::RichText::new(tr(lang, TextKey::RoleUserNoUac))
                        .color(COLOR_MUTED)
                        .small()
                };
                ui.label(role_text);
            });
        });
        ui.separator();
    }

    fn render_home_tab(&mut self, ui: &mut egui::Ui) {
        let busy = self.busy_label.is_some();
        let lang = self.lang;

        // --- Block 1: Antigravity Client (full width) ---
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new(tr(lang, TextKey::ClientTitle))
                    .size(15.0)
                    .strong(),
            );
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!busy, egui::Button::new(tr(lang, TextKey::BtnPatchClient)))
                    .clicked()
                {
                    self.trigger_patch();
                }
                ui.checkbox(
                    &mut self.check_patch_on_start,
                    tr(lang, TextKey::ChkCheckPatchOnStart),
                );
            });

            ui.horizontal(|ui| {
                ui.label(tr(lang, TextKey::LabelManualPath));
                ui.add(
                    egui::TextEdit::singleline(&mut self.manual_path)
                        .hint_text(tr(lang, TextKey::HintManualPath))
                        .desired_width(360.0),
                );
                if ui
                    .add_enabled(!busy, egui::Button::new(tr(lang, TextKey::BtnScan)))
                    .clicked()
                {
                    self.trigger_scan_only();
                }
            });

            ui.add_space(4.0);
            if self.binaries.is_empty() {
                ui.label(
                    egui::RichText::new(tr(lang, TextKey::NoBinariesFound))
                        .color(COLOR_MUTED)
                        .small(),
                );
            } else {
                for b in &self.binaries {
                    ui.horizontal(|ui| {
                        let (badge_text, badge_color) = match b.status {
                            SigStatus::Patched => ("Patched", COLOR_GREEN),
                            SigStatus::Original => ("Original", COLOR_YELLOW),
                            SigStatus::PartiallyPatched => ("PartiallyPatched", COLOR_YELLOW),
                            SigStatus::UnknownSignature => ("UnknownSignature", COLOR_RED),
                        };
                        badge(ui, badge_text, badge_color);
                        if b.has_bak {
                            badge(ui, ".bak", COLOR_ACCENT);
                        }
                        ui.label(
                            egui::RichText::new(b.path.display().to_string())
                                .monospace()
                                .small(),
                        );
                    });
                }
            }
        });

        ui.add_space(10.0);

        // --- Block 2: Network (full width) ---
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new(tr(lang, TextKey::NetworkTitle))
                    .size(15.0)
                    .strong(),
            );
            ui.add_space(4.0);

            ui.horizontal_wrapped(|ui| {
                ui.radio_value(
                    &mut self.selected_mode,
                    UiNetMode::Auto,
                    tr(lang, TextKey::ModeAuto),
                );
                ui.radio_value(
                    &mut self.selected_mode,
                    UiNetMode::Vpn,
                    tr(lang, TextKey::ModeMyVpnTun),
                );
                ui.radio_value(
                    &mut self.selected_mode,
                    UiNetMode::Proxy,
                    tr(lang, TextKey::ModeCustomProxy),
                );
                ui.radio_value(
                    &mut self.selected_mode,
                    UiNetMode::SmartDns,
                    tr(lang, TextKey::ModeSmartDns),
                );
            });

            match self.selected_mode {
                UiNetMode::Auto => {
                    ui.label(
                        egui::RichText::new(tr(lang, TextKey::DescModeAuto))
                            .color(COLOR_MUTED)
                            .small(),
                    );
                }
                UiNetMode::Vpn => {
                    ui.label(
                        egui::RichText::new(tr(lang, TextKey::DescModeVpn))
                            .color(COLOR_MUTED)
                            .small(),
                    );
                }
                UiNetMode::Proxy => {
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, TextKey::LabelProxyUrl));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.proxy_url_input)
                                .hint_text(tr(lang, TextKey::HintProxyUrl))
                                .desired_width(340.0),
                        );
                    });
                }
                UiNetMode::SmartDns => {
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, TextKey::LabelDohUrl));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.smartdns_doh_input)
                                .desired_width(280.0),
                        );
                    });
                    ui.horizontal(|ui| {
                        ui.label(tr(lang, TextKey::LabelIpv4Dns));
                        ui.add(
                            egui::TextEdit::singleline(&mut self.smartdns_ip_input)
                                .hint_text(tr(lang, TextKey::HintIpv4Dns))
                                .desired_width(240.0),
                        );
                    });
                }
            }

            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        !busy,
                        egui::Button::new(tr(lang, TextKey::BtnApplySettings)),
                    )
                    .clicked()
                {
                    self.trigger_apply_network();
                }

                if self.active_proxy.is_some() {
                    badge(ui, tr(lang, TextKey::BadgeRelayActive), COLOR_GREEN);
                    if ui.button(tr(lang, TextKey::BtnStopProxy)).clicked() {
                        if let Some(p) = self.active_proxy.take() {
                            p.stop();
                        }
                        self.push_log("Local proxy relay stopped.");
                    }
                }
                if self.active_dns.is_some() {
                    badge(ui, tr(lang, TextKey::BadgeSmartDnsActive), COLOR_GREEN);
                    if ui.button(tr(lang, TextKey::BtnStopSmartDns)).clicked() {
                        if let Some(d) = self.active_dns.take() {
                            d.stop();
                        }
                        self.push_log(if cfg!(target_os = "linux") {
                            "SmartDNS forwarder stopped and systemd-resolved drop-in removed."
                        } else {
                            "SmartDNS forwarder stopped and NRPT rules removed."
                        });
                    }
                }
            });
        });

        ui.add_space(10.0);

        // --- Bottom Action Bar (full width) ---
        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                let heal_btn = egui::Button::new(
                    egui::RichText::new(tr(lang, TextKey::BtnSelfHealAccent))
                        .color(egui::Color32::WHITE)
                        .strong(),
                )
                .fill(COLOR_ACCENT);

                if ui.add_enabled(!busy, heal_btn).clicked() {
                    self.trigger_self_heal();
                }

                if ui
                    .add_enabled(!busy, egui::Button::new(tr(lang, TextKey::BtnClearCache)))
                    .clicked()
                {
                    self.trigger_clear_cache();
                }

                let rb_btn = egui::Button::new(
                    egui::RichText::new(tr(lang, TextKey::BtnFullRollback)).color(COLOR_RED),
                );
                if ui.add_enabled(!busy, rb_btn).clicked() {
                    self.show_rollback_confirm = true;
                }

                if !self.is_admin
                    && ui
                        .add_enabled(
                            !busy,
                            egui::Button::new(tr(lang, TextKey::BtnRelaunchAdmin)),
                        )
                        .clicked()
                {
                    match uac::relaunch_as_admin() {
                        Ok(()) => std::process::exit(0),
                        Err(e) => self.push_log(format!("UAC error: {:#}", e)),
                    }
                }
            });
        });
    }

    fn render_diagnostics_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        let Some(ref rep) = self.e2e_report else {
            ui.label(tr(lang, TextKey::DiagPending));
            return;
        };

        // 1. DNS / NRPT
        let step1_level = if !rep.dns_check.nrpt_conflict_detected
            && !rep.dns_check.hosts_conflict_detected
            && rep.dns_check.system_ok
        {
            DiagLevel::Ok
        } else if rep.dns_check.system_ok {
            DiagLevel::Warning
        } else {
            DiagLevel::Error
        };
        let step1_rec =
            if rep.dns_check.nrpt_conflict_detected || rep.dns_check.hosts_conflict_detected {
                Some(tr(lang, TextKey::DiagStep1Rec))
            } else {
                None
            };
        diag_card(
            ui,
            lang,
            tr(lang, TextKey::DiagStep1Title),
            step1_level,
            Some(rep.dns_check.latency_ms),
            &rep.dns_check.detail,
            step1_rec,
        );

        ui.add_space(8.0);

        // 2. TLS / HTTPS
        let tls_detail = if rep.tls_check.ok {
            format!(
                "HTTP {} | {}: {}{}",
                rep.tls_check.status_code.unwrap_or(0),
                tr(lang, TextKey::LabelServerHeader),
                rep.tls_check.server_header.as_deref().unwrap_or("?"),
                rep.tls_check
                    .via_proxy
                    .map(|p| format!(" (127.0.0.1:{})", p))
                    .unwrap_or_default()
            )
        } else {
            format!(
                "{} {}",
                tr(lang, TextKey::LabelErrorPrefix),
                rep.tls_check
                    .error
                    .as_deref()
                    .unwrap_or(tr(lang, TextKey::WordUnknown))
            )
        };
        diag_card(
            ui,
            lang,
            tr(lang, TextKey::DiagStep2Title),
            if rep.tls_check.ok {
                DiagLevel::Ok
            } else {
                DiagLevel::Error
            },
            Some(rep.tls_check.latency_ms),
            &tls_detail,
            if !rep.tls_check.ok {
                Some(tr(lang, TextKey::DiagStep2Rec))
            } else {
                None
            },
        );

        ui.add_space(8.0);

        // 3. Exit IP & IPv6
        let exit_detail = format!(
            "IP: {} | {}: {} | {}: {} | {}: {}",
            rep.exit_ip
                .ip
                .as_deref()
                .unwrap_or(tr(lang, TextKey::WordNotDetected)),
            tr(lang, TextKey::LabelCountry),
            rep.exit_ip.country.as_deref().unwrap_or("?"),
            tr(lang, TextKey::LabelOrg),
            rep.exit_ip.org.as_deref().unwrap_or("?"),
            tr(lang, TextKey::LabelIpv6Mismatch),
            if rep.exit_ip.ipv6_inconsistent {
                tr(lang, TextKey::WordYes)
            } else {
                tr(lang, TextKey::WordNo)
            }
        );
        let exit_ok =
            rep.exit_ip.country.as_deref() != Some("RU") && !rep.exit_ip.ipv6_inconsistent;
        let step3_level = if exit_ok && rep.exit_ip.ip.is_some() {
            DiagLevel::Ok
        } else if rep.exit_ip.country.as_deref() != Some("RU") {
            DiagLevel::Warning
        } else {
            DiagLevel::Error
        };
        let step3_rec = if rep.exit_ip.country.as_deref() == Some("RU") {
            Some(tr(lang, TextKey::DiagStep3RecRu))
        } else if rep.exit_ip.ipv6_inconsistent {
            Some(tr(lang, TextKey::DiagStep3RecIpv6))
        } else {
            None
        };
        diag_card(
            ui,
            lang,
            tr(lang, TextKey::DiagStep3Title),
            step3_level,
            Some(rep.exit_ip.latency_ms),
            &exit_detail,
            step3_rec,
        );

        ui.add_space(8.0);

        // 4. Patch & Conflicts (with full list of conflict items)
        let all_patched = !rep.patch_and_conflicts.binaries.is_empty()
            && rep
                .patch_and_conflicts
                .binaries
                .iter()
                .all(|b| b.status == SigStatus::Patched);
        let has_original = rep
            .patch_and_conflicts
            .binaries
            .iter()
            .any(|b| b.status == SigStatus::Original);
        let has_unknown = rep
            .patch_and_conflicts
            .binaries
            .iter()
            .any(|b| b.status == SigStatus::UnknownSignature);

        let mut pc_detail = format!(
            "{}: {} | {}: {} | {}: {}",
            tr(lang, TextKey::RoutePrefix),
            rep.active_route,
            tr(lang, TextKey::LabelBinaries),
            rep.patch_and_conflicts.binaries.len(),
            tr(lang, TextKey::LabelConflicts),
            if rep.patch_and_conflicts.conflicts.is_empty() {
                tr(lang, TextKey::DiagStep4NoConflicts).to_string()
            } else {
                rep.patch_and_conflicts.conflicts.len().to_string()
            }
        );
        if !rep.patch_and_conflicts.conflicts.is_empty() {
            pc_detail.push('\n');
            pc_detail.push_str(tr(lang, TextKey::DiagStep4ConflictsHeader));
            for c in &rep.patch_and_conflicts.conflicts {
                pc_detail.push_str(&format!("\n  • [{}] {}", c.category, c.description));
            }
        }

        let only_residual_conflicts = !rep.patch_and_conflicts.conflicts.is_empty()
            && rep
                .patch_and_conflicts
                .conflicts
                .iter()
                .all(|c| c.is_residual_only());

        let step4_level = if all_patched && rep.patch_and_conflicts.conflicts.is_empty() {
            DiagLevel::Ok
        } else if rep.patch_and_conflicts.conflicts.is_empty() || only_residual_conflicts {
            // Unpatched binary or leftover empty/residual data dir without active service -> Warning (not Error)
            DiagLevel::Warning
        } else {
            DiagLevel::Error
        };

        let step4_rec = if !rep.patch_and_conflicts.conflicts.is_empty() {
            Some(tr(lang, TextKey::DiagStep4RecFix))
        } else if rep.patch_and_conflicts.binaries.is_empty() {
            Some(tr(lang, TextKey::DiagStep4RecScan))
        } else if has_original {
            Some(tr(lang, TextKey::DiagStep4RecPatch))
        } else if has_unknown {
            Some(tr(lang, TextKey::DiagStep4RecUnknown))
        } else {
            None
        };

        diag_card(
            ui,
            lang,
            tr(lang, TextKey::DiagStep4Title),
            step4_level,
            None,
            &pc_detail,
            step4_rec,
        );

        ui.add_space(8.0);

        // 5. Passive Log Watcher
        if let Some(ref logs) = self.log_observation {
            let step5_level = match logs.status {
                log_watcher::ModelLogStatus::ModelResponded { .. } => DiagLevel::Ok,
                log_watcher::ModelLogStatus::HealedAwaitingRestart
                | log_watcher::ModelLogStatus::NoRecentActivity => DiagLevel::Info,
                log_watcher::ModelLogStatus::RegionBlockedIp400
                | log_watcher::ModelLogStatus::AccountIneligible403 => DiagLevel::Warning,
                log_watcher::ModelLogStatus::NetworkOrDnsError
                | log_watcher::ModelLogStatus::ProxyBadGateway502 => DiagLevel::Error,
            };
            let log_detail = format!(
                "{}{}",
                i18n::format_log_status(lang, &logs.status),
                logs.log_file
                    .as_ref()
                    .map(|p| format!(" ({})", p.display()))
                    .unwrap_or_default()
            );
            let rec_str = i18n::format_log_recommendation(lang, &logs.status);
            diag_card(
                ui,
                lang,
                tr(lang, TextKey::DiagStep5Title),
                step5_level,
                None,
                &log_detail,
                Some(&rec_str),
            );
        }
    }

    fn render_logs_tab(&mut self, ui: &mut egui::Ui) {
        let lang = self.lang;
        ui.horizontal(|ui| {
            if ui.button(tr(lang, TextKey::BtnCopySafeReport)).clicked() {
                if let (Some(rep), Some(logs)) = (&self.e2e_report, &self.log_observation) {
                    let safe = report::generate_safe_report(rep, logs);
                    ui.ctx().copy_text(safe);
                    self.copied_notice = Some(tr(lang, TextKey::CopiedSafeOk).into());
                } else {
                    self.copied_notice = Some(tr(lang, TextKey::CopiedWaitDiag).into());
                }
            }
            if ui.button(tr(lang, TextKey::BtnClearLogs)).clicked() {
                self.session_logs.clear();
            }
        });

        if let Some(ref note) = self.copied_notice {
            ui.label(egui::RichText::new(note).color(COLOR_GREEN).small());
        }

        ui.add_space(6.0);

        card_frame().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            for line in &self.session_logs {
                ui.label(egui::RichText::new(line).monospace().small());
            }
        });
    }

    fn render_rollback_modal(&mut self, ctx: &egui::Context) {
        let lang = self.lang;
        egui::Window::new(tr(lang, TextKey::RollbackModalTitle))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_width(430.0);
                ui.label(tr(lang, TextKey::RollbackModalIntro));
                ui.add_space(4.0);
                ui.label(tr(lang, TextKey::RollbackBullet1));
                ui.label(tr(lang, TextKey::RollbackBullet2));
                ui.label(tr(lang, TextKey::RollbackBullet3));
                ui.label(tr(lang, TextKey::RollbackBullet4));
                ui.label(tr(lang, TextKey::RollbackBullet5));
                ui.add_space(10.0);

                ui.horizontal(|ui| {
                    if ui
                        .button(
                            egui::RichText::new(tr(lang, TextKey::BtnConfirmRollback))
                                .color(COLOR_RED)
                                .strong(),
                        )
                        .clicked()
                    {
                        self.show_rollback_confirm = false;
                        self.trigger_full_rollback();
                    }
                    if ui.button(tr(lang, TextKey::BtnCancel)).clicked() {
                        self.show_rollback_confirm = false;
                    }
                });
            });
    }
}

// ---------------------------------------------------------------------------
// UI Helpers
// ---------------------------------------------------------------------------

fn card_frame() -> egui::Frame {
    egui::Frame::none()
        .fill(BG_CARD)
        .stroke(egui::Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(egui::Rounding::same(8.0))
        .inner_margin(egui::Margin::same(12.0))
}

fn badge(ui: &mut egui::Ui, text: &str, color: egui::Color32) {
    egui::Frame::none()
        .fill(color.linear_multiply(0.18))
        .stroke(egui::Stroke::new(1.0_f32, color))
        .rounding(egui::Rounding::same(4.0))
        .inner_margin(egui::Margin::symmetric(6.0, 2.0))
        .show(ui, |ui| {
            ui.label(egui::RichText::new(text).color(color).small().strong());
        });
}

#[derive(Clone, Copy)]
enum DiagLevel {
    Ok,
    Info,
    Warning,
    Error,
}

fn diag_card(
    ui: &mut egui::Ui,
    lang: Lang,
    title: &str,
    level: DiagLevel,
    latency_ms: Option<u64>,
    detail: &str,
    recommendation: Option<&str>,
) {
    let (badge_text, color) = match level {
        DiagLevel::Ok => (tr(lang, TextKey::BadgeOk), COLOR_GREEN),
        DiagLevel::Info => (tr(lang, TextKey::BadgeInfo), COLOR_ACCENT),
        DiagLevel::Warning => (tr(lang, TextKey::BadgeWarning), COLOR_YELLOW),
        DiagLevel::Error => (tr(lang, TextKey::BadgeError), COLOR_RED),
    };

    card_frame().show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(title).strong());
            badge(ui, badge_text, color);
            if let Some(ms) = latency_ms {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        egui::RichText::new(format!("{} ms", ms))
                            .color(COLOR_MUTED)
                            .small(),
                    );
                });
            }
        });
        ui.label(detail);
        if let Some(rec) = recommendation {
            ui.label(
                egui::RichText::new(format!("{} {}", tr(lang, TextKey::LabelRecPrefix), rec))
                    .color(color)
                    .small(),
            );
        }
    });
}
