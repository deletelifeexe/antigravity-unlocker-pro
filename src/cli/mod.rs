use std::path::PathBuf;

use anyhow::Result;
use clap::{Parser, Subcommand, ValueEnum};

use crate::core::{cache, discovery, patcher, process};
use crate::diagnostics::{e2e, log_watcher, report, self_heal};
use crate::net::{detector, dns_forwarder, hosts, nrpt, proxy};
use crate::system::{conflicts, rollback, service, uac};

#[derive(Parser)]
#[command(
    name = "antigravity-unlocker-pro",
    version,
    about = "Open-source tool for stable Google Antigravity usage from Russia",
    long_about = None,
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Scan for all Antigravity installations and report their status (read-only).
    Scan {
        /// Also search in this directory.
        #[arg(long)]
        path: Option<PathBuf>,
    },

    /// Patch Antigravity binaries to bypass the account region check.
    Patch {
        /// Only show what would be done, without modifying any files.
        #[arg(long)]
        dry_run: bool,
        /// Also search in this directory.
        #[arg(long)]
        path: Option<PathBuf>,
    },

    /// Restore original Antigravity binaries from .bak backups.
    RollbackFiles,

    /// Clear cached sessions / V8 code cache (does not touch settings or extensions).
    ClearCache {
        /// Only show what would be deleted, without removing anything.
        #[arg(long)]
        dry_run: bool,
    },

    /// Show current network status: TUN/FakeIP, proxy ports, NRPT, hosts, IPv6 (read-only).
    NetStatus,

    /// Detect and clean conflicting NRPT rules, hosts entries, and third-party unlocker traces.
    CleanConflicts {
        /// Only show what would be fixed, without modifying anything.
        #[arg(long, default_value_t = true)]
        dry_run: bool,
        /// Actually apply the fixes (overrides --dry-run).
        #[arg(long)]
        apply: bool,
    },

    /// Apply a network configuration mode for Antigravity.
    Apply {
        /// Network mode to use.
        #[arg(long, value_enum)]
        mode: CliNetMode,
        /// Proxy URL for 'proxy' mode (e.g. http://user:pass@host:port).
        #[arg(long)]
        proxy_url: Option<String>,
        /// DoH URL for 'smartdns' mode (e.g. https://dns.google/dns-query).
        #[arg(long)]
        doh: Option<String>,
        /// Upstream DNS IP for 'smartdns' mode (e.g. 8.8.8.8).
        #[arg(long)]
        dns: Option<String>,
        /// Install and run as a background Windows Scheduled Task (for proxy/smartdns).
        #[arg(long)]
        background: bool,
    },

    /// Full system rollback: files + network + service + AG_LS_PROXY.
    Rollback,

    /// Compact summary: overall verdict, patch status, active route, and model log status (read-only).
    Status,

    /// Run full 5-step E2E diagnostics and inspect latest Antigravity logs (read-only).
    Diagnose {
        /// Print a sanitized diagnostic report safe for sharing (masks usernames, IPs, tokens).
        #[arg(long)]
        export_safe: bool,
    },

    /// One-click Self-Heal: clean conflicts, patch Original binaries, and configure optimal routing.
    Fix {
        /// Show the planned actions without modifying files or network settings.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub enum CliNetMode {
    Auto,
    Vpn,
    Proxy,
    #[value(name = "smartdns")]
    SmartDns,
}

pub fn run() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan { path } => cmd_scan(path.as_deref()),
        Commands::Patch { dry_run, path } => cmd_patch(dry_run, path.as_deref()),
        Commands::RollbackFiles => cmd_rollback_files(),
        Commands::ClearCache { dry_run } => cmd_clear_cache(dry_run),
        Commands::NetStatus => cmd_net_status(),
        Commands::CleanConflicts { dry_run, apply } => cmd_clean_conflicts(!apply && dry_run),
        Commands::Apply {
            mode,
            proxy_url,
            doh,
            dns,
            background,
        } => cmd_apply(mode, proxy_url, doh, dns, background),
        Commands::Rollback => cmd_rollback(),
        Commands::Status => cmd_status(),
        Commands::Diagnose { export_safe } => cmd_diagnose(export_safe),
        Commands::Fix { dry_run } => cmd_fix(dry_run),
    }
}

// ===================================================================
// Stage 1 commands (preserved from Этап 1)
// ===================================================================

fn cmd_scan(extra_path: Option<&std::path::Path>) -> Result<()> {
    println!("=== Antigravity Unlocker Pro — Scan ===\n");

    let binaries = discovery::discover_binaries(extra_path)?;

    if binaries.is_empty() {
        println!("No Antigravity binaries found.");
    } else {
        println!("Found {} binary(ies):\n", binaries.len());
        for b in &binaries {
            println!("  Path   : {}", b.path.display());
            println!("  Size   : {} bytes", b.size);
            println!("  SHA-256: {}…", &b.sha256[..12.min(b.sha256.len())]);
            println!("  Status : {}", b.status);
            println!("  .bak   : {}", if b.has_bak { "yes" } else { "no" });
            println!("  state  : {}", if b.in_state_json { "yes" } else { "no" });
            println!();
        }
    }

    let procs = process::find_target_processes()?;
    if procs.is_empty() {
        println!("No running Antigravity processes detected.");
    } else {
        println!("Running Antigravity processes:");
        for p in &procs {
            println!("  PID {} — {}", p.pid, p.name);
        }
    }
    println!();

    let traces = discovery::detect_third_party_traces();
    if traces.is_empty() {
        println!("No traces of other unlocker tools detected.");
    } else {
        println!("Third-party unlocker traces:");
        for t in &traces {
            println!("  [{}] {}", t.name, t.detail);
        }
    }

    Ok(())
}

fn cmd_patch(dry_run: bool, extra_path: Option<&std::path::Path>) -> Result<()> {
    if dry_run {
        println!("=== Antigravity Unlocker Pro — Patch (DRY RUN) ===\n");
    } else {
        println!("=== Antigravity Unlocker Pro — Patch ===\n");
    }

    let binaries = discovery::discover_binaries(extra_path)?;

    if binaries.is_empty() {
        println!("No Antigravity binaries found. Nothing to patch.");
        return Ok(());
    }

    if !dry_run {
        let killed = process::kill_all_target_processes()?;
        if killed > 0 {
            println!("Terminated {} running Antigravity process(es).\n", killed);
        }
    }

    for b in &binaries {
        println!("→ {}", b.path.display());
        let result = patcher::patch_binary(&b.path, dry_run)?;

        if result.skipped {
            println!("  SKIP: {}", result.message);
        } else {
            println!("  Region replacements : {}", result.region_replacements);
            println!("  Proxy replacements  : {}", result.proxy_replacements);
            println!("  Original SHA-256    : {}…", &result.original_sha256[..12]);
            println!("  Patched SHA-256     : {}…", &result.patched_sha256[..12]);
            println!("  {}", result.message);
        }
        println!();
    }

    Ok(())
}

fn cmd_rollback_files() -> Result<()> {
    println!("=== Antigravity Unlocker Pro — Rollback Files ===\n");

    let killed = process::kill_all_target_processes()?;
    if killed > 0 {
        println!("Terminated {} running Antigravity process(es).\n", killed);
    }

    let messages = patcher::rollback_files()?;
    for msg in &messages {
        println!("  {}", msg);
    }

    if messages.is_empty() {
        println!("  No entries to restore.");
    }

    println!("\nRollback complete.");
    Ok(())
}

fn cmd_clear_cache(dry_run: bool) -> Result<()> {
    if dry_run {
        println!("=== Antigravity Unlocker Pro — Clear Cache (DRY RUN) ===\n");
    } else {
        println!("=== Antigravity Unlocker Pro — Clear Cache ===\n");
    }

    let entries = cache::find_cache_entries()?;

    if entries.is_empty() {
        println!("No cache entries found.");
        return Ok(());
    }

    let mut total = 0u64;
    for e in &entries {
        let kind = if e.is_dir { "DIR " } else { "FILE" };
        println!(
            "  {} {} ({})",
            kind,
            e.path.display(),
            cache::format_bytes(e.size_bytes)
        );
        total += e.size_bytes;
    }

    println!("\nTotal: {}", cache::format_bytes(total));

    if dry_run {
        println!("\nDry run — no files were deleted.");
    } else {
        let freed = cache::clear_cache()?;
        println!("\nDeleted {} of cached data.", cache::format_bytes(freed));
    }

    Ok(())
}

// ===================================================================
// Stage 2 commands
// ===================================================================

fn cmd_net_status() -> Result<()> {
    println!("=== Antigravity Unlocker Pro — Network Status ===\n");

    let status = detector::full_net_status();

    // TUN / VPN
    if status.tun_adapters.is_empty() {
        println!("TUN/VPN    : none detected");
    } else {
        println!("TUN/VPN    :");
        for a in &status.tun_adapters {
            println!("  {} ({})", a.name, a.kind);
        }
    }

    // FakeIP
    if status.fakeip.detected {
        println!(
            "FakeIP     : ACTIVE (resolved: {}, DNS 198.18.0.2: {})",
            status.fakeip.resolved_ip.as_deref().unwrap_or("?"),
            if status.fakeip.dns_198_18_0_2 {
                "yes"
            } else {
                "no"
            }
        );
    } else {
        println!(
            "FakeIP     : not detected{}",
            status
                .fakeip
                .resolved_ip
                .as_ref()
                .map(|ip| format!(" (resolved to {})", ip))
                .unwrap_or_default()
        );
    }

    // Proxy ports
    println!("\nLocal proxy ports:");
    let any_open = status.proxy_ports.iter().any(|p| p.open);
    if !any_open {
        println!("  (none open)");
    } else {
        for p in &status.proxy_ports {
            if p.open {
                let check = if p.http_ok { " ✓ generate_204" } else { "" };
                println!("  :{} ({}) — open{}", p.port, p.label, check);
            }
        }
    }

    // DNS policy rules (NRPT on Windows / systemd-resolved on Linux)
    let dns_label = if cfg!(target_os = "linux") {
        "systemd-resolved rules"
    } else {
        "NRPT rules"
    };
    println!("\n{}:", dns_label);
    match nrpt::read_nrpt_rules() {
        Ok(rules) if rules.is_empty() => println!("  (none)"),
        Ok(rules) => {
            for r in &rules {
                let tag = if r.is_ours { " [ours]" } else { "" };
                println!(
                    "  {} → {} ({}){}",
                    r.key_name,
                    r.dns_servers,
                    r.namespaces.join(", "),
                    tag
                );
            }
        }
        Err(e) => println!("  Error reading {}: {}", dns_label, e),
    }

    // Hosts
    println!("\nHosts file:");
    match hosts::read_hosts_file() {
        Ok(content) => {
            let has_block = hosts::has_managed_block(&content);
            let conflicts = hosts::find_googleapis_conflicts(&content);
            println!(
                "  Managed block: {}",
                if has_block { "present" } else { "absent" }
            );
            if conflicts.is_empty() {
                println!("  googleapis.com conflicts: none");
            } else {
                println!("  googleapis.com conflicts:");
                for c in &conflicts {
                    println!("    Line {}: {}", c.line_num, c.content.trim());
                }
            }
        }
        Err(e) => println!("  Error reading hosts: {}", e),
    }

    // IPv6
    println!("\nIPv6:");
    println!(
        "  AAAA records : {}",
        if status.ipv6.aaaa_found {
            "found"
        } else {
            "none"
        }
    );
    println!(
        "  Connectivity : {}",
        if status.ipv6.connectivity { "OK" } else { "no" }
    );
    if status.ipv6.inconsistent {
        println!("  ⚠ WARNING: DNS returns AAAA records but IPv6 connectivity is absent.");
        println!(
            "    This may cause connection timeouts. Consider disabling IPv6 on your adapter."
        );
    }

    // Third-party traces
    let traces = discovery::detect_third_party_traces();
    if !traces.is_empty() {
        println!("\nThird-party unlocker traces:");
        for t in &traces {
            println!("  [{}] {}", t.name, t.detail);
        }
    }

    // Background task status
    println!(
        "\nBackground task: {}",
        if service::is_task_installed() {
            "installed"
        } else {
            "not installed"
        }
    );

    // Auto-mode suggestion
    let mode = detector::select_auto_mode(&status);
    println!("Recommended mode: {}", mode);

    Ok(())
}

fn cmd_clean_conflicts(dry_run: bool) -> Result<()> {
    if dry_run {
        println!("=== Antigravity Unlocker Pro — Clean Conflicts (DRY RUN) ===\n");
    } else {
        println!("=== Antigravity Unlocker Pro — Clean Conflicts ===\n");
        uac::require_admin("clean-conflicts")?;
    }

    let messages = conflicts::clean_conflicts(dry_run)?;
    if messages.is_empty() {
        println!("No conflicts found.");
    } else {
        for msg in &messages {
            println!("  {}", msg);
        }
    }

    if dry_run {
        println!("\nDry run — no changes were made.");
        println!("Use --apply to actually fix the conflicts.");
    }

    Ok(())
}

fn cmd_apply(
    mode: CliNetMode,
    proxy_url: Option<String>,
    doh: Option<String>,
    dns: Option<String>,
    background: bool,
) -> Result<()> {
    println!("=== Antigravity Unlocker Pro — Apply ===\n");

    let status = detector::full_net_status();

    let effective_mode = match mode {
        CliNetMode::Auto => {
            let m = detector::select_auto_mode(&status);
            println!("Auto-detected mode: {}\n", m);
            m
        }
        CliNetMode::Vpn => detector::NetMode::Vpn,
        CliNetMode::Proxy => detector::NetMode::Proxy,
        CliNetMode::SmartDns => detector::NetMode::SmartDns,
    };

    match effective_mode {
        detector::NetMode::Vpn => {
            apply_vpn_mode(&status)?;
        }
        detector::NetMode::Proxy => {
            let url = proxy_url
                .as_deref()
                .ok_or_else(|| anyhow::anyhow!("--proxy-url is required for proxy mode"))?;
            apply_proxy_mode(url, background)?;
        }
        detector::NetMode::SmartDns => {
            apply_smartdns_mode(doh.as_deref(), dns.as_deref(), background)?;
        }
    }

    Ok(())
}

fn apply_vpn_mode(status: &detector::NetStatus) -> Result<()> {
    println!("Mode: vpn\n");
    let outcome = conflicts::apply_vpn_routing(status)?;
    for line in &outcome.logs {
        println!("  {}", line);
    }
    if outcome.restart_needed {
        println!("\n⚠ Please restart Antigravity so updated environment variables take effect.");
    }
    println!("\n✓ VPN mode applied.");
    Ok(())
}

fn apply_proxy_mode(proxy_url: &str, background: bool) -> Result<()> {
    println!("Mode: proxy\n");

    if background {
        uac::require_admin("install background proxy task")?;
        let exe = std::env::current_exe()?.display().to_string();
        let args = format!("apply --mode proxy --proxy-url \"{}\"", proxy_url);
        service::install_scheduled_task(&exe, &args)?;
        service::start_task()?;
        println!("✓ Background task installed and started for proxy mode.");
        return Ok(());
    }

    let mut config = proxy::parse_proxy_url(proxy_url)?;
    config.local_port = 0; // auto-assign

    println!("  Starting local relay → {}…", config.upstream_addr);
    let (_handle, port) = proxy::start_relay(&config)?;
    println!("  Relay listening on 127.0.0.1:{}", port);

    let val = detector::ag_ls_proxy_value(port);
    let no_proxy = detector::build_no_proxy_value(std::env::var("NO_PROXY").ok().as_deref());
    println!("  Setting AG_LS_PROXY = {}", val);
    println!("  Setting NO_PROXY    = {}", no_proxy);
    detector::set_user_env("AG_LS_PROXY", &val)?;
    detector::set_user_env("NO_PROXY", &no_proxy)?;

    println!("\n✓ Proxy mode applied. Relay is running in the foreground.");
    println!("  Press Ctrl+C to stop.");

    // Block until Ctrl+C.
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

fn apply_smartdns_mode(doh: Option<&str>, dns: Option<&str>, background: bool) -> Result<()> {
    println!("Mode: smartdns\n");
    let policy_name = if cfg!(target_os = "linux") {
        "systemd-resolved"
    } else {
        "NRPT"
    };
    uac::require_admin(&format!("smartdns ({} rules)", policy_name))?;

    if background {
        let exe = std::env::current_exe()?.display().to_string();
        let mut args = String::from("apply --mode smartdns");
        if let Some(u) = doh {
            args.push_str(&format!(" --doh \"{}\"", u));
        }
        if let Some(d) = dns {
            args.push_str(&format!(" --dns \"{}\"", d));
        }
        service::install_scheduled_task(&exe, &args)?;
        service::start_task()?;
        println!("✓ Background task installed and started for SmartDNS mode.");
        return Ok(());
    }

    let config = if let Some(dns_ip) = dns {
        println!("  Using upstream DNS: {}", dns_ip);
        dns_forwarder::DnsForwarderConfig {
            doh_url: None,
            upstream_dns: Some(dns_ip.to_string()),
            listen_port: 53,
        }
    } else {
        let doh_url = doh.unwrap_or("https://dns.google/dns-query");
        println!("  Using DoH: {}", doh_url);
        dns_forwarder::DnsForwarderConfig {
            doh_url: Some(doh_url.to_string()),
            upstream_dns: None,
            listen_port: 53,
        }
    };

    println!("  Starting DNS forwarder with Dead-Man's Switch…");
    let handle = dns_forwarder::start_forwarder(&config)?;
    let state = handle.state.lock().unwrap();
    println!("  Forwarder state: {}", *state);
    drop(state);

    println!("\n✓ SmartDNS mode applied. Forwarder running in the foreground.");
    println!(
        "  Press Ctrl+C to stop ({} rules will be auto-removed).",
        if cfg!(target_os = "linux") {
            "systemd-resolved"
        } else {
            "NRPT"
        }
    );

    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

fn cmd_rollback() -> Result<()> {
    println!("=== Antigravity Unlocker Pro — Full Rollback ===\n");

    let log = rollback::full_rollback()?;
    for msg in &log {
        println!("  {}", msg);
    }

    println!("\n✓ Full rollback complete.");
    Ok(())
}

// ===================================================================
// Stage 3 commands
// ===================================================================

fn cmd_status() -> Result<()> {
    println!("=== Antigravity Unlocker Pro — Status ===\n");

    let e2e_rep = e2e::run_e2e_diagnostics();
    let logs = log_watcher::inspect_latest_logs();

    let patch_summary = if e2e_rep.patch_and_conflicts.binaries.is_empty() {
        "не найдены".to_string()
    } else {
        e2e_rep
            .patch_and_conflicts
            .binaries
            .iter()
            .map(|b| {
                let name = b
                    .path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("binary");
                format!("{} ({})", name, b.status)
            })
            .collect::<Vec<_>>()
            .join(", ")
    };

    println!("  Вердикт       : {}", e2e_rep.verdict);
    println!("  Патч клиента  : {}", patch_summary);
    println!("  Маршрут       : {}", e2e_rep.active_route);
    println!("  Логи модели   : {}", logs.status);
    println!("  Причина       : {}", e2e_rep.reason);
    println!("  Рекомендация  : {}", e2e_rep.recommendation);

    Ok(())
}

fn cmd_diagnose(export_safe: bool) -> Result<()> {
    let e2e_rep = e2e::run_e2e_diagnostics();
    let logs = log_watcher::inspect_latest_logs();

    if export_safe {
        let safe_text = report::generate_safe_report(&e2e_rep, &logs);
        println!("{}", safe_text);
        return Ok(());
    }

    println!("=== Antigravity Unlocker Pro — 5-Step E2E Diagnostics ===\n");

    println!(
        "[1/5] Детектор конфликта DNS ({} / FakeIP) [{} ms]",
        if cfg!(target_os = "linux") {
            "systemd-resolved"
        } else {
            "NRPT"
        },
        e2e_rep.dns_check.latency_ms
    );
    println!("  {}", e2e_rep.dns_check.detail);

    println!(
        "\n[2/5] Проверка TLS/HTTPS до Google API [{} ms]",
        e2e_rep.tls_check.latency_ms
    );
    if e2e_rep.tls_check.ok {
        println!(
            "  OK — HTTP {} (Server: {}{})",
            e2e_rep.tls_check.status_code.unwrap_or(0),
            e2e_rep.tls_check.server_header.as_deref().unwrap_or("?"),
            e2e_rep
                .tls_check
                .via_proxy
                .map(|p| format!(", через 127.0.0.1:{}", p))
                .unwrap_or_default()
        );
    } else {
        println!(
            "  FAIL — {}",
            e2e_rep
                .tls_check
                .error
                .as_deref()
                .unwrap_or("ошибка соединения")
        );
    }

    println!(
        "\n[3/5] Выходной IP / страна и IPv6 [{} ms]",
        e2e_rep.exit_ip.latency_ms
    );
    if let Some(ref ip) = e2e_rep.exit_ip.ip {
        println!(
            "  IP: {} | Страна: {} | Город: {} | Провайдер: {}",
            ip,
            e2e_rep.exit_ip.country.as_deref().unwrap_or("?"),
            e2e_rep.exit_ip.city.as_deref().unwrap_or("?"),
            e2e_rep.exit_ip.org.as_deref().unwrap_or("?")
        );
    } else {
        println!(
            "  Не удалось определить внешний IP ({})",
            e2e_rep.exit_ip.error.as_deref().unwrap_or("таймаут")
        );
    }
    if e2e_rep.exit_ip.ipv6_inconsistent {
        println!("  ⚠ IPv6 несогласован: DNS отдаёт AAAA, но IPv6-туннель не работает");
    } else {
        println!("  IPv6: конфликтов не выявлено");
    }

    println!("\n[4/5] Состояние патча и системных конфликтов");
    println!(
        "  Активный маршрут: {} (FakeIP: {})",
        e2e_rep.active_route,
        if e2e_rep.net_status.fakeip.detected {
            "да"
        } else {
            "нет"
        }
    );
    if e2e_rep.patch_and_conflicts.binaries.is_empty() {
        println!("  Бинарники: не найдены");
    } else {
        for b in &e2e_rep.patch_and_conflicts.binaries {
            println!(
                "  - {} [{}] (.bak: {})",
                b.path.display(),
                b.status,
                if b.has_bak { "да" } else { "нет" }
            );
        }
    }
    if e2e_rep.patch_and_conflicts.conflicts.is_empty() {
        println!("  Конфликты: не обнаружены");
    } else {
        for c in &e2e_rep.patch_and_conflicts.conflicts {
            println!("  ! [{}] {}", c.category, c.description);
        }
    }

    println!("\n[5/5] Итоговый вердикт");
    println!("  Вердикт      : {}", e2e_rep.verdict);
    println!("  Причина      : {}", e2e_rep.reason);
    println!("  Рекомендация : {}", e2e_rep.recommendation);

    println!("\nПассивный наблюдатель логов Antigravity:");
    println!("  Статус       : {}", logs.status);
    println!("  Рекомендация : {}", logs.recommendation);
    if let Some(ref p) = logs.log_file {
        println!("  Файл лога    : {}", p.display());
    }

    Ok(())
}

fn cmd_fix(dry_run: bool) -> Result<()> {
    if dry_run {
        println!("=== Antigravity Unlocker Pro — Self-Heal (DRY RUN) ===\n");
    } else {
        println!("=== Antigravity Unlocker Pro — Self-Heal ===\n");
    }

    let rep = self_heal::run_self_heal(dry_run)?;

    println!(
        "План действий (режим: {}, root/admin требуется: {}):",
        rep.plan.target_mode,
        if rep.plan.requires_admin {
            "да"
        } else {
            "нет"
        }
    );
    for (idx, act) in rep.plan.actions.iter().enumerate() {
        println!("  {}. {}", idx + 1, act);
    }

    if rep.dry_run {
        println!("\nDry run — изменения не применялись.");
        return Ok(());
    }

    println!("\nВыполнение:");
    for line in &rep.execution_log {
        println!("  ✓ {}", line);
    }

    if rep.antigravity_restart_needed {
        println!("\n⚠ Пожалуйста, перезапустите Antigravity, чтобы применить изменения патча / переменных окружения.");
    }

    if let Some(e2e_rep) = rep.final_e2e {
        println!("\nИтоговая проверка после починки:");
        println!("  Вердикт      : {}", e2e_rep.verdict);
        println!("  Маршрут      : {}", e2e_rep.active_route);
        println!("  Причина      : {}", e2e_rep.reason);
        println!("  Рекомендация : {}", e2e_rep.recommendation);
    }

    Ok(())
}
