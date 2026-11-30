use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

#[allow(unused_imports)]
use anyhow::{bail, Context, Result};

use crate::core::discovery::{self, ThirdPartyTraceKind};
use crate::net::{detector, hosts, nrpt};
use crate::system::{service, uac};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A detected conflict on the system.
#[derive(Debug, Clone)]
pub struct Conflict {
    pub category: ConflictCategory,
    pub description: String,
    pub auto_fixable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictCategory {
    NrptStale,
    NrptThirdParty,
    HostsEntry,
    ThirdPartyService,
    ResidualArtifact,
    StaleAgLsProxy,
}

impl Conflict {
    /// Whether fixing this specific conflict requires administrator privileges.
    pub fn requires_admin(&self) -> bool {
        match self.category {
            ConflictCategory::NrptStale
            | ConflictCategory::NrptThirdParty
            | ConflictCategory::HostsEntry
            | ConflictCategory::ThirdPartyService
            | ConflictCategory::ResidualArtifact => true,
            ConflictCategory::StaleAgLsProxy => {
                self.description.contains("[Machine]")
                    || self.description.contains("[/etc/environment]")
            }
        }
    }

    /// Residual folders with no running service are non-critical warnings, not hard errors.
    pub fn is_residual_only(&self) -> bool {
        self.category == ConflictCategory::ResidualArtifact
    }
}

impl std::fmt::Display for ConflictCategory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NrptStale => {
                if cfg!(target_os = "linux") {
                    write!(f, "Stale systemd-resolved rule")
                } else {
                    write!(f, "Stale NRPT rule")
                }
            }
            Self::NrptThirdParty => {
                if cfg!(target_os = "linux") {
                    write!(f, "Conflicting systemd-resolved rule")
                } else {
                    write!(f, "Conflicting NRPT rule")
                }
            }
            Self::HostsEntry => write!(f, "Hosts file conflict"),
            Self::ThirdPartyService => write!(f, "Third-party unlocker"),
            Self::ResidualArtifact => write!(f, "Residual unlocker folder"),
            Self::StaleAgLsProxy => write!(f, "Conflicting AG_LS_PROXY"),
        }
    }
}

// ---------------------------------------------------------------------------
// Scan for all conflicts
// ---------------------------------------------------------------------------

/// Discover all conflicts on the system.
pub fn scan_all_conflicts() -> Result<Vec<Conflict>> {
    let mut conflicts = Vec::new();

    // 1. DNS policy rules (NRPT on Windows, systemd-resolved on Linux)
    let policy_label = if cfg!(target_os = "linux") {
        "systemd-resolved"
    } else {
        "NRPT"
    };
    let nrpt_rules = nrpt::read_nrpt_rules().unwrap_or_default();

    for rule in nrpt::find_stale_rules(&nrpt_rules) {
        conflicts.push(Conflict {
            category: ConflictCategory::NrptStale,
            description: format!(
                "{} rule '{}' points to {} (stale/unreachable). Namespaces: {}",
                policy_label,
                rule.key_name,
                rule.dns_servers,
                rule.namespaces.join(", ")
            ),
            auto_fixable: true,
        });
    }

    for rule in nrpt::find_conflicting_rules(&nrpt_rules) {
        if !nrpt::is_stale_loopback_rule(rule) {
            let reachable = nrpt::is_dns_server_reachable(&rule.dns_servers);
            let category = if reachable {
                ConflictCategory::NrptThirdParty
            } else {
                ConflictCategory::NrptStale
            };
            let note = if reachable {
                ""
            } else {
                " (unreachable DNS server)"
            };
            conflicts.push(Conflict {
                category,
                description: format!(
                    "{} rule '{}' redirects googleapis.com to {}{}",
                    policy_label, rule.key_name, rule.dns_servers, note
                ),
                auto_fixable: true,
            });
        }
    }

    // 2. Hosts file
    if let Ok(content) = hosts::read_hosts_file() {
        for c in hosts::find_googleapis_conflicts(&content) {
            conflicts.push(Conflict {
                category: ConflictCategory::HostsEntry,
                description: format!("Line {}: {}", c.line_num, c.content.trim()),
                auto_fixable: true,
            });
        }
    }

    // 3. Third-party unlocker traces
    for trace in discovery::detect_third_party_traces() {
        let category = match trace.kind {
            ThirdPartyTraceKind::ResidualDirectory => ConflictCategory::ResidualArtifact,
            ThirdPartyTraceKind::ActiveService | ThirdPartyTraceKind::ScheduledTask => {
                ConflictCategory::ThirdPartyService
            }
        };
        conflicts.push(Conflict {
            category,
            description: format!("[{}] {}", trace.name, trace.detail),
            auto_fixable: matches_auto_fixable_service(&trace.name),
        });
    }

    // 4. Stale / conflicting AG_LS_PROXY in User (HKCU) and Machine (HKLM) scopes
    let user_proxy = detector::read_user_env("AG_LS_PROXY").or_else(|| {
        std::env::var("AG_LS_PROXY")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });
    let machine_proxy = detector::read_machine_env("AG_LS_PROXY");
    let tun_active =
        !detector::detect_tun_adapters().is_empty() || detector::detect_fakeip().detected;

    let ag_conflicts = detect_ag_ls_proxy_conflicts(
        user_proxy.as_deref(),
        machine_proxy.as_deref(),
        tun_active,
        is_local_port_open,
    );
    conflicts.extend(ag_conflicts);

    #[cfg(target_os = "linux")]
    if let Ok(home) = std::env::var("HOME") {
        let home_dir = std::path::PathBuf::from(home);
        for profile_name in [".bashrc", ".zshrc", ".profile"] {
            let p = home_dir.join(profile_name);
            if let Ok(content) = std::fs::read_to_string(&p) {
                if let Some(val) = find_shell_profile_ag_ls_proxy(&content) {
                    conflicts.push(Conflict {
                        category: ConflictCategory::StaleAgLsProxy,
                        description: format!(
                            "[ShellProfile] {} defines AG_LS_PROXY={} — remove it manually from the file",
                            p.display(),
                            val
                        ),
                        auto_fixable: false,
                    });
                }
            }
        }
    }

    Ok(conflicts)
}

/// Detect non-comment `AG_LS_PROXY=...` definitions in shell profile scripts (`~/.bashrc`, etc.).
#[allow(dead_code)]
pub fn find_shell_profile_ag_ls_proxy(content: &str) -> Option<String> {
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let body = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        if let Some((k, v)) = body.split_once('=') {
            if k.trim() == "AG_LS_PROXY" {
                return Some(v.trim().trim_matches('"').trim_matches('\'').to_string());
            }
        }
    }
    None
}

/// Pure conflict detector for `AG_LS_PROXY` in User and Machine registry scopes.
pub fn detect_ag_ls_proxy_conflicts(
    user_val: Option<&str>,
    machine_val: Option<&str>,
    tun_active: bool,
    is_port_reachable: impl Fn(u16) -> bool,
) -> Vec<Conflict> {
    let mut out = Vec::new();

    for (scope, val_opt) in [("User", user_val), ("Machine", machine_val)] {
        let Some(raw) = val_opt.map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };

        if tun_active {
            out.push(Conflict {
                category: ConflictCategory::StaleAgLsProxy,
                description: format!(
                    "[{}] AG_LS_PROXY={} conflicts with active TUN (causes 502 Bad Gateway)",
                    scope, raw
                ),
                auto_fixable: true,
            });
            continue;
        }

        if let Some(port) = detector::extract_local_proxy_port(raw) {
            if !is_port_reachable(port) {
                out.push(Conflict {
                    category: ConflictCategory::StaleAgLsProxy,
                    description: format!(
                        "[{}] AG_LS_PROXY={} points to closed local port {}",
                        scope, raw, port
                    ),
                    auto_fixable: true,
                });
            }
        }
    }

    out
}

fn is_local_port_open(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

/// Check if a third-party service can be auto-removed.
fn matches_auto_fixable_service(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains("agunlocker")
        || lower.contains("antigravitybypass")
        || lower.contains("antigravity-bypass")
        || lower.contains("ag-dns")
}

// ---------------------------------------------------------------------------
// Clean conflicts
// ---------------------------------------------------------------------------

/// Remove `AG_LS_PROXY` from both User and Machine registry scopes and broadcast `WM_SETTINGCHANGE`.
/// Returns `(removed_user, removed_machine, optional_restart_notice)`.
pub fn clear_ag_ls_proxy_all_scopes() -> Result<(bool, bool)> {
    let had_user = detector::remove_user_env("AG_LS_PROXY")?;

    let has_machine = detector::read_machine_env("AG_LS_PROXY").is_some();
    let had_machine = if has_machine {
        uac::require_admin("удаление системной переменной AG_LS_PROXY (Machine)")?;
        detector::remove_machine_env("AG_LS_PROXY")?
    } else {
        false
    };

    if had_user || had_machine {
        detector::broadcast_env_change();
    }

    Ok((had_user, had_machine))
}

/// Remove all auto-fixable conflicts.
pub fn clean_conflicts(dry_run: bool) -> Result<Vec<String>> {
    let conflicts = scan_all_conflicts()?;
    let mut messages = Vec::new();
    let mut proxy_cleaned = false;

    for c in &conflicts {
        if !c.auto_fixable {
            messages.push(format!("SKIP (manual): [{}] {}", c.category, c.description));
            continue;
        }

        if dry_run {
            messages.push(format!("WOULD FIX: [{}] {}", c.category, c.description));
            continue;
        }

        match c.category {
            ConflictCategory::NrptStale | ConflictCategory::NrptThirdParty => {
                if let Some(key) = extract_nrpt_key_from_desc(&c.description) {
                    let policy_label = if cfg!(target_os = "linux") {
                        "systemd-resolved"
                    } else {
                        "NRPT"
                    };
                    match nrpt::delete_rule_key(&key) {
                        Ok(()) => {
                            messages.push(format!("FIXED: Deleted {} rule '{}'", policy_label, key))
                        }
                        Err(e) => {
                            messages.push(format!("FAILED: {} rule '{}': {}", policy_label, key, e))
                        }
                    }
                }
            }
            ConflictCategory::HostsEntry => match clean_hosts_conflicts() {
                Ok(()) => messages.push("FIXED: Removed googleapis.com entries from hosts".into()),
                Err(e) => messages.push(format!("FAILED: hosts cleanup: {}", e)),
            },
            ConflictCategory::ThirdPartyService | ConflictCategory::ResidualArtifact => {
                match clean_third_party_service(&c.description) {
                    Ok(msg) => messages.push(format!("FIXED: {}", msg)),
                    Err(e) => messages.push(format!("FAILED: {}", e)),
                }
            }
            ConflictCategory::StaleAgLsProxy => {
                if !proxy_cleaned {
                    match clear_ag_ls_proxy_all_scopes() {
                        Ok((u, m)) => {
                            proxy_cleaned = true;
                            messages.push(format!(
                                "FIXED: Removed stale AG_LS_PROXY (User: {}, Machine: {}). Restart Antigravity to apply.",
                                u, m
                            ));
                        }
                        Err(e) => messages.push(format!("FAILED: AG_LS_PROXY cleanup: {:#}", e)),
                    }
                }
            }
        }
    }

    if !dry_run {
        let _ = nrpt::flush_dns();
    }

    Ok(messages)
}

// ---------------------------------------------------------------------------
// Shared VPN/TUN routing helper (used by CLI, Self-Heal, and GUI)
// ---------------------------------------------------------------------------

pub struct VpnApplyOutcome {
    pub logs: Vec<String>,
    pub restart_needed: bool,
}

/// Apply VPN/TUN mode safely:
/// - Stops background SmartDNS/proxy tasks and removes conflicting NRPT rules
/// - When TUN is active: deletes stale `AG_LS_PROXY` in User/Machine scopes, never adds NRPT/hosts
/// - When TUN is inactive and a local proxy port works: sets `AG_LS_PROXY` + `NO_PROXY`
pub fn apply_vpn_routing(status: &detector::NetStatus) -> Result<VpnApplyOutcome> {
    let mut logs = Vec::new();
    let mut restart_needed = false;

    if service::is_task_installed() {
        let _ = service::stop_task();
        let _ = service::remove_scheduled_task();
    }

    let rules = nrpt::read_nrpt_rules().unwrap_or_default();
    let nrpt_conflicts = nrpt::find_conflicting_rules(&rules);
    let has_ours = rules.iter().any(|r| r.is_ours);
    let policy_label = if cfg!(target_os = "linux") {
        "systemd-resolved"
    } else {
        "NRPT"
    };
    if !nrpt_conflicts.is_empty() || has_ours {
        uac::require_admin(&format!("delete conflicting {} rules", policy_label))?;
        for r in &nrpt_conflicts {
            let _ = nrpt::delete_rule_key(&r.key_name);
            logs.push(format!(
                "Deleted conflicting {} rule: {}",
                policy_label, r.key_name
            ));
        }
        let _ = nrpt::delete_our_rules();
    }

    let _ = nrpt::flush_dns();
    logs.push("DNS cache flushed.".into());

    let tun_active = !status.tun_adapters.is_empty() || status.fakeip.detected;
    if tun_active {
        let (removed_u, removed_m) = clear_ag_ls_proxy_all_scopes()?;
        if removed_u || removed_m {
            restart_needed = true;
            logs.push(format!(
                "Cleared AG_LS_PROXY (User: {}, Machine: {}) for active TUN mode.",
                removed_u, removed_m
            ));
        } else {
            logs.push("Active TUN/FakeIP detected — routing kept clean.".into());
        }
    } else if let Some(port) = detector::first_working_proxy_port(&status.proxy_ports)
        .or_else(|| detector::first_open_proxy_port(&status.proxy_ports))
    {
        let val = detector::ag_ls_proxy_value(port);
        let no_proxy = detector::build_no_proxy_value(std::env::var("NO_PROXY").ok().as_deref());
        detector::set_user_env("AG_LS_PROXY", &val)?;
        detector::set_user_env("NO_PROXY", &no_proxy)?;
        restart_needed = true;
        logs.push(format!("Set AG_LS_PROXY={} (NO_PROXY={})", val, no_proxy));
    } else {
        logs.push("No active TUN or local proxy port detected.".into());
    }

    Ok(VpnApplyOutcome {
        logs,
        restart_needed,
    })
}

fn extract_nrpt_key_from_desc(desc: &str) -> Option<String> {
    let start = desc.find('\'')?;
    let end = desc[start + 1..].find('\'')?;
    Some(desc[start + 1..start + 1 + end].to_string())
}

fn clean_hosts_conflicts() -> Result<()> {
    let content = hosts::read_hosts_file()?;
    let cleaned = hosts::remove_googleapis_conflicts(&content);
    hosts::write_hosts_file(&cleaned)
}

#[allow(dead_code)]
fn is_service_running(service_name: &str) -> bool {
    #[cfg(target_os = "windows")]
    {
        let Ok(out) = std::process::Command::new("sc")
            .args(["query", service_name])
            .output()
        else {
            return false;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        text.contains("RUNNING")
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("systemctl")
            .args(["is-active", "--quiet", service_name])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = service_name;
        false
    }
}

/// Recursively clear readonly attributes and remove a directory.
#[allow(dead_code)]
pub fn remove_dir_force(dir: &Path) -> std::io::Result<()> {
    clear_readonly_recursive(dir)?;
    std::fs::remove_dir_all(dir)
}

#[allow(dead_code)]
fn clear_readonly_recursive(path: &Path) -> std::io::Result<()> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = std::fs::set_permissions(path, perms);
        }
        if meta.is_dir() {
            for entry in std::fs::read_dir(path)?.flatten() {
                clear_readonly_recursive(&entry.path())?;
            }
        }
    }
    Ok(())
}

fn clean_third_party_service(description: &str) -> Result<String> {
    #[cfg(target_os = "windows")]
    {
        if description.contains("AGUnlocker") {
            let was_running = is_service_running("AGUnlocker");
            if was_running {
                let _ = std::process::Command::new("sc")
                    .args(["stop", "AGUnlocker"])
                    .output();
                std::thread::sleep(Duration::from_millis(500));
            }
            let _ = std::process::Command::new("sc")
                .args(["delete", "AGUnlocker"])
                .output();

            let mut removed_dir = false;
            if let Ok(pd) = std::env::var("ProgramData") {
                let dir = std::path::PathBuf::from(&pd).join("AGUnlocker");
                if dir.exists() {
                    if let Err(e) = remove_dir_force(&dir) {
                        bail!(
                            "Не удалось удалить остаточную папку {} (заблокирована другим процессом или нет прав): {}",
                            dir.display(),
                            e
                        );
                    }
                    removed_dir = true;
                }
            }

            return Ok(match (was_running, removed_dir) {
                (true, true) => "Остановлена служба AGUnlocker и удалена папка данных".into(),
                (false, true) => "Удалена остаточная папка AGUnlocker".into(),
                _ => "Очищена регистрация службы AGUnlocker".into(),
            });
        }

        if description.contains("AntigravityBypassRussia") {
            let _ = std::process::Command::new("schtasks")
                .args(["/Delete", "/TN", "AntigravityBypassRussia", "/F"])
                .output();
            return Ok("Deleted scheduled task AntigravityBypassRussia".into());
        }
    }

    #[cfg(target_os = "linux")]
    {
        for unit_base in ["antigravity-bypass-russia", "ag-dns"] {
            if description.contains(unit_base) {
                let unit = format!("{}.service", unit_base);
                let _ = std::process::Command::new("systemctl")
                    .args(["disable", "--now", &unit])
                    .output();
                let mut removed = Vec::new();
                for dir in ["/etc/systemd/system", "/usr/lib/systemd/system"] {
                    let p = std::path::Path::new(dir).join(&unit);
                    if p.exists() {
                        std::fs::remove_file(&p).with_context(|| {
                            format!("Cannot remove {} (root/sudo required)", p.display())
                        })?;
                        removed.push(p.display().to_string());
                    }
                }
                if let Ok(home) = std::env::var("HOME") {
                    let user_unit = std::path::PathBuf::from(home)
                        .join(".config/systemd/user")
                        .join(&unit);
                    if user_unit.exists() {
                        let _ = std::process::Command::new("systemctl")
                            .args(["--user", "disable", "--now", &unit])
                            .output();
                        let _ = std::fs::remove_file(&user_unit);
                        removed.push(user_unit.display().to_string());
                    }
                }
                let _ = std::process::Command::new("systemctl")
                    .arg("daemon-reload")
                    .output();
                return Ok(format!(
                    "Removed third-party systemd unit {} ({})",
                    unit,
                    removed.join(", ")
                ));
            }
        }
    }

    Ok(format!("No automatic cleanup for: {}", description))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_stale_ag_ls_proxy_with_active_tun() {
        let conflicts = detect_ag_ls_proxy_conflicts(
            Some("http://127.0.0.1:53129"),
            Some("http://127.0.0.1:53129"),
            true,
            |_| true,
        );
        assert_eq!(conflicts.len(), 2);
        assert_eq!(conflicts[0].category, ConflictCategory::StaleAgLsProxy);
        assert!(!conflicts[0].requires_admin()); // User scope
        assert!(conflicts[1].requires_admin()); // Machine scope
        assert!(conflicts[0].description.contains("53129"));
    }

    #[test]
    fn test_detect_closed_ag_ls_proxy_when_tun_off() {
        // Dead port 53129 -> conflict; open port 7897 -> no conflict
        let bad = detect_ag_ls_proxy_conflicts(Some("http://127.0.0.1:53129"), None, false, |p| {
            p == 7897
        });
        assert_eq!(bad.len(), 1);
        assert!(bad[0].description.contains("closed local port 53129"));

        let good =
            detect_ag_ls_proxy_conflicts(Some("http://127.0.0.1:7897"), None, false, |p| p == 7897);
        assert!(good.is_empty());
    }

    #[test]
    fn test_remove_dir_force_clears_readonly_files() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("AGUnlocker");
        std::fs::create_dir_all(&target).unwrap();
        let file = target.join("config.json");
        std::fs::write(&file, "{}").unwrap();
        let mut perms = std::fs::metadata(&file).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&file, perms).unwrap();

        remove_dir_force(&target).unwrap();
        assert!(!target.exists());
    }

    #[test]
    fn test_find_shell_profile_ag_ls_proxy() {
        let bashrc = "\
# ~/.bashrc
# export AG_LS_PROXY=http://127.0.0.1:9999
export PATH=$HOME/.local/bin:$PATH
export AG_LS_PROXY=\"http://127.0.0.1:7897\"
";
        assert_eq!(
            find_shell_profile_ag_ls_proxy(bashrc).as_deref(),
            Some("http://127.0.0.1:7897")
        );
        assert!(find_shell_profile_ag_ls_proxy("# nothing here\nexport FOO=bar\n").is_none());
    }
}
