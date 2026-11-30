use std::path::PathBuf;

use anyhow::Result;

use crate::core::discovery::{self, BinaryInfo, SigStatus};
use crate::core::{patcher, process};
use crate::diagnostics::e2e::{self, E2eReport};
use crate::net::{detector, nrpt};
use crate::system::conflicts::{self, Conflict};
use crate::system::uac;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealAction {
    CleanConflicts { count: usize },
    FlushDns,
    KillAntigravityProcesses,
    PatchBinary { path: PathBuf },
    SkipNonOriginalBinary { path: PathBuf, status: SigStatus },
    ApplyNetworkMode { mode: detector::NetMode },
}

impl std::fmt::Display for HealAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CleanConflicts { count } => {
                let dns_sys = if cfg!(target_os = "linux") {
                    "systemd-resolved"
                } else {
                    "NRPT"
                };
                write!(
                    f,
                    "Очистить системные конфликты ({} / hosts / сторонние утилиты): {}",
                    dns_sys, count
                )
            }
            Self::FlushDns => {
                if cfg!(target_os = "linux") {
                    write!(f, "Сбросить кэш DNS (resolvectl flush-caches)")
                } else {
                    write!(f, "Сбросить кэш DNS (ipconfig /flushdns)")
                }
            }
            Self::KillAntigravityProcesses => {
                write!(
                    f,
                    "Завершить запущенные процессы Antigravity перед патчингом"
                )
            }
            Self::PatchBinary { path } => {
                write!(
                    f,
                    "Пропатчить оригинальный бинарник (с созданием .bak): {}",
                    path.display()
                )
            }
            Self::SkipNonOriginalBinary { path, status } => {
                write!(
                    f,
                    "Пропустить {} (статус: {} — .bak не создаётся и не перезаписывается)",
                    path.display(),
                    status
                )
            }
            Self::ApplyNetworkMode { mode } => {
                write!(f, "Применить оптимальный сетевой режим: {}", mode)
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct SelfHealPlan {
    pub actions: Vec<HealAction>,
    pub requires_admin: bool,
    pub target_mode: detector::NetMode,
}

#[derive(Debug)]
pub struct SelfHealReport {
    pub dry_run: bool,
    pub plan: SelfHealPlan,
    pub execution_log: Vec<String>,
    pub final_e2e: Option<E2eReport>,
    pub antigravity_restart_needed: bool,
}

// ---------------------------------------------------------------------------
// Pure plan builder (testable without side effects)
// ---------------------------------------------------------------------------

pub fn build_self_heal_plan(
    binaries: &[BinaryInfo],
    found_conflicts: &[Conflict],
    net_status: &detector::NetStatus,
) -> SelfHealPlan {
    let mut actions = Vec::new();

    let fixable_conflicts = found_conflicts.iter().filter(|c| c.auto_fixable).count();
    let needs_uac_for_conflicts = found_conflicts
        .iter()
        .any(|c| c.auto_fixable && c.requires_admin());

    if fixable_conflicts > 0 {
        actions.push(HealAction::CleanConflicts {
            count: fixable_conflicts,
        });
    }
    actions.push(HealAction::FlushDns);

    let to_patch: Vec<&BinaryInfo> = binaries
        .iter()
        .filter(|b| b.status == SigStatus::Original)
        .collect();

    if !to_patch.is_empty() {
        actions.push(HealAction::KillAntigravityProcesses);
        for b in &to_patch {
            actions.push(HealAction::PatchBinary {
                path: b.path.clone(),
            });
        }
    }

    for b in binaries {
        if b.status != SigStatus::Original && b.status != SigStatus::Patched {
            actions.push(HealAction::SkipNonOriginalBinary {
                path: b.path.clone(),
                status: b.status,
            });
        }
    }

    let target_mode = detector::select_auto_mode(net_status);
    actions.push(HealAction::ApplyNetworkMode { mode: target_mode });

    let requires_admin = needs_uac_for_conflicts || target_mode == detector::NetMode::SmartDns;

    SelfHealPlan {
        actions,
        requires_admin,
        target_mode,
    }
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

pub fn run_self_heal(dry_run: bool) -> Result<SelfHealReport> {
    let binaries = discovery::discover_binaries(None)?;
    let found_conflicts = conflicts::scan_all_conflicts()?;
    let net_status = detector::full_net_status();

    let plan = build_self_heal_plan(&binaries, &found_conflicts, &net_status);

    if dry_run {
        return Ok(SelfHealReport {
            dry_run: true,
            plan,
            execution_log: Vec::new(),
            final_e2e: None,
            antigravity_restart_needed: false,
        });
    }

    if plan.requires_admin {
        let msg = if cfg!(target_os = "linux") {
            "fix (очистка systemd-resolved / hosts / служб)"
        } else {
            "fix (очистка NRPT / hosts / служб)"
        };
        uac::require_admin(msg)?;
    }

    let mut log = Vec::new();
    let mut antigravity_restart_needed = false;

    for action in &plan.actions {
        match action {
            HealAction::CleanConflicts { .. } => {
                let msgs = conflicts::clean_conflicts(false)?;
                for m in msgs {
                    if m.contains("AG_LS_PROXY") {
                        antigravity_restart_needed = true;
                    }
                    log.push(m);
                }
            }
            HealAction::FlushDns => match nrpt::flush_dns() {
                Ok(()) => log.push(if cfg!(target_os = "linux") {
                    "DNS-кэш сброшен (resolvectl flush-caches)".into()
                } else {
                    "DNS-кэш сброшен (ipconfig /flushdns)".into()
                }),
                Err(e) => log.push(format!("Предупреждение flushdns: {}", e)),
            },
            HealAction::KillAntigravityProcesses => {
                let killed = process::kill_all_target_processes()?;
                if killed > 0 {
                    antigravity_restart_needed = true;
                }
                log.push(format!("Завершено процессов Antigravity: {}", killed));
            }
            HealAction::PatchBinary { path } => {
                let res = patcher::patch_binary(path, false)?;
                if !res.skipped {
                    antigravity_restart_needed = true;
                }
                log.push(format!("Патч {}: {}", path.display(), res.message));
            }
            HealAction::SkipNonOriginalBinary { path, status } => {
                log.push(format!(
                    "Пропуск {} (статус {} — оригинал .bak не перезаписан)",
                    path.display(),
                    status
                ));
            }
            HealAction::ApplyNetworkMode { mode } => match mode {
                detector::NetMode::Vpn => {
                    let outcome = conflicts::apply_vpn_routing(&net_status)?;
                    if outcome.restart_needed {
                        antigravity_restart_needed = true;
                    }
                    log.extend(outcome.logs);
                }
                detector::NetMode::SmartDns => {
                    log.push(
                        "Режим smartdns требует выбора DoH/DNS: используйте вкладку «Сеть» или `apply --mode smartdns`"
                            .into(),
                    );
                }
                detector::NetMode::Proxy => {
                    log.push(
                        "Режим proxy требует URL: используйте вкладку «Сеть» или `apply --mode proxy --proxy-url ...`"
                            .into(),
                    );
                }
            },
        }
    }

    // Record timestamp of this Self-Heal so log_watcher treats older log errors as stale.
    let _ = discovery::record_last_heal_now();

    let final_e2e = Some(e2e::run_e2e_diagnostics());

    Ok(SelfHealReport {
        dry_run: false,
        plan,
        execution_log: log,
        final_e2e,
        antigravity_restart_needed,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::detector::{
        FakeIpStatus, Ipv6Status, NetMode, NetStatus, ProxyPort, TunAdapter, TunKind,
    };
    use crate::system::conflicts::ConflictCategory;

    fn make_net(tun: bool, port_ok: bool) -> NetStatus {
        NetStatus {
            tun_adapters: if tun {
                vec![TunAdapter {
                    name: "clash-verge.exe".into(),
                    kind: TunKind::ClashVerge,
                }]
            } else {
                vec![]
            },
            fakeip: FakeIpStatus {
                detected: tun,
                resolved_ip: None,
                dns_198_18_0_2: tun,
            },
            proxy_ports: if port_ok {
                vec![ProxyPort {
                    port: 7897,
                    label: "Clash Verge",
                    open: true,
                    http_ok: true,
                }]
            } else {
                vec![]
            },
            ipv6: Ipv6Status {
                aaaa_found: false,
                connectivity: false,
                inconsistent: false,
            },
        }
    }

    #[test]
    fn test_self_heal_plan_with_conflicts_and_original_binary() {
        let binaries = vec![BinaryInfo {
            path: PathBuf::from(r"C:\Test\language_server.exe"),
            size: 1000,
            sha256: "a".repeat(64),
            status: SigStatus::Original,
            has_bak: false,
            in_state_json: false,
        }];
        let conflicts = vec![Conflict {
            category: ConflictCategory::NrptStale,
            description: "NRPT rule 'AGUnlocker' points to 127.0.0.53".into(),
            auto_fixable: true,
        }];
        let net = make_net(true, true);

        let plan = build_self_heal_plan(&binaries, &conflicts, &net);
        assert!(plan.requires_admin);
        assert_eq!(plan.target_mode, NetMode::Vpn);
        assert!(plan
            .actions
            .contains(&HealAction::CleanConflicts { count: 1 }));
        assert!(plan.actions.contains(&HealAction::FlushDns));
        assert!(plan.actions.contains(&HealAction::KillAntigravityProcesses));
        assert!(plan.actions.contains(&HealAction::PatchBinary {
            path: PathBuf::from(r"C:\Test\language_server.exe")
        }));
        assert!(plan
            .actions
            .contains(&HealAction::ApplyNetworkMode { mode: NetMode::Vpn }));
    }

    #[test]
    fn test_self_heal_plan_no_uac_when_no_conflicts_and_already_patched() {
        let binaries = vec![BinaryInfo {
            path: PathBuf::from(r"C:\Test\language_server.exe"),
            size: 1000,
            sha256: "b".repeat(64),
            status: SigStatus::Patched,
            has_bak: true,
            in_state_json: true,
        }];
        let net = make_net(false, true);

        let plan = build_self_heal_plan(&binaries, &[], &net);
        assert!(!plan.requires_admin);
        assert_eq!(plan.target_mode, NetMode::Vpn);
        assert!(!plan.actions.contains(&HealAction::KillAntigravityProcesses));
        assert!(plan
            .actions
            .contains(&HealAction::ApplyNetworkMode { mode: NetMode::Vpn }));
    }

    #[test]
    fn test_self_heal_plan_ag_ls_proxy_user_vs_machine_uac() {
        let net = make_net(true, false);
        let user_conflict = vec![Conflict {
            category: ConflictCategory::StaleAgLsProxy,
            description: "[User] AG_LS_PROXY=http://127.0.0.1:53129 conflicts with active TUN"
                .into(),
            auto_fixable: true,
        }];
        let plan_user = build_self_heal_plan(&[], &user_conflict, &net);
        assert!(!plan_user.requires_admin);
        assert!(plan_user
            .actions
            .contains(&HealAction::CleanConflicts { count: 1 }));

        let machine_conflict = vec![Conflict {
            category: ConflictCategory::StaleAgLsProxy,
            description: "[Machine] AG_LS_PROXY=http://127.0.0.1:53129 conflicts with active TUN"
                .into(),
            auto_fixable: true,
        }];
        let plan_machine = build_self_heal_plan(&[], &machine_conflict, &net);
        assert!(plan_machine.requires_admin);
    }
}
