use anyhow::Result;

use crate::core::{patcher, process};
use crate::net::{detector, hosts, nrpt};
use crate::system::{conflicts, service};

// ---------------------------------------------------------------------------
// Full system rollback
// ---------------------------------------------------------------------------

/// Perform a complete rollback of all changes made by Antigravity Unlocker Pro:
///
/// 1. Terminate running Antigravity processes
/// 2. Restore original binaries from .bak (Stage 1)
/// 3. Delete all our NRPT rules
/// 4. Remove managed block from hosts file
/// 5. Stop and remove scheduled task
/// 6. Remove AG_LS_PROXY user environment variable
/// 7. Flush DNS cache
pub fn full_rollback() -> Result<Vec<String>> {
    let mut log = Vec::new();

    // 1. Kill Antigravity processes.
    match process::kill_all_target_processes() {
        Ok(n) if n > 0 => log.push(format!("Terminated {} Antigravity process(es)", n)),
        Ok(_) => log.push("No running Antigravity processes found".into()),
        Err(e) => log.push(format!("Warning: could not kill processes: {}", e)),
    }

    // 2. Restore binaries from .bak.
    match patcher::rollback_files() {
        Ok(msgs) => {
            if msgs.is_empty() {
                log.push("No binary backups to restore".into());
            } else {
                for m in msgs {
                    log.push(m);
                }
            }
        }
        Err(e) => log.push(format!("Warning: binary rollback: {}", e)),
    }

    // 3. Delete our DNS policy rules (NRPT on Windows, systemd-resolved drop-in on Linux).
    let policy_label = if cfg!(target_os = "linux") {
        "systemd-resolved"
    } else {
        "NRPT"
    };
    match nrpt::delete_our_rules() {
        Ok(()) => log.push(format!("Deleted {} rules", policy_label)),
        Err(e) => log.push(format!("Warning: {} cleanup: {}", policy_label, e)),
    }

    // 4. Remove managed block from hosts.
    match hosts::remove_hosts_block() {
        Ok(()) => log.push("Cleaned hosts file".into()),
        Err(e) => log.push(format!("Warning: hosts cleanup: {}", e)),
    }

    // 5. Stop and remove scheduled task / systemd service.
    let task_label = if cfg!(target_os = "linux") {
        "systemd service"
    } else {
        "scheduled task"
    };
    let _ = service::stop_task();
    match service::remove_scheduled_task() {
        Ok(()) => log.push(format!("Removed {}", task_label)),
        Err(e) => log.push(format!("Warning: {} removal: {}", task_label, e)),
    }

    // 6. Remove AG_LS_PROXY from User and Machine scopes (+ NO_PROXY if set).
    match conflicts::clear_ag_ls_proxy_all_scopes() {
        Ok((u, m)) => {
            if u || m {
                log.push(format!("Removed AG_LS_PROXY (User: {}, Machine: {})", u, m));
            } else {
                log.push("AG_LS_PROXY was not set".into());
            }
        }
        Err(e) => log.push(format!("Warning: AG_LS_PROXY cleanup: {:#}", e)),
    }
    let _ = detector::remove_user_env("NO_PROXY");

    // 7. Flush DNS.
    match nrpt::flush_dns() {
        Ok(()) => log.push("DNS cache flushed".into()),
        Err(e) => log.push(format!("Warning: DNS flush: {}", e)),
    }

    Ok(log)
}
