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

    // 3. Delete our NRPT rules.
    match nrpt::delete_our_rules() {
        Ok(()) => log.push("Deleted NRPT rules".into()),
        Err(e) => log.push(format!("Warning: NRPT cleanup: {}", e)),
    }

    // 4. Remove managed block from hosts.
    match hosts::remove_hosts_block() {
        Ok(()) => log.push("Cleaned hosts file".into()),
        Err(e) => log.push(format!("Warning: hosts cleanup: {}", e)),
    }

    // 5. Stop and remove scheduled task.
    let _ = service::stop_task();
    match service::remove_scheduled_task() {
        Ok(()) => log.push("Removed scheduled task".into()),
        Err(e) => log.push(format!("Warning: task removal: {}", e)),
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
