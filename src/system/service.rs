use anyhow::Result;

// ---------------------------------------------------------------------------
// Background service / scheduled task management
// (schtasks.exe on Windows, systemd unit on Linux)
// ---------------------------------------------------------------------------

#[allow(dead_code)]
const UNIT_NAME: &str = "antigravity-unlocker-pro.service";
#[allow(dead_code)]
const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/antigravity-unlocker-pro.service";

/// Build a systemd service unit file for SmartDNS / background helper execution on Linux.
#[allow(dead_code)]
pub fn build_systemd_unit(exe_path: &str, args: &str) -> String {
    let exec_start = if args.trim().is_empty() {
        format!("\"{}\"", exe_path)
    } else {
        format!("\"{}\" {}", exe_path, args.trim())
    };
    format!(
        "[Unit]\n\
         Description=Antigravity Unlocker Pro SmartDNS Service\n\
         After=network-online.target systemd-resolved.service\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={}\n\
         Restart=on-failure\n\
         RestartSec=5\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        exec_start
    )
}

/// Check if our scheduled task / systemd service is installed.
pub fn is_task_installed() -> bool {
    imp::is_task_installed()
}

/// Install a background task / systemd service that runs `exe_path` with `args`.
pub fn install_scheduled_task(exe_path: &str, args: &str) -> Result<()> {
    imp::install_scheduled_task(exe_path, args)
}

/// Start the scheduled task / systemd service immediately.
pub fn start_task() -> Result<()> {
    imp::start_task()
}

/// Stop the scheduled task / systemd service.
pub fn stop_task() -> Result<()> {
    imp::stop_task()
}

/// Remove the scheduled task / systemd service.
pub fn remove_scheduled_task() -> Result<()> {
    imp::remove_scheduled_task()
}

#[cfg(target_os = "windows")]
mod imp {
    use anyhow::{Context, Result};

    const TASK_NAME: &str = "AntigravityUnlockerPro";

    pub fn is_task_installed() -> bool {
        let output = std::process::Command::new("schtasks")
            .args(["/Query", "/TN", TASK_NAME])
            .output();
        match output {
            Ok(o) => o.status.success(),
            Err(_) => false,
        }
    }

    pub fn install_scheduled_task(exe_path: &str, args: &str) -> Result<()> {
        let _ = remove_scheduled_task();

        let output = std::process::Command::new("schtasks")
            .args([
                "/Create",
                "/TN",
                TASK_NAME,
                "/TR",
                &format!("\"{}\" {}", exe_path, args),
                "/SC",
                "ONLOGON",
                "/RL",
                "HIGHEST",
                "/F",
            ])
            .output()
            .context("Failed to run schtasks /Create")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("schtasks /Create failed: {}", stderr.trim());
        }

        Ok(())
    }

    pub fn start_task() -> Result<()> {
        let output = std::process::Command::new("schtasks")
            .args(["/Run", "/TN", TASK_NAME])
            .output()
            .context("Failed to run schtasks /Run")?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            anyhow::bail!("schtasks /Run failed: {}", stderr.trim());
        }

        Ok(())
    }

    pub fn stop_task() -> Result<()> {
        let _ = std::process::Command::new("schtasks")
            .args(["/End", "/TN", TASK_NAME])
            .output()
            .context("Failed to run schtasks /End")?;
        Ok(())
    }

    pub fn remove_scheduled_task() -> Result<()> {
        let _ = std::process::Command::new("schtasks")
            .args(["/Delete", "/TN", TASK_NAME, "/F"])
            .output()
            .context("Failed to run schtasks /Delete")?;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use anyhow::Context;
    use std::path::Path;

    pub fn is_task_installed() -> bool {
        Path::new(SYSTEMD_UNIT_PATH).exists()
    }

    pub fn install_scheduled_task(exe_path: &str, args: &str) -> Result<()> {
        let _ = remove_scheduled_task();
        let unit = build_systemd_unit(exe_path, args);
        std::fs::write(SYSTEMD_UNIT_PATH, unit).with_context(|| {
            format!(
                "Cannot write {} (root/sudo privileges required)",
                SYSTEMD_UNIT_PATH
            )
        })?;

        let reload = std::process::Command::new("systemctl")
            .arg("daemon-reload")
            .output()
            .context("Failed to run systemctl daemon-reload")?;
        if !reload.status.success() {
            let stderr = String::from_utf8_lossy(&reload.stderr);
            anyhow::bail!("systemctl daemon-reload failed: {}", stderr.trim());
        }

        let enable = std::process::Command::new("systemctl")
            .args(["enable", UNIT_NAME])
            .output()
            .context("Failed to run systemctl enable")?;
        if !enable.status.success() {
            let stderr = String::from_utf8_lossy(&enable.stderr);
            anyhow::bail!("systemctl enable {} failed: {}", UNIT_NAME, stderr.trim());
        }
        Ok(())
    }

    pub fn start_task() -> Result<()> {
        let out = std::process::Command::new("systemctl")
            .args(["start", UNIT_NAME])
            .output()
            .context("Failed to run systemctl start")?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            anyhow::bail!("systemctl start {} failed: {}", UNIT_NAME, stderr.trim());
        }
        Ok(())
    }

    pub fn stop_task() -> Result<()> {
        if !is_task_installed() {
            return Ok(());
        }
        let _ = std::process::Command::new("systemctl")
            .args(["stop", UNIT_NAME])
            .output();
        Ok(())
    }

    pub fn remove_scheduled_task() -> Result<()> {
        if !is_task_installed() {
            return Ok(());
        }
        let _ = std::process::Command::new("systemctl")
            .args(["disable", "--now", UNIT_NAME])
            .output();
        std::fs::remove_file(SYSTEMD_UNIT_PATH)
            .with_context(|| format!("Cannot remove {}", SYSTEMD_UNIT_PATH))?;
        let _ = std::process::Command::new("systemctl")
            .arg("daemon-reload")
            .output();
        Ok(())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod imp {
    use anyhow::Result;
    pub fn is_task_installed() -> bool {
        false
    }
    pub fn install_scheduled_task(_exe_path: &str, _args: &str) -> Result<()> {
        Ok(())
    }
    pub fn start_task() -> Result<()> {
        Ok(())
    }
    pub fn stop_task() -> Result<()> {
        Ok(())
    }
    pub fn remove_scheduled_task() -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_systemd_unit() {
        let unit = build_systemd_unit(
            "/usr/local/bin/antigravity-unlocker-pro",
            "dns-serve --upstream 8.8.8.8",
        );
        assert!(unit.contains("[Unit]"));
        assert!(unit.contains("[Service]"));
        assert!(unit.contains(
            "ExecStart=\"/usr/local/bin/antigravity-unlocker-pro\" dns-serve --upstream 8.8.8.8"
        ));
        assert!(unit.contains("WantedBy=multi-user.target"));
    }
}
