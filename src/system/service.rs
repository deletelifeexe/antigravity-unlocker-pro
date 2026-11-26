use anyhow::{Context, Result};

// ---------------------------------------------------------------------------
// Scheduled task management via schtasks.exe
// ---------------------------------------------------------------------------

/// Our scheduled task name.
const TASK_NAME: &str = "AntigravityUnlockerPro";

/// Check if our scheduled task is installed.
pub fn is_task_installed() -> bool {
    let output = std::process::Command::new("schtasks")
        .args(["/Query", "/TN", TASK_NAME])
        .output();
    match output {
        Ok(o) => o.status.success(),
        Err(_) => false,
    }
}

/// Install a scheduled task that runs `exe_path` with given arguments
/// at system startup (or on-demand).
pub fn install_scheduled_task(exe_path: &str, args: &str) -> Result<()> {
    // Remove any existing task first.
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

/// Start the scheduled task immediately.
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

/// Stop the scheduled task.
pub fn stop_task() -> Result<()> {
    let output = std::process::Command::new("schtasks")
        .args(["/End", "/TN", TASK_NAME])
        .output()
        .context("Failed to run schtasks /End")?;

    // Not an error if the task wasn't running.
    let _ = output;
    Ok(())
}

/// Remove the scheduled task.
pub fn remove_scheduled_task() -> Result<()> {
    let output = std::process::Command::new("schtasks")
        .args(["/Delete", "/TN", TASK_NAME, "/F"])
        .output()
        .context("Failed to run schtasks /Delete")?;

    // Not an error if the task didn't exist.
    let _ = output;
    Ok(())
}
