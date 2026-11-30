use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};

use crate::net::detector::TunKind;

/// A running process that matches our targets.
#[derive(Debug)]
pub struct TargetProcess {
    pub pid: u32,
    pub name: String,
}

const TARGET_PREFIXES: &[&str] = &["language_server"];
const TARGET_EXACT: &[&str] = &["antigravity.exe", "agy.exe", "antigravity", "agy"];

fn is_target_process_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("antigravity-unlocker") {
        return false;
    }
    if TARGET_EXACT.iter().any(|&t| lower == t) {
        return true;
    }
    TARGET_PREFIXES.iter().any(|&p| lower.starts_with(p))
}

const VPN_PATTERNS: &[(&str, TunKind)] = &[
    ("clash-verge", TunKind::ClashVerge),
    ("verge-mihomo", TunKind::Mihomo),
    ("clash-meta", TunKind::Mihomo),
    ("mihomo", TunKind::Mihomo),
    ("clash.exe", TunKind::ClashVerge),
    ("hiddify", TunKind::Hiddify),
    ("amneziavpn", TunKind::AmneziaVpn),
    ("amnezywg", TunKind::AmneziaVpn),
    ("amneziawg", TunKind::AmneziaVpn),
    ("v2rayn", TunKind::V2rayN),
    ("v2ray", TunKind::V2rayN),
    ("xray", TunKind::V2rayN),
    ("nekobox", TunKind::NekoBox),
    ("nekoray", TunKind::NekoBox),
    ("sing-box", TunKind::SingBox),
    ("wg-quick", TunKind::WireGuard),
    ("wireguard", TunKind::WireGuard),
    ("openvpn", TunKind::OpenVpn),
    ("outline", TunKind::Outline),
    ("shadowsocks", TunKind::Shadowsocks),
    ("ss-local", TunKind::Shadowsocks),
    ("wintun", TunKind::Wintun),
];

/// Enumerate running processes and return those that match Antigravity binary names.
pub fn find_target_processes() -> Result<Vec<TargetProcess>> {
    imp::find_target_processes()
}

/// Find running VPN/TUN-related processes (Clash Verge, Mihomo, Hiddify, WireGuard, etc.).
pub fn find_target_vpn_processes() -> Result<Vec<(String, TunKind)>> {
    imp::find_target_vpn_processes()
}

/// Terminate a process by PID. Returns Ok(()) if the process was terminated
/// or was already gone.
#[allow(dead_code)]
pub fn terminate_process(pid: u32) -> Result<()> {
    imp::terminate_process(pid)
}

/// Kill all running Antigravity processes we can find.
pub fn kill_all_target_processes() -> Result<usize> {
    let procs = find_target_processes()?;
    let count = procs.len();
    for p in &procs {
        terminate_process(p.pid)
            .with_context(|| format!("Failed to terminate PID {} ({})", p.pid, p.name))?;
    }
    Ok(count)
}

/// Ensure `path` is no longer exclusively locked / held open by another process.
pub fn wait_for_file_release(path: &Path, max_retries: u32, delay: Duration) -> Result<()> {
    imp::wait_for_file_release(path, max_retries, delay)
}

// ---------------------------------------------------------------------------
// Windows implementation (Toolhelp32 + OpenProcess/TerminateProcess + CreateFileW)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
mod imp {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::path::Path;
    use std::thread;
    use std::time::Duration;

    use anyhow::{bail, Result};
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::*;

    use super::{is_target_process_name, TargetProcess, VPN_PATTERNS};
    use crate::net::detector::TunKind;

    fn enumerate_process_names() -> Result<Vec<(u32, String)>> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            bail!("CreateToolhelp32Snapshot failed");
        }

        let mut results = Vec::new();
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            cntUsage: 0,
            th32ProcessID: 0,
            th32DefaultHeapID: 0,
            th32ModuleID: 0,
            cntThreads: 0,
            th32ParentProcessID: 0,
            pcPriClassBase: 0,
            dwFlags: 0,
            szExeFile: [0u16; 260],
        };

        let ok = unsafe { Process32FirstW(snap, &mut entry) };
        if ok == 0 {
            unsafe { CloseHandle(snap) };
            return Ok(results);
        }

        loop {
            let name_len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = OsString::from_wide(&entry.szExeFile[..name_len])
                .to_string_lossy()
                .into_owned();
            results.push((entry.th32ProcessID, name));

            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }

        unsafe { CloseHandle(snap) };
        Ok(results)
    }

    pub fn find_target_processes() -> Result<Vec<TargetProcess>> {
        let mut results = Vec::new();
        for (pid, name) in enumerate_process_names()? {
            if is_target_process_name(&name) {
                results.push(TargetProcess { pid, name });
            }
        }
        Ok(results)
    }

    pub fn find_target_vpn_processes() -> Result<Vec<(String, TunKind)>> {
        let mut results = Vec::new();
        for (_, name) in enumerate_process_names()? {
            let lower = name.to_ascii_lowercase();
            for &(pattern, kind) in VPN_PATTERNS {
                if lower.contains(pattern) {
                    results.push((name.clone(), kind));
                    break;
                }
            }
        }
        Ok(results)
    }

    pub fn terminate_process(pid: u32) -> Result<()> {
        let handle = unsafe { OpenProcess(PROCESS_TERMINATE | 0x00100000, 0, pid) };
        if handle.is_null() {
            return Ok(());
        }
        let ok = unsafe { TerminateProcess(handle, 1) };
        if ok == 0 {
            unsafe { CloseHandle(handle) };
            return Ok(());
        }
        unsafe { WaitForSingleObject(handle, 5000) };
        unsafe { CloseHandle(handle) };
        Ok(())
    }

    pub fn wait_for_file_release(path: &Path, max_retries: u32, delay: Duration) -> Result<()> {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::*;

        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();

        for attempt in 0..=max_retries {
            let handle = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    std::ptr::null(),
                    OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL,
                    std::ptr::null_mut(),
                )
            };

            if handle != INVALID_HANDLE_VALUE {
                unsafe { CloseHandle(handle) };
                return Ok(());
            }

            if attempt < max_retries {
                thread::sleep(delay);
            }
        }

        bail!(
            "File is still locked after {} retries: {}",
            max_retries,
            path.display()
        )
    }
}

// ---------------------------------------------------------------------------
// Linux implementation (/proc enumeration + SIGTERM/SIGKILL)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod imp {
    use std::path::Path;
    use std::thread;
    use std::time::Duration;

    use anyhow::{bail, Result};

    use super::{is_target_process_name, TargetProcess, VPN_PATTERNS};
    use crate::net::detector::TunKind;

    fn enumerate_linux_processes() -> Result<Vec<(u32, String, String)>> {
        let mut results = Vec::new();
        let entries = match std::fs::read_dir("/proc") {
            Ok(e) => e,
            Err(_) => return Ok(results),
        };
        let self_pid = std::process::id();

        for entry in entries.flatten() {
            let pid_str = entry.file_name().to_string_lossy().into_owned();
            let Ok(pid) = pid_str.parse::<u32>() else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            let proc_dir = entry.path();
            let comm = std::fs::read_to_string(proc_dir.join("comm"))
                .map(|s| s.trim().to_string())
                .unwrap_or_default();
            let cmdline_name = std::fs::read(proc_dir.join("cmdline"))
                .ok()
                .and_then(|bytes| {
                    let first = bytes.split(|&b| b == 0).next()?;
                    let s = String::from_utf8_lossy(first).into_owned();
                    Path::new(&s)
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                })
                .unwrap_or_default();

            if !comm.is_empty() || !cmdline_name.is_empty() {
                results.push((pid, comm, cmdline_name));
            }
        }
        Ok(results)
    }

    pub fn find_target_processes() -> Result<Vec<TargetProcess>> {
        let mut results = Vec::new();
        for (pid, comm, cmd_name) in enumerate_linux_processes()? {
            if is_target_process_name(&cmd_name) {
                results.push(TargetProcess {
                    pid,
                    name: cmd_name,
                });
            } else if is_target_process_name(&comm) {
                results.push(TargetProcess { pid, name: comm });
            }
        }
        Ok(results)
    }

    pub fn find_target_vpn_processes() -> Result<Vec<(String, TunKind)>> {
        let mut results = Vec::new();
        for (_, comm, cmd_name) in enumerate_linux_processes()? {
            let candidate = if cmd_name.is_empty() {
                &comm
            } else {
                &cmd_name
            };
            let lower_cmd = candidate.to_ascii_lowercase();
            let lower_comm = comm.to_ascii_lowercase();

            for &(pattern, kind) in VPN_PATTERNS {
                if lower_cmd.contains(pattern) || lower_comm.contains(pattern) {
                    results.push((candidate.clone(), kind));
                    break;
                }
            }
        }
        Ok(results)
    }

    pub fn terminate_process(pid: u32) -> Result<()> {
        let raw_pid = pid as libc::pid_t;
        let rc = unsafe { libc::kill(raw_pid, libc::SIGTERM) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            if err.raw_os_error() == Some(libc::EPERM) {
                bail!(
                    "Permission denied sending SIGTERM to PID {pid} (try running with sudo/pkexec)"
                );
            }
            return Err(err.into());
        }

        // Wait up to 3s for graceful shutdown before SIGKILL.
        for _ in 0..30 {
            let alive = unsafe { libc::kill(raw_pid, 0) };
            if alive != 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    return Ok(());
                }
            }
            thread::sleep(Duration::from_millis(100));
        }

        let _ = unsafe { libc::kill(raw_pid, libc::SIGKILL) };
        thread::sleep(Duration::from_millis(200));
        Ok(())
    }

    pub fn wait_for_file_release(path: &Path, max_retries: u32, delay: Duration) -> Result<()> {
        let target = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
        for attempt in 0..=max_retries {
            let mut in_use = false;
            if let Ok(entries) = std::fs::read_dir("/proc") {
                for entry in entries.flatten() {
                    if !entry
                        .file_name()
                        .to_string_lossy()
                        .chars()
                        .all(|c| c.is_ascii_digit())
                    {
                        continue;
                    }
                    if let Ok(exe) = std::fs::read_link(entry.path().join("exe")) {
                        if exe == target {
                            in_use = true;
                            break;
                        }
                    }
                }
            }
            if !in_use || attempt == max_retries {
                return Ok(());
            }
            thread::sleep(delay);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_target_process_name_matching() {
        assert!(is_target_process_name("language_server_windows_x64.exe"));
        assert!(is_target_process_name("language_server_linux_x64"));
        assert!(is_target_process_name("language_server"));
        assert!(is_target_process_name("Antigravity.exe"));
        assert!(is_target_process_name("antigravity"));
        assert!(is_target_process_name("agy"));
        assert!(!is_target_process_name("antigravity-unlocker-pro"));
        assert!(!is_target_process_name("antigravity-unlocker-pro.exe"));
    }
}
