use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::Path;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
use windows_sys::Win32::System::Threading::*;

use crate::net::detector::TunKind;

// ---------------------------------------------------------------------------
// Process discovery via Toolhelp32
// ---------------------------------------------------------------------------

/// A running process that matches our targets.
#[derive(Debug)]
pub struct TargetProcess {
    pub pid: u32,
    pub name: String,
}

/// Names we look for (case-insensitive comparison).
const TARGET_PREFIXES: &[&str] = &["language_server"];
const TARGET_EXACT: &[&str] = &["antigravity.exe", "agy.exe"];

fn is_target_process_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if TARGET_EXACT.iter().any(|&t| lower == t) {
        return true;
    }
    if TARGET_PREFIXES
        .iter()
        .any(|&p| lower.starts_with(p) && lower.ends_with(".exe"))
    {
        return true;
    }
    false
}

/// Enumerate running processes and return those that match Antigravity
/// binary names.
pub fn find_target_processes() -> Result<Vec<TargetProcess>> {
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

        if is_target_process_name(&name) {
            results.push(TargetProcess {
                pid: entry.th32ProcessID,
                name,
            });
        }

        let ok = unsafe { Process32NextW(snap, &mut entry) };
        if ok == 0 {
            break;
        }
    }

    unsafe { CloseHandle(snap) };
    Ok(results)
}

// ---------------------------------------------------------------------------
// VPN / TUN process detection
// ---------------------------------------------------------------------------

const VPN_PATTERNS: &[(&str, TunKind)] = &[
    ("clash-verge", TunKind::ClashVerge),
    ("clash-meta", TunKind::Mihomo),
    ("mihomo", TunKind::Mihomo),
    ("clash.exe", TunKind::ClashVerge),
    ("hiddify", TunKind::Hiddify),
    ("amneziavpn", TunKind::AmneziaVpn),
    ("amnezywg", TunKind::AmneziaVpn),
    ("amneziawg", TunKind::AmneziaVpn),
    ("v2rayn", TunKind::V2rayN),
    ("v2ray.exe", TunKind::V2rayN),
    ("xray.exe", TunKind::V2rayN),
    ("nekobox", TunKind::NekoBox),
    ("nekoray", TunKind::NekoBox),
    ("sing-box", TunKind::SingBox),
    ("wireguard", TunKind::WireGuard),
    ("openvpn", TunKind::OpenVpn),
    ("outline", TunKind::Outline),
    ("shadowsocks", TunKind::Shadowsocks),
    ("ss-local", TunKind::Shadowsocks),
    ("wintun", TunKind::Wintun),
];

/// Find running VPN/TUN-related processes (Clash Verge, WireGuard, etc.).
pub fn find_target_vpn_processes() -> Result<Vec<(String, TunKind)>> {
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
        let lower = name.to_ascii_lowercase();

        for &(pattern, kind) in VPN_PATTERNS {
            if lower.contains(pattern) {
                results.push((name.clone(), kind));
                break;
            }
        }

        let ok = unsafe { Process32NextW(snap, &mut entry) };
        if ok == 0 {
            break;
        }
    }

    unsafe { CloseHandle(snap) };
    Ok(results)
}

/// Terminate a process by PID. Returns Ok(()) if the process was terminated
/// or was already gone.
pub fn terminate_process(pid: u32) -> Result<()> {
    let handle = unsafe {
        OpenProcess(
            PROCESS_TERMINATE | 0x00100000, /* SYNCHRONIZE */
            0,
            pid,
        )
    };
    if handle.is_null() {
        // The process may have already exited.
        return Ok(());
    }

    let ok = unsafe { TerminateProcess(handle, 1) };
    if ok == 0 {
        unsafe { CloseHandle(handle) };
        // Could already be gone — not an error.
        return Ok(());
    }

    // Wait up to 5 seconds for the process to actually exit.
    unsafe { WaitForSingleObject(handle, 5000) };
    unsafe { CloseHandle(handle) };
    Ok(())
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

/// Try to exclusively open `path` to confirm no other process holds it.
/// Retries up to `max_retries` times with `delay` between attempts.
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
                0, // no sharing — exclusive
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
