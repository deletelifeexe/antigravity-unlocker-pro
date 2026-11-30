use anyhow::{bail, Result};

// ---------------------------------------------------------------------------
// Privilege / elevation check (UAC on Windows, euid/pkexec/sudo on Linux)
// ---------------------------------------------------------------------------

/// Check whether the current process is running with elevated privileges
/// (Administrator on Windows, root / euid == 0 on Linux).
pub fn is_admin() -> bool {
    imp::is_admin()
}

/// Return an error with a user-friendly message if admin/root rights are required
/// but not present.
pub fn require_admin(operation: &str) -> Result<()> {
    if is_admin() {
        return Ok(());
    }
    #[cfg(target_os = "windows")]
    let msg = format!(
        "Operation '{}' requires administrator privileges.\n{}",
        operation,
        elevation_hint()
    );
    #[cfg(target_os = "linux")]
    let msg = format!(
        "Operation '{}' requires root privileges (sudo / pkexec).\n{}",
        operation,
        elevation_hint()
    );
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    let msg = format!(
        "Operation '{}' requires elevated privileges.\n{}",
        operation,
        elevation_hint()
    );
    bail!("{}", msg);
}

/// Return a human-readable hint about how to elevate.
pub fn elevation_hint() -> &'static str {
    imp::elevation_hint()
}

/// Relaunch the current executable with elevated privileges
/// (`runas` via `ShellExecuteW` on Windows, `pkexec` on Linux).
pub fn relaunch_as_admin() -> Result<()> {
    imp::relaunch_as_admin()
}

/// Detach/hide the console window when launched via double-click (Windows GUI).
/// No-op on Linux.
pub fn hide_console_if_standalone() {
    imp::hide_console_if_standalone();
}

#[cfg(target_os = "windows")]
mod imp {
    use anyhow::{bail, Result};
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::System::Threading::*;

    pub fn is_admin() -> bool {
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            let ok = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token);
            if ok == 0 {
                return false;
            }

            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut size: u32 = std::mem::size_of::<TOKEN_ELEVATION>() as u32;

            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size,
                &mut size,
            );
            CloseHandle(token);

            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    pub fn elevation_hint() -> &'static str {
        "Tip: Right-click your terminal -> 'Run as administrator', then retry the command."
    }

    pub fn relaunch_as_admin() -> Result<()> {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

        let exe = std::env::current_exe()?;
        let wide_verb: Vec<u16> = "runas\0".encode_utf16().collect();
        let wide_exe: Vec<u16> = exe
            .as_os_str()
            .to_string_lossy()
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();

        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                wide_verb.as_ptr(),
                wide_exe.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        };

        if (res as isize) <= 32 {
            bail!(
                "Запрос повышения прав UAC отклонён или завершился ошибкой (код {}).",
                res as isize
            );
        }
        Ok(())
    }

    pub fn hide_console_if_standalone() {
        use windows_sys::Win32::System::Console::{
            FreeConsole, GetConsoleProcessList, GetConsoleWindow,
        };
        use windows_sys::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE};

        unsafe {
            let hwnd = GetConsoleWindow();
            if !hwnd.is_null() {
                let mut pids = [0u32; 4];
                let count = GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32);
                if count <= 1 {
                    let _ = ShowWindow(hwnd, SW_HIDE);
                    let _ = FreeConsole();
                }
            }
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use anyhow::{bail, Result};

    pub fn is_admin() -> bool {
        unsafe { libc::geteuid() == 0 }
    }

    pub fn elevation_hint() -> &'static str {
        "Tip: Run with sudo or pkexec (for example: sudo -E ./antigravity-unlocker-pro ...)."
    }

    pub fn relaunch_as_admin() -> Result<()> {
        let exe = std::env::current_exe()?;
        let mut cmd = std::process::Command::new("pkexec");
        cmd.arg("env");

        for var in [
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "XAUTHORITY",
            "HOME",
            "XDG_DATA_HOME",
            "XDG_CONFIG_HOME",
            "XDG_CACHE_HOME",
        ] {
            if let Ok(val) = std::env::var(var) {
                if !val.is_empty() {
                    cmd.arg(format!("{}={}", var, val));
                }
            }
        }
        cmd.arg(&exe);

        match cmd.spawn() {
            Ok(_child) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                bail!(
                    "pkexec не найден. Запустите из терминала с правами root:\n  sudo -E \"{}\"",
                    exe.display()
                );
            }
            Err(e) => {
                bail!(
                    "Не удалось запустить pkexec ({}). Попробуйте:\n  sudo -E \"{}\"",
                    e,
                    exe.display()
                );
            }
        }
    }

    pub fn hide_console_if_standalone() {}
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod imp {
    use anyhow::{bail, Result};
    pub fn is_admin() -> bool {
        false
    }
    pub fn elevation_hint() -> &'static str {
        "Run with elevated privileges."
    }
    pub fn relaunch_as_admin() -> Result<()> {
        bail!("Elevation is not implemented on this OS.")
    }
    pub fn hide_console_if_standalone() {}
}
