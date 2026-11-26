use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::Security::*;
use windows_sys::Win32::System::Threading::*;

// ---------------------------------------------------------------------------
// UAC / elevation check
// ---------------------------------------------------------------------------

/// Check whether the current process is running with administrator privileges.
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

/// Return an error with a user-friendly message if admin rights are required
/// but not present.
pub fn require_admin(operation: &str) -> Result<()> {
    if is_admin() {
        return Ok(());
    }
    bail!(
        "Operation '{}' requires administrator privileges.\n{}",
        operation,
        elevation_hint()
    );
}

/// Return a human-readable hint about how to elevate.
pub fn elevation_hint() -> &'static str {
    "Tip: Right-click your terminal → 'Run as administrator', then retry the command."
}

/// Relaunch the current executable with UAC elevation (`runas` via `ShellExecuteW`).
/// If elevation succeeds, the caller should exit the current non-elevated process.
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

    // ShellExecuteW returns > 32 on success.
    if (res as isize) <= 32 {
        bail!(
            "Запрос повышения прав UAC отклонён или завершился ошибкой (код {}).",
            res as isize
        );
    }
    Ok(())
}

/// Detach/hide the console window when launched via double-click (no CLI args),
/// so no blank console window flashes behind the GUI.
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
