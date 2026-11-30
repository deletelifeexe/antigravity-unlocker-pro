use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use sha2::{Digest, Sha256};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Signature status of a single Antigravity binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigStatus {
    /// Both original signatures present — unpatched binary.
    Original,
    /// Both patched signatures present — fully patched binary.
    Patched,
    /// Only one of the two signatures was changed.
    PartiallyPatched,
    /// Neither original nor patched signatures found.
    UnknownSignature,
}

impl std::fmt::Display for SigStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Original => write!(f, "Original"),
            Self::Patched => write!(f, "Patched"),
            Self::PartiallyPatched => write!(f, "PartiallyPatched"),
            Self::UnknownSignature => write!(f, "UnknownSignature"),
        }
    }
}

/// Information about a discovered Antigravity binary.
#[derive(Debug, Clone)]
pub struct BinaryInfo {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    pub status: SigStatus,
    pub has_bak: bool,
    pub in_state_json: bool,
}

/// Trace kind for third-party unlocker artifacts.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThirdPartyTraceKind {
    ActiveService,
    ScheduledTask,
    ResidualDirectory,
}

/// Traces of other (third-party) unlocker tools found on the system.
#[derive(Debug, Clone)]
pub struct ThirdPartyTrace {
    pub name: String,
    pub detail: String,
    pub kind: ThirdPartyTraceKind,
}

// ---------------------------------------------------------------------------
// Signature byte patterns
// ---------------------------------------------------------------------------

const ORIG_REGION: &[u8] = b"ineligible"; // 10 bytes
const PATCH_REGION: &[u8] = b"inexigible"; // 10 bytes

const ORIG_PROXY: &[u8] = b"https_proxy"; // 11 bytes
const PATCH_PROXY: &[u8] = b"AG_LS_PROXY"; // 11 bytes

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Compute SHA-256 hex digest for `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

/// Compute SHA-256 hex digest for a file.
#[allow(dead_code)]
pub fn sha256_file(path: &Path) -> Result<String> {
    let data = std::fs::read(path)
        .with_context(|| format!("Failed to read file for hashing: {}", path.display()))?;
    Ok(sha256_hex(&data))
}

/// Determine signature status by scanning the raw bytes.
pub fn classify_signatures(data: &[u8]) -> SigStatus {
    let has_orig_region = memchr::memmem::find(data, ORIG_REGION).is_some();
    let has_orig_proxy = memchr::memmem::find(data, ORIG_PROXY).is_some();
    let has_patch_region = memchr::memmem::find(data, PATCH_REGION).is_some();
    let has_patch_proxy = memchr::memmem::find(data, PATCH_PROXY).is_some();

    // When we look for `ineligible` we must exclude matches that are actually
    // `inexigible` (which contains `in` prefix but differs at byte 4).
    // `memmem::find` looks for exact sequences, so `ineligible` will NOT match
    // inside `inexigible` — they differ at byte 2 (`e` vs `e`) wait no:
    //   ineligible  -> i n e l i g i b l e
    //   inexigible  -> i n e x i g i b l e
    // The 4th byte differs (l vs x), so memmem won't confuse them. Good.

    // Similarly for `https_proxy` vs `AG_LS_PROXY`:
    //   https_proxy -> completely different prefix from AG_LS_PROXY.

    match (
        has_orig_region,
        has_orig_proxy,
        has_patch_region,
        has_patch_proxy,
    ) {
        (true, true, false, false) => SigStatus::Original,
        (false, false, true, true) => SigStatus::Patched,
        // Mixed states
        (true, false, false, true)
        | (false, true, true, false)
        | (true, false, true, false)
        | (false, true, false, true)
        | (true, true, true, false)
        | (true, true, false, true)
        | (false, false, true, false)
        | (false, false, false, true)
        | (true, false, false, false)
        | (false, true, false, false)
        | (true, false, true, true)
        | (false, true, true, true)
        | (true, true, true, true) => SigStatus::PartiallyPatched,
        (false, false, false, false) => SigStatus::UnknownSignature,
    }
}

// ---------------------------------------------------------------------------
// Binary name matching
// ---------------------------------------------------------------------------

/// Returns `true` if the file name matches one of the Antigravity binary
/// patterns we look for on the current OS.
pub fn is_target_binary(file_name: &str) -> bool {
    is_target_binary_for_os(file_name, cfg!(target_os = "linux"))
}

#[allow(dead_code)]
fn is_target_binary_for_os(file_name: &str, is_linux: bool) -> bool {
    let lower = file_name.to_ascii_lowercase();
    if lower.ends_with(".bak")
        || lower.ends_with(".tmp")
        || lower.ends_with(".log")
        || lower.ends_with(".sig")
        || lower.ends_with(".dll")
        || lower.ends_with(".so")
    {
        return false;
    }
    if is_linux {
        if lower.ends_with(".exe") {
            return false;
        }
        return lower == "agy" || lower.starts_with("language_server");
    }
    if lower == "agy.exe" {
        return true;
    }
    lower.starts_with("language_server") && lower.ends_with(".exe")
}

// ---------------------------------------------------------------------------
// Discovery
// ---------------------------------------------------------------------------

/// Discover Antigravity binaries in known locations.
pub fn discover_binaries(extra_path: Option<&Path>) -> Result<Vec<BinaryInfo>> {
    let mut results: Vec<BinaryInfo> = Vec::new();
    let mut seen = std::collections::HashSet::<PathBuf>::new();

    let state = load_state_json();

    // Collect candidate directories.
    let mut dirs: Vec<PathBuf> = Vec::new();

    // 1. Explicit --path
    if let Some(p) = extra_path {
        dirs.push(p.to_path_buf());
    }

    #[cfg(target_os = "windows")]
    {
        // 2. %LOCALAPPDATA%\Programs\Antigravity
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            dirs.push(PathBuf::from(&local).join("Programs").join("Antigravity"));
            dirs.push(PathBuf::from(&local).join("Antigravity"));
            dirs.push(PathBuf::from(&local).join("Programs").join("antigravity"));
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            dirs.push(PathBuf::from(&pf).join("Antigravity"));
        }

        // 4. Extension directories for VS Code family editors
        if let Ok(home) = std::env::var("USERPROFILE") {
            let home = PathBuf::from(&home);
            for sub in &[
                ".vscode/extensions",
                ".vscode-insiders/extensions",
                ".vscode-oss/extensions", // VSCodium
                ".cursor/extensions",
                ".windsurf/extensions",
            ] {
                dirs.push(home.join(sub));
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        // 2. Standard Linux / Fedora installation paths
        dirs.push(PathBuf::from("/usr/share/antigravity"));
        dirs.push(PathBuf::from("/opt/antigravity"));
        dirs.push(PathBuf::from("/usr/local/bin"));

        if let Ok(xdg_data) = std::env::var("XDG_DATA_HOME") {
            if !xdg_data.trim().is_empty() {
                dirs.push(PathBuf::from(&xdg_data).join("antigravity"));
            }
        }

        if let Ok(home) = std::env::var("HOME") {
            let home = PathBuf::from(&home);
            dirs.push(home.join(".local/share/antigravity"));
            dirs.push(home.join(".local/bin"));

            // Editor extensions (VS Code, VSCodium, Cursor, Windsurf, Antigravity, Flatpak)
            for sub in &[
                ".vscode/extensions",
                ".vscode-insiders/extensions",
                ".vscode-oss/extensions",
                ".cursor/extensions",
                ".windsurf/extensions",
                ".antigravity/extensions",
                ".var/app/com.visualstudio.code/data",
                ".var/app/com.visualstudio.code.insiders/data",
                ".var/app/com.vscodium.codium/data",
            ] {
                dirs.push(home.join(sub));
            }
        }
    }

    // 5. Directories from PATH
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            #[cfg(target_os = "linux")]
            if matches!(
                dir.to_str(),
                Some("/bin" | "/sbin" | "/usr/bin" | "/usr/sbin")
            ) {
                if dir.is_dir() {
                    check_dir_top_level(&dir, &mut results, &mut seen, &state);
                }
                continue;
            }
            dirs.push(dir);
        }
    }

    // Walk each directory (recursively) looking for target binaries.
    for dir in &dirs {
        if !dir.is_dir() {
            continue;
        }
        walk_for_binaries(dir, &mut results, &mut seen, &state)?;
    }

    Ok(results)
}

#[cfg(target_os = "linux")]
fn check_dir_top_level(
    dir: &Path,
    results: &mut Vec<BinaryInfo>,
    seen: &mut std::collections::HashSet<PathBuf>,
    state: &Option<StateFile>,
) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if !ft.is_file() && !ft.is_symlink() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !is_target_binary(name) {
            continue;
        }
        let canon = path.canonicalize().unwrap_or_else(|_| path.clone());
        if !canon.is_file() || !seen.insert(canon.clone()) {
            continue;
        }
        if let Ok(info) = inspect_binary(&canon, state) {
            results.push(info);
        }
    }
}

/// Recursively walk `dir` looking for target binaries.  Avoids symlink loops
/// by tracking canonical paths in `seen`.
fn walk_for_binaries(
    dir: &Path,
    results: &mut Vec<BinaryInfo>,
    seen: &mut std::collections::HashSet<PathBuf>,
    state: &Option<StateFile>,
) -> Result<()> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return Ok(()), // permission denied, missing, etc.
    };

    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let ft = match entry.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        let path = entry.path();

        if ft.is_dir() {
            walk_for_binaries(&path, results, seen, state)?;
        } else if ft.is_file() {
            let file_name = match path.file_name().and_then(|n| n.to_str()) {
                Some(n) => n.to_owned(),
                None => continue,
            };
            if !is_target_binary(&file_name) {
                continue;
            }
            let canonical = match path.canonicalize() {
                Ok(c) => c,
                Err(_) => path.clone(),
            };
            if !seen.insert(canonical) {
                continue; // already processed
            }

            match inspect_binary(&path, state) {
                Ok(info) => results.push(info),
                Err(_) => continue, // skip unreadable files
            }
        }
    }
    Ok(())
}

/// Read and classify a single binary.
fn inspect_binary(path: &Path, state: &Option<StateFile>) -> Result<BinaryInfo> {
    let data =
        std::fs::read(path).with_context(|| format!("Cannot read binary: {}", path.display()))?;
    let meta = std::fs::metadata(path)?;
    let sha = sha256_hex(&data);
    let status = classify_signatures(&data);

    let bak_path = bak_path_for(path);
    let has_bak = bak_path.exists();

    let canonical = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    let in_state = state.as_ref().is_some_and(|s| {
        s.entries.iter().any(|e| {
            Path::new(&e.original_path)
                .canonicalize()
                .unwrap_or_else(|_| PathBuf::from(&e.original_path))
                == canonical
        })
    });

    Ok(BinaryInfo {
        path: path.to_path_buf(),
        size: meta.len(),
        sha256: sha,
        status,
        has_bak,
        in_state_json: in_state,
    })
}

/// Return the `.bak` path that sits next to `binary_path`.
pub fn bak_path_for(binary_path: &Path) -> PathBuf {
    let mut bak = binary_path.to_path_buf();
    let mut ext = bak.extension().unwrap_or_default().to_os_string();
    ext.push(".bak");
    bak.set_extension(ext);
    bak
}

// ---------------------------------------------------------------------------
// Third-party unlocker detection (read-only, for --scan report)
// ---------------------------------------------------------------------------

/// Look for traces of other known unlocker tools.
pub fn detect_third_party_traces() -> Vec<ThirdPartyTrace> {
    #[cfg(target_os = "windows")]
    {
        let mut traces = Vec::new();

        // Check for AGUnlocker Windows service via registry (read-only).
        let service_registered = service_key_exists("AGUnlocker");
        if service_registered {
            traces.push(ThirdPartyTrace {
                name: "AGUnlocker".into(),
                detail: "Windows service 'AGUnlocker' registered".into(),
                kind: ThirdPartyTraceKind::ActiveService,
            });
        }

        // 1. AGUnlocker residual data directory
        if let Ok(pd) = std::env::var("ProgramData") {
            let ag_dir = PathBuf::from(&pd).join("AGUnlocker");
            if ag_dir.exists() {
                traces.push(ThirdPartyTrace {
                    name: "AGUnlocker".into(),
                    detail: format!("Data directory found: {}", ag_dir.display()),
                    kind: if service_registered {
                        ThirdPartyTraceKind::ActiveService
                    } else {
                        ThirdPartyTraceKind::ResidualDirectory
                    },
                });
            }
        }

        // 2. Scheduled task "AntigravityBypassRussia"
        if scheduled_task_exists("AntigravityBypassRussia") {
            traces.push(ThirdPartyTrace {
                name: "AntigravityBypassRussia".into(),
                detail: "Scheduled task 'AntigravityBypassRussia' found".into(),
                kind: ThirdPartyTraceKind::ScheduledTask,
            });
        }

        traces
    }

    #[cfg(target_os = "linux")]
    {
        let mut traces = Vec::new();
        let unit_names = ["antigravity-bypass-russia.service", "ag-dns.service"];
        let mut dirs = vec![
            PathBuf::from("/etc/systemd/system"),
            PathBuf::from("/usr/lib/systemd/system"),
        ];
        if let Ok(home) = std::env::var("HOME") {
            dirs.push(PathBuf::from(home).join(".config/systemd/user"));
        }

        for unit in unit_names {
            for dir in &dirs {
                let p = dir.join(unit);
                if p.exists() {
                    traces.push(ThirdPartyTrace {
                        name: unit.trim_end_matches(".service").into(),
                        detail: format!("Third-party systemd unit found: {}", p.display()),
                        kind: ThirdPartyTraceKind::ActiveService,
                    });
                }
            }
        }

        traces
    }

    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Vec::new()
    }
}

/// Check whether a Windows service registry key exists (read-only).
#[cfg(target_os = "windows")]
fn service_key_exists(service_name: &str) -> bool {
    let key_path = format!("SYSTEM\\CurrentControlSet\\Services\\{}", service_name);
    // Open HKLM key read-only via windows-sys.
    use windows_sys::Win32::System::Registry::*;
    let mut hkey: HKEY = std::ptr::null_mut();
    let wide: Vec<u16> = key_path.encode_utf16().chain(std::iter::once(0)).collect();
    let status =
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_READ, &mut hkey) };
    if status == 0 {
        unsafe { RegCloseKey(hkey) };
        true
    } else {
        false
    }
}

/// Heuristic check for a scheduled task by looking for its XML definition
/// in `%SystemRoot%\System32\Tasks`.
#[cfg(target_os = "windows")]
fn scheduled_task_exists(task_name: &str) -> bool {
    if let Ok(sysroot) = std::env::var("SystemRoot") {
        let task_path = PathBuf::from(&sysroot)
            .join("System32")
            .join("Tasks")
            .join(task_name);
        if task_path.exists() {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// state.json persistence
// ---------------------------------------------------------------------------

/// Path to the application state file.
pub fn state_json_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let local = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| ".".into());
        PathBuf::from(local)
            .join("AntigravityUnlockerPro")
            .join("state.json")
    }

    #[cfg(not(target_os = "windows"))]
    {
        let base = if let Ok(xdg) = std::env::var("XDG_DATA_HOME") {
            if !xdg.trim().is_empty() {
                PathBuf::from(xdg)
            } else {
                PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
                    .join(".local/share")
            }
        } else {
            PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".local/share")
        };
        base.join("antigravity-unlocker-pro").join("state.json")
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct StateEntry {
    pub original_path: String,
    pub original_sha256: String,
    pub patched_sha256: String,
    pub bak_path: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct StateFile {
    #[serde(default)]
    pub entries: Vec<StateEntry>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub last_heal_ts: Option<u64>,
}

/// Current UNIX timestamp in seconds.
pub fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Record the timestamp of the latest successful Self-Heal in `state.json`.
pub fn record_last_heal_now() -> Result<()> {
    let mut state = load_state_json().unwrap_or_default();
    state.last_heal_ts = Some(unix_now_secs());
    save_state_json(&state)
}

/// Read the timestamp of the latest successful Self-Heal from `state.json`.
pub fn get_last_heal_ts() -> Option<u64> {
    load_state_json().and_then(|s| s.last_heal_ts)
}

pub fn load_state_json() -> Option<StateFile> {
    let path = state_json_path();
    let data = std::fs::read_to_string(&path).ok()?;
    serde_json::from_str(&data).ok()
}

pub fn save_state_json(state: &StateFile) -> Result<()> {
    let path = state_json_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("Cannot create state directory: {}", parent.display()))?;
    }
    let json = serde_json::to_string_pretty(state)?;
    std::fs::write(&path, json)
        .with_context(|| format!("Cannot write state file: {}", path.display()))?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_original() {
        let mut data = vec![0u8; 256];
        let off1 = 10;
        data[off1..off1 + ORIG_REGION.len()].copy_from_slice(ORIG_REGION);
        let off2 = 100;
        data[off2..off2 + ORIG_PROXY.len()].copy_from_slice(ORIG_PROXY);
        assert_eq!(classify_signatures(&data), SigStatus::Original);
    }

    #[test]
    fn test_classify_patched() {
        let mut data = vec![0u8; 256];
        let off1 = 10;
        data[off1..off1 + PATCH_REGION.len()].copy_from_slice(PATCH_REGION);
        let off2 = 100;
        data[off2..off2 + PATCH_PROXY.len()].copy_from_slice(PATCH_PROXY);
        assert_eq!(classify_signatures(&data), SigStatus::Patched);
    }

    #[test]
    fn test_classify_unknown() {
        let data = vec![0u8; 256];
        assert_eq!(classify_signatures(&data), SigStatus::UnknownSignature);
    }

    #[test]
    fn test_classify_partially_patched() {
        // Only region patched, proxy still original.
        let mut data = vec![0u8; 256];
        data[10..10 + PATCH_REGION.len()].copy_from_slice(PATCH_REGION);
        data[100..100 + ORIG_PROXY.len()].copy_from_slice(ORIG_PROXY);
        assert_eq!(classify_signatures(&data), SigStatus::PartiallyPatched);
    }

    #[test]
    fn test_is_target_binary() {
        // Windows patterns
        assert!(is_target_binary_for_os("language_server.exe", false));
        assert!(is_target_binary_for_os(
            "language_server_windows_x64.exe",
            false
        ));
        assert!(is_target_binary_for_os(
            "language_server_windows_arm64.exe",
            false
        ));
        assert!(is_target_binary_for_os("agy.exe", false));
        assert!(is_target_binary_for_os("AGY.EXE", false));
        assert!(!is_target_binary_for_os("notepad.exe", false));
        assert!(!is_target_binary_for_os("language_server.dll", false));

        // Linux ELF patterns (must exclude .exe and .bak)
        assert!(is_target_binary_for_os("language_server", true));
        assert!(is_target_binary_for_os("language_server_linux_x64", true));
        assert!(is_target_binary_for_os("language_server_linux_arm64", true));
        assert!(is_target_binary_for_os("agy", true));
        assert!(!is_target_binary_for_os(
            "language_server_linux_x64.bak",
            true
        ));
        assert!(!is_target_binary_for_os("language_server.exe", true));
        assert!(!is_target_binary_for_os("agy.exe", true));
    }
}
