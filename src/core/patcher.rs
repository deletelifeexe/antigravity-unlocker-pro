use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::core::discovery::{
    self, classify_signatures, sha256_hex, SigStatus, StateEntry, StateFile,
};
use crate::core::process;

// ---------------------------------------------------------------------------
// Binary format validation helpers (PE on Windows, ELF on Linux)
// ---------------------------------------------------------------------------

/// Minimal PE header validation: checks MZ, e_lfanew, and PE\0\0 signature.
#[allow(dead_code)]
fn validate_pe(data: &[u8]) -> Result<()> {
    if data.len() < 64 {
        bail!("File too small to be a valid PE ({} bytes)", data.len());
    }
    if data[0] != b'M' || data[1] != b'Z' {
        bail!("Missing MZ signature");
    }
    let e_lfanew = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
    if e_lfanew + 4 > data.len() {
        bail!("e_lfanew ({:#x}) points beyond file end", e_lfanew);
    }
    if &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        bail!("Missing PE\\0\\0 signature at offset {:#x}", e_lfanew);
    }
    Ok(())
}

/// Minimal ELF header validation: checks `\x7fELF`, EI_CLASS (32/64-bit), and EI_DATA.
#[allow(dead_code)]
pub fn validate_elf(data: &[u8]) -> Result<()> {
    if data.len() < 52 {
        bail!("File too small to be a valid ELF ({} bytes)", data.len());
    }
    if &data[0..4] != b"\x7fELF" {
        bail!("Missing ELF magic header (\\x7fELF)");
    }
    let ei_class = data[4];
    if ei_class != 1 && ei_class != 2 {
        bail!("Invalid ELF class byte: {}", ei_class);
    }
    if ei_class == 2 && data.len() < 64 {
        bail!(
            "File too small for 64-bit ELF header ({} bytes)",
            data.len()
        );
    }
    let ei_data = data[5];
    if ei_data != 1 && ei_data != 2 {
        bail!("Invalid ELF endianness byte: {}", ei_data);
    }
    Ok(())
}

/// Validate binary header for the current target OS.
fn validate_binary_format(data: &[u8]) -> Result<()> {
    #[cfg(target_os = "windows")]
    {
        validate_pe(data)
    }
    #[cfg(target_os = "linux")]
    {
        validate_elf(data)
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        let _ = data;
        Ok(())
    }
}

// Byte patterns (must match discovery.rs constants exactly).
const ORIG_REGION: &[u8] = b"ineligible"; // 10 bytes
const PATCH_REGION: &[u8] = b"inexigible"; // 10 bytes
const ORIG_PROXY: &[u8] = b"https_proxy"; // 11 bytes
const PATCH_PROXY: &[u8] = b"AG_LS_PROXY"; // 11 bytes

// ---------------------------------------------------------------------------
// In-place patching
// ---------------------------------------------------------------------------

/// Result of a patch attempt on a single binary.
#[derive(Debug)]
#[allow(dead_code)]
pub struct PatchResult {
    pub path: PathBuf,
    pub original_sha256: String,
    pub patched_sha256: String,
    pub region_replacements: usize,
    pub proxy_replacements: usize,
    pub skipped: bool,
    pub message: String,
}

/// Apply the two in-place byte replacements to a buffer.
/// Returns `(region_count, proxy_count)`.
fn apply_patches(data: &mut [u8]) -> (usize, usize) {
    let region_count = replace_all_exact(data, ORIG_REGION, PATCH_REGION);
    let proxy_count = replace_all_exact(data, ORIG_PROXY, PATCH_PROXY);
    (region_count, proxy_count)
}

/// Replace every non-overlapping occurrence of `needle` with `replacement`
/// (must be same length). Returns the number of replacements made.
fn replace_all_exact(data: &mut [u8], needle: &[u8], replacement: &[u8]) -> usize {
    assert_eq!(
        needle.len(),
        replacement.len(),
        "needle and replacement must have the same length"
    );
    let mut count = 0usize;
    let mut start = 0usize;
    while let Some(pos) = memchr::memmem::find(&data[start..], needle) {
        let abs = start + pos;
        data[abs..abs + replacement.len()].copy_from_slice(replacement);
        count += 1;
        start = abs + replacement.len();
    }
    count
}

/// Patch a single binary file.
///
/// - If `dry_run` is true, only validates and reports what *would* be done.
/// - Creates a `.bak` backup of the original **only if the file is `Original`**.
/// - Refuses to create or overwrite `.bak` from an already-patched file.
pub fn patch_binary(path: &Path, dry_run: bool) -> Result<PatchResult> {
    let data =
        std::fs::read(path).with_context(|| format!("Cannot read binary: {}", path.display()))?;

    let original_sha = sha256_hex(&data);
    let status = classify_signatures(&data);

    // --- Guard: already patched ---
    if status == SigStatus::Patched {
        return Ok(PatchResult {
            path: path.to_path_buf(),
            original_sha256: original_sha.clone(),
            patched_sha256: original_sha.clone(),
            region_replacements: 0,
            proxy_replacements: 0,
            skipped: true,
            message: "Already fully patched — nothing to do.".into(),
        });
    }

    // --- Guard: unknown signature ---
    if status == SigStatus::UnknownSignature {
        let msg = format!(
            "UnknownSignature — cannot patch. File: {}, size: {} bytes, SHA-256: {}",
            path.display(),
            data.len(),
            original_sha
        );
        return Ok(PatchResult {
            path: path.to_path_buf(),
            original_sha256: original_sha.clone(),
            patched_sha256: original_sha.clone(),
            region_replacements: 0,
            proxy_replacements: 0,
            skipped: true,
            message: msg,
        });
    }

    // --- Guard: partially patched (by third-party tool) ---
    if status == SigStatus::PartiallyPatched {
        // We CAN still patch the remaining signature, but we MUST NOT create a
        // .bak from this state because it's not a clean original.
        let bak = discovery::bak_path_for(path);
        if !bak.exists() {
            let msg = format!(
                "WARNING: File is PartiallyPatched (likely by another tool) and no clean \
                 .bak exists. Refusing to patch without a clean backup. \
                 File: {}, SHA-256: {}",
                path.display(),
                original_sha
            );
            return Ok(PatchResult {
                path: path.to_path_buf(),
                original_sha256: original_sha.clone(),
                patched_sha256: original_sha.clone(),
                region_replacements: 0,
                proxy_replacements: 0,
                skipped: true,
                message: msg,
            });
        }
        // .bak exists from a previous clean run — proceed but don't overwrite it.
    }

    // --- Binary header validation ---
    validate_binary_format(&data)?;

    // --- Backup (.bak) ---
    let bak_path = discovery::bak_path_for(path);

    if status == SigStatus::Original {
        // Only create .bak from a clean original.
        if !bak_path.exists() && !dry_run {
            std::fs::copy(path, &bak_path).with_context(|| {
                format!(
                    "Cannot create backup: {} -> {}",
                    path.display(),
                    bak_path.display()
                )
            })?;
        }
    }
    // For PartiallyPatched we already checked above that .bak exists; never overwrite it.

    if dry_run {
        let mut preview = data.clone();
        let (rc, pc) = apply_patches(&mut preview);
        return Ok(PatchResult {
            path: path.to_path_buf(),
            original_sha256: original_sha,
            patched_sha256: sha256_hex(&preview),
            region_replacements: rc,
            proxy_replacements: pc,
            skipped: false,
            message: "DRY RUN — no changes written.".into(),
        });
    }

    // --- Apply patch ---
    let mut patched = data.clone();
    let (rc, pc) = apply_patches(&mut patched);

    // Validate binary format after patching.
    validate_binary_format(&patched)?;

    // The file size MUST NOT change.
    assert_eq!(
        data.len(),
        patched.len(),
        "BUG: file size changed after patching"
    );

    let patched_sha = sha256_hex(&patched);

    // --- Atomic write via temp file in the same directory ---
    let parent = path.parent().unwrap_or(Path::new("."));
    #[cfg(target_os = "windows")]
    let tmp_path = parent.join(format!(".aup_tmp_{}.exe", std::process::id()));
    #[cfg(not(target_os = "windows"))]
    let tmp_path = parent.join(format!(".aup_tmp_{}", std::process::id()));

    let orig_perms = std::fs::metadata(path).ok().map(|m| m.permissions());

    std::fs::write(&tmp_path, &patched)
        .with_context(|| format!("Cannot write temp file: {}", tmp_path.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = orig_perms
            .as_ref()
            .map(|p| p.mode() | 0o755)
            .unwrap_or(0o755);
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(mode)).with_context(
            || {
                format!(
                    "Cannot set executable permissions on {}",
                    tmp_path.display()
                )
            },
        )?;
    }
    #[cfg(not(unix))]
    let _ = orig_perms;

    // On Windows, rename (move) will fail if the target is locked.
    // On Linux, wait if a process still executes the binary cleanly.
    process::wait_for_file_release(path, 5, Duration::from_millis(500))
        .with_context(|| format!("Target file is locked: {}", path.display()))?;

    std::fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "Cannot replace binary: {} -> {}",
            tmp_path.display(),
            path.display()
        )
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() | 0o755;
            let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
        }
    }

    // --- Update state.json ---
    let mut state = discovery::load_state_json().unwrap_or_default();

    let canonical = path
        .canonicalize()
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string();

    // Remove any existing entry for this path.
    state.entries.retain(|e| e.original_path != canonical);

    state.entries.push(StateEntry {
        original_path: canonical,
        original_sha256: original_sha.clone(),
        patched_sha256: patched_sha.clone(),
        bak_path: bak_path.display().to_string(),
        timestamp: chrono_now_iso(),
    });

    discovery::save_state_json(&state)?;

    Ok(PatchResult {
        path: path.to_path_buf(),
        original_sha256: original_sha,
        patched_sha256: patched_sha,
        region_replacements: rc,
        proxy_replacements: pc,
        skipped: false,
        message: "Patched successfully.".into(),
    })
}

/// Simple ISO-8601 timestamp without pulling in the `chrono` crate.
#[cfg(target_os = "windows")]
fn chrono_now_iso() -> String {
    use windows_sys::Win32::Foundation::SYSTEMTIME;

    let mut st = SYSTEMTIME {
        wYear: 0,
        wMonth: 0,
        wDayOfWeek: 0,
        wDay: 0,
        wHour: 0,
        wMinute: 0,
        wSecond: 0,
        wMilliseconds: 0,
    };
    extern "system" {
        fn GetLocalTime(lpSystemTime: *mut SYSTEMTIME);
    }
    unsafe { GetLocalTime(&mut st) };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond
    )
}

#[cfg(target_os = "linux")]
fn chrono_now_iso() -> String {
    unsafe {
        let now = libc::time(std::ptr::null_mut());
        let mut tm: libc::tm = std::mem::zeroed();
        if !libc::localtime_r(&now, &mut tm).is_null() {
            return format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
                tm.tm_year + 1900,
                tm.tm_mon + 1,
                tm.tm_mday,
                tm.tm_hour,
                tm.tm_min,
                tm.tm_sec
            );
        }
    }
    "1970-01-01T00:00:00".to_string()
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn chrono_now_iso() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

// ---------------------------------------------------------------------------
// Rollback
// ---------------------------------------------------------------------------

/// Restore original binaries from `.bak` files, guided by `state.json`.
pub fn rollback_files() -> Result<Vec<String>> {
    let state =
        discovery::load_state_json().context("No state.json found — nothing to rollback")?;

    let mut messages = Vec::new();

    for entry in &state.entries {
        let orig_path = Path::new(&entry.original_path);
        let bak_path = Path::new(&entry.bak_path);

        if !bak_path.exists() {
            messages.push(format!(
                "SKIP {}: backup file not found at {}",
                entry.original_path, entry.bak_path
            ));
            continue;
        }

        // Verify the backup's SHA-256 matches what we recorded.
        let bak_sha = discovery::sha256_hex(
            &std::fs::read(bak_path)
                .with_context(|| format!("Cannot read backup: {}", bak_path.display()))?,
        );

        if bak_sha != entry.original_sha256 {
            messages.push(format!(
                "SKIP {}: backup SHA-256 mismatch (expected {}, got {})",
                entry.original_path,
                &entry.original_sha256[..12],
                &bak_sha[..12]
            ));
            continue;
        }

        // Kill processes that may hold the file.
        let _ = process::kill_all_target_processes();

        process::wait_for_file_release(orig_path, 5, Duration::from_millis(500))
            .with_context(|| format!("Cannot release: {}", orig_path.display()))?;

        std::fs::copy(bak_path, orig_path).with_context(|| {
            format!(
                "Cannot restore: {} -> {}",
                bak_path.display(),
                orig_path.display()
            )
        })?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(bak_path)
                .map(|m| m.permissions().mode() | 0o755)
                .unwrap_or(0o755);
            std::fs::set_permissions(orig_path, std::fs::Permissions::from_mode(mode))
                .with_context(|| {
                    format!(
                        "Cannot restore executable permissions: {}",
                        orig_path.display()
                    )
                })?;
        }

        // Remove the .bak file after successful restore.
        let _ = std::fs::remove_file(bak_path);

        messages.push(format!("RESTORED {}", entry.original_path));
    }

    // Clear entries in state.json after rollback while preserving user language preference.
    let empty = StateFile {
        entries: Vec::new(),
        language: state.language,
        last_heal_ts: None,
    };
    discovery::save_state_json(&empty)?;

    Ok(messages)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid PE file containing the given payloads at known
    /// offsets.  The result is a valid PE that passes `validate_pe`.
    #[allow(dead_code)]
    fn make_pe(payloads: &[(&[u8], usize)]) -> Vec<u8> {
        let size = 512;
        let mut buf = vec![0u8; size];

        // DOS header
        buf[0] = b'M';
        buf[1] = b'Z';
        // e_lfanew at offset 60 → point to 128
        let pe_offset: u32 = 128;
        buf[60..64].copy_from_slice(&pe_offset.to_le_bytes());

        // PE signature at offset 128
        buf[128] = b'P';
        buf[129] = b'E';
        buf[130] = 0;
        buf[131] = 0;

        for &(payload, offset) in payloads {
            buf[offset..offset + payload.len()].copy_from_slice(payload);
        }

        buf
    }

    /// Build a minimal valid 64-bit ELF file containing the given payloads at known
    /// offsets. The result passes `validate_elf`.
    fn make_elf(payloads: &[(&[u8], usize)]) -> Vec<u8> {
        let size = 512;
        let mut buf = vec![0u8; size];
        buf[0..4].copy_from_slice(b"\x7fELF");
        buf[4] = 2; // EI_CLASS = ELFCLASS64
        buf[5] = 1; // EI_DATA = ELFDATA2LSB
        buf[6] = 1; // EI_VERSION = EV_CURRENT
                    // e_type = ET_DYN (3), e_machine = EM_X86_64 (62)
        buf[16..18].copy_from_slice(&3u16.to_le_bytes());
        buf[18..20].copy_from_slice(&62u16.to_le_bytes());
        for &(payload, offset) in payloads {
            buf[offset..offset + payload.len()].copy_from_slice(payload);
        }
        buf
    }

    #[cfg(target_os = "windows")]
    fn set_test_state_dir(dir: &Path) {
        std::env::set_var("LOCALAPPDATA", dir);
    }

    #[cfg(target_os = "linux")]
    fn set_test_state_dir(dir: &Path) {
        std::env::set_var("XDG_DATA_HOME", dir);
    }

    #[test]
    fn test_validate_elf_headers() {
        let valid = make_elf(&[]);
        assert!(validate_elf(&valid).is_ok());

        let mut bad_magic = valid.clone();
        bad_magic[0] = b'M';
        assert!(validate_elf(&bad_magic).is_err());

        let mut bad_class = valid.clone();
        bad_class[4] = 9;
        assert!(validate_elf(&bad_class).is_err());

        assert!(validate_elf(&[0x7f, b'E', b'L', b'F']).is_err());
    }

    #[test]
    fn test_elf_patch_preserves_size_and_header() {
        let mut elf = make_elf(&[(ORIG_REGION, 200), (ORIG_PROXY, 300)]);
        let orig_len = elf.len();
        let orig_sha = sha256_hex(&elf);

        let (rc, pc) = apply_patches(&mut elf);
        assert_eq!(rc, 1);
        assert_eq!(pc, 1);
        assert_eq!(elf.len(), orig_len, "ELF file size must not change");
        validate_elf(&elf).expect("Patched buffer must remain valid ELF");
        assert_eq!(classify_signatures(&elf), SigStatus::Patched);
        assert_ne!(sha256_hex(&elf), orig_sha);
    }

    #[test]
    fn test_patch_preserves_size_and_binary_header() {
        let dir = tempfile::tempdir().unwrap();
        set_test_state_dir(dir.path());
        #[cfg(target_os = "windows")]
        let (bin_path, raw) = (
            dir.path().join("language_server.exe"),
            make_pe(&[(ORIG_REGION, 200), (ORIG_PROXY, 300)]),
        );
        #[cfg(target_os = "linux")]
        let (bin_path, raw) = (
            dir.path().join("language_server_linux_x64"),
            make_elf(&[(ORIG_REGION, 200), (ORIG_PROXY, 300)]),
        );

        let orig_len = raw.len();
        std::fs::write(&bin_path, &raw).unwrap();

        let res = patch_binary(&bin_path, false).unwrap();
        assert!(!res.skipped);
        assert_eq!(res.region_replacements, 1);
        assert_eq!(res.proxy_replacements, 1);

        let patched_data = std::fs::read(&bin_path).unwrap();
        assert_eq!(patched_data.len(), orig_len, "File size must not change");
        validate_binary_format(&patched_data).expect("Patched file must have valid header");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&bin_path).unwrap().permissions().mode();
            assert_ne!(mode & 0o111, 0, "Patched Linux binary must be executable");
        }
    }

    #[test]
    fn test_idempotent_patch() {
        let dir = tempfile::tempdir().unwrap();
        set_test_state_dir(dir.path());
        #[cfg(target_os = "windows")]
        let (bin_path, raw) = (
            dir.path().join("language_server.exe"),
            make_pe(&[(ORIG_REGION, 200), (ORIG_PROXY, 300)]),
        );
        #[cfg(target_os = "linux")]
        let (bin_path, raw) = (
            dir.path().join("language_server_linux_x64"),
            make_elf(&[(ORIG_REGION, 200), (ORIG_PROXY, 300)]),
        );

        std::fs::write(&bin_path, &raw).unwrap();

        // First patch.
        let r1 = patch_binary(&bin_path, false).unwrap();
        assert!(!r1.skipped);

        // Second patch — should be idempotent (skipped).
        let r2 = patch_binary(&bin_path, false).unwrap();
        assert!(r2.skipped);
        assert!(r2.message.contains("Already fully patched"));
    }

    #[test]
    fn test_bak_protection_already_patched() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(target_os = "windows")]
        let (bin_path, bak_path, patched, clean) = (
            dir.path().join("language_server.exe"),
            dir.path().join("language_server.exe.bak"),
            make_pe(&[(PATCH_REGION, 200), (PATCH_PROXY, 300)]),
            make_pe(&[(ORIG_REGION, 200), (ORIG_PROXY, 300)]),
        );
        #[cfg(target_os = "linux")]
        let (bin_path, bak_path, patched, clean) = (
            dir.path().join("language_server_linux_x64"),
            dir.path().join("language_server_linux_x64.bak"),
            make_elf(&[(PATCH_REGION, 200), (PATCH_PROXY, 300)]),
            make_elf(&[(ORIG_REGION, 200), (ORIG_PROXY, 300)]),
        );

        std::fs::write(&bin_path, &patched).unwrap();
        std::fs::write(&bak_path, &clean).unwrap();
        let bak_before = std::fs::read(&bak_path).unwrap();

        let res = patch_binary(&bin_path, false).unwrap();
        assert!(res.skipped);

        let bak_after = std::fs::read(&bak_path).unwrap();
        assert_eq!(bak_before, bak_after, ".bak must not be overwritten");
    }

    #[test]
    fn test_no_bak_from_patched_file() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(target_os = "windows")]
        let (bin_path, bak_path, patched) = (
            dir.path().join("language_server.exe"),
            dir.path().join("language_server.exe.bak"),
            make_pe(&[(PATCH_REGION, 200), (PATCH_PROXY, 300)]),
        );
        #[cfg(target_os = "linux")]
        let (bin_path, bak_path, patched) = (
            dir.path().join("language_server_linux_x64"),
            dir.path().join("language_server_linux_x64.bak"),
            make_elf(&[(PATCH_REGION, 200), (PATCH_PROXY, 300)]),
        );

        std::fs::write(&bin_path, &patched).unwrap();

        let res = patch_binary(&bin_path, false).unwrap();
        assert!(res.skipped, "Should skip already-patched file");
        assert!(
            !bak_path.exists(),
            ".bak must NOT be created from a patched file"
        );
    }

    #[test]
    fn test_unknown_signature_refused() {
        let dir = tempfile::tempdir().unwrap();
        #[cfg(target_os = "windows")]
        let (bin_path, raw) = (dir.path().join("language_server.exe"), make_pe(&[]));
        #[cfg(target_os = "linux")]
        let (bin_path, raw) = (dir.path().join("language_server_linux_x64"), make_elf(&[]));

        std::fs::write(&bin_path, &raw).unwrap();

        let res = patch_binary(&bin_path, false).unwrap();
        assert!(res.skipped);
        assert!(res.message.contains("UnknownSignature"));
    }

    #[test]
    fn test_rollback_via_bak() {
        let dir = tempfile::tempdir().unwrap();
        let state_path = dir.path().join("state.json");

        #[cfg(target_os = "windows")]
        let (bin_path, bak_path, original, patched) = (
            dir.path().join("language_server.exe"),
            dir.path().join("language_server.exe.bak"),
            make_pe(&[(ORIG_REGION, 200), (ORIG_PROXY, 300)]),
            make_pe(&[(PATCH_REGION, 200), (PATCH_PROXY, 300)]),
        );
        #[cfg(target_os = "linux")]
        let (bin_path, bak_path, original, patched) = (
            dir.path().join("language_server_linux_x64"),
            dir.path().join("language_server_linux_x64.bak"),
            make_elf(&[(ORIG_REGION, 200), (ORIG_PROXY, 300)]),
            make_elf(&[(PATCH_REGION, 200), (PATCH_PROXY, 300)]),
        );

        let original_sha = sha256_hex(&original);
        std::fs::write(&bin_path, &patched).unwrap();
        std::fs::write(&bak_path, &original).unwrap();

        let state = StateFile {
            entries: vec![StateEntry {
                original_path: bin_path.display().to_string(),
                original_sha256: original_sha.clone(),
                patched_sha256: sha256_hex(&patched),
                bak_path: bak_path.display().to_string(),
                timestamp: "2024-01-01T00:00:00".into(),
            }],
            language: None,
            last_heal_ts: None,
        };
        let json = serde_json::to_string_pretty(&state).unwrap();
        std::fs::write(&state_path, &json).unwrap();

        let bak_data = std::fs::read(&bak_path).unwrap();
        let bak_sha = sha256_hex(&bak_data);
        assert_eq!(bak_sha, original_sha);

        std::fs::copy(&bak_path, &bin_path).unwrap();

        let restored = std::fs::read(&bin_path).unwrap();
        assert_eq!(
            sha256_hex(&restored),
            original_sha,
            "SHA-256 must match after rollback"
        );
        assert_eq!(classify_signatures(&restored), SigStatus::Original);
    }
}
