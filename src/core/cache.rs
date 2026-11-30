use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

// ---------------------------------------------------------------------------
// Cache directories we consider safe to remove
// ---------------------------------------------------------------------------

/// Subdirectory names under `%APPDATA%\Antigravity` that hold cached data
/// (V8 code cache, session storage, GPU cache, etc.) and can be safely wiped
/// without affecting user projects, settings, extensions or keys.
const SAFE_CACHE_DIRS: &[&str] = &[
    "Code Cache",
    "CachedData",
    "CachedExtensionVSIXs",
    "CachedProfilesData",
    "GPUCache",
    "Session Storage",
    "Service Worker",
    "blob_storage",
    "Local Storage",
    "Network",
    "DawnGraphiteCache",
    "DawnWebGPUCache",
];

/// Top-level files inside the Antigravity data dir that are safe to delete.
const SAFE_CACHE_FILES: &[&str] = &[
    "Cookies",
    "Cookies-journal",
    "Network Persistent State",
    "TransportSecurity",
];

/// Directories / files that MUST be preserved (reference list; enforced by
/// the `SAFE_CACHE_DIRS` / `SAFE_CACHE_FILES` allow-list approach).
#[allow(dead_code)]
const PROTECTED_PATTERNS: &[&str] = &[
    "User",       // User/settings.json, keybindings, etc.
    "extensions", // installed extensions
    "CachedExtensions",
    "Machine", // machine-scoped settings
    "Backups",
];

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Description of a cache entry that can be (or has been) deleted.
#[derive(Debug, Clone)]
pub struct CacheEntry {
    pub path: PathBuf,
    pub is_dir: bool,
    pub size_bytes: u64,
}

/// Find all removable cache entries under the Antigravity data directory.
pub fn find_cache_entries() -> Result<Vec<CacheEntry>> {
    let bases = antigravity_data_dirs()?;
    let mut entries = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for base in bases {
        if !base.is_dir() {
            continue;
        }

        for &name in SAFE_CACHE_DIRS {
            let p = base.join(name);
            if p.is_dir() && seen.insert(p.clone()) {
                let size = dir_size(&p);
                entries.push(CacheEntry {
                    path: p,
                    is_dir: true,
                    size_bytes: size,
                });
            }
        }

        for &name in SAFE_CACHE_FILES {
            let p = base.join(name);
            if p.is_file() && seen.insert(p.clone()) {
                let size = p.metadata().map(|m| m.len()).unwrap_or(0);
                entries.push(CacheEntry {
                    path: p,
                    is_dir: false,
                    size_bytes: size,
                });
            }
        }
    }

    Ok(entries)
}

/// Delete all removable cache entries.  Returns total bytes freed.
pub fn clear_cache() -> Result<u64> {
    let entries = find_cache_entries()?;
    let mut total = 0u64;

    for entry in &entries {
        if entry.is_dir {
            std::fs::remove_dir_all(&entry.path)
                .with_context(|| format!("Cannot remove cache dir: {}", entry.path.display()))?;
        } else {
            std::fs::remove_file(&entry.path)
                .with_context(|| format!("Cannot remove cache file: {}", entry.path.display()))?;
        }
        total += entry.size_bytes;
    }

    Ok(total)
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn antigravity_data_dirs() -> Result<Vec<PathBuf>> {
    #[cfg(target_os = "windows")]
    {
        let appdata = std::env::var("APPDATA").context("APPDATA environment variable not set")?;
        Ok(vec![PathBuf::from(appdata).join("Antigravity")])
    }

    #[cfg(not(target_os = "windows"))]
    {
        let mut dirs = Vec::new();
        let home = std::env::var("HOME").ok().filter(|h| !h.trim().is_empty());

        let config_root = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| PathBuf::from(h).join(".config")));

        let cache_root = std::env::var("XDG_CACHE_HOME")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| PathBuf::from(h).join(".cache")));

        if let Some(cfg) = config_root {
            dirs.push(cfg.join("Antigravity"));
            dirs.push(cfg.join("antigravity"));
        }
        if let Some(cache) = cache_root {
            dirs.push(cache.join("Antigravity"));
            dirs.push(cache.join("antigravity"));
        }
        if dirs.is_empty() {
            anyhow::bail!("HOME / XDG_CONFIG_HOME environment variable not set");
        }
        Ok(dirs)
    }
}

fn dir_size(path: &Path) -> u64 {
    walkdir_size(path)
}

fn walkdir_size(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(rd) = std::fs::read_dir(path) {
        for entry in rd.flatten() {
            let ft = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            if ft.is_file() {
                total += entry.metadata().map(|m| m.len()).unwrap_or(0);
            } else if ft.is_dir() {
                total += walkdir_size(&entry.path());
            }
        }
    }
    total
}

/// Format bytes in human-readable form.
pub fn format_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;

    if bytes >= GB {
        format!("{:.2} GB", bytes as f64 / GB as f64)
    } else if bytes >= MB {
        format!("{:.2} MB", bytes as f64 / MB as f64)
    } else if bytes >= KB {
        format!("{:.2} KB", bytes as f64 / KB as f64)
    } else {
        format!("{} B", bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_safe_cache_dirs_no_overlap_with_protected() {
        for safe in SAFE_CACHE_DIRS {
            for prot in PROTECTED_PATTERNS {
                assert_ne!(
                    safe.to_ascii_lowercase(),
                    prot.to_ascii_lowercase(),
                    "Safe cache dir '{}' must not overlap with protected pattern '{}'",
                    safe,
                    prot
                );
            }
        }
    }

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(500), "500 B");
        assert_eq!(format_bytes(1024), "1.00 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.00 MB");
        assert_eq!(format_bytes(1024 * 1024 * 1024), "1.00 GB");
    }
}
