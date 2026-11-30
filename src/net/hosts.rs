use std::path::PathBuf;

use anyhow::{Context, Result};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const BEGIN_MARKER: &str = "# BEGIN ANTIGRAVITY-UNLOCKER-PRO";
const END_MARKER: &str = "# END ANTIGRAVITY-UNLOCKER-PRO";

/// Default path to the system hosts file.
pub fn hosts_path() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/etc/hosts")
    }
}

/// The four Antigravity API domains.
pub const ANTIGRAVITY_DOMAINS: &[&str] = &[
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "generativelanguage.googleapis.com",
];

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A conflicting entry in the hosts file (outside our managed block).
#[derive(Debug, Clone)]
pub struct HostsConflict {
    pub line_num: usize,
    pub content: String,
}

// ---------------------------------------------------------------------------
// Managed-block operations (pure string functions — testable)
// ---------------------------------------------------------------------------

/// Insert or replace the managed block in `content`.
/// Lines outside the block are never modified.
pub fn add_managed_block(content: &str, ip: &str) -> String {
    let cleaned = remove_managed_block(content);

    let mut block = String::new();
    block.push_str(BEGIN_MARKER);
    block.push('\n');
    for domain in ANTIGRAVITY_DOMAINS {
        block.push_str(&format!("{} {}\n", ip, domain));
    }
    block.push_str(END_MARKER);
    block.push('\n');

    let mut result = cleaned.trim_end().to_string();
    if !result.is_empty() {
        result.push_str("\n\n");
    }
    result.push_str(&block);
    result
}

/// Remove the managed block from `content`, preserving everything else.
pub fn remove_managed_block(content: &str) -> String {
    let mut result = String::new();
    let mut inside_block = false;

    for line in content.lines() {
        if line.trim() == BEGIN_MARKER {
            inside_block = true;
            continue;
        }
        if line.trim() == END_MARKER {
            inside_block = false;
            continue;
        }
        if !inside_block {
            result.push_str(line);
            result.push('\n');
        }
    }

    result
}

/// Check whether the managed block is present.
pub fn has_managed_block(content: &str) -> bool {
    content.contains(BEGIN_MARKER) && content.contains(END_MARKER)
}

// ---------------------------------------------------------------------------
// Conflict detection (pure string function)
// ---------------------------------------------------------------------------

/// Find lines that mention `googleapis.com` OUTSIDE our managed block.
pub fn find_googleapis_conflicts(content: &str) -> Vec<HostsConflict> {
    let mut conflicts = Vec::new();
    let mut inside_block = false;

    for (i, line) in content.lines().enumerate() {
        if line.trim() == BEGIN_MARKER {
            inside_block = true;
            continue;
        }
        if line.trim() == END_MARKER {
            inside_block = false;
            continue;
        }
        if inside_block {
            continue;
        }

        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.contains("googleapis.com") {
            conflicts.push(HostsConflict {
                line_num: i + 1,
                content: line.to_string(),
            });
        }
    }

    conflicts
}

/// Remove conflicting googleapis.com lines that are outside our block.
pub fn remove_googleapis_conflicts(content: &str) -> String {
    let mut result = String::new();
    let mut inside_block = false;

    for line in content.lines() {
        if line.trim() == BEGIN_MARKER {
            inside_block = true;
        }
        if line.trim() == END_MARKER {
            inside_block = false;
            result.push_str(line);
            result.push('\n');
            continue;
        }

        if !inside_block {
            let trimmed = line.trim();
            if !trimmed.is_empty()
                && !trimmed.starts_with('#')
                && trimmed.contains("googleapis.com")
            {
                continue; // skip conflicting line
            }
        }
        result.push_str(line);
        result.push('\n');
    }

    result
}

// ---------------------------------------------------------------------------
// File-level operations
// ---------------------------------------------------------------------------

/// Read the current hosts file content.
pub fn read_hosts_file() -> Result<String> {
    let path = hosts_path();
    if !path.exists() {
        return Ok(String::new());
    }
    std::fs::read_to_string(&path)
        .with_context(|| format!("Cannot read hosts file: {}", path.display()))
}

/// Atomically write the hosts file (write to temp, then rename).
pub fn write_hosts_file(content: &str) -> Result<()> {
    let path = hosts_path();
    let parent = path.parent().unwrap();
    let tmp = parent.join(".hosts.aup.tmp");

    std::fs::write(&tmp, content)
        .with_context(|| format!("Cannot write temp hosts: {}", tmp.display()))?;

    std::fs::rename(&tmp, &path).or_else(|_| -> Result<()> {
        // rename may fail on some Windows configs; fall back to copy
        std::fs::copy(&tmp, &path)?;
        let _ = std::fs::remove_file(&tmp);
        Ok(())
    })?;

    Ok(())
}

/// Add the managed block to the system hosts file.
#[allow(dead_code)]
pub fn apply_hosts_block(ip: &str) -> Result<()> {
    let content = read_hosts_file()?;
    let updated = add_managed_block(&content, ip);
    write_hosts_file(&updated)
}

/// Remove the managed block from the system hosts file.
pub fn remove_hosts_block() -> Result<()> {
    let content = read_hosts_file()?;
    if !has_managed_block(&content) {
        return Ok(()); // nothing to do
    }
    let updated = remove_managed_block(&content);
    write_hosts_file(&updated)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_HOSTS: &str = "\
# Copyright (c) Microsoft Corporation.
127.0.0.1       localhost
::1             localhost

# My custom entries
192.168.1.100   myserver.local
";

    #[test]
    fn test_add_block_to_empty() {
        let result = add_managed_block("", "1.2.3.4");
        assert!(result.contains(BEGIN_MARKER));
        assert!(result.contains(END_MARKER));
        assert!(result.contains("1.2.3.4 daily-cloudcode-pa.googleapis.com"));
        assert!(result.contains("1.2.3.4 generativelanguage.googleapis.com"));
    }

    #[test]
    fn test_add_block_preserves_user_content() {
        let result = add_managed_block(SAMPLE_HOSTS, "10.0.0.1");
        // All original lines must be present
        assert!(result.contains("127.0.0.1       localhost"));
        assert!(result.contains("::1             localhost"));
        assert!(result.contains("192.168.1.100   myserver.local"));
        // Our block must be present
        assert!(result.contains(BEGIN_MARKER));
        assert!(result.contains("10.0.0.1 aicode.googleapis.com"));
    }

    #[test]
    fn test_add_block_idempotent() {
        let first = add_managed_block(SAMPLE_HOSTS, "1.1.1.1");
        let second = add_managed_block(&first, "1.1.1.1");
        // Exactly one BEGIN and one END marker
        assert_eq!(second.matches(BEGIN_MARKER).count(), 1);
        assert_eq!(second.matches(END_MARKER).count(), 1);
        // User content still intact
        assert!(second.contains("192.168.1.100   myserver.local"));
    }

    #[test]
    fn test_add_block_replaces_on_ip_change() {
        let first = add_managed_block(SAMPLE_HOSTS, "1.1.1.1");
        assert!(first.contains("1.1.1.1 aicode.googleapis.com"));

        let second = add_managed_block(&first, "2.2.2.2");
        assert!(second.contains("2.2.2.2 aicode.googleapis.com"));
        assert!(!second.contains("1.1.1.1"));
        assert_eq!(second.matches(BEGIN_MARKER).count(), 1);
    }

    #[test]
    fn test_remove_block() {
        let with_block = add_managed_block(SAMPLE_HOSTS, "1.1.1.1");
        let removed = remove_managed_block(&with_block);
        assert!(!removed.contains(BEGIN_MARKER));
        assert!(!removed.contains(END_MARKER));
        assert!(!removed.contains("googleapis.com"));
        // User content intact
        assert!(removed.contains("192.168.1.100   myserver.local"));
        assert!(removed.contains("127.0.0.1       localhost"));
    }

    #[test]
    fn test_remove_block_noop_if_absent() {
        let result = remove_managed_block(SAMPLE_HOSTS);
        assert!(result.contains("192.168.1.100   myserver.local"));
    }

    #[test]
    fn test_find_googleapis_conflicts() {
        let content = "\
127.0.0.1 localhost
1.2.3.4 generativelanguage.googleapis.com
# BEGIN ANTIGRAVITY-UNLOCKER-PRO
10.0.0.1 aicode.googleapis.com
# END ANTIGRAVITY-UNLOCKER-PRO
5.6.7.8 cloudcode-pa.googleapis.com
";
        let conflicts = find_googleapis_conflicts(content);
        assert_eq!(conflicts.len(), 2);
        assert_eq!(conflicts[0].line_num, 2);
        assert!(conflicts[0].content.contains("generativelanguage"));
        assert_eq!(conflicts[1].line_num, 6);
        assert!(conflicts[1].content.contains("cloudcode-pa"));
    }

    #[test]
    fn test_no_conflicts_inside_block() {
        let content = add_managed_block("127.0.0.1 localhost\n", "10.0.0.1");
        let conflicts = find_googleapis_conflicts(&content);
        assert!(conflicts.is_empty());
    }

    #[test]
    fn test_remove_googleapis_conflicts() {
        let content = "\
127.0.0.1 localhost
1.2.3.4 generativelanguage.googleapis.com
192.168.1.1 myhost
";
        let cleaned = remove_googleapis_conflicts(content);
        assert!(cleaned.contains("127.0.0.1 localhost"));
        assert!(cleaned.contains("192.168.1.1 myhost"));
        assert!(!cleaned.contains("generativelanguage"));
    }
}
