use anyhow::{bail, Context, Result};

// ---------------------------------------------------------------------------
// Public constants
// ---------------------------------------------------------------------------

/// The four Antigravity API domains that need DNS policy rules.
pub const ANTIGRAVITY_DOMAINS: &[&str] = &[
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "generativelanguage.googleapis.com",
];

/// Prefix we use for our own DNS policy rule names.
const OUR_RULE_PREFIX: &str = "AUP_";

/// Our canonical rule name (Windows NRPT) and drop-in file name (Linux systemd-resolved).
const OUR_RULE_NAME: &str = "AUP_Antigravity";
#[allow(dead_code)]
const OUR_RESOLVED_DROPIN: &str = "99-antigravity-unlocker.conf";
#[allow(dead_code)]
const RESOLVED_CONF_DIR: &str = "/etc/systemd/resolved.conf.d";

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A single parsed NRPT rule from the registry.
#[derive(Debug, Clone)]
pub struct NrptRule {
    pub key_name: String,
    pub namespaces: Vec<String>,
    pub dns_servers: String,
    pub is_ours: bool,
}

// ---------------------------------------------------------------------------
// Platform DNS policy backends (Windows NRPT registry vs Linux systemd-resolved)
// ---------------------------------------------------------------------------

/// Generate `systemd-resolved` drop-in content for routing the 4 target domains
/// through `dns_server`.
#[allow(dead_code)]
pub fn build_resolved_dropin(dns_server: &str) -> String {
    let domains: Vec<String> = ANTIGRAVITY_DOMAINS
        .iter()
        .map(|d| format!("~{}", d))
        .collect();
    format!(
        "# Managed by Antigravity Unlocker Pro — removed automatically on stop/rollback\n\
         [Resolve]\n\
         DNS={}\n\
         Domains={}\n",
        dns_server.trim(),
        domains.join(" ")
    )
}

/// Parse a `systemd-resolved` `.conf` drop-in file into an `NrptRule`.
#[allow(dead_code)]
pub fn parse_resolved_dropin(file_name: &str, content: &str) -> Option<NrptRule> {
    let mut in_resolve = false;
    let mut saw_section = false;
    let mut dns_servers = Vec::new();
    let mut namespaces = Vec::new();

    for raw in content.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            saw_section = true;
            in_resolve = line.eq_ignore_ascii_case("[Resolve]");
            continue;
        }
        if saw_section && !in_resolve {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("DNS") {
                for token in val.split_whitespace() {
                    if !token.is_empty() {
                        dns_servers.push(token.to_string());
                    }
                }
            } else if key.eq_ignore_ascii_case("Domains") {
                for token in val.split_whitespace() {
                    let clean = token.trim_start_matches('~');
                    if !clean.is_empty() {
                        namespaces.push(clean.to_string());
                    }
                }
            }
        }
    }

    if dns_servers.is_empty() && namespaces.is_empty() {
        return None;
    }

    let is_ours = file_name == OUR_RESOLVED_DROPIN
        || file_name.starts_with(OUR_RULE_PREFIX)
        || file_name.starts_with("aup-");

    Some(NrptRule {
        key_name: file_name.to_string(),
        namespaces,
        dns_servers: dns_servers.join(" "),
        is_ours,
    })
}

/// Read all DNS policy rules for the current OS (NRPT registry on Windows,
/// `/etc/systemd/resolved.conf.d/*.conf` on Linux).
pub fn read_nrpt_rules() -> Result<Vec<NrptRule>> {
    imp::read_nrpt_rules()
}

/// Create the policy rule redirecting Antigravity domains to `dns_server`.
pub fn create_our_rule(dns_server: &str) -> Result<()> {
    imp::create_our_rule(dns_server)
}

/// Delete all policy rules we created.
pub fn delete_our_rules() -> Result<()> {
    imp::delete_our_rules()
}

/// Delete a specific policy rule / drop-in by key name or file name.
pub fn delete_rule_key(key_name: &str) -> Result<()> {
    imp::delete_rule_key(key_name)
}

/// Flush the OS DNS cache (`ipconfig /flushdns` on Windows, `resolvectl flush-caches` on Linux).
pub fn flush_dns() -> Result<()> {
    imp::flush_dns()
}

#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use windows_sys::Win32::System::Registry::*;

    const NRPT_REG_PATH: &str =
        r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

    fn to_wide_null(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn to_multi_wide_null(strings: &[&str]) -> Vec<u16> {
        let mut v = Vec::new();
        for s in strings {
            v.extend(s.encode_utf16());
            v.push(0);
        }
        v.push(0);
        v
    }

    fn from_wide_buf(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    fn from_multi_wide_buf(buf: &[u16]) -> Vec<String> {
        let mut result = Vec::new();
        let mut start = 0;
        for (i, &c) in buf.iter().enumerate() {
            if c == 0 {
                if i == start {
                    break;
                }
                result.push(String::from_utf16_lossy(&buf[start..i]));
                start = i + 1;
            }
        }
        result
    }

    pub fn read_nrpt_rules() -> Result<Vec<NrptRule>> {
        let wide_path = to_wide_null(NRPT_REG_PATH);
        let mut hkey: HKEY = std::ptr::null_mut();

        let status = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                wide_path.as_ptr(),
                0,
                KEY_READ,
                &mut hkey,
            )
        };
        if status != 0 {
            return Ok(Vec::new());
        }

        let mut rules = Vec::new();
        let mut index: u32 = 0;
        let mut name_buf = [0u16; 256];

        loop {
            let mut name_len = name_buf.len() as u32;
            let res = unsafe {
                RegEnumKeyExW(
                    hkey,
                    index,
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if res != 0 {
                break;
            }
            let key_name = from_wide_buf(&name_buf[..name_len as usize]);

            if let Ok(rule) = read_single_rule(hkey, &key_name) {
                rules.push(rule);
            }

            index += 1;
        }

        unsafe { RegCloseKey(hkey) };
        Ok(rules)
    }

    fn read_single_rule(parent: HKEY, key_name: &str) -> Result<NrptRule> {
        let wide_name = to_wide_null(key_name);
        let mut hkey: HKEY = std::ptr::null_mut();

        let status = unsafe { RegOpenKeyExW(parent, wide_name.as_ptr(), 0, KEY_READ, &mut hkey) };
        if status != 0 {
            bail!("Cannot open NRPT subkey: {}", key_name);
        }

        let namespaces = read_reg_multi_sz(hkey, "Name").unwrap_or_default();
        let dns_servers = read_reg_sz(hkey, "GenericDNSServers").unwrap_or_default();

        unsafe { RegCloseKey(hkey) };

        Ok(NrptRule {
            is_ours: key_name.starts_with(OUR_RULE_PREFIX),
            key_name: key_name.to_string(),
            namespaces,
            dns_servers,
        })
    }

    fn read_reg_sz(hkey: HKEY, value_name: &str) -> Result<String> {
        let wide_name = to_wide_null(value_name);
        let mut buf = [0u16; 1024];
        let mut size = (buf.len() * 2) as u32;
        let mut reg_type: u32 = 0;

        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != 0 {
            bail!("RegQueryValueExW failed for '{}'", value_name);
        }
        let count = (size as usize) / 2;
        Ok(from_wide_buf(&buf[..count]))
    }

    fn read_reg_multi_sz(hkey: HKEY, value_name: &str) -> Result<Vec<String>> {
        let wide_name = to_wide_null(value_name);
        let mut buf = [0u16; 4096];
        let mut size = (buf.len() * 2) as u32;
        let mut reg_type: u32 = 0;

        let status = unsafe {
            RegQueryValueExW(
                hkey,
                wide_name.as_ptr(),
                std::ptr::null(),
                &mut reg_type,
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        if status != 0 {
            bail!("RegQueryValueExW failed for '{}'", value_name);
        }
        let count = (size as usize) / 2;
        Ok(from_multi_wide_buf(&buf[..count]))
    }

    pub fn create_our_rule(dns_server: &str) -> Result<()> {
        let _ = delete_our_rules();

        let base_path = format!("{}\\{}", NRPT_REG_PATH, OUR_RULE_NAME);
        let wide_path = to_wide_null(&base_path);
        let mut hkey: HKEY = std::ptr::null_mut();
        let mut disposition: u32 = 0;

        let status = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                wide_path.as_ptr(),
                0,
                std::ptr::null(),
                0,
                KEY_WRITE,
                std::ptr::null(),
                &mut hkey,
                &mut disposition,
            )
        };
        if status != 0 {
            bail!(
                "Cannot create NRPT registry key (error {}). Are you running as admin?",
                status
            );
        }

        let dotted: Vec<String> = ANTIGRAVITY_DOMAINS
            .iter()
            .map(|d| format!(".{}", d))
            .collect();
        let dotted_refs: Vec<&str> = dotted.iter().map(|s| s.as_str()).collect();
        let multi_sz = to_multi_wide_null(&dotted_refs);
        write_reg_value(hkey, "Name", REG_MULTI_SZ, &multi_sz)?;

        let servers_wide = to_wide_null(dns_server);
        write_reg_value(hkey, "GenericDNSServers", REG_SZ, &servers_wide)?;
        write_reg_dword(hkey, "ConfigOptions", 0x08)?;
        write_reg_dword(hkey, "Version", 2)?;

        unsafe { RegCloseKey(hkey) };
        Ok(())
    }

    pub fn delete_our_rules() -> Result<()> {
        let rules = read_nrpt_rules().unwrap_or_default();
        for rule in &rules {
            if rule.is_ours {
                delete_rule_key(&rule.key_name)?;
            }
        }
        Ok(())
    }

    pub fn delete_rule_key(key_name: &str) -> Result<()> {
        let full_path = format!("{}\\{}", NRPT_REG_PATH, key_name);
        let wide = to_wide_null(&full_path);
        let status = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, wide.as_ptr()) };
        if status != 0 && status != 2 {
            bail!("Cannot delete NRPT key '{}' (error {})", key_name, status);
        }
        Ok(())
    }

    fn write_reg_value(hkey: HKEY, name: &str, reg_type: u32, wide_data: &[u16]) -> Result<()> {
        let wide_name = to_wide_null(name);
        let status = unsafe {
            RegSetValueExW(
                hkey,
                wide_name.as_ptr(),
                0,
                reg_type,
                wide_data.as_ptr().cast(),
                (wide_data.len() * 2) as u32,
            )
        };
        if status != 0 {
            bail!("RegSetValueExW failed for '{}' (error {})", name, status);
        }
        Ok(())
    }

    fn write_reg_dword(hkey: HKEY, name: &str, value: u32) -> Result<()> {
        let wide_name = to_wide_null(name);
        let status = unsafe {
            RegSetValueExW(
                hkey,
                wide_name.as_ptr(),
                0,
                REG_DWORD,
                (&value as *const u32).cast(),
                4,
            )
        };
        if status != 0 {
            bail!(
                "RegSetValueExW (DWORD) failed for '{}' (error {})",
                name,
                status
            );
        }
        Ok(())
    }

    pub fn flush_dns() -> Result<()> {
        let output = std::process::Command::new("ipconfig")
            .arg("/flushdns")
            .output()
            .context("Failed to run ipconfig /flushdns")?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            bail!("ipconfig /flushdns failed: {}", stderr.trim());
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn test_wide_helpers() {
        let wide = to_wide_null("hello");
        assert_eq!(from_wide_buf(&wide), "hello");
        let multi = to_multi_wide_null(&["a.com", "b.com"]);
        let parsed = from_multi_wide_buf(&multi);
        assert_eq!(parsed, vec!["a.com", "b.com"]);
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::path::Path;

    fn reload_resolved() {
        let _ = std::process::Command::new("systemctl")
            .args(["reload-or-restart", "systemd-resolved"])
            .output();
    }

    pub fn read_nrpt_rules() -> Result<Vec<NrptRule>> {
        let mut rules = Vec::new();
        for dir_path in [RESOLVED_CONF_DIR, "/run/systemd/resolved.conf.d"] {
            let dir = Path::new(dir_path);
            if !dir.is_dir() {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) != Some("conf") {
                    continue;
                }
                let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if let Ok(content) = std::fs::read_to_string(&path) {
                    if let Some(rule) = parse_resolved_dropin(file_name, &content) {
                        rules.push(rule);
                    }
                }
            }
        }
        Ok(rules)
    }

    pub fn create_our_rule(dns_server: &str) -> Result<()> {
        let dir = Path::new(RESOLVED_CONF_DIR);
        std::fs::create_dir_all(dir)
            .with_context(|| format!("Cannot create {} (root/sudo required)", dir.display()))?;
        let dropin_path = dir.join(OUR_RESOLVED_DROPIN);
        let content = build_resolved_dropin(dns_server);
        std::fs::write(&dropin_path, content).with_context(|| {
            format!(
                "Cannot write systemd-resolved drop-in {} (root/sudo required)",
                dropin_path.display()
            )
        })?;
        reload_resolved();
        let _ = flush_dns();
        Ok(())
    }

    pub fn delete_our_rules() -> Result<()> {
        let dir = Path::new(RESOLVED_CONF_DIR);
        if !dir.is_dir() {
            return Ok(());
        }
        let mut removed = false;
        let target = dir.join(OUR_RESOLVED_DROPIN);
        if target.exists() {
            std::fs::remove_file(&target)
                .with_context(|| format!("Cannot remove {}", target.display()))?;
            removed = true;
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if (name.starts_with(OUR_RULE_PREFIX) || name.starts_with("aup-"))
                    && name.ends_with(".conf")
                {
                    if std::fs::remove_file(entry.path()).is_ok() {
                        removed = true;
                    }
                }
            }
        }
        if removed {
            reload_resolved();
            let _ = flush_dns();
        }
        Ok(())
    }

    pub fn delete_rule_key(key_name: &str) -> Result<()> {
        if key_name.contains('/') || key_name.contains('\\') || key_name.contains("..") {
            bail!("Invalid systemd-resolved drop-in name: {}", key_name);
        }
        let path = Path::new(RESOLVED_CONF_DIR).join(key_name);
        if path.exists() {
            std::fs::remove_file(&path)
                .with_context(|| format!("Cannot remove drop-in {}", path.display()))?;
            reload_resolved();
            let _ = flush_dns();
        }
        Ok(())
    }

    pub fn flush_dns() -> Result<()> {
        if let Ok(out) = std::process::Command::new("resolvectl")
            .arg("flush-caches")
            .output()
        {
            if out.status.success() {
                return Ok(());
            }
        }
        if let Ok(out) = std::process::Command::new("systemd-resolve")
            .arg("--flush-caches")
            .output()
        {
            if out.status.success() {
                return Ok(());
            }
        }
        Ok(())
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod imp {
    use super::*;
    pub fn read_nrpt_rules() -> Result<Vec<NrptRule>> {
        Ok(Vec::new())
    }
    pub fn create_our_rule(_dns_server: &str) -> Result<()> {
        Ok(())
    }
    pub fn delete_our_rules() -> Result<()> {
        Ok(())
    }
    pub fn delete_rule_key(_key_name: &str) -> Result<()> {
        Ok(())
    }
    pub fn flush_dns() -> Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Conflict detection (testable with mock data)
// ---------------------------------------------------------------------------

/// Find rules that conflict with Antigravity domains (not ours, targeting
/// googleapis.com, especially those pointing to unreachable servers like
/// 127.0.0.53).
pub fn find_conflicting_rules(rules: &[NrptRule]) -> Vec<&NrptRule> {
    rules
        .iter()
        .filter(|r| {
            if r.is_ours {
                return false;
            }
            r.namespaces.iter().any(|ns| {
                let lower = ns.to_ascii_lowercase();
                lower.contains("googleapis.com")
            })
        })
        .collect()
}

/// Check whether a rule points to 127.0.0.53 (a typical stale AGUnlocker
/// configuration that breaks DNS when the unlocker service isn't running).
pub fn is_stale_loopback_rule(rule: &NrptRule) -> bool {
    rule.dns_servers
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .any(|s| s.trim() == "127.0.0.53")
}

/// Find all stale rules (pointing to 127.0.0.53 or other unreachable servers).
pub fn find_stale_rules(rules: &[NrptRule]) -> Vec<&NrptRule> {
    rules
        .iter()
        .filter(|r| !r.is_ours && is_stale_loopback_rule(r))
        .collect()
}

/// Parse text output from PowerShell `Get-DnsClientNrptRule` or `netsh`
/// into `NrptRule` structs.
#[allow(dead_code)]
pub fn parse_nrpt_table(output: &str) -> Vec<NrptRule> {
    let mut rules = Vec::new();
    let mut current_name = String::new();
    let mut current_ns: Vec<String> = Vec::new();
    let mut current_dns = String::new();

    let flush_current =
        |rules: &mut Vec<NrptRule>, name: &mut String, ns: &mut Vec<String>, dns: &mut String| {
            if !ns.is_empty() || !dns.is_empty() {
                let key = if name.is_empty() {
                    format!("parsed_{}", rules.len())
                } else {
                    name.clone()
                };
                rules.push(NrptRule {
                    is_ours: key.starts_with(OUR_RULE_PREFIX),
                    key_name: key,
                    namespaces: std::mem::take(ns),
                    dns_servers: std::mem::take(dns),
                });
            }
            name.clear();
        };

    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            flush_current(
                &mut rules,
                &mut current_name,
                &mut current_ns,
                &mut current_dns,
            );
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            match key.as_str() {
                "name" => {
                    if !current_ns.is_empty() || !current_dns.is_empty() {
                        flush_current(
                            &mut rules,
                            &mut current_name,
                            &mut current_ns,
                            &mut current_dns,
                        );
                    }
                    current_name = val.to_string();
                }
                "namespace" => {
                    let clean = val.trim_matches(|c| c == '{' || c == '}');
                    for part in clean.split(',') {
                        let p = part.trim();
                        if !p.is_empty() {
                            current_ns.push(p.to_string());
                        }
                    }
                }
                "nameservers" | "genericdnsservers" => {
                    current_dns = val.trim_matches(|c| c == '{' || c == '}').to_string();
                }
                _ => {}
            }
        }
    }
    flush_current(
        &mut rules,
        &mut current_name,
        &mut current_ns,
        &mut current_dns,
    );
    rules
}

/// Probe a DNS server IP via UDP:53 with a minimal query to verify reachability.
pub fn is_dns_server_reachable(server_ip: &str) -> bool {
    use std::net::{SocketAddr, UdpSocket};
    use std::time::Duration;

    let clean = server_ip
        .split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .next()
        .unwrap_or("")
        .trim();
    if clean.is_empty() {
        return false;
    }

    let addr: SocketAddr = match format!("{}:53", clean).parse() {
        Ok(a) => a,
        Err(_) => return false,
    };

    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(800)));

    // Minimal DNS A query for "googleapis.com"
    let pkt: &[u8] = &[
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 10, b'g', b'o',
        b'o', b'g', b'l', b'e', b'a', b'p', b'i', b's', 3, b'c', b'o', b'm', 0x00, 0x00, 0x01,
        0x00, 0x01,
    ];
    if sock.send_to(pkt, addr).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    matches!(sock.recv_from(&mut buf), Ok((len, _)) if len >= 12)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rule(key: &str, namespaces: &[&str], dns: &str) -> NrptRule {
        NrptRule {
            key_name: key.to_string(),
            namespaces: namespaces.iter().map(|s| s.to_string()).collect(),
            dns_servers: dns.to_string(),
            is_ours: key.starts_with(OUR_RULE_PREFIX),
        }
    }

    #[test]
    fn test_find_conflicting_rules() {
        let rules = vec![
            make_rule("OtherTool_1", &[".googleapis.com"], "127.0.0.53"),
            make_rule("SomeRule", &[".example.com"], "8.8.8.8"),
            make_rule(OUR_RULE_NAME, &[".googleapis.com"], "127.0.0.1"),
            make_rule(
                "AGUnlocker",
                &[".daily-cloudcode-pa.googleapis.com"],
                "127.0.0.53",
            ),
        ];

        let conflicts = find_conflicting_rules(&rules);
        assert_eq!(conflicts.len(), 2);
        assert_eq!(conflicts[0].key_name, "OtherTool_1");
        assert_eq!(conflicts[1].key_name, "AGUnlocker");
    }

    #[test]
    fn test_our_rules_not_conflicting() {
        let rules = vec![make_rule(OUR_RULE_NAME, &[".googleapis.com"], "127.0.0.1")];
        let conflicts = find_conflicting_rules(&rules);
        assert!(conflicts.is_empty());
    }

    #[test]
    fn test_non_googleapis_rules_ignored() {
        let rules = vec![make_rule(
            "VPN_Rule",
            &[".example.com", ".test.org"],
            "10.0.0.1",
        )];
        let conflicts = find_conflicting_rules(&rules);
        assert!(conflicts.is_empty());
    }

    #[test]
    fn test_stale_loopback_rule() {
        let rule = make_rule("OldUnlocker", &[".googleapis.com"], "127.0.0.53");
        assert!(is_stale_loopback_rule(&rule));

        let good = make_rule("DNS", &[".example.com"], "8.8.8.8");
        assert!(!is_stale_loopback_rule(&good));
    }

    #[test]
    fn test_find_stale_rules() {
        let rules = vec![
            make_rule("Stale1", &[".foo.com"], "127.0.0.53"),
            make_rule("Good", &[".bar.com"], "8.8.8.8"),
            make_rule(OUR_RULE_NAME, &[".googleapis.com"], "127.0.0.53"), // ours, skipped
        ];
        let stale = find_stale_rules(&rules);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].key_name, "Stale1");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn test_wide_string_helpers() {
        imp::test_wide_helpers();
    }

    #[test]
    fn test_resolved_dropin_build_and_parse() {
        let dropin = build_resolved_dropin("127.0.0.1");
        assert!(dropin.contains("[Resolve]"));
        assert!(dropin.contains("DNS=127.0.0.1"));
        assert!(dropin.contains("~daily-cloudcode-pa.googleapis.com"));
        assert!(dropin.contains("~generativelanguage.googleapis.com"));

        let parsed = parse_resolved_dropin(OUR_RESOLVED_DROPIN, &dropin).unwrap();
        assert!(parsed.is_ours);
        assert_eq!(parsed.dns_servers, "127.0.0.1");
        assert_eq!(parsed.namespaces.len(), 4);
        assert!(find_conflicting_rules(&[parsed]).is_empty());
    }

    #[test]
    fn test_parse_conflicting_resolved_dropin() {
        let third_party = "\
[Resolve]
DNS=127.0.0.53
Domains=~googleapis.com ~cloudcode-pa.googleapis.com
";
        let rule = parse_resolved_dropin("50-ag-dns.conf", third_party).unwrap();
        assert!(!rule.is_ours);
        assert!(is_stale_loopback_rule(&rule));
        let rules = [rule];
        let conflicts = find_conflicting_rules(&rules);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].key_name, "50-ag-dns.conf");
    }

    #[test]
    fn test_antigravity_domains_count() {
        assert_eq!(ANTIGRAVITY_DOMAINS.len(), 4);
    }

    #[test]
    fn test_parse_nrpt_table_and_detect_127_0_0_53() {
        let sample = "\
Name                             : AGUnlockerRule
Version                          : 2
Namespace                        : {.daily-cloudcode-pa.googleapis.com, .cloudcode-pa.googleapis.com}
NameServers                      : 127.0.0.53

Name                             : AUP_Antigravity
Version                          : 2
Namespace                        : {.aicode.googleapis.com}
GenericDNSServers                : 127.0.0.1

Name                             : CorpVPN
Version                          : 2
Namespace                        : {.corp.internal}
NameServers                      : 10.10.0.53
";
        let rules = parse_nrpt_table(sample);
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].key_name, "AGUnlockerRule");
        assert_eq!(rules[0].namespaces.len(), 2);
        assert!(is_stale_loopback_rule(&rules[0]));
        assert!(rules[1].is_ours);
        assert!(!is_stale_loopback_rule(&rules[2]));

        let stale = find_stale_rules(&rules);
        assert_eq!(stale.len(), 1);
        assert_eq!(stale[0].key_name, "AGUnlockerRule");

        let conflicts = find_conflicting_rules(&rules);
        assert_eq!(conflicts.len(), 1);
        assert_eq!(conflicts[0].key_name, "AGUnlockerRule");
    }
}
