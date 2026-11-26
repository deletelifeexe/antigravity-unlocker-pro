use anyhow::{bail, Context, Result};
use windows_sys::Win32::System::Registry::*;

// ---------------------------------------------------------------------------
// Public constants
// ---------------------------------------------------------------------------

/// The four Antigravity API domains that need NRPT rules.
pub const ANTIGRAVITY_DOMAINS: &[&str] = &[
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "generativelanguage.googleapis.com",
];

/// Registry path for NRPT DnsPolicyConfig rules.
const NRPT_REG_PATH: &str =
    r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig";

/// Prefix we use for our own NRPT rule names.
const OUR_RULE_PREFIX: &str = "AUP_";

/// Our canonical rule name.
const OUR_RULE_NAME: &str = "AUP_Antigravity";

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
// Wide-string helpers
// ---------------------------------------------------------------------------

fn to_wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn to_multi_wide_null(strings: &[&str]) -> Vec<u16> {
    let mut v = Vec::new();
    for s in strings {
        v.extend(s.encode_utf16());
        v.push(0);
    }
    v.push(0); // double-null terminator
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
                break; // double-null
            }
            result.push(String::from_utf16_lossy(&buf[start..i]));
            start = i + 1;
        }
    }
    result
}

// ---------------------------------------------------------------------------
// Read NRPT rules from registry
// ---------------------------------------------------------------------------

/// Read all NRPT DnsPolicyConfig rules from the registry.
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
        // Key doesn't exist → no NRPT rules configured.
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

/// Read a single NRPT rule subkey.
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
// Write / delete NRPT rules
// ---------------------------------------------------------------------------

/// Create the NRPT rule that redirects Antigravity domains to `dns_server`.
pub fn create_our_rule(dns_server: &str) -> Result<()> {
    // Delete any existing rule first to avoid duplicates.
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
            0, // REG_OPTION_NON_VOLATILE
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

    // Name (REG_MULTI_SZ) — the domain names, each prefixed with "."
    let dotted: Vec<String> = ANTIGRAVITY_DOMAINS
        .iter()
        .map(|d| format!(".{}", d))
        .collect();
    let dotted_refs: Vec<&str> = dotted.iter().map(|s| s.as_str()).collect();
    let multi_sz = to_multi_wide_null(&dotted_refs);
    write_reg_value(hkey, "Name", REG_MULTI_SZ, &multi_sz)?;

    // GenericDNSServers (REG_SZ)
    let servers_wide = to_wide_null(dns_server);
    write_reg_value(hkey, "GenericDNSServers", REG_SZ, &servers_wide)?;

    // ConfigOptions (REG_DWORD) = 0x08 (use GenericDNSServers)
    write_reg_dword(hkey, "ConfigOptions", 0x08)?;

    // Version (REG_DWORD) = 2
    write_reg_dword(hkey, "Version", 2)?;

    unsafe { RegCloseKey(hkey) };
    Ok(())
}

/// Delete all NRPT rules we created (prefix AUP_).
pub fn delete_our_rules() -> Result<()> {
    let rules = read_nrpt_rules().unwrap_or_default();
    for rule in &rules {
        if rule.is_ours {
            delete_rule_key(&rule.key_name)?;
        }
    }
    Ok(())
}

/// Delete a specific NRPT rule by its subkey name.
pub fn delete_rule_key(key_name: &str) -> Result<()> {
    let full_path = format!("{}\\{}", NRPT_REG_PATH, key_name);
    let wide = to_wide_null(&full_path);
    let status = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, wide.as_ptr()) };
    if status != 0 && status != 2
    /* ERROR_FILE_NOT_FOUND */
    {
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

// ---------------------------------------------------------------------------
// DNS cache flush
// ---------------------------------------------------------------------------

/// Run `ipconfig /flushdns`.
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

    #[test]
    fn test_wide_string_helpers() {
        let wide = to_wide_null("hello");
        assert_eq!(from_wide_buf(&wide), "hello");

        let multi = to_multi_wide_null(&["a.com", "b.com"]);
        let parsed = from_multi_wide_buf(&multi);
        assert_eq!(parsed, vec!["a.com", "b.com"]);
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
