use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::Duration;

use anyhow::Result;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A detected TUN / VPN adapter.
#[derive(Debug, Clone)]
pub struct TunAdapter {
    pub name: String,
    pub kind: TunKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunKind {
    ClashVerge,
    Mihomo,
    Hiddify,
    AmneziaVpn,
    V2rayN,
    NekoBox,
    SingBox,
    WireGuard,
    OpenVpn,
    Outline,
    Shadowsocks,
    Wintun,
    TapWindows,
}

impl std::fmt::Display for TunKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ClashVerge => write!(f, "Clash Verge"),
            Self::Mihomo => write!(f, "Mihomo"),
            Self::Hiddify => write!(f, "Hiddify"),
            Self::AmneziaVpn => write!(f, "AmneziaVPN"),
            Self::V2rayN => write!(f, "v2rayN"),
            Self::NekoBox => write!(f, "NekoBox"),
            Self::SingBox => write!(f, "Sing-box"),
            Self::WireGuard => write!(f, "WireGuard"),
            Self::OpenVpn => write!(f, "OpenVPN"),
            Self::Outline => write!(f, "Outline"),
            Self::Shadowsocks => write!(f, "Shadowsocks"),
            Self::Wintun => write!(f, "Wintun"),
            Self::TapWindows => write!(f, "TAP-Windows"),
        }
    }
}

/// Result of scanning a well-known local proxy port.
#[derive(Debug, Clone)]
pub struct ProxyPort {
    pub port: u16,
    pub label: &'static str,
    pub open: bool,
    pub http_ok: bool,
}

/// FakeIP detection status.
#[derive(Debug, Clone)]
pub struct FakeIpStatus {
    pub detected: bool,
    pub resolved_ip: Option<String>,
    pub dns_198_18_0_2: bool,
}

/// IPv6 consistency check.
#[derive(Debug, Clone)]
pub struct Ipv6Status {
    pub aaaa_found: bool,
    pub connectivity: bool,
    pub inconsistent: bool,
}

/// Aggregate network status for `net-status`.
#[derive(Debug, Clone)]
pub struct NetStatus {
    pub tun_adapters: Vec<TunAdapter>,
    pub fakeip: FakeIpStatus,
    pub proxy_ports: Vec<ProxyPort>,
    pub ipv6: Ipv6Status,
}

/// Network mode selected by auto-detection or by the user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetMode {
    Vpn,
    Proxy,
    SmartDns,
}

impl std::fmt::Display for NetMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Vpn => write!(f, "vpn"),
            Self::Proxy => write!(f, "proxy"),
            Self::SmartDns => write!(f, "smartdns"),
        }
    }
}

// ---------------------------------------------------------------------------
// Well-known proxy ports
// ---------------------------------------------------------------------------

const KNOWN_PORTS: &[(u16, &str)] = &[
    (7897, "Clash Verge"),
    (7890, "Clash / Mihomo"),
    (7891, "Clash Mixed"),
    (10808, "v2rayN / Xray HTTP"),
    (10809, "v2rayN / Xray SOCKS"),
    (12334, "Hiddify"),
    (2080, "NekoBox / NekoRay"),
    (2081, "NekoBox HTTP"),
    (1080, "Shadowsocks / Amnezia / SOCKS5"),
];

// ---------------------------------------------------------------------------
// TUN / VPN detection via running processes + connected Windows adapters
// ---------------------------------------------------------------------------

/// Classify a process or virtual adapter name into a known VPN/TUN kind.
pub fn classify_vpn_name(name: &str) -> Option<TunKind> {
    let lower = name.to_ascii_lowercase();
    if lower.contains("clash-verge") || lower.contains("clash.exe") || lower.contains("clash") {
        if lower.contains("meta") || lower.contains("mihomo") {
            return Some(TunKind::Mihomo);
        }
        return Some(TunKind::ClashVerge);
    }
    if lower.contains("mihomo") {
        return Some(TunKind::Mihomo);
    }
    if lower.contains("hiddify") {
        return Some(TunKind::Hiddify);
    }
    if lower.contains("amnezia") || lower.contains("amnezy") {
        return Some(TunKind::AmneziaVpn);
    }
    if lower.contains("v2ray") || lower.contains("xray") {
        return Some(TunKind::V2rayN);
    }
    if lower.contains("nekobox") || lower.contains("nekoray") {
        return Some(TunKind::NekoBox);
    }
    if lower.contains("sing-box") || lower.contains("singbox") {
        return Some(TunKind::SingBox);
    }
    if lower.contains("wireguard") {
        return Some(TunKind::WireGuard);
    }
    if lower.contains("openvpn") {
        return Some(TunKind::OpenVpn);
    }
    if lower.contains("outline") {
        return Some(TunKind::Outline);
    }
    if lower.contains("shadowsocks") || lower.contains("ss-local") {
        return Some(TunKind::Shadowsocks);
    }
    if lower.contains("tap-windows") || lower.contains("tap0901") {
        return Some(TunKind::TapWindows);
    }
    if lower.contains("wintun")
        || lower.contains("tun") && (lower.contains("vpn") || lower.contains("meta"))
    {
        return Some(TunKind::Wintun);
    }
    None
}

/// Parse `netsh interface show interface` output to extract connected VPN/TUN virtual adapters.
#[allow(dead_code)]
pub fn parse_connected_vpn_interfaces(output: &str) -> Vec<TunAdapter> {
    let mut adapters = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('-') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        // Matches both English ("Connected") and Russian ("Подключен") Windows locales.
        let is_connected = lower.contains("connected") && !lower.contains("disconnected")
            || lower.contains("подключен") && !lower.contains("отключен");
        if !is_connected {
            continue;
        }
        if let Some(kind) = classify_vpn_name(trimmed) {
            // The interface name is the last column after whitespace
            let iface_name = trimmed
                .split("   ")
                .last()
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(trimmed)
                .to_string();
            adapters.push(TunAdapter {
                name: iface_name,
                kind,
            });
        }
    }
    adapters
}

/// Classify a Linux network interface name (`tun0`, `utun0`, `mihomo`, `Meta`, `wg0`, etc.).
#[allow(dead_code)]
pub fn classify_linux_tun_iface(iface: &str) -> Option<TunKind> {
    if let Some(kind) = classify_vpn_name(iface) {
        return Some(kind);
    }
    let lower = iface.trim().to_ascii_lowercase();
    if lower == "meta" || lower.contains("mihomo") {
        return Some(TunKind::Mihomo);
    }
    if lower.starts_with("singbox") {
        return Some(TunKind::SingBox);
    }
    if lower.starts_with("wg")
        && lower[2..]
            .chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == '_')
    {
        return Some(TunKind::WireGuard);
    }
    if lower.starts_with("amn") {
        return Some(TunKind::AmneziaVpn);
    }
    if lower.starts_with("tun") || lower.starts_with("utun") {
        return Some(TunKind::Wintun);
    }
    None
}

/// Parse `ip route show` output on Linux to extract active VPN/TUN interfaces.
#[allow(dead_code)]
pub fn parse_linux_ip_route_vpns(output: &str) -> Vec<TunAdapter> {
    let mut adapters = Vec::new();
    let mut seen = Vec::new();
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for pair in tokens.windows(2) {
            if pair[0] == "dev" {
                let iface = pair[1];
                if let Some(kind) = classify_linux_tun_iface(iface) {
                    if !seen.iter().any(|s| s == iface) {
                        seen.push(iface.to_string());
                        adapters.push(TunAdapter {
                            name: iface.to_string(),
                            kind,
                        });
                    }
                }
            }
        }
    }
    adapters
}

/// Detect TUN/VPN adapters by scanning running VPN processes and active OS virtual interfaces.
pub fn detect_tun_adapters() -> Vec<TunAdapter> {
    let mut adapters = Vec::new();
    let mut seen_kinds = Vec::new();

    if let Ok(procs) = crate::core::process::find_target_vpn_processes() {
        for (name, kind) in procs {
            if !seen_kinds.contains(&kind) {
                seen_kinds.push(kind);
                adapters.push(TunAdapter { name, kind });
            }
        }
    }

    #[cfg(target_os = "windows")]
    if let Ok(out) = std::process::Command::new("netsh")
        .args(["interface", "show", "interface"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for a in parse_connected_vpn_interfaces(&text) {
                if !seen_kinds.contains(&a.kind) {
                    seen_kinds.push(a.kind);
                    adapters.push(a);
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(entries) = std::fs::read_dir("/sys/class/net") {
            for entry in entries.flatten() {
                let iface = entry.file_name().to_string_lossy().into_owned();
                if iface == "lo" {
                    continue;
                }
                let operstate = std::fs::read_to_string(entry.path().join("operstate"))
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                if operstate != "up" && operstate != "unknown" {
                    continue;
                }
                if let Some(kind) = classify_linux_tun_iface(&iface) {
                    if !seen_kinds.contains(&kind) {
                        seen_kinds.push(kind);
                        adapters.push(TunAdapter { name: iface, kind });
                    }
                }
            }
        }

        if let Ok(out) = std::process::Command::new("ip")
            .args(["route", "show"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for a in parse_linux_ip_route_vpns(&text) {
                    if !seen_kinds.contains(&a.kind) {
                        seen_kinds.push(a.kind);
                        adapters.push(a);
                    }
                }
            }
        }
    }

    adapters
}

// ---------------------------------------------------------------------------
// FakeIP detection
// ---------------------------------------------------------------------------

/// Check whether the system DNS resolves a known domain to a FakeIP range
/// (`198.18.0.0/16`) or an adapter has DNS `198.18.0.2`.
pub fn detect_fakeip() -> FakeIpStatus {
    let dns_198_18_0_2 = has_fakeip_dns_configured();

    // Try to resolve a well-known Google domain.
    // If the returned IP is in 198.18.0.0/16, FakeIP (Clash TUN) is active.
    match std::net::ToSocketAddrs::to_socket_addrs(&("dl.google.com", 443)) {
        Ok(addrs) => {
            for addr in addrs {
                if let SocketAddr::V4(v4) = addr {
                    let ip = *v4.ip();
                    if is_fakeip(ip) {
                        return FakeIpStatus {
                            detected: true,
                            resolved_ip: Some(ip.to_string()),
                            dns_198_18_0_2,
                        };
                    }
                    return FakeIpStatus {
                        detected: dns_198_18_0_2,
                        resolved_ip: Some(ip.to_string()),
                        dns_198_18_0_2,
                    };
                }
            }
            FakeIpStatus {
                detected: dns_198_18_0_2,
                resolved_ip: None,
                dns_198_18_0_2,
            }
        }
        Err(_) => FakeIpStatus {
            detected: dns_198_18_0_2,
            resolved_ip: None,
            dns_198_18_0_2,
        },
    }
}

/// Returns `true` if `ip` falls within the Clash FakeIP range `198.18.0.0/16`.
pub fn is_fakeip(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 198 && octets[1] == 18
}

/// Check adapter DNS settings for `198.18.0.2` (FakeIP).
#[cfg(target_os = "windows")]
fn has_fakeip_dns_configured() -> bool {
    use windows_sys::Win32::System::Registry::*;

    let base = "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces";
    let wide_base: Vec<u16> = base.encode_utf16().chain(std::iter::once(0)).collect();
    let mut h_base: HKEY = std::ptr::null_mut();

    let status = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            wide_base.as_ptr(),
            0,
            KEY_READ,
            &mut h_base,
        )
    };
    if status != 0 {
        return false;
    }

    let mut found = false;
    let mut index: u32 = 0;
    let mut name_buf = [0u16; 256];

    loop {
        let mut name_len = name_buf.len() as u32;
        let res = unsafe {
            RegEnumKeyExW(
                h_base,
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

        let mut h_if: HKEY = std::ptr::null_mut();
        let open_res = unsafe { RegOpenKeyExW(h_base, name_buf.as_ptr(), 0, KEY_READ, &mut h_if) };
        if open_res == 0 {
            for val_name in ["NameServer", "DhcpNameServer"] {
                if let Some(val) = read_reg_string(h_if, val_name) {
                    if val.split([',', ' ']).any(|s| s.trim() == "198.18.0.2") {
                        found = true;
                        break;
                    }
                }
            }
            unsafe { RegCloseKey(h_if) };
        }

        if found {
            break;
        }
        index += 1;
    }

    unsafe { RegCloseKey(h_base) };
    found
}

#[cfg(target_os = "linux")]
fn has_fakeip_dns_configured() -> bool {
    if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
        if resolv.contains("198.18.0.2") {
            return true;
        }
    }
    if let Ok(out) = std::process::Command::new("resolvectl").arg("dns").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if text.contains("198.18.0.2") {
                return true;
            }
        }
    }
    false
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn has_fakeip_dns_configured() -> bool {
    false
}

#[cfg(target_os = "windows")]
fn read_reg_string(hkey: windows_sys::Win32::System::Registry::HKEY, name: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::*;

    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut buf = [0u16; 512];
    let mut size = (buf.len() * 2) as u32;
    let mut reg_type: u32 = 0;

    let st = unsafe {
        RegQueryValueExW(
            hkey,
            wide.as_ptr(),
            std::ptr::null(),
            &mut reg_type,
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if st != 0 {
        return None;
    }
    let count = (size as usize) / 2;
    let len = buf[..count].iter().position(|&c| c == 0).unwrap_or(count);
    Some(String::from_utf16_lossy(&buf[..len]))
}

// ---------------------------------------------------------------------------
// Proxy-port scanning
// ---------------------------------------------------------------------------

/// Scan well-known local proxy ports and report which are open.
pub fn scan_proxy_ports() -> Vec<ProxyPort> {
    KNOWN_PORTS
        .iter()
        .map(|&(port, label)| {
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            let open = TcpStream::connect_timeout(&addr, Duration::from_millis(400)).is_ok();
            let http_ok = if open {
                check_generate_204(port)
            } else {
                false
            };
            ProxyPort {
                port,
                label,
                open,
                http_ok,
            }
        })
        .collect()
}

/// Return the first open port that also passes the generate_204 check.
pub fn first_working_proxy_port(ports: &[ProxyPort]) -> Option<u16> {
    ports.iter().find(|p| p.http_ok).map(|p| p.port)
}

/// Return the first open port (regardless of HTTP check).
pub fn first_open_proxy_port(ports: &[ProxyPort]) -> Option<u16> {
    ports.iter().find(|p| p.open).map(|p| p.port)
}

/// Try an HTTP CONNECT + GET /generate_204 through a local proxy port.
fn check_generate_204(port: u16) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
        Ok(s) => s,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let connect = b"CONNECT gstatic.com:80 HTTP/1.1\r\nHost: gstatic.com:80\r\n\r\n";
    if stream.write_all(connect).is_err() {
        return false;
    }

    let mut buf = [0u8; 1024];
    let n = match stream.read(&mut buf) {
        Ok(n) => n,
        Err(_) => return false,
    };
    let resp = String::from_utf8_lossy(&buf[..n]);
    if !resp.contains("200") {
        return false;
    }

    let get = b"GET /generate_204 HTTP/1.1\r\nHost: gstatic.com\r\nConnection: close\r\n\r\n";
    if stream.write_all(get).is_err() {
        return false;
    }

    let mut buf2 = [0u8; 1024];
    match stream.read(&mut buf2) {
        Ok(n) => {
            let resp2 = String::from_utf8_lossy(&buf2[..n]);
            resp2.contains("204")
        }
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------
// IPv6 consistency
// ---------------------------------------------------------------------------

/// Check whether DNS returns AAAA records but IPv6 connectivity is absent.
pub fn check_ipv6() -> Ipv6Status {
    let aaaa_found = has_aaaa_record();
    let connectivity = test_ipv6_connectivity();
    Ipv6Status {
        aaaa_found,
        connectivity,
        inconsistent: aaaa_found && !connectivity,
    }
}

fn has_aaaa_record() -> bool {
    match std::net::ToSocketAddrs::to_socket_addrs(&("dl.google.com", 443)) {
        Ok(addrs) => addrs.into_iter().any(|a| matches!(a, SocketAddr::V6(_))),
        Err(_) => false,
    }
}

fn test_ipv6_connectivity() -> bool {
    // Try to connect to Google's well-known IPv6 address [2607:f8b0:4004:800::200e]:443
    let addr: SocketAddr = "[2607:f8b0:4004:800::200e]:443".parse().unwrap();
    TcpStream::connect_timeout(&addr, Duration::from_secs(2)).is_ok()
}

// ---------------------------------------------------------------------------
// Aggregate detection
// ---------------------------------------------------------------------------

/// Run all detectors and return the full network status.
pub fn full_net_status() -> NetStatus {
    NetStatus {
        tun_adapters: detect_tun_adapters(),
        fakeip: detect_fakeip(),
        proxy_ports: scan_proxy_ports(),
        ipv6: check_ipv6(),
    }
}

// ---------------------------------------------------------------------------
// Auto-mode selection
// ---------------------------------------------------------------------------

/// The `AG_LS_PROXY` bypass list that must always be set alongside the proxy.
pub const PROXY_BYPASS: &str = "localhost,127.0.0.1,::1";

/// Build a proxy URL for `AG_LS_PROXY`.
pub fn ag_ls_proxy_value(port: u16) -> String {
    format!("http://127.0.0.1:{}", port)
}

/// Merge mandatory local bypass entries (`localhost,127.0.0.1,::1`) with an
/// optional existing `NO_PROXY` value without duplicates.
pub fn build_no_proxy_value(existing: Option<&str>) -> String {
    let mut parts: Vec<String> = Vec::new();
    for item in PROXY_BYPASS.split(',') {
        parts.push(item.to_string());
    }
    if let Some(cur) = existing {
        for raw in cur.split(',') {
            let trimmed = raw.trim();
            if !trimmed.is_empty() && !parts.iter().any(|p| p.eq_ignore_ascii_case(trimmed)) {
                parts.push(trimmed.to_string());
            }
        }
    }
    parts.join(",")
}

/// Select the best network mode based on detected status.
/// Priority: TUN active → Vpn | working proxy → Vpn+proxy | else → SmartDns.
pub fn select_auto_mode(status: &NetStatus) -> NetMode {
    // 1. Active TUN/VPN adapter ⇒ vpn mode
    if !status.tun_adapters.is_empty() || status.fakeip.detected {
        return NetMode::Vpn;
    }

    // 2. Working local proxy port ⇒ vpn mode (AG_LS_PROXY will be set)
    if status.proxy_ports.iter().any(|p| p.http_ok) {
        return NetMode::Vpn;
    }
    if status.proxy_ports.iter().any(|p| p.open) {
        return NetMode::Vpn;
    }

    // 3. Nothing found ⇒ SmartDNS is the only remaining option
    NetMode::SmartDns
}

// ---------------------------------------------------------------------------
// Environment variable helpers (Windows Registry vs Linux environment.d)
// ---------------------------------------------------------------------------

/// Parse a `KEY=VALUE` line-based env file (such as `environment.d/*.conf` or `/etc/environment`).
#[allow(dead_code)]
pub fn parse_env_file_var(content: &str, name: &str) -> Option<String> {
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map(str::trim).unwrap_or(line);
        if let Some((k, v)) = line.split_once('=') {
            if k.trim() == name {
                let unquoted = v.trim().trim_matches('"').trim_matches('\'').trim();
                if !unquoted.is_empty() {
                    return Some(unquoted.to_string());
                }
            }
        }
    }
    None
}

/// Upsert `KEY=VALUE` into `environment.d` content.
#[allow(dead_code)]
pub fn upsert_env_file_var(content: &str, name: &str, value: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut replaced = false;
    for raw in content.lines() {
        let trimmed = raw.trim();
        let is_match = trimmed
            .strip_prefix("export ")
            .unwrap_or(trimmed)
            .split_once('=')
            .is_some_and(|(k, _)| k.trim() == name);
        if is_match {
            if !replaced {
                lines.push(format!("{}={}", name, value));
                replaced = true;
            }
        } else if !raw.is_empty() {
            lines.push(raw.to_string());
        }
    }
    if !replaced {
        lines.push(format!("{}={}", name, value));
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

/// Remove `KEY=...` entries from `environment.d` or `/etc/environment` content.
#[allow(dead_code)]
pub fn remove_env_file_var(content: &str, name: &str) -> (String, bool) {
    let mut lines: Vec<String> = Vec::new();
    let mut removed = false;
    for raw in content.lines() {
        let trimmed = raw.trim();
        let is_match = !trimmed.starts_with('#')
            && trimmed
                .strip_prefix("export ")
                .unwrap_or(trimmed)
                .split_once('=')
                .is_some_and(|(k, _)| k.trim() == name);
        if is_match {
            removed = true;
        } else {
            lines.push(raw.to_string());
        }
    }
    let mut out = lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    (out, removed)
}

#[cfg(target_os = "linux")]
pub fn linux_env_conf_path() -> std::path::PathBuf {
    let cfg = std::env::var("XDG_CONFIG_HOME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            std::path::PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into()))
                .join(".config")
        });
    cfg.join("environment.d").join("antigravity-unlocker.conf")
}

/// Notify the desktop session of updated environment variables (`WM_SETTINGCHANGE` on Windows,
/// `systemctl --user import-environment` on Linux).
#[allow(dead_code)]
pub fn broadcast_env_change() {
    env_imp::broadcast_env_change();
}

/// Read a persistent user-level environment variable.
pub fn read_user_env(name: &str) -> Option<String> {
    env_imp::read_user_env(name)
}

/// Read a persistent system/machine-level environment variable.
pub fn read_machine_env(name: &str) -> Option<String> {
    env_imp::read_machine_env(name)
}

/// Set a persistent user-level environment variable and update current process env.
pub fn set_user_env(name: &str, value: &str) -> Result<()> {
    env_imp::set_user_env(name, value)
}

/// Remove a persistent user-level environment variable and unset it in current process env.
pub fn remove_user_env(name: &str) -> Result<bool> {
    env_imp::remove_user_env(name)
}

/// Remove a persistent system/machine-level environment variable.
pub fn remove_machine_env(name: &str) -> Result<bool> {
    env_imp::remove_machine_env(name)
}

#[cfg(target_os = "windows")]
mod env_imp {
    use super::*;
    use windows_sys::Win32::System::Registry::*;

    const USER_ENV_REG: &str = "Environment";
    const MACHINE_ENV_REG: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

    pub fn broadcast_env_change() {
        use windows_sys::Win32::Foundation::LPARAM;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
        };

        let wide_env: Vec<u16> = "Environment\0".encode_utf16().collect();
        let mut result: usize = 0;
        unsafe {
            SendMessageTimeoutW(
                HWND_BROADCAST,
                WM_SETTINGCHANGE,
                0,
                wide_env.as_ptr() as LPARAM,
                SMTO_ABORTIFHUNG,
                1000,
                &mut result,
            );
        }
    }

    pub fn read_user_env(name: &str) -> Option<String> {
        read_env_from_hive(HKEY_CURRENT_USER, USER_ENV_REG, name)
    }

    pub fn read_machine_env(name: &str) -> Option<String> {
        read_env_from_hive(HKEY_LOCAL_MACHINE, MACHINE_ENV_REG, name)
    }

    fn read_env_from_hive(hive: HKEY, subkey: &str, name: &str) -> Option<String> {
        let wide_sub: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        let st = unsafe { RegOpenKeyExW(hive, wide_sub.as_ptr(), 0, KEY_READ, &mut hkey) };
        if st != 0 {
            return None;
        }
        let val = read_reg_string(hkey, name);
        unsafe { RegCloseKey(hkey) };
        val.filter(|s| !s.trim().is_empty())
    }

    pub fn set_user_env(name: &str, value: &str) -> Result<()> {
        let wide_sub: Vec<u16> = USER_ENV_REG
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        let st = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                wide_sub.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            )
        };
        if st != 0 {
            anyhow::bail!("Cannot open HKCU\\Environment (error {})", st);
        }

        let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let wide_val: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let set_st = unsafe {
            RegSetValueExW(
                hkey,
                wide_name.as_ptr(),
                0,
                REG_SZ,
                wide_val.as_ptr().cast(),
                (wide_val.len() * 2) as u32,
            )
        };
        unsafe { RegCloseKey(hkey) };

        if set_st != 0 {
            anyhow::bail!("RegSetValueExW failed for '{}' (error {})", name, set_st);
        }

        std::env::set_var(name, value);
        broadcast_env_change();
        Ok(())
    }

    pub fn remove_user_env(name: &str) -> Result<bool> {
        let removed = delete_env_from_hive(HKEY_CURRENT_USER, USER_ENV_REG, name)?;
        std::env::remove_var(name);
        if removed {
            broadcast_env_change();
        }
        Ok(removed)
    }

    pub fn remove_machine_env(name: &str) -> Result<bool> {
        let removed = delete_env_from_hive(HKEY_LOCAL_MACHINE, MACHINE_ENV_REG, name)?;
        std::env::remove_var(name);
        if removed {
            broadcast_env_change();
        }
        Ok(removed)
    }

    fn delete_env_from_hive(hive: HKEY, subkey: &str, name: &str) -> Result<bool> {
        let wide_sub: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey: HKEY = std::ptr::null_mut();
        let st = unsafe { RegOpenKeyExW(hive, wide_sub.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) };
        if st != 0 {
            anyhow::bail!("Cannot open registry environment key (error {})", st);
        }

        let wide_name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let del_st = unsafe { RegDeleteValueW(hkey, wide_name.as_ptr()) };
        unsafe { RegCloseKey(hkey) };

        if del_st == 0 {
            Ok(true)
        } else if del_st == 2 {
            Ok(false)
        } else {
            anyhow::bail!("Cannot delete env var '{}' (error {})", name, del_st);
        }
    }
}

#[cfg(target_os = "linux")]
mod env_imp {
    use super::*;
    use anyhow::Context;

    pub fn broadcast_env_change() {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "import-environment", "AG_LS_PROXY", "NO_PROXY"])
            .output();
    }

    pub fn read_user_env(name: &str) -> Option<String> {
        let path = linux_env_conf_path();
        let content = std::fs::read_to_string(path).ok()?;
        parse_env_file_var(&content, name)
    }

    pub fn read_machine_env(name: &str) -> Option<String> {
        let content = std::fs::read_to_string("/etc/environment").ok()?;
        parse_env_file_var(&content, name)
    }

    pub fn set_user_env(name: &str, value: &str) -> Result<()> {
        let path = linux_env_conf_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("Cannot create {}", parent.display()))?;
        }
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        let updated = upsert_env_file_var(&existing, name, value);
        std::fs::write(&path, updated)
            .with_context(|| format!("Cannot write {}", path.display()))?;
        std::env::set_var(name, value);
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "import-environment", name])
            .output();
        Ok(())
    }

    pub fn remove_user_env(name: &str) -> Result<bool> {
        let path = linux_env_conf_path();
        std::env::remove_var(name);
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "unset-environment", name])
            .output();
        if !path.exists() {
            return Ok(false);
        }
        let existing = std::fs::read_to_string(&path).unwrap_or_default();
        let (updated, removed) = remove_env_file_var(&existing, name);
        if removed {
            if updated.trim().is_empty() {
                let _ = std::fs::remove_file(&path);
            } else {
                std::fs::write(&path, updated)
                    .with_context(|| format!("Cannot update {}", path.display()))?;
            }
        }
        Ok(removed)
    }

    pub fn remove_machine_env(name: &str) -> Result<bool> {
        let path = std::path::Path::new("/etc/environment");
        std::env::remove_var(name);
        if !path.exists() {
            return Ok(false);
        }
        let existing = std::fs::read_to_string(path).unwrap_or_default();
        let (updated, removed) = remove_env_file_var(&existing, name);
        if removed {
            std::fs::write(path, updated).with_context(|| {
                "Cannot update /etc/environment (root/sudo required)".to_string()
            })?;
        }
        Ok(removed)
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod env_imp {
    use super::*;
    pub fn broadcast_env_change() {}
    pub fn read_user_env(name: &str) -> Option<String> {
        std::env::var(name).ok()
    }
    pub fn read_machine_env(_name: &str) -> Option<String> {
        None
    }
    pub fn set_user_env(name: &str, value: &str) -> Result<()> {
        std::env::set_var(name, value);
        Ok(())
    }
    pub fn remove_user_env(name: &str) -> Result<bool> {
        let had = std::env::var_os(name).is_some();
        std::env::remove_var(name);
        Ok(had)
    }
    pub fn remove_machine_env(_name: &str) -> Result<bool> {
        Ok(false)
    }
}

/// Parse a local proxy port if `url` points to `127.0.0.1:<port>` or `localhost:<port>`.
pub fn extract_local_proxy_port(url: &str) -> Option<u16> {
    let stripped = url
        .trim()
        .strip_prefix("http://")
        .or_else(|| url.trim().strip_prefix("https://"))
        .or_else(|| url.trim().strip_prefix("socks5://"))
        .unwrap_or(url.trim());
    let host_port = stripped.rsplit('@').next().unwrap_or(stripped);
    let host_port = host_port.split('/').next().unwrap_or(host_port);
    let (host, port_str) = host_port.rsplit_once(':')?;
    if host.eq_ignore_ascii_case("127.0.0.1") || host.eq_ignore_ascii_case("localhost") {
        port_str.parse::<u16>().ok()
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_fakeip() {
        assert!(is_fakeip(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fakeip(Ipv4Addr::new(198, 18, 0, 2)));
        assert!(is_fakeip(Ipv4Addr::new(198, 18, 255, 255)));
        assert!(!is_fakeip(Ipv4Addr::new(198, 17, 255, 255)));
        assert!(!is_fakeip(Ipv4Addr::new(198, 19, 0, 0)));
        assert!(!is_fakeip(Ipv4Addr::new(8, 8, 8, 8)));
        assert!(!is_fakeip(Ipv4Addr::new(127, 0, 0, 1)));
    }

    #[test]
    fn test_proxy_bypass_format() {
        assert_eq!(PROXY_BYPASS, "localhost,127.0.0.1,::1");
        let val = ag_ls_proxy_value(7897);
        assert_eq!(val, "http://127.0.0.1:7897");
        assert_eq!(build_no_proxy_value(None), "localhost,127.0.0.1,::1");
        assert_eq!(
            build_no_proxy_value(Some("localhost, .corp.local, 10.0.0.0/8")),
            "localhost,127.0.0.1,::1,.corp.local,10.0.0.0/8"
        );
    }

    #[test]
    fn test_select_auto_mode_tun() {
        let status = NetStatus {
            tun_adapters: vec![TunAdapter {
                name: "clash".into(),
                kind: TunKind::ClashVerge,
            }],
            fakeip: FakeIpStatus {
                detected: false,
                resolved_ip: None,
                dns_198_18_0_2: false,
            },
            proxy_ports: vec![],
            ipv6: Ipv6Status {
                aaaa_found: false,
                connectivity: false,
                inconsistent: false,
            },
        };
        assert_eq!(select_auto_mode(&status), NetMode::Vpn);
    }

    #[test]
    fn test_select_auto_mode_fakeip() {
        let status = NetStatus {
            tun_adapters: vec![],
            fakeip: FakeIpStatus {
                detected: true,
                resolved_ip: Some("198.18.0.1".into()),
                dns_198_18_0_2: true,
            },
            proxy_ports: vec![],
            ipv6: Ipv6Status {
                aaaa_found: false,
                connectivity: false,
                inconsistent: false,
            },
        };
        assert_eq!(select_auto_mode(&status), NetMode::Vpn);
    }

    #[test]
    fn test_select_auto_mode_proxy() {
        let status = NetStatus {
            tun_adapters: vec![],
            fakeip: FakeIpStatus {
                detected: false,
                resolved_ip: None,
                dns_198_18_0_2: false,
            },
            proxy_ports: vec![ProxyPort {
                port: 7897,
                label: "Clash Verge",
                open: true,
                http_ok: true,
            }],
            ipv6: Ipv6Status {
                aaaa_found: false,
                connectivity: false,
                inconsistent: false,
            },
        };
        assert_eq!(select_auto_mode(&status), NetMode::Vpn);
    }

    #[test]
    fn test_select_auto_mode_nothing() {
        let status = NetStatus {
            tun_adapters: vec![],
            fakeip: FakeIpStatus {
                detected: false,
                resolved_ip: None,
                dns_198_18_0_2: false,
            },
            proxy_ports: vec![ProxyPort {
                port: 7897,
                label: "Clash",
                open: false,
                http_ok: false,
            }],
            ipv6: Ipv6Status {
                aaaa_found: false,
                connectivity: false,
                inconsistent: false,
            },
        };
        assert_eq!(select_auto_mode(&status), NetMode::SmartDns);
    }

    #[test]
    fn test_first_working_port() {
        let ports = vec![
            ProxyPort {
                port: 7897,
                label: "Clash",
                open: true,
                http_ok: false,
            },
            ProxyPort {
                port: 7890,
                label: "Mihomo",
                open: true,
                http_ok: true,
            },
            ProxyPort {
                port: 1080,
                label: "SOCKS",
                open: false,
                http_ok: false,
            },
        ];
        assert_eq!(first_working_proxy_port(&ports), Some(7890));
        assert_eq!(first_open_proxy_port(&ports), Some(7897));
    }

    #[test]
    fn test_classify_popular_vpn_clients() {
        assert_eq!(classify_vpn_name("Hiddify.exe"), Some(TunKind::Hiddify));
        assert_eq!(
            classify_vpn_name("AmneziaVPN.exe"),
            Some(TunKind::AmneziaVpn)
        );
        assert_eq!(classify_vpn_name("wireguard.exe"), Some(TunKind::WireGuard));
        assert_eq!(classify_vpn_name("v2rayN.exe"), Some(TunKind::V2rayN));
        assert_eq!(
            classify_vpn_name("clash-verge.exe"),
            Some(TunKind::ClashVerge)
        );
        assert_eq!(classify_vpn_name("nekobox.exe"), Some(TunKind::NekoBox));
        assert_eq!(classify_vpn_name("openvpn.exe"), Some(TunKind::OpenVpn));
        assert_eq!(classify_vpn_name("notepad.exe"), None);
    }

    #[test]
    fn test_parse_connected_vpn_interfaces() {
        let netsh_out = "\
Admin State    State          Type             Interface Name
-------------------------------------------------------------------------
Enabled        Connected      Dedicated        Ethernet
Enabled        Disconnected   Dedicated        AmneziaVPN
Enabled        Connected      Dedicated        HiddifyTunnel
Enabled        Connected      Dedicated        WireGuard Tunnel
";
        let found = parse_connected_vpn_interfaces(netsh_out);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].kind, TunKind::Hiddify);
        assert_eq!(found[1].kind, TunKind::WireGuard);
    }

    #[test]
    fn test_extract_local_proxy_port() {
        assert_eq!(
            extract_local_proxy_port("http://127.0.0.1:53129"),
            Some(53129)
        );
        assert_eq!(
            extract_local_proxy_port("http://localhost:7897/"),
            Some(7897)
        );
        assert_eq!(extract_local_proxy_port("http://10.0.0.1:8080"), None);
    }

    #[test]
    fn test_linux_tun_iface_and_ip_route_parsing() {
        assert_eq!(classify_linux_tun_iface("tun0"), Some(TunKind::Wintun));
        assert_eq!(classify_linux_tun_iface("utun2"), Some(TunKind::Wintun));
        assert_eq!(classify_linux_tun_iface("Meta"), Some(TunKind::Mihomo));
        assert_eq!(classify_linux_tun_iface("wg0"), Some(TunKind::WireGuard));
        assert_eq!(classify_linux_tun_iface("amn0"), Some(TunKind::AmneziaVpn));
        assert_eq!(
            classify_linux_tun_iface("singbox_tun"),
            Some(TunKind::SingBox)
        );
        assert_eq!(
            classify_linux_tun_iface("nekoray-tun"),
            Some(TunKind::NekoBox)
        );
        assert_eq!(classify_linux_tun_iface("enp3s0"), None);
        assert_eq!(classify_linux_tun_iface("wlp2s0"), None);

        let route_out = "\
default via 192.168.1.1 dev wlp2s0 proto dhcp metric 600
198.18.0.0/15 dev Meta scope link
192.168.1.0/24 dev wlp2s0 proto kernel scope link src 192.168.1.50
10.0.0.0/24 dev wg0 proto kernel scope link src 10.0.0.2
";
        let found = parse_linux_ip_route_vpns(route_out);
        assert_eq!(found.len(), 2);
        assert_eq!(found[0].name, "Meta");
        assert_eq!(found[0].kind, TunKind::Mihomo);
        assert_eq!(found[1].name, "wg0");
        assert_eq!(found[1].kind, TunKind::WireGuard);
    }

    #[test]
    fn test_env_file_helpers() {
        let initial = "# comment\nFOO=bar\nAG_LS_PROXY=http://127.0.0.1:7897\n";
        assert_eq!(
            parse_env_file_var(initial, "AG_LS_PROXY").as_deref(),
            Some("http://127.0.0.1:7897")
        );
        let updated = upsert_env_file_var(initial, "AG_LS_PROXY", "http://127.0.0.1:10808");
        assert_eq!(
            parse_env_file_var(&updated, "AG_LS_PROXY").as_deref(),
            Some("http://127.0.0.1:10808")
        );
        let (removed_str, removed) = remove_env_file_var(&updated, "AG_LS_PROXY");
        assert!(removed);
        assert!(parse_env_file_var(&removed_str, "AG_LS_PROXY").is_none());
        assert_eq!(
            parse_env_file_var(&removed_str, "FOO").as_deref(),
            Some("bar")
        );
    }
}
