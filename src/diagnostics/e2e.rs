use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use crate::core::discovery::{self, BinaryInfo, SigStatus};
use crate::net::{detector, hosts, nrpt};
use crate::system::conflicts::{self, Conflict};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

pub const TARGET_API_HOST: &str = "daily-cloudcode-pa.googleapis.com";
pub const TARGET_API_URL: &str = "https://daily-cloudcode-pa.googleapis.com";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Healthy,
    Warning,
    Error,
}

impl std::fmt::Display for Verdict {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Healthy => write!(f, "Healthy (Зелёный)"),
            Self::Warning => write!(f, "Warning (Жёлтый)"),
            Self::Error => write!(f, "Error (Красный)"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct DnsCheckResult {
    pub direct_dns_server: String,
    pub direct_ok: bool,
    pub direct_ip: Option<String>,
    pub system_ok: bool,
    pub system_ip: Option<String>,
    pub nrpt_conflict_detected: bool,
    pub hosts_conflict_detected: bool,
    pub latency_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct TlsCheckResult {
    pub ok: bool,
    pub status_code: Option<u16>,
    pub server_header: Option<String>,
    pub latency_ms: u64,
    pub via_proxy: Option<u16>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ExitIpResult {
    pub ip: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    pub org: Option<String>,
    pub ipv6_inconsistent: bool,
    pub latency_ms: u64,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct PatchAndConflictCheck {
    pub binaries: Vec<BinaryInfo>,
    pub conflicts: Vec<Conflict>,
}

#[derive(Debug, Clone)]
pub struct E2eReport {
    pub net_status: detector::NetStatus,
    pub active_route: String,
    pub dns_check: DnsCheckResult,
    pub tls_check: TlsCheckResult,
    pub exit_ip: ExitIpResult,
    pub patch_and_conflicts: PatchAndConflictCheck,
    pub verdict: Verdict,
    pub reason: String,
    pub recommendation: String,
}

// ---------------------------------------------------------------------------
// Route summary helper
// ---------------------------------------------------------------------------

/// Build a concise human-readable description of the active route for `status`.
pub fn detect_active_route_label(status: &detector::NetStatus) -> String {
    if !status.tun_adapters.is_empty() {
        let kinds: Vec<String> = status
            .tun_adapters
            .iter()
            .map(|a| format!("{} TUN", a.kind))
            .collect();
        let mut uniq = kinds;
        uniq.dedup();
        if status.fakeip.detected {
            return format!("{} (FakeIP)", uniq.join(", "));
        }
        return uniq.join(", ");
    }

    if status.fakeip.detected {
        return "VPN TUN (FakeIP)".into();
    }

    if let Some(port) = detector::first_working_proxy_port(&status.proxy_ports) {
        return format!("Локальный прокси 127.0.0.1:{}", port);
    }

    if let Ok(ag_proxy) = std::env::var("AG_LS_PROXY") {
        if !ag_proxy.trim().is_empty() {
            return format!("AG_LS_PROXY ({})", ag_proxy);
        }
    }

    if let Some(port) = detector::first_open_proxy_port(&status.proxy_ports) {
        return format!("Прокси-порт 127.0.0.1:{} (не подтверждён 204)", port);
    }

    let rules = nrpt::read_nrpt_rules().unwrap_or_default();
    if let Some(r) = rules.iter().find(|r| r.is_ours) {
        let policy_name = if cfg!(target_os = "linux") {
            "SmartDNS (systemd-resolved)"
        } else {
            "SmartDNS NRPT"
        };
        return format!("{} → {}", policy_name, r.dns_servers);
    }

    "Прямое подключение (без VPN/прокси)".into()
}

// ---------------------------------------------------------------------------
// Step 1: DNS conflict check (direct interface DNS vs Windows resolver)
// ---------------------------------------------------------------------------

pub fn check_dns_step() -> DnsCheckResult {
    let start = Instant::now();

    let direct_dns = find_interface_dns_server().unwrap_or_else(|| "8.8.8.8".to_string());
    let (direct_ok, direct_ip) = query_udp_dns_a(&direct_dns, TARGET_API_HOST);

    let (system_ok, system_ip) = match (TARGET_API_HOST, 443).to_socket_addrs() {
        Ok(mut addrs) => {
            if let Some(first) = addrs.next() {
                (true, Some(first.ip().to_string()))
            } else {
                (false, None)
            }
        }
        Err(_) => (false, None),
    };

    let nrpt_rules = nrpt::read_nrpt_rules().unwrap_or_default();
    let nrpt_conflicts_count =
        nrpt::find_conflicting_rules(&nrpt_rules).len() + nrpt::find_stale_rules(&nrpt_rules).len();

    let hosts_conflicts_count = hosts::read_hosts_file()
        .map(|c| hosts::find_googleapis_conflicts(&c).len())
        .unwrap_or(0);

    let mut res = evaluate_dns_conflict(
        &direct_dns,
        direct_ok,
        direct_ip,
        system_ok,
        system_ip,
        nrpt_conflicts_count,
        hosts_conflicts_count,
    );
    res.latency_ms = start.elapsed().as_millis() as u64;
    res
}

/// Pure decision logic for Step 1 so it can be unit-tested without touching the OS.
pub fn evaluate_dns_conflict(
    direct_dns_server: &str,
    direct_ok: bool,
    direct_ip: Option<String>,
    system_ok: bool,
    system_ip: Option<String>,
    nrpt_conflicts_count: usize,
    hosts_conflicts_count: usize,
) -> DnsCheckResult {
    let nrpt_conflict_detected =
        nrpt_conflicts_count > 0 || (direct_ok && !system_ok && hosts_conflicts_count == 0);
    let hosts_conflict_detected = hosts_conflicts_count > 0;

    let policy_label = if cfg!(target_os = "linux") {
        "systemd-resolved"
    } else {
        "NRPT"
    };
    let os_label = if cfg!(target_os = "linux") {
        "Linux"
    } else {
        "Windows"
    };

    let detail = if direct_ok && !system_ok {
        format!(
            "Прямой DNS ({}) разрешил {} ({}), но системный резолвер {} отказал — \
             обнаружен конфликт {}/hosts!",
            direct_dns_server,
            TARGET_API_HOST,
            direct_ip.as_deref().unwrap_or("?"),
            os_label,
            policy_label
        )
    } else if !direct_ok && !system_ok {
        format!(
            "Ни прямой DNS ({}), ни системный резолвер не смогли разрешить {}",
            direct_dns_server, TARGET_API_HOST
        )
    } else if nrpt_conflict_detected || hosts_conflict_detected {
        format!(
            "Системный резолвер отвечает ({}), но найдены потенциальные конфликты ({}: {}, hosts: {})",
            system_ip.as_deref().unwrap_or("?"),
            policy_label,
            nrpt_conflicts_count,
            hosts_conflicts_count
        )
    } else {
        format!(
            "DNS в порядке: системный резолвер → {} (прямой {} → {})",
            system_ip.as_deref().unwrap_or("?"),
            direct_dns_server,
            direct_ip.as_deref().unwrap_or("недоступен/FakeIP")
        )
    };

    DnsCheckResult {
        direct_dns_server: direct_dns_server.to_string(),
        direct_ok,
        direct_ip,
        system_ok,
        system_ip,
        nrpt_conflict_detected,
        hosts_conflict_detected,
        latency_ms: 0,
        detail,
    }
}

/// Read the first valid IPv4 DNS server configured on active OS interfaces.
#[cfg(target_os = "windows")]
fn find_interface_dns_server() -> Option<String> {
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
        return None;
    }

    let mut found: Option<String> = None;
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
                if let Some(val) = read_reg_sz_opt(h_if, val_name) {
                    for token in val.split([',', ' ']) {
                        let t = token.trim();
                        if let Ok(ip) = t.parse::<Ipv4Addr>() {
                            if !ip.is_loopback() && !detector::is_fakeip(ip) && !ip.is_unspecified()
                            {
                                found = Some(ip.to_string());
                                break;
                            }
                        }
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            unsafe { RegCloseKey(h_if) };
        }

        if found.is_some() {
            break;
        }
        index += 1;
    }

    unsafe { RegCloseKey(h_base) };
    found
}

#[cfg(target_os = "windows")]
fn read_reg_sz_opt(hkey: windows_sys::Win32::System::Registry::HKEY, name: &str) -> Option<String> {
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

#[allow(dead_code)]
fn parse_resolvectl_dns_ipv4(output: &str) -> Option<String> {
    for line in output.lines() {
        let after_colon = line.split_once(':').map(|(_, r)| r).unwrap_or(line);
        for token in after_colon.split_whitespace() {
            let clean = token.split('%').next().unwrap_or(token).trim();
            if let Ok(ip) = clean.parse::<Ipv4Addr>() {
                if !ip.is_loopback() && !detector::is_fakeip(ip) && !ip.is_unspecified() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

#[allow(dead_code)]
fn parse_resolv_conf_ipv4(content: &str) -> Option<String> {
    for line in content.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("nameserver") {
            let token = rest.split_whitespace().next().unwrap_or("");
            if let Ok(ip) = token.parse::<Ipv4Addr>() {
                if !ip.is_loopback() && !detector::is_fakeip(ip) && !ip.is_unspecified() {
                    return Some(ip.to_string());
                }
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_interface_dns_server() -> Option<String> {
    if let Ok(out) = std::process::Command::new("resolvectl").arg("dns").output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            if let Some(ip) = parse_resolvectl_dns_ipv4(&text) {
                return Some(ip);
            }
        }
    }
    if let Ok(resolv) = std::fs::read_to_string("/etc/resolv.conf") {
        return parse_resolv_conf_ipv4(&resolv);
    }
    None
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
fn find_interface_dns_server() -> Option<String> {
    None
}

/// Send a UDP DNS A query and return `(success, first_ipv4_if_any)`.
fn query_udp_dns_a(server: &str, domain: &str) -> (bool, Option<String>) {
    let addr: SocketAddr = match format!("{}:53", server).parse() {
        Ok(a) => a,
        Err(_) => return (false, None),
    };

    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return (false, None),
    };
    let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));

    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&[
        0xBE, 0xEF, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN

    if sock.send_to(&pkt, addr).is_err() {
        return (false, None);
    }

    let mut buf = [0u8; 512];
    let len = match sock.recv_from(&mut buf) {
        Ok((n, _)) if n >= 12 => n,
        _ => return (false, None),
    };

    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    let rcode = flags & 0x000F;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    if rcode != 0 || ancount == 0 {
        return (false, None);
    }

    let ip = parse_first_a_record(&buf[..len]);
    (true, ip)
}

fn parse_first_a_record(pkt: &[u8]) -> Option<String> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    let mut pos = 12usize;

    // Skip questions
    for _ in 0..qdcount {
        pos = skip_dns_name(pkt, pos)?;
        pos = pos.checked_add(4)?;
    }

    // Scan answers for A (type=1, rdlength=4)
    for _ in 0..ancount {
        pos = skip_dns_name(pkt, pos)?;
        if pos + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let rdlen = u16::from_be_bytes([pkt[pos + 8], pkt[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > pkt.len() {
            return None;
        }
        if rtype == 1 && rdlen == 4 {
            return Some(format!(
                "{}.{}.{}.{}",
                pkt[pos],
                pkt[pos + 1],
                pkt[pos + 2],
                pkt[pos + 3]
            ));
        }
        pos += rdlen;
    }
    None
}

fn skip_dns_name(pkt: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len = pkt[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return pos.checked_add(2);
        }
        pos = pos.checked_add(1 + len as usize)?;
    }
}

// ---------------------------------------------------------------------------
// Step 2: TLS / HTTPS check to Google API
// ---------------------------------------------------------------------------

fn build_ureq_agent(proxy_port: Option<u16>, timeout_secs: u64) -> ureq::Agent {
    let mut builder = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(timeout_secs))
        .timeout(Duration::from_secs(timeout_secs));
    if let Some(port) = proxy_port {
        if let Ok(proxy) = ureq::Proxy::new(format!("http://127.0.0.1:{}", port)) {
            builder = builder.proxy(proxy);
        }
    }
    builder.build()
}

pub fn check_tls_step(proxy_port: Option<u16>) -> TlsCheckResult {
    let agent = build_ureq_agent(proxy_port, 5);
    let start = Instant::now();

    match agent.get(TARGET_API_URL).call() {
        Ok(resp) => {
            let ms = start.elapsed().as_millis() as u64;
            let code = resp.status();
            let server = resp.header("Server").map(|s| s.to_string());
            TlsCheckResult {
                ok: true,
                status_code: Some(code),
                server_header: server,
                latency_ms: ms,
                via_proxy: proxy_port,
                error: None,
            }
        }
        Err(ureq::Error::Status(code, resp)) => {
            // HTTP 404/403 from Google ESF means TLS + HTTP routing works cleanly.
            let ms = start.elapsed().as_millis() as u64;
            let server = resp.header("Server").map(|s| s.to_string());
            TlsCheckResult {
                ok: true,
                status_code: Some(code),
                server_header: server,
                latency_ms: ms,
                via_proxy: proxy_port,
                error: None,
            }
        }
        Err(ureq::Error::Transport(t)) => {
            let ms = start.elapsed().as_millis() as u64;
            TlsCheckResult {
                ok: false,
                status_code: None,
                server_header: None,
                latency_ms: ms,
                via_proxy: proxy_port,
                error: Some(t.to_string()),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Step 3: Exit IP / country and IPv6 check
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct IpInfoResp {
    ip: Option<String>,
    country: Option<String>,
    city: Option<String>,
    org: Option<String>,
}

#[derive(serde::Deserialize)]
struct IpifyResp {
    ip: Option<String>,
}

pub fn check_exit_ip_step(proxy_port: Option<u16>, ipv6: &detector::Ipv6Status) -> ExitIpResult {
    let agent = build_ureq_agent(proxy_port, 3);
    let start = Instant::now();

    if let Ok(resp) = agent.get("https://ipinfo.io/json").call() {
        if let Ok(body) = resp.into_string() {
            if let Ok(parsed) = serde_json::from_str::<IpInfoResp>(&body) {
                return ExitIpResult {
                    ip: parsed.ip,
                    country: parsed.country,
                    city: parsed.city,
                    org: parsed.org,
                    ipv6_inconsistent: ipv6.inconsistent,
                    latency_ms: start.elapsed().as_millis() as u64,
                    error: None,
                };
            }
        }
    }

    // Soft fallback to api.ipify.org
    match agent.get("https://api.ipify.org?format=json").call() {
        Ok(resp) => {
            let ip = resp
                .into_string()
                .ok()
                .and_then(|s| serde_json::from_str::<IpifyResp>(&s).ok())
                .and_then(|r| r.ip);
            ExitIpResult {
                ip,
                country: None,
                city: None,
                org: None,
                ipv6_inconsistent: ipv6.inconsistent,
                latency_ms: start.elapsed().as_millis() as u64,
                error: None,
            }
        }
        Err(e) => ExitIpResult {
            ip: None,
            country: None,
            city: None,
            org: None,
            ipv6_inconsistent: ipv6.inconsistent,
            latency_ms: start.elapsed().as_millis() as u64,
            error: Some(e.to_string()),
        },
    }
}

// ---------------------------------------------------------------------------
// Step 4 & 5: Full E2E execution + Verdict
// ---------------------------------------------------------------------------

pub fn run_e2e_diagnostics() -> E2eReport {
    let net_status = detector::full_net_status();
    let active_route = detect_active_route_label(&net_status);

    // If TUN is inactive and a working local proxy port exists, route HTTPS probes through it
    // (mirroring how AG_LS_PROXY routes language_server traffic).
    let tun_active = !net_status.tun_adapters.is_empty() || net_status.fakeip.detected;
    let probe_proxy = if !tun_active {
        detector::first_working_proxy_port(&net_status.proxy_ports)
            .or_else(|| detector::first_open_proxy_port(&net_status.proxy_ports))
    } else {
        None
    };

    let dns_check = check_dns_step();
    let tls_check = check_tls_step(probe_proxy);
    let exit_ip = check_exit_ip_step(probe_proxy, &net_status.ipv6);

    let binaries = discovery::discover_binaries(None).unwrap_or_default();
    let found_conflicts = conflicts::scan_all_conflicts().unwrap_or_default();
    let patch_and_conflicts = PatchAndConflictCheck {
        binaries,
        conflicts: found_conflicts,
    };

    let (verdict, reason, recommendation) =
        compute_verdict(&dns_check, &tls_check, &exit_ip, &patch_and_conflicts);

    E2eReport {
        net_status,
        active_route,
        dns_check,
        tls_check,
        exit_ip,
        patch_and_conflicts,
        verdict,
        reason,
        recommendation,
    }
}

/// Pure verdict evaluation function.
pub fn compute_verdict(
    dns: &DnsCheckResult,
    tls: &TlsCheckResult,
    exit_ip: &ExitIpResult,
    pc: &PatchAndConflictCheck,
) -> (Verdict, String, String) {
    // 1. Critical network / DNS / TLS failures -> Error
    if !dns.system_ok && dns.nrpt_conflict_detected {
        let (os_name, policy_name) = if cfg!(target_os = "linux") {
            ("Linux", "systemd-resolved")
        } else {
            ("Windows", "NRPT")
        };
        return (
            Verdict::Error,
            format!(
                "Системный резолвер {} не разрешает API Google из-за конфликта {}",
                os_name, policy_name
            ),
            format!(
                "Запустите `antigravity-unlocker-pro fix` для очистки зависших правил {} и восстановления DNS.",
                policy_name
            ),
        );
    }

    if !tls.ok {
        return (
            Verdict::Error,
            format!(
                "Нет TLS/HTTPS соединения до {}: {}",
                TARGET_API_HOST,
                tls.error.as_deref().unwrap_or("неизвестная ошибка")
            ),
            "Проверьте, что включён VPN / TUN или локальный прокси, либо выполните `antigravity-unlocker-pro fix`.".into(),
        );
    }

    // 2. Binary patch status
    if pc.binaries.is_empty() {
        return (
            Verdict::Warning,
            "Бинарники Antigravity (language_server / agy.exe) не найдены".into(),
            "Установите Antigravity или укажите путь вручную: `scan --path <dir>`.".into(),
        );
    }

    let has_unpatched = pc.binaries.iter().any(|b| b.status == SigStatus::Original);
    if has_unpatched {
        return (
            Verdict::Warning,
            "Клиент Antigravity ещё не пропатчен (статус Original — возможна ошибка 403 для РФ-аккаунта)".into(),
            "Запустите `antigravity-unlocker-pro patch` или `antigravity-unlocker-pro fix`.".into(),
        );
    }

    let has_unknown = pc
        .binaries
        .iter()
        .any(|b| b.status == SigStatus::UnknownSignature);
    if has_unknown {
        return (
            Verdict::Warning,
            "У одного из бинарников неизвестная сигнатура (UnknownSignature)".into(),
            "Не применяйте принудительный патч; проверьте обновления Antigravity Unlocker Pro."
                .into(),
        );
    }

    // 3. Conflicts / RU exit IP / IPv6 warnings -> Warning
    if !pc.conflicts.is_empty() {
        return (
            Verdict::Warning,
            format!(
                "Обнаружены потенциальные конфликты в системе ({})",
                pc.conflicts.len()
            ),
            "Запустите `antigravity-unlocker-pro clean-conflicts --apply` или `fix`.".into(),
        );
    }

    if exit_ip.country.as_deref() == Some("RU") {
        return (
            Verdict::Warning,
            "Выходной IP определяется как Россия (RU) — сервер вернёт ошибку 400 (регион не поддерживается)".into(),
            "Переключите узел в вашем VPN / прокси на США или Европу и перезапустите Antigravity.".into(),
        );
    }

    if exit_ip.ipv6_inconsistent {
        return (
            Verdict::Warning,
            "DNS возвращает AAAA-записи, но рабочий IPv6-туннель отсутствует (возможны таймауты)"
                .into(),
            "Отключите IPv6 в настройках сетевого адаптера Windows или включите IPv6 в TUN.".into(),
        );
    }

    (
        Verdict::Healthy,
        "Все 5 проверок пройдены: DNS, TLS до Google ESF, выходной маршрут и патч клиента в порядке".into(),
        "Система готова к стабильной работе Google Antigravity.".into(),
    )
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_evaluate_dns_conflict_detects_nrpt_mismatch() {
        // Direct DNS resolves Google API, but Windows system resolver fails -> NRPT conflict!
        let res = evaluate_dns_conflict(
            "8.8.8.8",
            true,
            Some("198.51.100.10".into()),
            false,
            None,
            0,
            0,
        );
        assert!(res.direct_ok);
        assert!(!res.system_ok);
        assert!(res.nrpt_conflict_detected);
        assert!(res.detail.contains("конфликт"));
    }

    #[test]
    fn test_parse_linux_dns_outputs() {
        let resolvectl = "\
Global:
Link 2 (enp3s0): 192.168.1.1 8.8.8.8
Link 5 (Meta): 198.18.0.2
";
        assert_eq!(
            parse_resolvectl_dns_ipv4(resolvectl).as_deref(),
            Some("192.168.1.1")
        );

        let resolv_conf = "nameserver 127.0.0.53\nnameserver 198.18.0.2\nnameserver 1.1.1.1\n";
        assert_eq!(
            parse_resolv_conf_ipv4(resolv_conf).as_deref(),
            Some("1.1.1.1")
        );
    }

    #[test]
    fn test_evaluate_dns_healthy() {
        let res = evaluate_dns_conflict(
            "8.8.8.8",
            true,
            Some("198.51.100.10".into()),
            true,
            Some("198.18.0.5".into()),
            0,
            0,
        );
        assert!(!res.nrpt_conflict_detected);
        assert!(!res.hosts_conflict_detected);
    }

    #[test]
    fn test_compute_verdict_scenarios() {
        let ok_dns = evaluate_dns_conflict(
            "8.8.8.8",
            true,
            Some("1.1.1.1".into()),
            true,
            Some("1.1.1.1".into()),
            0,
            0,
        );
        let ok_tls = TlsCheckResult {
            ok: true,
            status_code: Some(404),
            server_header: Some("ESF".into()),
            latency_ms: 42,
            via_proxy: None,
            error: None,
        };
        let us_ip = ExitIpResult {
            ip: Some("8.8.8.8".into()),
            country: Some("US".into()),
            city: None,
            org: None,
            ipv6_inconsistent: false,
            latency_ms: 50,
            error: None,
        };
        let patched_pc = PatchAndConflictCheck {
            binaries: vec![BinaryInfo {
                path: PathBuf::from("language_server.exe"),
                size: 1024,
                sha256: "abc".repeat(21),
                status: SigStatus::Patched,
                has_bak: true,
                in_state_json: true,
            }],
            conflicts: vec![],
        };

        let (v, _, _) = compute_verdict(&ok_dns, &ok_tls, &us_ip, &patched_pc);
        assert_eq!(v, Verdict::Healthy);

        // NRPT conflict -> Error
        let bad_dns =
            evaluate_dns_conflict("8.8.8.8", true, Some("1.1.1.1".into()), false, None, 1, 0);
        let (v2, _, _) = compute_verdict(&bad_dns, &ok_tls, &us_ip, &patched_pc);
        assert_eq!(v2, Verdict::Error);

        // RU exit IP -> Warning
        let mut ru_ip = us_ip.clone();
        ru_ip.country = Some("RU".into());
        let (v3, _, _) = compute_verdict(&ok_dns, &ok_tls, &ru_ip, &patched_pc);
        assert_eq!(v3, Verdict::Warning);
    }
}
