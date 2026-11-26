use std::io::Read;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::net::nrpt;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Configuration for the DNS forwarder.
#[derive(Debug, Clone)]
pub struct DnsForwarderConfig {
    /// DoH server URL (e.g. `https://dns.google/dns-query`).
    pub doh_url: Option<String>,
    /// Direct upstream DNS IP (plain UDP, e.g. `8.8.8.8`).
    pub upstream_dns: Option<String>,
    /// Local listen port (default 53).
    pub listen_port: u16,
}

/// Dead-Man's Switch state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmsState {
    /// Forwarder not yet started.
    Idle,
    /// Socket bound, waiting for verification.
    Running,
    /// Test resolution succeeded — safe to create NRPT.
    Verified,
    /// NRPT rules active.
    Active,
    /// Error or shutdown — NRPT rules removed.
    Stopped,
}

impl std::fmt::Display for DmsState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Idle => write!(f, "Idle"),
            Self::Running => write!(f, "Running"),
            Self::Verified => write!(f, "Verified"),
            Self::Active => write!(f, "Active"),
            Self::Stopped => write!(f, "Stopped"),
        }
    }
}

/// Handle to a running DNS forwarder.
pub struct DnsForwarderHandle {
    stop: Arc<AtomicBool>,
    _thread: thread::JoinHandle<()>,
    pub state: Arc<std::sync::Mutex<DmsState>>,
    pub listen_port: u16,
}

impl DnsForwarderHandle {
    /// Stop the forwarder and clean up NRPT rules (Dead-Man's Switch).
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        // Send a dummy packet to unblock recv_from.
        let _ = UdpSocket::bind("127.0.0.1:0").and_then(|s| {
            s.send_to(
                b"\x00",
                SocketAddr::from(([127, 0, 0, 1], self.listen_port)),
            )
        });
        *self.state.lock().unwrap() = DmsState::Stopped;
        if should_disable_nrpt(*self.state.lock().unwrap()) {
            let _ = nrpt::delete_our_rules();
            let _ = nrpt::flush_dns();
        }
    }
}

impl Drop for DnsForwarderHandle {
    fn drop(&mut self) {
        // Dead-Man's Switch: guarantee NRPT cleanup on drop.
        self.stop();
    }
}

// ---------------------------------------------------------------------------
// DNS forwarder core
// ---------------------------------------------------------------------------

/// Start the DNS forwarder with Dead-Man's Switch.
///
/// 1. Bind UDP on 127.0.0.1:listen_port
/// 2. Verify resolution of a test domain
/// 3. Only then create NRPT rules
/// 4. Guarantee NRPT cleanup on stop/drop/error
pub fn start_forwarder(config: &DnsForwarderConfig) -> Result<DnsForwarderHandle> {
    let state = Arc::new(std::sync::Mutex::new(DmsState::Idle));

    let listen_addr = SocketAddr::from(([127, 0, 0, 1], config.listen_port));
    let socket = UdpSocket::bind(listen_addr)
        .with_context(|| format!("Cannot bind DNS forwarder on {}", listen_addr))?;
    let actual_port = socket.local_addr()?.port();

    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .context("set_read_timeout")?;

    let stop = Arc::new(AtomicBool::new(false));
    *state.lock().unwrap() = DmsState::Running;

    // --- Dead-Man's Switch: verify before enabling NRPT ---
    let verified = verify_upstream_resolution(config, nrpt::ANTIGRAVITY_DOMAINS[0]);

    if !verified {
        *state.lock().unwrap() = DmsState::Stopped;
        let _ = nrpt::delete_our_rules();
        bail!(
            "Dead-Man's Switch: upstream DNS could not resolve {}. \
             NRPT rules will NOT be created.",
            nrpt::ANTIGRAVITY_DOMAINS[0]
        );
    }

    *state.lock().unwrap() = DmsState::Verified;

    if should_enable_nrpt(*state.lock().unwrap()) {
        nrpt::create_our_rule("127.0.0.1").context("Failed to create NRPT rules")?;
        nrpt::flush_dns()?;
        *state.lock().unwrap() = DmsState::Active;
    }

    // Start the forwarding loop.
    let stop_clone = stop.clone();
    let state_clone = state.clone();
    let doh_url = config.doh_url.clone();
    let upstream = config.upstream_dns.clone();

    let thread = thread::spawn(move || {
        let mut buf = [0u8; 512];
        let mut consecutive_errors: u32 = 0;

        while !stop_clone.load(Ordering::SeqCst) {
            let (len, src) = match socket.recv_from(&mut buf) {
                Ok(r) => r,
                Err(_) => continue, // timeout or error
            };

            if stop_clone.load(Ordering::SeqCst) {
                break;
            }

            let query = &buf[..len];

            // Only forward the 4 target Antigravity domains.
            let allowed = extract_domain_from_query(query)
                .map(|d| is_target_domain(&d))
                .unwrap_or(false);
            if !allowed {
                if let Some(refused) = build_dns_error_response(query, 5 /* REFUSED */) {
                    let _ = socket.send_to(&refused, src);
                }
                continue;
            }

            // Forward the query and get a response.
            let response = if let Some(ref url) = doh_url {
                forward_doh(query, url)
            } else if let Some(ref dns) = upstream {
                forward_udp(query, dns)
            } else {
                forward_doh(query, "https://dns.google/dns-query")
            };

            match response {
                Ok(resp) => {
                    consecutive_errors = 0;
                    let _ = socket.send_to(&resp, src);
                }
                Err(_) => {
                    consecutive_errors += 1;
                    if let Some(servfail) = build_dns_error_response(query, 2 /* SERVFAIL */) {
                        let _ = socket.send_to(&servfail, src);
                    }
                    // Dead-Man's Switch: if upstream consistently fails, drop NRPT rules.
                    if consecutive_errors >= 5 {
                        let _ = nrpt::delete_our_rules();
                        let _ = nrpt::flush_dns();
                        *state_clone.lock().unwrap() = DmsState::Stopped;
                        break;
                    }
                }
            }
        }

        // Cleanup on thread exit.
        let _ = nrpt::delete_our_rules();
        let _ = nrpt::flush_dns();
        *state_clone.lock().unwrap() = DmsState::Stopped;
    });

    Ok(DnsForwarderHandle {
        stop,
        _thread: thread,
        state,
        listen_port: actual_port,
    })
}

/// Verify upstream DNS (DoH or UDP IPv4) can resolve `domain` before creating NRPT rules.
pub fn verify_upstream_resolution(config: &DnsForwarderConfig, domain: &str) -> bool {
    let query = build_dns_query(domain);
    let resp = if let Some(ref url) = config.doh_url {
        forward_doh(&query, url)
    } else if let Some(ref dns) = config.upstream_dns {
        forward_udp(&query, dns)
    } else {
        forward_doh(&query, "https://dns.google/dns-query")
    };

    match resp {
        Ok(pkt) => is_valid_dns_answer(&pkt),
        Err(_) => false,
    }
}

/// Check that a raw DNS response has a valid header, NOERROR (RCODE=0), and >=1 answer.
pub fn is_valid_dns_answer(pkt: &[u8]) -> bool {
    if pkt.len() < 12 {
        return false;
    }
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    let is_response = (flags & 0x8000) != 0;
    let rcode = flags & 0x000F;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]);
    is_response && rcode == 0 && ancount > 0
}

/// Build a minimal DNS error response (e.g. REFUSED=5 or SERVFAIL=2) echoing the query ID.
pub fn build_dns_error_response(query: &[u8], rcode: u8) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let mut resp = query.to_vec();
    // Set QR=1 (response), preserve RD if set, clear RA/Z, set RCODE.
    resp[2] = (query[2] & 0x01) | 0x80;
    resp[3] = 0x80 | (rcode & 0x0F);
    // Zero ANCOUNT, NSCOUNT, ARCOUNT
    resp[6..12].fill(0);
    Some(resp)
}

// ---------------------------------------------------------------------------
// DNS forwarding
// ---------------------------------------------------------------------------

/// Forward a raw DNS query via DoH (HTTPS POST with application/dns-message).
fn forward_doh(query: &[u8], doh_url: &str) -> Result<Vec<u8>> {
    let resp = ureq::post(doh_url)
        .set("Content-Type", "application/dns-message")
        .set("Accept", "application/dns-message")
        .send_bytes(query)
        .context("DoH request failed")?;

    let mut body = Vec::new();
    resp.into_reader()
        .take(4096)
        .read_to_end(&mut body)
        .context("Failed to read DoH response")?;

    Ok(body)
}

/// Forward a raw DNS query via plain UDP to an upstream server.
fn forward_udp(query: &[u8], upstream: &str) -> Result<Vec<u8>> {
    let sock = UdpSocket::bind("0.0.0.0:0").context("Cannot bind UDP socket")?;
    sock.set_read_timeout(Some(Duration::from_secs(5)))?;

    let target: SocketAddr = format!("{}:53", upstream)
        .parse()
        .with_context(|| format!("Invalid DNS server address: {}", upstream))?;

    sock.send_to(query, target)?;

    let mut buf = [0u8; 512];
    let (len, _) = sock.recv_from(&mut buf)?;
    Ok(buf[..len].to_vec())
}

// ---------------------------------------------------------------------------
// DNS resolution test (for Dead-Man's Switch verification)
// ---------------------------------------------------------------------------

/// Build a minimal DNS A query for `domain`.
fn build_dns_query(domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);

    // Header: ID=0xABCD, flags=0x0100 (standard query, recursion desired),
    // QDCOUNT=1, ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    pkt.extend_from_slice(&[0xAB, 0xCD, 0x01, 0x00]);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    // Question: encode domain name as labels
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label

    // QTYPE=A (1), QCLASS=IN (1)
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

    pkt
}

/// Extract the queried domain name from a raw DNS packet.
pub fn extract_domain_from_query(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let mut pos = 12; // skip header
    let mut parts = Vec::new();

    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos] as usize;
        if len == 0 {
            break;
        }
        pos += 1;
        if pos + len > packet.len() {
            return None;
        }
        parts.push(String::from_utf8_lossy(&packet[pos..pos + len]).to_string());
        pos += len;
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("."))
    }
}

/// Check if the domain is one of our target Antigravity domains.
pub fn is_target_domain(domain: &str) -> bool {
    let lower = domain.to_ascii_lowercase();
    nrpt::ANTIGRAVITY_DOMAINS
        .iter()
        .any(|&d| lower == d || lower.ends_with(&format!(".{}", d)))
}

// ---------------------------------------------------------------------------
// Dead-Man's Switch logic (testable)
// ---------------------------------------------------------------------------

/// Determine if NRPT rules should be enabled given the current DMS state.
pub fn should_enable_nrpt(state: DmsState) -> bool {
    state == DmsState::Verified
}

/// Determine if NRPT rules should be removed given the current DMS state.
pub fn should_disable_nrpt(state: DmsState) -> bool {
    matches!(state, DmsState::Stopped | DmsState::Idle)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_domain() {
        let query = build_dns_query("daily-cloudcode-pa.googleapis.com");
        let domain = extract_domain_from_query(&query);
        assert_eq!(domain.as_deref(), Some("daily-cloudcode-pa.googleapis.com"));
    }

    #[test]
    fn test_extract_domain_short_name() {
        let query = build_dns_query("example.com");
        let domain = extract_domain_from_query(&query);
        assert_eq!(domain.as_deref(), Some("example.com"));
    }

    #[test]
    fn test_extract_domain_invalid() {
        assert_eq!(extract_domain_from_query(&[]), None);
        assert_eq!(extract_domain_from_query(&[0; 11]), None);
    }

    #[test]
    fn test_is_target_domain() {
        assert!(is_target_domain("daily-cloudcode-pa.googleapis.com"));
        assert!(is_target_domain("AICODE.GOOGLEAPIS.COM"));
        assert!(is_target_domain("generativelanguage.googleapis.com"));
        assert!(!is_target_domain("www.google.com"));
        assert!(!is_target_domain("googleapis.com")); // only subdomains
    }

    #[test]
    fn test_dms_state_transitions() {
        // Idle → cannot enable NRPT
        assert!(!should_enable_nrpt(DmsState::Idle));

        // Running → not yet verified
        assert!(!should_enable_nrpt(DmsState::Running));

        // Verified → enable NRPT
        assert!(should_enable_nrpt(DmsState::Verified));

        // Active → already enabled (but shouldn't re-enable)
        assert!(!should_enable_nrpt(DmsState::Active));

        // Stopped → disable NRPT
        assert!(should_disable_nrpt(DmsState::Stopped));
        assert!(!should_disable_nrpt(DmsState::Active));
    }

    #[test]
    fn test_build_dns_query_format() {
        let query = build_dns_query("test.example.com");
        // Header: 12 bytes
        assert!(query.len() > 12);
        // First label: "test" (4 bytes + length byte)
        assert_eq!(query[12], 4);
        assert_eq!(&query[13..17], b"test");
        // Second label: "example" (7 bytes + length byte)
        assert_eq!(query[17], 7);
        assert_eq!(&query[18..25], b"example");
        // Third label: "com" (3 bytes + length byte)
        assert_eq!(query[25], 3);
        assert_eq!(&query[26..29], b"com");
        // Root label
        assert_eq!(query[29], 0);
    }

    #[test]
    fn test_build_dns_error_response_and_answer_validation() {
        let query = build_dns_query("example.com");
        let refused = build_dns_error_response(&query, 5).unwrap();
        assert_eq!(&refused[0..2], &query[0..2]); // matching ID
        assert_eq!(refused[3] & 0x0F, 5); // REFUSED
        assert!(!is_valid_dns_answer(&refused));

        // Fake valid response with QR=1, RCODE=0, ANCOUNT=1
        let mut valid = query.clone();
        valid[2] = 0x81;
        valid[3] = 0x80;
        valid[6] = 0x00;
        valid[7] = 0x01;
        assert!(is_valid_dns_answer(&valid));
    }

    #[test]
    fn test_dms_fails_on_invalid_upstream() {
        let cfg = DnsForwarderConfig {
            doh_url: None,
            upstream_dns: Some("invalid-address".into()),
            listen_port: 0,
        };
        assert!(!verify_upstream_resolution(
            &cfg,
            nrpt::ANTIGRAVITY_DOMAINS[0]
        ));
    }
}
