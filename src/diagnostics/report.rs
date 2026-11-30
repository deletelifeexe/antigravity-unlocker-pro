use std::net::{Ipv4Addr, Ipv6Addr};

use crate::diagnostics::e2e::E2eReport;
use crate::diagnostics::log_watcher::LogObservation;

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/// Build a safe, shareable diagnostic report with PII, external IPs, and
/// tokens redacted. Never includes raw log contents.
pub fn generate_safe_report(report: &E2eReport, logs: &LogObservation) -> String {
    let mut out = String::new();

    out.push_str("=== Antigravity Unlocker Pro — Safe Diagnostic Report ===\n");
    out.push_str(&format!("Version      : {}\n", env!("CARGO_PKG_VERSION")));
    out.push_str(&format!("Verdict      : {}\n", report.verdict));
    out.push_str(&format!("Reason       : {}\n", report.reason));
    out.push_str(&format!("Action       : {}\n", report.recommendation));
    out.push_str(&format!("Active Route : {}\n", report.active_route));
    out.push('\n');

    out.push_str("[1] DNS Check (NRPT / FakeIP):\n");
    out.push_str(&format!(
        "  Direct DNS ({}) : {} ({})\n",
        mask_external_ip(&report.dns_check.direct_dns_server),
        if report.dns_check.direct_ok {
            "OK"
        } else {
            "FAIL"
        },
        report
            .dns_check
            .direct_ip
            .as_deref()
            .map(mask_external_ip)
            .unwrap_or_else(|| "none".into())
    ));
    out.push_str(&format!(
        "  System Resolver : {} ({})\n",
        if report.dns_check.system_ok {
            "OK"
        } else {
            "FAIL"
        },
        report
            .dns_check
            .system_ip
            .as_deref()
            .map(mask_external_ip)
            .unwrap_or_else(|| "none".into())
    ));
    out.push_str(&format!(
        "  NRPT conflict   : {}\n",
        report.dns_check.nrpt_conflict_detected
    ));
    out.push_str(&format!(
        "  Hosts conflict  : {}\n",
        report.dns_check.hosts_conflict_detected
    ));
    out.push_str(&format!(
        "  Latency         : {} ms\n\n",
        report.dns_check.latency_ms
    ));

    out.push_str("[2] TLS / HTTPS Check (Google API):\n");
    out.push_str(&format!(
        "  Result          : {}\n",
        if report.tls_check.ok { "OK" } else { "FAIL" }
    ));
    if let Some(code) = report.tls_check.status_code {
        out.push_str(&format!("  HTTP Status     : {}\n", code));
    }
    if let Some(ref srv) = report.tls_check.server_header {
        out.push_str(&format!("  Server Header   : {}\n", srv));
    }
    if let Some(port) = report.tls_check.via_proxy {
        out.push_str(&format!("  Via Proxy       : 127.0.0.1:{}\n", port));
    }
    if let Some(ref err) = report.tls_check.error {
        out.push_str(&format!("  Error           : {}\n", err));
    }
    out.push_str(&format!(
        "  Latency         : {} ms\n\n",
        report.tls_check.latency_ms
    ));

    out.push_str("[3] Exit Route & IPv6:\n");
    out.push_str(&format!(
        "  Exit IP         : {}\n",
        if report.exit_ip.ip.is_some() {
            "<REDACTED_IP>"
        } else {
            "unavailable"
        }
    ));
    out.push_str(&format!(
        "  Country         : {}\n",
        report.exit_ip.country.as_deref().unwrap_or("unknown")
    ));
    out.push_str(&format!(
        "  IPv6 mismatch   : {}\n",
        report.exit_ip.ipv6_inconsistent
    ));
    out.push_str(&format!(
        "  Latency         : {} ms\n\n",
        report.exit_ip.latency_ms
    ));

    out.push_str("[4] Patch & Conflicts:\n");
    out.push_str(&format!(
        "  Binaries found  : {}\n",
        report.patch_and_conflicts.binaries.len()
    ));
    for b in &report.patch_and_conflicts.binaries {
        out.push_str(&format!(
            "    - {} | {} | .bak={} | sha256={}...\n",
            b.path.display(),
            b.status,
            b.has_bak,
            &b.sha256[..12.min(b.sha256.len())]
        ));
    }
    out.push_str(&format!(
        "  Conflicts       : {}\n",
        report.patch_and_conflicts.conflicts.len()
    ));
    for c in &report.patch_and_conflicts.conflicts {
        out.push_str(&format!("    - [{}] {}\n", c.category, c.description));
    }
    out.push('\n');

    out.push_str("[5] Passive Log Status (no raw logs exported):\n");
    out.push_str(&format!("  Status          : {}\n", logs.status));
    if let Some(ref p) = logs.log_file {
        out.push_str(&format!("  Latest log      : {}\n", p.display()));
    }

    let username = current_username();
    sanitize_text(&out, username.as_deref())
}

// ---------------------------------------------------------------------------
// Sanitization helpers
// ---------------------------------------------------------------------------

fn current_username() -> Option<String> {
    std::env::var("USERNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("USER").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| {
            std::env::var("LOGNAME")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            std::env::var("USERPROFILE").ok().and_then(|p| {
                std::path::Path::new(&p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_string())
            })
        })
        .or_else(|| {
            std::env::var("HOME").ok().and_then(|p| {
                std::path::Path::new(&p)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(|s| s.to_string())
            })
        })
}

/// Mask username paths, external IPv4/IPv6 addresses, and token-like secrets.
pub fn sanitize_text(input: &str, username: Option<&str>) -> String {
    let mut s = mask_user_paths(input, username);
    s = mask_tokens(&s);
    s = mask_ip_addresses(&s);
    s
}

fn mask_user_paths(input: &str, username: Option<&str>) -> String {
    let mut out = input.to_string();

    // Generic C:\Users\<name>, C:/Users/<name>, and Linux /home/<name> replacement
    out = replace_users_segment(&out, "\\Users\\");
    out = replace_users_segment(&out, "/Users/");
    out = replace_users_segment(&out, "\\users\\");
    out = replace_users_segment(&out, "/users/");
    out = replace_users_segment(&out, "/home/");
    out = replace_users_segment(&out, "\\home\\");

    if let Some(user) = username {
        if !user.is_empty() {
            // Case-insensitive exact replacement of username if still present
            let lower_user = user.to_ascii_lowercase();
            let mut result = String::with_capacity(out.len());
            let mut idx = 0;
            let lower_out = out.to_ascii_lowercase();
            while let Some(pos) = lower_out[idx..].find(&lower_user) {
                let abs = idx + pos;
                result.push_str(&out[idx..abs]);
                result.push_str("<USER>");
                idx = abs + user.len();
            }
            result.push_str(&out[idx..]);
            out = result;
        }
    }

    out
}

fn replace_users_segment(input: &str, marker: &str) -> String {
    let mut result = String::with_capacity(input.len());
    let mut pos = 0;
    while let Some(found) = input[pos..].find(marker) {
        let abs = pos + found;
        result.push_str(&input[pos..abs + marker.len()]);
        let after = abs + marker.len();
        let sep_len = input[after..]
            .find(|c: char| c == '\\' || c == '/' || c.is_whitespace() || c == '"' || c == '\'')
            .unwrap_or(input.len() - after);
        if sep_len > 0 {
            result.push_str("<USER>");
        }
        pos = after + sep_len;
    }
    result.push_str(&input[pos..]);
    result
}

fn mask_tokens(input: &str) -> String {
    let mut out_lines = Vec::new();
    for line in input.lines() {
        let mut tokens: Vec<String> = Vec::new();
        let mut redact_next = false;

        for word in line.split(' ') {
            if redact_next {
                tokens.push("<REDACTED_TOKEN>".to_string());
                redact_next = false;
                continue;
            }

            let lower = word.to_ascii_lowercase();
            if lower == "bearer" || lower == "authorization:" {
                tokens.push(word.to_string());
                redact_next = true;
                continue;
            }

            tokens.push(redact_secret_word(word));
        }

        out_lines.push(tokens.join(" "));
    }

    let mut joined = out_lines.join("\n");
    if input.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn redact_secret_word(word: &str) -> String {
    let trimmed = word.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));

    if trimmed.starts_with("agk1")
        || trimmed.starts_with("ya29.")
        || trimmed.starts_with("AIza")
        || trimmed.starts_with("ghp_")
        || (trimmed.starts_with("sk-") && trimmed.len() >= 12)
    {
        return word.replace(trimmed, "<REDACTED_TOKEN>");
    }

    for prefix in [
        "token=",
        "access_token=",
        "api_key=",
        "apikey=",
        "key=",
        "auth=",
    ] {
        let lower = trimmed.to_ascii_lowercase();
        if let Some(pos) = lower.find(prefix) {
            let head = &trimmed[..pos + prefix.len()];
            return word.replace(trimmed, &format!("{}<REDACTED_TOKEN>", head));
        }
    }

    word.to_string()
}

fn mask_ip_addresses(input: &str) -> String {
    let mut out_lines = Vec::new();
    for line in input.lines() {
        let words: Vec<String> = line.split(' ').map(redact_ip_in_token).collect();
        out_lines.push(words.join(" "));
    }
    let mut joined = out_lines.join("\n");
    if input.ends_with('\n') {
        joined.push('\n');
    }
    joined
}

fn mask_external_ip(ip_str: &str) -> String {
    let clean = ip_str.trim();
    if let Ok(ip) = clean.parse::<Ipv4Addr>() {
        if is_safe_internal_ipv4(ip) {
            return clean.to_string();
        }
        return "<REDACTED_IP>".to_string();
    }
    if let Ok(ip6) = clean.parse::<Ipv6Addr>() {
        if ip6.is_loopback() || ip6.is_unspecified() {
            return clean.to_string();
        }
        return "<REDACTED_IP>".to_string();
    }
    clean.to_string()
}

fn redact_ip_in_token(token: &str) -> String {
    // Strip surrounding punctuation and optional :port or [...]
    let stripped =
        token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']'));
    // Check direct IPv4 or IPv4:port
    let candidate = if let Some((host, _port)) = stripped.rsplit_once(':') {
        if host.parse::<Ipv4Addr>().is_ok() {
            host
        } else {
            stripped
        }
    } else {
        stripped
    };

    if let Ok(ip) = candidate.parse::<Ipv4Addr>() {
        if !is_safe_internal_ipv4(ip) {
            return token.replace(candidate, "<REDACTED_IP>");
        }
        return token.to_string();
    }

    if let Ok(ip6) = stripped.parse::<Ipv6Addr>() {
        if !ip6.is_loopback() && !ip6.is_unspecified() {
            return token.replace(stripped, "<REDACTED_IP>");
        }
    }

    token.to_string()
}

fn is_safe_internal_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()                    // 127.0.0.0/8
        || (o[0] == 198 && o[1] == 18)  // Clash FakeIP 198.18.0.0/16
        || o[0] == 10                   // 10.0.0.0/8
        || (o[0] == 192 && o[1] == 168) // 192.168.0.0/16
        || (o[0] == 172 && (16..=31).contains(&o[1]))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_masks_username_paths() {
        let raw = r"Path: C:\Users\TestUser\AppData\Local\Programs\Antigravity\language_server.exe and C:/Users/TestUser/logs";
        let clean = sanitize_text(raw, Some("TestUser"));
        assert!(!clean.contains("TestUser"));
        assert!(clean.contains(r"C:\Users\<USER>\AppData"));
        assert!(clean.contains("C:/Users/<USER>/logs"));
    }

    #[test]
    fn test_sanitize_masks_linux_home_paths() {
        let raw = "Linux: /home/fedorauser/.local/share/antigravity/language_server_linux_x64";
        let clean = sanitize_text(raw, Some("fedorauser"));
        assert!(!clean.contains("fedorauser"));
        assert!(clean.contains("/home/<USER>/.local/share/antigravity"));
    }

    #[test]
    fn test_sanitize_masks_external_ipv4_and_ipv6_keeps_loopback() {
        let raw = "Exit: 203.0.113.42, v6: 2001:db8:85a3::8a2e:370:7334, local: 127.0.0.1, fakeip: 198.18.0.5, loopback6: ::1";
        let clean = sanitize_text(raw, None);
        assert!(!clean.contains("203.0.113.42"));
        assert!(!clean.contains("2001:db8:85a3::8a2e:370:7334"));
        assert!(clean.contains("<REDACTED_IP>"));
        assert!(clean.contains("127.0.0.1"));
        assert!(clean.contains("198.18.0.5"));
        assert!(clean.contains("::1"));
    }

    #[test]
    fn test_sanitize_masks_tokens_and_keys() {
        let raw = "Authorization: Bearer ya29.a0AfH6SMBxSecret123 key=AIzaSyDummyKey999 token=agk1_secret_abc sk-proj1234567890";
        let clean = sanitize_text(raw, None);
        assert!(!clean.contains("ya29.a0AfH6SMBxSecret123"));
        assert!(!clean.contains("AIzaSyDummyKey999"));
        assert!(!clean.contains("agk1_secret_abc"));
        assert!(!clean.contains("sk-proj1234567890"));
        assert!(clean.contains("<REDACTED_TOKEN>"));
    }
}
