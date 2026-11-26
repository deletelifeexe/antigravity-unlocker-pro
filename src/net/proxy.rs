use std::io::{BufRead, BufReader, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Configuration for the local HTTP CONNECT relay.
#[derive(Debug, Clone)]
pub struct ProxyConfig {
    /// Local listen port on 127.0.0.1.
    pub local_port: u16,
    /// Upstream proxy address (host:port).
    pub upstream_addr: String,
    /// Optional proxy authentication (user:pass).
    pub upstream_auth: Option<String>,
}

/// Handle to a running proxy relay (can be stopped).
pub struct ProxyHandle {
    stop: Arc<AtomicBool>,
    listen_port: u16,
    _thread: thread::JoinHandle<()>,
}

impl ProxyHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        // Connect to the listener to unblock accept().
        let _ = TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], self.listen_port)),
            Duration::from_millis(100),
        );
    }
}

impl Drop for ProxyHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Hosts that must bypass the proxy to avoid loops.
pub const PROXY_BYPASS_HOSTS: &[&str] = &["localhost", "127.0.0.1", "::1"];

// ---------------------------------------------------------------------------
// Proxy URL parsing
// ---------------------------------------------------------------------------

/// Parse a proxy URL like `http://user:pass@host:port` into its parts.
pub fn parse_proxy_url(url: &str) -> Result<ProxyConfig> {
    // Strip scheme
    let without_scheme = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .or_else(|| url.strip_prefix("socks5://"))
        .unwrap_or(url);

    let (auth, host_port) = if let Some(at_pos) = without_scheme.rfind('@') {
        let auth = &without_scheme[..at_pos];
        let hp = &without_scheme[at_pos + 1..];
        (Some(auth.to_string()), hp.to_string())
    } else {
        (None, without_scheme.to_string())
    };

    Ok(ProxyConfig {
        local_port: 0, // will be assigned
        upstream_addr: host_port,
        upstream_auth: auth,
    })
}

// ---------------------------------------------------------------------------
// Relay implementation
// ---------------------------------------------------------------------------

/// Start the proxy relay on `127.0.0.1:local_port`.
/// Returns a handle that can be used to stop the relay.
pub fn start_relay(config: &ProxyConfig) -> Result<(ProxyHandle, u16)> {
    let bind_addr = SocketAddr::from(([127, 0, 0, 1], config.local_port));
    let listener = TcpListener::bind(bind_addr)
        .with_context(|| format!("Cannot bind proxy on {}", bind_addr))?;
    let actual_port = listener.local_addr()?.port();

    listener.set_nonblocking(false).context("set_nonblocking")?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_clone = stop.clone();
    let upstream_addr = config.upstream_addr.clone();
    let upstream_auth = config.upstream_auth.clone();

    let handle = thread::spawn(move || {
        for stream in listener.incoming() {
            if stop_clone.load(Ordering::SeqCst) {
                break;
            }
            let stream = match stream {
                Ok(s) => s,
                Err(_) => continue,
            };
            let ua = upstream_addr.clone();
            let auth = upstream_auth.clone();
            thread::spawn(move || {
                let _ = handle_client(stream, &ua, auth.as_deref());
            });
        }
    });

    Ok((
        ProxyHandle {
            stop,
            listen_port: actual_port,
            _thread: handle,
        },
        actual_port,
    ))
}

/// Handle a single client connection.
fn handle_client(client: TcpStream, upstream_addr: &str, auth: Option<&str>) -> Result<()> {
    let _ = client.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(60)));

    let mut reader = BufReader::new(client.try_clone()?);
    let mut first_line = String::new();
    reader.read_line(&mut first_line)?;

    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 3 || parts[0] != "CONNECT" {
        // Not a CONNECT request — send error and close.
        let mut client = reader.into_inner();
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
        return Ok(());
    }

    let target = parts[1]; // host:port

    // Consume remaining headers.
    loop {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        if header.trim().is_empty() {
            break;
        }
    }

    let mut client = reader.into_inner();

    // Check bypass list.
    let host = target.split(':').next().unwrap_or(target);
    if should_bypass(host) {
        // Connect directly (bypass upstream proxy).
        let upstream = TcpStream::connect_timeout(
            &target.parse::<SocketAddr>().unwrap_or_else(|_| {
                // Try as hostname:port
                use std::net::ToSocketAddrs;
                target
                    .to_socket_addrs()
                    .ok()
                    .and_then(|mut a| a.next())
                    .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 80)))
            }),
            Duration::from_secs(10),
        )
        .with_context(|| format!("Cannot connect directly to {}", target))?;

        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        relay_bidirectional(client, upstream);
        return Ok(());
    }

    // Connect through upstream proxy.
    let upstream_sock = upstream_addr.parse::<SocketAddr>().unwrap_or_else(|_| {
        use std::net::ToSocketAddrs;
        upstream_addr
            .to_socket_addrs()
            .ok()
            .and_then(|mut a| a.next())
            .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 1080)))
    });
    let upstream = TcpStream::connect_timeout(&upstream_sock, Duration::from_secs(10))
        .with_context(|| format!("Cannot connect to upstream proxy {}", upstream_addr))?;

    let _ = upstream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(60)));

    let mut upstream_writer = upstream.try_clone()?;

    // Send CONNECT to upstream, optionally with auth.
    let mut connect_req = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n", target, target);
    if let Some(creds) = auth {
        let encoded = base64_encode(creds.as_bytes());
        connect_req.push_str(&format!("Proxy-Authorization: Basic {}\r\n", encoded));
    }
    connect_req.push_str("\r\n");

    upstream_writer.write_all(connect_req.as_bytes())?;

    // Read upstream's response.
    let mut upstream_reader = BufReader::new(upstream);
    let mut status_line = String::new();
    upstream_reader.read_line(&mut status_line)?;

    // Consume upstream response headers.
    loop {
        let mut h = String::new();
        upstream_reader.read_line(&mut h)?;
        if h.trim().is_empty() {
            break;
        }
    }

    if !status_line.contains("200") {
        client.write_all(
            format!("HTTP/1.1 502 Bad Gateway\r\n\r\nUpstream: {}", status_line).as_bytes(),
        )?;
        return Ok(());
    }

    // Tell client the tunnel is established.
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;

    // Relay data bidirectionally.
    let upstream_stream = upstream_reader.into_inner();
    relay_bidirectional(client, upstream_stream);

    Ok(())
}

fn should_bypass(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    PROXY_BYPASS_HOSTS.iter().any(|&b| lower == b)
}

fn relay_bidirectional(mut a: TcpStream, mut b: TcpStream) {
    let mut a2 = match a.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };
    let mut b2 = match b.try_clone() {
        Ok(c) => c,
        Err(_) => return,
    };

    let t1 = thread::spawn(move || {
        let _ = std::io::copy(&mut a, &mut b);
        let _ = b.shutdown(Shutdown::Write);
    });

    let t2 = thread::spawn(move || {
        let _ = std::io::copy(&mut b2, &mut a2);
        let _ = a2.shutdown(Shutdown::Write);
    });

    let _ = t1.join();
    let _ = t2.join();
}

/// Minimal base64 encoder (avoids adding a crate).
fn base64_encode(input: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(CHARS[((triple >> 18) & 0x3F) as usize] as char);
        out.push(CHARS[((triple >> 12) & 0x3F) as usize] as char);

        if chunk.len() > 1 {
            out.push(CHARS[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(CHARS[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_proxy_url_with_auth() {
        let cfg = parse_proxy_url("http://user:pass@proxy.example.com:8080").unwrap();
        assert_eq!(cfg.upstream_addr, "proxy.example.com:8080");
        assert_eq!(cfg.upstream_auth.as_deref(), Some("user:pass"));
    }

    #[test]
    fn test_parse_proxy_url_no_auth() {
        let cfg = parse_proxy_url("http://10.0.0.1:3128").unwrap();
        assert_eq!(cfg.upstream_addr, "10.0.0.1:3128");
        assert!(cfg.upstream_auth.is_none());
    }

    #[test]
    fn test_should_bypass() {
        assert!(should_bypass("localhost"));
        assert!(should_bypass("127.0.0.1"));
        assert!(should_bypass("::1"));
        assert!(!should_bypass("google.com"));
        assert!(!should_bypass("192.168.1.1"));
    }

    #[test]
    fn test_base64_encode() {
        assert_eq!(base64_encode(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(base64_encode(b"a"), "YQ==");
        assert_eq!(base64_encode(b"ab"), "YWI=");
    }
}
