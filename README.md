**[Читать на русском (README.ru.md)](README.ru.md)**

# Antigravity Unlocker Pro

[![Latest Release](https://img.shields.io/github/v/release/deletelifeexe/antigravity-unlocker-pro?style=flat-square)](https://github.com/deletelifeexe/antigravity-unlocker-pro/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/deletelifeexe/antigravity-unlocker-pro/ci.yml?branch=main&style=flat-square)](https://github.com/deletelifeexe/antigravity-unlocker-pro/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Platform: Windows 10/11](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?style=flat-square)]()
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg?style=flat-square)]()

An open-source, portable Windows utility written in pure Rust for stable, conflict-free operation of **Google Antigravity** (including accounts registered in restricted regions, full compatibility with TUN VPNs without NRPT conflicts, 5-step E2E diagnostics, and clean rollback).

---

## Two-Layer Architecture

Google Antigravity restricts access at **two independent levels**, so fixing only network routing or only the client binary is not enough:

1. **Account & Client Layer (`src/core/`)**
   - Automatically discovers `language_server*.exe` and `agy.exe` across standard Antigravity IDE paths, `PATH`, and VS Code / Cursor / Windsurf / VSCodium extension directories.
   - Performs strict PE-header validation (`MZ` / `e_lfanew` / `PE\0\0`) and equal-length in-place patching:
     - `ineligible` -> `inexigible` (10 bytes): bypasses the client-side account region eligibility check (`403 LOCATION_NOT_ELIGIBLE`).
     - `https_proxy` -> `AG_LS_PROXY` (11 bytes): isolates the proxy environment variable strictly to `language_server` without polluting global `HTTPS_PROXY`.
   - **Strict `.bak` protection:** saves a clean `<binary>.bak` backup and SHA-256 metadata in `%LOCALAPPDATA%\AntigravityUnlockerPro\state.json` *only* for `Original` binaries, refusing to overwrite `.bak` if a file was already modified by another tool.
2. **Network & Conflict Layer (`src/net/`, `src/system/`, `src/diagnostics/`)**
   - **My VPN / TUN Mode (universal):** automatically detects active TUN/VPN clients and virtual adapters (**Hiddify**, **AmneziaVPN**, **Clash Verge / Mihomo**, **v2rayN**, **NekoBox / NekoRay**, **Sing-box**, **WireGuard**, **OpenVPN**, **Outline**, **Shadowsocks**, **Wintun**, **TAP-Windows**), FakeIP (`198.18.0.0/16`, DNS `198.18.0.2`), and local proxy ports (`7897`, `7890`, `7891`, `10808`, `10809`, `12334`, `2080`, `2081`, `1080`).
   - **Conflict-free routing:** when TUN is active, never creates NRPT rules pointing to `127.0.0.53`, clears stale `AG_LS_PROXY` from both User and Machine scopes (fixing `502 Bad Gateway` errors), removes broken NRPT/hosts entries left by third-party tools, and flushes DNS.
   - **Custom Proxy Mode:** runs a lightweight local HTTP CONNECT relay with authentication support and mandatory `localhost,127.0.0.1,::1` bypass.
   - **SmartDNS / DoH Mode (without VPN):** runs a local DNS forwarder strictly for the 4 Antigravity API domains with a **Dead-Man's Switch** — NRPT rules are only created after test resolution succeeds and are automatically removed on shutdown or failure.
   - **5-Step E2E Diagnostics & Passive Log Watcher:** verifies direct DNS vs Windows system resolver, TLS/HTTPS reachability to Google ESF, exit IP/country & IPv6 consistency, client patch/conflicts, and the tail of the latest Antigravity log (never exporting raw logs or tokens).
   - **Multilingual GUI:** built-in **English (`EN`)**, **Russian (`RU`)**, and **Chinese (`中文`)** interface with automatic OS locale detection.

---

## Security & Transparency

- **100% Open-Source Pure Rust:** zero `openssl-sys`, zero Node.js runtime, zero hidden binaries.
- **Reproducible CI Releases:** portable binaries are compiled directly on `windows-latest` runners via GitHub Actions ([release.yml](.github/workflows/release.yml)) alongside `sha256sum.txt`.
- **No Telemetry, No Root CA Injection:** the tool makes no analytics requests, installs no root SSL certificates, and never performs TLS interception.
- **Privacy-Safe Diagnostic Export:** `diagnose --export-safe` (and **Copy Safe Report** in the GUI) automatically masks Windows usernames in paths, external IPv4/IPv6 addresses, and token-like strings (`Bearer`, `ya29.*`, `AIza*`, `agk1*`).
- **Guaranteed Clean Rollback:** a single click restores original binaries from `.bak` (with SHA-256 verification), deletes managed NRPT/hosts rules, removes background tasks, cleans `AG_LS_PROXY`, and flushes DNS.

---

## Quick Start

### Option 1: Portable GUI (Recommended)
1. Download `antigravity-unlocker-pro.exe` and `sha256sum.txt` from [GitHub Releases](https://github.com/deletelifeexe/antigravity-unlocker-pro/releases).
2. Verify the SHA-256 checksum in PowerShell:
   ```powershell
   Get-FileHash .\antigravity-unlocker-pro.exe -Algorithm SHA256
   ```
3. Double-click `antigravity-unlocker-pro.exe` to launch the GUI (no black console window).
4. Click **Fix Automatically (Self-Heal)** if diagnostics show a warning or error, then restart Antigravity.

### Option 2: CLI Usage
Pass any subcommand to run in terminal mode:

```powershell
# Read-only checks
antigravity-unlocker-pro.exe status
antigravity-unlocker-pro.exe diagnose
antigravity-unlocker-pro.exe diagnose --export-safe
antigravity-unlocker-pro.exe scan
antigravity-unlocker-pro.exe net-status

# Apply fixes & modes
antigravity-unlocker-pro.exe fix --dry-run
antigravity-unlocker-pro.exe fix
antigravity-unlocker-pro.exe apply --mode auto
antigravity-unlocker-pro.exe patch
antigravity-unlocker-pro.exe clear-cache

# Clean full rollback
antigravity-unlocker-pro.exe rollback
```

### Option 3: Build from Source
Requires Rust stable (`x86_64-pc-windows-msvc`) and Visual Studio C++ Build Tools:

```powershell
git clone https://github.com/deletelifeexe/antigravity-unlocker-pro.git
cd antigravity-unlocker-pro
cargo test
cargo build --release --locked
```

The single portable binary is written to `target\release\antigravity-unlocker-pro.exe`.

---

## Support the Project

If Antigravity Unlocker Pro saves you time, you can support ongoing maintenance and updates:

- **International (USD):** [Tribute](https://web.tribute.tg/d/UXT)
- **Russia (RUB):** [Tribute](https://web.tribute.tg/d/UXM) · [Boosty](https://boosty.to/deletelifeexe/donate) · [CloudTips](https://pay.cloudtips.ru/p/82a61674)
- **Crypto:**
  - **USDT (TRC-20):** `TPDqjKfzQoVR8amqoNxak2R5LA7DSXKnd4`
  - **TON:** `UQDceD5t8T-9eUNBmisClvQX8DfHp2_hrMZ3FokS1VBzCygT`

---

## License

Released under the [MIT License](LICENSE).
