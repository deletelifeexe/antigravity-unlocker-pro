**[Читать на русском (README.ru.md)](README.ru.md)**

# Antigravity Unlocker Pro

[![Latest Release](https://img.shields.io/github/v/release/deletelifeexe/antigravity-unlocker-pro?style=flat-square)](https://github.com/deletelifeexe/antigravity-unlocker-pro/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/deletelifeexe/antigravity-unlocker-pro/ci.yml?branch=main&style=flat-square)](https://github.com/deletelifeexe/antigravity-unlocker-pro/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Platform: Windows & Linux](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Linux%20(Fedora)-0078D6?style=flat-square)]()
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg?style=flat-square)]()

An open-source, portable utility written in pure Rust for **Windows 10/11** and **Linux (Fedora Workstation / GNOME / KDE / Wayland & X11)** providing stable, conflict-free operation of **Google Antigravity** (including accounts registered in restricted regions, full compatibility with TUN VPNs without NRPT / `systemd-resolved` conflicts, 5-step E2E diagnostics, and clean rollback).

---

## Two-Layer Architecture

Google Antigravity restricts access at **two independent levels**, so fixing only network routing or only the client binary is not enough:

1. **Account & Client Layer (`src/core/`)**
   - Automatically discovers `language_server*` / `agy` (`language_server*.exe` & `agy.exe` on Windows; `language_server_linux_x64`, `language_server_linux_arm64`, `language_server`, `agy` on Linux across `/usr/share/antigravity`, `/opt/antigravity`, `~/.local/share/antigravity`, `PATH`, editor extensions, and Flatpak paths).
   - Performs strict header validation (PE `MZ` / `PE\0\0` on Windows, ELF `\x7fELF` + preserving `0o755` executable mode on Linux) and equal-length in-place patching:
     - `ineligible` -> `inexigible` (10 bytes): bypasses the client-side account region eligibility check (`403 LOCATION_NOT_ELIGIBLE`).
     - `https_proxy` -> `AG_LS_PROXY` (11 bytes): isolates the proxy environment variable strictly to `language_server` without polluting global `HTTPS_PROXY`.
   - **Strict `.bak` protection:** saves a clean `<binary>.bak` backup and SHA-256 metadata in `%LOCALAPPDATA%\AntigravityUnlockerPro\state.json` (Windows) or `~/.local/share/antigravity-unlocker-pro/state.json` (Linux) *only* for `Original` binaries, refusing to overwrite `.bak` if a file was already modified by another tool.
2. **Network & Conflict Layer (`src/net/`, `src/system/`, `src/diagnostics/`)**
   - **My VPN / TUN Mode (universal):** automatically detects active TUN/VPN clients and virtual adapters (**Hiddify**, **AmneziaVPN**, **Clash Verge / Mihomo**, **v2rayN**, **NekoBox / NekoRay**, **Sing-box**, **WireGuard**, **OpenVPN**, **Outline**, **Shadowsocks**, **Wintun**, **TAP-Windows**, Linux `tun*`/`utun*`/`wg*`/`Meta`), FakeIP (`198.18.0.0/16`, DNS `198.18.0.2`), and local proxy ports (`7897`, `7890`, `7891`, `10808`, `10809`, `12334`, `2080`, `2081`, `1080`).
   - **Conflict-free routing:** when TUN is active, never creates NRPT rules or `systemd-resolved` drop-ins pointing to `127.0.0.53`, clears stale `AG_LS_PROXY` (User/Machine registry on Windows; `~/.config/environment.d/antigravity-unlocker.conf` & `/etc/environment` on Linux), detects shell-profile `AG_LS_PROXY` entries, removes broken third-party DNS/hosts/service leftovers, and flushes DNS (`ipconfig /flushdns` / `resolvectl flush-caches`).
   - **Custom Proxy Mode:** runs a lightweight local HTTP CONNECT relay with authentication support and mandatory `localhost,127.0.0.1,::1` bypass.
   - **SmartDNS / DoH Mode (without VPN):** runs a local DNS forwarder strictly for the 4 Antigravity API domains with a **Dead-Man's Switch** — NRPT rules (Windows) or `/etc/systemd/resolved.conf.d/99-antigravity-unlocker.conf` (Linux) are only created after test resolution succeeds and are automatically removed on shutdown or failure.
   - **5-Step E2E Diagnostics & Passive Log Watcher:** verifies direct DNS vs system resolver, TLS/HTTPS reachability to Google ESF, exit IP/country & IPv6 consistency, client patch/conflicts, and the tail of the latest Antigravity log (never exporting raw logs or tokens).
   - **Multilingual GUI:** built-in **English (`EN`)**, **Russian (`RU`)**, and **Chinese (`中文`)** interface with automatic OS locale detection and system Latin/Cyrillic/CJK font loading.

---

## Security & Transparency

- **100% Open-Source Pure Rust:** zero `openssl-sys`, zero Node.js runtime, zero hidden binaries.
- **Reproducible CI Releases:** portable Windows and Linux binaries are compiled directly on GitHub Actions `windows-latest` and `ubuntu-latest` runners ([release.yml](.github/workflows/release.yml)) alongside a combined `sha256sum.txt`.
- **No Telemetry, No Root CA Injection:** the tool makes no analytics requests, installs no root SSL certificates, and never performs TLS interception.
- **Privacy-Safe Diagnostic Export:** `diagnose --export-safe` (and **Copy Safe Report** in the GUI) automatically masks usernames in `C:\Users\...` and `/home/...` paths, external IPv4/IPv6 addresses, and token-like strings (`Bearer`, `ya29.*`, `AIza*`, `agk1*`).
- **Guaranteed Clean Rollback:** a single click restores original binaries from `.bak` (with SHA-256 verification and `0o755` permissions on Linux), deletes managed NRPT / `systemd-resolved` drop-ins and `hosts` rules, removes background tasks / systemd units, cleans `AG_LS_PROXY`, and flushes DNS.

---

## Quick Start

### Option 1: Portable Binary (Recommended)

#### Windows
1. Download `antigravity-unlocker-pro.exe` and `sha256sum.txt` from [GitHub Releases](https://github.com/deletelifeexe/antigravity-unlocker-pro/releases).
2. Verify the SHA-256 checksum in PowerShell:
   ```powershell
   Get-FileHash .\antigravity-unlocker-pro.exe -Algorithm SHA256
   ```
3. Double-click `antigravity-unlocker-pro.exe` to launch the GUI (no black console window).
4. Click **Fix Automatically (Self-Heal)** if diagnostics show a warning or error, then restart Antigravity.

#### Linux / Fedora
1. Download `antigravity-unlocker-pro-linux-x86_64` and `sha256sum.txt` from [GitHub Releases](https://github.com/deletelifeexe/antigravity-unlocker-pro/releases).
2. Verify checksum and make executable:
   ```bash
   sha256sum -c sha256sum.txt --ignore-missing
   chmod +x ./antigravity-unlocker-pro-linux-x86_64
   ./antigravity-unlocker-pro-linux-x86_64
   ```
3. Or run terminal commands with root privileges when editing `/etc/systemd/resolved.conf.d/`, `/etc/hosts`, or `/etc/systemd/system/`:
   ```bash
   sudo -E ./antigravity-unlocker-pro-linux-x86_64 fix
   ```

### Option 2: CLI Usage
Pass any subcommand to run in terminal mode:

```powershell
# Read-only checks
antigravity-unlocker-pro status
antigravity-unlocker-pro diagnose
antigravity-unlocker-pro diagnose --export-safe
antigravity-unlocker-pro scan
antigravity-unlocker-pro net-status

# Apply fixes & modes
antigravity-unlocker-pro fix --dry-run
antigravity-unlocker-pro fix
antigravity-unlocker-pro apply --mode auto
antigravity-unlocker-pro patch
antigravity-unlocker-pro clear-cache

# Clean full rollback
antigravity-unlocker-pro rollback
```

### Option 3: Build from Source

#### Windows
Requires Rust stable (`x86_64-pc-windows-msvc`) and Visual Studio C++ Build Tools:

```powershell
git clone https://github.com/deletelifeexe/antigravity-unlocker-pro.git
cd antigravity-unlocker-pro
cargo test
cargo build --release --locked
```

The single portable binary is written to `target\release\antigravity-unlocker-pro.exe`.

#### Linux / Fedora Workstation
Install Rust stable and Wayland/X11/GTK3 development packages for `eframe`/`egui`:

```bash
sudo dnf install gcc pkgconf-pkg-config wayland-devel libxkbcommon-devel mesa-libGL-devel gtk3-devel
git clone https://github.com/deletelifeexe/antigravity-unlocker-pro.git
cd antigravity-unlocker-pro
cargo test
cargo build --release --locked
```

The single portable binary is written to `target/release/antigravity-unlocker-pro`.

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
