**[Read in English (README.md)](README.md)**

# Antigravity Unlocker Pro

[![Latest Release](https://img.shields.io/github/v/release/deletelifeexe/antigravity-unlocker-pro?style=flat-square)](https://github.com/deletelifeexe/antigravity-unlocker-pro/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/deletelifeexe/antigravity-unlocker-pro/ci.yml?branch=main&style=flat-square)](https://github.com/deletelifeexe/antigravity-unlocker-pro/actions)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Platform: Windows & Linux](https://img.shields.io/badge/Platform-Windows%2010%2F11%20%7C%20Linux%20(Fedora)-0078D6?style=flat-square)]()
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust-orange.svg?style=flat-square)]()

Открытое портативное приложение на чистом Rust для **Windows 10/11** и **Linux (Fedora Workstation / GNOME / KDE / Wayland и X11)** для стабильной и беспроблемной работы **Google Antigravity** (включая аккаунты из России, полную совместимость с любыми TUN VPN без конфликтов NRPT / `systemd-resolved`, 5-ступенчатую E2E-диагностику и гарантированный чистый откат).

---

## Двухслойная архитектура

Google Antigravity проверяет доступ на **двух независимых уровнях**, поэтому недостаточно исправить только сеть или только бинарник клиента:

1. **Уровень аккаунта и клиента (`src/core/`)**
   - Автоматически находит `language_server*` и `agy` (`language_server*.exe` / `agy.exe` на Windows; `language_server_linux_x64`, `language_server_linux_arm64`, `language_server`, `agy` на Linux в `/usr/share/antigravity`, `/opt/antigravity`, `~/.local/share/antigravity`, `PATH`, каталогах расширений редакторов и Flatpak).
   - Проводит строгую валидацию заголовка (PE `MZ` / `PE\0\0` на Windows; ELF `\x7fELF` с сохранением прав запуска `0o755` на Linux) и выполняет безопасную in-place замену строго одинаковой длины:
     - `ineligible` -> `inexigible` (10 байт): снимает клиентскую проверку региона аккаунта (`403 LOCATION_NOT_ELIGIBLE`).
     - `https_proxy` -> `AG_LS_PROXY` (11 байт): изолирует переменную прокси только для `language_server`, не затрагивая глобальный `HTTPS_PROXY`.
   - **Жёсткая защита `.bak`:** резервная копия `<filename>.bak` и SHA-256 метаданные в `%LOCALAPPDATA%\AntigravityUnlockerPro\state.json` (Windows) или `~/.local/share/antigravity-unlocker-pro/state.json` (Linux) создаются *только* из чистого `Original`-файла и никогда не перезаписываются из уже изменённого бинарника.
2. **Сетевой уровень и очистка конфликтов (`src/net/`, `src/system/`, `src/diagnostics/`)**
   - **Режим «Мой VPN / TUN» (универсальный):** автоматически определяет запущенные VPN/прокси-клиенты и виртуальные адаптеры (**Hiddify**, **AmneziaVPN**, **Clash Verge / Mihomo**, **v2rayN**, **NekoBox / NekoRay**, **Sing-box**, **WireGuard**, **OpenVPN**, **Outline**, **Shadowsocks**, **Wintun**, **TAP-Windows**, Linux `tun*`/`utun*`/`wg*`/`Meta`), FakeIP (`198.18.0.0/16`, DNS `198.18.0.2`) и локальные прокси-порты (`7897`, `7890`, `7891`, `10808`, `10809`, `12334`, `2080`, `2081`, `1080`).
   - **Работа без конфликтов:** при активном TUN строго не создаёт правила NRPT / drop-in в `systemd-resolved` на `127.0.0.53`, удаляет зависшую переменную `AG_LS_PROXY` (`User`/`Machine` на Windows; `~/.config/environment.d/antigravity-unlocker.conf` и `/etc/environment` на Linux), предупреждает о ручном определении в `.bashrc`/`.zshrc`, очищает хвосты сторонних анлокеров и сбрасывает DNS-кэш (`ipconfig /flushdns` / `resolvectl flush-caches`).
   - **Режим «Свой прокси»:** поднимает локальный HTTP CONNECT-ретранслятор с поддержкой авторизации и обязательным обходом `localhost,127.0.0.1,::1`.
   - **Режим «SmartDNS / DoH» (без VPN):** запускает локальный DNS-форвардер строго для 4 целевых доменов Antigravity с механизмом **Dead-Man's Switch** — правила NRPT (Windows) или `/etc/systemd/resolved.conf.d/99-antigravity-unlocker.conf` (Linux) включаются только после успешного тестового разрешения и гарантированно удаляются при остановке или сбое.
   - **5-ступенчатая E2E-диагностика и пассивный наблюдатель логов:** проверяет прямой DNS vs системный резолвер, TLS/HTTPS до Google ESF, выходной IP/страну и IPv6, состояние патча/конфликтов и хвост последнего лога Antigravity (без экспорта сырых строк и токенов).
   - **Мультиязычность:** интерфейс на **русском (`RU`)**, **английском (`EN`)** и **китайском (`中文`)** с автоопределением языка системы и системными шрифтами Windows и Linux.

---

## Безопасность и прозрачность

- **100% открытый код на чистом Rust:** без `openssl-sys`, без Node.js и без скрытых бинарников.
- **Прозрачная сборка в GitHub Actions:** релизные бинарники для Windows и Linux собираются напрямую на чистых окружениях `windows-latest` и `ubuntu-latest` ([release.yml](.github/workflows/release.yml)) с публикацией единого файла `sha256sum.txt`.
- **Никакой телеметрии и подмены SSL:** программа не отправляет статистику, не устанавливает корневые CA-сертификаты и не перехватывает HTTPS-трафик.
- **Безопасный экспорт отчёта:** кнопка **«Скопировать безопасный отчёт»** (`diagnose --export-safe`) автоматически маскирует имена пользователей в путях (`C:\Users\...` и `/home/...`), внешние IPv4/IPv6-адреса и токены (`Bearer`, `ya29.*`, `AIza*`, `agk1*`).
- **Гарантированный полный откат:** одним нажатием восстанавливает оригиналы из `.bak` (с проверкой SHA-256 и правами `0o755` на Linux), удаляет правила NRPT / `systemd-resolved` и блок `hosts`, останавливает фоновую задачу / службу `systemd`, удаляет `AG_LS_PROXY` и сбрасывает DNS-кэш.

---

## Быстрый старт

### Вариант 1: Готовый бинарник (рекомендуется)

#### Windows
1. Скачайте `antigravity-unlocker-pro.exe` и `sha256sum.txt` со страницы [GitHub Releases](https://github.com/deletelifeexe/antigravity-unlocker-pro/releases).
2. Проверьте контрольную сумму SHA-256 в PowerShell:
   ```powershell
   Get-FileHash .\antigravity-unlocker-pro.exe -Algorithm SHA256
   ```
3. Запустите `antigravity-unlocker-pro.exe` двойным кликом (лишнее окно консоли не мелькает).
4. При жёлтом или красном статусе нажмите **«Исправить автоматически (Self-Heal)»** и перезапустите Antigravity.

#### Linux / Fedora
1. Скачайте `antigravity-unlocker-pro-linux-x86_64` и `sha256sum.txt` со страницы [GitHub Releases](https://github.com/deletelifeexe/antigravity-unlocker-pro/releases).
2. Проверьте контрольную сумму и запустите GUI или CLI:
   ```bash
   sha256sum -c sha256sum.txt --ignore-missing
   chmod +x ./antigravity-unlocker-pro-linux-x86_64
   ./antigravity-unlocker-pro-linux-x86_64
   ```
3. Для системных операций (`/etc/systemd/resolved.conf.d/`, `/etc/hosts`, `/etc/systemd/system/`) в GUI можно нажать кнопку перезапуска через `pkexec`, либо запустить CLI через `sudo`:
   ```bash
   sudo -E ./antigravity-unlocker-pro-linux-x86_64 fix
   ```

### Вариант 2: Работа через CLI
При передаче любой подкоманды приложение работает в консольном режиме:

```powershell
# Безопасная проверка (только чтение)
antigravity-unlocker-pro status
antigravity-unlocker-pro diagnose
antigravity-unlocker-pro diagnose --export-safe
antigravity-unlocker-pro scan
antigravity-unlocker-pro net-status

# Починка и настройка
antigravity-unlocker-pro fix --dry-run
antigravity-unlocker-pro fix
antigravity-unlocker-pro apply --mode auto
antigravity-unlocker-pro patch
antigravity-unlocker-pro clear-cache

# Полный откат всех изменений
antigravity-unlocker-pro rollback
```

### Вариант 3: Сборка из исходников

#### Windows
Требуется Rust stable (`x86_64-pc-windows-msvc`) и Visual Studio C++ Build Tools:

```powershell
git clone https://github.com/deletelifeexe/antigravity-unlocker-pro.git
cd antigravity-unlocker-pro
cargo test
cargo build --release --locked
```

Готовый единый файл появится по пути `target\release\antigravity-unlocker-pro.exe`.

#### Linux / Fedora Workstation
Установите Rust stable и системные пакеты для сборки `eframe`/`egui` под Wayland/X11/GTK3:

```bash
sudo dnf install gcc pkgconf-pkg-config wayland-devel libxkbcommon-devel mesa-libGL-devel gtk3-devel
git clone https://github.com/deletelifeexe/antigravity-unlocker-pro.git
cd antigravity-unlocker-pro
cargo test
cargo build --release --locked
```

Готовый единый файл появится по пути `target/release/antigravity-unlocker-pro`.

---

## Поддержать проект

Если Antigravity Unlocker Pro экономит вам время, вы можете поддержать развитие и обновления проекта:

- **Весь мир (USD):** [Tribute](https://web.tribute.tg/d/UXT)
- **Россия (RUB):** [Tribute](https://web.tribute.tg/d/UXM) · [Boosty](https://boosty.to/deletelifeexe/donate) · [CloudTips](https://pay.cloudtips.ru/p/82a61674)
- **Криптовалюта:**
  - **USDT (TRC-20):** `TPDqjKfzQoVR8amqoNxak2R5LA7DSXKnd4`
  - **TON:** `UQDceD5t8T-9eUNBmisClvQX8DfHp2_hrMZ3FokS1VBzCygT`

---

## Лицензия

Проект распространяется под лицензией [MIT](LICENSE).
