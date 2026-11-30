use crate::core::discovery;
use crate::diagnostics::e2e::Verdict;
use crate::diagnostics::log_watcher::ModelLogStatus;

// ---------------------------------------------------------------------------
// Language selection & persistence
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Ru,
    Zh,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Ru => "ru",
            Self::Zh => "zh",
        }
    }

    pub fn from_code(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "en" => Some(Self::En),
            "ru" => Some(Self::Ru),
            "zh" => Some(Self::Zh),
            _ => None,
        }
    }
}

/// Detect the system UI language via Windows Locale API or POSIX `LC_ALL`/`LC_MESSAGES`/`LANG`.
pub fn detect_system_language() -> Lang {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Globalization::GetUserDefaultUILanguage;

        let lang_id: u16 = unsafe { GetUserDefaultUILanguage() };
        let primary_lang = lang_id & 0x03FF;
        match primary_lang {
            0x19 => Lang::Ru, // LANG_RUSSIAN
            0x04 => Lang::Zh, // LANG_CHINESE
            _ => Lang::En,
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
            if let Ok(val) = std::env::var(var) {
                if !val.trim().is_empty() {
                    return detect_lang_from_locale_str(&val);
                }
            }
        }
        Lang::En
    }
}

/// Map a POSIX locale string (e.g. `ru_RU.UTF-8`, `zh_CN.UTF-8`, `en_US.UTF-8`) to `Lang`.
#[allow(dead_code)]
pub fn detect_lang_from_locale_str(locale: &str) -> Lang {
    let lower = locale.trim().to_ascii_lowercase();
    if lower.starts_with("ru") {
        Lang::Ru
    } else if lower.starts_with("zh") {
        Lang::Zh
    } else {
        Lang::En
    }
}

/// Load saved language from `state.json`, or detect from OS locale if not saved.
pub fn load_or_detect_language() -> Lang {
    if let Some(state) = discovery::load_state_json() {
        if let Some(ref code) = state.language {
            if let Some(lang) = Lang::from_code(code) {
                return lang;
            }
        }
    }
    detect_system_language()
}

/// Persist user language choice into `state.json` without disturbing patch entries.
pub fn save_language(lang: Lang) {
    let mut state = discovery::load_state_json().unwrap_or_default();
    state.language = Some(lang.code().to_string());
    let _ = discovery::save_state_json(&state);
}

// ---------------------------------------------------------------------------
// Translation keys (compile-time exhaustive match across En / Ru / Zh)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextKey {
    // Header & Tabs
    StatusHealthy,
    StatusWarning,
    StatusError,
    StatusChecking,
    StatusCheckingSubtitle,
    CheckingEllipsis,
    RoutePrefix,
    ModelLogsPrefix,
    BtnRefresh,
    BtnFixAuto,
    TabHome,
    TabDiagnostics,
    TabLogs,
    RoleAdmin,
    RoleUserNoUac,

    // Banners
    UacBannerTitle,
    UacBannerDesc,
    BtnRelaunchAdmin,
    RestartBannerTitle,
    RestartBannerDesc,
    BtnKillAntigravity,

    // Busy labels
    BusyDiagnose,
    BusyScan,
    BusyPatch,
    BusyApplyNet,
    BusySelfHeal,
    BusyClearCache,
    BusyRollback,

    // Home Tab — Client
    ClientTitle,
    BtnPatchClient,
    ChkCheckPatchOnStart,
    LabelManualPath,
    HintManualPath,
    BtnScan,
    NoBinariesFound,

    // Home Tab — Network
    NetworkTitle,
    ModeAuto,
    ModeMyVpnTun,
    ModeCustomProxy,
    ModeSmartDns,
    DescModeAuto,
    DescModeVpn,
    LabelProxyUrl,
    HintProxyUrl,
    LabelDohUrl,
    LabelIpv4Dns,
    HintIpv4Dns,
    BtnApplySettings,
    BadgeRelayActive,
    BtnStopProxy,
    BadgeSmartDnsActive,
    BtnStopSmartDns,

    // Home Tab — Bottom actions
    BtnSelfHealAccent,
    BtnClearCache,
    BtnFullRollback,

    // Diagnostics Tab
    DiagPending,
    DiagStep1Title,
    DiagStep1Rec,
    DiagStep2Title,
    DiagStep2Rec,
    DiagStep3Title,
    DiagStep3RecRu,
    DiagStep3RecIpv6,
    DiagStep4Title,
    DiagStep4ConflictsHeader,
    DiagStep4NoConflicts,
    DiagStep4RecFix,
    DiagStep4RecPatch,
    DiagStep4RecUnknown,
    DiagStep4RecScan,
    DiagStep5Title,
    BadgeOk,
    BadgeInfo,
    BadgeWarning,
    BadgeError,
    LabelRecPrefix,
    LabelErrorPrefix,
    LabelServerHeader,
    LabelCountry,
    LabelOrg,
    LabelIpv6Mismatch,
    LabelBinaries,
    LabelConflicts,
    WordYes,
    WordNo,
    WordUnknown,
    WordNotDetected,

    // Logs Tab
    BtnCopySafeReport,
    BtnClearLogs,
    CopiedSafeOk,
    CopiedWaitDiag,

    // Rollback Modal
    RollbackModalTitle,
    RollbackModalIntro,
    RollbackBullet1,
    RollbackBullet2,
    RollbackBullet3,
    RollbackBullet4,
    RollbackBullet5,
    BtnConfirmRollback,
    BtnCancel,

    // Misc messages
    ErrNoBinaries,
    ErrProxyEmpty,
    TitlePatch,
    TitleNetVpn,
    TitleCustomProxy,
    TitleSmartDns,
    TitleSelfHeal,
    TitleClearCache,
    TitleRollback,
}

impl TextKey {
    #[cfg(test)]
    pub const ALL: &'static [TextKey] = &[
        Self::StatusHealthy,
        Self::StatusWarning,
        Self::StatusError,
        Self::StatusChecking,
        Self::StatusCheckingSubtitle,
        Self::CheckingEllipsis,
        Self::RoutePrefix,
        Self::ModelLogsPrefix,
        Self::BtnRefresh,
        Self::BtnFixAuto,
        Self::TabHome,
        Self::TabDiagnostics,
        Self::TabLogs,
        Self::RoleAdmin,
        Self::RoleUserNoUac,
        Self::UacBannerTitle,
        Self::UacBannerDesc,
        Self::BtnRelaunchAdmin,
        Self::RestartBannerTitle,
        Self::RestartBannerDesc,
        Self::BtnKillAntigravity,
        Self::BusyDiagnose,
        Self::BusyScan,
        Self::BusyPatch,
        Self::BusyApplyNet,
        Self::BusySelfHeal,
        Self::BusyClearCache,
        Self::BusyRollback,
        Self::ClientTitle,
        Self::BtnPatchClient,
        Self::ChkCheckPatchOnStart,
        Self::LabelManualPath,
        Self::HintManualPath,
        Self::BtnScan,
        Self::NoBinariesFound,
        Self::NetworkTitle,
        Self::ModeAuto,
        Self::ModeMyVpnTun,
        Self::ModeCustomProxy,
        Self::ModeSmartDns,
        Self::DescModeAuto,
        Self::DescModeVpn,
        Self::LabelProxyUrl,
        Self::HintProxyUrl,
        Self::LabelDohUrl,
        Self::LabelIpv4Dns,
        Self::HintIpv4Dns,
        Self::BtnApplySettings,
        Self::BadgeRelayActive,
        Self::BtnStopProxy,
        Self::BadgeSmartDnsActive,
        Self::BtnStopSmartDns,
        Self::BtnSelfHealAccent,
        Self::BtnClearCache,
        Self::BtnFullRollback,
        Self::DiagPending,
        Self::DiagStep1Title,
        Self::DiagStep1Rec,
        Self::DiagStep2Title,
        Self::DiagStep2Rec,
        Self::DiagStep3Title,
        Self::DiagStep3RecRu,
        Self::DiagStep3RecIpv6,
        Self::DiagStep4Title,
        Self::DiagStep4ConflictsHeader,
        Self::DiagStep4NoConflicts,
        Self::DiagStep4RecFix,
        Self::DiagStep4RecPatch,
        Self::DiagStep4RecUnknown,
        Self::DiagStep4RecScan,
        Self::DiagStep5Title,
        Self::BadgeOk,
        Self::BadgeInfo,
        Self::BadgeWarning,
        Self::BadgeError,
        Self::LabelRecPrefix,
        Self::LabelErrorPrefix,
        Self::LabelServerHeader,
        Self::LabelCountry,
        Self::LabelOrg,
        Self::LabelIpv6Mismatch,
        Self::LabelBinaries,
        Self::LabelConflicts,
        Self::WordYes,
        Self::WordNo,
        Self::WordUnknown,
        Self::WordNotDetected,
        Self::BtnCopySafeReport,
        Self::BtnClearLogs,
        Self::CopiedSafeOk,
        Self::CopiedWaitDiag,
        Self::RollbackModalTitle,
        Self::RollbackModalIntro,
        Self::RollbackBullet1,
        Self::RollbackBullet2,
        Self::RollbackBullet3,
        Self::RollbackBullet4,
        Self::RollbackBullet5,
        Self::BtnConfirmRollback,
        Self::BtnCancel,
        Self::ErrNoBinaries,
        Self::ErrProxyEmpty,
        Self::TitlePatch,
        Self::TitleNetVpn,
        Self::TitleCustomProxy,
        Self::TitleSmartDns,
        Self::TitleSelfHeal,
        Self::TitleClearCache,
        Self::TitleRollback,
    ];
}

pub fn tr(lang: Lang, key: TextKey) -> &'static str {
    match (lang, key) {
        (Lang::En, TextKey::StatusHealthy) => "Working",
        (Lang::Ru, TextKey::StatusHealthy) => "Работает",
        (Lang::Zh, TextKey::StatusHealthy) => "运行正常",

        (Lang::En, TextKey::StatusWarning) => "Attention Needed",
        (Lang::Ru, TextKey::StatusWarning) => "Требуется внимание",
        (Lang::Zh, TextKey::StatusWarning) => "需要注意",

        (Lang::En, TextKey::StatusError) => "Not Working",
        (Lang::Ru, TextKey::StatusError) => "Не работает",
        (Lang::Zh, TextKey::StatusError) => "无法工作",

        (Lang::En, TextKey::StatusChecking) => "Checking status…",
        (Lang::Ru, TextKey::StatusChecking) => "Проверка состояния…",
        (Lang::Zh, TextKey::StatusChecking) => "正在检查状态…",

        (Lang::En, TextKey::StatusCheckingSubtitle) => "Running initial 5-step E2E network & client diagnostics",
        (Lang::Ru, TextKey::StatusCheckingSubtitle) => "Выполняется первичная 5-ступенчатая E2E-диагностика сети и клиента",
        (Lang::Zh, TextKey::StatusCheckingSubtitle) => "正在运行 5 步端到端网络与客户端诊断",

        (Lang::En, TextKey::CheckingEllipsis) => "checking…",
        (Lang::Ru, TextKey::CheckingEllipsis) => "проверка…",
        (Lang::Zh, TextKey::CheckingEllipsis) => "检查中…",

        (Lang::En, TextKey::RoutePrefix) => "Route",
        (Lang::Ru, TextKey::RoutePrefix) => "Маршрут",
        (Lang::Zh, TextKey::RoutePrefix) => "路由",

        (Lang::En, TextKey::ModelLogsPrefix) => "Model logs",
        (Lang::Ru, TextKey::ModelLogsPrefix) => "Логи модели",
        (Lang::Zh, TextKey::ModelLogsPrefix) => "模型日志",

        (Lang::En, TextKey::BtnRefresh) => "Refresh",
        (Lang::Ru, TextKey::BtnRefresh) => "Обновить",
        (Lang::Zh, TextKey::BtnRefresh) => "刷新",

        (Lang::En, TextKey::BtnFixAuto) => "Fix Automatically",
        (Lang::Ru, TextKey::BtnFixAuto) => "Исправить автоматически",
        (Lang::Zh, TextKey::BtnFixAuto) => "自动修复",

        (Lang::En, TextKey::TabHome) => "Home",
        (Lang::Ru, TextKey::TabHome) => "Главная",
        (Lang::Zh, TextKey::TabHome) => "主页",

        (Lang::En, TextKey::TabDiagnostics) => "Diagnostics",
        (Lang::Ru, TextKey::TabDiagnostics) => "Диагностика",
        (Lang::Zh, TextKey::TabDiagnostics) => "诊断",

        (Lang::En, TextKey::TabLogs) => "Logs",
        (Lang::Ru, TextKey::TabLogs) => "Журнал",
        (Lang::Zh, TextKey::TabLogs) => "日志",

        (Lang::En, TextKey::RoleAdmin) => "Administrator",
        (Lang::Ru, TextKey::RoleAdmin) => "Администратор",
        (Lang::Zh, TextKey::RoleAdmin) => "管理员",

        (Lang::En, TextKey::RoleUserNoUac) => {
            if cfg!(target_os = "linux") {
                "Standard user (no root)"
            } else {
                "Standard user (no UAC)"
            }
        }
        (Lang::Ru, TextKey::RoleUserNoUac) => {
            if cfg!(target_os = "linux") {
                "Обычный пользователь (без root)"
            } else {
                "Обычный пользователь (без UAC)"
            }
        }
        (Lang::Zh, TextKey::RoleUserNoUac) => {
            if cfg!(target_os = "linux") {
                "标准用户（无 root 权限）"
            } else {
                "标准用户（无 UAC 权限）"
            }
        }

        (Lang::En, TextKey::UacBannerTitle) => "Administrator privileges required",
        (Lang::Ru, TextKey::UacBannerTitle) => "Требуются права администратора",
        (Lang::Zh, TextKey::UacBannerTitle) => "需要管理员权限",

        (Lang::En, TextKey::UacBannerDesc) => {
            if cfg!(target_os = "linux") {
                "Modifying systemd-resolved, /etc/hosts, /etc/environment, or systemd services requires root privileges (pkexec / sudo)."
            } else {
                "Modifying NRPT, hosts, system environment variables (Machine), or Windows services requires UAC elevation."
            }
        }
        (Lang::Ru, TextKey::UacBannerDesc) => {
            if cfg!(target_os = "linux") {
                "Для изменения systemd-resolved, /etc/hosts, /etc/environment или служб systemd перезапустите программу с правами root (pkexec / sudo)."
            } else {
                "Для изменения NRPT, файла hosts, системных переменных (Machine) или служб перезапустите программу от имени администратора."
            }
        }
        (Lang::Zh, TextKey::UacBannerDesc) => {
            if cfg!(target_os = "linux") {
                "修改 systemd-resolved、/etc/hosts、/etc/environment 或 systemd 服务需要 root 权限（pkexec / sudo）。"
            } else {
                "修改 NRPT、hosts、系统环境变量或服务需要管理员权限，请提权后重启本程序。"
            }
        }

        (Lang::En, TextKey::BtnRelaunchAdmin) => {
            if cfg!(target_os = "linux") {
                "Restart as Root (pkexec)"
            } else {
                "Restart as Administrator"
            }
        }
        (Lang::Ru, TextKey::BtnRelaunchAdmin) => {
            if cfg!(target_os = "linux") {
                "Перезапустить с правами root"
            } else {
                "Перезапустить от имени администратора"
            }
        }
        (Lang::Zh, TextKey::BtnRelaunchAdmin) => {
            if cfg!(target_os = "linux") {
                "以 root 身份重启"
            } else {
                "以管理员身份重启"
            }
        }

        (Lang::En, TextKey::RestartBannerTitle) => "Restart Antigravity required",
        (Lang::Ru, TextKey::RestartBannerTitle) => "Требуется перезапуск Antigravity",
        (Lang::Zh, TextKey::RestartBannerTitle) => "需要重启 Antigravity",

        (Lang::En, TextKey::RestartBannerDesc) => "Client binaries or AG_LS_PROXY changed. Restart Antigravity so it picks up the clean environment.",
        (Lang::Ru, TextKey::RestartBannerDesc) => "Бинарники клиента или переменная AG_LS_PROXY изменены. Закройте и заново откройте Antigravity для применения.",
        (Lang::Zh, TextKey::RestartBannerDesc) => "客户端文件或 AG_LS_PROXY 已更新，请重启 Antigravity 以使更改生效。",

        (Lang::En, TextKey::BtnKillAntigravity) => "Close Antigravity Processes",
        (Lang::Ru, TextKey::BtnKillAntigravity) => "Закрыть процессы Antigravity",
        (Lang::Zh, TextKey::BtnKillAntigravity) => "关闭 Antigravity 进程",

        (Lang::En, TextKey::BusyDiagnose) => "Running 5-step E2E diagnostics…",
        (Lang::Ru, TextKey::BusyDiagnose) => "Выполняется 5-ступенчатая E2E-диагностика…",
        (Lang::Zh, TextKey::BusyDiagnose) => "正在执行 5 步 E2E 诊断…",

        (Lang::En, TextKey::BusyScan) => "Scanning for Antigravity installations…",
        (Lang::Ru, TextKey::BusyScan) => "Поиск установок Antigravity…",
        (Lang::Zh, TextKey::BusyScan) => "正在扫描 Antigravity 安装目录…",

        (Lang::En, TextKey::BusyPatch) => "Patching Antigravity client…",
        (Lang::Ru, TextKey::BusyPatch) => "Патчинг клиента Antigravity…",
        (Lang::Zh, TextKey::BusyPatch) => "正在修补 Antigravity 客户端…",

        (Lang::En, TextKey::BusyApplyNet) => "Applying network configuration…",
        (Lang::Ru, TextKey::BusyApplyNet) => "Применение сетевых настроек…",
        (Lang::Zh, TextKey::BusyApplyNet) => "正在应用网络配置…",

        (Lang::En, TextKey::BusySelfHeal) => "Running Self-Heal…",
        (Lang::Ru, TextKey::BusySelfHeal) => "Выполняется автопочинка (Self-Heal)…",
        (Lang::Zh, TextKey::BusySelfHeal) => "正在执行自动修复…",

        (Lang::En, TextKey::BusyClearCache) => "Clearing session and V8 cache…",
        (Lang::Ru, TextKey::BusyClearCache) => "Очистка кэша сессий и V8…",
        (Lang::Zh, TextKey::BusyClearCache) => "正在清理会话与 V8 缓存…",

        (Lang::En, TextKey::BusyRollback) => "Performing full system rollback…",
        (Lang::Ru, TextKey::BusyRollback) => "Выполняется полный откат системы…",
        (Lang::Zh, TextKey::BusyRollback) => "正在执行完整系统回滚…",

        (Lang::En, TextKey::ClientTitle) => "Antigravity Client",
        (Lang::Ru, TextKey::ClientTitle) => "Клиент Antigravity",
        (Lang::Zh, TextKey::ClientTitle) => "Antigravity 客户端",

        (Lang::En, TextKey::BtnPatchClient) => "Patch Client (Bypass Account Region Check)",
        (Lang::Ru, TextKey::BtnPatchClient) => "Патч клиента (обход региона аккаунта РФ)",
        (Lang::Zh, TextKey::BtnPatchClient) => "修补客户端（绕过账号地区限制）",

        (Lang::En, TextKey::ChkCheckPatchOnStart) => "Verify patch on startup",
        (Lang::Ru, TextKey::ChkCheckPatchOnStart) => "Проверять патч при запуске",
        (Lang::Zh, TextKey::ChkCheckPatchOnStart) => "启动时检查补丁状态",

        (Lang::En, TextKey::LabelManualPath) => "Manual path:",
        (Lang::Ru, TextKey::LabelManualPath) => "Путь вручную:",
        (Lang::Zh, TextKey::LabelManualPath) => "手动路径：",

        (Lang::En, TextKey::HintManualPath) => r"e.g. C:\Users\...\Antigravity",
        (Lang::Ru, TextKey::HintManualPath) => r"Например: C:\Users\...\Antigravity",
        (Lang::Zh, TextKey::HintManualPath) => r"例如：C:\Users\...\Antigravity",

        (Lang::En, TextKey::BtnScan) => "Scan",
        (Lang::Ru, TextKey::BtnScan) => "Сканировать",
        (Lang::Zh, TextKey::BtnScan) => "扫描",

        (Lang::En, TextKey::NoBinariesFound) => "No Antigravity installations found.",
        (Lang::Ru, TextKey::NoBinariesFound) => "Установки Antigravity не найдены.",
        (Lang::Zh, TextKey::NoBinariesFound) => "未找到 Antigravity 安装文件。",

        (Lang::En, TextKey::NetworkTitle) => "Network",
        (Lang::Ru, TextKey::NetworkTitle) => "Сеть",
        (Lang::Zh, TextKey::NetworkTitle) => "网络设置",

        (Lang::En, TextKey::ModeAuto) => "Auto",
        (Lang::Ru, TextKey::ModeAuto) => "Авто",
        (Lang::Zh, TextKey::ModeAuto) => "自动",

        (Lang::En, TextKey::ModeMyVpnTun) => "My VPN / TUN",
        (Lang::Ru, TextKey::ModeMyVpnTun) => "Мой VPN / TUN",
        (Lang::Zh, TextKey::ModeMyVpnTun) => "我的 VPN / TUN",

        (Lang::En, TextKey::ModeCustomProxy) => "Custom Proxy",
        (Lang::Ru, TextKey::ModeCustomProxy) => "Свой прокси",
        (Lang::Zh, TextKey::ModeCustomProxy) => "自定义代理",

        (Lang::En, TextKey::ModeSmartDns) => "SmartDNS / DoH",
        (Lang::Ru, TextKey::ModeSmartDns) => "SmartDNS / DoH",
        (Lang::Zh, TextKey::ModeSmartDns) => "SmartDNS / DoH",

        (Lang::En, TextKey::DescModeAuto) => {
            if cfg!(target_os = "linux") {
                "Automatically detects active VPN/TUN, local proxy port, or falls back to SmartDNS without systemd-resolved conflicts."
            } else {
                "Automatically detects active VPN/TUN, local proxy port, or falls back to SmartDNS without NRPT conflicts."
            }
        }
        (Lang::Ru, TextKey::DescModeAuto) => {
            if cfg!(target_os = "linux") {
                "Автоматически определит активный VPN/TUN, локальный прокси-порт или SmartDNS без конфликтов systemd-resolved."
            } else {
                "Автоматически определит активный VPN/TUN, локальный прокси-порт или SmartDNS без конфликтов NRPT."
            }
        }
        (Lang::Zh, TextKey::DescModeAuto) => "自动检测运行中的 VPN/TUN、本地代理端口或启用无冲突的 SmartDNS。",

        (Lang::En, TextKey::DescModeVpn) => {
            if cfg!(target_os = "linux") {
                "Clears conflicting systemd-resolved rules and stale AG_LS_PROXY when TUN is active; if TUN is off, routes via working local proxy port."
            } else {
                "Clears conflicting NRPT rules and stale AG_LS_PROXY when TUN is active; if TUN is off, routes via working local proxy port."
            }
        }
        (Lang::Ru, TextKey::DescModeVpn) => {
            if cfg!(target_os = "linux") {
                "Очистит конфликтующие правила systemd-resolved и зависший AG_LS_PROXY при активном TUN; без TUN подключит рабочий локальный прокси-порт."
            } else {
                "Очистит конфликтующие правила NRPT и зависший AG_LS_PROXY при активном TUN; без TUN подключит рабочий локальный прокси-порт."
            }
        }
        (Lang::Zh, TextKey::DescModeVpn) => {
            if cfg!(target_os = "linux") {
                "在 TUN 开启时清理冲突的 systemd-resolved 规则和残留 AG_LS_PROXY；未开 TUN 时通过本地可用代理端口连接。"
            } else {
                "在 TUN 开启时清理冲突的 NRPT 和残留 AG_LS_PROXY；未开 TUN 时通过本地可用代理端口连接。"
            }
        }

        (Lang::En, TextKey::LabelProxyUrl) => "Proxy (user:pass@host:port):",
        (Lang::Ru, TextKey::LabelProxyUrl) => "Прокси (user:pass@host:port):",
        (Lang::Zh, TextKey::LabelProxyUrl) => "代理地址 (user:pass@host:port)：",

        (Lang::En, TextKey::HintProxyUrl) => "http://user:pass@proxy.example.com:8080",
        (Lang::Ru, TextKey::HintProxyUrl) => "http://user:pass@proxy.example.com:8080",
        (Lang::Zh, TextKey::HintProxyUrl) => "http://user:pass@proxy.example.com:8080",

        (Lang::En, TextKey::LabelDohUrl) => "DoH URL:",
        (Lang::Ru, TextKey::LabelDohUrl) => "DoH URL:",
        (Lang::Zh, TextKey::LabelDohUrl) => "DoH 地址：",

        (Lang::En, TextKey::LabelIpv4Dns) => "or IPv4 DNS:",
        (Lang::Ru, TextKey::LabelIpv4Dns) => "или IPv4 DNS:",
        (Lang::Zh, TextKey::LabelIpv4Dns) => "或 IPv4 DNS：",

        (Lang::En, TextKey::HintIpv4Dns) => "optional, e.g. 8.8.8.8",
        (Lang::Ru, TextKey::HintIpv4Dns) => "опционально, напр. 8.8.8.8",
        (Lang::Zh, TextKey::HintIpv4Dns) => "可选，例如 8.8.8.8",

        (Lang::En, TextKey::BtnApplySettings) => "Apply Settings",
        (Lang::Ru, TextKey::BtnApplySettings) => "Применить настройки",
        (Lang::Zh, TextKey::BtnApplySettings) => "应用设置",

        (Lang::En, TextKey::BadgeRelayActive) => "Relay active",
        (Lang::Ru, TextKey::BadgeRelayActive) => "Ретранслятор активен",
        (Lang::Zh, TextKey::BadgeRelayActive) => "中继运行中",

        (Lang::En, TextKey::BtnStopProxy) => "Stop Proxy",
        (Lang::Ru, TextKey::BtnStopProxy) => "Остановить прокси",
        (Lang::Zh, TextKey::BtnStopProxy) => "停止代理",

        (Lang::En, TextKey::BadgeSmartDnsActive) => "SmartDNS + DMS active",
        (Lang::Ru, TextKey::BadgeSmartDnsActive) => "SmartDNS + DMS активен",
        (Lang::Zh, TextKey::BadgeSmartDnsActive) => "SmartDNS + DMS 运行中",

        (Lang::En, TextKey::BtnStopSmartDns) => "Stop SmartDNS",
        (Lang::Ru, TextKey::BtnStopSmartDns) => "Остановить SmartDNS",
        (Lang::Zh, TextKey::BtnStopSmartDns) => "停止 SmartDNS",

        (Lang::En, TextKey::BtnSelfHealAccent) => "Fix Automatically (Self-Heal)",
        (Lang::Ru, TextKey::BtnSelfHealAccent) => "Исправить автоматически (Self-Heal)",
        (Lang::Zh, TextKey::BtnSelfHealAccent) => "一键自动修复 (Self-Heal)",

        (Lang::En, TextKey::BtnClearCache) => "Clear Session Cache",
        (Lang::Ru, TextKey::BtnClearCache) => "Сбросить кэш сессий",
        (Lang::Zh, TextKey::BtnClearCache) => "清理会话缓存",

        (Lang::En, TextKey::BtnFullRollback) => "Full Rollback",
        (Lang::Ru, TextKey::BtnFullRollback) => "Полный откат",
        (Lang::Zh, TextKey::BtnFullRollback) => "完全回滚",

        (Lang::En, TextKey::DiagPending) => "Diagnostics are still running or have not started yet.",
        (Lang::Ru, TextKey::DiagPending) => "Диагностика ещё выполняется или не запускалась.",
        (Lang::Zh, TextKey::DiagPending) => "诊断仍在运行或尚未开始。",

        (Lang::En, TextKey::DiagStep1Title) => {
            if cfg!(target_os = "linux") {
                "1. DNS Conflict Detector (systemd-resolved / FakeIP)"
            } else {
                "1. DNS Conflict Detector (NRPT / FakeIP)"
            }
        }
        (Lang::Ru, TextKey::DiagStep1Title) => {
            if cfg!(target_os = "linux") {
                "1. Детектор конфликта DNS (systemd-resolved / FakeIP)"
            } else {
                "1. Детектор конфликта DNS (NRPT / FakeIP)"
            }
        }
        (Lang::Zh, TextKey::DiagStep1Title) => {
            if cfg!(target_os = "linux") {
                "1. DNS 冲突检测 (systemd-resolved / FakeIP)"
            } else {
                "1. DNS 冲突检测 (NRPT / FakeIP)"
            }
        }

        (Lang::En, TextKey::DiagStep1Rec) => {
            if cfg!(target_os = "linux") {
                "Click 'Fix Automatically' on the Home tab to clean stale systemd-resolved/hosts rules."
            } else {
                "Click 'Fix Automatically' on the Home tab to clean stale NRPT/hosts rules."
            }
        }
        (Lang::Ru, TextKey::DiagStep1Rec) => {
            if cfg!(target_os = "linux") {
                "Нажмите «Исправить автоматически» на вкладке «Главная» для очистки конфликтов systemd-resolved/hosts."
            } else {
                "Нажмите «Исправить автоматически» на вкладке «Главная» для очистки конфликтов NRPT/hosts."
            }
        }
        (Lang::Zh, TextKey::DiagStep1Rec) => {
            if cfg!(target_os = "linux") {
                "请在主页点击“自动修复”以清理失效的 systemd-resolved/hosts 规则。"
            } else {
                "请在主页点击“自动修复”以清理失效的 NRPT/hosts 规则。"
            }
        }

        (Lang::En, TextKey::DiagStep2Title) => "2. TLS/HTTPS to Google API (daily-cloudcode-pa.googleapis.com)",
        (Lang::Ru, TextKey::DiagStep2Title) => "2. TLS/HTTPS до Google API (daily-cloudcode-pa.googleapis.com)",
        (Lang::Zh, TextKey::DiagStep2Title) => "2. Google API TLS/HTTPS 连通性 (daily-cloudcode-pa.googleapis.com)",

        (Lang::En, TextKey::DiagStep2Rec) => "Verify your VPN / TUN or local proxy is running, then run Self-Heal.",
        (Lang::Ru, TextKey::DiagStep2Rec) => "Проверьте, что включён ваш VPN / TUN или локальный прокси, затем выполните Self-Heal.",
        (Lang::Zh, TextKey::DiagStep2Rec) => "请确认您的 VPN / TUN 或本地代理已开启，然后运行自动修复。",

        (Lang::En, TextKey::DiagStep3Title) => "3. Exit IP / Country & IPv6",
        (Lang::Ru, TextKey::DiagStep3Title) => "3. Выходной IP / страна и IPv6",
        (Lang::Zh, TextKey::DiagStep3Title) => "3. 出口 IP / 国家与 IPv6",

        (Lang::En, TextKey::DiagStep3RecRu) => "Switch your VPN/proxy node to the US, Europe, or another supported region and restart Antigravity.",
        (Lang::Ru, TextKey::DiagStep3RecRu) => "Смените узел в вашем VPN / прокси на США или Европу и перезапустите Antigravity.",
        (Lang::Zh, TextKey::DiagStep3RecRu) => "请将 VPN/代理节点切换至美国、欧洲或其他受支持地区，并重启 Antigravity。",

        (Lang::En, TextKey::DiagStep3RecIpv6) => {
            if cfg!(target_os = "linux") {
                "Disable IPv6 on your network interface (NetworkManager) or enable IPv6 inside your TUN client."
            } else {
                "Disable IPv6 on your Windows adapter or enable IPv6 inside your TUN client."
            }
        }
        (Lang::Ru, TextKey::DiagStep3RecIpv6) => {
            if cfg!(target_os = "linux") {
                "Отключите IPv6 в настройках сети (NetworkManager) или включите IPv6 в TUN."
            } else {
                "Отключите IPv6 в настройках сетевого адаптера Windows или включите IPv6 в TUN."
            }
        }
        (Lang::Zh, TextKey::DiagStep3RecIpv6) => {
            if cfg!(target_os = "linux") {
                "请在系统网络设置 (NetworkManager) 中禁用 IPv6，或在 TUN 客户端中启用 IPv6。"
            } else {
                "请在 Windows 网卡设置中禁用 IPv6，或在 TUN 客户端中启用 IPv6。"
            }
        }

        (Lang::En, TextKey::DiagStep4Title) => "4. Client Patch & System Conflicts",
        (Lang::Ru, TextKey::DiagStep4Title) => "4. Состояние патча и конфликтов",
        (Lang::Zh, TextKey::DiagStep4Title) => "4. 客户端补丁与系统冲突",

        (Lang::En, TextKey::DiagStep4ConflictsHeader) => "Detected system conflicts:",
        (Lang::Ru, TextKey::DiagStep4ConflictsHeader) => "Обнаруженные конфликты в системе:",
        (Lang::Zh, TextKey::DiagStep4ConflictsHeader) => "检测到的系统冲突：",

        (Lang::En, TextKey::DiagStep4NoConflicts) => "none",
        (Lang::Ru, TextKey::DiagStep4NoConflicts) => "нет",
        (Lang::Zh, TextKey::DiagStep4NoConflicts) => "无",

        (Lang::En, TextKey::DiagStep4RecFix) => "Click 'Fix Automatically' on the Home tab to clean all detected conflicts.",
        (Lang::Ru, TextKey::DiagStep4RecFix) => "Нажмите «Исправить автоматически» на вкладке «Главная» для устранения конфликтов.",
        (Lang::Zh, TextKey::DiagStep4RecFix) => "请在主页点击“自动修复”以清除检测到的所有冲突。",

        (Lang::En, TextKey::DiagStep4RecPatch) => "Click 'Patch Client' or 'Fix Automatically' on the Home tab to bypass the region check.",
        (Lang::Ru, TextKey::DiagStep4RecPatch) => "Нажмите «Патч клиента» или «Исправить автоматически» на вкладке «Главная».",
        (Lang::Zh, TextKey::DiagStep4RecPatch) => "请在主页点击“修补客户端”或“自动修复”。",

        (Lang::En, TextKey::DiagStep4RecUnknown) => "One binary has UnknownSignature — do not force patch; check for tool updates.",
        (Lang::Ru, TextKey::DiagStep4RecUnknown) => "У одного из бинарников статус UnknownSignature — проверьте обновления утилиты.",
        (Lang::Zh, TextKey::DiagStep4RecUnknown) => "某个文件具有 UnknownSignature 状态，请勿强行修补，请检查工具更新。",

        (Lang::En, TextKey::DiagStep4RecScan) => "Specify the Antigravity folder path manually on the Home tab and click Scan.",
        (Lang::Ru, TextKey::DiagStep4RecScan) => "Укажите путь к папке Antigravity вручную на вкладке «Главная» и нажмите «Сканировать».",
        (Lang::Zh, TextKey::DiagStep4RecScan) => "请在主页手动填写 Antigravity 安装路径并点击“扫描”。",

        (Lang::En, TextKey::DiagStep5Title) => "5. Passive Antigravity Log Watcher",
        (Lang::Ru, TextKey::DiagStep5Title) => "5. Пассивный наблюдатель логов Antigravity",
        (Lang::Zh, TextKey::DiagStep5Title) => "5. Antigravity 日志被动监测",

        (Lang::En, TextKey::BadgeOk) => "OK",
        (Lang::Ru, TextKey::BadgeOk) => "OK",
        (Lang::Zh, TextKey::BadgeOk) => "正常",

        (Lang::En, TextKey::BadgeInfo) => "Info",
        (Lang::Ru, TextKey::BadgeInfo) => "Инфо",
        (Lang::Zh, TextKey::BadgeInfo) => "提示",

        (Lang::En, TextKey::BadgeWarning) => "Warning",
        (Lang::Ru, TextKey::BadgeWarning) => "Внимание",
        (Lang::Zh, TextKey::BadgeWarning) => "警告",

        (Lang::En, TextKey::BadgeError) => "Error",
        (Lang::Ru, TextKey::BadgeError) => "Ошибка",
        (Lang::Zh, TextKey::BadgeError) => "错误",

        (Lang::En, TextKey::LabelRecPrefix) => "Recommendation:",
        (Lang::Ru, TextKey::LabelRecPrefix) => "Рекомендация:",
        (Lang::Zh, TextKey::LabelRecPrefix) => "建议：",

        (Lang::En, TextKey::LabelErrorPrefix) => "Error:",
        (Lang::Ru, TextKey::LabelErrorPrefix) => "Ошибка:",
        (Lang::Zh, TextKey::LabelErrorPrefix) => "错误：",

        (Lang::En, TextKey::LabelServerHeader) => "Server",
        (Lang::Ru, TextKey::LabelServerHeader) => "Сервер",
        (Lang::Zh, TextKey::LabelServerHeader) => "服务器",

        (Lang::En, TextKey::LabelCountry) => "Country",
        (Lang::Ru, TextKey::LabelCountry) => "Страна",
        (Lang::Zh, TextKey::LabelCountry) => "国家/地区",

        (Lang::En, TextKey::LabelOrg) => "Org",
        (Lang::Ru, TextKey::LabelOrg) => "Провайдер",
        (Lang::Zh, TextKey::LabelOrg) => "运营商",

        (Lang::En, TextKey::LabelIpv6Mismatch) => "IPv6 mismatch",
        (Lang::Ru, TextKey::LabelIpv6Mismatch) => "Конфликт IPv6",
        (Lang::Zh, TextKey::LabelIpv6Mismatch) => "IPv6 冲突",

        (Lang::En, TextKey::LabelBinaries) => "Binaries",
        (Lang::Ru, TextKey::LabelBinaries) => "Бинарников",
        (Lang::Zh, TextKey::LabelBinaries) => "客户端文件",

        (Lang::En, TextKey::LabelConflicts) => "Conflicts",
        (Lang::Ru, TextKey::LabelConflicts) => "Конфликтов",
        (Lang::Zh, TextKey::LabelConflicts) => "冲突数",

        (Lang::En, TextKey::WordYes) => "YES",
        (Lang::Ru, TextKey::WordYes) => "ДА",
        (Lang::Zh, TextKey::WordYes) => "是",

        (Lang::En, TextKey::WordNo) => "no",
        (Lang::Ru, TextKey::WordNo) => "нет",
        (Lang::Zh, TextKey::WordNo) => "否",

        (Lang::En, TextKey::WordUnknown) => "unknown",
        (Lang::Ru, TextKey::WordUnknown) => "не определено",
        (Lang::Zh, TextKey::WordUnknown) => "未知",

        (Lang::En, TextKey::WordNotDetected) => "not detected",
        (Lang::Ru, TextKey::WordNotDetected) => "не определён",
        (Lang::Zh, TextKey::WordNotDetected) => "未检测到",

        (Lang::En, TextKey::BtnCopySafeReport) => "Copy Safe Report",
        (Lang::Ru, TextKey::BtnCopySafeReport) => "Скопировать безопасный отчёт",
        (Lang::Zh, TextKey::BtnCopySafeReport) => "复制脱敏诊断报告",

        (Lang::En, TextKey::BtnClearLogs) => "Clear Log",
        (Lang::Ru, TextKey::BtnClearLogs) => "Очистить журнал",
        (Lang::Zh, TextKey::BtnClearLogs) => "清空日志",

        (Lang::En, TextKey::CopiedSafeOk) => "Safe report copied to clipboard (usernames, IPs, and tokens redacted).",
        (Lang::Ru, TextKey::CopiedSafeOk) => "Безопасный отчёт скопирован в буфер обмена (личные данные и IP скрыты).",
        (Lang::Zh, TextKey::CopiedSafeOk) => "脱敏报告已复制到剪贴板（用户名、IP 与令牌已隐藏）。",

        (Lang::En, TextKey::CopiedWaitDiag) => "Please wait until diagnostics finish.",
        (Lang::Ru, TextKey::CopiedWaitDiag) => "Сначала дождитесь завершения диагностики.",
        (Lang::Zh, TextKey::CopiedWaitDiag) => "请先等待诊断完成。",

        (Lang::En, TextKey::RollbackModalTitle) => "Confirm Full Rollback",
        (Lang::Ru, TextKey::RollbackModalTitle) => "Подтверждение полного отката",
        (Lang::Zh, TextKey::RollbackModalTitle) => "确认完全回滚",

        (Lang::En, TextKey::RollbackModalIntro) => "The following actions will be performed:",
        (Lang::Ru, TextKey::RollbackModalIntro) => "Будут выполнены следующие действия:",
        (Lang::Zh, TextKey::RollbackModalIntro) => "将执行以下操作：",

        (Lang::En, TextKey::RollbackBullet1) => "• Terminate running Antigravity processes",
        (Lang::Ru, TextKey::RollbackBullet1) => "• Завершение процессов Antigravity",
        (Lang::Zh, TextKey::RollbackBullet1) => "• 终止正在运行的 Antigravity 进程",

        (Lang::En, TextKey::RollbackBullet2) => "• Restore original binaries from .bak (with SHA-256 verification)",
        (Lang::Ru, TextKey::RollbackBullet2) => "• Восстановление оригинальных бинарников из .bak (с проверкой SHA-256)",
        (Lang::Zh, TextKey::RollbackBullet2) => "• 从 .bak 还原原始二进制文件（含 SHA-256 校验）",

        (Lang::En, TextKey::RollbackBullet3) => {
            if cfg!(target_os = "linux") {
                "• Remove Antigravity systemd-resolved drop-in and managed block in /etc/hosts"
            } else {
                "• Remove Antigravity NRPT rules and managed block in hosts"
            }
        }
        (Lang::Ru, TextKey::RollbackBullet3) => {
            if cfg!(target_os = "linux") {
                "• Удаление правил systemd-resolved Antigravity и блока в /etc/hosts"
            } else {
                "• Удаление правил NRPT Antigravity и блока в hosts"
            }
        }
        (Lang::Zh, TextKey::RollbackBullet3) => {
            if cfg!(target_os = "linux") {
                "• 删除 Antigravity 的 systemd-resolved 配置与 /etc/hosts 管理块"
            } else {
                "• 删除 Antigravity 的 NRPT 规则与 hosts 管理块"
            }
        }

        (Lang::En, TextKey::RollbackBullet4) => {
            if cfg!(target_os = "linux") {
                "• Stop/remove systemd service and delete AG_LS_PROXY (environment.d & /etc/environment)"
            } else {
                "• Stop/remove background task and delete AG_LS_PROXY (User & Machine)"
            }
        }
        (Lang::Ru, TextKey::RollbackBullet4) => {
            if cfg!(target_os = "linux") {
                "• Остановка службы systemd и удаление AG_LS_PROXY (environment.d и /etc/environment)"
            } else {
                "• Остановка задачи и удаление AG_LS_PROXY (User и Machine)"
            }
        }
        (Lang::Zh, TextKey::RollbackBullet4) => {
            if cfg!(target_os = "linux") {
                "• 停止 systemd 服务并删除 AG_LS_PROXY (environment.d 与 /etc/environment)"
            } else {
                "• 停止后台任务并删除 AG_LS_PROXY（用户和系统范围）"
            }
        }

        (Lang::En, TextKey::RollbackBullet5) => {
            if cfg!(target_os = "linux") {
                "• Flush Linux DNS cache (resolvectl flush-caches)"
            } else {
                "• Flush Windows DNS cache (ipconfig /flushdns)"
            }
        }
        (Lang::Ru, TextKey::RollbackBullet5) => {
            if cfg!(target_os = "linux") {
                "• Сброс DNS-кэша (resolvectl flush-caches)"
            } else {
                "• Сброс DNS-кэша (ipconfig /flushdns)"
            }
        }
        (Lang::Zh, TextKey::RollbackBullet5) => {
            if cfg!(target_os = "linux") {
                "• 刷新 Linux DNS 缓存 (resolvectl flush-caches)"
            } else {
                "• 刷新 Windows DNS 缓存 (ipconfig /flushdns)"
            }
        }

        (Lang::En, TextKey::BtnConfirmRollback) => "Execute Full Rollback",
        (Lang::Ru, TextKey::BtnConfirmRollback) => "Выполнить полный откат",
        (Lang::Zh, TextKey::BtnConfirmRollback) => "执行完全回滚",

        (Lang::En, TextKey::BtnCancel) => "Cancel",
        (Lang::Ru, TextKey::BtnCancel) => "Отмена",
        (Lang::Zh, TextKey::BtnCancel) => "取消",

        (Lang::En, TextKey::ErrNoBinaries) => "No Antigravity binaries found. Specify the folder path manually.",
        (Lang::Ru, TextKey::ErrNoBinaries) => "Бинарники Antigravity не найдены. Укажите путь вручную.",
        (Lang::Zh, TextKey::ErrNoBinaries) => "未找到 Antigravity 可执行文件，请手动指定目录路径。",

        (Lang::En, TextKey::ErrProxyEmpty) => "Enter a proxy URL (e.g. http://user:pass@host:port).",
        (Lang::Ru, TextKey::ErrProxyEmpty) => "Введите адрес прокси (например: http://user:pass@host:port).",
        (Lang::Zh, TextKey::ErrProxyEmpty) => "请输入代理地址（例如：http://user:pass@host:port）。",

        (Lang::En, TextKey::TitlePatch) => "Patch",
        (Lang::Ru, TextKey::TitlePatch) => "Патч",
        (Lang::Zh, TextKey::TitlePatch) => "补丁",

        (Lang::En, TextKey::TitleNetVpn) => "Network (VPN / TUN)",
        (Lang::Ru, TextKey::TitleNetVpn) => "Сеть (VPN / TUN)",
        (Lang::Zh, TextKey::TitleNetVpn) => "网络 (VPN / TUN)",

        (Lang::En, TextKey::TitleCustomProxy) => "Custom Proxy",
        (Lang::Ru, TextKey::TitleCustomProxy) => "Свой прокси",
        (Lang::Zh, TextKey::TitleCustomProxy) => "自定义代理",

        (Lang::En, TextKey::TitleSmartDns) => "SmartDNS",
        (Lang::Ru, TextKey::TitleSmartDns) => "SmartDNS",
        (Lang::Zh, TextKey::TitleSmartDns) => "SmartDNS",

        (Lang::En, TextKey::TitleSelfHeal) => "Self-Heal",
        (Lang::Ru, TextKey::TitleSelfHeal) => "Self-Heal",
        (Lang::Zh, TextKey::TitleSelfHeal) => "自动修复",

        (Lang::En, TextKey::TitleClearCache) => "Clear Cache",
        (Lang::Ru, TextKey::TitleClearCache) => "Сброс кэша",
        (Lang::Zh, TextKey::TitleClearCache) => "清理缓存",

        (Lang::En, TextKey::TitleRollback) => "Full Rollback",
        (Lang::Ru, TextKey::TitleRollback) => "Полный откат",
        (Lang::Zh, TextKey::TitleRollback) => "完全回滚",
    }
}

pub fn format_verdict(lang: Lang, verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Healthy => tr(lang, TextKey::StatusHealthy),
        Verdict::Warning => tr(lang, TextKey::StatusWarning),
        Verdict::Error => tr(lang, TextKey::StatusError),
    }
}

pub fn format_log_status(lang: Lang, status: &ModelLogStatus) -> String {
    match (lang, status) {
        (
            Lang::En,
            ModelLogStatus::ModelResponded {
                minutes_ago: Some(m),
            },
        ) => {
            format!("Model responded ({} min ago)", m)
        }
        (Lang::En, ModelLogStatus::ModelResponded { minutes_ago: None }) => {
            "Model responded (recently)".into()
        }
        (Lang::En, ModelLogStatus::RegionBlockedIp400) => {
            "HTTP 400 — Exit IP region unsupported".into()
        }
        (Lang::En, ModelLogStatus::AccountIneligible403) => {
            "HTTP 403 — Account ineligible (client patch needed)".into()
        }
        (Lang::En, ModelLogStatus::ProxyBadGateway502) => {
            "HTTP 502 Bad Gateway — Stale AG_LS_PROXY conflict".into()
        }
        (Lang::En, ModelLogStatus::NetworkOrDnsError) => "Network / DNS error".into(),
        (Lang::En, ModelLogStatus::HealedAwaitingRestart) => {
            "Fixed — restart Antigravity and send a request to verify".into()
        }
        (Lang::En, ModelLogStatus::NoRecentActivity) => "No recent model activity".into(),

        (Lang::Ru, _) => status.to_string(),

        (
            Lang::Zh,
            ModelLogStatus::ModelResponded {
                minutes_ago: Some(m),
            },
        ) => {
            format!("模型正常响应（{} 分钟前）", m)
        }
        (Lang::Zh, ModelLogStatus::ModelResponded { minutes_ago: None }) => {
            "模型正常响应（刚刚）".into()
        }
        (Lang::Zh, ModelLogStatus::RegionBlockedIp400) => {
            "HTTP 400 — 当前出口 IP 地区不受支持".into()
        }
        (Lang::Zh, ModelLogStatus::AccountIneligible403) => {
            "HTTP 403 — 账号地区受限（需应用客户端补丁）".into()
        }
        (Lang::Zh, ModelLogStatus::ProxyBadGateway502) => {
            "HTTP 502 Bad Gateway — AG_LS_PROXY 代理冲突".into()
        }
        (Lang::Zh, ModelLogStatus::NetworkOrDnsError) => "网络或 DNS 错误".into(),
        (Lang::Zh, ModelLogStatus::HealedAwaitingRestart) => {
            "已修复 — 请重启 Antigravity 并发送请求以验证".into()
        }
        (Lang::Zh, ModelLogStatus::NoRecentActivity) => "暂无近期模型活动".into(),
    }
}

pub fn format_log_recommendation(lang: Lang, status: &ModelLogStatus) -> String {
    match (lang, status) {
        (Lang::Ru, _) => crate::diagnostics::log_watcher::recommendation_for(status),
        (Lang::En, ModelLogStatus::ModelResponded { .. }) => {
            "Model is responding normally; no action needed.".into()
        }
        (Lang::En, ModelLogStatus::RegionBlockedIp400) => {
            "Switch your VPN/proxy server to the US, Europe, or another clean region.".into()
        }
        (Lang::En, ModelLogStatus::AccountIneligible403) => {
            "Apply the client patch and clear session cache, then restart Antigravity.".into()
        }
        (Lang::En, ModelLogStatus::ProxyBadGateway502) => {
            "Stale AG_LS_PROXY detected (502 Bad Gateway). Run 'Fix Automatically' and restart Antigravity.".into()
        }
        (Lang::En, ModelLogStatus::NetworkOrDnsError) => {
            "Run 'Fix Automatically' to resolve DNS or network issues.".into()
        }
        (Lang::En, ModelLogStatus::HealedAwaitingRestart) => {
            "Restart Antigravity and send a chat prompt to confirm model connectivity.".into()
        }
        (Lang::En, ModelLogStatus::NoRecentActivity) => {
            "No recent model calls found in logs. Send a prompt in Antigravity and refresh.".into()
        }
        (Lang::Zh, ModelLogStatus::ModelResponded { .. }) => {
            "模型响应正常，无需额外操作。".into()
        }
        (Lang::Zh, ModelLogStatus::RegionBlockedIp400) => {
            "请将 VPN/代理节点切换至美国、欧洲或其他受支持地区。".into()
        }
        (Lang::Zh, ModelLogStatus::AccountIneligible403) => {
            "请应用客户端补丁并清理会话缓存，然后重启 Antigravity。".into()
        }
        (Lang::Zh, ModelLogStatus::ProxyBadGateway502) => {
            "检测到 AG_LS_PROXY 代理冲突 (502 Bad Gateway)，请点击“自动修复”并重启 Antigravity。".into()
        }
        (Lang::Zh, ModelLogStatus::NetworkOrDnsError) => {
            "请点击“自动修复”以解决 DNS 或网络问题。".into()
        }
        (Lang::Zh, ModelLogStatus::HealedAwaitingRestart) => {
            "请重启 Antigravity 并发送聊天请求，以确认模型工作正常。".into()
        }
        (Lang::Zh, ModelLogStatus::NoRecentActivity) => {
            "日志中暂无近期模型记录，请在 Antigravity 中发送请求后刷新。".into()
        }
    }
}

pub fn format_verdict_reason(lang: Lang, rep: &crate::diagnostics::e2e::E2eReport) -> String {
    if lang == Lang::Ru {
        return rep.reason.clone();
    }
    match (lang, rep.verdict) {
        (Lang::En, Verdict::Healthy) => {
            "All 5 checks passed: DNS, TLS to Google ESF, exit route, and client patch are healthy."
                .into()
        }
        (Lang::Zh, Verdict::Healthy) => {
            "全部 5 项检查通过：DNS、Google ESF TLS、出口路由与客户端补丁均正常。".into()
        }
        (Lang::En, _) if !rep.dns_check.system_ok && rep.dns_check.nrpt_conflict_detected => {
            if cfg!(target_os = "linux") {
                "Linux system resolver cannot resolve Google API due to a systemd-resolved/hosts conflict.".into()
            } else {
                "Windows system resolver cannot resolve Google API due to an NRPT conflict.".into()
            }
        }
        (Lang::Zh, _) if !rep.dns_check.system_ok && rep.dns_check.nrpt_conflict_detected => {
            if cfg!(target_os = "linux") {
                "由于 systemd-resolved/hosts 规则冲突，Linux 系统 DNS 无法解析 Google API。".into()
            } else {
                "由于 NRPT 规则冲突，Windows 系统 DNS 无法解析 Google API。".into()
            }
        }
        (Lang::En, _) if !rep.tls_check.ok => {
            format!(
                "TLS/HTTPS connection to Google API failed: {}",
                rep.tls_check.error.as_deref().unwrap_or("unknown error")
            )
        }
        (Lang::Zh, _) if !rep.tls_check.ok => {
            format!(
                "连接 Google API 的 TLS/HTTPS 失败：{}",
                rep.tls_check.error.as_deref().unwrap_or("未知错误")
            )
        }
        (Lang::En, _) if rep.patch_and_conflicts.binaries.is_empty() => {
            if cfg!(target_os = "linux") {
                "Antigravity binaries (language_server / agy) were not found.".into()
            } else {
                "Antigravity binaries (language_server / agy.exe) were not found.".into()
            }
        }
        (Lang::Zh, _) if rep.patch_and_conflicts.binaries.is_empty() => {
            if cfg!(target_os = "linux") {
                "未找到 Antigravity 可执行文件 (language_server / agy)。".into()
            } else {
                "未找到 Antigravity 可执行文件 (language_server / agy.exe)。".into()
            }
        }
        (Lang::En, _)
            if rep
                .patch_and_conflicts
                .binaries
                .iter()
                .any(|b| b.status == discovery::SigStatus::Original) =>
        {
            "Antigravity client is not patched yet (Original status — HTTP 403 possible).".into()
        }
        (Lang::Zh, _)
            if rep
                .patch_and_conflicts
                .binaries
                .iter()
                .any(|b| b.status == discovery::SigStatus::Original) =>
        {
            "Antigravity 客户端尚未打补丁（Original 状态 — 可能触发 403 地区限制）。".into()
        }
        (Lang::En, _) if !rep.patch_and_conflicts.conflicts.is_empty() => {
            format!(
                "Potential system conflicts detected ({}).",
                rep.patch_and_conflicts.conflicts.len()
            )
        }
        (Lang::Zh, _) if !rep.patch_and_conflicts.conflicts.is_empty() => {
            format!(
                "检测到系统冲突（{} 项）。",
                rep.patch_and_conflicts.conflicts.len()
            )
        }
        (Lang::En, _) if rep.exit_ip.country.as_deref() == Some("RU") => {
            "Exit IP resolves to Russia (RU) — API will reject with HTTP 400.".into()
        }
        (Lang::Zh, _) if rep.exit_ip.country.as_deref() == Some("RU") => {
            "出口 IP 位于俄罗斯 (RU) — 服务器将返回 HTTP 400 错误。".into()
        }
        (Lang::En, _) if rep.exit_ip.ipv6_inconsistent => {
            "DNS returns AAAA records while working IPv6 tunnel is missing.".into()
        }
        (Lang::Zh, _) if rep.exit_ip.ipv6_inconsistent => {
            "DNS 返回了 AAAA 记录，但缺少可用的 IPv6 通道。".into()
        }
        _ => rep.reason.clone(),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_translations_non_empty_for_en_ru_zh() {
        for &key in TextKey::ALL {
            for lang in [Lang::En, Lang::Ru, Lang::Zh] {
                let s = tr(lang, key);
                assert!(
                    !s.trim().is_empty(),
                    "Empty translation for {:?} in {:?}",
                    key,
                    lang
                );
            }
        }
    }

    #[test]
    fn test_lang_code_roundtrip() {
        assert_eq!(Lang::from_code("en"), Some(Lang::En));
        assert_eq!(Lang::from_code("RU"), Some(Lang::Ru));
        assert_eq!(Lang::from_code("zh"), Some(Lang::Zh));
        assert_eq!(Lang::from_code("fr"), None);
    }

    #[test]
    fn test_locale_string_detection() {
        assert_eq!(detect_lang_from_locale_str("ru_RU.UTF-8"), Lang::Ru);
        assert_eq!(detect_lang_from_locale_str("zh_CN.UTF-8"), Lang::Zh);
        assert_eq!(detect_lang_from_locale_str("en_US.UTF-8"), Lang::En);
    }
}
