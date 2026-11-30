use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::discovery;
use crate::net::detector;

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModelLogStatus {
    ModelResponded { minutes_ago: Option<u64> },
    RegionBlockedIp400,
    AccountIneligible403,
    ProxyBadGateway502,
    NetworkOrDnsError,
    HealedAwaitingRestart,
    NoRecentActivity,
}

#[derive(Debug, Clone)]
pub struct LogObservation {
    pub status: ModelLogStatus,
    pub log_file: Option<PathBuf>,
    pub recommendation: String,
}

impl std::fmt::Display for ModelLogStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ModelResponded {
                minutes_ago: Some(m),
            } => {
                write!(f, "ModelResponded ({} мин. назад)", m)
            }
            Self::ModelResponded { minutes_ago: None } => {
                write!(f, "ModelResponded (недавно)")
            }
            Self::RegionBlockedIp400 => {
                write!(f, "RegionBlockedIp400 (HTTP 400 — IP не поддерживается)")
            }
            Self::AccountIneligible403 => {
                write!(
                    f,
                    "AccountIneligible403 (HTTP 403 — аккаунт заблокирован по региону)"
                )
            }
            Self::ProxyBadGateway502 => {
                write!(
                    f,
                    "ProxyBadGateway502 (HTTP 502 Bad Gateway — конфликт AG_LS_PROXY)"
                )
            }
            Self::NetworkOrDnsError => {
                write!(f, "NetworkOrDnsError (ошибка DNS/сети)")
            }
            Self::HealedAwaitingRestart => {
                write!(
                    f,
                    "Исправлено — перезапустите Antigravity и отправьте запрос для проверки"
                )
            }
            Self::NoRecentActivity => {
                write!(f, "NoRecentActivity (свежих событий нет)")
            }
        }
    }
}

const TAIL_BYTES: u64 = 64 * 1024;

// ---------------------------------------------------------------------------
// Log discovery & passive tail reading
// ---------------------------------------------------------------------------

/// Find candidate Antigravity log directories and inspect the most recent log tail.
pub fn inspect_latest_logs() -> LogObservation {
    let mut dirs = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            dirs.push(PathBuf::from(appdata).join("Antigravity").join("logs"));
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            dirs.push(PathBuf::from(local).join("Antigravity"));
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        let home = std::env::var("HOME").ok().filter(|s| !s.trim().is_empty());
        let config_dir = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| PathBuf::from(h).join(".config")));
        let data_dir = std::env::var("XDG_DATA_HOME")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| PathBuf::from(h).join(".local/share")));

        if let Some(cfg) = config_dir {
            dirs.push(cfg.join("Antigravity").join("logs"));
            dirs.push(cfg.join("antigravity").join("logs"));
        }
        if let Some(data) = data_dir {
            dirs.push(data.join("Antigravity"));
            dirs.push(data.join("antigravity"));
        }
        if let Some(h) = home {
            dirs.push(PathBuf::from(h).join(".cache/Antigravity/logs"));
        }
    }

    inspect_logs_in_dirs(&dirs)
}

/// Inspect logs across given directories, preferring the newest `.log` mentioning
/// `language_server` or `Antigravity` in its path or tail.
pub fn inspect_logs_in_dirs(dirs: &[PathBuf]) -> LogObservation {
    let last_heal_ts = discovery::get_last_heal_ts();
    let ag_ls_proxy_present = has_active_ag_ls_proxy();
    inspect_logs_in_dirs_with_context(dirs, last_heal_ts, ag_ls_proxy_present)
}

fn has_active_ag_ls_proxy() -> bool {
    detector::read_user_env("AG_LS_PROXY").is_some()
        || detector::read_machine_env("AG_LS_PROXY").is_some()
        || std::env::var("AG_LS_PROXY")
            .ok()
            .is_some_and(|s| !s.trim().is_empty())
}

/// Inspect logs across given directories with explicit heal timestamp / proxy context.
pub fn inspect_logs_in_dirs_with_context(
    dirs: &[PathBuf],
    last_heal_ts: Option<u64>,
    ag_ls_proxy_present: bool,
) -> LogObservation {
    let candidates = collect_logs_sorted(dirs);
    if candidates.is_empty() {
        return LogObservation {
            status: ModelLogStatus::NoRecentActivity,
            log_file: None,
            recommendation: recommendation_for(&ModelLogStatus::NoRecentActivity),
        };
    }

    // Prefer the most recent log whose path or tail mentions language_server / antigravity / cloudcode
    // and preferably contains a recognizable model/network event.
    let mut fallback: Option<(PathBuf, SystemTime, String)> = None;

    for (path, mtime) in candidates {
        let Ok(tail) = read_tail_in_memory(&path, TAIL_BYTES) else {
            continue;
        };
        let path_lower = path.to_string_lossy().to_ascii_lowercase();
        let tail_lower = tail.to_ascii_lowercase();
        let mentions_target = path_lower.contains("language_server")
            || path_lower.contains("antigravity")
            || tail_lower.contains("language_server")
            || tail_lower.contains("antigravity")
            || tail_lower.contains("cloudcode");

        if mentions_target {
            let age_min = SystemTime::now()
                .duration_since(mtime)
                .ok()
                .map(|d| d.as_secs() / 60);
            let raw_status = classify_log_tail(&tail, age_min);
            if raw_status != ModelLogStatus::NoRecentActivity {
                let mtime_secs = mtime.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
                let status = adjust_status_after_heal(
                    raw_status,
                    mtime_secs,
                    last_heal_ts,
                    ag_ls_proxy_present,
                );
                return LogObservation {
                    recommendation: recommendation_for(&status),
                    status,
                    log_file: Some(path),
                };
            }
            if fallback.is_none() {
                fallback = Some((path, mtime, tail));
            }
        } else if fallback.is_none() {
            fallback = Some((path, mtime, tail));
        }
    }

    if let Some((path, mtime, tail)) = fallback {
        let age_min = SystemTime::now()
            .duration_since(mtime)
            .ok()
            .map(|d| d.as_secs() / 60);
        let raw_status = classify_log_tail(&tail, age_min);
        let mtime_secs = mtime.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
        let status =
            adjust_status_after_heal(raw_status, mtime_secs, last_heal_ts, ag_ls_proxy_present);
        return LogObservation {
            recommendation: recommendation_for(&status),
            status,
            log_file: Some(path),
        };
    }

    LogObservation {
        status: ModelLogStatus::NoRecentActivity,
        log_file: None,
        recommendation: recommendation_for(&ModelLogStatus::NoRecentActivity),
    }
}

/// Downgrade old error records in `language_server.log` when Self-Heal already ran
/// more recently than the log file, or when a stale 502 error remains after `AG_LS_PROXY` was cleared.
pub fn adjust_status_after_heal(
    status: ModelLogStatus,
    log_mtime_secs: Option<u64>,
    last_heal_ts: Option<u64>,
    ag_ls_proxy_present: bool,
) -> ModelLogStatus {
    let is_error = matches!(
        status,
        ModelLogStatus::ProxyBadGateway502
            | ModelLogStatus::AccountIneligible403
            | ModelLogStatus::RegionBlockedIp400
            | ModelLogStatus::NetworkOrDnsError
    );
    if !is_error {
        return status;
    }

    let log_is_older_than_heal = match (log_mtime_secs, last_heal_ts) {
        (Some(log_ts), Some(heal_ts)) => log_ts <= heal_ts,
        _ => false,
    };

    if log_is_older_than_heal
        || (status == ModelLogStatus::ProxyBadGateway502 && !ag_ls_proxy_present)
    {
        return ModelLogStatus::HealedAwaitingRestart;
    }

    status
}

fn collect_logs_sorted(dirs: &[PathBuf]) -> Vec<(PathBuf, SystemTime)> {
    let mut all = Vec::new();
    for dir in dirs {
        if dir.is_dir() {
            collect_logs_recursive(dir, 0, &mut all);
        }
    }
    all.sort_by_key(|a| std::cmp::Reverse(a.1));
    all.truncate(32);
    all
}

fn collect_logs_recursive(dir: &Path, depth: u8, out: &mut Vec<(PathBuf, SystemTime)>) {
    if depth > 8 {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        if ft.is_dir() {
            collect_logs_recursive(&path, depth + 1, out);
        } else if ft.is_file() {
            let name = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if name.ends_with(".log") {
                if let Ok(mtime) = entry.metadata().and_then(|m| m.modified()) {
                    out.push((path, mtime));
                }
            }
        }
    }
}

fn read_tail_in_memory(path: &Path, max_bytes: u64) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    if len > max_bytes {
        file.seek(SeekFrom::End(-(max_bytes as i64)))?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

// ---------------------------------------------------------------------------
// Pure log tail classifier (testable, never stores/returns raw log lines)
// ---------------------------------------------------------------------------

/// Classify the most recent relevant event from a log tail (scanning bottom-up).
pub fn classify_log_tail(tail: &str, fallback_minutes_ago: Option<u64>) -> ModelLogStatus {
    for raw_line in tail.lines().rev() {
        let lower = raw_line.to_ascii_lowercase();
        if lower.trim().is_empty() {
            continue;
        }

        // 1. Account ineligible (403)
        if lower.contains("user is ineligible")
            || lower.contains("location_not_eligible")
            || (has_http_code(&lower, "403")
                && (lower.contains("ineligible")
                    || lower.contains("googleapis")
                    || lower.contains("cloudcode")))
        {
            return ModelLogStatus::AccountIneligible403;
        }

        // 2. Region blocked IP (400)
        if lower.contains("user location is not supported")
            || lower.contains("failed_precondition")
            || (has_http_code(&lower, "400")
                && (lower.contains("location")
                    || lower.contains("precondition")
                    || lower.contains("region")))
        {
            return ModelLogStatus::RegionBlockedIp400;
        }

        // 2.5 Proxy 502 Bad Gateway (stale AG_LS_PROXY conflict)
        if lower.contains("bad gateway")
            || (has_http_code(&lower, "502")
                && (lower.contains("connect")
                    || lower.contains("googleapis")
                    || lower.contains("proxy")
                    || lower.contains("cloudcode")))
        {
            return ModelLogStatus::ProxyBadGateway502;
        }

        // 3. Network / DNS errors
        if lower.contains("could not resolve host")
            || lower.contains("unexpected eof")
            || lower.contains("eof")
            || lower.contains("connection refused")
            || lower.contains("timed out")
            || lower.contains("i/o timeout")
            || lower.contains("no such host")
            || lower.contains("dial tcp")
            || (lower.contains("timeout")
                && (lower.contains("http")
                    || lower.contains("grpc")
                    || lower.contains("request")
                    || lower.contains("googleapis")))
        {
            return ModelLogStatus::NetworkOrDnsError;
        }

        // 4. Successful model response (200)
        if is_model_success_line(&lower) {
            return ModelLogStatus::ModelResponded {
                minutes_ago: fallback_minutes_ago,
            };
        }
    }

    ModelLogStatus::NoRecentActivity
}

fn has_http_code(lower: &str, code: &str) -> bool {
    lower.contains(&format!(" {} ", code))
        || lower.contains(&format!("status={}", code))
        || lower.contains(&format!("status: {}", code))
        || lower.contains(&format!("code={}", code))
        || lower.contains(&format!("code: {}", code))
        || lower.contains(&format!("http {}", code))
        || lower.contains(&format!("({}", code))
}

fn is_model_success_line(lower: &str) -> bool {
    if lower.contains("model responded")
        || lower.contains("streamgeneratecontent") && has_http_code(lower, "200")
    {
        return true;
    }
    has_http_code(lower, "200")
        && (lower.contains("generatecontent")
            || lower.contains("cloudcode")
            || lower.contains("language_server")
            || lower.contains("model")
            || lower.contains("completion"))
}

pub fn recommendation_for(status: &ModelLogStatus) -> String {
    match status {
        ModelLogStatus::ModelResponded { .. } => {
            "Модель отвечает штатно, дополнительных действий не требуется.".into()
        }
        ModelLogStatus::RegionBlockedIp400 => {
            "Смените узел в вашем VPN / прокси на США или другой чистый регион (текущий IP отклонён сервером).".into()
        }
        ModelLogStatus::AccountIneligible403 => {
            "Примените патч клиента (`patch` или `fix`) и очистите кэш сессий (`clear-cache`).".into()
        }
        ModelLogStatus::ProxyBadGateway502 => {
            "Обнаружен конфликт локального прокси / AG_LS_PROXY (502 Bad Gateway). Запустите «Исправить автоматически» и перезапустите Antigravity.".into()
        }
        ModelLogStatus::NetworkOrDnsError => {
            "Запустите автопочинку `antigravity-unlocker-pro fix` для устранения проблем DNS/сети.".into()
        }
        ModelLogStatus::HealedAwaitingRestart => {
            "Перезапустите Antigravity и отправьте новый запрос в чат, чтобы подтвердить работу модели.".into()
        }
        ModelLogStatus::NoRecentActivity => {
            "Свежих событий от модели в логах не найдено. Отправьте запрос в Antigravity и повторите проверку.".into()
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_classify_model_responded() {
        let log = "\
2026-11-26T03:00:00Z INFO startup complete
2026-11-26T03:05:12Z INFO language_server streamGenerateContent status: 200 OK
";
        assert_eq!(
            classify_log_tail(log, Some(3)),
            ModelLogStatus::ModelResponded {
                minutes_ago: Some(3)
            }
        );
    }

    #[test]
    fn test_classify_region_blocked_ip_400() {
        let log = "\
2026-11-26T03:00:00Z INFO language_server request status: 200
2026-11-26T03:10:00Z ERROR HTTP 400 FAILED_PRECONDITION: User location is not supported for the API use.
";
        assert_eq!(
            classify_log_tail(log, Some(1)),
            ModelLogStatus::RegionBlockedIp400
        );
    }

    #[test]
    fn test_classify_account_ineligible_403() {
        let log = "\
2026-11-26T03:11:00Z ERROR cloudcode status=403 LOCATION_NOT_ELIGIBLE: User is ineligible for this service
";
        assert_eq!(
            classify_log_tail(log, Some(1)),
            ModelLogStatus::AccountIneligible403
        );
    }

    #[test]
    fn test_classify_network_or_dns_error() {
        let log1 = "2026-11-26T03:12:00Z ERROR dial tcp: lookup daily-cloudcode-pa.googleapis.com: no such host\n";
        assert_eq!(
            classify_log_tail(log1, None),
            ModelLogStatus::NetworkOrDnsError
        );

        let log2 = "2026-11-26T03:12:05Z ERROR Post \"https://daily-cloudcode-pa.googleapis.com\": unexpected EOF\n";
        assert_eq!(
            classify_log_tail(log2, None),
            ModelLogStatus::NetworkOrDnsError
        );

        let log3 = "2026-11-26T03:12:10Z ERROR Could not resolve host: daily-cloudcode-pa.googleapis.com\n";
        assert_eq!(
            classify_log_tail(log3, None),
            ModelLogStatus::NetworkOrDnsError
        );
    }

    #[test]
    fn test_classify_no_recent_activity() {
        let log = "\
2026-11-26T03:00:00Z INFO window opened
2026-11-26T03:00:01Z INFO extension host initialized
";
        assert_eq!(
            classify_log_tail(log, Some(10)),
            ModelLogStatus::NoRecentActivity
        );
        assert_eq!(
            classify_log_tail("", None),
            ModelLogStatus::NoRecentActivity
        );
    }

    #[test]
    fn test_inspect_nested_logs_prefers_language_server_match() {
        let tmp = tempfile::tempdir().unwrap();
        let nested = tmp
            .path()
            .join("20261126T000000")
            .join("window1")
            .join("exthost")
            .join("antigravity");
        std::fs::create_dir_all(&nested).unwrap();

        let ls_log = nested.join("language_server_output.log");
        std::fs::write(
            &ls_log,
            "2026-11-26T03:00:00Z INFO language_server streamGenerateContent status: 200 OK\n",
        )
        .unwrap();

        let obs = inspect_logs_in_dirs_with_context(&[tmp.path().to_path_buf()], None, false);
        assert!(matches!(obs.status, ModelLogStatus::ModelResponded { .. }));
        assert_eq!(obs.log_file.as_deref(), Some(ls_log.as_path()));
    }

    #[test]
    fn test_classify_proxy_bad_gateway_502() {
        let log = "2026-11-26T03:50:00Z ERROR Post \"https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent\": proxyconnect tcp: dial: CONNECT daily-cloudcode-pa.googleapis.com:443: 502 Bad Gateway\n";
        assert_eq!(
            classify_log_tail(log, Some(1)),
            ModelLogStatus::ProxyBadGateway502
        );
    }

    #[test]
    fn test_adjust_status_after_heal_downgrades_stale_errors() {
        // Log older than last_heal_ts -> HealedAwaitingRestart
        assert_eq!(
            adjust_status_after_heal(
                ModelLogStatus::NetworkOrDnsError,
                Some(1000),
                Some(2000),
                false,
            ),
            ModelLogStatus::HealedAwaitingRestart
        );

        // Old 502 Bad Gateway when AG_LS_PROXY is already gone -> HealedAwaitingRestart
        assert_eq!(
            adjust_status_after_heal(ModelLogStatus::ProxyBadGateway502, Some(3000), None, false,),
            ModelLogStatus::HealedAwaitingRestart
        );

        // Fresh 502 error AFTER last_heal_ts with AG_LS_PROXY still set -> stays ProxyBadGateway502
        assert_eq!(
            adjust_status_after_heal(
                ModelLogStatus::ProxyBadGateway502,
                Some(3000),
                Some(2000),
                true,
            ),
            ModelLogStatus::ProxyBadGateway502
        );
    }
}
