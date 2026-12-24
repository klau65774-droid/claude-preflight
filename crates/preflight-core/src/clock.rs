use crate::types::ClockTzReport;
use chrono::{Local, Utc};
use std::time::Duration;
use tokio::net::UdpSocket;

const NTP_UNIX_EPOCH_DELTA: u64 = 2_208_988_800;

pub async fn audit_clock_and_timezone(
    exit_ip_country: Option<&str>,
    exit_ip_timezone: Option<&str>,
    exit_ip_utc_offset_secs: Option<i32>,
    cf_timestamp_secs: Option<f64>,
) -> ClockTzReport {
    let now_utc = Utc::now();
    let local_utc_offset_secs = Local::now().offset().local_minus_utc();
    let windows_timezone = read_windows_timezone_name();
    let local_iana_timezone = iana_time_zone::get_timezone().ok();
    let local_locale = sys_locale::get_locale();

    // Try SNTP first, fall back to Cloudflare Trace timestamp if UDP 123 is blocked
    let (ntp_source, clock_drift_secs) = match query_sntp_offset().await {
        Some((src, drift)) => (Some(src), Some(drift)),
        None => match cf_timestamp_secs {
            Some(cf_ts) => {
                let local_secs = Utc::now().timestamp_millis() as f64 / 1000.0;
                (
                    Some("Cloudflare 探测时间戳".into()),
                    Some(local_secs - cf_ts),
                )
            }
            None => (None, None),
        },
    };

    let offset_diff_hours = exit_ip_utc_offset_secs
        .map(|exit_off| ((local_utc_offset_secs - exit_off) as f64) / 3600.0);

    let timezone_mismatch = match (
        offset_diff_hours,
        local_iana_timezone.as_deref(),
        exit_ip_timezone,
    ) {
        (Some(diff_h), _, _) => diff_h.abs() >= 0.5,
        (None, Some(loc_tz), Some(ext_tz)) => !loc_tz.eq_ignore_ascii_case(ext_tz),
        _ => false,
    };

    let locale_region_mismatch = match (local_locale.as_deref(), exit_ip_country) {
        (Some(loc), Some(country)) => extract_locale_region(loc)
            .map(|r| !r.eq_ignore_ascii_case(country))
            .unwrap_or(false),
        _ => false,
    };

    ClockTzReport {
        local_time_utc: now_utc,
        ntp_source,
        clock_drift_secs,
        windows_timezone,
        local_iana_timezone,
        local_utc_offset_secs,
        local_locale,
        exit_ip_timezone: exit_ip_timezone.map(String::from),
        exit_ip_utc_offset_secs,
        timezone_mismatch,
        offset_diff_hours,
        locale_region_mismatch,
    }
}

async fn query_sntp_offset() -> Option<(String, f64)> {
    let servers = [
        "time.cloudflare.com:123",
        "time.google.com:123",
        "pool.ntp.org:123",
    ];
    for server in servers {
        if let Ok(Some(drift)) =
            tokio::time::timeout(Duration::from_secs(2), sntp_once(server)).await
        {
            return Some((format!("sntp://{}", server), drift));
        }
    }
    None
}

async fn sntp_once(server: &str) -> Option<f64> {
    let socket = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    socket.connect(server).await.ok()?;

    // RFC 4330 SNTP v4 client packet: LI=0, VN=4, Mode=3 -> 0x23
    let mut packet = [0u8; 48];
    packet[0] = 0x23;

    let t0 = Utc::now().timestamp_millis() as f64 / 1000.0;
    socket.send(&packet).await.ok()?;

    let mut resp = [0u8; 48];
    let n = socket.recv(&mut resp).await.ok()?;
    let t3 = Utc::now().timestamp_millis() as f64 / 1000.0;
    if n < 48 {
        return None;
    }

    let secs = u32::from_be_bytes([resp[40], resp[41], resp[42], resp[43]]) as u64;
    let frac = u32::from_be_bytes([resp[44], resp[45], resp[46], resp[47]]) as f64;
    if secs < NTP_UNIX_EPOCH_DELTA {
        return None;
    }

    let ntp_unix = (secs - NTP_UNIX_EPOCH_DELTA) as f64 + (frac / 4_294_967_296.0);
    let local_mid = (t0 + t3) / 2.0;
    Some(local_mid - ntp_unix)
}

pub fn extract_locale_region(locale: &str) -> Option<String> {
    // e.g. "zh-CN", "en_US", "zh-Hans-CN" -> last 2-letter ASCII alpha subtag
    locale
        .split(['-', '_'])
        .skip(1)
        .filter(|part| part.len() == 2 && part.chars().all(|c| c.is_ascii_alphabetic()))
        .last()
        .map(|s| s.to_uppercase())
}

fn clean_tz_label(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\0')
}

fn is_usable_tz_label(s: &str) -> bool {
    let trimmed = clean_tz_label(s);
    !trimmed.is_empty() && !trimmed.starts_with('@')
}

fn contains_cjk(s: &str) -> bool {
    s.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
}

/// 选择适合中文界面展示的 Windows 时区名称：
/// 过滤掉 `@tzres.dll,-602` 这类 MUI 资源间接引用；若任一候选包含中文，则优先选择中文名称
/// （依次检查 `Time Zones\<key>\Std`、`TimeZoneInformation\StandardName`、`Time Zones\<key>\Display`、`TimeZoneKeyName`），
/// 否则在纯英文系统上按同样顺序回退到首个可用的非 MUI 名称。
pub fn select_windows_timezone_display(
    key_name: Option<&str>,
    tz_std: Option<&str>,
    tz_display: Option<&str>,
    info_standard_name: Option<&str>,
) -> Option<String> {
    let candidates = [tz_std, info_standard_name, tz_display, key_name];
    for candidate in candidates {
        if let Some(val) = candidate.map(clean_tz_label) {
            if is_usable_tz_label(val) && contains_cjk(val) {
                return Some(val.to_string());
            }
        }
    }
    for candidate in candidates {
        if let Some(val) = candidate.map(clean_tz_label) {
            if is_usable_tz_label(val) {
                return Some(val.to_string());
            }
        }
    }
    None
}

#[cfg(windows)]
fn read_windows_timezone_name() -> Option<String> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    use winreg::RegKey;

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation")
        .ok()?;
    let key_name = key
        .get_value::<String, _>("TimeZoneKeyName")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let info_standard_name = key
        .get_value::<String, _>("StandardName")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let (tz_std, tz_display) = if let Some(ref tz_key) = key_name {
        let tz_path = format!(
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Time Zones\{}",
            tz_key
        );
        if let Ok(tz_subkey) = hklm.open_subkey(&tz_path) {
            (
                tz_subkey
                    .get_value::<String, _>("Std")
                    .ok()
                    .filter(|s| !s.trim().is_empty()),
                tz_subkey
                    .get_value::<String, _>("Display")
                    .ok()
                    .filter(|s| !s.trim().is_empty()),
            )
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };

    select_windows_timezone_display(
        key_name.as_deref(),
        tz_std.as_deref(),
        tz_display.as_deref(),
        info_standard_name.as_deref(),
    )
}

#[cfg(not(windows))]
fn read_windows_timezone_name() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_locale_region_correctly() {
        assert_eq!(extract_locale_region("zh-CN").as_deref(), Some("CN"));
        assert_eq!(extract_locale_region("zh-Hans-CN").as_deref(), Some("CN"));
        assert_eq!(extract_locale_region("en_US").as_deref(), Some("US"));
        assert_eq!(extract_locale_region("ja-JP").as_deref(), Some("JP"));
        assert_eq!(extract_locale_region("en"), None);
    }

    #[test]
    fn selects_localized_windows_timezone_and_skips_mui_refs() {
        // 典型中文 Windows：StandardName 是 @tzres.dll 资源引用，Time Zones\Std 为中文名称
        assert_eq!(
            select_windows_timezone_display(
                Some("Taipei Standard Time"),
                Some("台北标准时间"),
                Some("(UTC+08:00) 台北"),
                Some("@tzres.dll,-602"),
            )
            .as_deref(),
            Some("台北标准时间")
        );

        // Std 缺失时跳过 @tzres.dll，回退到 Display
        assert_eq!(
            select_windows_timezone_display(
                Some("China Standard Time"),
                None,
                Some("(UTC+08:00) 北京，重庆，香港特别行政区，乌鲁木齐"),
                Some("@tzres.dll,-112"),
            )
            .as_deref(),
            Some("(UTC+08:00) 北京，重庆，香港特别行政区，乌鲁木齐")
        );

        // 非 MUI 的 StandardName 可用时优先于英文 key_name
        assert_eq!(
            select_windows_timezone_display(
                Some("China Standard Time"),
                None,
                None,
                Some("中国标准时间"),
            )
            .as_deref(),
            Some("中国标准时间")
        );

        // 即使 Std 是英文，只要其他可用字段提供中文名称，仍应优先展示中文
        assert_eq!(
            select_windows_timezone_display(
                Some("China Standard Time"),
                Some("China Standard Time"),
                Some("(UTC+08:00) 北京，重庆，香港特别行政区，乌鲁木齐"),
                Some("中国标准时间"),
            )
            .as_deref(),
            Some("中国标准时间")
        );

        // 全部本地化字段不可用时回退到 TimeZoneKeyName
        assert_eq!(
            select_windows_timezone_display(
                Some("Tokyo Standard Time"),
                Some("@tzres.dll,-202"),
                Some("   "),
                Some("@tzres.dll,-202"),
            )
            .as_deref(),
            Some("Tokyo Standard Time")
        );

        assert_eq!(
            select_windows_timezone_display(None, None, None, None),
            None
        );
    }

    #[cfg(windows)]
    #[test]
    fn reads_live_windows_timezone_without_mui_placeholder() {
        let tz = read_windows_timezone_name().expect("Windows registry should expose timezone");
        assert!(!tz.trim().is_empty());
        assert!(
            !tz.starts_with('@'),
            "must not expose raw MUI resource string: {}",
            tz
        );
    }
}
