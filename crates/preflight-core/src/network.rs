use crate::config::AppConfig;
use crate::mihomo::{ClashVergeDiscoveredConfig, MihomoRuntimeConfig};
use crate::types::{AdapterStatus, NetworkHygieneReport};
use anyhow::{anyhow, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::net::{lookup_host, TcpStream};

pub async fn audit_network_hygiene(
    cfg: &AppConfig,
    discovered: &ClashVergeDiscoveredConfig,
    mihomo_runtime: Option<&MihomoRuntimeConfig>,
) -> NetworkHygieneReport {
    let mixed_port = cfg
        .mixed_port_override
        .or_else(|| mihomo_runtime.map(|r| r.mixed_port).filter(|&p| p > 0))
        .or(discovered.mixed_port)
        .unwrap_or(7897);

    let tun_enabled_in_mihomo = mihomo_runtime
        .map(|r| r.tun.enable)
        .or(discovered.enable_tun_mode);

    let mixed_port_listening = check_tcp_listening(mixed_port).await;
    let (system_proxy_enabled, system_proxy_server, system_proxy_override) =
        read_windows_system_proxy();
    let adapters = inspect_network_adapters();

    let tun_adapter = adapters.iter().find(|a| a.is_tun && a.is_up);
    let tun_adapter_up = tun_adapter.is_some();
    let tun_adapter_name = tun_adapter.map(|a| format!("{} ({})", a.name, a.description));

    let active_conflicting_vpns: Vec<String> = adapters
        .iter()
        .filter(|a| a.is_conflicting_vpn && a.is_up)
        .map(|a| format!("{} ({})", a.name, a.description))
        .collect();
    let inactive_conflicting_vpns: Vec<String> = adapters
        .iter()
        .filter(|a| a.is_conflicting_vpn && !a.is_up)
        .map(|a| format!("{} ({})", a.name, a.description))
        .collect();

    let has_global_ipv6_address = adapters.iter().any(|a| {
        a.is_up
            && !a.is_tun
            && a.ipv6_addrs.iter().any(|ip| {
                ip.parse::<Ipv6Addr>()
                    .map(is_global_unicast_v6)
                    .unwrap_or(false)
            })
    });

    // Local DNS / Fake-IP verification
    let dns_enhanced_mode = discovered.dns_enhanced_mode.clone();
    let claude_dns_resolved_ips = resolve_local_dns("claude.ai").await;
    let fake_ip_active = claude_dns_resolved_ips.iter().any(|ip| is_fake_ip_v4(ip));

    let expect_fake_ip = dns_enhanced_mode
        .as_deref()
        .map(|m| m.eq_ignore_ascii_case("fake-ip"))
        .unwrap_or(false);

    let mut dns_leak_suspected = false;
    let dns_detail = if claude_dns_resolved_ips.is_empty() {
        if tun_adapter_up {
            dns_leak_suspected = true;
            "尽管 TUN 模式已启用，本机解析 claude.ai 的 DNS 仍然失败。".to_string()
        } else {
            "本机 DNS 未返回 claude.ai 地址（走 HTTP 代理的应用将由代理端解析）。".to_string()
        }
    } else if fake_ip_active {
        format!(
            "Mihomo Fake-IP 正常生效：claude.ai 解析为 {}（198.18.0.0/16）。",
            claude_dns_resolved_ips.join(", ")
        )
    } else if expect_fake_ip && tun_adapter_up {
        dns_leak_suspected = true;
        format!(
            "已配置 dns.enhanced-mode=fake-ip 且 TUN 运行中，预期解析到 198.18.x.x，但 claude.ai 实际解析为 {}（可能存在 DNS 劫持绕过或 Windows 旧缓存未刷新）。",
            claude_dns_resolved_ips.join(", ")
        )
    } else {
        // Check if system adapter DNS points exclusively to domestic CN DNS servers without TUN
        let cn_dns: Vec<String> = adapters
            .iter()
            .filter(|a| a.is_up && !a.is_tun)
            .flat_map(|a| a.dns_servers.iter().cloned())
            .filter(|d| is_known_cn_dns(d))
            .collect();
        if !tun_adapter_up && !cn_dns.is_empty() {
            dns_leak_suspected = true;
            format!(
                "TUN 未开启，且 claude.ai 通过国内 DNS（{}）在本机解析为 {}。",
                cn_dns.join(", "),
                claude_dns_resolved_ips.join(", ")
            )
        } else {
            format!(
                "claude.ai 本机解析为 {}（DNS 增强模式：{}）。",
                claude_dns_resolved_ips.join(", "),
                dns_enhanced_mode.as_deref().unwrap_or("未知")
            )
        }
    };

    let (proxy_env_vars, proxy_env_conflicts) = inspect_proxy_env_vars(mixed_port);

    NetworkHygieneReport {
        tun_enabled_in_mihomo,
        tun_adapter_up,
        tun_adapter_name,
        system_proxy_enabled,
        system_proxy_server,
        system_proxy_override,
        mixed_port,
        mixed_port_listening,
        dns_enhanced_mode,
        claude_dns_resolved_ips,
        fake_ip_active,
        dns_leak_suspected,
        dns_detail,
        proxy_env_vars,
        proxy_env_conflicts,
        adapters,
        active_conflicting_vpns,
        inactive_conflicting_vpns,
        has_global_ipv6_address,
    }
}

async fn check_tcp_listening(port: u16) -> bool {
    let addr = format!("127.0.0.1:{}", port);
    tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(&addr))
        .await
        .map(|r| r.is_ok())
        .unwrap_or(false)
}

async fn resolve_local_dns(domain: &str) -> Vec<String> {
    let target = format!("{}:443", domain);
    let resolved =
        match tokio::time::timeout(Duration::from_secs(3), lookup_host(target.as_str())).await {
            Ok(Ok(iter)) => {
                let mut ips: Vec<String> = iter.map(|sa| sa.ip().to_string()).collect();
                ips.sort();
                ips.dedup();
                ips
            }
            _ => Vec::new(),
        };
    resolved
}

pub fn is_fake_ip_v4(ip_str: &str) -> bool {
    match ip_str.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            let oct = v4.octets();
            // RFC 2544 benchmarking range 198.18.0.0/15 (198.18.x.x - 198.19.x.x) used by Clash/Mihomo fake-ip
            oct[0] == 198 && (oct[1] == 18 || oct[1] == 19)
        }
        _ => false,
    }
}

fn is_global_unicast_v6(ip: Ipv6Addr) -> bool {
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && (ip.segments()[0] & 0xffc0) != 0xfe80 // not link-local
        && (ip.segments()[0] & 0xfe00) != 0xfc00 // not ULA fc00::/7
}

fn is_known_cn_dns(ip: &str) -> bool {
    matches!(
        ip.trim(),
        "223.5.5.5"
            | "223.6.6.6"
            | "119.29.29.29"
            | "114.114.114.114"
            | "114.114.115.115"
            | "180.76.76.76"
            | "1.2.4.8"
    )
}

#[cfg(windows)]
fn read_windows_system_proxy() -> (bool, Option<String>, Option<String>) {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(key) = hkcu.open_subkey(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings")
    else {
        return (false, None, None);
    };
    let enable: u32 = key.get_value("ProxyEnable").unwrap_or(0);
    let server: Option<String> = key
        .get_value::<String, _>("ProxyServer")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let override_list: Option<String> = key
        .get_value::<String, _>("ProxyOverride")
        .ok()
        .filter(|s| !s.trim().is_empty());
    (enable != 0, server, override_list)
}

#[cfg(not(windows))]
fn read_windows_system_proxy() -> (bool, Option<String>, Option<String>) {
    (false, None, None)
}

#[cfg(windows)]
fn inspect_network_adapters() -> Vec<AdapterStatus> {
    let Ok(raw_adapters) = ipconfig::get_adapters() else {
        return Vec::new();
    };

    raw_adapters
        .into_iter()
        .map(|a| {
            let name = a.friendly_name().to_string();
            let description = a.description().to_string();
            let is_up = matches!(a.oper_status(), ipconfig::OperStatus::IfOperStatusUp);
            let combined = format!("{} {}", name, description).to_lowercase();

            let is_tun = combined.contains("mihomo")
                || combined.contains("meta tunnel")
                || combined.contains("clash")
                || combined.contains("sing-box");

            let is_conflicting_vpn = !is_tun && is_vpn_adapter_name(&combined);

            let mut ipv4_addrs = Vec::new();
            let mut ipv6_addrs = Vec::new();
            for ip in a.ip_addresses() {
                match ip {
                    IpAddr::V4(v4) if *v4 != Ipv4Addr::LOCALHOST => ipv4_addrs.push(v4.to_string()),
                    IpAddr::V6(v6) if !v6.is_loopback() => ipv6_addrs.push(v6.to_string()),
                    _ => {}
                }
            }
            let dns_servers = a.dns_servers().iter().map(|ip| ip.to_string()).collect();

            AdapterStatus {
                name,
                description,
                is_up,
                is_tun,
                is_conflicting_vpn,
                ipv4_addrs,
                ipv6_addrs,
                dns_servers,
            }
        })
        .collect()
}

#[cfg(not(windows))]
fn inspect_network_adapters() -> Vec<AdapterStatus> {
    Vec::new()
}

pub fn is_vpn_adapter_name(combined_lower: &str) -> bool {
    const VPN_MARKERS: &[&str] = &[
        "surfshark",
        "openvpn",
        "letstap",
        "tap-windows",
        "wireguard",
        "nordlynx",
        "nordvpn",
        "expressvpn",
        "mullvad",
        "tailscale",
        "zerotier",
        "cisco anyconnect",
        "fortinet",
        "globalprotect",
        "protonvpn",
        "cloudflare warp",
        "v2rayn",
        "shadowsocks",
    ];
    VPN_MARKERS.iter().any(|m| combined_lower.contains(m))
}

pub fn inspect_proxy_env_vars(expected_mixed_port: u16) -> (Vec<(String, String)>, Vec<String>) {
    let vars_to_check = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
    ];
    let mut found = Vec::new();
    let mut conflicts = Vec::new();

    for name in vars_to_check {
        if let Ok(val) = std::env::var(name) {
            if val.trim().is_empty() {
                continue;
            }
            found.push((name.to_string(), val.clone()));
            let lower_name = name.to_lowercase();
            if lower_name == "no_proxy" {
                let bypasses = val.split(',').any(|entry| {
                    let e = entry.trim().to_lowercase();
                    e == "*" || e.contains("anthropic") || e.contains("claude")
                });
                if bypasses {
                    conflicts.push(format!("{}={} 绕过了 Anthropic/Claude 域名！", name, val));
                }
            } else if !is_local_mihomo_proxy_url(&val, expected_mixed_port) {
                conflicts.push(format!(
                    "{}={} 未指向本机 Mihomo 代理 127.0.0.1:{}",
                    name, val, expected_mixed_port
                ));
            }
        }
    }

    // Deduplicate case-insensitive matches on Windows (Windows env vars are case-insensitive)
    let mut seen = std::collections::HashSet::new();
    found.retain(|(k, _)| seen.insert(k.to_uppercase()));
    let mut seen_c = std::collections::HashSet::new();
    conflicts.retain(|c| seen_c.insert(c.to_lowercase()));

    (found, conflicts)
}

pub fn is_local_mihomo_proxy_url(raw: &str, expected_port: u16) -> bool {
    let trimmed = raw.trim();
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{}", trimmed)
    };
    let Ok(url) = reqwest::Url::parse(&with_scheme) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let is_loopback = matches!(
        host.to_ascii_lowercase().as_str(),
        "127.0.0.1" | "localhost" | "[::1]" | "::1"
    );
    is_loopback && url.port_or_known_default() == Some(expected_port)
}

#[cfg(windows)]
pub fn decode_windows_codepage(bytes: &[u8], codepage: u32) -> Option<String> {
    use windows_sys::Win32::Globalization::MultiByteToWideChar;

    if bytes.is_empty() {
        return Some(String::new());
    }
    let byte_len = i32::try_from(bytes.len()).ok()?;
    unsafe {
        let len = MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            byte_len,
            std::ptr::null_mut(),
            0,
        );
        if len <= 0 {
            return None;
        }
        let mut wide = vec![0u16; len as usize];
        let written = MultiByteToWideChar(
            codepage,
            0,
            bytes.as_ptr(),
            byte_len,
            wide.as_mut_ptr(),
            len,
        );
        if written <= 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&wide[..written as usize]))
    }
}

#[cfg(windows)]
pub fn decode_windows_oem(bytes: &[u8]) -> String {
    use windows_sys::Win32::Globalization::CP_OEMCP;

    if bytes.is_empty() {
        return String::new();
    }
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }
    decode_windows_codepage(bytes, CP_OEMCP)
        .unwrap_or_else(|| String::from_utf8_lossy(bytes).to_string())
}

/// Flush the Windows DNS resolver cache cleanly (`ipconfig /flushdns`).
pub async fn flush_windows_dns() -> Result<String> {
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let output = tokio::process::Command::new("ipconfig")
            .arg("/flushdns")
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .await
            .map_err(|e| anyhow!("执行 ipconfig /flushdns 失败：{}", e))?;

        let stdout = decode_windows_oem(&output.stdout).trim().to_string();
        let stderr = decode_windows_oem(&output.stderr).trim().to_string();
        if output.status.success() {
            let last_line = stdout
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .map(str::trim)
                .unwrap_or("");
            let msg = if last_line.is_empty()
                || last_line
                    .to_ascii_lowercase()
                    .contains("successfully flushed")
            {
                "已成功刷新 Windows DNS 解析缓存。".to_string()
            } else {
                last_line.to_string()
            };
            Ok(msg)
        } else {
            let status_desc = output
                .status
                .code()
                .map(|c| format!("退出码 {}", c))
                .unwrap_or_else(|| "异常终止".to_string());
            Err(anyhow!(
                "ipconfig /flushdns 执行失败（{}）：{}",
                status_desc,
                if stderr.is_empty() { stdout } else { stderr }
            ))
        }
    }
    #[cfg(not(windows))]
    {
        Ok("非 Windows 平台，已跳过 DNS 缓存刷新。".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_fake_ip_and_vpn_adapters() {
        assert!(is_fake_ip_v4("198.18.0.118"));
        assert!(is_fake_ip_v4("198.19.255.1"));
        assert!(!is_fake_ip_v4("104.18.32.47"));
        assert!(!is_fake_ip_v4("127.0.0.1"));

        assert!(is_vpn_adapter_name(
            "openvpn data channel offload for surfshark"
        ));
        assert!(is_vpn_adapter_name("letstap tap-windows adapter v9"));
        assert!(!is_vpn_adapter_name("intel(r) wi-fi 6e ax211 160mhz"));
    }
}
