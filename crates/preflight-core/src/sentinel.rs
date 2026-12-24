use crate::config::AppConfig;
use crate::ip_check::fetch_cf_trace;
use crate::mihomo::{format_proxy_target_zh, MihomoClient};
use crate::network::audit_network_hygiene;
use crate::processes::{close_anthropic_connections, kill_residual_claude_processes};
use crate::routing::audit_routing;
use crate::types::{PolicyProfile, SafeSnapshot, SentinelAlert, Severity};
use chrono::Utc;
use reqwest::Client;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub type AlertCallback = Arc<dyn Fn(SentinelAlert) + Send + Sync>;

/// Run the background Session Sentinel until `stop_flag` becomes true.
pub async fn run_sentinel_loop(
    cfg: AppConfig,
    profile: PolicyProfile,
    baseline: Option<SafeSnapshot>,
    stop_flag: Arc<AtomicBool>,
    on_alert: Option<AlertCallback>,
) {
    let interval = Duration::from_secs(cfg.sentinel_interval_secs.max(5));
    let mut last_alert_key = String::new();

    while !stop_flag.load(Ordering::Relaxed) {
        // Sleep in small slices so cancellation is responsive
        let slices = (interval.as_millis() / 500).max(1) as usize;
        for _ in 0..slices {
            if stop_flag.load(Ordering::Relaxed) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        if stop_flag.load(Ordering::Relaxed) {
            return;
        }

        if let Some(alert) = sentinel_tick(&cfg, profile, baseline.as_ref()).await {
            let key = format!(
                "{:?}|{}|{}|{}",
                alert.severity,
                alert.current_country.as_deref().unwrap_or(""),
                alert.current_node.as_deref().unwrap_or(""),
                alert.title
            );
            // Always alert when Paranoid auto-kill terminated processes, even if same anomaly persists
            if key != last_alert_key || alert.killed_processes > 0 {
                last_alert_key = key;
                send_windows_toast(&alert.title, &alert.message);
                if let Some(cb) = &on_alert {
                    cb(alert);
                }
            }
        } else {
            last_alert_key.clear();
        }
    }
}

pub async fn sentinel_tick(
    cfg: &AppConfig,
    profile: PolicyProfile,
    baseline: Option<&SafeSnapshot>,
) -> Option<SentinelAlert> {
    let paranoid = profile == PolicyProfile::Paranoid;
    let mihomo_opt = MihomoClient::connect(cfg).await.ok();
    let discovered = mihomo_opt
        .as_ref()
        .map(|c| c.discovered.clone())
        .unwrap_or_default();
    let runtime_cfg = match &mihomo_opt {
        Some(c) => c.get_configs().await.ok(),
        None => None,
    };

    let (routing, _) = audit_routing(cfg, mihomo_opt.as_ref()).await;
    let network = audit_network_hygiene(cfg, &discovered, runtime_cfg.as_ref()).await;

    let mut proxy_builder = Client::builder()
        .timeout(Duration::from_secs(6))
        .pool_max_idle_per_host(0)
        .user_agent("claude-preflight-sentinel/0.1");
    if network.mixed_port_listening {
        if let Ok(p) = reqwest::Proxy::all(format!("http://127.0.0.1:{}", network.mixed_port)) {
            proxy_builder = proxy_builder.proxy(p);
        }
    } else {
        proxy_builder = proxy_builder.no_proxy();
    }
    let client = proxy_builder.build().unwrap_or_else(|_| Client::new());
    let trace = fetch_cf_trace(&client, "claude.ai").await;

    let current_ip = trace.ip.clone();
    let current_country = trace.loc.clone();
    let current_node = routing.primary_leaf_node.clone();

    let (critical_issues, warn_issues) = evaluate_sentinel_issues(
        cfg,
        profile,
        baseline,
        &routing,
        &network,
        current_ip.as_deref(),
        current_country.as_deref(),
        current_node.as_deref(),
    );

    if !critical_issues.is_empty() {
        let mut killed = 0;
        if paranoid && cfg.sentinel_auto_kill_in_paranoid {
            let ks = kill_residual_claude_processes();
            killed = ks.killed;
            if let Some(c) = &mihomo_opt {
                let _ = close_anthropic_connections(c).await;
            }
        }
        let mut msg = critical_issues.join(" | ");
        if killed > 0 {
            msg.push_str(&format!(
                " [偏执模式哨兵已自动终止 {} 个 Claude 进程止损]",
                killed
            ));
        }
        return Some(SentinelAlert {
            timestamp: Utc::now(),
            severity: Severity::Fail,
            title: "Claude 启动前安全卫士：严重异常告警".into(),
            message: msg,
            killed_processes: killed,
            current_node,
            current_country,
            current_ip,
        });
    }

    if !warn_issues.is_empty() {
        return Some(SentinelAlert {
            timestamp: Utc::now(),
            severity: Severity::Warn,
            title: "Claude 启动前安全卫士：路由/IP 漂移提醒".into(),
            message: warn_issues.join(" | "),
            killed_processes: 0,
            current_node,
            current_country,
            current_ip,
        });
    }

    None
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_sentinel_issues(
    cfg: &AppConfig,
    profile: PolicyProfile,
    baseline: Option<&SafeSnapshot>,
    routing: &crate::types::RoutingAuditReport,
    network: &crate::types::NetworkHygieneReport,
    current_ip: Option<&str>,
    current_country: Option<&str>,
    current_node: Option<&str>,
) -> (Vec<String>, Vec<String>) {
    let paranoid = profile == PolicyProfile::Paranoid;
    let mut critical_issues: Vec<String> = Vec::new();
    let mut warn_issues: Vec<String> = Vec::new();

    if !network.tun_adapter_up && !(network.mixed_port_listening && network.system_proxy_enabled) {
        critical_issues.push("Mihomo TUN 网卡与系统代理均已断开！".into());
    } else if paranoid && !network.tun_adapter_up {
        critical_issues.push("偏执模式下检测到 Mihomo TUN 网卡已断开。".into());
    }

    if !network.active_conflicting_vpns.is_empty() {
        critical_issues.push(format!(
            "检测到冲突的 VPN 网卡已连接：{}",
            network.active_conflicting_vpns.join("，")
        ));
    }

    if !routing.mihomo_connected {
        critical_issues.push("与 Mihomo 控制器的连接已断开。".into());
    } else {
        if !routing.core_leaks.is_empty() {
            critical_issues.push(format!(
                "Anthropic 核心路由泄漏到直连或受限地区节点：{}",
                routing.core_leaks.join("，")
            ));
        }
        let aux_restricted: Vec<String> = routing
            .domains
            .iter()
            .filter(|d| !d.is_core && (d.is_restricted_node || d.is_direct_or_reject))
            .map(|d| format!("{} -> {}", d.domain, format_proxy_target_zh(&d.leaf_node)))
            .collect();
        if !aux_restricted.is_empty() {
            critical_issues.push(format!(
                "遥测域名进入直连或受限地区节点：{}",
                aux_restricted.join("，")
            ));
        }
    }

    if let Some(cc) = current_country {
        if cfg.is_country_restricted(cc) {
            critical_issues.push(format!(
                "出口 IP 已进入受限地区 {}（{}）！",
                cc,
                current_ip.unwrap_or("?")
            ));
        } else if paranoid && !cfg.is_country_whitelisted(cc) {
            critical_issues.push(format!("出口国家 {} 已超出偏执模式白名单！", cc));
        }
    } else {
        warn_issues.push("哨兵巡检期间无法探测 claude.ai/cdn-cgi/trace。".into());
    }

    if let Some(base) = baseline {
        let country_drifted = current_country
            .map(|c| !c.eq_ignore_ascii_case(&base.country_code))
            .unwrap_or(false);
        let node_drifted = match (current_node, base.leaf_node.as_deref()) {
            (Some(c), Some(b)) => c != b,
            _ => false,
        };
        let ip_drifted = current_ip.map(|ip| ip != base.exit_ip).unwrap_or(false);

        if country_drifted {
            let msg = format!(
                "出口国家发生漂移 {} -> {}（IP {} -> {}）",
                base.country_code,
                current_country.unwrap_or("?"),
                base.exit_ip,
                current_ip.unwrap_or("?")
            );
            if paranoid {
                critical_issues.push(msg);
            } else {
                warn_issues.push(msg);
            }
        } else if node_drifted {
            let msg = format!(
                "Anthropic 出站节点发生变更 {} -> {}",
                base.leaf_node
                    .as_deref()
                    .map(format_proxy_target_zh)
                    .unwrap_or("?"),
                current_node.map(format_proxy_target_zh).unwrap_or("?")
            );
            if paranoid {
                critical_issues.push(msg);
            } else {
                warn_issues.push(msg);
            }
        } else if ip_drifted && paranoid && cfg.paranoid_block_ip_drift {
            critical_issues.push(format!(
                "出口 IP 发生变更 {} -> {}（偏执模式已开启 IP 锁定）",
                base.exit_ip,
                current_ip.unwrap_or("?")
            ));
        }
    }

    (critical_issues, warn_issues)
}

/// Build PowerShell `-EncodedCommand` (UTF-16LE Base64) for Windows Toast notification,
/// avoiding cmdline quoting and non-ASCII/emoji codepage issues completely.
pub fn build_toast_encoded_command(title: &str, body: &str) -> String {
    let esc = |s: &str| {
        s.replace(['\r', '\n'], " ")
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "''")
    };
    let xml_title = esc(title);
    let xml_body = esc(body);

    let script = format!(
        r#"[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null; [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null; $xml = New-Object Windows.Data.Xml.Dom.XmlDocument; $xml.LoadXml('<toast><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text></binding></visual></toast>'); $toast = [Windows.UI.Notifications.ToastNotification]::new($xml); [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}}\WindowsPowerShell\v1.0\powershell.exe').Show($toast)"#,
        xml_title, xml_body
    );

    crate::encode_powershell_command(&script)
}

/// Dispatch a native Windows 10/11 desktop toast notification without requiring MSIX registration.
pub fn send_windows_toast(title: &str, body: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;

        let encoded = build_toast_encoded_command(title, body);
        let _ = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-EncodedCommand",
                &encoded,
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
    }
    #[cfg(not(windows))]
    {
        let _ = (title, body);
    }
}
