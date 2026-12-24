pub mod claude_audit;
pub mod clock;
pub mod config;
pub mod heal;
pub mod ip_check;
pub mod launcher;
pub mod mihomo;
pub mod network;
pub mod policy;
pub mod processes;
pub mod routing;
pub mod sentinel;
pub mod state;
pub mod types;

use crate::claude_audit::audit_claude_environment;
use crate::clock::audit_clock_and_timezone;
use crate::config::{AppConfig, WhitelistNode};
use crate::heal::{needs_auto_heal, run_auto_heal, ProgressCallback};
use crate::ip_check::run_ip_check;
use crate::mihomo::{
    build_group_infos, discover_clash_verge_config, find_selector_switches_to_reach, MihomoClient,
};
use crate::network::{audit_network_hygiene, flush_windows_dns};
use crate::policy::evaluate_policy;
use crate::processes::{
    audit_residuals, close_anthropic_connections, kill_residual_claude_processes,
};
use crate::routing::audit_routing;
use crate::state::PersistentState;
use crate::types::{
    ActionMode, HealLog, MihomoGroupInfo, PolicyProfile, PreflightReport, ProgressEvent,
};
use anyhow::Result;
use chrono::Utc;
use std::time::Instant;

fn emit(cb: &Option<ProgressCallback>, stage: &str, message: &str, pct: u8) {
    if let Some(f) = cb {
        f(ProgressEvent {
            stage: stage.to_string(),
            message: message.to_string(),
            progress_pct: pct,
        });
    }
}

/// Strictly read-only full preflight inspection (does NOT kill processes, close connections, switch nodes, or flush DNS).
pub async fn run_inspection_only(
    cfg: &AppConfig,
    state: &PersistentState,
    profile: PolicyProfile,
    action_mode: ActionMode,
    on_progress: Option<ProgressCallback>,
) -> PreflightReport {
    run_inspection_with_failover(cfg, state, profile, action_mode, None, on_progress).await
}

pub async fn run_inspection_with_failover(
    cfg: &AppConfig,
    state: &PersistentState,
    profile: PolicyProfile,
    action_mode: ActionMode,
    accepted_failover: Option<&WhitelistNode>,
    on_progress: Option<ProgressCallback>,
) -> PreflightReport {
    let t0 = Instant::now();
    emit(
        &on_progress,
        "mihomo",
        "正在连接 Clash Verge / Mihomo 控制器...",
        10,
    );

    let cv_dir = cfg.resolved_clash_verge_dir();
    let discovered_fallback = discover_clash_verge_config(&cv_dir);

    let mihomo_connect_res = MihomoClient::connect(cfg).await;
    let mihomo_client = mihomo_connect_res.as_ref().ok();
    let discovered = mihomo_client
        .map(|c| c.discovered.clone())
        .unwrap_or(discovered_fallback);
    let mihomo_runtime = match mihomo_client {
        Some(c) => c.get_configs().await.ok(),
        None => None,
    };

    emit(
        &on_progress,
        "audit",
        "正在审计分流规则、网络卫生、残留进程与 Claude 配置...",
        28,
    );

    // Run routing, network hygiene, residual process/connection guard, and Claude config audit concurrently
    let ((mut routing, _proxies), network, residual) = tokio::join!(
        audit_routing(cfg, mihomo_client),
        audit_network_hygiene(cfg, &discovered, mihomo_runtime.as_ref()),
        audit_residuals(mihomo_client),
    );
    if let Err(err) = &mihomo_connect_res {
        routing.mihomo_error = Some(err.to_string());
    }
    let claude_audit = audit_claude_environment(cfg);

    emit(
        &on_progress,
        "ip",
        "正在探测 Anthropic 真实出口 IP 与多源纯净度...",
        52,
    );
    let ip_check = run_ip_check(
        cfg,
        network.mixed_port,
        network.mixed_port_listening,
        network.tun_adapter_up,
        network.has_global_ipv6_address,
    )
    .await;

    emit(
        &on_progress,
        "clock",
        "正在检查 NTP 时钟偏移、时区一致性与历史漂移...",
        78,
    );
    let clock_tz = audit_clock_and_timezone(
        ip_check.anthropic_country.as_deref(),
        ip_check.anthropic_timezone.as_deref(),
        ip_check.anthropic_utc_offset_secs,
        ip_check.cf_timestamp_secs,
    )
    .await;

    let mut drift = state.evaluate_drift(
        ip_check.anthropic_exit_ip.as_deref(),
        ip_check.anthropic_country.as_deref(),
        ip_check.anthropic_asn,
        routing.primary_selected_node.as_deref(),
        routing.primary_leaf_node.as_deref(),
    );

    // Mark controlled whitelist failover ONLY when the live active route genuinely landed on the approved failover node
    if let Some(target) = accepted_failover {
        let on_target = routing.primary_leaf_node.as_deref() == Some(target.node.as_str())
            || routing.primary_selected_node.as_deref() == Some(target.node.as_str())
            || routing
                .domains
                .iter()
                .find(|d| d.domain == "claude.ai")
                .map(|d| d.proxy_chain.iter().any(|h| h == &target.node))
                .unwrap_or(false);
        if on_target && cfg.whitelist_nodes.contains(target) {
            drift.accepted_failover_node = Some(target.node.clone());
        }
    }

    emit(&on_progress, "policy", "正在综合评估策略结论...", 92);
    let outcome = evaluate_policy(
        cfg,
        profile,
        action_mode,
        &ip_check,
        &routing,
        &residual,
        &network,
        &claude_audit,
        &clock_tz,
        &drift,
    );

    emit(&on_progress, "done", "启动前环境检查已完成。", 100);

    PreflightReport {
        timestamp: Utc::now(),
        duration_ms: t0.elapsed().as_millis() as u64,
        profile,
        action_mode,
        verdict: outcome.verdict,
        can_auto_launch: outcome.can_auto_launch,
        can_force_launch: outcome.can_force_launch,
        blocking_reasons: outcome.blocking_reasons,
        warning_reasons: outcome.warning_reasons,
        checks: outcome.checks,
        ip_check,
        routing,
        residual,
        network,
        claude_audit,
        clock_tz,
        drift,
        heal_log: HealLog::default(),
    }
}

/// Full preflight run: inspects environment, and if `allow_auto_heal` is true
/// and healable issues exist, runs the aggressive auto-heal pipeline and re-verifies.
pub async fn run_preflight(
    cfg: &AppConfig,
    state: &PersistentState,
    profile: PolicyProfile,
    action_mode: ActionMode,
    allow_auto_heal: bool,
    on_progress: Option<ProgressCallback>,
) -> PreflightReport {
    let initial = run_inspection_only(cfg, state, profile, action_mode, on_progress.clone()).await;

    if allow_auto_heal && needs_auto_heal(&initial, cfg) {
        return run_auto_heal(cfg, state, profile, action_mode, initial, on_progress).await;
    }

    initial
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct LiveMihomoGroupsResponse {
    pub endpoint: String,
    pub version: String,
    pub recommended_group: Option<String>,
    pub primary_anthropic_group: Option<String>,
    pub primary_leaf_node: Option<String>,
    pub groups: Vec<MihomoGroupInfo>,
}

/// Fetch live Mihomo proxy groups & nodes for CLI `nodes` or GUI visual whitelist picker.
pub async fn fetch_live_mihomo_groups(cfg: &AppConfig) -> Result<LiveMihomoGroupsResponse> {
    let client = MihomoClient::connect(cfg).await?;
    let ver = client.get_version().await?;
    let (routing, proxies_opt) = audit_routing(cfg, Some(&client)).await;
    let proxies = match proxies_opt {
        Some(p) => p,
        None => client.get_proxies().await?,
    };

    let mut preferred = Vec::new();
    if let Some(sel) = &routing.primary_selector_group {
        preferred.push(sel.clone());
    }
    if let Some(root) = &routing.primary_anthropic_group {
        if !preferred.contains(root) {
            preferred.push(root.clone());
        }
    }

    let groups = build_group_infos(&proxies, cfg, &preferred);
    Ok(LiveMihomoGroupsResponse {
        endpoint: client.endpoint.to_string(),
        version: ver.version,
        recommended_group: routing
            .primary_selector_group
            .or_else(|| routing.primary_anthropic_group.clone()),
        primary_anthropic_group: routing.primary_anthropic_group,
        primary_leaf_node: routing.primary_leaf_node,
        groups,
    })
}

/// Manual intervention: switch a Mihomo Selector group (aligning ancestor group if requested).
pub async fn manual_switch_node(
    cfg: &AppConfig,
    group: &str,
    node: &str,
    align_anthropic_root: bool,
) -> Result<String> {
    let client = MihomoClient::connect(cfg).await?;
    let mut notes = Vec::new();

    if align_anthropic_root {
        let (routing, proxies_opt) = audit_routing(cfg, Some(&client)).await;
        if let (Some(root), Some(proxies)) = (routing.primary_anthropic_group, proxies_opt) {
            if let Some(switches) = find_selector_switches_to_reach(&proxies, &root, group) {
                for (ag, ac) in switches {
                    client.switch_proxy(&ag, &ac).await?;
                    notes.push(format!("已对齐上级策略组 {} -> {}", ag, ac));
                }
            }
        }
    }

    client.switch_proxy(group, node).await?;
    notes.push(format!("已切换 {} -> {}", group, node));
    let closed = close_anthropic_connections(&client).await;
    if closed.closed > 0 {
        notes.push(format!("已关闭 {} 条活跃 Anthropic 连接", closed.closed));
    }
    Ok(notes.join("；"))
}

pub fn manual_kill_claude() -> processes::KillSummary {
    kill_residual_claude_processes()
}

pub async fn manual_close_connections(
    cfg: &AppConfig,
) -> Result<processes::CloseConnectionsSummary> {
    let client = MihomoClient::connect(cfg).await?;
    Ok(close_anthropic_connections(&client).await)
}

pub async fn manual_flush_dns() -> Result<String> {
    flush_windows_dns().await
}

/// Encode a PowerShell script string as UTF-16LE Base64 suitable for `powershell.exe -EncodedCommand`.
/// Avoids Windows command-line quoting/codepage mangling for CJK, emoji, spaces, and special characters.
pub fn encode_powershell_command(script: &str) -> String {
    let utf16_bytes: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    base64_encode(&utf16_bytes)
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
