use crate::config::{AppConfig, WhitelistNode};
use crate::mihomo::{find_selector_switches_to_reach, MihomoClient};
use crate::network::flush_windows_dns;
use crate::policy::is_active_route_whitelisted;
use crate::processes::{close_anthropic_connections, kill_residual_claude_processes};
use crate::run_inspection_with_failover;
use crate::state::PersistentState;
use crate::types::{
    ActionMode, HealLog, HealStep, PolicyProfile, PreflightReport, ProgressEvent, RiskTier, Verdict,
};
use chrono::Utc;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type ProgressCallback = Arc<dyn Fn(ProgressEvent) + Send + Sync>;

fn verdict_cn(v: Verdict) -> &'static str {
    match v {
        Verdict::Green => "全绿放行",
        Verdict::Yellow => "软警告",
        Verdict::Red => "硬拦截",
    }
}

pub fn needs_auto_heal(report: &PreflightReport, cfg: &AppConfig) -> bool {
    let has_procs = !report.residual.claude_desktop_processes.is_empty()
        || !report.residual.claude_code_processes.is_empty();
    let has_conns = !report.residual.active_anthropic_connections.is_empty();
    let has_dns_issue = report.network.dns_leak_suspected;
    let has_route_or_ip_issue = needs_node_switch(report, cfg);

    has_procs || has_conns || has_dns_issue || has_route_or_ip_issue
}

pub fn needs_node_switch(report: &PreflightReport, cfg: &AppConfig) -> bool {
    let ip = &report.ip_check;
    let routing = &report.routing;
    let drift = &report.drift;
    let paranoid = report.profile == PolicyProfile::Paranoid;

    let aux_restricted = routing
        .domains
        .iter()
        .any(|d| !d.is_core && (d.is_restricted_node || d.is_direct_or_reject));
    let restricted = ip.is_restricted_region || !routing.core_leaks.is_empty() || aux_restricted;
    let ip_missing = ip.anthropic_exit_ip.is_none();
    let country_not_whitelisted = paranoid
        && ip
            .anthropic_country
            .as_deref()
            .map(|c| !cfg.is_country_whitelisted(c))
            .unwrap_or(true);
    let asn_not_pinned = paranoid
        && !cfg.pinned_asns.is_empty()
        && ip
            .anthropic_asn
            .map(|a| !cfg.pinned_asns.contains(&a))
            .unwrap_or(true);
    let multi_domain_mismatch = paranoid && ip.domain_trace_ip_mismatch;
    let failover_accepted = drift.accepted_failover_node.is_some();
    let structural_drift = !failover_accepted
        && drift.has_previous_snapshot
        && (drift.country_changed || drift.asn_changed || drift.node_changed);
    let ip_drift = !failover_accepted
        && paranoid
        && cfg.paranoid_block_ip_drift
        && drift.has_previous_snapshot
        && drift.ip_changed;
    let low_purity = if paranoid {
        ip.purity_score < cfg.paranoid_min_purity
            || ip.risk_tier == RiskTier::Unknown
            || ip.is_datacenter
            || ip.is_vpn
            || ip.is_proxy
            || ip.is_tor
            || ip.is_abuser
    } else {
        ip.purity_score < cfg.strict_min_purity
            || ip.risk_tier == RiskTier::Unknown
            || ip.is_tor
            || ip.is_abuser
    };
    let paranoid_node_mismatch =
        paranoid && !cfg.whitelist_nodes.is_empty() && !is_active_route_whitelisted(cfg, routing);

    restricted
        || ip_missing
        || country_not_whitelisted
        || asn_not_pinned
        || multi_domain_mismatch
        || structural_drift
        || ip_drift
        || low_purity
        || paranoid_node_mismatch
}

/// Build deduplicated ordered candidate nodes: last verified safe node first, then user's ordered whitelist.
pub fn build_heal_candidates(cfg: &AppConfig, state: &PersistentState) -> Vec<WhitelistNode> {
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();

    if let Some(snap) = &state.last_safe_snapshot {
        if let (Some(group), Some(node)) = (&snap.selector_group, &snap.selected_node) {
            let key = (group.clone(), node.clone());
            if seen.insert(key) {
                candidates.push(WhitelistNode {
                    group: group.clone(),
                    node: node.clone(),
                });
            }
        }
    }

    for entry in &cfg.whitelist_nodes {
        let key = (entry.group.clone(), entry.node.clone());
        if seen.insert(key) {
            candidates.push(entry.clone());
        }
    }

    candidates
}

pub async fn run_auto_heal(
    cfg: &AppConfig,
    state: &PersistentState,
    profile: PolicyProfile,
    action_mode: ActionMode,
    initial_report: PreflightReport,
    on_progress: Option<ProgressCallback>,
) -> PreflightReport {
    run_auto_heal_with_hooks(
        cfg,
        state,
        profile,
        action_mode,
        initial_report,
        on_progress,
        Duration::from_millis(1200),
        true,
        |failover_cand| {
            let cfg_c = cfg.clone();
            let state_c = state.clone();
            async move {
                run_inspection_with_failover(
                    &cfg_c,
                    &state_c,
                    profile,
                    action_mode,
                    failover_cand.as_ref(),
                    None,
                )
                .await
            }
        },
    )
    .await
}

/// Extensible auto-heal driver (used by `run_auto_heal` and end-to-end integration tests).
#[allow(clippy::too_many_arguments)]
pub async fn run_auto_heal_with_hooks<F, Fut>(
    cfg: &AppConfig,
    state: &PersistentState,
    _profile: PolicyProfile,
    _action_mode: ActionMode,
    initial_report: PreflightReport,
    on_progress: Option<ProgressCallback>,
    settle_delay: Duration,
    enable_system_dns_flush: bool,
    mut inspect: F,
) -> PreflightReport
where
    F: FnMut(Option<WhitelistNode>) -> Fut,
    Fut: Future<Output = PreflightReport>,
{
    let emit = |stage: &str, msg: &str, pct: u8| {
        if let Some(cb) = &on_progress {
            cb(ProgressEvent {
                stage: stage.to_string(),
                message: msg.to_string(),
                progress_pct: pct,
            });
        }
    };

    let mut heal_log = HealLog {
        triggered: true,
        succeeded: false,
        attempts: 0,
        steps: Vec::new(),
    };

    // Step 1: Kill lingering Claude Desktop & Claude Code processes
    let proc_count = initial_report.residual.claude_desktop_processes.len()
        + initial_report.residual.claude_code_processes.len();
    if proc_count > 0 {
        emit("heal_kill", "正在终止残留的 Claude 进程...", 55);
        let t0 = Instant::now();
        let summary = kill_residual_claude_processes();
        tokio::time::sleep(Duration::from_millis(450)).await;
        let success = summary.errors.is_empty();
        heal_log.steps.push(HealStep {
            timestamp: Utc::now(),
            action: "kill_claude_processes".into(),
            target: Some(format!("{} 个进程", summary.attempted)),
            success,
            duration_ms: t0.elapsed().as_millis() as u64,
            detail: if summary.errors.is_empty() {
                let pid_list = summary
                    .pids
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join("、");
                format!(
                    "已终止 {} 个残留 Claude 进程（PID：{}）",
                    summary.killed,
                    if pid_list.is_empty() {
                        "无"
                    } else {
                        &pid_list
                    }
                )
            } else {
                format!(
                    "已终止 {}/{} 个进程；失败原因：{}",
                    summary.killed,
                    summary.attempted,
                    summary.errors.join("；")
                )
            },
        });
    }

    // Connect to Mihomo for connection cleanup & node switching
    let mihomo_opt = MihomoClient::connect(cfg).await.ok();

    // Step 2: Close active Anthropic/Claude connections via Mihomo API
    if let Some(client) = &mihomo_opt {
        if !initial_report
            .residual
            .active_anthropic_connections
            .is_empty()
            || proc_count > 0
        {
            emit(
                "heal_connections",
                "正在关闭残留的 Anthropic/Claude 活跃连接...",
                62,
            );
            let t0 = Instant::now();
            let summary = close_anthropic_connections(client).await;
            heal_log.steps.push(HealStep {
                timestamp: Utc::now(),
                action: "close_anthropic_connections".into(),
                target: Some(format!("{} 条连接", summary.matched)),
                success: summary.errors.is_empty(),
                duration_ms: t0.elapsed().as_millis() as u64,
                detail: if summary.errors.is_empty() {
                    format!(
                        "已关闭 {}/{} 条活跃 Anthropic/Claude 连接。",
                        summary.closed, summary.matched
                    )
                } else {
                    format!(
                        "已关闭 {}/{} 条连接；失败原因：{}",
                        summary.closed,
                        summary.matched,
                        summary.errors.join("；")
                    )
                },
            });
        }
    }

    // Step 3: Node switching loop (last verified safe node first, then user whitelist)
    let mut latest_report = initial_report;
    let should_switch = needs_node_switch(&latest_report, cfg);
    let mut did_reverify_in_switch = false;

    if should_switch {
        let candidates = build_heal_candidates(cfg, state);
        if let Some(client) = &mihomo_opt {
            if candidates.is_empty() {
                heal_log.steps.push(HealStep {
                    timestamp: Utc::now(),
                    action: "switch_proxy_node".into(),
                    target: None,
                    success: false,
                    duration_ms: 0,
                    detail: "没有可用的历史安全快照或白名单节点，无法执行自动切节点。".into(),
                });
            } else {
                let primary_root = latest_report.routing.primary_anthropic_group.clone();
                let total_cands = candidates.len();

                // Snapshot original `now` selections for all Mihomo Selector groups before making any changes,
                // so we can roll back cleanly if every candidate fails re-verification.
                let mut pre_heal_selections: HashMap<String, String> = HashMap::new();
                if let Ok(proxies) = client.get_proxies().await {
                    for (name, entry) in proxies {
                        if entry.proxy_type == "Selector" {
                            if let Some(now) = entry.now {
                                pre_heal_selections.insert(name, now);
                            }
                        }
                    }
                }
                let mut modified_groups: Vec<String> = Vec::new();
                let mut any_candidate_passed = false;

                for (idx, cand) in candidates.iter().enumerate() {
                    heal_log.attempts += 1;
                    let pct = (68 + ((idx * 22) / total_cands.max(1))) as u8;
                    emit(
                        "heal_switch",
                        &format!(
                            "正在尝试候选节点 {}/{}：{} -> {} ...",
                            idx + 1,
                            total_cands,
                            cand.group,
                            cand.node
                        ),
                        pct,
                    );

                    let t0 = Instant::now();
                    let mut switch_notes = Vec::new();
                    let mut switch_ok = true;

                    // Ensure ancestor selector chain routes through `cand.group` if needed
                    if let (Some(root), Ok(proxies)) = (&primary_root, client.get_proxies().await) {
                        for (name, entry) in &proxies {
                            if entry.proxy_type == "Selector"
                                && !modified_groups.iter().any(|g| g == name)
                            {
                                if let Some(now) = &entry.now {
                                    pre_heal_selections
                                        .entry(name.clone())
                                        .or_insert_with(|| now.clone());
                                }
                            }
                        }
                        if let Some(ancestor_switches) =
                            find_selector_switches_to_reach(&proxies, root, &cand.group)
                        {
                            for (anc_group, anc_choice) in ancestor_switches {
                                match client.switch_proxy(&anc_group, &anc_choice).await {
                                    Ok(_) => {
                                        let changed = pre_heal_selections
                                            .get(&anc_group)
                                            .map(|orig| orig != &anc_choice)
                                            .unwrap_or(true);
                                        if changed
                                            && !modified_groups.iter().any(|g| g == &anc_group)
                                        {
                                            modified_groups.push(anc_group.clone());
                                        }
                                        switch_notes.push(format!(
                                            "已对齐上级策略组 {} -> {}",
                                            anc_group, anc_choice
                                        ));
                                    }
                                    Err(e) => {
                                        switch_ok = false;
                                        switch_notes.push(format!(
                                            "对齐上级策略组 {} -> {} 失败：{}",
                                            anc_group, anc_choice, e
                                        ));
                                    }
                                }
                            }
                        }
                    }

                    if switch_ok {
                        match client.switch_proxy(&cand.group, &cand.node).await {
                            Ok(_) => {
                                let changed = pre_heal_selections
                                    .get(&cand.group)
                                    .map(|orig| orig != &cand.node)
                                    .unwrap_or(true);
                                if changed && !modified_groups.iter().any(|g| g == &cand.group) {
                                    modified_groups.push(cand.group.clone());
                                }
                                switch_notes
                                    .push(format!("已切换 {} -> {}", cand.group, cand.node));
                            }
                            Err(e) => {
                                switch_ok = false;
                                switch_notes.push(format!(
                                    "切换 {} -> {} 失败：{}",
                                    cand.group, cand.node, e
                                ));
                            }
                        }
                    }

                    heal_log.steps.push(HealStep {
                        timestamp: Utc::now(),
                        action: "switch_proxy_node".into(),
                        target: Some(format!("{} -> {}", cand.group, cand.node)),
                        success: switch_ok,
                        duration_ms: t0.elapsed().as_millis() as u64,
                        detail: switch_notes.join("；"),
                    });

                    if !switch_ok {
                        continue;
                    }

                    // Close stale connections + flush DNS after node switch
                    let _ = close_anthropic_connections(client).await;
                    let t_dns = Instant::now();
                    let dns_res = if enable_system_dns_flush {
                        flush_windows_dns().await
                    } else {
                        Ok("测试模式下已跳过 DNS 缓存刷新。".to_string())
                    };
                    heal_log.steps.push(HealStep {
                        timestamp: Utc::now(),
                        action: "flush_dns".into(),
                        target: Some("ipconfig /flushdns".into()),
                        success: dns_res.is_ok(),
                        duration_ms: t_dns.elapsed().as_millis() as u64,
                        detail: match dns_res {
                            Ok(msg) => msg,
                            Err(e) => e.to_string(),
                        },
                    });

                    // Brief settle delay before re-probing
                    if !settle_delay.is_zero() {
                        tokio::time::sleep(settle_delay).await;
                    }

                    // If this candidate is explicitly in user's approved whitelist, allow controlled failover
                    // from a broken/unavailable previous snapshot instead of deadlocking on historical drift.
                    let failover_arg = if cfg.whitelist_nodes.contains(cand) {
                        Some(cand.clone())
                    } else {
                        None
                    };

                    let t_ver = Instant::now();
                    let recheck = inspect(failover_arg).await;
                    did_reverify_in_switch = true;
                    let candidate_passed = recheck.verdict == Verdict::Green
                        || (recheck.verdict == Verdict::Yellow
                            && !needs_node_switch(&recheck, cfg));

                    heal_log.steps.push(HealStep {
                        timestamp: Utc::now(),
                        action: "reverify_candidate".into(),
                        target: Some(format!("{} -> {}", cand.group, cand.node)),
                        success: candidate_passed,
                        duration_ms: t_ver.elapsed().as_millis() as u64,
                        detail: format!(
                            "结论：{}，IP：{}（{}），纯净度：{}/100，拦截 {} 项，警告 {} 项",
                            verdict_cn(recheck.verdict),
                            recheck.ip_check.anthropic_exit_ip.as_deref().unwrap_or("?"),
                            recheck.ip_check.anthropic_country.as_deref().unwrap_or("?"),
                            recheck.ip_check.purity_score,
                            recheck.blocking_reasons.len(),
                            recheck.warning_reasons.len()
                        ),
                    });

                    latest_report = recheck;
                    if candidate_passed {
                        any_candidate_passed = true;
                        break;
                    }
                }

                // If every candidate failed re-verification, restore all modified selector groups
                // back to their pre-heal selections in reverse order.
                if !any_candidate_passed && !modified_groups.is_empty() {
                    emit(
                        "heal_rollback",
                        "全部候选节点均未通过复检，正在回滚 Mihomo 策略组选择...",
                        95,
                    );
                    let t_rb = Instant::now();
                    let mut rollback_notes = Vec::new();
                    let mut rollback_targets = Vec::new();
                    let mut rollback_ok = true;

                    for group in modified_groups.iter().rev() {
                        if let Some(orig_now) = pre_heal_selections.get(group) {
                            rollback_targets.push(format!("{} -> {}", group, orig_now));
                            match client.switch_proxy(group, orig_now).await {
                                Ok(_) => {
                                    rollback_notes.push(format!("已恢复 {} -> {}", group, orig_now))
                                }
                                Err(e) => {
                                    rollback_ok = false;
                                    rollback_notes.push(format!(
                                        "恢复 {} -> {} 失败：{}",
                                        group, orig_now, e
                                    ));
                                }
                            }
                        }
                    }

                    if !rollback_targets.is_empty() {
                        let _ = close_anthropic_connections(client).await;
                        heal_log.steps.push(HealStep {
                            timestamp: Utc::now(),
                            action: "rollback_proxy_node".into(),
                            target: Some(rollback_targets.join("，")),
                            success: rollback_ok,
                            duration_ms: t_rb.elapsed().as_millis() as u64,
                            detail: rollback_notes.join("；"),
                        });
                        if did_reverify_in_switch {
                            latest_report = inspect(None).await;
                        }
                    }
                }
            }
        } else {
            heal_log.steps.push(HealStep {
                timestamp: Utc::now(),
                action: "switch_proxy_node".into(),
                target: None,
                success: false,
                duration_ms: 0,
                detail: "无法连接 Mihomo 控制器，无法执行代理节点切换。".into(),
            });
        }
    }

    // Step 4: Flush DNS & re-verify if we didn't already re-verify during node switching
    if !did_reverify_in_switch {
        emit("heal_dns", "正在刷新 Windows DNS 缓存...", 82);
        let t_dns = Instant::now();
        let dns_res = if enable_system_dns_flush {
            flush_windows_dns().await
        } else {
            Ok("测试模式下已跳过 DNS 缓存刷新。".to_string())
        };
        heal_log.steps.push(HealStep {
            timestamp: Utc::now(),
            action: "flush_dns".into(),
            target: Some("ipconfig /flushdns".into()),
            success: dns_res.is_ok(),
            duration_ms: t_dns.elapsed().as_millis() as u64,
            detail: match dns_res {
                Ok(msg) => msg,
                Err(e) => e.to_string(),
            },
        });

        emit("heal_reverify", "正在重新执行全量环境复检...", 90);
        let t_ver = Instant::now();
        let recheck = inspect(None).await;
        heal_log.steps.push(HealStep {
            timestamp: Utc::now(),
            action: "reverify_full".into(),
            target: None,
            success: recheck.verdict != Verdict::Red,
            duration_ms: t_ver.elapsed().as_millis() as u64,
            detail: format!(
                "自愈后结论：{}（拦截 {} 项，警告 {} 项）",
                verdict_cn(recheck.verdict),
                recheck.blocking_reasons.len(),
                recheck.warning_reasons.len()
            ),
        });
        latest_report = recheck;
    }

    heal_log.succeeded = latest_report.verdict == Verdict::Green;
    latest_report.heal_log = heal_log;
    emit("done", "自动修复与复检已完成。", 100);
    latest_report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::SafeSnapshot;

    #[test]
    fn builds_deduplicated_candidates_with_last_safe_first() {
        let cfg = AppConfig {
            whitelist_nodes: vec![
                WhitelistNode {
                    group: "🏠 家宽".into(),
                    node: "🇺🇸 美国家宽 · 01".into(),
                },
                WhitelistNode {
                    group: "🏠 家宽".into(),
                    node: "🇯🇵 东京家宽 · 01".into(),
                },
            ],
            ..Default::default()
        };

        let state = PersistentState {
            last_safe_snapshot: Some(SafeSnapshot {
                timestamp: Utc::now(),
                exit_ip: "198.51.100.19".into(),
                country_code: "JP".into(),
                asn: Some(64512),
                org: None,
                selector_group: Some("🏠 家宽".into()),
                selected_node: Some("🇯🇵 东京家宽 · 01".into()),
                leaf_node: Some("🇯🇵 东京 · 家宽 · 01 · 电信 · Hy2".into()),
                purity_score: 100,
            }),
            history: vec![],
        };

        let cands = build_heal_candidates(&cfg, &state);
        assert_eq!(cands.len(), 2);
        // Last verified safe node MUST come first, without duplicating it later!
        assert_eq!(cands[0].node, "🇯🇵 东京家宽 · 01");
        assert_eq!(cands[1].node, "🇺🇸 美国家宽 · 01");
    }
}
