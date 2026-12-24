use crate::config::AppConfig;
use crate::mihomo::{
    format_proxy_target_zh, infer_region_from_node_name, resolve_proxy_chain, MihomoClient,
    RawMihomoRule, RawProxyEntry,
};
use crate::types::{DomainRouteResult, RoutingAuditReport};
use regex::Regex;
use std::collections::{HashMap, HashSet};

pub const ANTHROPIC_AUDIT_DOMAINS: &[(&str, bool)] = &[
    ("claude.ai", true),
    ("api.anthropic.com", true),
    ("console.anthropic.com", true),
    ("statsig.anthropic.com", true),
    ("claudeusercontent.com", true),
    ("a-cdn.claude.ai", true),
    ("anthropic.com", true),
    ("sentry.io", false),
    ("o1158394.ingest.sentry.io", false),
    ("statsigapi.net", false),
    ("events.statsigapi.net", false),
];

pub async fn audit_routing(
    cfg: &AppConfig,
    client_opt: Option<&MihomoClient>,
) -> (RoutingAuditReport, Option<HashMap<String, RawProxyEntry>>) {
    let Some(client) = client_opt else {
        return (
            RoutingAuditReport {
                mihomo_connected: false,
                mihomo_endpoint: None,
                mihomo_version: None,
                mihomo_mode: None,
                mihomo_error: Some("Mihomo / Clash Verge 控制器不可用。".to_string()),
                primary_anthropic_group: None,
                primary_selector_group: None,
                primary_selected_node: None,
                primary_leaf_node: None,
                primary_inferred_region: None,
                domains: Vec::new(),
                core_leaks: vec!["无法连接 Mihomo 控制器，无法执行路由分流审计。".into()],
                split_exit_detected: false,
                split_exit_detail: None,
            },
            None,
        );
    };

    let (ver_res, cfg_res, proxies_res, rules_res) = tokio::join!(
        client.get_version(),
        client.get_configs(),
        client.get_proxies(),
        client.get_rules()
    );

    let version = ver_res.ok().map(|v| v.version);
    let mode = cfg_res
        .as_ref()
        .ok()
        .map(|c| c.mode.to_lowercase())
        .unwrap_or_else(|| "rule".to_string());

    let proxies = match proxies_res {
        Ok(p) => p,
        Err(err) => {
            return (
                RoutingAuditReport {
                    mihomo_connected: false,
                    mihomo_endpoint: Some(client.endpoint.to_string()),
                    mihomo_version: version,
                    mihomo_mode: Some(mode),
                    mihomo_error: Some(format!("读取 Mihomo 节点列表（/proxies）失败：{}", err)),
                    primary_anthropic_group: None,
                    primary_selector_group: None,
                    primary_selected_node: None,
                    primary_leaf_node: None,
                    primary_inferred_region: None,
                    domains: Vec::new(),
                    core_leaks: vec![format!("读取 Mihomo 节点列表（/proxies）失败：{}", err)],
                    split_exit_detected: false,
                    split_exit_detail: None,
                },
                None,
            );
        }
    };

    let rules = rules_res.unwrap_or_default();
    let report = evaluate_routing_snapshot(
        cfg,
        &client.endpoint.to_string(),
        version,
        &mode,
        &proxies,
        &rules,
    );
    (report, Some(proxies))
}

pub fn evaluate_routing_snapshot(
    cfg: &AppConfig,
    endpoint: &str,
    version: Option<String>,
    mode: &str,
    proxies: &HashMap<String, RawProxyEntry>,
    rules: &[RawMihomoRule],
) -> RoutingAuditReport {
    let mut domains = Vec::with_capacity(ANTHROPIC_AUDIT_DOMAINS.len());
    let mut core_leaks = Vec::new();

    for &(domain, is_core) in ANTHROPIC_AUDIT_DOMAINS {
        let result = match_domain_route(cfg, mode, proxies, rules, domain, is_core);
        if is_core && (result.is_direct_or_reject || result.is_restricted_node) {
            core_leaks.push(format!(
                "{} -> {}（最终节点：{}，地区：{}）",
                result.domain,
                format_proxy_target_zh(&result.target_group),
                format_proxy_target_zh(&result.leaf_node),
                result.inferred_region.as_deref().unwrap_or("未知")
            ));
        }
        domains.push(result);
    }

    let primary = domains.iter().find(|d| d.domain == "claude.ai");
    let primary_anthropic_group = primary.map(|d| d.target_group.clone());
    let primary_selector_group = primary.and_then(|d| d.controllable_selector_group.clone());
    let primary_selected_node = primary.and_then(|d| d.controllable_selected_node.clone());
    let primary_leaf_node = primary.map(|d| d.leaf_node.clone());
    let primary_inferred_region = primary.and_then(|d| d.inferred_region.clone());

    // Detect split exit across core domains or between core and auxiliary telemetry domains
    let core_leaves: HashSet<&str> = domains
        .iter()
        .filter(|d| d.is_core)
        .map(|d| d.leaf_node.as_str())
        .collect();
    let all_regions: HashSet<String> = domains
        .iter()
        .filter_map(|d| d.inferred_region.clone())
        .collect();

    let mut split_notes = Vec::new();
    if core_leaves.len() > 1 {
        let mut leaves: Vec<&str> = core_leaves
            .into_iter()
            .map(format_proxy_target_zh)
            .collect();
        leaves.sort_unstable();
        leaves.dedup();
        split_notes.push(format!(
            "核心 Anthropic 域名分流到了多个不同的出站节点：{}",
            leaves.join("、")
        ));
    }
    if let Some(primary_leaf) = primary_leaf_node.as_deref() {
        let aux_diff: Vec<String> = domains
            .iter()
            .filter(|d| !d.is_core && d.leaf_node != primary_leaf)
            .map(|d| {
                format!(
                    "{} -> {} ({})",
                    d.domain,
                    format_proxy_target_zh(&d.leaf_node),
                    d.inferred_region.as_deref().unwrap_or("?")
                )
            })
            .collect();
        if !aux_diff.is_empty() {
            split_notes.push(format!(
                "遥测/辅助域名使用的出站节点与 claude.ai（{}）不一致：{}",
                format_proxy_target_zh(primary_leaf),
                aux_diff.join("；")
            ));
        }
    } else if all_regions.len() > 1 {
        split_notes.push(format!(
            "已审计域名跨越多个推断国家/地区：{}",
            all_regions.into_iter().collect::<Vec<_>>().join("、")
        ));
    }

    let split_exit_detected = !split_notes.is_empty();
    let split_exit_detail = if split_notes.is_empty() {
        None
    } else {
        Some(split_notes.join(" | "))
    };

    RoutingAuditReport {
        mihomo_connected: true,
        mihomo_endpoint: Some(endpoint.to_string()),
        mihomo_version: version,
        mihomo_mode: Some(mode.to_string()),
        mihomo_error: None,
        primary_anthropic_group,
        primary_selector_group,
        primary_selected_node,
        primary_leaf_node,
        primary_inferred_region,
        domains,
        core_leaks,
        split_exit_detected,
        split_exit_detail,
    }
}

pub fn match_domain_route(
    cfg: &AppConfig,
    mode: &str,
    proxies: &HashMap<String, RawProxyEntry>,
    rules: &[RawMihomoRule],
    domain: &str,
    is_core: bool,
) -> DomainRouteResult {
    let lower_domain = domain.to_lowercase();

    let (rule_idx, rule_type, rule_payload, target_group) = if mode.eq_ignore_ascii_case("direct") {
        (
            None,
            "ModeDirect".to_string(),
            "direct".to_string(),
            "DIRECT".to_string(),
        )
    } else if mode.eq_ignore_ascii_case("global") {
        (
            None,
            "ModeGlobal".to_string(),
            "global".to_string(),
            "GLOBAL".to_string(),
        )
    } else {
        match find_matching_rule(&lower_domain, rules) {
            Some((idx, r)) => (idx, r.rule_type.clone(), r.payload.clone(), r.proxy.clone()),
            None => (
                None,
                "ImplicitMatch".to_string(),
                String::new(),
                "DIRECT".to_string(),
            ),
        }
    };

    let resolved = resolve_proxy_chain(proxies, &target_group);
    let leaf_upper = resolved.leaf_node.to_uppercase();
    let is_direct_or_reject = matches!(
        leaf_upper.as_str(),
        "DIRECT" | "REJECT" | "REJECT-DROP" | "PASS"
    );

    let inferred_region = infer_region_from_node_name(&resolved.leaf_node).or_else(|| {
        resolved
            .chain
            .iter()
            .rev()
            .find_map(|hop| infer_region_from_node_name(hop))
    });
    let is_restricted_node = inferred_region
        .as_deref()
        .map(|code| cfg.is_country_restricted(code))
        .unwrap_or(false);

    let (controllable_selector_group, controllable_selected_node) = match resolved.deepest_selector
    {
        Some((g, n)) => (Some(g), Some(n)),
        None => (None, None),
    };

    DomainRouteResult {
        domain: domain.to_string(),
        is_core,
        matched_rule_index: rule_idx,
        matched_rule_type: rule_type,
        matched_rule_payload: rule_payload,
        target_group,
        proxy_chain: resolved.chain,
        controllable_selector_group,
        controllable_selected_node,
        leaf_node: resolved.leaf_node,
        inferred_region,
        is_direct_or_reject,
        is_restricted_node,
    }
}

fn find_matching_rule<'a>(
    lower_domain: &str,
    rules: &'a [RawMihomoRule],
) -> Option<(Option<usize>, &'a RawMihomoRule)> {
    for (i, rule) in rules.iter().enumerate() {
        let rt = rule.rule_type.to_lowercase();
        let payload = rule.payload.trim().to_lowercase();
        let matched = match rt.as_str() {
            "domain" => lower_domain == payload,
            "domainsuffix" | "domain-suffix" => {
                lower_domain == payload || lower_domain.ends_with(&format!(".{}", payload))
            }
            "domainkeyword" | "domain-keyword" => {
                !payload.is_empty() && lower_domain.contains(&payload)
            }
            "domainregex" | "domain-regex" => Regex::new(&rule.payload)
                .map(|re| re.is_match(lower_domain))
                .unwrap_or(false),
            "domainwildcard" | "domain-wildcard" => match_domain_wildcard(lower_domain, &payload),
            "geosite" => match payload.as_str() {
                "anthropic" | "claude" | "category-ai-!cn" | "category-ai-chat-!cn" => {
                    lower_domain.contains("anthropic") || lower_domain.contains("claude")
                }
                "geolocation-!cn" => true,
                _ => false,
            },
            "ruleset" | "rule-set" => {
                let is_anthropic_domain =
                    lower_domain.contains("anthropic") || lower_domain.contains("claude");
                if !is_anthropic_domain {
                    false
                } else {
                    let tokens: Vec<&str> = payload
                        .split(|c: char| !c.is_ascii_alphanumeric())
                        .filter(|t| !t.is_empty())
                        .collect();
                    let is_cn_or_direct = tokens
                        .iter()
                        .any(|t| matches!(*t, "cn" | "china" | "direct" | "reject" | "lan"));
                    !is_cn_or_direct
                        && tokens
                            .iter()
                            .any(|t| matches!(*t, "anthropic" | "claude" | "ai" | "aigc"))
                }
            }
            "match" => true,
            _ => false,
        };
        if matched {
            return Some((rule.index.or(Some(i)), rule));
        }
    }
    None
}

fn match_domain_wildcard(domain: &str, pattern: &str) -> bool {
    if let Some(suffix) = pattern.strip_prefix("+.") {
        domain == suffix || domain.ends_with(&format!(".{}", suffix))
    } else if let Some(suffix) = pattern.strip_prefix("*.") {
        if let Some(prefix) = domain.strip_suffix(&format!(".{}", suffix)) {
            !prefix.is_empty() && !prefix.contains('.')
        } else {
            false
        }
    } else {
        domain == pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_proxies() -> HashMap<String, RawProxyEntry> {
        let mut m = HashMap::new();
        m.insert(
            "🤖 AI".into(),
            RawProxyEntry {
                name: "🤖 AI".into(),
                proxy_type: "Selector".into(),
                now: Some("🏠 家宽".into()),
                all: Some(vec!["🏠 家宽".into(), "ProxyPool".into()]),
                alive: Some(true),
                history: vec![],
            },
        );
        m.insert(
            "🏠 家宽".into(),
            RawProxyEntry {
                name: "🏠 家宽".into(),
                proxy_type: "Selector".into(),
                now: Some("🇯🇵 东京家宽 · 01".into()),
                all: Some(vec!["🇯🇵 东京家宽 · 01".into(), "🇭🇰 香港家宽 · 01".into()]),
                alive: Some(true),
                history: vec![],
            },
        );
        m.insert(
            "ProxyPool".into(),
            RawProxyEntry {
                name: "ProxyPool".into(),
                proxy_type: "Selector".into(),
                now: Some("🇸🇬 新加坡 · 01".into()),
                all: Some(vec!["🇸🇬 新加坡 · 01".into()]),
                alive: Some(true),
                history: vec![],
            },
        );
        m
    }

    #[test]
    fn evaluates_split_exit_and_core_leaks() {
        let cfg = AppConfig::default();
        let proxies = sample_proxies();
        let rules = vec![
            RawMihomoRule {
                index: Some(1),
                rule_type: "DomainSuffix".into(),
                payload: "claude.ai".into(),
                proxy: "🤖 AI".into(),
            },
            RawMihomoRule {
                index: Some(2),
                rule_type: "DomainSuffix".into(),
                payload: "anthropic.com".into(),
                proxy: "🤖 AI".into(),
            },
            RawMihomoRule {
                index: Some(3),
                rule_type: "DomainSuffix".into(),
                payload: "claudeusercontent.com".into(),
                proxy: "🤖 AI".into(),
            },
            RawMihomoRule {
                index: Some(99),
                rule_type: "Match".into(),
                payload: "".into(),
                proxy: "ProxyPool".into(),
            },
        ];

        let report = evaluate_routing_snapshot(
            &cfg,
            "pipe:test",
            Some("v1.19".into()),
            "rule",
            &proxies,
            &rules,
        );
        assert!(report.core_leaks.is_empty());
        assert_eq!(
            report.primary_leaf_node.as_deref(),
            Some("🇯🇵 东京家宽 · 01")
        );
        assert_eq!(report.primary_inferred_region.as_deref(), Some("JP"));
        assert!(report.split_exit_detected); // sentry.io hits ProxyPool (SG)

        // Now test DIRECT mode -> instant core leaks with Chinese target formatting (raw leaf_node stays DIRECT)
        let direct_report = evaluate_routing_snapshot(
            &cfg,
            "pipe:test",
            Some("v1.19".into()),
            "direct",
            &proxies,
            &rules,
        );
        assert!(!direct_report.core_leaks.is_empty());
        assert_eq!(direct_report.primary_leaf_node.as_deref(), Some("DIRECT"));
        assert!(direct_report
            .core_leaks
            .iter()
            .all(|l| l.contains("直连") && !l.contains("DIRECT")));
    }
}
