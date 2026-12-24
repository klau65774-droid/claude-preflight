use crate::config::AppConfig;
use crate::mihomo::format_proxy_target_zh;
use crate::types::{
    ActionMode, CheckCategory, CheckItem, ClaudeAuditReport, ClockTzReport, DriftReport,
    IpCheckReport, NetworkHygieneReport, PolicyProfile, ResidualGuardReport, RiskTier,
    RoutingAuditReport, Severity, Verdict,
};

#[derive(Debug, Clone)]
pub struct PolicyOutcome {
    pub verdict: Verdict,
    pub can_auto_launch: bool,
    pub can_force_launch: bool,
    pub blocking_reasons: Vec<String>,
    pub warning_reasons: Vec<String>,
    pub checks: Vec<CheckItem>,
}

pub fn is_active_route_whitelisted(cfg: &AppConfig, routing: &RoutingAuditReport) -> bool {
    if cfg.whitelist_nodes.is_empty() {
        return true;
    }
    let current_leaf = routing.primary_leaf_node.as_deref().unwrap_or("");
    let current_sel = routing.primary_selected_node.as_deref().unwrap_or("");
    let chain_nodes: Vec<&str> = routing
        .domains
        .iter()
        .find(|d| d.domain == "claude.ai")
        .map(|d| d.proxy_chain.iter().map(|s| s.as_str()).collect())
        .unwrap_or_default();

    cfg.whitelist_nodes.iter().any(|w| {
        w.node == current_leaf || w.node == current_sel || chain_nodes.iter().any(|h| *h == w.node)
    })
}

fn risk_tier_cn(tier: RiskTier) -> &'static str {
    match tier {
        RiskTier::Low => "低风险",
        RiskTier::Medium => "中风险",
        RiskTier::High => "高风险",
        RiskTier::Unknown => "未知",
    }
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "是"
    } else {
        "否"
    }
}

fn opt_str_or_none(opt: Option<&str>) -> &str {
    opt.unwrap_or("无")
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_policy(
    cfg: &AppConfig,
    profile: PolicyProfile,
    action_mode: ActionMode,
    ip: &IpCheckReport,
    routing: &RoutingAuditReport,
    residual: &ResidualGuardReport,
    network: &NetworkHygieneReport,
    claude_audit: &ClaudeAuditReport,
    clock_tz: &ClockTzReport,
    drift: &DriftReport,
) -> PolicyOutcome {
    let paranoid = profile == PolicyProfile::Paranoid;
    let mut checks = Vec::new();

    // =========================================================================
    // 1. Exit IP Compliance, Purity & Dual-Stack IPv6
    // =========================================================================
    if let Some(exit_ip) = &ip.anthropic_exit_ip {
        let cc = ip.anthropic_country.as_deref().unwrap_or("??");
        let loc_str = format!(
            "{} ({}{})",
            exit_ip,
            cc,
            ip.anthropic_city
                .as_deref()
                .map(|c| format!(", {}", c))
                .unwrap_or_default()
        );

        // 1a. Region compliance
        if ip.is_restricted_region {
            checks.push(CheckItem {
                id: "ip_region".into(),
                category: CheckCategory::ExitIp,
                title: "Anthropic 出口 IP 地区合规".into(),
                severity: Severity::Fail,
                summary: format!("已拦截：出口 IP {} 位于受限地区（{}）。", exit_ip, cc),
                detail: Some(format!(
                    "Anthropic 不支持来自 {} 的访问流量，直接启动 Claude 可能导致账号被封禁。",
                    cc
                )),
                remediation: Some("请将 Mihomo 的 AI/Anthropic 策略组切换至安全的白名单家宽节点（例如 JP/US/SG/GB）。".into()),
            });
        } else if paranoid && !cfg.is_country_whitelisted(cc) {
            checks.push(CheckItem {
                id: "ip_region".into(),
                category: CheckCategory::ExitIp,
                title: "Anthropic 出口 IP 地区合规".into(),
                severity: Severity::Fail,
                summary: format!(
                    "已拦截（偏执模式）：当前国家 {} 不在白名单国家列表（{}）中。",
                    cc,
                    cfg.whitelisted_countries.join("、")
                ),
                detail: Some(format!("检测到 Anthropic 出口：{}", loc_str)),
                remediation: Some(
                    "请切换至白名单国家内的节点，或在设置中更新白名单国家列表。".into(),
                ),
            });
        } else if ip.country_consensus_conflict {
            checks.push(CheckItem {
                id: "ip_region".into(),
                category: CheckCategory::ExitIp,
                title: "Anthropic 出口 IP 地区合规".into(),
                severity: if paranoid {
                    Severity::Fail
                } else {
                    Severity::Warn
                },
                summary: format!(
                    "多个 GeoIP 情报库对出口 IP {} 的归属国家存在分歧（多数判定：{}）。",
                    exit_ip, cc
                ),
                detail: Some("Anthropic 可能会将该 IP 识别为与预期不同的国家或地区。".into()),
                remediation: Some("建议更换为各 GeoIP 数据库归属一致的纯净家宽 IP。".into()),
            });
        } else {
            checks.push(CheckItem {
                id: "ip_region".into(),
                category: CheckCategory::ExitIp,
                title: "Anthropic 出口 IP 地区合规".into(),
                severity: Severity::Pass,
                summary: format!(
                    "Anthropic 出口合规：{}，经由 CF 边缘节点 {}。",
                    loc_str,
                    ip.anthropic_colo.as_deref().unwrap_or("?")
                ),
                detail: ip.anthropic_asn.map(|a| {
                    format!(
                        "AS{} {}（反向域名解析：{}）",
                        a,
                        ip.anthropic_org.as_deref().unwrap_or("未知"),
                        ip.anthropic_rdns.as_deref().unwrap_or("无")
                    )
                }),
                remediation: None,
            });
        }

        // 1b. Domain trace agreement across claude.ai / api.anthropic.com / console.anthropic.com
        if ip.domain_trace_ip_mismatch {
            let trace_summary = ip
                .domain_traces
                .iter()
                .map(|t| format!("{}={}", t.domain, t.ip.as_deref().unwrap_or("失败")))
                .collect::<Vec<_>>()
                .join("，");
            checks.push(CheckItem {
                id: "ip_domain_consistency".into(),
                category: CheckCategory::ExitIp,
                title: "Anthropic 多域名出口一致性".into(),
                severity: if paranoid {
                    Severity::Fail
                } else {
                    Severity::Warn
                },
                summary: format!(
                    "核心 Anthropic 域名探测到多个不同的出口 IP：{}",
                    trace_summary
                ),
                detail: Some("负载均衡或分流不一致可能被风控识别为多 IP 共享会话。".into()),
                remediation: Some("请将 Anthropic 策略组固定到单一节点，避免使用负载均衡。".into()),
            });
        }

        // 1c. Purity / datacenter / VPN / proxy / Tor risk
        let min_purity = if paranoid {
            cfg.paranoid_min_purity
        } else {
            cfg.strict_min_purity
        };
        let high_risk_flags =
            ip.is_datacenter || ip.is_vpn || ip.is_proxy || ip.is_tor || ip.is_abuser;
        let purity_unverified = ip.risk_tier == RiskTier::Unknown;
        if purity_unverified {
            let reason_str = if ip.purity_reasons.is_empty() {
                "没有任何风险评分情报源响应，纯净度未验证".to_string()
            } else {
                ip.purity_reasons.join("；")
            };
            checks.push(CheckItem {
                id: "ip_purity".into(),
                category: CheckCategory::ExitIp,
                title: "出口 IP 纯净度与风险评分".into(),
                severity: if paranoid {
                    Severity::Fail
                } else {
                    Severity::Warn
                },
                summary: format!(
                    "纯净度未验证（{}/100，风险等级：未知）：{}",
                    ip.purity_score, reason_str
                ),
                detail: Some(format!(
                    "风险标记：机房={}，VPN={}，代理={}，洋葱路由={}，滥用={}",
                    yes_no(ip.is_datacenter),
                    yes_no(ip.is_vpn),
                    yes_no(ip.is_proxy),
                    yes_no(ip.is_tor),
                    yes_no(ip.is_abuser)
                )),
                remediation: Some(
                    "请检查代理对 IP 情报源的连通性，或切换至已验证的纯净家宽节点。".into(),
                ),
            });
        } else if ip.purity_score < min_purity || (paranoid && high_risk_flags) {
            checks.push(CheckItem {
                id: "ip_purity".into(),
                category: CheckCategory::ExitIp,
                title: "出口 IP 纯净度与风险评分".into(),
                severity: if paranoid {
                    Severity::Fail
                } else {
                    Severity::Warn
                },
                summary: format!(
                    "纯净度 {}/100（{}）：{}",
                    ip.purity_score,
                    risk_tier_cn(ip.risk_tier),
                    ip.purity_reasons.join("；")
                ),
                detail: Some(format!(
                    "风险标记：机房={}，VPN={}，代理={}，洋葱路由={}，滥用={}",
                    yes_no(ip.is_datacenter),
                    yes_no(ip.is_vpn),
                    yes_no(ip.is_proxy),
                    yes_no(ip.is_tor),
                    yes_no(ip.is_abuser)
                )),
                remediation: Some("建议切换至纯净度更高的家宽/住宅 ISP 节点。".into()),
            });
        } else if high_risk_flags {
            checks.push(CheckItem {
                id: "ip_purity".into(),
                category: CheckCategory::ExitIp,
                title: "出口 IP 纯净度与风险评分".into(),
                severity: Severity::Warn,
                summary: format!(
                    "纯净度 {}/100，但触发机房/代理标记：{}",
                    ip.purity_score,
                    ip.purity_reasons.join("；")
                ),
                detail: None,
                remediation: Some("建议优先使用住宅/家宽 ISP 出口以获得更高账号安全性。".into()),
            });
        } else {
            checks.push(CheckItem {
                id: "ip_purity".into(),
                category: CheckCategory::ExitIp,
                title: "出口 IP 纯净度与风险评分".into(),
                severity: Severity::Pass,
                summary: format!(
                    "高纯净度 {}/100（{}），共 {} 个情报源正常响应。",
                    ip.purity_score,
                    risk_tier_cn(ip.risk_tier),
                    ip.sources.iter().filter(|s| s.ok).count()
                ),
                detail: Some(ip.purity_reasons.join("；")),
                remediation: None,
            });
        }

        // 1d. Paranoid pinned ASN check
        if paranoid && !cfg.pinned_asns.is_empty() {
            match ip.anthropic_asn {
                Some(asn) if cfg.pinned_asns.contains(&asn) => {
                    checks.push(CheckItem {
                        id: "paranoid_asn".into(),
                        category: CheckCategory::ExitIp,
                        title: "锁定 ASN 校验".into(),
                        severity: Severity::Pass,
                        summary: format!("当前 ASN（AS{}）匹配已锁定的 ASN 白名单。", asn),
                        detail: None,
                        remediation: None,
                    });
                }
                other => {
                    let cur_asn = other
                        .map(|a| format!("AS{}", a))
                        .unwrap_or_else(|| "未知".to_string());
                    let pinned_list = cfg
                        .pinned_asns
                        .iter()
                        .map(|a| format!("AS{}", a))
                        .collect::<Vec<_>>()
                        .join("、");
                    checks.push(CheckItem {
                        id: "paranoid_asn".into(),
                        category: CheckCategory::ExitIp,
                        title: "锁定 ASN 校验".into(),
                        severity: Severity::Fail,
                        summary: format!(
                            "已拦截（偏执模式）：当前 ASN（{}）不在已锁定列表（{}）中。",
                            cur_asn, pinned_list
                        ),
                        detail: None,
                        remediation: Some("请切换回属于已锁定 ASN 的节点。".into()),
                    });
                }
            }
        }
    } else {
        let trace_errs: Vec<String> = ip
            .domain_traces
            .iter()
            .map(|t| format!("{}={}", t.domain, t.error.as_deref().unwrap_or("未返回 IP")))
            .collect();
        let mut detail_parts = Vec::new();
        if !trace_errs.is_empty() {
            detail_parts.push(format!("Anthropic 探测详情：{}", trace_errs.join("；")));
        }
        if let Some(def_ip) = &ip.default_exit_ip {
            detail_parts.push(format!(
                "默认代理出口 {}（{}）在规则分流模式下不可信，不能代表 Anthropic 实际流量出口。",
                def_ip,
                ip.default_country.as_deref().unwrap_or("?")
            ));
        }
        if detail_parts.is_empty() {
            detail_parts
                .push("缺少有效的 Anthropic 实时探测结果，无法保证当前出口地区安全。".into());
        }
        checks.push(CheckItem {
            id: "ip_region".into(),
            category: CheckCategory::ExitIp,
            title: "Anthropic 出口 IP 验证".into(),
            severity: Severity::Fail,
            summary: "已拦截：无法验证 Anthropic 出口 IP（全部 Anthropic 域名探测均失败）。".into(),
            detail: Some(detail_parts.join(" | ")),
            remediation: Some("当前 Anthropic/AI 代理节点可能已失效或超时，请切换至健康的白名单家宽节点，或运行自动修复。".into()),
        });
    }

    // 1e. IPv6 Leak Check
    if ip.ipv6_leak_detected {
        checks.push(CheckItem {
            id: "ipv6_leak".into(),
            category: CheckCategory::ExitIp,
            title: "IPv6 泄漏检测".into(),
            severity: Severity::Fail,
            summary: format!(
                "已拦截：检测到 IPv6 泄漏或受限地区 IPv6 出口（直连={}，代理={}）。",
                opt_str_or_none(ip.ipv6_direct_ip.as_deref()),
                opt_str_or_none(ip.ipv6_proxy_ip.as_deref())
            ),
            detail: Some(
                "未走代理或位于受限地区的 IPv6 流量可能向 Anthropic 暴露真实宽带位置。".into(),
            ),
            remediation: Some("请在 Mihomo TUN 中启用 IPv6 接管，或在物理网卡上禁用 IPv6。".into()),
        });
    } else {
        let v6_note = match (&ip.ipv6_proxy_ip, &ip.ipv6_direct_ip) {
            (None, None) => "未检测到直连 IPv6 泄漏（当前仅通过 IPv4 出站）。".to_string(),
            (p, d) => format!(
                "IPv6 出站一致（代理={}，直连={}）。",
                opt_str_or_none(p.as_deref()),
                opt_str_or_none(d.as_deref())
            ),
        };
        checks.push(CheckItem {
            id: "ipv6_leak".into(),
            category: CheckCategory::ExitIp,
            title: "IPv6 泄漏检测".into(),
            severity: Severity::Pass,
            summary: v6_note,
            detail: None,
            remediation: None,
        });
    }

    // =========================================================================
    // 2. Anthropic Full-Domain Routing Audit (Mihomo)
    // =========================================================================
    if !routing.mihomo_connected {
        checks.push(CheckItem {
            id: "mihomo_routing".into(),
            category: CheckCategory::Routing,
            title: "Mihomo 控制器与路由审计".into(),
            severity: Severity::Fail,
            summary: format!(
                "已拦截：无法连接 Clash Verge / Mihomo API（{}）。",
                routing.mihomo_error.as_deref().unwrap_or("控制器不可达")
            ),
            detail: None,
            remediation: Some("请启动 Clash Verge Rev 并确认 Mihomo 内核正在运行。".into()),
        });
    } else {
        if !routing.core_leaks.is_empty() {
            checks.push(CheckItem {
                id: "core_routing".into(),
                category: CheckCategory::Routing,
                title: "核心 Anthropic 域名分流".into(),
                severity: Severity::Fail,
                summary: format!(
                    "已拦截：{} 个核心 Anthropic 域名路由到了直连/拒绝或受限地区节点。",
                    routing.core_leaks.len()
                ),
                detail: Some(routing.core_leaks.join(" | ")),
                remediation: Some("请将 Anthropic 策略组切换至非受限安全节点，并确保规则完整覆盖 claude.ai 与 anthropic.com。".into()),
            });
        } else {
            let mode_raw = routing.mihomo_mode.as_deref().unwrap_or("");
            let mode_cn = match mode_raw.to_ascii_lowercase().as_str() {
                "rule" => "规则模式",
                "global" => "全局模式",
                "direct" => "直连模式",
                _ if !mode_raw.is_empty() => mode_raw,
                _ => "未知",
            };
            checks.push(CheckItem {
                id: "core_routing".into(),
                category: CheckCategory::Routing,
                title: "核心 Anthropic 域名分流".into(),
                severity: Severity::Pass,
                summary: format!(
                    "全部核心 Anthropic 域名均正常经由 {} -> {}（{}）出站。",
                    routing
                        .primary_anthropic_group
                        .as_deref()
                        .map(format_proxy_target_zh)
                        .unwrap_or("?"),
                    routing
                        .primary_leaf_node
                        .as_deref()
                        .map(format_proxy_target_zh)
                        .unwrap_or("?"),
                    routing.primary_inferred_region.as_deref().unwrap_or("?")
                ),
                detail: Some(format!(
                    "Mihomo {}（{}）运行模式：{}",
                    routing.mihomo_version.as_deref().unwrap_or("?"),
                    routing
                        .mihomo_endpoint
                        .as_deref()
                        .map(crate::mihomo::format_endpoint_display_zh)
                        .unwrap_or_else(|| "?".to_string()),
                    mode_cn
                )),
                remediation: None,
            });
        }

        // Auxiliary/telemetry restricted region check (always Fail if sentry/statsig hits HK/CN!)
        let aux_restricted: Vec<String> = routing
            .domains
            .iter()
            .filter(|d| !d.is_core && (d.is_restricted_node || d.is_direct_or_reject))
            .map(|d| {
                let leaf_zh = format_proxy_target_zh(&d.leaf_node);
                match d.inferred_region.as_deref() {
                    Some(region) => format!("{} -> {}（{}）", d.domain, leaf_zh, region),
                    None => format!("{} -> {}", d.domain, leaf_zh),
                }
            })
            .collect();

        if !aux_restricted.is_empty() {
            checks.push(CheckItem {
                id: "aux_routing".into(),
                category: CheckCategory::Routing,
                title: "遥测与辅助域名分流".into(),
                severity: Severity::Fail,
                summary: format!(
                    "已拦截：辅助遥测域名路由至直连或受限地区节点：{}",
                    aux_restricted.join("；")
                ),
                detail: Some("sentry.io、statsigapi.net 等遥测域名走直连或香港/中国大陆节点会暴露真实地区并触发风控。".into()),
                remediation: Some("请将默认兜底策略组切离受限地区/直连，或为 sentry.io、statsigapi.net 添加规则指向 AI 策略组。".into()),
            });
        } else if routing.split_exit_detected {
            checks.push(CheckItem {
                id: "aux_routing".into(),
                category: CheckCategory::Routing,
                title: "遥测与辅助域名分流".into(),
                severity: if paranoid { Severity::Fail } else { Severity::Warn },
                summary: "检测到核心 Anthropic 域名与辅助遥测域名出口节点不一致。".into(),
                detail: routing.split_exit_detail.clone(),
                remediation: Some("建议将默认/兜底策略组对齐到 AI 节点所在地区，或将 sentry.io、statsigapi.net 加入 AI 规则组。".into()),
            });
        } else {
            checks.push(CheckItem {
                id: "aux_routing".into(),
                category: CheckCategory::Routing,
                title: "遥测与辅助域名分流".into(),
                severity: Severity::Pass,
                summary: "全部核心域名与遥测域名均共用一致的非受限出站节点。".into(),
                detail: None,
                remediation: None,
            });
        }

        // Paranoid pinned whitelist node check
        if paranoid && !cfg.whitelist_nodes.is_empty() {
            let current_leaf =
                format_proxy_target_zh(routing.primary_leaf_node.as_deref().unwrap_or(""));
            let matched = is_active_route_whitelisted(cfg, routing);

            if matched {
                checks.push(CheckItem {
                    id: "paranoid_whitelist_node".into(),
                    category: CheckCategory::Routing,
                    title: "偏执模式白名单节点锁定".into(),
                    severity: Severity::Pass,
                    summary: format!("当前出站节点（{}）位于已配置的白名单中。", current_leaf),
                    detail: None,
                    remediation: None,
                });
            } else {
                checks.push(CheckItem {
                    id: "paranoid_whitelist_node".into(),
                    category: CheckCategory::Routing,
                    title: "偏执模式白名单节点锁定".into(),
                    severity: Severity::Fail,
                    summary: format!(
                        "已拦截（偏执模式）：当前出站节点（{}）不在白名单节点列表（共 {} 项）中。",
                        current_leaf,
                        cfg.whitelist_nodes.len()
                    ),
                    detail: None,
                    remediation: Some("请手动切换至白名单内的节点，或运行自动修复。".into()),
                });
            }
        }
    }

    // =========================================================================
    // 3. Residual Processes & Active Anthropic Connections
    // =========================================================================
    let total_procs =
        residual.claude_desktop_processes.len() + residual.claude_code_processes.len();
    let active_conns = residual.active_anthropic_connections.len();

    if total_procs > 0 {
        checks.push(CheckItem {
            id: "residual_processes".into(),
            category: CheckCategory::ResidualGuard,
            title: "残留 Claude 进程检查".into(),
            severity: Severity::Fail,
            summary: format!(
                "已拦截：检测到 {} 个残留 Claude Desktop 进程和 {} 个 Claude Code 进程。",
                residual.claude_desktop_processes.len(),
                residual.claude_code_processes.len()
            ),
            detail: Some(
                residual
                    .claude_desktop_processes
                    .iter()
                    .chain(residual.claude_code_processes.iter())
                    .map(|p| format!("{} (PID {})", p.name, p.pid))
                    .collect::<Vec<_>>()
                    .join("，"),
            ),
            remediation: Some(
                "启动前请先终止全部残留 Claude 进程，避免不同出口 IP 串联污染会话。".into(),
            ),
        });
    } else {
        checks.push(CheckItem {
            id: "residual_processes".into(),
            category: CheckCategory::ResidualGuard,
            title: "残留 Claude 进程检查".into(),
            severity: Severity::Pass,
            summary: "未检测到后台残留的 Claude Desktop 或 Claude Code 进程。".into(),
            detail: None,
            remediation: None,
        });
    }

    if active_conns > 0 {
        checks.push(CheckItem {
            id: "residual_connections".into(),
            category: CheckCategory::ResidualGuard,
            title: "活跃 Anthropic 连接检查".into(),
            severity: Severity::Fail,
            summary: format!(
                "已拦截：Mihomo 中存在 {} 条活跃的 Anthropic/Claude 连接。",
                active_conns
            ),
            detail: Some(
                residual
                    .active_anthropic_connections
                    .iter()
                    .take(6)
                    .map(|c| {
                        let chain_zh = c
                            .chains
                            .iter()
                            .map(|h| format_proxy_target_zh(h))
                            .collect::<Vec<_>>()
                            .join(" <- ");
                        format!("{} 经由 [{}]", c.host, chain_zh)
                    })
                    .collect::<Vec<_>>()
                    .join(" | "),
            ),
            remediation: Some("请先通过 Mihomo 关闭旧的 Anthropic 活跃连接，再开始新会话。".into()),
        });
    } else {
        checks.push(CheckItem {
            id: "residual_connections".into(),
            category: CheckCategory::ResidualGuard,
            title: "活跃 Anthropic 连接检查".into(),
            severity: Severity::Pass,
            summary: format!(
                "无残留的 Anthropic/Claude 活跃连接（Mihomo 当前总连接数：{}）。",
                residual.total_mihomo_connections
            ),
            detail: None,
            remediation: None,
        });
    }

    // =========================================================================
    // 4. Proxy & Network Hygiene
    // =========================================================================
    let proxy_ok =
        network.tun_adapter_up || (network.mixed_port_listening && network.system_proxy_enabled);
    if !proxy_ok {
        checks.push(CheckItem {
            id: "proxy_tun".into(),
            category: CheckCategory::NetworkHygiene,
            title: "代理与 TUN 网卡状态".into(),
            severity: Severity::Fail,
            summary: format!(
                "已拦截：Mihomo TUN（运行={}）与本地系统代理 127.0.0.1:{}（监听={}，系统代理={}）均未就绪。",
                yes_no(network.tun_adapter_up),
                network.mixed_port,
                yes_no(network.mixed_port_listening),
                yes_no(network.system_proxy_enabled)
            ),
            detail: None,
            remediation: Some("请在 Clash Verge Rev 中开启 TUN 模式和/或系统代理。".into()),
        });
    } else if !network.tun_adapter_up {
        checks.push(CheckItem {
            id: "proxy_tun".into(),
            category: CheckCategory::NetworkHygiene,
            title: "代理与 TUN 网卡状态".into(),
            severity: if paranoid { Severity::Fail } else { Severity::Warn },
            summary: format!(
                "系统代理已开启（127.0.0.1:{}），但 Mihomo TUN 网卡未运行。",
                network.mixed_port
            ),
            detail: Some("未开启 TUN 模式时，忽略 Windows 系统代理的进程或 Electron 子组件可能直接走本地网络泄漏。".into()),
            remediation: Some("建议在 Clash Verge Rev 中开启 TUN 模式以实现全系统流量接管。".into()),
        });
    } else {
        checks.push(CheckItem {
            id: "proxy_tun".into(),
            category: CheckCategory::NetworkHygiene,
            title: "代理与 TUN 网卡状态".into(),
            severity: Severity::Pass,
            summary: format!(
                "TUN 已运行（{}）且混合端口 {} 正常监听（系统代理：{}）。",
                network.tun_adapter_name.as_deref().unwrap_or("Mihomo"),
                network.mixed_port,
                if network.system_proxy_enabled {
                    network.system_proxy_server.as_deref().unwrap_or("已开启")
                } else {
                    "未开启"
                }
            ),
            detail: None,
            remediation: None,
        });
    }

    if network.dns_leak_suspected {
        checks.push(CheckItem {
            id: "dns_hygiene".into(),
            category: CheckCategory::NetworkHygiene,
            title: "DNS 与 Fake-IP 卫生".into(),
            severity: Severity::Fail,
            summary: format!(
                "已拦截：疑似存在 DNS 泄漏或 Fake-IP 绕过：{}",
                network.dns_detail
            ),
            detail: None,
            remediation: Some(
                "请刷新 Windows DNS 缓存（ipconfig /flushdns）并检查 Mihomo TUN 的 DNS 劫持设置。"
                    .into(),
            ),
        });
    } else {
        checks.push(CheckItem {
            id: "dns_hygiene".into(),
            category: CheckCategory::NetworkHygiene,
            title: "DNS 与 Fake-IP 卫生".into(),
            severity: Severity::Pass,
            summary: network.dns_detail.clone(),
            detail: None,
            remediation: None,
        });
    }

    if !network.active_conflicting_vpns.is_empty() {
        checks.push(CheckItem {
            id: "vpn_conflicts".into(),
            category: CheckCategory::NetworkHygiene,
            title: "冲突 VPN 网卡排查".into(),
            severity: Severity::Fail,
            summary: format!(
                "已拦截：检测到正在运行的冲突 VPN 网卡：{}",
                network.active_conflicting_vpns.join("，")
            ),
            detail: Some(
                "同时运行多个 VPN/TUN 虚拟网卡容易导致路由劫持和出口 IP 意外跳变。".into(),
            ),
            remediation: Some("请在启动 Claude 前先断开所有冲突的第三方 VPN 客户端。".into()),
        });
    } else if !network.inactive_conflicting_vpns.is_empty() {
        checks.push(CheckItem {
            id: "vpn_conflicts".into(),
            category: CheckCategory::NetworkHygiene,
            title: "冲突 VPN 网卡排查".into(),
            severity: Severity::Pass,
            summary: format!(
                "无活跃的冲突 VPN（已安装的 {} 个虚拟网卡当前均处于断开状态）。",
                network.inactive_conflicting_vpns.len()
            ),
            detail: Some(network.inactive_conflicting_vpns.join("，")),
            remediation: None,
        });
    } else {
        checks.push(CheckItem {
            id: "vpn_conflicts".into(),
            category: CheckCategory::NetworkHygiene,
            title: "冲突 VPN 网卡排查".into(),
            severity: Severity::Pass,
            summary: "未检测到冲突的第三方 VPN 网卡。".into(),
            detail: None,
            remediation: None,
        });
    }

    if !network.proxy_env_conflicts.is_empty() {
        let bypass_conflict = network
            .proxy_env_conflicts
            .iter()
            .any(|c| c.contains("绕过") || c.contains("bypasses Anthropic"));
        checks.push(CheckItem {
            id: "proxy_env".into(),
            category: CheckCategory::NetworkHygiene,
            title: "代理环境变量检查".into(),
            severity: if bypass_conflict || paranoid {
                Severity::Fail
            } else {
                Severity::Warn
            },
            summary: format!("代理环境变量冲突：{}", network.proxy_env_conflicts.join("；")),
            detail: None,
            remediation: Some("请清理冲突的 HTTP_PROXY/HTTPS_PROXY/NO_PROXY 环境变量，或使用本工具的隔离启动功能。".into()),
        });
    } else {
        checks.push(CheckItem {
            id: "proxy_env".into(),
            category: CheckCategory::NetworkHygiene,
            title: "代理环境变量检查".into(),
            severity: Severity::Pass,
            summary: if network.proxy_env_vars.is_empty() {
                "未设置冲突的全局代理环境变量。".into()
            } else {
                format!(
                    "代理环境变量已与混合端口 {} 一致（共设置 {} 项）。",
                    network.mixed_port,
                    network.proxy_env_vars.len()
                )
            },
            detail: None,
            remediation: None,
        });
    }

    // =========================================================================
    // 5. Claude Code Config & Environment Audit
    // =========================================================================
    if claude_audit.has_third_party_base_url {
        // Third-party ANTHROPIC_BASE_URL inside ~/.claude/settings.json cannot be stripped by child env!
        let unstrippable_file_relay =
            action_mode == ActionMode::Code && claude_audit.has_third_party_base_url_in_file;
        let sev = if unstrippable_file_relay
            || (action_mode == ActionMode::Code && (!cfg.claude_code_strip_bad_env || paranoid))
        {
            Severity::Fail
        } else {
            Severity::Warn
        };
        let remediation = if claude_audit.has_third_party_base_url_in_file {
            "请直接从 ~/.claude/settings.json 中移除第三方 ANTHROPIC_BASE_URL（子进程环境变量剥离无法覆盖配置文件）。"
        } else {
            "请从系统环境变量中移除第三方 ANTHROPIC_BASE_URL，或保持「隔离剥离第三方中转变量」开启。"
        };
        checks.push(CheckItem {
            id: "claude_config".into(),
            category: CheckCategory::ClaudeAudit,
            title: "Claude Code 配置与中转审计".into(),
            severity: sev,
            summary: if claude_audit.has_third_party_base_url_in_file {
                "在 ~/.claude 配置文件中检测到第三方 ANTHROPIC_BASE_URL 中转（无法通过子进程环境变量自动剥离）。".into()
            } else {
                "在系统环境变量中检测到第三方 ANTHROPIC_BASE_URL 中转地址。".into()
            },
            detail: Some(
                claude_audit
                    .findings
                    .iter()
                    .map(|f| format!("[{}] {}={}", f.source, f.key, f.masked_value))
                    .collect::<Vec<_>>()
                    .join(" | "),
            ),
            remediation: Some(remediation.into()),
        });
    } else if !claude_audit.findings.is_empty() {
        let has_warn = claude_audit
            .findings
            .iter()
            .any(|f| f.severity >= Severity::Warn);
        checks.push(CheckItem {
            id: "claude_config".into(),
            category: CheckCategory::ClaudeAudit,
            title: "Claude Code 配置与中转审计".into(),
            severity: if has_warn {
                Severity::Warn
            } else {
                Severity::Pass
            },
            summary: format!(
                "发现 {} 项需留意的 Claude 配置或环境变量。",
                claude_audit.findings.len()
            ),
            detail: Some(
                claude_audit
                    .findings
                    .iter()
                    .map(|f| format!("[{}] {}：{}", f.source, f.key, f.message))
                    .collect::<Vec<_>>()
                    .join(" | "),
            ),
            remediation: None,
        });
    } else {
        checks.push(CheckItem {
            id: "claude_config".into(),
            category: CheckCategory::ClaudeAudit,
            title: "Claude Code 配置与中转审计".into(),
            severity: Severity::Pass,
            summary: "Claude Code 环境与配置干净（无第三方中转或认证冲突）。".into(),
            detail: Some(format!(
                "已检测到 Claude Desktop：{}，已检测到 Claude Code：{}",
                yes_no(claude_audit.claude_desktop_detected),
                yes_no(claude_audit.claude_code_detected)
            )),
            remediation: None,
        });
    }

    // =========================================================================
    // 6. System Clock, Timezone & Locale Consistency
    // =========================================================================
    if let Some(drift_s) = clock_tz.clock_drift_secs {
        if drift_s.abs() > cfg.max_clock_drift_secs {
            checks.push(CheckItem {
                id: "clock_drift".into(),
                category: CheckCategory::ClockTimezone,
                title: "系统时钟与 NTP 同步".into(),
                severity: if paranoid {
                    Severity::Fail
                } else {
                    Severity::Warn
                },
                summary: format!(
                    "系统时钟偏移 {:+.1} 秒（允许阈值：{:.0} 秒，校准源：{}）。",
                    drift_s,
                    cfg.max_clock_drift_secs,
                    clock_tz.ntp_source.as_deref().unwrap_or("未知")
                ),
                detail: None,
                remediation: Some(
                    "请同步 Windows 系统时间（w32tm /resync），避免 TLS 证书或登录令牌校验失败。"
                        .into(),
                ),
            });
        } else {
            checks.push(CheckItem {
                id: "clock_drift".into(),
                category: CheckCategory::ClockTimezone,
                title: "系统时钟与 NTP 同步".into(),
                severity: Severity::Pass,
                summary: format!(
                    "系统时钟准确（偏移 {:+.2} 秒，校准源：{}）。",
                    drift_s,
                    clock_tz.ntp_source.as_deref().unwrap_or("NTP")
                ),
                detail: None,
                remediation: None,
            });
        }
    } else {
        checks.push(CheckItem {
            id: "clock_drift".into(),
            category: CheckCategory::ClockTimezone,
            title: "系统时钟与 NTP 同步".into(),
            severity: Severity::Info,
            summary: "无法校验 NTP 时钟偏移（UDP 123 端口与探测时间戳均不可用）。".into(),
            detail: None,
            remediation: None,
        });
    }

    if clock_tz.timezone_mismatch || clock_tz.locale_region_mismatch {
        let sev = if paranoid && cfg.paranoid_block_timezone_mismatch {
            Severity::Fail
        } else {
            Severity::Warn
        };
        let mut parts = Vec::new();
        if clock_tz.timezone_mismatch {
            parts.push(format!(
                "本机时区 {}（{}）与出口 IP 时区 {} 不一致（时差 {:+.1} 小时）",
                clock_tz.local_iana_timezone.as_deref().unwrap_or("?"),
                clock_tz.windows_timezone.as_deref().unwrap_or("?"),
                clock_tz.exit_ip_timezone.as_deref().unwrap_or("?"),
                clock_tz.offset_diff_hours.unwrap_or(0.0)
            ));
        }
        if clock_tz.locale_region_mismatch {
            parts.push(format!(
                "本机区域语言 {} 与出口 IP 国家 {} 不一致",
                clock_tz.local_locale.as_deref().unwrap_or("?"),
                ip.anthropic_country.as_deref().unwrap_or("?")
            ));
        }
        checks.push(CheckItem {
            id: "timezone_locale".into(),
            category: CheckCategory::ClockTimezone,
            title: "时区与区域语言一致性".into(),
            severity: sev,
            summary: parts.join(" | "),
            detail: Some("时区或系统语言不匹配属于软风控信号，将系统时区与常用出口地区对齐有助于降低环境指纹异常。".into()),
            remediation: Some("可选操作：将 Windows 时区调整为与锁定出口一致的地区。".into()),
        });
    } else {
        checks.push(CheckItem {
            id: "timezone_locale".into(),
            category: CheckCategory::ClockTimezone,
            title: "时区与区域语言一致性".into(),
            severity: Severity::Pass,
            summary: format!(
                "本机时区 {} 与区域语言 {} 均与出口地区一致。",
                clock_tz.local_iana_timezone.as_deref().unwrap_or("?"),
                clock_tz.local_locale.as_deref().unwrap_or("?")
            ),
            detail: None,
            remediation: None,
        });
    }

    // =========================================================================
    // 7. Cross-Session Drift History
    // =========================================================================
    if drift.has_previous_snapshot {
        let structural_drift = drift.country_changed || drift.asn_changed || drift.node_changed;
        let ip_only_drift = drift.ip_changed && !structural_drift;

        if let Some(failover_node) = &drift.accepted_failover_node {
            checks.push(CheckItem {
                id: "session_drift".into(),
                category: CheckCategory::DriftHistory,
                title: "跨会话出口漂移检查".into(),
                severity: Severity::Info,
                summary: format!(
                    "自动修复已容灾切换至已批准的白名单节点 {}（{}）。",
                    failover_node, drift.summary
                ),
                detail: Some("无法恢复上次安全快照节点，已接受白名单容灾切换，本次安全启动后将自动刷新基线快照。".into()),
                remediation: None,
            });
        } else if structural_drift {
            checks.push(CheckItem {
                id: "session_drift".into(),
                category: CheckCategory::DriftHistory,
                title: "跨会话出口漂移检查".into(),
                severity: if paranoid {
                    Severity::Fail
                } else {
                    Severity::Warn
                },
                summary: drift.summary.clone(),
                detail: Some("跨会话频繁切换国家、ASN 或代理节点会显著增加账号风控概率。".into()),
                remediation: Some(
                    "建议通过自动修复恢复上次已验证的安全节点，或确认系主动切换地区后手动放行。"
                        .into(),
                ),
            });
        } else if ip_only_drift {
            let sev = if paranoid && cfg.paranoid_block_ip_drift {
                Severity::Fail
            } else {
                Severity::Info
            };
            checks.push(CheckItem {
                id: "session_drift".into(),
                category: CheckCategory::DriftHistory,
                title: "跨会话出口漂移检查".into(),
                severity: sev,
                summary: format!(
                    "{}（国家/ASN/节点未变，属于常见家宽动态 IP 轮换）。",
                    drift.summary
                ),
                detail: None,
                remediation: None,
            });
        } else {
            checks.push(CheckItem {
                id: "session_drift".into(),
                category: CheckCategory::DriftHistory,
                title: "跨会话出口漂移检查".into(),
                severity: Severity::Pass,
                summary: drift.summary.clone(),
                detail: None,
                remediation: None,
            });
        }
    } else {
        checks.push(CheckItem {
            id: "session_drift".into(),
            category: CheckCategory::DriftHistory,
            title: "跨会话出口漂移检查".into(),
            severity: Severity::Info,
            summary: drift.summary.clone(),
            detail: None,
            remediation: None,
        });
    }

    // =========================================================================
    // Final Verdict Aggregation
    // =========================================================================
    let blocking_reasons: Vec<String> = checks
        .iter()
        .filter(|c| c.severity == Severity::Fail)
        .map(|c| format!("{}：{}", c.title, c.summary))
        .collect();
    let warning_reasons: Vec<String> = checks
        .iter()
        .filter(|c| c.severity == Severity::Warn)
        .map(|c| format!("{}：{}", c.title, c.summary))
        .collect();

    let verdict = if !blocking_reasons.is_empty() {
        Verdict::Red
    } else if !warning_reasons.is_empty() {
        Verdict::Yellow
    } else {
        Verdict::Green
    };

    let can_auto_launch = verdict == Verdict::Green;
    // Strict: Red is hard-blocked, Yellow allows manual confirmation.
    // Paranoid: Red has ZERO override; Yellow (only non-critical warnings if any) allows confirmation.
    let can_force_launch = match verdict {
        Verdict::Green => true,
        Verdict::Yellow => true,
        Verdict::Red => false,
    };

    PolicyOutcome {
        verdict,
        can_auto_launch,
        can_force_launch,
        blocking_reasons,
        warning_reasons,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::WhitelistNode;
    use crate::ip_check::synthesize_ip_report;
    use crate::types::{IpSourceReading, SafeSnapshot};
    use chrono::Utc;

    fn baseline_clean() -> (
        IpCheckReport,
        RoutingAuditReport,
        ResidualGuardReport,
        NetworkHygieneReport,
        ClaudeAuditReport,
        ClockTzReport,
        DriftReport,
    ) {
        let ip = IpCheckReport {
            anthropic_exit_ip: Some("198.51.100.19".into()),
            anthropic_country: Some("JP".into()),
            anthropic_country_name: Some("Japan".into()),
            anthropic_city: Some("Tokyo".into()),
            anthropic_asn: Some(64512),
            anthropic_org: Some("Example Residential ISP".into()),
            anthropic_isp: Some("Example Residential ISP".into()),
            anthropic_rdns: Some("res-198-51-100-19.example-isp.net".into()),
            anthropic_timezone: Some("Asia/Tokyo".into()),
            anthropic_utc_offset_secs: Some(32400),
            anthropic_colo: Some("NRT".into()),
            domain_traces: vec![],
            domain_trace_ip_mismatch: false,
            default_exit_ip: Some("198.51.100.19".into()),
            default_country: Some("JP".into()),
            default_colo: Some("NRT".into()),
            ipv6_proxy_ip: None,
            ipv6_direct_ip: None,
            ipv6_leak_detected: false,
            is_restricted_region: false,
            country_consensus_conflict: false,
            is_datacenter: false,
            is_vpn: false,
            is_proxy: false,
            is_tor: false,
            is_abuser: false,
            purity_score: 100,
            risk_tier: RiskTier::Low,
            purity_reasons: vec!["Clean".into()],
            sources: vec![],
            cf_timestamp_secs: None,
        };
        let routing = RoutingAuditReport {
            mihomo_connected: true,
            mihomo_endpoint: Some("pipe:test".into()),
            mihomo_version: Some("v1.19.33".into()),
            mihomo_mode: Some("rule".into()),
            mihomo_error: None,
            primary_anthropic_group: Some("🤖 AI".into()),
            primary_selector_group: Some("🏠 家宽".into()),
            primary_selected_node: Some("🇯🇵 东京家宽 · 01".into()),
            primary_leaf_node: Some("🇯🇵 东京 · 家宽 · 01 · 电信 · Hy2".into()),
            primary_inferred_region: Some("JP".into()),
            domains: vec![],
            core_leaks: vec![],
            split_exit_detected: false,
            split_exit_detail: None,
        };
        let residual = ResidualGuardReport {
            claude_desktop_processes: vec![],
            claude_code_processes: vec![],
            active_anthropic_connections: vec![],
            total_mihomo_connections: 10,
        };
        let network = NetworkHygieneReport {
            tun_enabled_in_mihomo: Some(true),
            tun_adapter_up: true,
            tun_adapter_name: Some("Mihomo (Meta Tunnel)".into()),
            system_proxy_enabled: true,
            system_proxy_server: Some("127.0.0.1:7897".into()),
            system_proxy_override: None,
            mixed_port: 7897,
            mixed_port_listening: true,
            dns_enhanced_mode: Some("fake-ip".into()),
            claude_dns_resolved_ips: vec!["198.18.0.118".into()],
            fake_ip_active: true,
            dns_leak_suspected: false,
            dns_detail: "Mihomo Fake-IP active".into(),
            proxy_env_vars: vec![],
            proxy_env_conflicts: vec![],
            adapters: vec![],
            active_conflicting_vpns: vec![],
            inactive_conflicting_vpns: vec!["Surfshark".into()],
            has_global_ipv6_address: false,
        };
        let claude = ClaudeAuditReport {
            claude_desktop_detected: true,
            claude_desktop_target: Some("msix:Claude_pzs8sxrjxfjjc!Claude".into()),
            claude_code_detected: false,
            claude_code_path: None,
            findings: vec![],
            has_third_party_base_url: false,
            has_third_party_base_url_in_file: false,
            has_auth_conflict: false,
        };
        let clock = ClockTzReport {
            local_time_utc: Utc::now(),
            ntp_source: Some("sntp://time.cloudflare.com:123".into()),
            clock_drift_secs: Some(0.12),
            windows_timezone: Some("Tokyo Standard Time".into()),
            local_iana_timezone: Some("Asia/Tokyo".into()),
            local_utc_offset_secs: 32400,
            local_locale: Some("ja-JP".into()),
            exit_ip_timezone: Some("Asia/Tokyo".into()),
            exit_ip_utc_offset_secs: Some(32400),
            timezone_mismatch: false,
            offset_diff_hours: Some(0.0),
            locale_region_mismatch: false,
        };
        let drift = DriftReport {
            has_previous_snapshot: true,
            previous_snapshot: Some(SafeSnapshot {
                timestamp: Utc::now(),
                exit_ip: "198.51.100.19".into(),
                country_code: "JP".into(),
                asn: Some(64512),
                org: Some("ExampleISP".into()),
                selector_group: Some("🏠 家宽".into()),
                selected_node: Some("🇯🇵 东京家宽 · 01".into()),
                leaf_node: Some("🇯🇵 东京 · 家宽 · 01 · 电信 · Hy2".into()),
                purity_score: 100,
            }),
            ip_changed: false,
            country_changed: false,
            asn_changed: false,
            node_changed: false,
            accepted_failover_node: None,
            summary: "Matches snapshot".into(),
        };
        (ip, routing, residual, network, claude, clock, drift)
    }

    #[test]
    fn clean_environment_passes_green_in_both_profiles() {
        let cfg = AppConfig::default();
        let (ip, routing, residual, network, claude, clock, drift) = baseline_clean();

        let strict = evaluate_policy(
            &cfg,
            PolicyProfile::Strict,
            ActionMode::Desktop,
            &ip,
            &routing,
            &residual,
            &network,
            &claude,
            &clock,
            &drift,
        );
        assert_eq!(strict.verdict, Verdict::Green);
        assert!(strict.can_auto_launch);

        let paranoid = evaluate_policy(
            &cfg,
            PolicyProfile::Paranoid,
            ActionMode::Desktop,
            &ip,
            &routing,
            &residual,
            &network,
            &claude,
            &clock,
            &drift,
        );
        assert_eq!(paranoid.verdict, Verdict::Green);
        assert!(paranoid.can_auto_launch);
    }

    #[test]
    fn restricted_region_is_hard_red_without_override() {
        let cfg = AppConfig::default();
        let (mut ip, routing, residual, network, claude, clock, drift) = baseline_clean();
        ip.anthropic_country = Some("HK".into());
        ip.is_restricted_region = true;

        let out = evaluate_policy(
            &cfg,
            PolicyProfile::Strict,
            ActionMode::Desktop,
            &ip,
            &routing,
            &residual,
            &network,
            &claude,
            &clock,
            &drift,
        );
        assert_eq!(out.verdict, Verdict::Red);
        assert!(!out.can_auto_launch);
        assert!(!out.can_force_launch);
    }

    #[test]
    fn drift_and_datacenter_are_yellow_in_strict_but_red_in_paranoid() {
        let mut cfg = AppConfig::default();
        cfg.whitelist_nodes.push(WhitelistNode {
            group: "🏠 家宽".into(),
            node: "🇯🇵 东京家宽 · 01".into(),
        });
        let (mut ip, mut routing, residual, network, claude, clock, mut drift) = baseline_clean();
        ip.is_datacenter = true;
        ip.purity_score = 60;
        ip.risk_tier = RiskTier::Medium;
        drift.country_changed = true;
        drift.summary = "Country JP -> SG".into();
        routing.primary_selected_node = Some("🇸🇬 新加坡 · 01".into());
        routing.primary_leaf_node = Some("🇸🇬 新加坡 · 01 · Hy2".into());

        let strict = evaluate_policy(
            &cfg,
            PolicyProfile::Strict,
            ActionMode::Desktop,
            &ip,
            &routing,
            &residual,
            &network,
            &claude,
            &clock,
            &drift,
        );
        assert_eq!(strict.verdict, Verdict::Yellow);
        assert!(!strict.can_auto_launch);
        assert!(strict.can_force_launch);

        let paranoid = evaluate_policy(
            &cfg,
            PolicyProfile::Paranoid,
            ActionMode::Desktop,
            &ip,
            &routing,
            &residual,
            &network,
            &claude,
            &clock,
            &drift,
        );
        assert_eq!(paranoid.verdict, Verdict::Red);
        assert!(!paranoid.can_auto_launch);
        assert!(!paranoid.can_force_launch);
    }

    #[test]
    fn paranoid_timezone_toggle_elevates_warning_to_red() {
        let mut cfg = AppConfig::default();
        let (ip, routing, residual, network, claude, mut clock, drift) = baseline_clean();
        clock.timezone_mismatch = true;
        clock.offset_diff_hours = Some(-1.0);

        cfg.paranoid_block_timezone_mismatch = false;
        let p_warn = evaluate_policy(
            &cfg,
            PolicyProfile::Paranoid,
            ActionMode::Desktop,
            &ip,
            &routing,
            &residual,
            &network,
            &claude,
            &clock,
            &drift,
        );
        assert_eq!(p_warn.verdict, Verdict::Yellow);

        cfg.paranoid_block_timezone_mismatch = true;
        let p_red = evaluate_policy(
            &cfg,
            PolicyProfile::Paranoid,
            ActionMode::Desktop,
            &ip,
            &routing,
            &residual,
            &network,
            &claude,
            &clock,
            &drift,
        );
        assert_eq!(p_red.verdict, Verdict::Red);
        assert!(!p_red.can_force_launch);
    }

    #[test]
    fn zero_risk_sources_never_fail_open_in_strict_or_paranoid() {
        let mut cfg = AppConfig::default();
        // Even if user lowers strict_min_purity below the unknown score cap, unverified purity must never pass Green
        let (_ip, routing, residual, network, claude, clock, drift) = baseline_clean();

        // Simulate trace + ipwho.is succeeding (no risk-scoring fields) while all risk intel APIs fail
        let sources = vec![
            IpSourceReading {
                source: "cloudflare-trace(claude.ai)".into(),
                ok: true,
                ip: Some("198.51.100.19".into()),
                country_code: Some("JP".into()),
                country_name: None,
                city: None,
                asn: None,
                org: None,
                isp: None,
                rdns: None,
                timezone: None,
                utc_offset_secs: None,
                is_datacenter: None,
                is_vpn: None,
                is_proxy: None,
                is_tor: None,
                is_mobile: None,
                is_abuser: None,
                risk_score: None,
                error: None,
            },
            IpSourceReading {
                source: "ipwho.is".into(),
                ok: true,
                ip: Some("198.51.100.19".into()),
                country_code: Some("JP".into()),
                country_name: Some("Japan".into()),
                city: Some("Tokyo".into()),
                asn: Some(64512),
                org: Some("Example Residential ISP".into()),
                isp: Some("Example Residential ISP".into()),
                rdns: None,
                timezone: Some("Asia/Tokyo".into()),
                utc_offset_secs: Some(32400),
                is_datacenter: None,
                is_vpn: None,
                is_proxy: None,
                is_tor: None,
                is_mobile: None,
                is_abuser: None,
                risk_score: None,
                error: None,
            },
            IpSourceReading {
                source: "ip-api.com".into(),
                ok: false,
                ip: None,
                country_code: None,
                country_name: None,
                city: None,
                asn: None,
                org: None,
                isp: None,
                rdns: None,
                timezone: None,
                utc_offset_secs: None,
                is_datacenter: None,
                is_vpn: None,
                is_proxy: None,
                is_tor: None,
                is_mobile: None,
                is_abuser: None,
                risk_score: None,
                error: Some("request timed out".into()),
            },
        ];

        let ip = synthesize_ip_report(
            &cfg,
            Some("198.51.100.19".into()),
            Some("JP".into()),
            Some("NRT".into()),
            vec![],
            false,
            Some("198.51.100.19".into()),
            Some("JP".into()),
            Some("NRT".into()),
            None,
            None,
            false,
            None,
            sources,
        );
        assert_eq!(ip.risk_tier, RiskTier::Unknown);
        assert!(ip.purity_score <= 60);

        for min_purity in [cfg.strict_min_purity, 0] {
            cfg.strict_min_purity = min_purity;
            let strict = evaluate_policy(
                &cfg,
                PolicyProfile::Strict,
                ActionMode::Desktop,
                &ip,
                &routing,
                &residual,
                &network,
                &claude,
                &clock,
                &drift,
            );
            assert_eq!(strict.verdict, Verdict::Yellow);
            assert!(!strict.can_auto_launch);
            assert!(strict.can_force_launch);
            let purity_check = strict.checks.iter().find(|c| c.id == "ip_purity").unwrap();
            assert_eq!(purity_check.severity, Severity::Warn);
        }

        cfg.paranoid_min_purity = 0;
        let paranoid = evaluate_policy(
            &cfg,
            PolicyProfile::Paranoid,
            ActionMode::Desktop,
            &ip,
            &routing,
            &residual,
            &network,
            &claude,
            &clock,
            &drift,
        );
        assert_eq!(paranoid.verdict, Verdict::Red);
        assert!(!paranoid.can_auto_launch);
        assert!(!paranoid.can_force_launch);
        let purity_check = paranoid
            .checks
            .iter()
            .find(|c| c.id == "ip_purity")
            .unwrap();
        assert_eq!(purity_check.severity, Severity::Fail);
    }
}
