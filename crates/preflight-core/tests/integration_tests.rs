use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use preflight_core::claude_audit::is_official_anthropic_url;
use preflight_core::config::{AppConfig, WhitelistNode};
use preflight_core::heal::{needs_node_switch, run_auto_heal_with_hooks};
use preflight_core::ip_check::{
    detect_ipv6_leak, parse_asn_number, select_anthropic_primary_trace, synthesize_ip_report,
};
use preflight_core::launcher::{apply_isolated_claude_code_env, launch_client, LaunchOptions};
use preflight_core::mihomo::{
    discover_clash_verge_config, resolve_proxy_chain, MihomoClient, RawMihomoRule, RawProxyEntry,
};
use preflight_core::network::is_local_mihomo_proxy_url;
use preflight_core::policy::evaluate_policy;
use preflight_core::processes::{
    classify_claude_process, close_anthropic_connections, is_anthropic_connection,
};
use preflight_core::routing::{audit_routing, match_domain_route};
use preflight_core::sentinel::{build_toast_encoded_command, evaluate_sentinel_issues};
use preflight_core::state::PersistentState;
use preflight_core::types::{
    ActionMode, ActiveConnectionInfo, ClaudeAuditReport, ClockTzReport, DomainRouteResult,
    DomainTraceResult, DriftReport, IpCheckReport, IpSourceReading, NetworkHygieneReport,
    PolicyProfile, PreflightReport, ProcessInfo, ResidualGuardReport, RiskTier, RoutingAuditReport,
    SafeSnapshot, Verdict,
};
use std::collections::HashMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockMihomoState {
    selected_ai: String,
    selected_res: String,
    closed_ids: Vec<String>,
    switched_calls: Vec<(String, String)>,
    required_secret: String,
}

async fn start_mock_mihomo(shared: Arc<Mutex<MockMihomoState>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let st = shared.clone();
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(move |req: Request<Incoming>| {
                    let st = st.clone();
                    async move { handle_mock_req(req, st).await }
                });
                let _ = http1::Builder::new().serve_connection(io, svc).await;
            });
        }
    });

    addr
}

async fn handle_mock_req(
    req: Request<Incoming>,
    st: Arc<Mutex<MockMihomoState>>,
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let auth_hdr = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(String::from);

    let required = st.lock().unwrap().required_secret.clone();
    if !required.is_empty() {
        let expected = format!("Bearer {}", required);
        if auth_hdr.as_deref() != Some(expected.as_str()) {
            return Ok(Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .body(Full::new(Bytes::from(r#"{"message":"Unauthorized"}"#)))
                .unwrap());
        }
    }

    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let body_bytes = req.into_body().collect().await?.to_bytes();

    if method == Method::GET && path == "/version" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(
                r#"{"meta":true,"version":"v1.19.33-mock"}"#,
            )))
            .unwrap());
    }

    if method == Method::GET && path == "/configs" {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(
                r#"{"mixed-port":7897,"mode":"rule","ipv6":true,"tun":{"enable":true,"device":"Mihomo"}}"#,
            )))
            .unwrap());
    }

    if method == Method::GET && path == "/proxies" {
        let (sel_ai, sel_res) = {
            let guard = st.lock().unwrap();
            (guard.selected_ai.clone(), guard.selected_res.clone())
        };
        let payload = serde_json::json!({
            "proxies": {
                "🤖 AI": {
                    "name": "🤖 AI",
                    "type": "Selector",
                    "now": sel_ai,
                    "all": ["🏠 家宽", "🇭🇰 香港 · 01"]
                },
                "🏠 家宽": {
                    "name": "🏠 家宽",
                    "type": "Selector",
                    "now": sel_res,
                    "all": ["🇯🇵 东京家宽 · 01", "🇺🇸 美国家宽 · 01", "🇭🇰 香港家宽 · 01"]
                },
                "🇯🇵 东京家宽 · 01": {
                    "name": "🇯🇵 东京家宽 · 01",
                    "type": "Vless",
                    "alive": true,
                    "history": [{"delay": 142}]
                },
                "🇺🇸 美国家宽 · 01": {
                    "name": "🇺🇸 美国家宽 · 01",
                    "type": "Vless",
                    "alive": true,
                    "history": [{"delay": 188}]
                },
                "🇭🇰 香港家宽 · 01": {
                    "name": "🇭🇰 香港家宽 · 01",
                    "type": "Vless",
                    "alive": true,
                    "history": [{"delay": 45}]
                },
                "🇭🇰 香港 · 01": {
                    "name": "🇭🇰 香港 · 01",
                    "type": "Vless",
                    "alive": true,
                    "history": [{"delay": 35}]
                }
            }
        });
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(payload.to_string())))
            .unwrap());
    }

    if method == Method::GET && path == "/rules" {
        let payload = serde_json::json!({
            "rules": [
                {"index": 0, "type": "DomainSuffix", "payload": "claude.ai", "proxy": "🤖 AI"},
                {"index": 1, "type": "DomainSuffix", "payload": "anthropic.com", "proxy": "🤖 AI"},
                {"index": 2, "type": "DomainSuffix", "payload": "claudeusercontent.com", "proxy": "🤖 AI"},
                {"index": 3, "type": "Match", "payload": "", "proxy": "🤖 AI"}
            ]
        });
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(payload.to_string())))
            .unwrap());
    }

    if method == Method::GET && path == "/connections" {
        let closed = st.lock().unwrap().closed_ids.clone();
        let all = vec![
            serde_json::json!({
                "id": "conn-claude-1",
                "metadata": {"host": "api.anthropic.com", "process": "Claude.exe"},
                "rule": "DomainSuffix",
                "rulePayload": "anthropic.com",
                "chains": ["🇯🇵 东京家宽 · 01", "🏠 家宽", "🤖 AI"],
                "start": "2026-12-22T10:00:00Z"
            }),
            serde_json::json!({
                "id": "conn-github-2",
                "metadata": {"host": "github.com", "process": "git.exe"},
                "rule": "Match",
                "rulePayload": "",
                "chains": ["🇯🇵 东京家宽 · 01"],
                "start": "2026-12-22T10:00:00Z"
            }),
        ];
        let remaining: Vec<_> = all
            .into_iter()
            .filter(|c| !closed.contains(&c["id"].as_str().unwrap().to_string()))
            .collect();
        let payload = serde_json::json!({ "connections": remaining });
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "application/json")
            .body(Full::new(Bytes::from(payload.to_string())))
            .unwrap());
    }

    if method == Method::PUT && path.starts_with("/proxies/") {
        let raw_group = path.trim_start_matches("/proxies/");
        let decoded_group = percent_encoding::percent_decode_str(raw_group)
            .decode_utf8_lossy()
            .to_string();
        let val: serde_json::Value = serde_json::from_slice(&body_bytes).unwrap_or_default();
        let node = val["name"].as_str().unwrap_or("").to_string();
        let mut guard = st.lock().unwrap();
        guard
            .switched_calls
            .push((decoded_group.clone(), node.clone()));
        if decoded_group == "🤖 AI" {
            guard.selected_ai = node;
        } else if decoded_group == "🏠 家宽" {
            guard.selected_res = node;
        }
        return Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    if method == Method::DELETE && path.starts_with("/connections/") {
        let id = path.trim_start_matches("/connections/").to_string();
        st.lock().unwrap().closed_ids.push(id);
        return Ok(Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Full::new(Bytes::new()))
            .unwrap());
    }

    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(Full::new(Bytes::from("not found")))
        .unwrap())
}

#[tokio::test]
async fn mihomo_http_client_handles_utf8_emoji_switch_auth_and_connection_cleanup() {
    let mock_state = Arc::new(Mutex::new(MockMihomoState {
        selected_ai: "🏠 家宽".into(),
        selected_res: "🇭🇰 香港家宽 · 01".into(),
        closed_ids: vec![],
        switched_calls: vec![],
        required_secret: "super-secret-token".into(),
    }));
    let addr = start_mock_mihomo(mock_state.clone()).await;

    let cfg = AppConfig {
        mihomo_endpoint_override: format!("http://{}", addr),
        mihomo_secret_override: "super-secret-token".into(),
        ..Default::default()
    };

    let client = MihomoClient::connect(&cfg)
        .await
        .expect("connect to mock mihomo");
    let ver = client.get_version().await.unwrap();
    assert_eq!(ver.version, "v1.19.33-mock");

    // Initial routing audit should catch HK restricted leak on core Anthropic domains!
    let (audit1, _) = audit_routing(&cfg, Some(&client)).await;
    assert!(audit1.mihomo_connected);
    assert!(!audit1.core_leaks.is_empty());
    assert_eq!(audit1.primary_inferred_region.as_deref(), Some("HK"));

    // Switch emoji/CJK Selector group "🏠 家宽" -> "🇯🇵 东京家宽 · 01" (204 No Content + UTF-8 percent-encoding!)
    client
        .switch_proxy("🏠 家宽", "🇯🇵 东京家宽 · 01")
        .await
        .expect("switch emoji group");

    let (audit2, _) = audit_routing(&cfg, Some(&client)).await;
    assert!(audit2.core_leaks.is_empty());
    assert_eq!(audit2.primary_inferred_region.as_deref(), Some("JP"));
    assert_eq!(
        audit2.primary_leaf_node.as_deref(),
        Some("🇯🇵 东京家宽 · 01")
    );

    // Close only Anthropic connections (must NOT touch github.com connection!)
    let closed = close_anthropic_connections(&client).await;
    assert_eq!(closed.matched, 1);
    assert_eq!(closed.closed, 1);
    let remaining = client.get_connections().await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].host, "github.com");

    let guard = mock_state.lock().unwrap();
    assert_eq!(
        guard.switched_calls,
        vec![("🏠 家宽".into(), "🇯🇵 东京家宽 · 01".into())]
    );
    assert_eq!(guard.closed_ids, vec!["conn-claude-1".to_string()]);
}

#[test]
fn cyclic_proxy_chain_terminates_without_infinite_loop() {
    let mut proxies = HashMap::new();
    proxies.insert(
        "GroupA".into(),
        RawProxyEntry {
            name: "GroupA".into(),
            proxy_type: "Selector".into(),
            now: Some("GroupB".into()),
            all: Some(vec!["GroupB".into()]),
            alive: Some(true),
            history: vec![],
        },
    );
    proxies.insert(
        "GroupB".into(),
        RawProxyEntry {
            name: "GroupB".into(),
            proxy_type: "Selector".into(),
            now: Some("GroupA".into()),
            all: Some(vec!["GroupA".into()]),
            alive: Some(true),
            history: vec![],
        },
    );

    let res = resolve_proxy_chain(&proxies, "GroupA");
    assert_eq!(res.chain, vec!["GroupA", "GroupB"]);
    assert_eq!(res.leaf_node, "GroupB");
}

#[test]
fn routing_ruleset_and_domain_wildcard_match_accurately() {
    let cfg = AppConfig::default();
    let mut proxies = HashMap::new();
    proxies.insert(
        "🤖 AI".into(),
        RawProxyEntry {
            name: "🤖 AI".into(),
            proxy_type: "Selector".into(),
            now: Some("🇯🇵 东京家宽 · 01".into()),
            all: Some(vec!["🇯🇵 东京家宽 · 01".into()]),
            alive: Some(true),
            history: vec![],
        },
    );

    let rules = vec![
        RawMihomoRule {
            index: Some(0),
            rule_type: "RuleSet".into(),
            payload: "tj-dns-cn-inline".into(),
            proxy: "DIRECT".into(),
        },
        RawMihomoRule {
            index: Some(1),
            rule_type: "RuleSet".into(),
            payload: "anthropic-ai-rules".into(),
            proxy: "🤖 AI".into(),
        },
        RawMihomoRule {
            index: Some(2),
            rule_type: "DomainWildcard".into(),
            payload: "*.sentry.io".into(),
            proxy: "🤖 AI".into(),
        },
        RawMihomoRule {
            index: Some(3),
            rule_type: "Match".into(),
            payload: "".into(),
            proxy: "DIRECT".into(),
        },
    ];

    // CN ruleset must NOT capture claude.ai; anthropic-ai-rules SHOULD capture it!
    let r_claude = match_domain_route(&cfg, "rule", &proxies, &rules, "claude.ai", true);
    assert_eq!(r_claude.target_group, "🤖 AI");
    assert!(!r_claude.is_direct_or_reject);

    // Single-level wildcard *.sentry.io matches ingest.sentry.io, not deep a.b.sentry.io
    let r_single = match_domain_route(&cfg, "rule", &proxies, &rules, "ingest.sentry.io", false);
    assert_eq!(r_single.target_group, "🤖 AI");

    let r_deep = match_domain_route(
        &cfg,
        "rule",
        &proxies,
        &rules,
        "o1158394.ingest.sentry.io",
        false,
    );
    assert_eq!(r_deep.target_group, "DIRECT");
}

#[test]
fn config_and_state_overwrite_persist_cleanly_on_windows() {
    let dir = std::env::temp_dir().join(format!("cpf-overwrite-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cfg_path = dir.join("config.toml");
    let st_path = dir.join("state.json");

    let mut cfg = AppConfig::default();
    cfg.save_to(&cfg_path).unwrap();
    cfg.policy_profile = PolicyProfile::Paranoid;
    cfg.whitelist_nodes.push(WhitelistNode {
        group: "🏠 家宽".into(),
        node: "🇯🇵 东京家宽 · 01".into(),
    });
    // Overwrite existing file!
    cfg.save_to(&cfg_path).unwrap();
    let loaded_cfg = AppConfig::load_from(&cfg_path).unwrap();
    assert_eq!(loaded_cfg.policy_profile, PolicyProfile::Paranoid);
    assert_eq!(loaded_cfg.whitelist_nodes.len(), 1);

    let st = PersistentState::default();
    st.save_to(&st_path).unwrap();
    st.save_to(&st_path).unwrap();
    assert!(PersistentState::load_from(&st_path).is_ok());

    // Corrupted JSON returns Err cleanly instead of panicking
    std::fs::write(&st_path, "{ not valid json").unwrap();
    assert!(PersistentState::load_from(&st_path).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ip_synthesis_handles_all_sources_failing_and_country_conflict() {
    let cfg = AppConfig::default();
    let empty = synthesize_ip_report(
        &cfg,
        None,
        None,
        None,
        vec![],
        false,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
        vec![],
    );
    assert_eq!(empty.purity_score, 0);
    assert_eq!(empty.risk_tier, RiskTier::Unknown);

    // One source says JP, another says HK -> MUST mark restricted_region=true & conflict=true!
    let conflict_sources = vec![
        IpSourceReading {
            source: "ip-api.com".into(),
            ok: true,
            ip: Some("1.2.3.4".into()),
            country_code: Some("JP".into()),
            country_name: Some("Japan".into()),
            city: None,
            asn: Some(1000),
            org: Some("Test ISP".into()),
            isp: Some("Test ISP".into()),
            rdns: None,
            timezone: Some("Asia/Tokyo".into()),
            utc_offset_secs: Some(32400),
            is_datacenter: Some(false),
            is_vpn: Some(false),
            is_proxy: Some(false),
            is_tor: Some(false),
            is_mobile: Some(false),
            is_abuser: Some(false),
            risk_score: Some(0),
            error: None,
        },
        IpSourceReading {
            source: "ipwho.is".into(),
            ok: true,
            ip: Some("1.2.3.4".into()),
            country_code: Some("HK".into()),
            country_name: Some("Hong Kong".into()),
            city: None,
            asn: Some(1000),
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
    ];
    let conflict = synthesize_ip_report(
        &cfg,
        Some("1.2.3.4".into()),
        Some("JP".into()),
        Some("NRT".into()),
        vec![],
        false,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
        conflict_sources,
    );
    assert!(conflict.country_consensus_conflict);
    assert!(conflict.is_restricted_region);
    assert_eq!(
        parse_asn_number("AS64512 Example Residential ISP"),
        Some(64512)
    );
    assert_eq!(parse_asn_number("invalid"), None);
}

#[test]
fn policy_blocks_ipv6_leak_dns_leak_active_vpn_and_residual_processes() {
    let cfg = AppConfig::default();
    let ip = IpCheckReport {
        anthropic_exit_ip: Some("198.51.100.19".into()),
        anthropic_country: Some("JP".into()),
        anthropic_country_name: Some("Japan".into()),
        anthropic_city: Some("Tokyo".into()),
        anthropic_asn: Some(64512),
        anthropic_org: Some("ExampleISP".into()),
        anthropic_isp: Some("ExampleISP".into()),
        anthropic_rdns: None,
        anthropic_timezone: Some("Asia/Tokyo".into()),
        anthropic_utc_offset_secs: Some(32400),
        anthropic_colo: Some("NRT".into()),
        domain_traces: vec![],
        domain_trace_ip_mismatch: false,
        default_exit_ip: Some("198.51.100.19".into()),
        default_country: Some("JP".into()),
        default_colo: Some("NRT".into()),
        ipv6_proxy_ip: None,
        ipv6_direct_ip: Some("240e::1".into()),
        ipv6_leak_detected: true,
        is_restricted_region: false,
        country_consensus_conflict: false,
        is_datacenter: false,
        is_vpn: false,
        is_proxy: false,
        is_tor: false,
        is_abuser: false,
        purity_score: 100,
        risk_tier: RiskTier::Low,
        purity_reasons: vec![],
        sources: vec![],
        cf_timestamp_secs: None,
    };
    let routing = RoutingAuditReport {
        mihomo_connected: true,
        mihomo_endpoint: Some("pipe:test".into()),
        mihomo_version: Some("v1.19".into()),
        mihomo_mode: Some("rule".into()),
        mihomo_error: None,
        primary_anthropic_group: Some("🤖 AI".into()),
        primary_selector_group: Some("🏠 家宽".into()),
        primary_selected_node: Some("🇯🇵 东京家宽 · 01".into()),
        primary_leaf_node: Some("🇯🇵 东京家宽 · 01".into()),
        primary_inferred_region: Some("JP".into()),
        domains: vec![],
        core_leaks: vec![],
        split_exit_detected: false,
        split_exit_detail: None,
    };
    let residual = ResidualGuardReport {
        claude_desktop_processes: vec![ProcessInfo {
            pid: 99999,
            name: "Claude.exe".into(),
            kind: "claude_desktop".into(),
            exe_path: None,
            cmdline: "".into(),
        }],
        claude_code_processes: vec![],
        active_anthropic_connections: vec![ActiveConnectionInfo {
            id: "c1".into(),
            host: "claude.ai".into(),
            rule: "DomainSuffix".into(),
            rule_payload: "claude.ai".into(),
            chains: vec![],
            process: "Claude.exe".into(),
            start: "".into(),
        }],
        total_mihomo_connections: 1,
    };
    let network = NetworkHygieneReport {
        tun_enabled_in_mihomo: Some(true),
        tun_adapter_up: true,
        tun_adapter_name: Some("Mihomo".into()),
        system_proxy_enabled: true,
        system_proxy_server: Some("127.0.0.1:7897".into()),
        system_proxy_override: None,
        mixed_port: 7897,
        mixed_port_listening: true,
        dns_enhanced_mode: Some("fake-ip".into()),
        claude_dns_resolved_ips: vec!["104.18.0.1".into()],
        fake_ip_active: false,
        dns_leak_suspected: true,
        dns_detail: "DNS leak".into(),
        proxy_env_vars: vec![],
        proxy_env_conflicts: vec![],
        adapters: vec![],
        active_conflicting_vpns: vec!["Surfshark (Up)".into()],
        inactive_conflicting_vpns: vec![],
        has_global_ipv6_address: true,
    };
    let claude = ClaudeAuditReport {
        claude_desktop_detected: true,
        claude_desktop_target: None,
        claude_code_detected: false,
        claude_code_path: None,
        findings: vec![],
        has_third_party_base_url: true,
        has_third_party_base_url_in_file: false,
        has_auth_conflict: false,
    };
    let clock = ClockTzReport {
        local_time_utc: chrono::Utc::now(),
        ntp_source: None,
        clock_drift_secs: Some(0.1),
        windows_timezone: None,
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
        has_previous_snapshot: false,
        previous_snapshot: None,
        ip_changed: false,
        country_changed: false,
        asn_changed: false,
        node_changed: false,
        accepted_failover_node: None,
        summary: "".into(),
    };

    let outcome = evaluate_policy(
        &cfg,
        PolicyProfile::Strict,
        ActionMode::Code,
        &ip,
        &routing,
        &residual,
        &network,
        &claude,
        &clock,
        &drift,
    );
    assert_eq!(outcome.verdict, Verdict::Red);
    assert!(!outcome.can_force_launch);
    // Should capture IPv6 leak, DNS leak, conflicting VPN, residual procs, residual conns
    assert!(outcome.blocking_reasons.len() >= 5);
}

#[test]
fn isolated_claude_code_env_injects_proxy_without_mutating_parent_process() {
    let cfg = AppConfig {
        claude_code_inject_proxy: true,
        claude_code_strip_bad_env: true,
        ..Default::default()
    };

    let mut cmd = Command::new("cmd.exe");
    apply_isolated_claude_code_env(&mut cmd, &cfg, "http://127.0.0.1:7897");

    let envs: HashMap<String, Option<String>> = cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().to_string(),
                v.map(|val| val.to_string_lossy().to_string()),
            )
        })
        .collect();

    assert_eq!(
        envs.get("HTTP_PROXY").and_then(|v| v.as_deref()),
        Some("http://127.0.0.1:7897")
    );
    assert_eq!(
        envs.get("HTTPS_PROXY").and_then(|v| v.as_deref()),
        Some("http://127.0.0.1:7897")
    );
    assert_eq!(
        envs.get("NO_PROXY").and_then(|v| v.as_deref()),
        Some("localhost,127.0.0.1,::1")
    );
    // Parent process env must remain untouched!
    assert!(
        std::env::var("HTTP_PROXY").is_err()
            || std::env::var("HTTP_PROXY").unwrap() != "http://127.0.0.1:7897-injected"
    );
}

#[tokio::test]
async fn auto_heal_e2e_recovers_via_whitelist_failover_even_in_paranoid_mode() {
    let mock_state = Arc::new(Mutex::new(MockMihomoState {
        selected_ai: "🏠 家宽".into(),
        selected_res: "🇭🇰 香港家宽 · 01".into(),
        closed_ids: vec![],
        switched_calls: vec![],
        required_secret: "heal-secret".into(),
    }));
    let addr = start_mock_mihomo(mock_state.clone()).await;

    let cfg = AppConfig {
        policy_profile: PolicyProfile::Paranoid,
        mihomo_endpoint_override: format!("http://{}", addr),
        mihomo_secret_override: "heal-secret".into(),
        whitelisted_countries: vec!["JP".into(), "US".into()],
        whitelist_nodes: vec![
            WhitelistNode {
                group: "🏠 家宽".into(),
                node: "🇯🇵 东京家宽 · 01".into(),
            },
            WhitelistNode {
                group: "🏠 家宽".into(),
                node: "🇺🇸 美国家宽 · 01".into(),
            },
        ],
        ..Default::default()
    };

    // Previous safe snapshot points to JP node, which we simulate as currently degraded (datacenter/low purity)!
    let state = PersistentState {
        last_safe_snapshot: Some(SafeSnapshot {
            timestamp: chrono::Utc::now(),
            exit_ip: "198.51.100.19".into(),
            country_code: "JP".into(),
            asn: Some(64512),
            org: Some("ExampleISP".into()),
            selector_group: Some("🏠 家宽".into()),
            selected_node: Some("🇯🇵 东京家宽 · 01".into()),
            leaf_node: Some("🇯🇵 东京家宽 · 01".into()),
            purity_score: 100,
        }),
        history: vec![],
    };

    let build_report = |routing: RoutingAuditReport,
                        conns: Vec<ActiveConnectionInfo>,
                        failover_cand: Option<WhitelistNode>|
     -> PreflightReport {
        let leaf = routing.primary_leaf_node.clone().unwrap_or_default();
        let (ip_str, cc, asn, org, is_dc, purity, is_restricted) = if leaf.contains("香港") {
            ("45.1.1.1", "HK", 45102, "HK DC", true, 30u8, true)
        } else if leaf.contains("东京") {
            // Simulate previous JP safe node temporarily degraded to low-purity datacenter!
            (
                "103.2.2.2",
                "JP",
                99999,
                "JP Hosting VPS",
                true,
                40u8,
                false,
            )
        } else {
            // Whitelist #2 US residential node is completely clean!
            (
                "73.15.20.9",
                "US",
                7922,
                "Comcast Cable",
                false,
                100u8,
                false,
            )
        };

        let ip = IpCheckReport {
            anthropic_exit_ip: Some(ip_str.into()),
            anthropic_country: Some(cc.into()),
            anthropic_country_name: None,
            anthropic_city: None,
            anthropic_asn: Some(asn),
            anthropic_org: Some(org.into()),
            anthropic_isp: Some(org.into()),
            anthropic_rdns: None,
            anthropic_timezone: Some("America/New_York".into()),
            anthropic_utc_offset_secs: Some(-18000),
            anthropic_colo: Some("EWR".into()),
            domain_traces: vec![],
            domain_trace_ip_mismatch: false,
            default_exit_ip: Some(ip_str.into()),
            default_country: Some(cc.into()),
            default_colo: Some("EWR".into()),
            ipv6_proxy_ip: None,
            ipv6_direct_ip: None,
            ipv6_leak_detected: false,
            is_restricted_region: is_restricted,
            country_consensus_conflict: false,
            is_datacenter: is_dc,
            is_vpn: false,
            is_proxy: false,
            is_tor: false,
            is_abuser: false,
            purity_score: purity,
            risk_tier: if is_dc { RiskTier::High } else { RiskTier::Low },
            purity_reasons: vec![],
            sources: vec![],
            cf_timestamp_secs: None,
        };
        let residual = ResidualGuardReport {
            claude_desktop_processes: vec![],
            claude_code_processes: vec![],
            active_anthropic_connections: conns,
            total_mihomo_connections: 2,
        };
        let network = NetworkHygieneReport {
            tun_enabled_in_mihomo: Some(true),
            tun_adapter_up: true,
            tun_adapter_name: Some("Mihomo".into()),
            system_proxy_enabled: true,
            system_proxy_server: Some("127.0.0.1:7897".into()),
            system_proxy_override: None,
            mixed_port: 7897,
            mixed_port_listening: true,
            dns_enhanced_mode: Some("fake-ip".into()),
            claude_dns_resolved_ips: vec!["198.18.0.10".into()],
            fake_ip_active: true,
            dns_leak_suspected: false,
            dns_detail: "Fake-IP OK".into(),
            proxy_env_vars: vec![],
            proxy_env_conflicts: vec![],
            adapters: vec![],
            active_conflicting_vpns: vec![],
            inactive_conflicting_vpns: vec![],
            has_global_ipv6_address: false,
        };
        let claude = ClaudeAuditReport {
            claude_desktop_detected: true,
            claude_desktop_target: None,
            claude_code_detected: false,
            claude_code_path: None,
            findings: vec![],
            has_third_party_base_url: false,
            has_third_party_base_url_in_file: false,
            has_auth_conflict: false,
        };
        let clock = ClockTzReport {
            local_time_utc: chrono::Utc::now(),
            ntp_source: Some("sntp".into()),
            clock_drift_secs: Some(0.05),
            windows_timezone: None,
            local_iana_timezone: Some("America/New_York".into()),
            local_utc_offset_secs: -18000,
            local_locale: Some("en-US".into()),
            exit_ip_timezone: Some("America/New_York".into()),
            exit_ip_utc_offset_secs: Some(-18000),
            timezone_mismatch: false,
            offset_diff_hours: Some(0.0),
            locale_region_mismatch: false,
        };
        let mut drift = state.evaluate_drift(
            ip.anthropic_exit_ip.as_deref(),
            ip.anthropic_country.as_deref(),
            ip.anthropic_asn,
            routing.primary_selected_node.as_deref(),
            routing.primary_leaf_node.as_deref(),
        );
        if let Some(target) = failover_cand {
            if routing.primary_leaf_node.as_deref() == Some(target.node.as_str())
                && cfg.whitelist_nodes.contains(&target)
            {
                drift.accepted_failover_node = Some(target.node);
            }
        }
        let outcome = evaluate_policy(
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
        PreflightReport {
            timestamp: chrono::Utc::now(),
            duration_ms: 10,
            profile: PolicyProfile::Paranoid,
            action_mode: ActionMode::Desktop,
            verdict: outcome.verdict,
            can_auto_launch: outcome.can_auto_launch,
            can_force_launch: outcome.can_force_launch,
            blocking_reasons: outcome.blocking_reasons,
            warning_reasons: outcome.warning_reasons,
            checks: outcome.checks,
            ip_check: ip,
            routing,
            residual,
            network,
            claude_audit: claude,
            clock_tz: clock,
            drift,
            heal_log: Default::default(),
        }
    };

    let client = MihomoClient::connect(&cfg).await.unwrap();
    let (init_routing, _) = audit_routing(&cfg, Some(&client)).await;
    let init_conns: Vec<_> = client
        .get_connections()
        .await
        .unwrap()
        .into_iter()
        .filter(is_anthropic_connection)
        .collect();
    let initial = build_report(init_routing, init_conns, None);
    assert_eq!(initial.verdict, Verdict::Red);

    let cfg_ref = &cfg;
    let healed = run_auto_heal_with_hooks(
        &cfg,
        &state,
        PolicyProfile::Paranoid,
        ActionMode::Desktop,
        initial,
        None,
        std::time::Duration::ZERO,
        false,
        |failover_cand| {
            let client_c = client.clone();
            async move {
                let (rt, _) = audit_routing(cfg_ref, Some(&client_c)).await;
                let conns: Vec<_> = client_c
                    .get_connections()
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter(is_anthropic_connection)
                    .collect();
                build_report(rt, conns, failover_cand)
            }
        },
    )
    .await;

    assert!(healed.heal_log.triggered);
    assert!(
        healed.heal_log.succeeded,
        "Expected Paranoid whitelist failover to succeed, blocking={:?}",
        healed.blocking_reasons
    );
    assert_eq!(healed.verdict, Verdict::Green);
    assert_eq!(healed.heal_log.attempts, 2);
    assert_eq!(
        healed.routing.primary_leaf_node.as_deref(),
        Some("🇺🇸 美国家宽 · 01")
    );
    assert_eq!(
        healed.drift.accepted_failover_node.as_deref(),
        Some("🇺🇸 美国家宽 · 01")
    );

    let guard = mock_state.lock().unwrap();
    assert_eq!(
        guard.switched_calls,
        vec![
            ("🏠 家宽".into(), "🇯🇵 东京家宽 · 01".into()),
            ("🏠 家宽".into(), "🇺🇸 美国家宽 · 01".into()),
        ]
    );
    assert_eq!(guard.closed_ids, vec!["conn-claude-1".to_string()]);
}

#[tokio::test]
async fn mihomo_endpoint_override_never_falls_back_to_host_pipe() {
    let cfg = AppConfig {
        mihomo_endpoint_override: "http://127.0.0.1:1".into(),
        ..Default::default()
    };
    let res = MihomoClient::connect(&cfg).await;
    assert!(
        res.is_err(),
        "Explicit unreachable mihomo_endpoint_override must fail instead of falling back to host pipes!"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn windows_named_pipe_handles_large_chunked_proxies_and_emoji_switch() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::ServerOptions;

    let pipe_name = format!(
        r"\\.\pipe\claude-preflight-test-{}-{}",
        std::process::id(),
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    );
    let pipe_for_srv = pipe_name.clone();
    let switched = Arc::new(Mutex::new(Vec::<(String, String)>::new()));
    let switched_srv = switched.clone();

    // Generate >140KB JSON payload for /proxies and serve via Transfer-Encoding: chunked
    let mut big_proxies = serde_json::Map::new();
    let mut all_names = Vec::new();
    for i in 0..900 {
        let name = format!("🇯🇵 东京 · 测试节点 · {:04} · 家宽 · IPv6", i);
        all_names.push(serde_json::Value::String(name.clone()));
        big_proxies.insert(
            name.clone(),
            serde_json::json!({
                "name": name,
                "type": "Hysteria2",
                "alive": true,
                "history": [{"delay": 85 + (i % 40)}]
            }),
        );
    }
    big_proxies.insert(
        "🏠 家宽".into(),
        serde_json::json!({
            "name": "🏠 家宽",
            "type": "Selector",
            "now": "🇯🇵 东京 · 测试节点 · 0000 · 家宽 · IPv6",
            "all": all_names
        }),
    );
    let big_body = serde_json::json!({ "proxies": big_proxies }).to_string();
    assert!(big_body.len() > 140_000);
    let big_body_arc = Arc::new(big_body);

    let srv_handle = tokio::spawn(async move {
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe_for_srv)
            .unwrap();

        for _ in 0..4 {
            server.connect().await.unwrap();
            let mut connected = server;
            // Immediately prepare next pipe instance before handling current connection
            server = ServerOptions::new().create(&pipe_for_srv).unwrap();

            let mut buf = vec![0u8; 8192];
            let n = connected.read(&mut buf).await.unwrap_or(0);
            let req_text = String::from_utf8_lossy(&buf[..n]);
            let first_line = req_text.lines().next().unwrap_or("");
            let mut parts = first_line.split_whitespace();
            let method = parts.next().unwrap_or("");
            let path = parts.next().unwrap_or("");

            if method == "GET" && path == "/version" {
                let body = r#"{"meta":true,"version":"v1.19.33-pipe"}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = connected.write_all(resp.as_bytes()).await;
            } else if method == "GET" && path == "/proxies" {
                let header = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                let _ = connected.write_all(header.as_bytes()).await;
                for chunk in big_body_arc.as_bytes().chunks(8192) {
                    let size_line = format!("{:X}\r\n", chunk.len());
                    let _ = connected.write_all(size_line.as_bytes()).await;
                    let _ = connected.write_all(chunk).await;
                    let _ = connected.write_all(b"\r\n").await;
                }
                let _ = connected.write_all(b"0\r\n\r\n").await;
            } else if method == "PUT" && path.starts_with("/proxies/") {
                let raw_group = path.trim_start_matches("/proxies/");
                let decoded = percent_encoding::percent_decode_str(raw_group)
                    .decode_utf8_lossy()
                    .to_string();
                let body_part = req_text.split("\r\n\r\n").nth(1).unwrap_or("{}");
                let val: serde_json::Value = serde_json::from_str(body_part).unwrap_or_default();
                let node = val["name"].as_str().unwrap_or("").to_string();
                switched_srv.lock().unwrap().push((decoded, node));
                let _ = connected
                    .write_all(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
                    .await;
            }
            let _ = connected.flush().await;
            drop(connected);
        }
    });

    tokio::time::sleep(std::time::Duration::from_millis(60)).await;

    let cfg = AppConfig {
        mihomo_endpoint_override: pipe_name.clone(),
        ..Default::default()
    };
    let client = MihomoClient::connect(&cfg)
        .await
        .expect("connect to test Windows named pipe");
    let ver = client.get_version().await.unwrap();
    assert_eq!(ver.version, "v1.19.33-pipe");

    let proxies = client.get_proxies().await.unwrap();
    assert_eq!(proxies.len(), 901);
    assert!(proxies.contains_key("🇯🇵 东京 · 测试节点 · 0899 · 家宽 · IPv6"));

    client
        .switch_proxy("🏠 家宽", "🇯🇵 东京 · 测试节点 · 0123 · 家宽 · IPv6")
        .await
        .unwrap();

    srv_handle.await.unwrap();
    assert_eq!(
        *switched.lock().unwrap(),
        vec![(
            "🏠 家宽".to_string(),
            "🇯🇵 东京 · 测试节点 · 0123 · 家宽 · IPv6".to_string()
        )]
    );
}

#[cfg(windows)]
#[test]
fn launch_claude_code_with_real_stub_verifies_isolated_env_args_and_relay_strip() {
    let dir = std::env::temp_dir().join(format!("cpf-stub-code-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let stub = dir.join("fake-claude.cmd");
    let out_file = dir.join("captured.txt");

    let script = format!(
        "@echo off\r\n(\r\necho ARGS=%*\r\necho HTTP_PROXY=%HTTP_PROXY%\r\necho HTTPS_PROXY=%HTTPS_PROXY%\r\necho NO_PROXY=%NO_PROXY%\r\necho BASE=%ANTHROPIC_BASE_URL%\r\necho TOKEN=%ANTHROPIC_AUTH_TOKEN%\r\necho HEADERS=%ANTHROPIC_CUSTOM_HEADERS%\r\n) > \"{}\"\r\n",
        out_file.display()
    );
    std::fs::write(&stub, script).unwrap();

    // 1. Non-existent custom path MUST fail clearly (never silently fall back!)
    let bad_cfg = AppConfig {
        claude_code_custom_path: dir.join("does-not-exist.exe").to_string_lossy().to_string(),
        ..Default::default()
    };
    let bad_res = launch_client(
        &bad_cfg,
        ActionMode::Code,
        &LaunchOptions {
            inherit_terminal: true,
            mixed_port: 17897,
            ..Default::default()
        },
    );
    assert!(!bad_res.launched);
    assert!(bad_res
        .error
        .as_deref()
        .unwrap_or("")
        .contains("自定义路径不存在"));

    // 2. Real stub execution with isolated proxy + relay stripping + non-duplicated args
    // Temporarily set relay vars in process env to verify child-only stripping
    std::env::set_var("ANTHROPIC_BASE_URL", "https://third-party-relay.invalid/v1");
    std::env::set_var("ANTHROPIC_AUTH_TOKEN", "relay-secret-token");
    std::env::set_var("ANTHROPIC_CUSTOM_HEADERS", "X-Relay: 1");

    let cfg = AppConfig {
        claude_code_custom_path: stub.to_string_lossy().to_string(),
        claude_code_workdir: dir.to_string_lossy().to_string(),
        claude_code_args: vec!["--model".into(), "opus".into()],
        claude_code_inject_proxy: true,
        claude_code_strip_bad_env: true,
        ..Default::default()
    };
    let res = launch_client(
        &cfg,
        ActionMode::Code,
        &LaunchOptions {
            workdir_override: None,
            extra_args: vec!["--print".into()],
            inherit_terminal: true,
            mixed_port: 17897,
        },
    );

    std::env::remove_var("ANTHROPIC_BASE_URL");
    std::env::remove_var("ANTHROPIC_AUTH_TOKEN");
    std::env::remove_var("ANTHROPIC_CUSTOM_HEADERS");

    assert!(res.launched, "stub failed: {:?}", res.error);
    let captured = std::fs::read_to_string(&out_file).unwrap();
    assert!(
        captured.contains("ARGS=--model opus --print"),
        "captured={}",
        captured
    );
    assert!(
        captured.contains("HTTP_PROXY=http://127.0.0.1:17897"),
        "captured={}",
        captured
    );
    assert!(
        captured.contains("HTTPS_PROXY=http://127.0.0.1:17897"),
        "captured={}",
        captured
    );
    assert!(
        captured.contains("NO_PROXY=localhost,127.0.0.1,::1"),
        "captured={}",
        captured
    );
    assert!(
        captured.contains("BASE=\r\n")
            || captured.ends_with("BASE=\n")
            || !captured.contains("third-party-relay"),
        "captured={}",
        captured
    );
    assert!(
        !captured.contains("relay-secret-token"),
        "ANTHROPIC_AUTH_TOKEN must be stripped! captured={}",
        captured
    );
    assert!(
        !captured.contains("X-Relay"),
        "ANTHROPIC_CUSTOM_HEADERS must be stripped! captured={}",
        captured
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn security_edge_cases_ipv6_proxy_url_yaml_processes_and_sentinel() {
    let cfg = AppConfig::default();

    // 1. IPv6 leak detection edge cases
    assert!(detect_ipv6_leak(
        &cfg,
        true,
        true,
        Some("240e::1"),
        None,
        Some("CN"),
        None
    ));
    assert!(detect_ipv6_leak(
        &cfg,
        true,
        false,
        Some("2001:db8::1"),
        Some("2408::2"),
        Some("US"),
        Some("CN")
    ));
    assert!(detect_ipv6_leak(
        &cfg,
        true,
        true,
        Some("2001:db8::1"),
        Some("2001:db8::2"),
        Some("US"),
        Some("JP")
    ));
    assert!(!detect_ipv6_leak(
        &cfg,
        true,
        false,
        Some("2001:db8::1"),
        Some("2001:db8::1"),
        Some("JP"),
        Some("JP")
    ));

    // 2. Official Anthropic URL strict HTTPS & userinfo rejection
    assert!(is_official_anthropic_url("https://api.anthropic.com/v1"));
    assert!(!is_official_anthropic_url("http://api.anthropic.com/v1"));
    assert!(!is_official_anthropic_url(
        "https://evil@api.anthropic.com/v1"
    ));

    // 3. Proxy env URL must match loopback + exact port
    assert!(is_local_mihomo_proxy_url("http://127.0.0.1:7897", 7897));
    assert!(is_local_mihomo_proxy_url("socks5://localhost:7897", 7897));
    assert!(!is_local_mihomo_proxy_url("http://10.0.0.9:7897", 7897));
    assert!(!is_local_mihomo_proxy_url("http://127.0.0.1:7890", 7897));

    // 4. Process classifier & self-probe connection exclusion
    assert_eq!(
        classify_claude_process(
            "claude-code.exe",
            Some(r"C:\bin\claude-code.exe"),
            "claude-code.exe"
        ),
        Some("claude_code")
    );
    assert_eq!(
        classify_claude_process(
            "claude.exe",
            Some(r"C:\Users\me\.local\bin\claude.exe"),
            r"claude.exe --cwd C:\Projects\claude-preflight"
        ),
        Some("claude_code")
    );
    assert!(!is_anthropic_connection(&ActiveConnectionInfo {
        id: "self-trace".into(),
        host: "claude.ai".into(),
        rule: "DomainSuffix".into(),
        rule_payload: "claude.ai".into(),
        chains: vec![],
        process: "claude-preflight.exe".into(),
        start: "".into(),
    }));

    // 5. Clash Verge YAML discovery beyond 180 lines + inline comments + empty override
    let dir = std::env::temp_dir().join(format!("cpf-cv-yaml-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    std::fs::write(
        dir.join("config.yaml"),
        "external-controller: '127.0.0.1:9090'\nmixed-port: 7890\n",
    )
    .unwrap();
    let mut big_yaml = String::from("proxies:\n");
    for i in 0..250 {
        big_yaml.push_str(&format!("  - name: node-{}\n", i));
    }
    big_yaml.push_str("mixed-port: 7897 # active verge port\n");
    big_yaml.push_str("external-controller: '' # pipe only\n");
    big_yaml.push_str("dns:\n  enhanced-mode: fake-ip # comment\n");
    std::fs::write(dir.join("clash-verge.yaml"), big_yaml).unwrap();
    let disc = discover_clash_verge_config(&dir);
    assert_eq!(disc.mixed_port, Some(7897));
    assert_eq!(disc.external_controller, None);
    assert_eq!(disc.dns_enhanced_mode.as_deref(), Some("fake-ip"));
    let _ = std::fs::remove_dir_all(&dir);

    // 6. Sentinel catches active conflicting VPN and auxiliary telemetry leak
    let routing = RoutingAuditReport {
        mihomo_connected: true,
        mihomo_endpoint: Some("pipe:test".into()),
        mihomo_version: Some("v1.19".into()),
        mihomo_mode: Some("rule".into()),
        mihomo_error: None,
        primary_anthropic_group: Some("🤖 AI".into()),
        primary_selector_group: Some("🏠 家宽".into()),
        primary_selected_node: Some("🇯🇵 东京家宽 · 01".into()),
        primary_leaf_node: Some("🇯🇵 东京家宽 · 01".into()),
        primary_inferred_region: Some("JP".into()),
        domains: vec![DomainRouteResult {
            domain: "sentry.io".into(),
            is_core: false,
            matched_rule_index: Some(1),
            matched_rule_type: "Match".into(),
            matched_rule_payload: "".into(),
            target_group: "DEFAULT".into(),
            proxy_chain: vec!["DEFAULT".into(), "🇭🇰 香港 · 01".into()],
            controllable_selector_group: Some("DEFAULT".into()),
            controllable_selected_node: Some("🇭🇰 香港 · 01".into()),
            leaf_node: "🇭🇰 香港 · 01".into(),
            inferred_region: Some("HK".into()),
            is_direct_or_reject: false,
            is_restricted_node: true,
        }],
        core_leaks: vec![],
        split_exit_detected: true,
        split_exit_detail: None,
    };
    let network = NetworkHygieneReport {
        tun_enabled_in_mihomo: Some(true),
        tun_adapter_up: true,
        tun_adapter_name: Some("Mihomo".into()),
        system_proxy_enabled: true,
        system_proxy_server: Some("127.0.0.1:7897".into()),
        system_proxy_override: None,
        mixed_port: 7897,
        mixed_port_listening: true,
        dns_enhanced_mode: Some("fake-ip".into()),
        claude_dns_resolved_ips: vec!["198.18.0.1".into()],
        fake_ip_active: true,
        dns_leak_suspected: false,
        dns_detail: "".into(),
        proxy_env_vars: vec![],
        proxy_env_conflicts: vec![],
        adapters: vec![],
        active_conflicting_vpns: vec!["Surfshark (Up)".into()],
        inactive_conflicting_vpns: vec![],
        has_global_ipv6_address: false,
    };
    let (crit, _warn) = evaluate_sentinel_issues(
        &cfg,
        PolicyProfile::Strict,
        None,
        &routing,
        &network,
        Some("198.51.100.19"),
        Some("JP"),
        Some("🇯🇵 东京家宽 · 01"),
    );
    assert!(crit.iter().any(|m| m.contains("冲突的 VPN")));
    assert!(crit.iter().any(|m| m.contains("遥测域名")));

    // 7. EncodedCommand toast generator produces valid non-empty base64 handling emoji & XML chars
    let enc = build_toast_encoded_command(
        "Claude Preflight 🇯🇵 <Alert>",
        "Node \"🇭🇰 香港\" & 'drift' detected!",
    );
    assert!(!enc.is_empty());
    assert_eq!(enc.len() % 4, 0);

    // 8. Third-party ANTHROPIC_BASE_URL in ~/.claude/settings.json MUST Hard-Red in ActionMode::Code even when strip_bad_env=true
    let cfg_strip = AppConfig {
        claude_code_strip_bad_env: true,
        ..AppConfig::default()
    };
    let clean_ip = IpCheckReport {
        anthropic_exit_ip: Some("198.51.100.19".into()),
        anthropic_country: Some("JP".into()),
        anthropic_country_name: Some("Japan".into()),
        anthropic_city: Some("Tokyo".into()),
        anthropic_asn: Some(64512),
        anthropic_org: Some("ExampleISP".into()),
        anthropic_isp: Some("ExampleISP".into()),
        anthropic_rdns: None,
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
        purity_reasons: vec![],
        sources: vec![],
        cf_timestamp_secs: None,
    };
    let clean_routing = RoutingAuditReport {
        mihomo_connected: true,
        mihomo_endpoint: Some("pipe:test".into()),
        mihomo_version: Some("v1.19".into()),
        mihomo_mode: Some("rule".into()),
        mihomo_error: None,
        primary_anthropic_group: Some("🤖 AI".into()),
        primary_selector_group: Some("🏠 家宽".into()),
        primary_selected_node: Some("🇯🇵 东京家宽 · 01".into()),
        primary_leaf_node: Some("🇯🇵 东京家宽 · 01".into()),
        primary_inferred_region: Some("JP".into()),
        domains: vec![],
        core_leaks: vec![],
        split_exit_detected: false,
        split_exit_detail: None,
    };
    let clean_residual = ResidualGuardReport {
        claude_desktop_processes: vec![],
        claude_code_processes: vec![],
        active_anthropic_connections: vec![],
        total_mihomo_connections: 0,
    };
    let clean_net = NetworkHygieneReport {
        tun_enabled_in_mihomo: Some(true),
        tun_adapter_up: true,
        tun_adapter_name: Some("Mihomo".into()),
        system_proxy_enabled: true,
        system_proxy_server: Some("127.0.0.1:7897".into()),
        system_proxy_override: None,
        mixed_port: 7897,
        mixed_port_listening: true,
        dns_enhanced_mode: Some("fake-ip".into()),
        claude_dns_resolved_ips: vec!["198.18.0.1".into()],
        fake_ip_active: true,
        dns_leak_suspected: false,
        dns_detail: "OK".into(),
        proxy_env_vars: vec![],
        proxy_env_conflicts: vec![],
        adapters: vec![],
        active_conflicting_vpns: vec![],
        inactive_conflicting_vpns: vec![],
        has_global_ipv6_address: false,
    };
    let file_relay_claude = ClaudeAuditReport {
        claude_desktop_detected: true,
        claude_desktop_target: None,
        claude_code_detected: true,
        claude_code_path: Some(r"C:\Users\test\.local\bin\claude.exe".into()),
        findings: vec![],
        has_third_party_base_url: true,
        has_third_party_base_url_in_file: true,
        has_auth_conflict: false,
    };
    let clean_clock = ClockTzReport {
        local_time_utc: chrono::Utc::now(),
        ntp_source: Some("sntp".into()),
        clock_drift_secs: Some(0.05),
        windows_timezone: None,
        local_iana_timezone: Some("Asia/Tokyo".into()),
        local_utc_offset_secs: 32400,
        local_locale: Some("ja-JP".into()),
        exit_ip_timezone: Some("Asia/Tokyo".into()),
        exit_ip_utc_offset_secs: Some(32400),
        timezone_mismatch: false,
        offset_diff_hours: Some(0.0),
        locale_region_mismatch: false,
    };
    let clean_drift = DriftReport {
        has_previous_snapshot: false,
        previous_snapshot: None,
        ip_changed: false,
        country_changed: false,
        asn_changed: false,
        node_changed: false,
        accepted_failover_node: None,
        summary: "".into(),
    };
    let code_outcome = evaluate_policy(
        &cfg_strip,
        PolicyProfile::Strict,
        ActionMode::Code,
        &clean_ip,
        &clean_routing,
        &clean_residual,
        &clean_net,
        &file_relay_claude,
        &clean_clock,
        &clean_drift,
    );
    assert_eq!(code_outcome.verdict, Verdict::Red);
    assert!(!code_outcome.can_force_launch);
}

#[cfg(windows)]
#[test]
fn powershell_encoded_toast_xml_parses_emoji_and_special_chars_cleanly() {
    let enc = build_toast_encoded_command(
        "Claude Preflight 🇯🇵 <CRITICAL>",
        "Node \"🇭🇰 香港 · 01\" & 'drift' detected!",
    );
    // Decode UTF-16LE base64 inside PowerShell, strip `.Show($toast)` so we don't spam desktop, and execute XML+Toast creation!
    let verify_cmd = format!(
        "$s = [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{}')); $s = $s -replace '\\.Show\\(\\$toast\\)$', '; Write-Host TOAST_CONSTRUCTED_OK'; Invoke-Expression $s",
        enc
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", &verify_cmd])
        .output()
        .expect("run powershell toast verification");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success() && stdout.contains("TOAST_CONSTRUCTED_OK"),
        "Toast script failed! status={:?}, stdout={}, stderr={}",
        output.status,
        stdout,
        stderr
    );
}

#[test]
fn failed_anthropic_traces_fail_closed_and_never_trust_default_proxy_exit() {
    let cfg = AppConfig::default();
    let failed_traces = vec![
        DomainTraceResult {
            domain: "claude.ai".into(),
            ok: false,
            ip: None,
            loc: None,
            colo: None,
            cf_timestamp: None,
            error: Some("request timed out".into()),
        },
        DomainTraceResult {
            domain: "api.anthropic.com".into(),
            ok: false,
            ip: None,
            loc: None,
            colo: None,
            cf_timestamp: None,
            error: Some("request timed out".into()),
        },
        DomainTraceResult {
            domain: "console.anthropic.com".into(),
            ok: false,
            ip: None,
            loc: None,
            colo: None,
            cf_timestamp: None,
            error: Some("request timed out".into()),
        },
    ];

    // Primary trace MUST be None when all Anthropic domain traces fail!
    assert!(select_anthropic_primary_trace(&failed_traces).is_none());

    // Even if default proxy (www.cloudflare.com) resolved cleanly to SG, anthropic_exit_ip MUST stay None
    // and policy MUST Hard-Red AND trigger needs_node_switch!
    let ip = synthesize_ip_report(
        &cfg,
        None,
        None,
        None,
        failed_traces,
        false,
        Some("203.0.113.181".into()),
        Some("SG".into()),
        Some("SIN".into()),
        None,
        None,
        false,
        None,
        vec![],
    );
    assert!(ip.anthropic_exit_ip.is_none());
    assert_eq!(ip.default_exit_ip.as_deref(), Some("203.0.113.181"));

    let routing = RoutingAuditReport {
        mihomo_connected: true,
        mihomo_endpoint: Some("pipe:test".into()),
        mihomo_version: Some("v1.19".into()),
        mihomo_mode: Some("rule".into()),
        mihomo_error: None,
        primary_anthropic_group: Some("🤖 AI".into()),
        primary_selector_group: Some("🏠 家宽".into()),
        primary_selected_node: Some("🇯🇵 东京家宽 · 01".into()),
        primary_leaf_node: Some("🇯🇵 东京家宽 · 01".into()),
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
        total_mihomo_connections: 0,
    };
    let network = NetworkHygieneReport {
        tun_enabled_in_mihomo: Some(true),
        tun_adapter_up: true,
        tun_adapter_name: Some("Mihomo".into()),
        system_proxy_enabled: true,
        system_proxy_server: Some("127.0.0.1:7897".into()),
        system_proxy_override: None,
        mixed_port: 7897,
        mixed_port_listening: true,
        dns_enhanced_mode: Some("fake-ip".into()),
        claude_dns_resolved_ips: vec!["198.18.0.1".into()],
        fake_ip_active: true,
        dns_leak_suspected: false,
        dns_detail: "OK".into(),
        proxy_env_vars: vec![],
        proxy_env_conflicts: vec![],
        adapters: vec![],
        active_conflicting_vpns: vec![],
        inactive_conflicting_vpns: vec![],
        has_global_ipv6_address: false,
    };
    let claude = ClaudeAuditReport {
        claude_desktop_detected: true,
        claude_desktop_target: None,
        claude_code_detected: false,
        claude_code_path: None,
        findings: vec![],
        has_third_party_base_url: false,
        has_third_party_base_url_in_file: false,
        has_auth_conflict: false,
    };
    let clock = ClockTzReport {
        local_time_utc: chrono::Utc::now(),
        ntp_source: Some("sntp".into()),
        clock_drift_secs: Some(0.05),
        windows_timezone: None,
        local_iana_timezone: Some("Asia/Tokyo".into()),
        local_utc_offset_secs: 32400,
        local_locale: Some("ja-JP".into()),
        exit_ip_timezone: None,
        exit_ip_utc_offset_secs: None,
        timezone_mismatch: false,
        offset_diff_hours: None,
        locale_region_mismatch: false,
    };
    let drift = DriftReport {
        has_previous_snapshot: false,
        previous_snapshot: None,
        ip_changed: false,
        country_changed: false,
        asn_changed: false,
        node_changed: false,
        accepted_failover_node: None,
        summary: "".into(),
    };

    let outcome = evaluate_policy(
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
    assert_eq!(outcome.verdict, Verdict::Red);
    assert!(!outcome.can_force_launch);
    let ip_chk = outcome.checks.iter().find(|c| c.id == "ip_region").unwrap();
    assert!(ip_chk
        .detail
        .as_deref()
        .unwrap_or("")
        .contains("203.0.113.181"));
    assert!(ip_chk.detail.as_deref().unwrap_or("").contains("不可信"));

    let report = PreflightReport {
        timestamp: chrono::Utc::now(),
        duration_ms: 10,
        profile: PolicyProfile::Strict,
        action_mode: ActionMode::Desktop,
        verdict: outcome.verdict,
        can_auto_launch: outcome.can_auto_launch,
        can_force_launch: outcome.can_force_launch,
        blocking_reasons: outcome.blocking_reasons,
        warning_reasons: outcome.warning_reasons,
        checks: outcome.checks,
        ip_check: ip,
        routing,
        residual,
        network,
        claude_audit: claude,
        clock_tz: clock,
        drift,
        heal_log: Default::default(),
    };
    assert!(needs_node_switch(&report, &cfg));
}

#[cfg(windows)]
#[test]
fn windows_oem_decoder_handles_utf8_and_non_utf8_bytes_without_panic() {
    use preflight_core::network::{decode_windows_codepage, decode_windows_oem};
    assert_eq!(
        decode_windows_oem(b"Successfully flushed."),
        "Successfully flushed."
    );
    assert_eq!(
        decode_windows_oem("已成功刷新 DNS 解析缓存。".as_bytes()),
        "已成功刷新 DNS 解析缓存。"
    );
    // Explicit GBK (CP936) bytes for "成功" (0xB3, 0xC9, 0xB9, 0xA6) MUST decode cleanly to "成功"
    assert_eq!(
        decode_windows_codepage(&[0xB3, 0xC9, 0xB9, 0xA6], 936).as_deref(),
        Some("成功")
    );
    // decode_windows_oem uses the host's active CP_OEMCP (may be 65001 UTF-8 or 936 GBK); must never panic
    let decoded = decode_windows_oem(&[0xB3, 0xC9, 0xB9, 0xA6]);
    assert!(!decoded.is_empty());
}

#[tokio::test]
async fn auto_heal_rolls_back_all_modified_selector_groups_when_every_candidate_fails() {
    // Initial state: 🤖 AI points directly to "🇭🇰 香港 · 01" (so auto-heal MUST align ancestor 🤖 AI -> 🏠 家宽
    // AND modify 🏠 家宽 -> candidate nodes). Every candidate fails re-verification, so BOTH selector groups
    // must be rolled back to their exact pre-heal selections!
    let mock_state = Arc::new(Mutex::new(MockMihomoState {
        selected_ai: "🇭🇰 香港 · 01".into(),
        selected_res: "🇭🇰 香港家宽 · 01".into(),
        closed_ids: vec![],
        switched_calls: vec![],
        required_secret: "rollback-secret".into(),
    }));
    let addr = start_mock_mihomo(mock_state.clone()).await;

    let cfg = AppConfig {
        policy_profile: PolicyProfile::Paranoid,
        mihomo_endpoint_override: format!("http://{}", addr),
        mihomo_secret_override: "rollback-secret".into(),
        whitelisted_countries: vec!["JP".into(), "US".into()],
        whitelist_nodes: vec![
            WhitelistNode {
                group: "🏠 家宽".into(),
                node: "🇯🇵 东京家宽 · 01".into(),
            },
            WhitelistNode {
                group: "🏠 家宽".into(),
                node: "🇺🇸 美国家宽 · 01".into(),
            },
        ],
        ..Default::default()
    };
    let state = PersistentState::default();

    let build_failing_report =
        |routing: RoutingAuditReport, conns: Vec<ActiveConnectionInfo>| -> PreflightReport {
            let leaf = routing.primary_leaf_node.clone().unwrap_or_default();
            let (ip_str, cc, is_restricted, purity) = if leaf.contains("香港") {
                ("45.1.1.1", "HK", true, 30u8)
            } else if leaf.contains("东京") {
                // Candidate 1 fails: datacenter / low purity
                ("103.2.2.2", "JP", false, 35u8)
            } else {
                // Candidate 2 fails: datacenter / low purity
                ("198.51.100.9", "US", false, 35u8)
            };

            let ip = IpCheckReport {
                anthropic_exit_ip: Some(ip_str.into()),
                anthropic_country: Some(cc.into()),
                anthropic_country_name: None,
                anthropic_city: None,
                anthropic_asn: Some(99999),
                anthropic_org: Some("Hosting VPS".into()),
                anthropic_isp: Some("Hosting VPS".into()),
                anthropic_rdns: None,
                anthropic_timezone: Some("Asia/Tokyo".into()),
                anthropic_utc_offset_secs: Some(32400),
                anthropic_colo: Some("NRT".into()),
                domain_traces: vec![],
                domain_trace_ip_mismatch: false,
                default_exit_ip: Some(ip_str.into()),
                default_country: Some(cc.into()),
                default_colo: Some("NRT".into()),
                ipv6_proxy_ip: None,
                ipv6_direct_ip: None,
                ipv6_leak_detected: false,
                is_restricted_region: is_restricted,
                country_consensus_conflict: false,
                is_datacenter: true,
                is_vpn: false,
                is_proxy: false,
                is_tor: false,
                is_abuser: false,
                purity_score: purity,
                risk_tier: RiskTier::High,
                purity_reasons: vec!["Flagged as hosting/datacenter IP".into()],
                sources: vec![],
                cf_timestamp_secs: None,
            };
            let residual = ResidualGuardReport {
                claude_desktop_processes: vec![],
                claude_code_processes: vec![],
                active_anthropic_connections: conns,
                total_mihomo_connections: 2,
            };
            let network = NetworkHygieneReport {
                tun_enabled_in_mihomo: Some(true),
                tun_adapter_up: true,
                tun_adapter_name: Some("Mihomo".into()),
                system_proxy_enabled: true,
                system_proxy_server: Some("127.0.0.1:7897".into()),
                system_proxy_override: None,
                mixed_port: 7897,
                mixed_port_listening: true,
                dns_enhanced_mode: Some("fake-ip".into()),
                claude_dns_resolved_ips: vec!["198.18.0.10".into()],
                fake_ip_active: true,
                dns_leak_suspected: false,
                dns_detail: "Fake-IP OK".into(),
                proxy_env_vars: vec![],
                proxy_env_conflicts: vec![],
                adapters: vec![],
                active_conflicting_vpns: vec![],
                inactive_conflicting_vpns: vec![],
                has_global_ipv6_address: false,
            };
            let claude = ClaudeAuditReport {
                claude_desktop_detected: true,
                claude_desktop_target: None,
                claude_code_detected: false,
                claude_code_path: None,
                findings: vec![],
                has_third_party_base_url: false,
                has_third_party_base_url_in_file: false,
                has_auth_conflict: false,
            };
            let clock = ClockTzReport {
                local_time_utc: chrono::Utc::now(),
                ntp_source: Some("sntp".into()),
                clock_drift_secs: Some(0.05),
                windows_timezone: None,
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
                has_previous_snapshot: false,
                previous_snapshot: None,
                ip_changed: false,
                country_changed: false,
                asn_changed: false,
                node_changed: false,
                accepted_failover_node: None,
                summary: "".into(),
            };
            let outcome = evaluate_policy(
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
            PreflightReport {
                timestamp: chrono::Utc::now(),
                duration_ms: 10,
                profile: PolicyProfile::Paranoid,
                action_mode: ActionMode::Desktop,
                verdict: outcome.verdict,
                can_auto_launch: outcome.can_auto_launch,
                can_force_launch: outcome.can_force_launch,
                blocking_reasons: outcome.blocking_reasons,
                warning_reasons: outcome.warning_reasons,
                checks: outcome.checks,
                ip_check: ip,
                routing,
                residual,
                network,
                claude_audit: claude,
                clock_tz: clock,
                drift,
                heal_log: Default::default(),
            }
        };

    let client = MihomoClient::connect(&cfg).await.unwrap();
    let (init_routing, _) = audit_routing(&cfg, Some(&client)).await;
    let init_conns: Vec<_> = client
        .get_connections()
        .await
        .unwrap()
        .into_iter()
        .filter(is_anthropic_connection)
        .collect();
    let initial = build_failing_report(init_routing, init_conns);
    assert_eq!(initial.verdict, Verdict::Red);

    let cfg_ref = &cfg;
    let healed = run_auto_heal_with_hooks(
        &cfg,
        &state,
        PolicyProfile::Paranoid,
        ActionMode::Desktop,
        initial,
        None,
        std::time::Duration::ZERO,
        false,
        |_failover_cand| {
            let client_c = client.clone();
            async move {
                let (rt, _) = audit_routing(cfg_ref, Some(&client_c)).await;
                let conns: Vec<_> = client_c
                    .get_connections()
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .filter(is_anthropic_connection)
                    .collect();
                build_failing_report(rt, conns)
            }
        },
    )
    .await;

    assert!(healed.heal_log.triggered);
    assert!(!healed.heal_log.succeeded);
    assert_eq!(healed.heal_log.attempts, 2);
    assert_eq!(healed.verdict, Verdict::Red);

    // Rollback step MUST be recorded in heal_log.steps and succeed
    let rollback_step = healed
        .heal_log
        .steps
        .iter()
        .find(|s| s.action == "rollback_proxy_node")
        .expect("expected rollback_proxy_node step in heal_log.steps");
    assert!(rollback_step.success);
    assert!(rollback_step.detail.contains("🏠 家宽 -> 🇭🇰 香港家宽 · 01"));
    assert!(rollback_step.detail.contains("🤖 AI -> 🇭🇰 香港 · 01"));

    // Final report reflects rolled-back routing state
    assert_eq!(
        healed.routing.primary_leaf_node.as_deref(),
        Some("🇭🇰 香港 · 01")
    );

    // Mock Mihomo state MUST have restored both ancestor and candidate selector groups
    let guard = mock_state.lock().unwrap();
    assert_eq!(guard.selected_ai, "🇭🇰 香港 · 01");
    assert_eq!(guard.selected_res, "🇭🇰 香港家宽 · 01");
    assert_eq!(
        guard.switched_calls,
        vec![
            ("🤖 AI".into(), "🏠 家宽".into()),
            ("🏠 家宽".into(), "🇯🇵 东京家宽 · 01".into()),
            ("🏠 家宽".into(), "🇺🇸 美国家宽 · 01".into()),
            ("🏠 家宽".into(), "🇭🇰 香港家宽 · 01".into()),
            ("🤖 AI".into(), "🇭🇰 香港 · 01".into()),
        ]
    );
}

#[test]
fn unverified_ip_purity_when_zero_risk_sources_respond_triggers_warn_strict_and_fail_paranoid() {
    let cfg = AppConfig::default();
    let only_trace_source = vec![IpSourceReading {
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
    }];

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
        only_trace_source,
    );
    assert_eq!(ip.risk_tier, RiskTier::Unknown);
    assert!(ip.purity_score <= 60);

    let routing = RoutingAuditReport {
        mihomo_connected: true,
        mihomo_endpoint: Some("pipe:test".into()),
        mihomo_version: Some("v1.19".into()),
        mihomo_mode: Some("rule".into()),
        mihomo_error: None,
        primary_anthropic_group: Some("🤖 AI".into()),
        primary_selector_group: Some("🏠 家宽".into()),
        primary_selected_node: Some("🇯🇵 东京家宽 · 01".into()),
        primary_leaf_node: Some("🇯🇵 东京家宽 · 01".into()),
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
        total_mihomo_connections: 0,
    };
    let network = NetworkHygieneReport {
        tun_enabled_in_mihomo: Some(true),
        tun_adapter_up: true,
        tun_adapter_name: Some("Mihomo".into()),
        system_proxy_enabled: true,
        system_proxy_server: Some("127.0.0.1:7897".into()),
        system_proxy_override: None,
        mixed_port: 7897,
        mixed_port_listening: true,
        dns_enhanced_mode: Some("fake-ip".into()),
        claude_dns_resolved_ips: vec!["198.18.0.1".into()],
        fake_ip_active: true,
        dns_leak_suspected: false,
        dns_detail: "OK".into(),
        proxy_env_vars: vec![],
        proxy_env_conflicts: vec![],
        adapters: vec![],
        active_conflicting_vpns: vec![],
        inactive_conflicting_vpns: vec![],
        has_global_ipv6_address: false,
    };
    let claude = ClaudeAuditReport {
        claude_desktop_detected: true,
        claude_desktop_target: None,
        claude_code_detected: false,
        claude_code_path: None,
        findings: vec![],
        has_third_party_base_url: false,
        has_third_party_base_url_in_file: false,
        has_auth_conflict: false,
    };
    let clock = ClockTzReport {
        local_time_utc: chrono::Utc::now(),
        ntp_source: Some("sntp".into()),
        clock_drift_secs: Some(0.05),
        windows_timezone: None,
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
        has_previous_snapshot: false,
        previous_snapshot: None,
        ip_changed: false,
        country_changed: false,
        asn_changed: false,
        node_changed: false,
        accepted_failover_node: None,
        summary: "".into(),
    };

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
    assert!(!paranoid.can_force_launch);

    let strict_report = PreflightReport {
        timestamp: chrono::Utc::now(),
        duration_ms: 10,
        profile: PolicyProfile::Strict,
        action_mode: ActionMode::Desktop,
        verdict: strict.verdict,
        can_auto_launch: strict.can_auto_launch,
        can_force_launch: strict.can_force_launch,
        blocking_reasons: strict.blocking_reasons,
        warning_reasons: strict.warning_reasons,
        checks: strict.checks,
        ip_check: ip,
        routing,
        residual,
        network,
        claude_audit: claude,
        clock_tz: clock,
        drift,
        heal_log: Default::default(),
    };
    assert!(needs_node_switch(&strict_report, &cfg));
}

#[test]
fn user_facing_messages_and_ui_are_localized_in_chinese() {
    fn has_cjk(s: &str) -> bool {
        s.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
    }

    let cfg = AppConfig::default();

    // 1. Drift messages (empty, matched, drifted) must be Chinese
    let mut st = PersistentState::default();
    let d_empty = st.evaluate_drift(Some("198.51.100.19"), Some("JP"), Some(64512), None, None);
    assert!(
        has_cjk(&d_empty.summary),
        "empty drift: {}",
        d_empty.summary
    );

    st.last_safe_snapshot = Some(SafeSnapshot {
        timestamp: chrono::Utc::now(),
        exit_ip: "198.51.100.19".into(),
        country_code: "JP".into(),
        asn: Some(64512),
        org: Some("ExampleISP".into()),
        selector_group: Some("🏠 家宽".into()),
        selected_node: Some("🇯🇵 东京家宽 · 01".into()),
        leaf_node: Some("🇯🇵 东京家宽 · 01".into()),
        purity_score: 100,
    });
    let d_same = st.evaluate_drift(
        Some("198.51.100.19"),
        Some("JP"),
        Some(64512),
        Some("🇯🇵 东京家宽 · 01"),
        Some("🇯🇵 东京家宽 · 01"),
    );
    assert!(has_cjk(&d_same.summary), "same drift: {}", d_same.summary);
    let d_changed = st.evaluate_drift(
        Some("1.2.3.4"),
        Some("US"),
        Some(7922),
        Some("🇺🇸 美国家宽 · 01"),
        Some("🇺🇸 美国家宽 · 01"),
    );
    assert!(
        has_cjk(&d_changed.summary),
        "changed drift: {}",
        d_changed.summary
    );

    // 2. IP purity reasons must be Chinese
    let risky_sources = vec![IpSourceReading {
        source: "ip-api.com".into(),
        ok: true,
        ip: Some("2.2.2.2".into()),
        country_code: Some("SG".into()),
        country_name: Some("Singapore".into()),
        city: Some("Singapore".into()),
        asn: Some(12345),
        org: Some("DigitalOcean".into()),
        isp: Some("DigitalOcean".into()),
        rdns: None,
        timezone: Some("Asia/Singapore".into()),
        utc_offset_secs: Some(28800),
        is_datacenter: Some(true),
        is_vpn: Some(true),
        is_proxy: Some(true),
        is_tor: Some(true),
        is_abuser: Some(true),
        is_mobile: Some(false),
        risk_score: Some(90),
        error: None,
    }];
    let ip_risky = synthesize_ip_report(
        &cfg,
        Some("2.2.2.2".into()),
        Some("SG".into()),
        Some("SIN".into()),
        vec![],
        false,
        None,
        None,
        None,
        None,
        None,
        false,
        None,
        risky_sources,
    );
    assert!(!ip_risky.purity_reasons.is_empty());
    for reason in &ip_risky.purity_reasons {
        assert!(has_cjk(reason), "purity reason not Chinese: {}", reason);
    }

    // 3. Policy checks (including Chinese proxy_env bypass conflict -> Hard Fail!) must be Chinese
    let routing = RoutingAuditReport {
        mihomo_connected: true,
        mihomo_endpoint: Some("pipe:test".into()),
        mihomo_version: Some("v1.19".into()),
        mihomo_mode: Some("rule".into()),
        mihomo_error: None,
        primary_anthropic_group: Some("🤖 AI".into()),
        primary_selector_group: Some("🏠 家宽".into()),
        primary_selected_node: Some("🇯🇵 东京家宽 · 01".into()),
        primary_leaf_node: Some("🇯🇵 东京家宽 · 01".into()),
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
        total_mihomo_connections: 0,
    };
    let network = NetworkHygieneReport {
        tun_enabled_in_mihomo: Some(true),
        tun_adapter_up: true,
        tun_adapter_name: Some("Mihomo".into()),
        system_proxy_enabled: true,
        system_proxy_server: Some("127.0.0.1:7897".into()),
        system_proxy_override: None,
        mixed_port: 7897,
        mixed_port_listening: true,
        dns_enhanced_mode: Some("fake-ip".into()),
        claude_dns_resolved_ips: vec!["198.18.0.1".into()],
        fake_ip_active: true,
        dns_leak_suspected: false,
        dns_detail: "Mihomo Fake-IP 正常生效：claude.ai 解析为 198.18.0.1（198.18.0.0/16）。"
            .into(),
        proxy_env_vars: vec![("NO_PROXY".into(), "claude.ai".into())],
        proxy_env_conflicts: vec!["NO_PROXY=claude.ai 绕过了 Anthropic/Claude 域名！".into()],
        adapters: vec![],
        active_conflicting_vpns: vec![],
        inactive_conflicting_vpns: vec![],
        has_global_ipv6_address: false,
    };
    let claude = ClaudeAuditReport {
        claude_desktop_detected: true,
        claude_desktop_target: None,
        claude_code_detected: false,
        claude_code_path: None,
        findings: vec![],
        has_third_party_base_url: false,
        has_third_party_base_url_in_file: false,
        has_auth_conflict: false,
    };
    let clock = ClockTzReport {
        local_time_utc: chrono::Utc::now(),
        ntp_source: Some("sntp".into()),
        clock_drift_secs: Some(0.05),
        windows_timezone: None,
        local_iana_timezone: Some("Asia/Tokyo".into()),
        local_utc_offset_secs: 32400,
        local_locale: Some("ja-JP".into()),
        exit_ip_timezone: Some("Asia/Tokyo".into()),
        exit_ip_utc_offset_secs: Some(32400),
        timezone_mismatch: false,
        offset_diff_hours: Some(0.0),
        locale_region_mismatch: false,
    };

    let outcome = evaluate_policy(
        &cfg,
        PolicyProfile::Strict,
        ActionMode::Desktop,
        &ip_risky,
        &routing,
        &residual,
        &network,
        &claude,
        &clock,
        &d_changed,
    );
    // Chinese NO_PROXY bypass conflict MUST still trigger Severity::Fail in Strict mode!
    let proxy_env_chk = outcome
        .checks
        .iter()
        .find(|c| c.id == "proxy_env")
        .expect("proxy_env check");
    assert_eq!(
        proxy_env_chk.severity,
        preflight_core::types::Severity::Fail
    );

    for chk in &outcome.checks {
        assert!(
            has_cjk(&chk.title),
            "check title not Chinese: {}",
            chk.title
        );
        assert!(
            has_cjk(&chk.summary),
            "check summary not Chinese: {}",
            chk.summary
        );
        assert!(
            !chk.summary.contains("BLOCKED:"),
            "legacy English prefix in summary: {}",
            chk.summary
        );
        if let Some(detail) = &chk.detail {
            for forbidden in ["pipe:", "rDNS：", "Tor=", "LoadBalance"] {
                assert!(
                    !detail.contains(forbidden),
                    "legacy English token '{}' in check detail: {}",
                    forbidden,
                    detail
                );
            }
        }
        if let Some(rem) = &chk.remediation {
            assert!(has_cjk(rem), "remediation not Chinese: {}", rem);
            assert!(
                !rem.contains("LoadBalance"),
                "legacy English token in remediation: {}",
                rem
            );
        }
    }

    // 4. GUI files & Tauri config must not contain legacy English labels
    let manifest_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let gui_dir = manifest_dir.join("..").join("preflight-gui");
    let index_html = std::fs::read_to_string(gui_dir.join("ui").join("index.html")).unwrap();
    let app_js = std::fs::read_to_string(gui_dir.join("ui").join("app.js")).unwrap();
    let styles_css = std::fs::read_to_string(gui_dir.join("ui").join("styles.css")).unwrap();
    let tauri_conf = std::fs::read_to_string(gui_dir.join("tauri.conf.json")).unwrap();

    for forbidden in [
        "Claude Preflight Guard",
        "Launch Claude Desktop",
        "Launch Claude Code",
        "Check + Auto-Heal Only",
        "Read-Only Inspect",
        "Manual Intervention",
        "Auto-Heal Audit Trail",
        "Preflight Checks",
        "Safe Snapshot",
        "Session Sentinel",
        "Audit History",
        "Policy &amp; Thresholds",
        "Save Settings",
        "Initializing preflight checks",
        ">READY<",
        "（命名管道或 主机:端口）",
        "严格模式最低纯净度 (0-100)",
        "偏执模式最低纯净度 (0-100)",
    ] {
        assert!(
            !index_html.contains(forbidden),
            "index.html still contains legacy English label: {}",
            forbidden
        );
    }

    for forbidden in [
        "\"ALL GREEN\"",
        "\"WARNING\"",
        "\"BLOCKED\"",
        "\"RECHECK\"",
        "\"Running...\"",
        "Strict 严格分层",
        "Paranoid 偏执锁定",
        "Tauri IPC 未初始化",
        "当前 AI 出站:",
        "策略组:",
        "风险分:",
        "已启动:",
        "切换失败:",
        "保存失败:",
        "终止进程失败:",
        "关闭连接失败:",
        "刷新 DNS 失败:",
        "白名单保存失败:",
    ] {
        assert!(
            !app_js.contains(forbidden),
            "app.js still contains legacy English label: {}",
            forbidden
        );
    }

    assert!(app_js.contains("function proxyTargetLabel("));
    assert!(app_js.contains("\"REJECT-DROP\": \"静默丢弃\""));
    assert!(app_js.contains("d.proxy_chain.map(proxyTargetLabel)"));
    assert!(styles_css.contains("#tab-overview .two-col"));
    assert!(tauri_conf.contains("Claude 启动前安全卫士"));
    assert!(!tauri_conf.contains("Claude Preflight Guard"));

    // 5. Built-in Mihomo targets (GLOBAL / REJECT / DIRECT) must render cleanly in Chinese
    // inside policy checks (including not mislabeling REJECT as "直连") and sentinel alerts.
    let mut global_routing = routing.clone();
    global_routing.mihomo_mode = Some("Global".into());
    global_routing.primary_anthropic_group = Some("GLOBAL".into());
    global_routing.primary_leaf_node = Some("🇯🇵 东京家宽 · 01".into());
    global_routing.domains = vec![
        preflight_core::types::DomainRouteResult {
            domain: "sentry.io".into(),
            is_core: false,
            matched_rule_index: Some(1),
            matched_rule_type: "DomainSuffix".into(),
            matched_rule_payload: "sentry.io".into(),
            target_group: "REJECT".into(),
            proxy_chain: vec!["REJECT".into()],
            controllable_selector_group: None,
            controllable_selected_node: None,
            leaf_node: "REJECT".into(),
            inferred_region: None,
            is_direct_or_reject: true,
            is_restricted_node: false,
        },
        preflight_core::types::DomainRouteResult {
            domain: "statsigapi.net".into(),
            is_core: false,
            matched_rule_index: Some(2),
            matched_rule_type: "DomainSuffix".into(),
            matched_rule_payload: "statsigapi.net".into(),
            target_group: "DIRECT".into(),
            proxy_chain: vec!["DIRECT".into()],
            controllable_selector_group: None,
            controllable_selected_node: None,
            leaf_node: "DIRECT".into(),
            inferred_region: None,
            is_direct_or_reject: true,
            is_restricted_node: false,
        },
    ];
    let mut residual_with_conn = residual.clone();
    residual_with_conn.active_anthropic_connections =
        vec![preflight_core::types::ActiveConnectionInfo {
            id: "c-1".into(),
            host: "claude.ai".into(),
            rule: "Match".into(),
            rule_payload: String::new(),
            chains: vec!["DIRECT".into(), "GLOBAL".into()],
            process: "Claude.exe".into(),
            start: String::new(),
        }];
    let builtin_outcome = evaluate_policy(
        &cfg,
        PolicyProfile::Strict,
        ActionMode::Desktop,
        &ip_risky,
        &global_routing,
        &residual_with_conn,
        &network,
        &claude,
        &clock,
        &d_changed,
    );
    let core_chk = builtin_outcome
        .checks
        .iter()
        .find(|c| c.id == "core_routing")
        .expect("core_routing check");
    assert!(core_chk.summary.contains("全局"));
    assert!(!core_chk.summary.contains("GLOBAL"));
    assert!(core_chk
        .detail
        .as_deref()
        .unwrap_or("")
        .contains("全局模式"));

    let aux_chk = builtin_outcome
        .checks
        .iter()
        .find(|c| c.id == "aux_routing")
        .expect("aux_routing check");
    assert!(aux_chk.summary.contains("sentry.io -> 拒绝"));
    assert!(aux_chk.summary.contains("statsigapi.net -> 直连"));
    assert!(
        !aux_chk.summary.contains("REJECT")
            && !aux_chk.summary.contains("DIRECT")
            && !aux_chk.summary.contains("拒绝（直连）"),
        "aux_routing leaked raw target or mislabeled REJECT: {}",
        aux_chk.summary
    );

    let conn_chk = builtin_outcome
        .checks
        .iter()
        .find(|c| c.id == "residual_connections")
        .expect("residual_connections check");
    let conn_detail = conn_chk.detail.as_deref().unwrap_or("");
    assert!(conn_detail.contains("直连 <- 全局"));
    assert!(!conn_detail.contains("DIRECT") && !conn_detail.contains("GLOBAL"));

    let (crit, _) = preflight_core::sentinel::evaluate_sentinel_issues(
        &cfg,
        PolicyProfile::Strict,
        None,
        &global_routing,
        &network,
        Some("198.51.100.19"),
        Some("JP"),
        Some("DIRECT"),
    );
    let joined_crit = crit.join(" | ");
    assert!(joined_crit.contains("sentry.io -> 拒绝"));
    assert!(joined_crit.contains("statsigapi.net -> 直连"));
    assert!(!joined_crit.contains("REJECT") && !joined_crit.contains("DIRECT"));
}
