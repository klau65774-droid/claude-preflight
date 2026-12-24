use crate::config::AppConfig;
use crate::types::{DomainTraceResult, IpCheckReport, IpSourceReading, RiskTier};
use reqwest::Client;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

const ANTHROPIC_TRACE_DOMAINS: &[&str] =
    &["claude.ai", "api.anthropic.com", "console.anthropic.com"];

pub async fn run_ip_check(
    cfg: &AppConfig,
    mixed_port: u16,
    mixed_port_listening: bool,
    tun_active: bool,
    has_global_ipv6_address: bool,
) -> IpCheckReport {
    let proxy_url = mixed_port_listening.then(|| format!("http://127.0.0.1:{}", mixed_port));
    // Trace client gets slightly higher connect/total timeout to survive cold QUIC/Hy2 tunnel wake-up
    let trace_client = build_http_client_with_connect(proxy_url.clone(), 9, 6);
    let proxy_client = build_http_client(proxy_url.clone(), 7);
    let proxy_v6_client = build_http_client(proxy_url, 4);
    let direct_client = build_http_client(None, 3);

    // Phase A: Probe Anthropic domains directly via Cloudflare trace + default trace + dual-stack IPv4/IPv6 ipify
    let (t_claude, t_api, t_console, t_cf_default, v4_proxy_fallback, v6_proxy, v6_direct) = tokio::join!(
        fetch_cf_trace(&trace_client, ANTHROPIC_TRACE_DOMAINS[0]),
        fetch_cf_trace(&trace_client, ANTHROPIC_TRACE_DOMAINS[1]),
        fetch_cf_trace(&trace_client, ANTHROPIC_TRACE_DOMAINS[2]),
        fetch_cf_trace(&proxy_client, "www.cloudflare.com"),
        fetch_ipify_v4(&proxy_client),
        fetch_ipify_v6(&proxy_v6_client),
        fetch_ipify_v6(&direct_client),
    );

    let mut domain_traces = vec![t_claude, t_api, t_console];

    // If all 3 Anthropic domain traces failed on first pass (e.g., cold residential Hy2/QUIC tunnel),
    // retry once concurrently before failing closed.
    if select_anthropic_primary_trace(&domain_traces).is_none() {
        let (r_claude, r_api, r_console) = tokio::join!(
            fetch_cf_trace(&trace_client, ANTHROPIC_TRACE_DOMAINS[0]),
            fetch_cf_trace(&trace_client, ANTHROPIC_TRACE_DOMAINS[1]),
            fetch_cf_trace(&trace_client, ANTHROPIC_TRACE_DOMAINS[2]),
        );
        domain_traces = vec![r_claude, r_api, r_console];
    }

    let unique_anthropic_ips: HashSet<String> =
        domain_traces.iter().filter_map(|t| t.ip.clone()).collect();
    let domain_trace_ip_mismatch = unique_anthropic_ips.len() > 1;

    // CRITICAL SECURITY INVARIANT:
    // NEVER fall back to `www.cloudflare.com` or `api.ipify.org` as `anthropic_exit_ip`!
    // In Mihomo rule mode, those domains traverse the default proxy group (often a completely different
    // country/datacenter), NOT the Anthropic/AI group. Failing closed ensures dead or blocked AI nodes
    // are blocked and healed instead of falsely passing using the default proxy's IP.
    let primary_trace = select_anthropic_primary_trace(&domain_traces);

    let anthropic_exit_ip = primary_trace.and_then(|t| t.ip.clone());
    let anthropic_colo = primary_trace.and_then(|t| t.colo.clone());
    let cf_country = primary_trace.and_then(|t| t.loc.clone());
    let cf_timestamp_secs = primary_trace
        .and_then(|t| t.cf_timestamp)
        .or(t_cf_default.cf_timestamp);

    let default_exit_ip = t_cf_default.ip.clone().or(v4_proxy_fallback);
    let default_country = t_cf_default.loc.clone();
    let default_colo = t_cf_default.colo.clone();

    // Phase B: Query multi-source IP intelligence explicitly for the discovered Anthropic exit IP
    let mut sources: Vec<IpSourceReading> = Vec::new();
    if let Some(t) = primary_trace {
        sources.push(IpSourceReading {
            source: format!("Cloudflare 探测({})", t.domain),
            ok: t.ok,
            ip: t.ip.clone(),
            country_code: t.loc.clone(),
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
            error: t.error.clone(),
        });
    }

    // Always evaluate IPv6 leak & restricted-country IPv6 even if Anthropic IPv4 trace failed
    let v6_proxy_distinct = match (v6_proxy.as_deref(), v6_direct.as_deref()) {
        (Some(p), Some(d)) if p != d => Some(p),
        (Some(p), None) => Some(p),
        _ => None,
    };

    let (v6_direct_country, v6_proxy_country) = if let Some(ip) = anthropic_exit_ip.as_deref() {
        let (
            r_ipapi_com,
            r_ipwho,
            r_ipinfo,
            r_ipquery,
            r_ipapi_is,
            r_ipqs,
            r_abuse,
            v6_d_cc,
            v6_p_cc,
        ) = tokio::join!(
            query_ip_api_com(&proxy_client, ip),
            query_ipwho_is(&proxy_client, ip),
            query_ipinfo(&proxy_client, ip, &cfg.api_keys.ipinfo_token),
            query_ipquery(&proxy_client, ip),
            query_ipapi_is(&proxy_client, ip, &cfg.api_keys.ipapi_is_key),
            query_ipqs_opt(&proxy_client, ip, &cfg.api_keys.ipqs_api_key),
            query_abuseipdb_opt(&proxy_client, ip, &cfg.api_keys.abuseipdb_api_key),
            check_ipv6_country_opt(&proxy_client, v6_direct.as_deref()),
            check_ipv6_country_opt(&proxy_client, v6_proxy_distinct),
        );

        sources.push(r_ipapi_com);
        sources.push(r_ipwho);
        sources.push(r_ipinfo);
        sources.push(r_ipquery);
        sources.push(r_ipapi_is);
        if let Some(r) = r_ipqs {
            sources.push(r);
        }
        if let Some(r) = r_abuse {
            sources.push(r);
        }
        (v6_d_cc, v6_p_cc)
    } else {
        tokio::join!(
            check_ipv6_country_opt(&direct_client, v6_direct.as_deref()),
            check_ipv6_country_opt(&proxy_client, v6_proxy_distinct),
        )
    };

    let ipv6_leak_detected = detect_ipv6_leak(
        cfg,
        tun_active,
        has_global_ipv6_address,
        v6_direct.as_deref(),
        v6_proxy.as_deref(),
        v6_direct_country.as_deref(),
        v6_proxy_country.as_deref(),
    );

    synthesize_ip_report(
        cfg,
        anthropic_exit_ip,
        cf_country,
        anthropic_colo,
        domain_traces,
        domain_trace_ip_mismatch,
        default_exit_ip,
        default_country,
        default_colo,
        v6_proxy,
        v6_direct,
        ipv6_leak_detected,
        cf_timestamp_secs,
        sources,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn synthesize_ip_report(
    cfg: &AppConfig,
    anthropic_exit_ip: Option<String>,
    cf_country: Option<String>,
    anthropic_colo: Option<String>,
    domain_traces: Vec<DomainTraceResult>,
    domain_trace_ip_mismatch: bool,
    default_exit_ip: Option<String>,
    default_country: Option<String>,
    default_colo: Option<String>,
    ipv6_proxy_ip: Option<String>,
    ipv6_direct_ip: Option<String>,
    ipv6_leak_detected: bool,
    cf_timestamp_secs: Option<f64>,
    sources: Vec<IpSourceReading>,
) -> IpCheckReport {
    // Country consensus across all succeeding sources
    let mut country_votes: HashMap<String, usize> = HashMap::new();
    for s in sources.iter().filter(|s| s.ok) {
        if let Some(cc) = &s.country_code {
            let up = cc.trim().to_uppercase();
            if up.len() == 2 {
                *country_votes.entry(up).or_insert(0) += 1;
            }
        }
    }
    let country_consensus_conflict = country_votes.len() > 1;
    let anthropic_country = country_votes
        .iter()
        .max_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)))
        .map(|(k, _)| k.clone())
        .or_else(|| cf_country.map(|c| c.to_uppercase()));

    // Restricted if consensus OR ANY individual responding source reports a restricted region!
    let is_restricted_region = anthropic_country
        .as_deref()
        .map(|c| cfg.is_country_restricted(c))
        .unwrap_or(false)
        || country_votes.keys().any(|c| cfg.is_country_restricted(c));

    let first_some = |f: fn(&IpSourceReading) -> Option<String>| -> Option<String> {
        sources
            .iter()
            .filter(|s| s.ok)
            .find_map(f)
            .filter(|v| !v.trim().is_empty())
    };

    let anthropic_country_name = first_some(|s| s.country_name.clone());
    let anthropic_city = first_some(|s| s.city.clone());
    let anthropic_asn = sources.iter().filter(|s| s.ok).find_map(|s| s.asn);
    let anthropic_org = first_some(|s| s.org.clone());
    let anthropic_isp = first_some(|s| s.isp.clone());
    let anthropic_rdns = first_some(|s| s.rdns.clone());
    let anthropic_timezone = first_some(|s| s.timezone.clone());
    let anthropic_utc_offset_secs = sources
        .iter()
        .filter(|s| s.ok)
        .find_map(|s| s.utc_offset_secs);

    let mut is_datacenter = sources
        .iter()
        .filter(|s| s.ok)
        .any(|s| s.is_datacenter == Some(true));
    let is_vpn = sources
        .iter()
        .filter(|s| s.ok)
        .any(|s| s.is_vpn == Some(true));
    let is_proxy = sources
        .iter()
        .filter(|s| s.ok)
        .any(|s| s.is_proxy == Some(true));
    let is_tor = sources
        .iter()
        .filter(|s| s.ok)
        .any(|s| s.is_tor == Some(true));
    let is_abuser = sources
        .iter()
        .filter(|s| s.ok)
        .any(|s| s.is_abuser == Some(true));

    let risk_sources_responded = sources.iter().any(|s| {
        s.ok && (s.is_datacenter.is_some()
            || s.is_vpn.is_some()
            || s.is_proxy.is_some()
            || s.is_tor.is_some()
            || s.is_abuser.is_some()
            || s.risk_score.is_some())
    });

    // Heuristic hosting/datacenter detection if org/ISP clearly matches cloud providers
    let combined_org = format!(
        "{} {} {}",
        anthropic_org.as_deref().unwrap_or(""),
        anthropic_isp.as_deref().unwrap_or(""),
        anthropic_rdns.as_deref().unwrap_or("")
    )
    .to_lowercase();
    let heuristic_hosting = is_likely_cloud_hosting(&combined_org);
    if !is_datacenter && heuristic_hosting {
        is_datacenter = true;
    }

    // Transparent purity scoring (0..=100, higher = purer)
    let mut score: i32 = 100;
    let mut reasons: Vec<String> = Vec::new();

    if anthropic_exit_ip.is_none() {
        score = 0;
        reasons.push("无法确定 Anthropic 真实出口 IP".into());
    } else {
        if is_tor {
            score -= 60;
            reasons.push("被标记为 Tor 洋葱路由出口节点".into());
        }
        if is_abuser {
            score -= 45;
            reasons.push("被标记为高滥用风险 IP".into());
        }
        if is_vpn {
            score -= 35;
            reasons.push("被标记为商业 VPN 出口".into());
        }
        if is_proxy {
            score -= 35;
            reasons.push("被标记为公共/开放代理".into());
        }
        if is_datacenter {
            score -= 30;
            if heuristic_hosting {
                reasons.push("检测到云主机/数据中心 ASN 或运营商".into());
            } else {
                reasons.push("被标记为机房/数据中心 IP".into());
            }
        }
        if country_consensus_conflict {
            score -= 15;
            let mut list: Vec<String> = country_votes.keys().cloned().collect();
            list.sort();
            reasons.push(format!(
                "多个 GeoIP 情报库对归属国家存在分歧（{}）",
                list.join("/")
            ));
        }

        // Factor in external risk scores (IPQS / AbuseIPDB / ipquery)
        let max_ext_risk = sources
            .iter()
            .filter(|s| s.ok)
            .filter_map(|s| s.risk_score)
            .max()
            .unwrap_or(0);
        if max_ext_risk >= 75 {
            score -= 35;
            reasons.push(format!("外部欺诈/滥用风险分偏高（{}）", max_ext_risk));
        } else if max_ext_risk >= 40 {
            score -= 18;
            reasons.push(format!("外部风险分偏高（{}）", max_ext_risk));
        }

        if !risk_sources_responded {
            score = score.min(60);
            reasons.push("没有任何风险评分情报源响应，纯净度未验证".into());
        }
        if reasons.is_empty() {
            reasons.push("已响应的各情报源均判定为纯净家宽/ISP 出口".into());
        }
    }

    let purity_score = score.clamp(0, 100) as u8;
    let risk_tier = if anthropic_exit_ip.is_none() || !risk_sources_responded {
        RiskTier::Unknown
    } else if purity_score >= 80 && !is_datacenter && !is_vpn && !is_proxy && !is_tor {
        RiskTier::Low
    } else if purity_score >= 55 {
        RiskTier::Medium
    } else {
        RiskTier::High
    };

    IpCheckReport {
        anthropic_exit_ip,
        anthropic_country,
        anthropic_country_name,
        anthropic_city,
        anthropic_asn,
        anthropic_org,
        anthropic_isp,
        anthropic_rdns,
        anthropic_timezone,
        anthropic_utc_offset_secs,
        anthropic_colo,
        domain_traces,
        domain_trace_ip_mismatch,
        default_exit_ip,
        default_country,
        default_colo,
        ipv6_proxy_ip,
        ipv6_direct_ip,
        ipv6_leak_detected,
        is_restricted_region,
        country_consensus_conflict,
        is_datacenter,
        is_vpn,
        is_proxy,
        is_tor,
        is_abuser,
        purity_score,
        risk_tier,
        purity_reasons: reasons,
        sources,
        cf_timestamp_secs,
    }
}

pub fn detect_ipv6_leak(
    cfg: &AppConfig,
    tun_active: bool,
    has_global_ipv6_address: bool,
    v6_direct: Option<&str>,
    v6_proxy: Option<&str>,
    v6_direct_country: Option<&str>,
    v6_proxy_country: Option<&str>,
) -> bool {
    if let Some(cc) = v6_direct_country {
        if cfg.is_country_restricted(cc) {
            return true;
        }
    }
    if let Some(cc) = v6_proxy_country {
        if cfg.is_country_restricted(cc) {
            return true;
        }
    }
    if let Some(d6) = v6_direct {
        // Direct IPv6 differs from proxy IPv6 -> direct IPv6 bypassed proxy/TUN!
        if v6_proxy != Some(d6) && (!tun_active || has_global_ipv6_address) {
            return true;
        }
    }
    false
}

fn format_reqwest_err(e: &reqwest::Error) -> String {
    if e.is_timeout() {
        return "请求超时".to_string();
    }
    if e.is_connect() {
        return "连接失败（代理或目标服务器不可达）".to_string();
    }
    if e.is_decode() {
        return "响应数据解析失败".to_string();
    }
    if e.is_body() {
        return "读取响应数据失败".to_string();
    }
    if e.is_redirect() {
        return "重定向次数过多".to_string();
    }
    if let Some(status) = e.status() {
        return format!("HTTP {}", status.as_u16());
    }
    "网络请求失败".to_string()
}

fn translate_api_error_msg(msg: &str) -> String {
    let trimmed = msg.trim();
    if trimmed.is_empty() {
        return "接口返回错误".to_string();
    }
    if trimmed
        .chars()
        .any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))
    {
        return trimmed.to_string();
    }
    let lower = trimmed.to_lowercase();
    if lower.contains("private range") {
        "目标 IP 属于内网/私有地址段".to_string()
    } else if lower.contains("reserved range") {
        "目标 IP 属于保留地址段".to_string()
    } else if lower.contains("invalid query") || lower.contains("invalid ip") {
        "无效的 IP 查询参数".to_string()
    } else if lower.contains("rate limit") || lower.contains("quota") || lower.contains("too many")
    {
        "触发接口频率限制或配额耗尽".to_string()
    } else if lower.contains("invalid api key")
        || lower.contains("invalid key")
        || lower.contains("unauthorized")
    {
        "API 密钥无效或无权限".to_string()
    } else {
        format!("接口返回错误（{}）", trimmed)
    }
}

/// Select the primary verified trace strictly from Anthropic domain traces (never from default proxy).
pub fn select_anthropic_primary_trace(
    domain_traces: &[DomainTraceResult],
) -> Option<&DomainTraceResult> {
    domain_traces.iter().find(|t| t.ok && t.ip.is_some())
}

fn build_http_client(proxy_url: Option<String>, timeout_secs: u64) -> Client {
    build_http_client_with_connect(proxy_url, timeout_secs, 4)
}

fn build_http_client_with_connect(
    proxy_url: Option<String>,
    timeout_secs: u64,
    connect_timeout_secs: u64,
) -> Client {
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .connect_timeout(Duration::from_secs(connect_timeout_secs))
        .pool_max_idle_per_host(0)
        .user_agent("claude-preflight/0.1");
    if let Some(url) = proxy_url {
        if let Ok(proxy) = reqwest::Proxy::all(&url) {
            builder = builder.proxy(proxy);
        }
    } else {
        builder = builder.no_proxy();
    }
    builder.build().unwrap_or_else(|_| Client::new())
}

pub async fn fetch_cf_trace(client: &Client, domain: &str) -> DomainTraceResult {
    let url = format!("https://{}/cdn-cgi/trace", domain);
    match client.get(&url).header("Connection", "close").send().await {
        Ok(resp) if resp.status().is_success() => match resp.text().await {
            Ok(body) => parse_cf_trace(domain, &body),
            Err(e) => DomainTraceResult {
                domain: domain.to_string(),
                ok: false,
                ip: None,
                loc: None,
                colo: None,
                cf_timestamp: None,
                error: Some(format_reqwest_err(&e)),
            },
        },
        Ok(resp) => DomainTraceResult {
            domain: domain.to_string(),
            ok: false,
            ip: None,
            loc: None,
            colo: None,
            cf_timestamp: None,
            error: Some(format!("HTTP {}", resp.status().as_u16())),
        },
        Err(e) => DomainTraceResult {
            domain: domain.to_string(),
            ok: false,
            ip: None,
            loc: None,
            colo: None,
            cf_timestamp: None,
            error: Some(format_reqwest_err(&e)),
        },
    }
}

pub fn parse_cf_trace(domain: &str, body: &str) -> DomainTraceResult {
    let mut ip = None;
    let mut loc = None;
    let mut colo = None;
    let mut ts = None;

    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "ip" => ip = Some(v.trim().to_string()),
                "loc" => loc = Some(v.trim().to_uppercase()),
                "colo" => colo = Some(v.trim().to_string()),
                "ts" => ts = v.trim().parse::<f64>().ok(),
                _ => {}
            }
        }
    }

    let ok = ip.is_some();
    DomainTraceResult {
        domain: domain.to_string(),
        ok,
        ip,
        loc,
        colo,
        cf_timestamp: ts,
        error: if ok {
            None
        } else {
            Some("探测响应缺少 ip 字段".into())
        },
    }
}

async fn fetch_ipify_v4(client: &Client) -> Option<String> {
    let resp = client
        .get("https://api.ipify.org?format=json")
        .header("Connection", "close")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = resp.json().await.ok()?;
    let ip = val.get("ip")?.as_str()?.trim().to_string();
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V4(_)) => Some(ip),
        _ => None,
    }
}

async fn fetch_ipify_v6(client: &Client) -> Option<String> {
    let resp = client
        .get("https://api6.ipify.org?format=json")
        .header("Connection", "close")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let val: Value = resp.json().await.ok()?;
    let ip = val.get("ip")?.as_str()?.trim().to_string();
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(_)) => Some(ip),
        _ => None,
    }
}

async fn check_ipv6_country_opt(client: &Client, ip: Option<&str>) -> Option<String> {
    let ip = ip?;
    let r = query_ipwho_is(client, ip).await;
    if r.ok {
        r.country_code
    } else {
        None
    }
}

fn fail_reading(source: &str, err: String) -> IpSourceReading {
    IpSourceReading {
        source: source.to_string(),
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
        error: Some(err),
    }
}

async fn query_ip_api_com(client: &Client, ip: &str) -> IpSourceReading {
    let url = format!(
        "http://ip-api.com/json/{}?fields=status,message,country,countryCode,regionName,city,timezone,offset,isp,org,as,asname,reverse,mobile,proxy,hosting,query",
        ip
    );
    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => return fail_reading("ip-api.com", format_reqwest_err(&e)),
    };
    let val: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => return fail_reading("ip-api.com", format_reqwest_err(&e)),
    };
    if val.get("status").and_then(|v| v.as_str()) != Some("success") {
        let msg = val
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("接口返回非成功状态");
        return fail_reading("ip-api.com", translate_api_error_msg(msg));
    }
    let as_str = val.get("as").and_then(|v| v.as_str()).unwrap_or("");
    IpSourceReading {
        source: "ip-api.com".into(),
        ok: true,
        ip: val.get("query").and_then(|v| v.as_str()).map(String::from),
        country_code: val
            .get("countryCode")
            .and_then(|v| v.as_str())
            .map(|s| s.to_uppercase()),
        country_name: val
            .get("country")
            .and_then(|v| v.as_str())
            .map(String::from),
        city: val.get("city").and_then(|v| v.as_str()).map(String::from),
        asn: parse_asn_number(as_str),
        org: val
            .get("org")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| (!as_str.is_empty()).then(|| as_str.to_string())),
        isp: val.get("isp").and_then(|v| v.as_str()).map(String::from),
        rdns: val
            .get("reverse")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from),
        timezone: val
            .get("timezone")
            .and_then(|v| v.as_str())
            .map(String::from),
        utc_offset_secs: val.get("offset").and_then(|v| v.as_i64()).map(|n| n as i32),
        is_datacenter: val.get("hosting").and_then(|v| v.as_bool()),
        is_vpn: None,
        is_proxy: val.get("proxy").and_then(|v| v.as_bool()),
        is_tor: None,
        is_mobile: val.get("mobile").and_then(|v| v.as_bool()),
        is_abuser: None,
        risk_score: None,
        error: None,
    }
}

async fn query_ipwho_is(client: &Client, ip: &str) -> IpSourceReading {
    let url = format!("https://ipwho.is/{}", ip);
    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => return fail_reading("ipwho.is", format_reqwest_err(&e)),
    };
    let val: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => return fail_reading("ipwho.is", format_reqwest_err(&e)),
    };
    if val.get("success").and_then(|v| v.as_bool()) != Some(true) {
        let msg = val
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("请求失败");
        return fail_reading("ipwho.is", translate_api_error_msg(msg));
    }
    IpSourceReading {
        source: "ipwho.is".into(),
        ok: true,
        ip: val.get("ip").and_then(|v| v.as_str()).map(String::from),
        country_code: val
            .get("country_code")
            .and_then(|v| v.as_str())
            .map(|s| s.to_uppercase()),
        country_name: val
            .get("country")
            .and_then(|v| v.as_str())
            .map(String::from),
        city: val.get("city").and_then(|v| v.as_str()).map(String::from),
        asn: val
            .pointer("/connection/asn")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        org: val
            .pointer("/connection/org")
            .and_then(|v| v.as_str())
            .map(String::from),
        isp: val
            .pointer("/connection/isp")
            .and_then(|v| v.as_str())
            .map(String::from),
        rdns: None,
        timezone: val
            .pointer("/timezone/id")
            .and_then(|v| v.as_str())
            .map(String::from),
        utc_offset_secs: val
            .pointer("/timezone/offset")
            .and_then(|v| v.as_i64())
            .map(|n| n as i32),
        is_datacenter: None,
        is_vpn: None,
        is_proxy: None,
        is_tor: None,
        is_mobile: None,
        is_abuser: None,
        risk_score: None,
        error: None,
    }
}

async fn query_ipinfo(client: &Client, ip: &str, token: &str) -> IpSourceReading {
    let url = if token.trim().is_empty() {
        format!("https://ipinfo.io/{}/json", ip)
    } else {
        format!("https://ipinfo.io/{}/json?token={}", ip, token.trim())
    };
    let resp = match client.get(&url).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => return fail_reading("ipinfo.io", format!("HTTP {}", r.status().as_u16())),
        Err(e) => return fail_reading("ipinfo.io", format_reqwest_err(&e)),
    };
    let val: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => return fail_reading("ipinfo.io", format_reqwest_err(&e)),
    };
    if val.get("country").is_none() {
        let err_msg = val
            .pointer("/error/message")
            .or_else(|| val.pointer("/error/title"))
            .or_else(|| val.get("message"))
            .and_then(|v| v.as_str())
            .map(translate_api_error_msg)
            .unwrap_or_else(|| "接口返回缺少国家字段".to_string());
        return fail_reading("ipinfo.io", err_msg);
    }
    let org = val.get("org").and_then(|v| v.as_str()).map(String::from);
    let asn = org.as_deref().and_then(parse_asn_number);
    IpSourceReading {
        source: "ipinfo.io".into(),
        ok: true,
        ip: val.get("ip").and_then(|v| v.as_str()).map(String::from),
        country_code: val
            .get("country")
            .and_then(|v| v.as_str())
            .map(|s| s.to_uppercase()),
        country_name: None,
        city: val.get("city").and_then(|v| v.as_str()).map(String::from),
        asn,
        org,
        isp: None,
        rdns: val
            .get("hostname")
            .and_then(|v| v.as_str())
            .map(String::from),
        timezone: val
            .get("timezone")
            .and_then(|v| v.as_str())
            .map(String::from),
        utc_offset_secs: None,
        is_datacenter: val.pointer("/privacy/hosting").and_then(|v| v.as_bool()),
        is_vpn: val.pointer("/privacy/vpn").and_then(|v| v.as_bool()),
        is_proxy: val.pointer("/privacy/proxy").and_then(|v| v.as_bool()),
        is_tor: val.pointer("/privacy/tor").and_then(|v| v.as_bool()),
        is_mobile: None,
        is_abuser: None,
        risk_score: None,
        error: None,
    }
}

async fn query_ipquery(client: &Client, ip: &str) -> IpSourceReading {
    let url = format!("https://api.ipquery.io/{}", ip);
    let resp = match client.get(&url).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => return fail_reading("ipquery.io", format!("HTTP {}", r.status().as_u16())),
        Err(e) => return fail_reading("ipquery.io", format_reqwest_err(&e)),
    };
    let val: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => return fail_reading("ipquery.io", format_reqwest_err(&e)),
    };
    if val.get("ip").is_none() {
        let err_msg = val
            .get("error")
            .or_else(|| val.get("message"))
            .and_then(|v| v.as_str())
            .map(translate_api_error_msg)
            .unwrap_or_else(|| "接口返回缺少 IP 字段".to_string());
        return fail_reading("ipquery.io", err_msg);
    }
    let asn = val
        .pointer("/isp/asn")
        .and_then(|v| v.as_str())
        .and_then(parse_asn_number);
    IpSourceReading {
        source: "ipquery.io".into(),
        ok: true,
        ip: val.get("ip").and_then(|v| v.as_str()).map(String::from),
        country_code: val
            .pointer("/location/country_code")
            .and_then(|v| v.as_str())
            .map(|s| s.to_uppercase()),
        country_name: val
            .pointer("/location/country")
            .and_then(|v| v.as_str())
            .map(String::from),
        city: val
            .pointer("/location/city")
            .and_then(|v| v.as_str())
            .map(String::from),
        asn,
        org: val
            .pointer("/isp/org")
            .and_then(|v| v.as_str())
            .map(String::from),
        isp: val
            .pointer("/isp/isp")
            .and_then(|v| v.as_str())
            .map(String::from),
        rdns: None,
        timezone: val
            .pointer("/location/timezone")
            .and_then(|v| v.as_str())
            .map(String::from),
        utc_offset_secs: None,
        is_datacenter: val.pointer("/risk/is_datacenter").and_then(|v| v.as_bool()),
        is_vpn: val.pointer("/risk/is_vpn").and_then(|v| v.as_bool()),
        is_proxy: val.pointer("/risk/is_proxy").and_then(|v| v.as_bool()),
        is_tor: val.pointer("/risk/is_tor").and_then(|v| v.as_bool()),
        is_mobile: val.pointer("/risk/is_mobile").and_then(|v| v.as_bool()),
        is_abuser: None,
        risk_score: val
            .pointer("/risk/risk_score")
            .and_then(|v| v.as_u64())
            .map(|n| n as u32),
        error: None,
    }
}

async fn query_ipapi_is(client: &Client, ip: &str, api_key: &str) -> IpSourceReading {
    let url = if api_key.trim().is_empty() {
        format!("https://api.ipapi.is/?q={}", ip)
    } else {
        format!("https://api.ipapi.is/?q={}&key={}", ip, api_key.trim())
    };
    let resp = match client.get(&url).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => return fail_reading("ipapi.is", format!("HTTP {}", r.status().as_u16())),
        Err(e) => return fail_reading("ipapi.is", format_reqwest_err(&e)),
    };
    let val: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => return fail_reading("ipapi.is", format_reqwest_err(&e)),
    };
    if val.get("ip").is_none() {
        let err_msg = val
            .get("error")
            .or_else(|| val.get("message"))
            .and_then(|v| v.as_str())
            .map(translate_api_error_msg)
            .unwrap_or_else(|| "接口返回缺少 IP 字段".to_string());
        return fail_reading("ipapi.is", err_msg);
    }

    // Supports both full keyed schema (nested location/asn/company objects) AND free-tier flat schema
    let country_code = val
        .pointer("/location/country_code")
        .and_then(|v| v.as_str())
        .map(|s| s.to_uppercase());
    let country_name = val
        .pointer("/location/country")
        .and_then(|v| v.as_str())
        .or_else(|| val.get("country").and_then(|v| v.as_str()))
        .map(String::from);
    let asn = val
        .pointer("/asn/asn")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32)
        .or_else(|| {
            val.get("asn")
                .and_then(|v| v.as_str())
                .and_then(parse_asn_number)
        });
    let org = val
        .pointer("/company/name")
        .and_then(|v| v.as_str())
        .or_else(|| val.get("company").and_then(|v| v.as_str()))
        .map(String::from);
    let company_type = val
        .pointer("/company/type")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let is_datacenter = val
        .get("is_datacenter")
        .and_then(|v| v.as_bool())
        .or_else(|| (company_type == "hosting").then_some(true));

    IpSourceReading {
        source: "ipapi.is".into(),
        ok: true,
        ip: val.get("ip").and_then(|v| v.as_str()).map(String::from),
        country_code,
        country_name,
        city: val
            .pointer("/location/city")
            .and_then(|v| v.as_str())
            .or_else(|| val.get("city").and_then(|v| v.as_str()))
            .map(String::from),
        asn,
        org,
        isp: val
            .pointer("/asn/org")
            .and_then(|v| v.as_str())
            .map(String::from),
        rdns: val
            .get("hostname")
            .and_then(|v| v.as_str())
            .map(String::from),
        timezone: val
            .pointer("/location/timezone")
            .and_then(|v| v.as_str())
            .or_else(|| val.get("timezone").and_then(|v| v.as_str()))
            .map(String::from),
        utc_offset_secs: None,
        is_datacenter,
        is_vpn: val.get("is_vpn").and_then(|v| v.as_bool()),
        is_proxy: val.get("is_proxy").and_then(|v| v.as_bool()),
        is_tor: val.get("is_tor").and_then(|v| v.as_bool()),
        is_mobile: val.get("is_mobile").and_then(|v| v.as_bool()),
        is_abuser: val.get("is_abuser").and_then(|v| v.as_bool()),
        risk_score: None,
        error: None,
    }
}

async fn query_ipqs_opt(client: &Client, ip: &str, api_key: &str) -> Option<IpSourceReading> {
    let key = api_key.trim();
    if key.is_empty() {
        return None;
    }
    let url = format!(
        "https://ipqualityscore.com/api/json/ip/{}/{}?strictness=1&allow_public_access_points=true",
        key, ip
    );
    let resp = match client.get(&url).send().await {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            return Some(fail_reading(
                "ipqs",
                format!("HTTP {}", r.status().as_u16()),
            ))
        }
        Err(e) => return Some(fail_reading("ipqs", format_reqwest_err(&e))),
    };
    let val: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => return Some(fail_reading("ipqs", format_reqwest_err(&e))),
    };
    if val.get("success").and_then(|v| v.as_bool()) != Some(true) {
        let msg = val
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("IPQS 接口返回错误");
        return Some(fail_reading("ipqs", translate_api_error_msg(msg)));
    }
    let fraud = val
        .get("fraud_score")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32);
    Some(IpSourceReading {
        source: "ipqs".into(),
        ok: true,
        ip: Some(ip.to_string()),
        country_code: val
            .get("country_code")
            .and_then(|v| v.as_str())
            .map(|s| s.to_uppercase()),
        country_name: None,
        city: val.get("city").and_then(|v| v.as_str()).map(String::from),
        asn: val.get("ASN").and_then(|v| v.as_u64()).map(|n| n as u32),
        org: val
            .get("organization")
            .and_then(|v| v.as_str())
            .map(String::from),
        isp: val.get("ISP").and_then(|v| v.as_str()).map(String::from),
        rdns: val.get("host").and_then(|v| v.as_str()).map(String::from),
        timezone: val
            .get("timezone")
            .and_then(|v| v.as_str())
            .map(String::from),
        utc_offset_secs: None,
        is_datacenter: val.get("hosting").and_then(|v| v.as_bool()),
        is_vpn: val.get("vpn").and_then(|v| v.as_bool()),
        is_proxy: val.get("proxy").and_then(|v| v.as_bool()),
        is_tor: val.get("tor").and_then(|v| v.as_bool()),
        is_mobile: val.get("mobile").and_then(|v| v.as_bool()),
        is_abuser: val.get("recent_abuse").and_then(|v| v.as_bool()),
        risk_score: fraud,
        error: None,
    })
}

async fn query_abuseipdb_opt(client: &Client, ip: &str, api_key: &str) -> Option<IpSourceReading> {
    let key = api_key.trim();
    if key.is_empty() {
        return None;
    }
    let url = format!(
        "https://api.abuseipdb.com/api/v2/check?ipAddress={}&maxAgeInDays=90",
        ip
    );
    let resp = match client
        .get(&url)
        .header("Key", key)
        .header("Accept", "application/json")
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => r,
        Ok(r) => {
            return Some(fail_reading(
                "abuseipdb",
                format!("HTTP {}", r.status().as_u16()),
            ))
        }
        Err(e) => return Some(fail_reading("abuseipdb", format_reqwest_err(&e))),
    };
    let val: Value = match resp.json().await {
        Ok(v) => v,
        Err(e) => return Some(fail_reading("abuseipdb", format_reqwest_err(&e))),
    };
    let data = val.get("data").unwrap_or(&val);
    let score = data
        .get("abuseConfidenceScore")
        .and_then(|v| v.as_u64())
        .map(|n| n as u32);
    let usage = data
        .get("usageType")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_lowercase();
    let is_dc = usage.contains("data center") || usage.contains("web hosting");
    Some(IpSourceReading {
        source: "abuseipdb".into(),
        ok: true,
        ip: data
            .get("ipAddress")
            .and_then(|v| v.as_str())
            .map(String::from),
        country_code: data
            .get("countryCode")
            .and_then(|v| v.as_str())
            .map(|s| s.to_uppercase()),
        country_name: None,
        city: None,
        asn: None,
        org: None,
        isp: data.get("isp").and_then(|v| v.as_str()).map(String::from),
        rdns: None,
        timezone: None,
        utc_offset_secs: None,
        is_datacenter: Some(is_dc),
        is_vpn: None,
        is_proxy: None,
        is_tor: data.get("isTor").and_then(|v| v.as_bool()),
        is_mobile: None,
        is_abuser: score.map(|s| s >= 50),
        risk_score: score,
        error: None,
    })
}

pub fn parse_asn_number(input: &str) -> Option<u32> {
    let trimmed = input.trim();
    let rest = trimmed
        .strip_prefix("AS")
        .or_else(|| trimmed.strip_prefix("as"))
        .unwrap_or(trimmed);
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u32>().ok()
    }
}

fn is_likely_cloud_hosting(text: &str) -> bool {
    const CLOUD_KEYWORDS: &[&str] = &[
        "amazon",
        "aws",
        "google cloud",
        "microsoft azure",
        "digitalocean",
        "vultr",
        "choopa",
        "linode",
        "akamai connected cloud",
        "hetzner",
        "ovh",
        "leaseweb",
        "m247",
        "datacamp",
        "cdn77",
        "oracle cloud",
        "alibaba cloud",
        "tencent cloud",
        "cloud limited",
        "hosting",
        "datacenter",
        "data center",
        "cloud server",
        "dedicated server",
        "virtual server",
        "colocation",
        "vps",
    ];
    CLOUD_KEYWORDS.iter().any(|k| text.contains(k))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cloudflare_trace_cleanly() {
        let body =
            "fl=382f250\nh=claude.ai\nip=198.51.100.19\nts=1797951506.000\ncolo=NRT\nloc=JP\n";
        let res = parse_cf_trace("claude.ai", body);
        assert!(res.ok);
        assert_eq!(res.ip.as_deref(), Some("198.51.100.19"));
        assert_eq!(res.loc.as_deref(), Some("JP"));
        assert_eq!(res.colo.as_deref(), Some("NRT"));
        assert_eq!(res.cf_timestamp, Some(1797951506.0));
    }

    #[test]
    fn synthesizes_high_purity_residential_vs_datacenter_vs_restricted() {
        let cfg = AppConfig::default();

        // Clean JP residential
        let res_sources = vec![IpSourceReading {
            source: "ip-api.com".into(),
            ok: true,
            ip: Some("198.51.100.19".into()),
            country_code: Some("JP".into()),
            country_name: Some("Japan".into()),
            city: Some("Tokyo".into()),
            asn: Some(64512),
            org: Some("Example Residential ISP".into()),
            isp: Some("Example Residential ISP".into()),
            rdns: Some("res-198-51-100-19.example-isp.net".into()),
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
        }];
        let jp = synthesize_ip_report(
            &cfg,
            Some("198.51.100.19".into()),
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
            res_sources,
        );
        assert_eq!(jp.purity_score, 100);
        assert_eq!(jp.risk_tier, RiskTier::Low);
        assert!(!jp.is_restricted_region);
        assert!(!jp.is_datacenter);

        // Datacenter + VPN in SG
        let dc_sources = vec![IpSourceReading {
            source: "ip-api.com".into(),
            ok: true,
            ip: Some("203.0.113.250".into()),
            country_code: Some("SG".into()),
            country_name: Some("Singapore".into()),
            city: Some("Singapore".into()),
            asn: Some(64513),
            org: Some("Example Cloud Hosting Ltd.".into()),
            isp: Some("Example Cloud Hosting Ltd.".into()),
            rdns: None,
            timezone: Some("Asia/Singapore".into()),
            utc_offset_secs: Some(28800),
            is_datacenter: Some(true),
            is_vpn: Some(true),
            is_proxy: Some(false),
            is_tor: Some(false),
            is_mobile: Some(false),
            is_abuser: Some(false),
            risk_score: Some(10),
            error: None,
        }];
        let sg = synthesize_ip_report(
            &cfg,
            Some("203.0.113.250".into()),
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
            dc_sources,
        );
        assert!(sg.is_datacenter);
        assert!(sg.is_vpn);
        assert_eq!(sg.purity_score, 35);
        assert_eq!(sg.risk_tier, RiskTier::High);

        // Restricted HK
        let hk_sources = vec![IpSourceReading {
            source: "ipwho.is".into(),
            ok: true,
            ip: Some("1.2.3.4".into()),
            country_code: Some("HK".into()),
            country_name: Some("Hong Kong".into()),
            city: None,
            asn: Some(1234),
            org: None,
            isp: None,
            rdns: None,
            timezone: Some("Asia/Hong_Kong".into()),
            utc_offset_secs: Some(28800),
            is_datacenter: Some(false),
            is_vpn: None,
            is_proxy: None,
            is_tor: None,
            is_mobile: None,
            is_abuser: None,
            risk_score: None,
            error: None,
        }];
        let hk = synthesize_ip_report(
            &cfg,
            Some("1.2.3.4".into()),
            Some("HK".into()),
            Some("HKG".into()),
            vec![],
            false,
            None,
            None,
            None,
            None,
            None,
            false,
            None,
            hk_sources,
        );
        assert!(hk.is_restricted_region);
    }

    #[test]
    fn translates_api_error_messages_to_chinese() {
        assert!(translate_api_error_msg("private range").contains("内网"));
        assert!(translate_api_error_msg("Rate limit exceeded").contains("频率限制"));
        assert!(translate_api_error_msg("Invalid API key").contains("密钥无效"));
        assert_eq!(translate_api_error_msg("已超时"), "已超时");
    }
}
