use crate::config::AppConfig;
use crate::types::{ActiveConnectionInfo, MihomoGroupInfo, MihomoNodeInfo};
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use serde::Deserialize;
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::Path;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Path-segment percent encoding set (keeps safe unreserved chars, encodes spaces/CJK/emoji/slashes).
const PATH_SEG_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

#[derive(Debug, Clone)]
pub enum MihomoEndpoint {
    NamedPipe(String),
    Http(String),
}

impl std::fmt::Display for MihomoEndpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NamedPipe(p) => write!(f, "命名管道 {}", p),
            Self::Http(addr) => write!(f, "http://{}", addr),
        }
    }
}

/// 将 Mihomo 控制器端点字符串规范化为面向用户的中文展示文本（兼容旧 `pipe:` 前缀）。
pub fn format_endpoint_display_zh(endpoint: &str) -> String {
    let trimmed = endpoint.trim();
    if let Some(rest) = trimmed.strip_prefix("pipe:") {
        format!("命名管道 {}", rest)
    } else {
        trimmed.to_string()
    }
}

/// 将 Mihomo 内置特殊出站目标（DIRECT / REJECT / REJECT-DROP / PASS / GLOBAL）转换为中文展示名称，
/// 保持自定义策略组与节点名称原样不变（不修改原始 JSON 数据）。
pub fn format_proxy_target_zh(name: &str) -> &str {
    match name.trim().to_ascii_uppercase().as_str() {
        "DIRECT" => "直连",
        "REJECT" => "拒绝",
        "REJECT-DROP" => "静默丢弃",
        "PASS" => "放行",
        "GLOBAL" => "全局",
        _ => name,
    }
}

#[derive(Debug, Clone, Default)]
pub struct ClashVergeDiscoveredConfig {
    pub mixed_port: Option<u16>,
    pub secret: Option<String>,
    pub external_controller: Option<String>,
    pub external_controller_pipe: Option<String>,
    pub dns_enhanced_mode: Option<String>,
    pub enable_tun_mode: Option<bool>,
    pub enable_system_proxy: Option<bool>,
    pub ipv6: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MihomoVersion {
    pub version: String,
    #[serde(default)]
    pub meta: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MihomoTunConfig {
    #[serde(default)]
    pub enable: bool,
    #[serde(default)]
    pub device: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MihomoRuntimeConfig {
    #[serde(rename = "mixed-port", default)]
    pub mixed_port: u16,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub ipv6: bool,
    #[serde(default)]
    pub tun: MihomoTunConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ProxyDelayHistory {
    #[serde(default)]
    pub delay: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawProxyEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub proxy_type: String,
    #[serde(default)]
    pub now: Option<String>,
    #[serde(default)]
    pub all: Option<Vec<String>>,
    #[serde(default)]
    pub alive: Option<bool>,
    #[serde(default)]
    pub history: Vec<ProxyDelayHistory>,
}

#[derive(Debug, Deserialize)]
struct ProxiesResponse {
    proxies: HashMap<String, RawProxyEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RawMihomoRule {
    #[serde(default)]
    pub index: Option<usize>,
    #[serde(rename = "type")]
    pub rule_type: String,
    #[serde(default)]
    pub payload: String,
    pub proxy: String,
}

#[derive(Debug, Deserialize)]
struct RulesResponse {
    rules: Vec<RawMihomoRule>,
}

#[derive(Debug, Deserialize)]
struct RawConnMeta {
    #[serde(default)]
    host: String,
    #[serde(default, rename = "destinationIP")]
    destination_ip: String,
    #[serde(default)]
    process: String,
    #[serde(default, rename = "processPath")]
    process_path: String,
}

#[derive(Debug, Deserialize)]
struct RawConnection {
    id: String,
    metadata: RawConnMeta,
    #[serde(default)]
    rule: String,
    #[serde(default, rename = "rulePayload")]
    rule_payload: String,
    #[serde(default)]
    chains: Vec<String>,
    #[serde(default)]
    start: String,
}

#[derive(Debug, Deserialize)]
struct ConnectionsResponse {
    #[serde(default)]
    connections: Option<Vec<RawConnection>>,
}

#[derive(Debug, Clone)]
pub struct MihomoClient {
    pub endpoint: MihomoEndpoint,
    pub secret: Option<String>,
    pub discovered: ClashVergeDiscoveredConfig,
}

impl MihomoClient {
    /// Discover local Clash Verge Rev / Mihomo configuration and connect to the live controller.
    pub async fn connect(cfg: &AppConfig) -> Result<Self> {
        let cv_dir = cfg.resolved_clash_verge_dir();
        let discovered = discover_clash_verge_config(&cv_dir);

        let secret = if !cfg.mihomo_secret_override.trim().is_empty() {
            Some(cfg.mihomo_secret_override.trim().to_string())
        } else {
            discovered.secret.clone()
        };

        let mut candidates: Vec<MihomoEndpoint> = Vec::new();

        // 1. Explicit user override: strictly honor it without silently falling back to unrelated host instances
        let ov = cfg.mihomo_endpoint_override.trim();
        if !ov.is_empty() {
            if ov.starts_with(r"\\.\pipe\") {
                candidates.push(MihomoEndpoint::NamedPipe(ov.to_string()));
            } else {
                candidates.push(MihomoEndpoint::Http(
                    ov.trim_start_matches("http://")
                        .trim_start_matches("https://")
                        .trim_end_matches('/')
                        .to_string(),
                ));
            }
        } else {
            // 2. Live Windows named pipes discovered dynamically (handles production vs sidecar-release!)
            for pipe in list_live_mihomo_pipes() {
                candidates.push(MihomoEndpoint::NamedPipe(pipe));
            }

            // 3. Pipe declared in clash-verge.yaml / config.yaml
            if let Some(p) = &discovered.external_controller_pipe {
                if !p.is_empty()
                    && !candidates.iter().any(
                        |c| matches!(c, MihomoEndpoint::NamedPipe(x) if x.eq_ignore_ascii_case(p)),
                    )
                {
                    candidates.push(MihomoEndpoint::NamedPipe(p.clone()));
                }
            }

            // 4. Configured HTTP external-controller
            if let Some(ec) = &discovered.external_controller {
                let cleaned = ec
                    .trim()
                    .trim_start_matches("http://")
                    .trim_start_matches("https://")
                    .trim_end_matches('/');
                if !cleaned.is_empty() {
                    candidates.push(MihomoEndpoint::Http(cleaned.to_string()));
                }
            }

            // 5. Common Clash/Mihomo HTTP fallback ports
            for fallback in ["127.0.0.1:9097", "127.0.0.1:9090"] {
                if !candidates
                    .iter()
                    .any(|c| matches!(c, MihomoEndpoint::Http(x) if x == fallback))
                {
                    candidates.push(MihomoEndpoint::Http(fallback.to_string()));
                }
            }
        }

        let mut errors = Vec::new();
        for endpoint in candidates {
            let client = Self {
                endpoint: endpoint.clone(),
                secret: secret.clone(),
                discovered: discovered.clone(),
            };
            match client.get_version().await {
                Ok(_) => return Ok(client),
                Err(err) => {
                    let err_str = err.to_string();
                    let is_auth_err =
                        err_str.contains("Mihomo HTTP 401") || err_str.contains("Mihomo HTTP 403");
                    errors.push(format!("{} -> {}", endpoint, err_str));
                    // Only retry without secret when the endpoint is reachable and rejected auth
                    if is_auth_err && secret.is_some() {
                        let unauth_client = Self {
                            endpoint: endpoint.clone(),
                            secret: None,
                            discovered: discovered.clone(),
                        };
                        match unauth_client.get_version().await {
                            Ok(_) => return Ok(unauth_client),
                            Err(e2) => errors.push(format!("{}（无密钥重试）-> {}", endpoint, e2)),
                        }
                    }
                }
            }
        }

        Err(anyhow!(
            "无法连接本机 Mihomo / Clash 控制器，已尝试：{}",
            errors.into_iter().take(4).collect::<Vec<_>>().join(" | ")
        ))
    }

    pub async fn get_version(&self) -> Result<MihomoVersion> {
        let body = self.request(Method::GET, "/version", None).await?;
        serde_json::from_slice(&body).context("解析 Mihomo /version 响应失败")
    }

    pub async fn get_configs(&self) -> Result<MihomoRuntimeConfig> {
        let body = self.request(Method::GET, "/configs", None).await?;
        serde_json::from_slice(&body).context("解析 Mihomo /configs 响应失败")
    }

    pub async fn get_proxies(&self) -> Result<HashMap<String, RawProxyEntry>> {
        let body = self.request(Method::GET, "/proxies", None).await?;
        let parsed: ProxiesResponse =
            serde_json::from_slice(&body).context("解析 Mihomo /proxies 响应失败")?;
        Ok(parsed.proxies)
    }

    pub async fn get_rules(&self) -> Result<Vec<RawMihomoRule>> {
        let body = self.request(Method::GET, "/rules", None).await?;
        let parsed: RulesResponse =
            serde_json::from_slice(&body).context("解析 Mihomo /rules 响应失败")?;
        Ok(parsed.rules)
    }

    pub async fn get_connections(&self) -> Result<Vec<ActiveConnectionInfo>> {
        let body = self.request(Method::GET, "/connections", None).await?;
        let parsed: ConnectionsResponse =
            serde_json::from_slice(&body).context("解析 Mihomo /connections 响应失败")?;
        let conns = parsed.connections.unwrap_or_default();
        Ok(conns
            .into_iter()
            .map(|c| {
                let host = if !c.metadata.host.is_empty() {
                    c.metadata.host
                } else {
                    c.metadata.destination_ip
                };
                let process = if !c.metadata.process.is_empty() {
                    c.metadata.process
                } else {
                    c.metadata.process_path
                };
                ActiveConnectionInfo {
                    id: c.id,
                    host,
                    rule: c.rule,
                    rule_payload: c.rule_payload,
                    chains: c.chains,
                    process,
                    start: c.start,
                }
            })
            .collect())
    }

    pub async fn switch_proxy(&self, group: &str, node: &str) -> Result<()> {
        let encoded = utf8_percent_encode(group, PATH_SEG_ENCODE).to_string();
        let path = format!("/proxies/{}", encoded);
        let payload = serde_json::json!({ "name": node }).to_string();
        self.request(Method::PUT, &path, Some(payload)).await?;
        Ok(())
    }

    pub async fn close_connection(&self, id: &str) -> Result<()> {
        let encoded = utf8_percent_encode(id, PATH_SEG_ENCODE).to_string();
        let path = format!("/connections/{}", encoded);
        self.request(Method::DELETE, &path, None).await?;
        Ok(())
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        json_body: Option<String>,
    ) -> Result<Vec<u8>> {
        let fut = async {
            match &self.endpoint {
                MihomoEndpoint::NamedPipe(pipe_path) => {
                    let stream = open_named_pipe(pipe_path).await?;
                    send_http1(stream, method, path, self.secret.as_deref(), json_body).await
                }
                MihomoEndpoint::Http(addr) => {
                    let stream = TcpStream::connect(addr)
                        .await
                        .with_context(|| format!("TCP 连接 {} 失败", addr))?;
                    send_http1(stream, method, path, self.secret.as_deref(), json_body).await
                }
            }
        };

        tokio::time::timeout(Duration::from_secs(6), fut)
            .await
            .map_err(|_| anyhow!("Mihomo API 请求超时：{} {}", path, self.endpoint))?
    }
}

async fn send_http1<S>(
    stream: S,
    method: Method,
    path: &str,
    secret: Option<&str>,
    json_body: Option<String>,
) -> Result<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake(io)
        .await
        .context("与 Mihomo 建立 HTTP/1.1 握手失败")?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header("Host", "localhost")
        .header("Connection", "close");

    if let Some(sec) = secret {
        if !sec.is_empty() {
            builder = builder.header("Authorization", format!("Bearer {}", sec));
        }
    }

    let body = if let Some(json) = json_body {
        builder = builder.header("Content-Type", "application/json");
        Full::new(Bytes::from(json))
    } else {
        Full::new(Bytes::new())
    };

    let req = builder.body(body).context("构造 Mihomo HTTP 请求失败")?;
    let resp = sender
        .send_request(req)
        .await
        .context("发送 Mihomo HTTP 请求失败")?;
    let status = resp.status();
    let collected = resp
        .into_body()
        .collect()
        .await
        .context("读取 Mihomo HTTP 响应体失败")?;
    let bytes = collected.to_bytes().to_vec();

    if !status.is_success() && status != StatusCode::NO_CONTENT {
        let snippet = String::from_utf8_lossy(&bytes);
        return Err(anyhow!(
            "Mihomo HTTP {}（路径 {}）：{}",
            status.as_u16(),
            path,
            snippet.chars().take(200).collect::<String>()
        ));
    }
    Ok(bytes)
}

#[cfg(windows)]
async fn open_named_pipe(
    pipe_path: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    const ERROR_PIPE_BUSY: i32 = 231;

    let mut last_err_code: Option<i32> = None;
    for attempt in 0..6 {
        match ClientOptions::new().open(pipe_path) {
            Ok(client) => return Ok(client),
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                last_err_code = e.raw_os_error();
                tokio::time::sleep(Duration::from_millis(40 * (attempt + 1))).await;
            }
            Err(e) => {
                let reason = match e.raw_os_error() {
                    Some(2) => "管道不存在（Clash Verge / Mihomo 可能未启动）".to_string(),
                    Some(5) => "访问被拒绝（权限不足）".to_string(),
                    Some(code) => format!("系统错误码 {}", code),
                    None => "打开管道异常".to_string(),
                };
                return Err(anyhow!("打开命名管道 {} 失败：{}", pipe_path, reason));
            }
        }
    }
    Err(anyhow!(
        "命名管道 {} 持续繁忙，多次重试后仍无法打开（错误码：{}）",
        pipe_path,
        last_err_code.unwrap_or(ERROR_PIPE_BUSY)
    ))
}

#[cfg(not(windows))]
async fn open_named_pipe(_pipe_path: &str) -> Result<TcpStream> {
    Err(anyhow!("Windows 命名管道仅在 Windows 平台受支持"))
}

/// Enumerate live Windows named pipes matching Mihomo/Clash Verge patterns.
#[cfg(windows)]
pub fn list_live_mihomo_pipes() -> Vec<String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    use windows_sys::Win32::Storage::FileSystem::{
        FindClose, FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW,
    };

    let pattern: Vec<u16> = std::ffi::OsStr::new(r"\\.\pipe\*")
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut result = Vec::new();
    unsafe {
        let mut data: WIN32_FIND_DATAW = std::mem::zeroed();
        let handle = FindFirstFileW(pattern.as_ptr(), &mut data);
        if handle == INVALID_HANDLE_VALUE {
            return result;
        }
        loop {
            let len = data
                .cFileName
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(data.cFileName.len());
            let name = OsString::from_wide(&data.cFileName[..len])
                .to_string_lossy()
                .to_string();
            let lower = name.to_lowercase();
            if lower.contains("verge-mihomo") || lower.contains("mihomo") {
                result.push(format!(r"\\.\pipe\{}", name));
            }
            if FindNextFileW(handle, &mut data) == 0 {
                break;
            }
        }
        FindClose(handle);
    }

    // Prioritize production / active verge-mihomo pipes first
    result.sort_by_key(|p| {
        let l = p.to_lowercase();
        if l.contains("verge-mihomo-production") {
            0
        } else if l.contains("verge-mihomo") {
            1
        } else {
            2
        }
    });
    result
}

#[cfg(not(windows))]
pub fn list_live_mihomo_pipes() -> Vec<String> {
    Vec::new()
}

/// Read Clash Verge Rev config directory safely without failing on large profiles.
pub fn discover_clash_verge_config(cv_dir: &Path) -> ClashVergeDiscoveredConfig {
    let mut out = ClashVergeDiscoveredConfig::default();

    // Parse verge.yaml for user toggles
    let verge_path = cv_dir.join("verge.yaml");
    if let Ok(raw) = std::fs::read_to_string(&verge_path) {
        for line in raw.lines() {
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(val) = trimmed.strip_prefix("enable_tun_mode:") {
                out.enable_tun_mode = parse_yaml_bool(val);
            } else if let Some(val) = trimmed.strip_prefix("enable_system_proxy:") {
                out.enable_system_proxy = parse_yaml_bool(val);
            }
        }
    }

    // Parse config.yaml first as baseline, then override with clash-verge.yaml (active generated config)
    for filename in ["config.yaml", "clash-verge.yaml"] {
        let path = cv_dir.join(filename);
        let Ok(raw) = std::fs::read_to_string(&path) else {
            continue;
        };
        let mut in_dns = false;
        let mut skip_heavy_section = false;
        for line in raw.lines() {
            if !line.starts_with(' ') && !line.starts_with('\t') {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                in_dns = trimmed.starts_with("dns:");
                skip_heavy_section = trimmed.starts_with("proxies:")
                    || trimmed.starts_with("proxy-groups:")
                    || trimmed.starts_with("rules:")
                    || trimmed.starts_with("rule-providers:")
                    || trimmed.starts_with("proxy-providers:");
                if skip_heavy_section {
                    continue;
                }
            } else if skip_heavy_section {
                continue;
            }

            if in_dns {
                let t = line.trim();
                if let Some(val) = t.strip_prefix("enhanced-mode:") {
                    let v = unquote_yaml(val);
                    if !v.is_empty() {
                        out.dns_enhanced_mode = Some(v);
                    }
                }
                continue;
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                continue;
            }
            let trimmed = line.trim();
            if let Some(val) = trimmed.strip_prefix("mixed-port:") {
                if let Ok(p) = unquote_yaml(val).parse::<u16>() {
                    if p > 0 {
                        out.mixed_port = Some(p);
                    }
                }
            } else if let Some(val) = trimmed.strip_prefix("secret:") {
                let v = unquote_yaml(val);
                if v.is_empty() {
                    out.secret = None;
                } else {
                    out.secret = Some(v);
                }
            } else if let Some(val) = trimmed.strip_prefix("external-controller:") {
                let v = unquote_yaml(val);
                if v.is_empty() {
                    out.external_controller = None;
                } else {
                    out.external_controller = Some(v);
                }
            } else if let Some(val) = trimmed.strip_prefix("external-controller-pipe:") {
                let v = unquote_yaml(val);
                if v.is_empty() {
                    out.external_controller_pipe = None;
                } else {
                    out.external_controller_pipe = Some(v);
                }
            } else if let Some(val) = trimmed.strip_prefix("ipv6:") {
                out.ipv6 = parse_yaml_bool(val);
            }
        }
    }

    out
}

fn strip_yaml_inline_comment(s: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return s[..i].trim_end();
            }
            _ => {}
        }
    }
    s
}

fn unquote_yaml(s: &str) -> String {
    let trimmed = strip_yaml_inline_comment(s).trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('\'') && trimmed.ends_with('\''))
            || (trimmed.starts_with('"') && trimmed.ends_with('"')))
    {
        return trimmed[1..trimmed.len() - 1].to_string();
    }
    trimmed.to_string()
}

fn parse_yaml_bool(s: &str) -> Option<bool> {
    match unquote_yaml(s).to_lowercase().as_str() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

pub fn is_group_type(proxy_type: &str) -> bool {
    matches!(
        proxy_type,
        "Selector" | "URLTest" | "Fallback" | "LoadBalance" | "Relay"
    )
}

#[derive(Debug, Clone)]
pub struct ResolvedChain {
    pub chain: Vec<String>,
    pub leaf_node: String,
    /// Deepest `Selector` group in the chain (most direct user-controllable group)
    pub deepest_selector: Option<(String, String)>,
}

/// Follow Mihomo proxy groups from `start` down to the leaf outbound node safely (cycle-protected).
pub fn resolve_proxy_chain(proxies: &HashMap<String, RawProxyEntry>, start: &str) -> ResolvedChain {
    let mut chain = vec![start.to_string()];
    let mut visited = HashSet::new();
    visited.insert(start.to_string());

    let mut current = start.to_string();
    let mut deepest_selector: Option<(String, String)> = None;

    for _ in 0..16 {
        let Some(entry) = proxies.get(&current) else {
            break;
        };
        let Some(next) = &entry.now else {
            break;
        };
        if entry.proxy_type == "Selector" {
            deepest_selector = Some((current.clone(), next.clone()));
        }
        if next.is_empty() || visited.contains(next) {
            break;
        }
        visited.insert(next.clone());
        chain.push(next.clone());
        current = next.clone();
    }

    ResolvedChain {
        leaf_node: current,
        chain,
        deepest_selector,
    }
}

/// Find a sequence of `(selector_group, choice)` switches needed so `root_group` routes through `target_group`.
/// Returns empty vec if `root_group == target_group` or `target_group` is already on the active chain.
pub fn find_selector_switches_to_reach(
    proxies: &HashMap<String, RawProxyEntry>,
    root_group: &str,
    target_group: &str,
) -> Option<Vec<(String, String)>> {
    if root_group == target_group {
        return Some(Vec::new());
    }
    let current_chain = resolve_proxy_chain(proxies, root_group);
    if current_chain.chain.iter().any(|n| n == target_group) {
        return Some(Vec::new());
    }

    // BFS over selectable transitions (and active edges of non-selector groups)
    let mut queue: VecDeque<(String, Vec<(String, String)>)> = VecDeque::new();
    let mut visited = HashSet::new();
    queue.push_back((root_group.to_string(), Vec::new()));
    visited.insert(root_group.to_string());

    while let Some((curr, path)) = queue.pop_front() {
        let Some(entry) = proxies.get(&curr) else {
            continue;
        };
        if entry.proxy_type == "Selector" {
            if let Some(all) = &entry.all {
                for candidate in all {
                    if candidate == target_group {
                        let mut p = path.clone();
                        p.push((curr.clone(), candidate.clone()));
                        return Some(p);
                    }
                    if !visited.contains(candidate) && proxies.contains_key(candidate) {
                        visited.insert(candidate.clone());
                        let mut p = path.clone();
                        p.push((curr.clone(), candidate.clone()));
                        queue.push_back((candidate.clone(), p));
                    }
                }
            }
        } else if let Some(now) = &entry.now {
            if now == target_group {
                return Some(path);
            }
            if !visited.contains(now) {
                visited.insert(now.clone());
                queue.push_back((now.clone(), path));
            }
        }
    }

    None
}

/// Build UI-ready proxy groups list from Mihomo `/proxies`, flagging inferred regions & restrictions.
pub fn build_group_infos(
    proxies: &HashMap<String, RawProxyEntry>,
    cfg: &AppConfig,
    preferred_groups: &[String],
) -> Vec<MihomoGroupInfo> {
    let mut groups = Vec::new();
    for entry in proxies.values() {
        if !is_group_type(&entry.proxy_type) {
            continue;
        }
        let all_names = entry.all.clone().unwrap_or_default();
        let nodes = all_names
            .iter()
            .map(|name| {
                let sub = proxies.get(name);
                let node_type = sub
                    .map(|s| s.proxy_type.clone())
                    .unwrap_or_else(|| "Unknown".into());
                let is_group = is_group_type(&node_type);
                let now = sub.and_then(|s| s.now.clone());
                let effective_name = if is_group {
                    resolve_proxy_chain(proxies, name).leaf_node
                } else {
                    name.clone()
                };
                let delay_ms = sub
                    .and_then(|s| s.history.last())
                    .map(|h| h.delay)
                    .filter(|&d| d > 0)
                    .or_else(|| {
                        if is_group {
                            proxies
                                .get(&effective_name)
                                .and_then(|leaf| leaf.history.last())
                                .map(|h| h.delay)
                                .filter(|&d| d > 0)
                        } else {
                            None
                        }
                    });
                let alive = sub.and_then(|s| s.alive).unwrap_or(true);
                let inferred_region = infer_region_from_node_name(name)
                    .or_else(|| infer_region_from_node_name(&effective_name));
                let is_restricted_region = inferred_region
                    .as_deref()
                    .map(|r| cfg.is_country_restricted(r))
                    .unwrap_or(false);

                MihomoNodeInfo {
                    name: name.clone(),
                    node_type,
                    is_group,
                    now,
                    delay_ms,
                    alive,
                    inferred_region,
                    is_restricted_region,
                }
            })
            .collect();

        groups.push(MihomoGroupInfo {
            name: entry.name.clone(),
            group_type: entry.proxy_type.clone(),
            selectable: entry.proxy_type == "Selector",
            now: entry.now.clone(),
            nodes,
        });
    }

    groups.sort_by(|a, b| {
        let rank = |g: &MihomoGroupInfo| -> (u8, usize, String) {
            if let Some(pos) = preferred_groups.iter().position(|p| p == &g.name) {
                return (0, pos, g.name.clone());
            }
            let lower = g.name.to_lowercase();
            if g.selectable
                && (lower.contains("ai") || lower.contains("claude") || g.name.contains("家宽"))
            {
                return (1, 0, g.name.clone());
            }
            if g.selectable && g.name != "GLOBAL" {
                return (2, 0, g.name.clone());
            }
            if g.name == "GLOBAL" {
                return (4, 0, g.name.clone());
            }
            (3, 0, g.name.clone())
        };
        rank(a).cmp(&rank(b))
    });

    groups
}

/// Infer ISO 3166-1 alpha-2 country code from Clash node names (supports flag emojis + CJK + English).
pub fn infer_region_from_node_name(name: &str) -> Option<String> {
    // 1. Regional Indicator Flag Emoji pairs (U+1F1E6..=U+1F1FF -> 'A'..='Z')
    let chars: Vec<char> = name.chars().collect();
    for pair in chars.windows(2) {
        let a = pair[0] as u32;
        let b = pair[1] as u32;
        if (0x1F1E6..=0x1F1FF).contains(&a) && (0x1F1E6..=0x1F1FF).contains(&b) {
            let c1 = (b'A' + (a - 0x1F1E6) as u8) as char;
            let c2 = (b'A' + (b - 0x1F1E6) as u8) as char;
            return Some(format!("{}{}", c1, c2));
        }
    }

    // 2. Chinese / English region names & airport abbreviations
    let upper = name.to_uppercase();
    let keyword_map: &[(&[&str], &str)] = &[
        (&["香港", "HONG KONG", "HONGKONG"], "HK"),
        (&["澳门", "MACAU", "MACAO"], "MO"),
        (
            &["中国", "回国", "大陆", "北京", "上海", "广州", "深圳"],
            "CN",
        ),
        (&["俄罗斯", "莫斯科", "RUSSIA", "MOSCOW"], "RU"),
        (
            &["日本", "东京", "大阪", "名古屋", "JAPAN", "TOKYO", "OSAKA"],
            "JP",
        ),
        (
            &[
                "美国",
                "圣何塞",
                "洛杉矶",
                "纽约",
                "西雅图",
                "硅谷",
                "芝加哥",
                "达拉斯",
                "凤凰城",
                "UNITED STATES",
                "AMERICA",
                "SAN JOSE",
                "LOS ANGELES",
            ],
            "US",
        ),
        (&["新加坡", "狮城", "SINGAPORE"], "SG"),
        (&["台湾", "台北", "高雄", "TAIWAN", "TAIPEI"], "TW"),
        (
            &["英国", "伦敦", "UNITED KINGDOM", "LONDON", "BRITAIN"],
            "GB",
        ),
        (&["德国", "法兰克福", "GERMANY", "FRANKFURT"], "DE"),
        (&["法国", "巴黎", "FRANCE", "PARIS"], "FR"),
        (&["加拿大", "温哥华", "多伦多", "CANADA"], "CA"),
        (
            &["澳大利亚", "澳洲", "悉尼", "墨尔本", "AUSTRALIA", "SYDNEY"],
            "AU",
        ),
        (&["韩国", "首尔", "KOREA", "SEOUL"], "KR"),
        (&["荷兰", "阿姆斯特丹", "NETHERLANDS"], "NL"),
        (&["瑞士", "苏黎世", "SWITZERLAND"], "CH"),
        (&["瑞典", "斯德哥尔摩", "SWEDEN"], "SE"),
        (&["奥地利", "维也纳", "AUSTRIA"], "AT"),
        (&["意大利", "米兰", "ITALY"], "IT"),
        (&["巴西", "圣保罗", "BRAZIL"], "BR"),
        (&["土耳其", "伊斯坦布尔", "TURKEY"], "TR"),
        (&["印度", "孟买", "INDIA"], "IN"),
        (&["比利时", "BELGIUM"], "BE"),
        (&["捷克", "CZECH"], "CZ"),
        (&["罗马尼亚", "ROMANIA"], "RO"),
        (&["哥伦比亚", "COLOMBIA"], "CO"),
    ];

    for (keywords, code) in keyword_map {
        for kw in *keywords {
            if upper.contains(kw) {
                return Some((*code).to_string());
            }
        }
    }

    // 3. Standalone ISO code tokens bounded by non-letters
    let tokens: Vec<&str> = upper
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|t| !t.is_empty())
        .collect();
    for code in [
        "HK", "MO", "CN", "RU", "JP", "US", "SG", "TW", "UK", "GB", "DE", "FR", "CA", "AU", "KR",
        "NL",
    ] {
        if tokens.contains(&code) {
            return Some(if code == "UK" { "GB" } else { code }.to_string());
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infers_region_from_emoji_and_cjk_names() {
        assert_eq!(
            infer_region_from_node_name("🇯🇵 东京 · 14 · IPv6").as_deref(),
            Some("JP")
        );
        assert_eq!(
            infer_region_from_node_name("🇭🇰 香港 · 03 · 三网精品").as_deref(),
            Some("HK")
        );
        assert_eq!(
            infer_region_from_node_name("🇸🇬 新加坡 · 01 · Hy2 · 抗封").as_deref(),
            Some("SG")
        );
        assert_eq!(
            infer_region_from_node_name("🇺🇸 圣何塞 · 03 · TCP").as_deref(),
            Some("US")
        );
        assert_eq!(
            infer_region_from_node_name("东京家宽 01").as_deref(),
            Some("JP")
        );
        assert_eq!(
            infer_region_from_node_name("HK-BGP-01").as_deref(),
            Some("HK")
        );
        assert_eq!(infer_region_from_node_name("DIRECT"), None);
    }

    #[test]
    fn resolves_multihop_chain_and_finds_selector_path() {
        let mut proxies = HashMap::new();
        proxies.insert(
            "🤖 AI".into(),
            RawProxyEntry {
                name: "🤖 AI".into(),
                proxy_type: "Selector".into(),
                now: Some("ProxyPool".into()),
                all: Some(vec!["ProxyPool".into(), "AI 家宽".into()]),
                alive: Some(true),
                history: vec![],
            },
        );
        proxies.insert(
            "AI 家宽".into(),
            RawProxyEntry {
                name: "AI 家宽".into(),
                proxy_type: "Selector".into(),
                now: Some("🏠 家宽".into()),
                all: Some(vec!["🏠 家宽".into(), "🇯🇵 东京家宽 · 01".into()]),
                alive: Some(true),
                history: vec![],
            },
        );
        proxies.insert(
            "🏠 家宽".into(),
            RawProxyEntry {
                name: "🏠 家宽".into(),
                proxy_type: "Selector".into(),
                now: Some("🇯🇵 东京家宽 · 01".into()),
                all: Some(vec!["🇯🇵 东京家宽 · 01".into(), "🇺🇸 美国家宽 · 01".into()]),
                alive: Some(true),
                history: vec![],
            },
        );
        proxies.insert(
            "ProxyPool".into(),
            RawProxyEntry {
                name: "ProxyPool".into(),
                proxy_type: "Selector".into(),
                now: Some("🇭🇰 香港 · 03".into()),
                all: Some(vec!["🇭🇰 香港 · 03".into()]),
                alive: Some(true),
                history: vec![],
            },
        );

        let chain = resolve_proxy_chain(&proxies, "🤖 AI");
        assert_eq!(chain.leaf_node, "🇭🇰 香港 · 03");
        assert_eq!(
            chain.deepest_selector,
            Some(("ProxyPool".into(), "🇭🇰 香港 · 03".into()))
        );

        let switches = find_selector_switches_to_reach(&proxies, "🤖 AI", "🏠 家宽").unwrap();
        assert_eq!(
            switches,
            vec![
                ("🤖 AI".into(), "AI 家宽".into()),
                ("AI 家宽".into(), "🏠 家宽".into())
            ]
        );
    }

    #[test]
    fn formats_mihomo_endpoint_in_chinese_without_pipe_prefix() {
        let pipe_ep = MihomoEndpoint::NamedPipe(r"\\.\pipe\verge-mihomo-production".into());
        assert_eq!(
            pipe_ep.to_string(),
            r"命名管道 \\.\pipe\verge-mihomo-production"
        );
        assert!(!pipe_ep.to_string().contains("pipe:"));

        let http_ep = MihomoEndpoint::Http("127.0.0.1:9097".into());
        assert_eq!(http_ep.to_string(), "http://127.0.0.1:9097");

        assert_eq!(
            format_endpoint_display_zh(r"pipe:\\.\pipe\verge-mihomo"),
            r"命名管道 \\.\pipe\verge-mihomo"
        );
        assert_eq!(
            format_endpoint_display_zh("http://127.0.0.1:9097"),
            "http://127.0.0.1:9097"
        );
    }

    #[test]
    fn formats_builtin_proxy_targets_in_chinese() {
        assert_eq!(format_proxy_target_zh("DIRECT"), "直连");
        assert_eq!(format_proxy_target_zh("direct"), "直连");
        assert_eq!(format_proxy_target_zh("REJECT"), "拒绝");
        assert_eq!(format_proxy_target_zh("REJECT-DROP"), "静默丢弃");
        assert_eq!(format_proxy_target_zh("PASS"), "放行");
        assert_eq!(format_proxy_target_zh("GLOBAL"), "全局");
        assert_eq!(
            format_proxy_target_zh("🇯🇵 东京家宽 · 01"),
            "🇯🇵 东京家宽 · 01"
        );
    }
}
