use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ActionMode {
    #[default]
    Desktop,
    Code,
    CheckOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PolicyProfile {
    #[default]
    Strict,
    Paranoid,
}

impl std::fmt::Display for PolicyProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Strict => write!(f, "strict"),
            Self::Paranoid => write!(f, "paranoid"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Pass,
    Info,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Green,
    Yellow,
    Red,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckCategory {
    ExitIp,
    Routing,
    ResidualGuard,
    NetworkHygiene,
    ClaudeAudit,
    ClockTimezone,
    DriftHistory,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckItem {
    pub id: String,
    pub category: CheckCategory,
    pub title: String,
    pub severity: Severity,
    pub summary: String,
    pub detail: Option<String>,
    pub remediation: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpSourceReading {
    pub source: String,
    pub ok: bool,
    pub ip: Option<String>,
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub city: Option<String>,
    pub asn: Option<u32>,
    pub org: Option<String>,
    pub isp: Option<String>,
    pub rdns: Option<String>,
    pub timezone: Option<String>,
    pub utc_offset_secs: Option<i32>,
    pub is_datacenter: Option<bool>,
    pub is_vpn: Option<bool>,
    pub is_proxy: Option<bool>,
    pub is_tor: Option<bool>,
    pub is_mobile: Option<bool>,
    pub is_abuser: Option<bool>,
    pub risk_score: Option<u32>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RiskTier {
    Low,
    Medium,
    High,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainTraceResult {
    pub domain: String,
    pub ok: bool,
    pub ip: Option<String>,
    pub loc: Option<String>,
    pub colo: Option<String>,
    pub cf_timestamp: Option<f64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpCheckReport {
    pub anthropic_exit_ip: Option<String>,
    pub anthropic_country: Option<String>,
    pub anthropic_country_name: Option<String>,
    pub anthropic_city: Option<String>,
    pub anthropic_asn: Option<u32>,
    pub anthropic_org: Option<String>,
    pub anthropic_isp: Option<String>,
    pub anthropic_rdns: Option<String>,
    pub anthropic_timezone: Option<String>,
    pub anthropic_utc_offset_secs: Option<i32>,
    pub anthropic_colo: Option<String>,
    pub domain_traces: Vec<DomainTraceResult>,
    pub domain_trace_ip_mismatch: bool,
    pub default_exit_ip: Option<String>,
    pub default_country: Option<String>,
    pub default_colo: Option<String>,
    pub ipv6_proxy_ip: Option<String>,
    pub ipv6_direct_ip: Option<String>,
    pub ipv6_leak_detected: bool,
    pub is_restricted_region: bool,
    pub country_consensus_conflict: bool,
    pub is_datacenter: bool,
    pub is_vpn: bool,
    pub is_proxy: bool,
    pub is_tor: bool,
    pub is_abuser: bool,
    pub purity_score: u8,
    pub risk_tier: RiskTier,
    pub purity_reasons: Vec<String>,
    pub sources: Vec<IpSourceReading>,
    pub cf_timestamp_secs: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainRouteResult {
    pub domain: String,
    pub is_core: bool,
    pub matched_rule_index: Option<usize>,
    pub matched_rule_type: String,
    pub matched_rule_payload: String,
    pub target_group: String,
    pub proxy_chain: Vec<String>,
    pub controllable_selector_group: Option<String>,
    pub controllable_selected_node: Option<String>,
    pub leaf_node: String,
    pub inferred_region: Option<String>,
    pub is_direct_or_reject: bool,
    pub is_restricted_node: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingAuditReport {
    pub mihomo_connected: bool,
    pub mihomo_endpoint: Option<String>,
    pub mihomo_version: Option<String>,
    pub mihomo_mode: Option<String>,
    pub mihomo_error: Option<String>,
    pub primary_anthropic_group: Option<String>,
    pub primary_selector_group: Option<String>,
    pub primary_selected_node: Option<String>,
    pub primary_leaf_node: Option<String>,
    pub primary_inferred_region: Option<String>,
    pub domains: Vec<DomainRouteResult>,
    pub core_leaks: Vec<String>,
    pub split_exit_detected: bool,
    pub split_exit_detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub kind: String, // "claude_desktop" or "claude_code"
    pub exe_path: Option<String>,
    pub cmdline: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActiveConnectionInfo {
    pub id: String,
    pub host: String,
    pub rule: String,
    pub rule_payload: String,
    pub chains: Vec<String>,
    pub process: String,
    pub start: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResidualGuardReport {
    pub claude_desktop_processes: Vec<ProcessInfo>,
    pub claude_code_processes: Vec<ProcessInfo>,
    pub active_anthropic_connections: Vec<ActiveConnectionInfo>,
    pub total_mihomo_connections: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterStatus {
    pub name: String,
    pub description: String,
    pub is_up: bool,
    pub is_tun: bool,
    pub is_conflicting_vpn: bool,
    pub ipv4_addrs: Vec<String>,
    pub ipv6_addrs: Vec<String>,
    pub dns_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkHygieneReport {
    pub tun_enabled_in_mihomo: Option<bool>,
    pub tun_adapter_up: bool,
    pub tun_adapter_name: Option<String>,
    pub system_proxy_enabled: bool,
    pub system_proxy_server: Option<String>,
    pub system_proxy_override: Option<String>,
    pub mixed_port: u16,
    pub mixed_port_listening: bool,
    pub dns_enhanced_mode: Option<String>,
    pub claude_dns_resolved_ips: Vec<String>,
    pub fake_ip_active: bool,
    pub dns_leak_suspected: bool,
    pub dns_detail: String,
    pub proxy_env_vars: Vec<(String, String)>,
    pub proxy_env_conflicts: Vec<String>,
    pub adapters: Vec<AdapterStatus>,
    pub active_conflicting_vpns: Vec<String>,
    pub inactive_conflicting_vpns: Vec<String>,
    pub has_global_ipv6_address: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeAuditFinding {
    pub source: String,
    pub key: String,
    pub masked_value: String,
    pub severity: Severity,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaudeAuditReport {
    pub claude_desktop_detected: bool,
    pub claude_desktop_target: Option<String>,
    pub claude_code_detected: bool,
    pub claude_code_path: Option<String>,
    pub findings: Vec<ClaudeAuditFinding>,
    pub has_third_party_base_url: bool,
    #[serde(default)]
    pub has_third_party_base_url_in_file: bool,
    pub has_auth_conflict: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClockTzReport {
    pub local_time_utc: DateTime<Utc>,
    pub ntp_source: Option<String>,
    pub clock_drift_secs: Option<f64>,
    pub windows_timezone: Option<String>,
    pub local_iana_timezone: Option<String>,
    pub local_utc_offset_secs: i32,
    pub local_locale: Option<String>,
    pub exit_ip_timezone: Option<String>,
    pub exit_ip_utc_offset_secs: Option<i32>,
    pub timezone_mismatch: bool,
    pub offset_diff_hours: Option<f64>,
    pub locale_region_mismatch: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeSnapshot {
    pub timestamp: DateTime<Utc>,
    pub exit_ip: String,
    pub country_code: String,
    pub asn: Option<u32>,
    pub org: Option<String>,
    pub selector_group: Option<String>,
    pub selected_node: Option<String>,
    pub leaf_node: Option<String>,
    pub purity_score: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftReport {
    pub has_previous_snapshot: bool,
    pub previous_snapshot: Option<SafeSnapshot>,
    pub ip_changed: bool,
    pub country_changed: bool,
    pub asn_changed: bool,
    pub node_changed: bool,
    #[serde(default)]
    pub accepted_failover_node: Option<String>,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealStep {
    pub timestamp: DateTime<Utc>,
    pub action: String,
    pub target: Option<String>,
    pub success: bool,
    pub duration_ms: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HealLog {
    pub triggered: bool,
    pub succeeded: bool,
    pub attempts: u32,
    pub steps: Vec<HealStep>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub timestamp: DateTime<Utc>,
    pub duration_ms: u64,
    pub profile: PolicyProfile,
    pub action_mode: ActionMode,
    pub verdict: Verdict,
    pub can_auto_launch: bool,
    pub can_force_launch: bool,
    pub blocking_reasons: Vec<String>,
    pub warning_reasons: Vec<String>,
    pub checks: Vec<CheckItem>,
    pub ip_check: IpCheckReport,
    pub routing: RoutingAuditReport,
    pub residual: ResidualGuardReport,
    pub network: NetworkHygieneReport,
    pub claude_audit: ClaudeAuditReport,
    pub clock_tz: ClockTzReport,
    pub drift: DriftReport,
    pub heal_log: HealLog,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditHistoryEntry {
    pub timestamp: DateTime<Utc>,
    pub profile: PolicyProfile,
    pub action_mode: ActionMode,
    pub verdict: Verdict,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub asn: Option<u32>,
    pub leaf_node: Option<String>,
    pub purity_score: u8,
    pub auto_healed: bool,
    pub blocking_count: usize,
    pub warning_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MihomoNodeInfo {
    pub name: String,
    pub node_type: String,
    pub is_group: bool,
    pub now: Option<String>,
    pub delay_ms: Option<u64>,
    pub alive: bool,
    pub inferred_region: Option<String>,
    pub is_restricted_region: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MihomoGroupInfo {
    pub name: String,
    pub group_type: String,
    pub selectable: bool,
    pub now: Option<String>,
    pub nodes: Vec<MihomoNodeInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProgressEvent {
    pub stage: String,
    pub message: String,
    pub progress_pct: u8,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LaunchResult {
    pub launched: bool,
    pub target: ActionMode,
    pub command_summary: String,
    pub pid: Option<u32>,
    pub install_guidance: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SentinelAlert {
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub title: String,
    pub message: String,
    pub killed_processes: usize,
    pub current_node: Option<String>,
    pub current_country: Option<String>,
    pub current_ip: Option<String>,
}
