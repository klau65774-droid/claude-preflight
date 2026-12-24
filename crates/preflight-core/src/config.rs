use crate::types::PolicyProfile;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// A single ordered whitelist candidate pointing to a specific Mihomo Selector group + node name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhitelistNode {
    pub group: String,
    pub node: String,
}

/// Optional third-party IP intelligence API keys (zero keys required by default).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiKeysConfig {
    pub ipqs_api_key: String,
    pub abuseipdb_api_key: String,
    pub ipinfo_token: String,
    pub ipapi_is_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub policy_profile: PolicyProfile,
    pub auto_heal_enabled: bool,
    pub auto_dismiss_after_launch: bool,
    pub auto_dismiss_delay_secs: u64,

    // Session Sentinel (持续哨兵)
    pub session_sentinel_enabled: bool,
    pub sentinel_interval_secs: u64,
    pub sentinel_auto_kill_in_paranoid: bool,

    // Policy rules & thresholds
    pub restricted_countries: Vec<String>,
    pub whitelisted_countries: Vec<String>,
    pub whitelist_nodes: Vec<WhitelistNode>,
    pub pinned_asns: Vec<u32>,
    pub strict_min_purity: u8,
    pub paranoid_min_purity: u8,
    pub paranoid_block_ip_drift: bool,
    pub paranoid_block_timezone_mismatch: bool,
    pub max_clock_drift_secs: f64,

    // Client launch paths & Claude Code options
    pub claude_desktop_aumid: String,
    pub claude_desktop_custom_path: String,
    pub claude_code_custom_path: String,
    pub claude_code_workdir: String,
    pub claude_code_args: Vec<String>,
    pub claude_code_inject_proxy: bool,
    pub claude_code_strip_bad_env: bool,

    // Clash Verge Rev / Mihomo overrides (leave empty for auto-discovery)
    pub clash_verge_dir: String,
    pub mihomo_endpoint_override: String,
    pub mihomo_secret_override: String,
    pub mixed_port_override: Option<u16>,

    // Optional paid/upgraded IP intel API tokens
    pub api_keys: ApiKeysConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            policy_profile: PolicyProfile::Strict,
            auto_heal_enabled: true,
            auto_dismiss_after_launch: true,
            auto_dismiss_delay_secs: 4,

            session_sentinel_enabled: false,
            sentinel_interval_secs: 30,
            sentinel_auto_kill_in_paranoid: true,

            // Anthropic unsupported / high-risk jurisdictions
            restricted_countries: vec![
                "CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU", "VE", "AF", "MM", "LY", "SD",
                "SS", "SO", "YE", "CF", "CD", "ER", "NI", "ZW",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            whitelisted_countries: vec!["JP", "US", "SG", "GB", "CA", "DE", "AU", "NL", "FR"]
                .into_iter()
                .map(String::from)
                .collect(),
            whitelist_nodes: Vec::new(),
            pinned_asns: Vec::new(),
            strict_min_purity: 65,
            paranoid_min_purity: 80,
            paranoid_block_ip_drift: false,
            paranoid_block_timezone_mismatch: false,
            max_clock_drift_secs: 30.0,

            claude_desktop_aumid: "Claude_pzs8sxrjxfjjc!Claude".to_string(),
            claude_desktop_custom_path: String::new(),
            claude_code_custom_path: String::new(),
            claude_code_workdir: String::new(),
            claude_code_args: Vec::new(),
            claude_code_inject_proxy: true,
            claude_code_strip_bad_env: true,

            clash_verge_dir: String::new(),
            mihomo_endpoint_override: String::new(),
            mihomo_secret_override: String::new(),
            mixed_port_override: None,

            api_keys: ApiKeysConfig::default(),
        }
    }
}

impl AppConfig {
    pub fn data_dir() -> PathBuf {
        if let Ok(custom) = std::env::var("CLAUDE_PREFLIGHT_DATA_DIR") {
            if !custom.trim().is_empty() {
                return PathBuf::from(custom);
            }
        }
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("claude-preflight")
    }

    pub fn default_config_path() -> PathBuf {
        Self::data_dir().join("config.toml")
    }

    pub fn load() -> Result<Self> {
        Self::load_from(&Self::default_config_path())
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("读取配置文件失败：{}", path.display()))?;
        let mut cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("解析 TOML 配置文件失败：{}", path.display()))?;
        cfg.normalize();
        Ok(cfg)
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::default_config_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建配置目录失败：{}", parent.display()))?;
        }
        let mut normalized = self.clone();
        normalized.normalize();
        let body = toml::to_string_pretty(&normalized).context("序列化配置失败")?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("toml.{}.{}.tmp", std::process::id(), seq));
        write_and_replace_atomic(&tmp, path, body.as_bytes())
            .with_context(|| format!("保存配置文件失败：{}", path.display()))?;
        Ok(())
    }

    pub fn normalize(&mut self) {
        self.restricted_countries = self
            .restricted_countries
            .iter()
            .map(|c| c.trim().to_uppercase())
            .filter(|c| !c.is_empty())
            .collect();
        self.whitelisted_countries = self
            .whitelisted_countries
            .iter()
            .map(|c| c.trim().to_uppercase())
            .filter(|c| !c.is_empty())
            .collect();
        if self.sentinel_interval_secs < 5 {
            self.sentinel_interval_secs = 5;
        }
        if self.max_clock_drift_secs < 1.0 {
            self.max_clock_drift_secs = 1.0;
        }
    }

    pub fn is_country_restricted(&self, code: &str) -> bool {
        let up = code.trim().to_uppercase();
        self.restricted_countries.iter().any(|c| c == &up)
    }

    pub fn is_country_whitelisted(&self, code: &str) -> bool {
        if self.whitelisted_countries.is_empty() {
            return !self.is_country_restricted(code);
        }
        let up = code.trim().to_uppercase();
        self.whitelisted_countries.iter().any(|c| c == &up)
    }

    pub fn resolved_clash_verge_dir(&self) -> PathBuf {
        if !self.clash_verge_dir.trim().is_empty() {
            return PathBuf::from(self.clash_verge_dir.trim());
        }
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("io.github.clash-verge-rev.clash-verge-rev")
    }
}

/// Write `contents` to `tmp` and atomically replace `dst`, retrying briefly on transient Windows
/// file locks (antivirus / search indexer `PermissionDenied` / sharing violations) and removing
/// any orphaned `.tmp` file if writing or replacement ultimately fails.
pub(crate) fn write_and_replace_atomic(tmp: &Path, dst: &Path, contents: &[u8]) -> Result<()> {
    if let Err(err) = std::fs::write(tmp, contents) {
        let _ = std::fs::remove_file(tmp);
        return Err(err).with_context(|| format!("写入临时文件失败：{}", tmp.display()));
    }

    const RETRY_DELAYS_MS: [u64; 5] = [15, 30, 60, 120, 240];
    let mut retry_delays = RETRY_DELAYS_MS.iter().copied();

    let err = loop {
        match std::fs::rename(tmp, dst) {
            Ok(()) => return Ok(()),
            Err(err) => {
                let is_transient_lock = err.kind() == std::io::ErrorKind::PermissionDenied
                    || matches!(err.raw_os_error(), Some(5) | Some(32) | Some(33));
                if is_transient_lock {
                    if let Some(delay_ms) = retry_delays.next() {
                        std::thread::sleep(std::time::Duration::from_millis(delay_ms));
                        continue;
                    }
                }
                break err;
            }
        }
    };

    let _ = std::fs::remove_file(tmp);
    Err(err).with_context(|| format!("替换文件失败：{}", dst.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_roundtrip_and_normalization() {
        let dir = std::env::temp_dir().join(format!("cpf-cfg-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("config.toml");

        let mut cfg = AppConfig {
            policy_profile: PolicyProfile::Paranoid,
            restricted_countries: vec![" cn ".into(), "hk".into()],
            ..Default::default()
        };
        cfg.whitelist_nodes.push(WhitelistNode {
            group: "🏠 家宽".into(),
            node: "🇯🇵 东京家宽 · 01".into(),
        });
        cfg.api_keys.ipqs_api_key = "test-key-123".into();
        cfg.save_to(&path).unwrap();

        let loaded = AppConfig::load_from(&path).unwrap();
        assert_eq!(loaded.policy_profile, PolicyProfile::Paranoid);
        assert!(loaded.is_country_restricted("CN"));
        assert!(loaded.is_country_restricted("hk"));
        assert!(!loaded.is_country_restricted("JP"));
        assert_eq!(loaded.whitelist_nodes.len(), 1);
        assert_eq!(loaded.whitelist_nodes[0].node, "🇯🇵 东京家宽 · 01");
        assert_eq!(loaded.api_keys.ipqs_api_key, "test-key-123");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_atomic_save_cleans_up_orphaned_tmp_file() {
        let dir = std::env::temp_dir().join(format!(
            "cpf-cfg-orphan-test-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let target_is_dir = dir.join("config.toml");
        std::fs::create_dir_all(&target_is_dir).unwrap();

        let cfg = AppConfig::default();
        let err = cfg.save_to(&target_is_dir);
        assert!(err.is_err(), "saving over a directory must fail");

        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "orphaned .tmp files must be removed on failure: {:?}",
            leftovers
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn atomic_save_retries_through_transient_windows_file_lock() {
        use std::os::windows::fs::OpenOptionsExt;
        use std::sync::{Arc, Barrier};

        let dir = std::env::temp_dir().join(format!(
            "cpf-cfg-lock-test-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");

        let mut cfg = AppConfig::default();
        cfg.save_to(&path).unwrap();

        // Hold an exclusive lock (share_mode = 0) briefly to simulate AV/indexer contention
        let barrier = Arc::new(Barrier::new(2));
        let barrier_c = barrier.clone();
        let path_c = path.clone();
        let locker = std::thread::spawn(move || {
            let handle = std::fs::OpenOptions::new()
                .read(true)
                .share_mode(0)
                .open(&path_c)
                .unwrap();
            barrier_c.wait();
            std::thread::sleep(std::time::Duration::from_millis(60));
            drop(handle);
        });

        barrier.wait();
        cfg.policy_profile = PolicyProfile::Paranoid;
        cfg.save_to(&path)
            .expect("atomic save should succeed after transient lock releases");
        locker.join().unwrap();

        let loaded = AppConfig::load_from(&path).unwrap();
        assert_eq!(loaded.policy_profile, PolicyProfile::Paranoid);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
