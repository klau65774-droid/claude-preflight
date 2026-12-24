use crate::config::{write_and_replace_atomic, AppConfig};
use crate::mihomo::format_proxy_target_zh;
use crate::types::{AuditHistoryEntry, DriftReport, PreflightReport, SafeSnapshot};
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

const MAX_HISTORY_ENTRIES: usize = 200;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PersistentState {
    pub last_safe_snapshot: Option<SafeSnapshot>,
    pub history: Vec<AuditHistoryEntry>,
}

impl PersistentState {
    pub fn default_state_path() -> PathBuf {
        AppConfig::data_dir().join("state.json")
    }

    pub fn load() -> Result<Self> {
        Self::load_from(&Self::default_state_path())
    }

    pub fn load_from(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("读取状态文件失败：{}", path.display()))?;
        let state: Self = serde_json::from_str(&raw)
            .with_context(|| format!("解析状态 JSON 文件失败：{}", path.display()))?;
        Ok(state)
    }

    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::default_state_path())
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("创建状态目录失败：{}", parent.display()))?;
        }
        let body = serde_json::to_string_pretty(self).context("序列化状态数据失败")?;
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp = path.with_extension(format!("json.{}.{}.tmp", std::process::id(), seq));
        write_and_replace_atomic(&tmp, path, body.as_bytes())
            .with_context(|| format!("保存状态文件失败：{}", path.display()))?;
        Ok(())
    }

    pub fn record_report(&mut self, report: &PreflightReport, update_safe_snapshot: bool) {
        self.history.insert(
            0,
            AuditHistoryEntry {
                timestamp: report.timestamp,
                profile: report.profile,
                action_mode: report.action_mode,
                verdict: report.verdict,
                exit_ip: report.ip_check.anthropic_exit_ip.clone(),
                country: report.ip_check.anthropic_country.clone(),
                asn: report.ip_check.anthropic_asn,
                leaf_node: report.routing.primary_leaf_node.clone(),
                purity_score: report.ip_check.purity_score,
                auto_healed: report.heal_log.triggered && report.heal_log.succeeded,
                blocking_count: report.blocking_reasons.len(),
                warning_count: report.warning_reasons.len(),
            },
        );
        if self.history.len() > MAX_HISTORY_ENTRIES {
            self.history.truncate(MAX_HISTORY_ENTRIES);
        }

        if update_safe_snapshot {
            if let (Some(ip), Some(country)) = (
                report.ip_check.anthropic_exit_ip.clone(),
                report.ip_check.anthropic_country.clone(),
            ) {
                self.last_safe_snapshot = Some(SafeSnapshot {
                    timestamp: Utc::now(),
                    exit_ip: ip,
                    country_code: country,
                    asn: report.ip_check.anthropic_asn,
                    org: report.ip_check.anthropic_org.clone(),
                    selector_group: report.routing.primary_selector_group.clone(),
                    selected_node: report.routing.primary_selected_node.clone(),
                    leaf_node: report.routing.primary_leaf_node.clone(),
                    purity_score: report.ip_check.purity_score,
                });
            }
        }
    }

    pub fn evaluate_drift(
        &self,
        current_ip: Option<&str>,
        current_country: Option<&str>,
        current_asn: Option<u32>,
        current_selected_node: Option<&str>,
        current_leaf_node: Option<&str>,
    ) -> DriftReport {
        let Some(prev) = &self.last_safe_snapshot else {
            return DriftReport {
                has_previous_snapshot: false,
                previous_snapshot: None,
                ip_changed: false,
                country_changed: false,
                asn_changed: false,
                node_changed: false,
                accepted_failover_node: None,
                summary: "尚无历史安全基线快照（首次全绿通过后将自动建立基线）。".to_string(),
            };
        };

        let ip_changed = current_ip.map(|ip| ip != prev.exit_ip).unwrap_or(false);
        let country_changed = current_country
            .map(|c| !c.eq_ignore_ascii_case(&prev.country_code))
            .unwrap_or(false);
        let asn_changed = match (current_asn, prev.asn) {
            (Some(curr), Some(old)) => curr != old,
            _ => false,
        };
        let node_changed = match (current_leaf_node, prev.leaf_node.as_deref()) {
            (Some(curr), Some(old)) => curr != old,
            _ => match (current_selected_node, prev.selected_node.as_deref()) {
                (Some(curr), Some(old)) => curr != old,
                _ => false,
            },
        };

        let mut diffs = Vec::new();
        if country_changed {
            diffs.push(format!(
                "国家/地区 {} -> {}",
                prev.country_code,
                current_country.unwrap_or("?")
            ));
        }
        if asn_changed {
            diffs.push(format!(
                "ASN AS{} -> AS{}",
                prev.asn.unwrap_or(0),
                current_asn.unwrap_or(0)
            ));
        }
        if node_changed {
            diffs.push(format!(
                "节点 {} -> {}",
                prev.leaf_node
                    .as_deref()
                    .or(prev.selected_node.as_deref())
                    .map(format_proxy_target_zh)
                    .unwrap_or("?"),
                current_leaf_node
                    .or(current_selected_node)
                    .map(format_proxy_target_zh)
                    .unwrap_or("?")
            ));
        }
        if ip_changed {
            diffs.push(format!(
                "IP {} -> {}",
                prev.exit_ip,
                current_ip.unwrap_or("?")
            ));
        }

        let summary = if diffs.is_empty() {
            format!(
                "与上次已验证安全快照一致（{} / {} / {}）。",
                prev.country_code,
                prev.exit_ip,
                prev.leaf_node
                    .as_deref()
                    .map(format_proxy_target_zh)
                    .unwrap_or("无")
            )
        } else {
            format!("相对上次安全快照发生漂移：{}", diffs.join("；"))
        };

        DriftReport {
            has_previous_snapshot: true,
            previous_snapshot: Some(prev.clone()),
            ip_changed,
            country_changed,
            asn_changed,
            node_changed,
            accepted_failover_node: None,
            summary,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drift_detection_flags_changes_accurately() {
        let mut state = PersistentState::default();
        let first =
            state.evaluate_drift(Some("198.51.100.19"), Some("JP"), Some(64512), None, None);
        assert!(!first.has_previous_snapshot);
        assert!(!first.country_changed);

        state.last_safe_snapshot = Some(SafeSnapshot {
            timestamp: Utc::now(),
            exit_ip: "198.51.100.19".into(),
            country_code: "JP".into(),
            asn: Some(64512),
            org: Some("ExampleISP".into()),
            selector_group: Some("🏠 家宽".into()),
            selected_node: Some("🇯🇵 东京家宽 · 01".into()),
            leaf_node: Some("🇯🇵 东京 · 家宽 · 01 · 电信 · Hy2".into()),
            purity_score: 95,
        });

        let same = state.evaluate_drift(
            Some("198.51.100.19"),
            Some("JP"),
            Some(64512),
            Some("🇯🇵 东京家宽 · 01"),
            Some("🇯🇵 东京 · 家宽 · 01 · 电信 · Hy2"),
        );
        assert!(same.has_previous_snapshot);
        assert!(!same.ip_changed);
        assert!(!same.country_changed);
        assert!(!same.asn_changed);
        assert!(!same.node_changed);

        let drifted = state.evaluate_drift(
            Some("203.0.113.250"),
            Some("SG"),
            Some(64513),
            Some("🇸🇬 新加坡 · 01"),
            Some("🇸🇬 新加坡 · 01 · Hy2"),
        );
        assert!(drifted.ip_changed);
        assert!(drifted.country_changed);
        assert!(drifted.asn_changed);
        assert!(drifted.node_changed);
    }
}
