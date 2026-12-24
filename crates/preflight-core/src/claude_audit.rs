use crate::config::AppConfig;
use crate::types::{ClaudeAuditFinding, ClaudeAuditReport, Severity};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub fn audit_claude_environment(cfg: &AppConfig) -> ClaudeAuditReport {
    let desktop_target = detect_claude_desktop(cfg);
    let code_path = detect_claude_code(cfg);

    let mut findings = Vec::new();
    let mut has_third_party_base_url = false;
    let mut has_third_party_base_url_in_file = false;
    let mut has_auth_conflict = false;

    // 1. Inspect process environment variables
    let env_api_key = read_nonempty_env("ANTHROPIC_API_KEY");
    let env_auth_token = read_nonempty_env("ANTHROPIC_AUTH_TOKEN");
    let env_base_url = read_nonempty_env("ANTHROPIC_BASE_URL");
    let env_custom_headers = read_nonempty_env("ANTHROPIC_CUSTOM_HEADERS");
    let env_bedrock = read_nonempty_env("CLAUDE_CODE_USE_BEDROCK");
    let env_vertex = read_nonempty_env("CLAUDE_CODE_USE_VERTEX");

    if let Some(url) = &env_base_url {
        let third_party = !is_official_anthropic_url(url);
        if third_party {
            has_third_party_base_url = true;
        }
        findings.push(ClaudeAuditFinding {
            source: "环境变量".into(),
            key: "ANTHROPIC_BASE_URL".into(),
            masked_value: url.clone(),
            severity: if third_party {
                Severity::Fail
            } else {
                Severity::Info
            },
            message: if third_party {
                format!(
                    "检测到环境变量 ANTHROPIC_BASE_URL 指向第三方中转地址（{}），存在共享密钥风控或官方客户端冲突风险。",
                    url
                )
            } else {
                "环境变量 ANTHROPIC_BASE_URL 指向 Anthropic 官方 API。".into()
            },
        });
    }

    if let Some(key) = &env_api_key {
        findings.push(ClaudeAuditFinding {
            source: "环境变量".into(),
            key: "ANTHROPIC_API_KEY".into(),
            masked_value: mask_secret(key),
            severity: Severity::Warn,
            message: "全局环境变量已设置 ANTHROPIC_API_KEY；若不清除，Claude Code 将按 API Key 计费而非使用 Claude Pro/Max 订阅。".into(),
        });
    }

    if let Some(tok) = &env_auth_token {
        findings.push(ClaudeAuditFinding {
            source: "环境变量".into(),
            key: "ANTHROPIC_AUTH_TOKEN".into(),
            masked_value: mask_secret(tok),
            severity: Severity::Warn,
            message: "环境变量中存在 ANTHROPIC_AUTH_TOKEN（常见于第三方中转遗留配置）。".into(),
        });
    }

    if env_api_key.is_some() && env_auth_token.is_some() {
        has_auth_conflict = true;
        findings.push(ClaudeAuditFinding {
            source: "环境变量".into(),
            key: "认证冲突".into(),
            masked_value: "ANTHROPIC_API_KEY + ANTHROPIC_AUTH_TOKEN".into(),
            severity: Severity::Warn,
            message:
                "环境变量同时设置了 ANTHROPIC_API_KEY 与 ANTHROPIC_AUTH_TOKEN，可能引发认证冲突。"
                    .into(),
        });
    }

    if let Some(hdr) = &env_custom_headers {
        findings.push(ClaudeAuditFinding {
            source: "环境变量".into(),
            key: "ANTHROPIC_CUSTOM_HEADERS".into(),
            masked_value: mask_secret(hdr),
            severity: Severity::Warn,
            message:
                "环境变量设置了 ANTHROPIC_CUSTOM_HEADERS（请排查是否为第三方中转遗留请求头）。"
                    .into(),
        });
    }

    if env_bedrock.as_deref() == Some("1") || env_vertex.as_deref() == Some("1") {
        findings.push(ClaudeAuditFinding {
            source: "环境变量".into(),
            key: "云服务商覆盖".into(),
            masked_value: format!(
                "BEDROCK={}, VERTEX={}",
                env_bedrock.as_deref().unwrap_or("0"),
                env_vertex.as_deref().unwrap_or("0")
            ),
            severity: Severity::Info,
            message: "已启用 Claude Code 云服务商覆盖（Bedrock/Vertex）。".into(),
        });
    }

    // 2. Inspect ~/.claude/settings.json, ~/.claude/settings.local.json, ~/.claude.json
    if let Some(home) = dirs::home_dir() {
        let files = [
            (
                home.join(".claude").join("settings.json"),
                "~/.claude/settings.json",
            ),
            (
                home.join(".claude").join("settings.local.json"),
                "~/.claude/settings.local.json",
            ),
            (home.join(".claude.json"), "~/.claude.json"),
        ];
        for (path, label) in files {
            let mut file_third_party = false;
            audit_json_file(
                &path,
                label,
                &mut findings,
                &mut file_third_party,
                &mut has_auth_conflict,
            );
            if file_third_party {
                has_third_party_base_url = true;
                has_third_party_base_url_in_file = true;
            }
        }
    }

    ClaudeAuditReport {
        claude_desktop_detected: desktop_target.is_some(),
        claude_desktop_target: desktop_target,
        claude_code_detected: code_path.is_some(),
        claude_code_path: code_path.map(|p| p.to_string_lossy().to_string()),
        findings,
        has_third_party_base_url,
        has_third_party_base_url_in_file,
        has_auth_conflict,
    }
}

pub fn audit_json_file(
    path: &Path,
    label: &str,
    findings: &mut Vec<ClaudeAuditFinding>,
    has_third_party_base_url: &mut bool,
    has_auth_conflict: &mut bool,
) {
    if !path.exists() {
        return;
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        findings.push(ClaudeAuditFinding {
            source: label.into(),
            key: "读取失败".into(),
            masked_value: path.display().to_string(),
            severity: Severity::Warn,
            message: format!("无法读取配置文件 {}", label),
        });
        return;
    };
    let Ok(val) = serde_json::from_str::<Value>(&raw) else {
        findings.push(ClaudeAuditFinding {
            source: label.into(),
            key: "JSON 解析失败".into(),
            masked_value: path.display().to_string(),
            severity: Severity::Warn,
            message: format!("配置文件 {} 不是有效的 JSON 格式。", label),
        });
        return;
    };

    if let Some(env_obj) = val.get("env").and_then(|v| v.as_object()) {
        let mut saw_key = false;
        let mut saw_tok = false;
        for (k, v) in env_obj {
            let s = v.as_str().unwrap_or("").trim();
            if s.is_empty() {
                continue;
            }
            let ku = k.to_uppercase();
            if ku == "ANTHROPIC_BASE_URL" {
                let third_party = !is_official_anthropic_url(s);
                if third_party {
                    *has_third_party_base_url = true;
                }
                findings.push(ClaudeAuditFinding {
                    source: label.into(),
                    key: format!("env.{}", k),
                    masked_value: s.to_string(),
                    severity: if third_party {
                        Severity::Fail
                    } else {
                        Severity::Info
                    },
                    message: if third_party {
                        format!(
                            "配置文件 {} 中设置了第三方中转地址（env.ANTHROPIC_BASE_URL = {}）。",
                            label, s
                        )
                    } else {
                        format!(
                            "配置文件 {} 中的 ANTHROPIC_BASE_URL 为 Anthropic 官方地址。",
                            label
                        )
                    },
                });
            } else if ku == "ANTHROPIC_API_KEY" || ku == "ANTHROPIC_AUTH_TOKEN" {
                if ku == "ANTHROPIC_API_KEY" {
                    saw_key = true;
                } else {
                    saw_tok = true;
                }
                findings.push(ClaudeAuditFinding {
                    source: label.into(),
                    key: format!("env.{}", k),
                    masked_value: mask_secret(s),
                    severity: Severity::Warn,
                    message: format!("配置文件 {} 中检测到凭据覆盖项 {}。", label, k),
                });
            } else if matches!(
                ku.as_str(),
                "HTTP_PROXY" | "HTTPS_PROXY" | "ALL_PROXY" | "NO_PROXY"
            ) {
                findings.push(ClaudeAuditFinding {
                    source: label.into(),
                    key: format!("env.{}", k),
                    masked_value: s.to_string(),
                    severity: Severity::Info,
                    message: format!("配置文件 {} 中检测到代理变量覆盖项 {}={}。", label, k, s),
                });
            }
        }
        if saw_key && saw_tok {
            *has_auth_conflict = true;
        }
    }

    if let Some(helper) = val.get("apiKeyHelper").and_then(|v| v.as_str()) {
        if !helper.trim().is_empty() {
            findings.push(ClaudeAuditFinding {
                source: label.into(),
                key: "apiKeyHelper".into(),
                masked_value: helper.to_string(),
                severity: Severity::Info,
                message: format!("配置文件 {} 中配置了自定义 apiKeyHelper 脚本。", label),
            });
        }
    }
    if let Some(pk) = val.get("primaryApiKey").and_then(|v| v.as_str()) {
        if !pk.trim().is_empty() {
            findings.push(ClaudeAuditFinding {
                source: label.into(),
                key: "primaryApiKey".into(),
                masked_value: mask_secret(pk),
                severity: Severity::Warn,
                message: format!("配置文件 {} 中保存了 primaryApiKey。", label),
            });
        }
    }
}

pub fn is_official_anthropic_url(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else {
        return false;
    };
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let lower = host.to_ascii_lowercase();
    lower == "api.anthropic.com" || lower.ends_with(".anthropic.com")
}

pub fn mask_secret(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 10 {
        return "****".to_string();
    }
    let prefix: String = chars[..6].iter().collect();
    let suffix: String = chars[chars.len() - 4..].iter().collect();
    format!("{}...{}", prefix, suffix)
}

fn read_nonempty_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Detect Claude Desktop (custom executable path or Windows MSIX package).
pub fn detect_claude_desktop(cfg: &AppConfig) -> Option<String> {
    if !cfg.claude_desktop_custom_path.trim().is_empty() {
        let p = PathBuf::from(cfg.claude_desktop_custom_path.trim());
        if p.exists() {
            return Some(p.to_string_lossy().to_string());
        }
    }

    // Check classic Squirrel/MSI Windows install locations
    if let Some(local_app) = dirs::data_local_dir() {
        for rel in [
            r"AnthropicClaude\claude.exe",
            r"Programs\claude-desktop\Claude.exe",
        ] {
            let p = local_app.join(rel);
            if p.exists() {
                return Some(p.to_string_lossy().to_string());
            }
        }
    }

    // Check MSIX Claude Desktop registration in Windows registry (fast, zero subprocess!)
    #[cfg(windows)]
    {
        if let Some(aumid) = detect_msix_claude_aumid(&cfg.claude_desktop_aumid) {
            return Some(format!("msix:{}", aumid));
        }
    }

    None
}

#[cfg(windows)]
fn detect_msix_claude_aumid(configured_aumid: &str) -> Option<String> {
    use winreg::enums::HKEY_CURRENT_USER;
    use winreg::RegKey;

    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let pkgs_path = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    if let Ok(pkgs) = hkcu.open_subkey(pkgs_path) {
        for sub_name in pkgs.enum_keys().flatten() {
            let lower = sub_name.to_lowercase();
            if lower.starts_with("claude_") {
                if let Ok(sub) = pkgs.open_subkey(&sub_name) {
                    if let Ok(pfn) = sub.get_value::<String, _>("PackageFamilyName") {
                        return Some(format!("{}!Claude", pfn));
                    }
                }
                if !configured_aumid.trim().is_empty() {
                    return Some(configured_aumid.trim().to_string());
                }
            }
        }
    }

    // Also check LocalAppData\Packages\Claude_* as fallback
    if let Some(local_app) = dirs::data_local_dir() {
        let pkgs_dir = local_app.join("Packages");
        if let Ok(entries) = std::fs::read_dir(pkgs_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with("Claude_") {
                    return Some(format!("{}!Claude", name));
                }
            }
        }
    }

    None
}

/// Detect Windows native Claude Code executable across standard install paths & PATH.
pub fn detect_claude_code(cfg: &AppConfig) -> Option<PathBuf> {
    if !cfg.claude_code_custom_path.trim().is_empty() {
        let p = PathBuf::from(cfg.claude_code_custom_path.trim());
        if p.exists() {
            return Some(p);
        }
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Some(home) = dirs::home_dir() {
        candidates.push(home.join(".local").join("bin").join("claude.exe"));
        candidates.push(home.join(".claude").join("local").join("claude.exe"));
    }
    if let Some(local_app) = dirs::data_local_dir() {
        candidates.push(
            local_app
                .join("Programs")
                .join("claude-code")
                .join("claude.exe"),
        );
        candidates.push(local_app.join("Programs").join("claude").join("claude.exe"));
        candidates.push(
            local_app
                .join("Microsoft")
                .join("WinGet")
                .join("Links")
                .join("claude.exe"),
        );
    }
    if let Some(roaming) = dirs::config_dir() {
        candidates.push(roaming.join("npm").join("claude.cmd"));
        candidates.push(roaming.join("npm").join("claude.exe"));
    }

    for c in candidates {
        if c.exists() {
            return Some(c);
        }
    }

    // Search PATH directly without shelling out
    if let Ok(path_var) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_var) {
            for bin in ["claude.exe", "claude.cmd", "claude.bat"] {
                let cand = dir.join(bin);
                if cand.exists() {
                    let lower = cand.to_string_lossy().to_lowercase();
                    if !lower.contains("claude-preflight") {
                        return Some(cand);
                    }
                }
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_third_party_relay_in_claude_settings_json() {
        let dir = std::env::temp_dir().join(format!("cpf-claude-audit-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let settings = dir.join("settings.json");
        std::fs::write(
            &settings,
            r#"{
              "env": {
                "ANTHROPIC_BASE_URL": "https://relay.example.com/v1",
                "ANTHROPIC_API_KEY": "sk-test-placeholder-1234567890abcdef"
              }
            }"#,
        )
        .unwrap();

        let mut findings = Vec::new();
        let mut third_party = false;
        let mut conflict = false;
        audit_json_file(
            &settings,
            "~/.claude/settings.json",
            &mut findings,
            &mut third_party,
            &mut conflict,
        );
        assert!(third_party);
        assert!(!conflict);
        assert!(findings.iter().any(|f| f.severity == Severity::Fail));
        assert!(findings
            .iter()
            .any(|f| f.key == "env.ANTHROPIC_API_KEY" && f.masked_value.contains("...")));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn official_url_check_works() {
        assert!(is_official_anthropic_url("https://api.anthropic.com"));
        assert!(is_official_anthropic_url("https://api.anthropic.com/v1"));
        assert!(!is_official_anthropic_url(
            "https://api.anthropic.com.evil.com"
        ));
        assert!(!is_official_anthropic_url("https://oneapi.example.org/v1"));
    }
}
