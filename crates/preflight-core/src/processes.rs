use crate::mihomo::MihomoClient;
use crate::types::{ActiveConnectionInfo, ProcessInfo, ResidualGuardReport};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

pub async fn audit_residuals(mihomo: Option<&MihomoClient>) -> ResidualGuardReport {
    let (claude_desktop_processes, claude_code_processes) = scan_claude_processes();

    let (active_anthropic_connections, total_mihomo_connections) = match mihomo {
        Some(client) => match client.get_connections().await {
            Ok(all) => {
                let total = all.len();
                let filtered = all.into_iter().filter(is_anthropic_connection).collect();
                (filtered, total)
            }
            Err(_) => (Vec::new(), 0),
        },
        None => (Vec::new(), 0),
    };

    ResidualGuardReport {
        claude_desktop_processes,
        claude_code_processes,
        active_anthropic_connections,
        total_mihomo_connections,
    }
}

pub fn scan_claude_processes() -> (Vec<ProcessInfo>, Vec<ProcessInfo>) {
    let self_pid = std::process::id();
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet),
    );

    let mut desktop = Vec::new();
    let mut code = Vec::new();

    for (pid, proc_) in sys.processes() {
        let pid_u32 = pid.as_u32();
        if pid_u32 == self_pid {
            continue;
        }
        let name = proc_.name().to_string_lossy().to_string();
        let exe_path = proc_.exe().map(|p| p.to_string_lossy().to_string());
        let cmdline = proc_
            .cmd()
            .iter()
            .map(|s| s.to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join(" ");

        match classify_claude_process(&name, exe_path.as_deref(), &cmdline) {
            Some("claude_desktop") => desktop.push(ProcessInfo {
                pid: pid_u32,
                name,
                kind: "claude_desktop".into(),
                exe_path,
                cmdline,
            }),
            Some("claude_code") => code.push(ProcessInfo {
                pid: pid_u32,
                name,
                kind: "claude_code".into(),
                exe_path,
                cmdline,
            }),
            _ => {}
        }
    }

    desktop.sort_by_key(|p| p.pid);
    code.sort_by_key(|p| p.pid);
    (desktop, code)
}

pub fn classify_claude_process(
    name: &str,
    exe_path: Option<&str>,
    cmdline: &str,
) -> Option<&'static str> {
    let lower_name = name.to_lowercase();
    let lower_exe = exe_path.unwrap_or("").to_lowercase();
    let lower_cmd = cmdline.to_lowercase();

    // Never classify our own preflight binaries (check executable name/path, NOT arbitrary cmdline args/workdir!)
    if lower_name.starts_with("claude-preflight")
        || lower_exe.ends_with("\\claude-preflight.exe")
        || lower_exe.ends_with("\\claude-preflight-cli.exe")
        || lower_exe.ends_with("/claude-preflight")
        || lower_exe.ends_with("/claude-preflight-cli")
    {
        return None;
    }

    // Standalone Claude Code binary name
    if lower_name == "claude-code.exe" || lower_name == "claude-code" {
        return Some("claude_code");
    }

    // Native Claude executable
    if lower_name == "claude.exe" || lower_name == "claude" {
        if lower_exe.contains("windowsapps\\claude")
            || lower_exe.contains("anthropicclaude")
            || lower_exe.contains("claude desktop")
            || lower_cmd.contains("--type=renderer")
            || lower_cmd.contains("--type=gpu-process")
            || lower_cmd.contains("--type=utility")
        {
            return Some("claude_desktop");
        }
        if lower_exe.contains(".local\\bin")
            || lower_exe.contains("claude-code")
            || lower_exe.contains("\\npm\\")
            || lower_exe.contains("programs\\claude")
        {
            return Some("claude_code");
        }
        // Default ambiguous claude.exe on Windows -> treat as Claude Desktop unless CLI flags present
        return Some("claude_desktop");
    }

    // Node/Bun running Claude Code CLI
    if matches!(lower_name.as_str(), "node.exe" | "node" | "bun.exe" | "bun")
        && (lower_cmd.contains("@anthropic-ai/claude-code")
            || lower_cmd.contains("@anthropic-ai\\claude-code")
            || lower_cmd.contains("claude-code\\cli")
            || lower_cmd.contains("claude-code/cli"))
    {
        return Some("claude_code");
    }

    None
}

pub fn is_anthropic_connection(conn: &ActiveConnectionInfo) -> bool {
    let host = conn.host.to_lowercase();
    let proc_lower = conn.process.to_lowercase();
    let payload = conn.rule_payload.to_lowercase();

    // Never flag our own preflight probe connections (e.g., cdn-cgi/trace) as lingering Claude sessions
    if proc_lower.contains("claude-preflight") {
        return false;
    }

    let host_match = host == "claude.ai"
        || host.ends_with(".claude.ai")
        || host == "anthropic.com"
        || host.ends_with(".anthropic.com")
        || host == "claudeusercontent.com"
        || host.ends_with(".claudeusercontent.com")
        || host == "o1158394.ingest.sentry.io";

    let proc_match = proc_lower == "claude.exe"
        || proc_lower.ends_with("\\claude.exe")
        || proc_lower == "claude-code.exe"
        || proc_lower.ends_with("\\claude-code.exe");
    let payload_match = payload.contains("claude.ai") || payload.contains("anthropic.com");

    host_match || proc_match || payload_match
}

#[derive(Debug, Clone)]
pub struct KillSummary {
    pub attempted: usize,
    pub killed: usize,
    pub pids: Vec<u32>,
    pub errors: Vec<String>,
}

/// Kill all lingering Claude Desktop & Claude Code processes safely.
pub fn kill_residual_claude_processes() -> KillSummary {
    let (desktop, code) = scan_claude_processes();
    let targets: Vec<ProcessInfo> = desktop.into_iter().chain(code).collect();
    if targets.is_empty() {
        return KillSummary {
            attempted: 0,
            killed: 0,
            pids: Vec::new(),
            errors: Vec::new(),
        };
    }

    let mut sys = System::new();
    sys.refresh_processes(ProcessesToUpdate::All, true);

    let mut killed = 0;
    let mut pids = Vec::new();
    let mut errors = Vec::new();

    for t in &targets {
        if let Some(p) = sys.process(Pid::from_u32(t.pid)) {
            if p.kill() {
                killed += 1;
                pids.push(t.pid);
            } else {
                errors.push(format!("终止进程 {}（PID {}）失败", t.name, t.pid));
            }
        }
    }

    KillSummary {
        attempted: targets.len(),
        killed,
        pids,
        errors,
    }
}

#[derive(Debug, Clone)]
pub struct CloseConnectionsSummary {
    pub matched: usize,
    pub closed: usize,
    pub errors: Vec<String>,
}

/// Close all active Mihomo connections targeting Anthropic/Claude domains or initiated by Claude.
pub async fn close_anthropic_connections(client: &MihomoClient) -> CloseConnectionsSummary {
    let conns = match client.get_connections().await {
        Ok(c) => c,
        Err(e) => {
            return CloseConnectionsSummary {
                matched: 0,
                closed: 0,
                errors: vec![format!("获取 Mihomo 活跃连接列表失败：{}", e)],
            }
        }
    };

    let targets: Vec<ActiveConnectionInfo> =
        conns.into_iter().filter(is_anthropic_connection).collect();
    let matched = targets.len();
    let mut closed = 0;
    let mut errors = Vec::new();

    for c in targets {
        match client.close_connection(&c.id).await {
            Ok(_) => closed += 1,
            Err(e) => errors.push(format!("关闭连接 {}（{}）失败：{}", c.host, c.id, e)),
        }
    }

    CloseConnectionsSummary {
        matched,
        closed,
        errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn never_classifies_preflight_itself_as_claude() {
        assert_eq!(
            classify_claude_process(
                "claude-preflight.exe",
                Some(r"C:\Projects\claude-preflight\target\release\claude-preflight.exe"),
                "claude-preflight.exe"
            ),
            None
        );
        assert_eq!(
            classify_claude_process(
                "claude-preflight-cli.exe",
                Some(r"C:\Projects\claude-preflight\target\release\claude-preflight-cli.exe"),
                "claude-preflight-cli.exe check"
            ),
            None
        );
    }

    #[test]
    fn distinguishes_desktop_vs_code_processes() {
        assert_eq!(
            classify_claude_process(
                "Claude.exe",
                Some(
                    r"C:\Program Files\WindowsApps\Claude_19.28495.1.0_x64__pzs8sxrjxfjjc\app\Claude.exe"
                ),
                r#""Claude.exe" --type=renderer"#
            ),
            Some("claude_desktop")
        );
        assert_eq!(
            classify_claude_process(
                "claude.exe",
                Some(r"C:\Users\alice\.local\bin\claude.exe"),
                "claude.exe"
            ),
            Some("claude_code")
        );
        assert_eq!(
            classify_claude_process(
                "node.exe",
                Some(r"C:\Program Files\nodejs\node.exe"),
                r"node C:\Users\alice\AppData\Roaming\npm\node_modules\@anthropic-ai\claude-code\cli.js"
            ),
            Some("claude_code")
        );
    }

    #[test]
    fn matches_anthropic_connections_accurately() {
        let c1 = ActiveConnectionInfo {
            id: "1".into(),
            host: "api.anthropic.com".into(),
            rule: "DomainSuffix".into(),
            rule_payload: "anthropic.com".into(),
            chains: vec![],
            process: "".into(),
            start: "".into(),
        };
        assert!(is_anthropic_connection(&c1));

        let c2 = ActiveConnectionInfo {
            id: "2".into(),
            host: "github.com".into(),
            rule: "Match".into(),
            rule_payload: "".into(),
            chains: vec![],
            process: "git.exe".into(),
            start: "".into(),
        };
        assert!(!is_anthropic_connection(&c2));
    }
}
