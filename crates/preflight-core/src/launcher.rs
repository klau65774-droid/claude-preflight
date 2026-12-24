use crate::claude_audit::{detect_claude_code, detect_claude_desktop, is_official_anthropic_url};
use crate::config::AppConfig;
use crate::types::{ActionMode, LaunchResult};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const CLAUDE_CODE_INSTALL_GUIDANCE: &str = r#"当前 Windows 电脑尚未检测到 Claude Code。

推荐方式 — Windows 原生安装（PowerShell）：
  irm https://claude.ai/install.ps1 | iex

备选方式 — 通过 WinGet 安装：
  winget install Anthropic.ClaudeCode

备选方式 — 通过 npm 安装（需已安装 Node.js）：
  npm install -g @anthropic-ai/claude-code

安装完成后，本工具会自动探测 %USERPROFILE%\.local\bin\claude.exe（也可在「策略与路径」设置中手动指定路径）。"#;

#[derive(Debug, Clone, Default)]
pub struct LaunchOptions {
    pub workdir_override: Option<String>,
    pub extra_args: Vec<String>,
    /// True when called from CLI (runs inline inheriting terminal); false from GUI (opens clean new console).
    pub inherit_terminal: bool,
    pub mixed_port: u16,
}

pub fn launch_client(cfg: &AppConfig, mode: ActionMode, opts: &LaunchOptions) -> LaunchResult {
    match mode {
        ActionMode::CheckOnly => LaunchResult {
            launched: false,
            target: ActionMode::CheckOnly,
            command_summary: "仅执行自检与自动修复（未启动客户端）".into(),
            pid: None,
            install_guidance: None,
            error: None,
        },
        ActionMode::Desktop => launch_claude_desktop(cfg),
        ActionMode::Code => launch_claude_code(cfg, opts),
    }
}

fn launch_claude_desktop(cfg: &AppConfig) -> LaunchResult {
    // 1. Custom executable path
    if !cfg.claude_desktop_custom_path.trim().is_empty() {
        let custom = PathBuf::from(cfg.claude_desktop_custom_path.trim());
        if !custom.exists() {
            return LaunchResult {
                launched: false,
                target: ActionMode::Desktop,
                command_summary: custom.display().to_string(),
                pid: None,
                install_guidance: None,
                error: Some(format!(
                    "配置的 Claude Desktop 自定义路径不存在：{}",
                    custom.display()
                )),
            };
        }
        return spawn_detached_exe(&custom, ActionMode::Desktop);
    }

    // 2. Auto-detected target (exe or msix:<AUMID>)
    let detected = detect_claude_desktop(cfg);
    match detected {
        Some(target) if !target.starts_with("msix:") => {
            spawn_detached_exe(&PathBuf::from(target), ActionMode::Desktop)
        }
        Some(msix_target) => {
            let aumid = msix_target
                .strip_prefix("msix:")
                .unwrap_or(&cfg.claude_desktop_aumid);
            launch_msix_aumid(aumid)
        }
        None => {
            // Fall back to configured AUMID in case registry lookup differed
            if !cfg.claude_desktop_aumid.trim().is_empty() {
                launch_msix_aumid(cfg.claude_desktop_aumid.trim())
            } else {
                LaunchResult {
                    launched: false,
                    target: ActionMode::Desktop,
                    command_summary: String::new(),
                    pid: None,
                    install_guidance: Some(
                        "未检测到 Claude Desktop。请前往 https://claude.ai/download 下载安装，或在「策略与路径」设置中手动指定可执行文件路径。".into(),
                    ),
                    error: Some("未检测到 Claude Desktop。".into()),
                }
            }
        }
    }
}

fn spawn_detached_exe(path: &PathBuf, target: ActionMode) -> LaunchResult {
    let mut cmd = Command::new(path);
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x00000008;
        cmd.creation_flags(DETACHED_PROCESS);
    }

    match cmd.spawn() {
        Ok(child) => LaunchResult {
            launched: true,
            target,
            command_summary: path.display().to_string(),
            pid: Some(child.id()),
            install_guidance: None,
            error: None,
        },
        Err(e) => LaunchResult {
            launched: false,
            target,
            command_summary: path.display().to_string(),
            pid: None,
            install_guidance: None,
            error: Some(format!("启动 {} 失败：{}", path.display(), e)),
        },
    }
}

fn launch_msix_aumid(aumid: &str) -> LaunchResult {
    let shell_arg = format!("shell:AppsFolder\\{}", aumid);
    let summary = format!("explorer.exe {}", shell_arg);

    let mut cmd = Command::new("explorer.exe");
    cmd.arg(&shell_arg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    match cmd.spawn() {
        Ok(child) => LaunchResult {
            launched: true,
            target: ActionMode::Desktop,
            command_summary: summary,
            pid: Some(child.id()),
            install_guidance: None,
            error: None,
        },
        Err(e) => LaunchResult {
            launched: false,
            target: ActionMode::Desktop,
            command_summary: summary,
            pid: None,
            install_guidance: None,
            error: Some(format!("启动 MSIX 应用 {} 失败：{}", aumid, e)),
        },
    }
}

fn launch_claude_code(cfg: &AppConfig, opts: &LaunchOptions) -> LaunchResult {
    // 1. Honor explicit custom path strictly (fail clearly instead of silently falling back to PATH)
    let exe_path = if !cfg.claude_code_custom_path.trim().is_empty() {
        let custom = PathBuf::from(cfg.claude_code_custom_path.trim());
        if !custom.exists() {
            return LaunchResult {
                launched: false,
                target: ActionMode::Code,
                command_summary: custom.display().to_string(),
                pid: None,
                install_guidance: None,
                error: Some(format!(
                    "配置的 Claude Code 自定义路径不存在：{}",
                    custom.display()
                )),
            };
        }
        custom
    } else if let Some(detected) = detect_claude_code(cfg) {
        detected
    } else {
        return LaunchResult {
            launched: false,
            target: ActionMode::Code,
            command_summary: "claude（未安装）".into(),
            pid: None,
            install_guidance: Some(CLAUDE_CODE_INSTALL_GUIDANCE.to_string()),
            error: Some("当前 Windows 电脑未找到 Claude Code 可执行文件。".into()),
        };
    };

    let workdir = opts
        .workdir_override
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            let w = cfg.claude_code_workdir.trim();
            (!w.is_empty()).then_some(w)
        })
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .unwrap_or_else(|| {
            std::env::current_dir()
                .or_else(|_| dirs::home_dir().ok_or_else(|| std::io::Error::other("no home")))
                .unwrap_or_else(|_| PathBuf::from("."))
        });

    let mut args = cfg.claude_code_args.clone();
    args.extend(opts.extra_args.iter().cloned());

    let port = if opts.mixed_port > 0 {
        opts.mixed_port
    } else {
        cfg.mixed_port_override.unwrap_or(7897)
    };
    let proxy_url = format!("http://127.0.0.1:{}", port);

    let summary = format!(
        "{} {}（工作目录：{}，隔离代理：{}）",
        exe_path.display(),
        args.join(" "),
        workdir.display(),
        if cfg.claude_code_inject_proxy {
            proxy_url.as_str()
        } else {
            "未启用"
        }
    );

    let mut cmd = if opts.inherit_terminal {
        let is_cmd = exe_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
            .unwrap_or(false);
        if is_cmd {
            let mut c = Command::new("cmd.exe");
            c.arg("/C").arg(&exe_path).args(&args);
            c
        } else {
            let mut c = Command::new(&exe_path);
            c.args(&args);
            c
        }
    } else {
        // From GUI: open a fresh dedicated PowerShell console (`CREATE_NEW_CONSOLE` + `-NoProfile`)
        // using UTF-16LE Base64 `-EncodedCommand` so non-ASCII/CJK paths, quotes, and special characters
        // are preserved verbatim without raw `-Command` interpolation or `$PROFILE` interference.
        let encoded = build_powershell_launch_encoded_command(&exe_path, &args);
        let mut c = Command::new("powershell.exe");
        c.args([
            "-NoProfile",
            "-NoLogo",
            "-NoExit",
            "-EncodedCommand",
            &encoded,
        ]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NEW_CONSOLE: u32 = 0x00000010;
            c.creation_flags(CREATE_NEW_CONSOLE);
        }
        c
    };

    cmd.current_dir(&workdir);
    apply_isolated_claude_code_env(&mut cmd, cfg, &proxy_url);

    if opts.inherit_terminal {
        match cmd.status() {
            Ok(st) => LaunchResult {
                launched: st.success(),
                target: ActionMode::Code,
                command_summary: summary,
                pid: None,
                install_guidance: None,
                error: if st.success() {
                    None
                } else {
                    Some(match st.code() {
                        Some(code) => format!("Claude Code 异常退出（退出码：{}）", code),
                        None => "Claude Code 被异常终止".to_string(),
                    })
                },
            },
            Err(e) => LaunchResult {
                launched: false,
                target: ActionMode::Code,
                command_summary: summary,
                pid: None,
                install_guidance: None,
                error: Some(format!("启动 Claude Code 失败：{}", e)),
            },
        }
    } else {
        match cmd.spawn() {
            Ok(child) => LaunchResult {
                launched: true,
                target: ActionMode::Code,
                command_summary: summary,
                pid: Some(child.id()),
                install_guidance: None,
                error: None,
            },
            Err(e) => LaunchResult {
                launched: false,
                target: ActionMode::Code,
                command_summary: summary,
                pid: None,
                install_guidance: None,
                error: Some(format!("启动 Claude Code 终端窗口失败：{}", e)),
            },
        }
    }
}

/// Escape a string for safe inclusion inside a PowerShell single-quoted literal `'...'`.
/// Doubles ASCII `'` as well as Unicode smart single quotes treated as delimiters by PowerShell 5.1.
fn escape_ps_single_quoted(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => {
                out.push(ch);
                out.push(ch);
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Build the PowerShell invocation script used by the GUI Claude Code console launcher.
pub fn build_powershell_launch_script(exe_path: &Path, args: &[String]) -> String {
    let escaped_exe = escape_ps_single_quoted(&exe_path.to_string_lossy());
    let escaped_args = args
        .iter()
        .map(|a| format!("'{}'", escape_ps_single_quoted(a)))
        .collect::<Vec<_>>()
        .join(" ");
    let encoding_prelude =
        "try { [Console]::InputEncoding = [System.Text.Encoding]::UTF8; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}";
    if escaped_args.is_empty() {
        format!("{}; & '{}'", encoding_prelude, escaped_exe)
    } else {
        format!("{}; & '{}' {}", encoding_prelude, escaped_exe, escaped_args)
    }
}

/// Encode the GUI Claude Code PowerShell launch script as UTF-16LE Base64 for `-EncodedCommand`.
pub fn build_powershell_launch_encoded_command(exe_path: &Path, args: &[String]) -> String {
    let script = build_powershell_launch_script(exe_path, args);
    crate::encode_powershell_command(&script)
}

/// Apply clean isolated proxy environment variables ONLY to the spawned child Command.
pub fn apply_isolated_claude_code_env(cmd: &mut Command, cfg: &AppConfig, proxy_url: &str) {
    if cfg.claude_code_inject_proxy {
        for key in [
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            cmd.env(key, proxy_url);
        }
        cmd.env("NO_PROXY", "localhost,127.0.0.1,::1");
        cmd.env("no_proxy", "localhost,127.0.0.1,::1");
    }

    if cfg.claude_code_strip_bad_env {
        if let Ok(base) = std::env::var("ANTHROPIC_BASE_URL") {
            if !base.trim().is_empty() && !is_official_anthropic_url(&base) {
                cmd.env_remove("ANTHROPIC_BASE_URL");
                cmd.env_remove("ANTHROPIC_AUTH_TOKEN");
                cmd.env_remove("ANTHROPIC_CUSTOM_HEADERS");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_claude_code_returns_install_guidance() {
        let cfg = AppConfig {
            claude_code_custom_path: r"Z:\nonexistent\claude-does-not-exist.exe".into(),
            ..Default::default()
        };
        let detected = detect_claude_code(&cfg);
        assert_ne!(
            detected.as_deref(),
            Some(std::path::Path::new(
                r"Z:\nonexistent\claude-does-not-exist.exe"
            ))
        );
        assert!(CLAUDE_CODE_INSTALL_GUIDANCE.contains("claude.ai/install.ps1"));
        assert!(CLAUDE_CODE_INSTALL_GUIDANCE.contains("Anthropic.ClaudeCode"));
    }

    fn decode_base64(input: &str) -> Vec<u8> {
        fn val(b: u8) -> u8 {
            match b {
                b'A'..=b'Z' => b - b'A',
                b'a'..=b'z' => b - b'a' + 26,
                b'0'..=b'9' => b - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => panic!("invalid base64 byte: {}", b),
            }
        }
        let bytes = input.as_bytes();
        assert_eq!(bytes.len() % 4, 0);
        let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
        for chunk in bytes.chunks(4) {
            let a = val(chunk[0]) as u32;
            let b = val(chunk[1]) as u32;
            let c = if chunk[2] == b'=' {
                0
            } else {
                val(chunk[2]) as u32
            };
            let d = if chunk[3] == b'=' {
                0
            } else {
                val(chunk[3]) as u32
            };
            let n = (a << 18) | (b << 12) | (c << 6) | d;
            out.push(((n >> 16) & 0xff) as u8);
            if chunk[2] != b'=' {
                out.push(((n >> 8) & 0xff) as u8);
            }
            if chunk[3] != b'=' {
                out.push((n & 0xff) as u8);
            }
        }
        out
    }

    #[test]
    fn powershell_encoded_launch_command_preserves_cjk_quotes_and_special_chars() {
        let exe = Path::new(r"D:\工具箱\Claude's 🇯🇵 目录\claude.exe");
        let args = vec![
            "--prompt".to_string(),
            r#"say "hello" & $env:PATH; it's fine | 东京家宽"#.to_string(),
            "smart’quote".to_string(),
        ];

        let script = build_powershell_launch_script(exe, &args);
        let encoded = build_powershell_launch_encoded_command(exe, &args);

        assert!(!encoded.is_empty());
        assert_eq!(encoded.len() % 4, 0);

        let raw = decode_base64(&encoded);
        let (pairs, rem) = raw.as_chunks::<2>();
        assert!(rem.is_empty());
        let u16s: Vec<u16> = pairs.iter().map(|&pair| u16::from_le_bytes(pair)).collect();
        let decoded = String::from_utf16(&u16s).expect("valid UTF-16LE");
        assert_eq!(decoded, script);
        assert!(decoded.contains(r"& 'D:\工具箱\Claude''s 🇯🇵 目录\claude.exe'"));
        assert!(decoded.contains(r#"'say "hello" & $env:PATH; it''s fine | 东京家宽'"#));
        assert!(decoded.contains("'smart’’quote'"));
    }

    #[cfg(windows)]
    #[test]
    fn powershell_encoded_launch_command_executes_cjk_path_and_special_args_verbatim() {
        let dir =
            std::env::temp_dir().join(format!("cpf-ps-enc-中文-'test'-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let stub = dir.join("echo_args.ps1");
        let out_file = dir.join("captured_args.txt");

        std::fs::write(
            &stub,
            format!(
                "\u{feff}param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Rest)\r\n[IO.File]::WriteAllLines('{}', $Rest, [Text.Encoding]::UTF8)\r\n",
                escape_ps_single_quoted(&out_file.to_string_lossy())
            ),
        )
        .unwrap();

        let args = vec![
            "--model".to_string(),
            "claude-opus".to_string(),
            r#"东京家宽 & $env:USERNAME; "quoted" it's ok"#.to_string(),
        ];
        let encoded = build_powershell_launch_encoded_command(&stub, &args);

        let output = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NoLogo",
                "-ExecutionPolicy",
                "Bypass",
                "-EncodedCommand",
                &encoded,
            ])
            .output()
            .expect("run powershell -EncodedCommand");
        assert!(
            output.status.success(),
            "powershell failed: stdout={}, stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );

        let content = std::fs::read_to_string(&out_file).unwrap();
        let lines: Vec<&str> = content.trim_start_matches('\u{feff}').lines().collect();
        assert_eq!(lines.len(), 3, "lines={:?}", lines);
        assert_eq!(lines[0], "--model");
        assert_eq!(lines[1], "claude-opus");
        assert_eq!(lines[2], r#"东京家宽 & $env:USERNAME; "quoted" it's ok"#);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
