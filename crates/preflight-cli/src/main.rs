use anyhow::{anyhow, Result};
use clap::error::{ContextKind, ErrorKind};
use clap::{
    Arg, ArgAction, Command, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum,
};
use preflight_core::config::{AppConfig, WhitelistNode};
use preflight_core::launcher::{launch_client, LaunchOptions};
use preflight_core::sentinel::run_sentinel_loop;
use preflight_core::state::PersistentState;
use preflight_core::types::{
    ActionMode, PolicyProfile, PreflightReport, RiskTier, SafeSnapshot, Severity, Verdict,
};
use preflight_core::{
    fetch_live_mihomo_groups, manual_close_connections, manual_flush_dns, manual_kill_claude,
    manual_switch_node, run_inspection_only, run_preflight,
};
use std::io::{self, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliProfile {
    Strict,
    Paranoid,
}

impl From<CliProfile> for PolicyProfile {
    fn from(v: CliProfile) -> Self {
        match v {
            CliProfile::Strict => PolicyProfile::Strict,
            CliProfile::Paranoid => PolicyProfile::Paranoid,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTarget {
    Desktop,
    Code,
}

impl From<CliTarget> for ActionMode {
    fn from(v: CliTarget) -> Self {
        match v {
            CliTarget::Desktop => ActionMode::Desktop,
            CliTarget::Code => ActionMode::Code,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "claude-preflight-cli",
    version,
    about = "Claude Desktop 与 Claude Code 启动前合规、路由分流与网络卫生自检工具",
    disable_help_flag = true,
    disable_version_flag = true,
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 执行启动前环境自检（默认纯只读；传入 --auto-heal 可触发自动修复）
    Check {
        /// 策略档位（可选值：strict=严格分层，paranoid=偏执锁定）
        #[arg(long, value_enum, value_name = "策略档位", hide_possible_values = true)]
        profile: Option<CliProfile>,
        /// 发现可修复问题时自动执行修复流程
        #[arg(long, default_value_t = false)]
        auto_heal: bool,
        /// 全绿通过时保存为安全基线快照
        #[arg(long, default_value_t = false)]
        save_snapshot: bool,
        /// 以 JSON 格式输出完整报告
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// 执行全量检查与自动修复流程（不启动客户端）
    Heal {
        /// 策略档位（可选值：strict=严格分层，paranoid=偏执锁定）
        #[arg(long, value_enum, value_name = "策略档位", hide_possible_values = true)]
        profile: Option<CliProfile>,
        /// 以 JSON 格式输出完整报告
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// 执行启动前自检（默认开启自动修复）并启动 Claude Desktop 或 Claude Code
    Launch {
        /// 目标客户端（可选值：desktop=桌面版，code=终端版）
        #[arg(value_enum, value_name = "目标客户端", hide_possible_values = true)]
        target: CliTarget,
        /// 策略档位（可选值：strict=严格分层，paranoid=偏执锁定）
        #[arg(long, value_enum, value_name = "策略档位", hide_possible_values = true)]
        profile: Option<CliProfile>,
        /// 本次启动强制开启自动修复（即使 config.toml 中关闭了 auto_heal_enabled）
        #[arg(long, default_value_t = false, conflicts_with = "no_heal")]
        auto_heal: bool,
        /// 本次启动跳过自动修复（即使 config.toml 中开启了 auto_heal_enabled）
        #[arg(long, default_value_t = false, conflicts_with = "auto_heal")]
        no_heal: bool,
        /// 遇到黄灯软警告时直接确认放行（绝不会绕过硬红灯拦截）
        #[arg(short = 'y', long = "confirm", default_value_t = false)]
        confirm_yellow: bool,
        /// Claude Code 工作目录
        #[arg(long, value_name = "工作目录")]
        workdir: Option<String>,
        /// 启动后持续运行会话哨兵监控
        #[arg(long, default_value_t = false)]
        sentinel: bool,
        /// 以 JSON 格式输出报告与启动结果
        #[arg(long, default_value_t = false)]
        json: bool,
        /// 在 `--` 之后透传给 Claude Code 的额外参数
        #[arg(last = true, value_name = "透传参数")]
        extra_args: Vec<String>,
    },
    /// 列出本机 Mihomo 实时策略组与代理节点
    Nodes {
        /// 显示所有类型的策略组（包含非手动选择组）
        #[arg(long, default_value_t = false)]
        all: bool,
        /// 以 JSON 格式输出
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// 手动切换 Mihomo 手动选择策略组到指定节点
    Switch {
        /// 策略组名称
        #[arg(value_name = "策略组")]
        group: String,
        /// 目标节点名称
        #[arg(value_name = "节点")]
        node: String,
        /// 不自动对齐上级 AI 策略组链
        #[arg(long, default_value_t = false)]
        no_align: bool,
    },
    /// 手动终止残留的 Claude 进程并关闭活跃的 Anthropic 连接
    Kill,
    /// 刷新 Windows DNS 解析缓存（ipconfig /flushdns）
    FlushDns,
    /// 启动持续会话哨兵监控
    Sentinel {
        /// 策略档位（可选值：strict=严格分层，paranoid=偏执锁定）
        #[arg(long, value_enum, value_name = "策略档位", hide_possible_values = true)]
        profile: Option<CliProfile>,
        /// 巡检轮询间隔（秒，最小 5 秒）
        #[arg(long, value_name = "秒数")]
        interval: Option<u64>,
    },
    /// 查看上次已验证安全快照与近期审计历史
    History {
        /// 最多显示的历史条数（默认：15）
        #[arg(
            long,
            default_value_t = 15,
            value_name = "数量",
            hide_default_value = true
        )]
        limit: usize,
        /// 以 JSON 格式输出
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// 查看或修改配置项
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// 显示本帮助信息或指定子命令的帮助
    Help {
        /// 要查看帮助的子命令名称（例如 check、launch、config show）
        #[arg(value_name = "子命令名")]
        subcommand: Vec<String>,
    },
}

#[derive(Debug, Subcommand)]
enum ConfigAction {
    /// 显示当前配置（敏感密钥已脱敏）
    Show,
    /// 输出配置文件完整路径
    Path,
    /// 设置默认策略档位
    SetProfile {
        /// 策略档位（可选值：strict=严格分层，paranoid=偏执锁定）
        #[arg(value_enum, value_name = "策略档位", hide_possible_values = true)]
        profile: CliProfile,
    },
    /// 添加节点到自动修复有序白名单
    AddWhitelist {
        /// Mihomo 手动选择策略组名称
        #[arg(value_name = "策略组")]
        group: String,
        /// 目标节点名称
        #[arg(value_name = "节点")]
        node: String,
    },
    /// 清空自动修复节点白名单
    ClearWhitelist,
    /// 设置可选 IP 情报源 API 密钥
    SetApiKey {
        /// 情报源名称（可选值：ipqs | abuseipdb | ipinfo | ipapi）
        #[arg(value_name = "情报源")]
        provider: String,
        /// API 密钥或令牌内容（传空字符串 "" 可清除）
        #[arg(value_name = "密钥")]
        value: String,
    },
    /// 设置 Claude Desktop 自定义可执行文件路径
    SetDesktopPath {
        /// Claude Desktop 可执行文件完整路径（传 "" 恢复自动探测）
        #[arg(value_name = "路径")]
        path: String,
    },
    /// 设置 Claude Code 自定义可执行文件路径
    SetCodePath {
        /// Claude Code 可执行文件完整路径（传 "" 恢复自动探测）
        #[arg(value_name = "路径")]
        path: String,
    },
    /// 配置或清除 Mihomo 控制器覆盖地址（命名管道或主机:端口；传 "" 清除覆盖）
    SetEndpoint {
        /// Mihomo 控制器地址（例如 \\.\pipe\verge-mihomo-* 或 127.0.0.1:9097，传 "" 清除覆盖）
        #[arg(value_name = "控制器地址")]
        endpoint: String,
    },
}

fn localize_usage_text(raw: &str) -> String {
    raw.replacen("Usage: ", "用法：", 1)
        .replacen("Usage:", "用法：", 1)
        .replace("[OPTIONS]", "[选项]")
        .replace("[COMMAND]", "[子命令]")
        .replace("<COMMAND>", "<子命令>")
}

fn localize_command(cmd: Command, is_root: bool, prefix: &str) -> Command {
    let has_subcommands = cmd.has_subcommands();
    let has_positionals = cmd.get_positionals().next().is_some();

    let mut template = String::from("{about-with-newline}\n用法：{usage}\n");
    if has_positionals {
        template.push_str("\n参数：\n{positionals}\n");
    }
    if has_subcommands {
        template.push_str("\n子命令：\n{subcommands}\n");
    }
    template.push_str("\n选项：\n{options}");

    let mut cmd = cmd
        .disable_help_flag(true)
        .disable_help_subcommand(true)
        .help_template(template)
        .arg(
            Arg::new("help")
                .short('h')
                .long("help")
                .action(ArgAction::Help)
                .help("显示帮助信息"),
        );

    if has_subcommands {
        cmd = cmd.subcommand_value_name("子命令");
    }

    if is_root {
        cmd = cmd.disable_version_flag(true).arg(
            Arg::new("version")
                .short('V')
                .long("version")
                .action(ArgAction::Version)
                .help("显示版本信息"),
        );
    }

    let sub_names: Vec<String> = cmd
        .get_subcommands()
        .map(|s| s.get_name().to_string())
        .collect();
    for name in sub_names {
        let sub_prefix = format!("{} {}", prefix, name);
        cmd = cmd.mut_subcommand(&name, |sub| localize_command(sub, false, &sub_prefix));
    }

    let raw_usage = cmd.render_usage().to_string();
    let usage_body = raw_usage
        .strip_prefix("Usage: ")
        .or_else(|| raw_usage.strip_prefix("Usage:"))
        .unwrap_or(&raw_usage)
        .trim();
    let cmd_name = cmd.get_name().to_string();
    let prefixed_usage = if !is_root {
        if let Some(rest) = usage_body.strip_prefix(&cmd_name) {
            format!("{}{}", prefix, rest)
        } else {
            usage_body.to_string()
        }
    } else {
        usage_body.to_string()
    };
    let localized_usage = localize_usage_text(&prefixed_usage);
    cmd.override_usage(localized_usage)
}

fn build_cli() -> Command {
    let root = Cli::command();
    let root_name = root.get_name().to_string();
    localize_command(root, true, &root_name)
}

fn format_clap_error_zh(err: &clap::Error) -> String {
    let invalid_arg = err
        .get(ContextKind::InvalidArg)
        .map(|v| v.to_string())
        .unwrap_or_default();
    let invalid_sub = err
        .get(ContextKind::InvalidSubcommand)
        .map(|v| v.to_string())
        .unwrap_or_default();
    let invalid_val = err
        .get(ContextKind::InvalidValue)
        .map(|v| v.to_string())
        .unwrap_or_default();
    let valid_vals = err
        .get(ContextKind::ValidValue)
        .map(|v| v.to_string())
        .unwrap_or_default();
    let prior_arg = err
        .get(ContextKind::PriorArg)
        .map(|v| v.to_string())
        .unwrap_or_default();
    let valid_vals_zh = valid_vals.replace(", ", "、");
    let invalid_arg_zh = invalid_arg.replace(", ", "、");
    let usage = {
        let ctx_usage = err
            .get(ContextKind::Usage)
            .map(|v| v.to_string())
            .unwrap_or_default();
        if !ctx_usage.is_empty() {
            ctx_usage
        } else {
            err.to_string()
                .lines()
                .find(|l| l.starts_with("用法：") || l.starts_with("Usage:"))
                .unwrap_or_default()
                .to_string()
        }
    };

    let headline = match err.kind() {
        ErrorKind::UnknownArgument => format!("未知参数：{}", invalid_arg),
        ErrorKind::InvalidSubcommand => format!("未知子命令：{}", invalid_sub),
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => {
            if invalid_val.is_empty() {
                if valid_vals_zh.is_empty() {
                    format!("参数 {} 缺少取值", invalid_arg)
                } else {
                    format!("参数 {} 缺少取值（可选值：{}）", invalid_arg, valid_vals_zh)
                }
            } else if valid_vals_zh.is_empty() {
                format!("参数 {} 的取值无效：{}", invalid_arg, invalid_val)
            } else {
                format!(
                    "参数 {} 的取值无效：{}（可选值：{}）",
                    invalid_arg, invalid_val, valid_vals_zh
                )
            }
        }
        ErrorKind::MissingRequiredArgument => format!("缺少必需参数：{}", invalid_arg_zh),
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            "缺少必需的子命令或参数".to_string()
        }
        ErrorKind::ArgumentConflict => {
            if prior_arg.is_empty() {
                format!("参数冲突：{}", invalid_arg)
            } else {
                format!("参数 {} 与 {} 不能同时使用", invalid_arg, prior_arg)
            }
        }
        ErrorKind::TooManyValues => format!("参数 {} 提供了过多的值", invalid_arg),
        ErrorKind::TooFewValues => format!("参数 {} 提供的值不足", invalid_arg),
        ErrorKind::WrongNumberOfValues => format!("参数 {} 的取值数量不正确", invalid_arg),
        ErrorKind::NoEquals => format!("参数 {} 需要使用 '=' 指定值", invalid_arg),
        _ => "命令行参数解析失败".to_string(),
    };

    let mut out = format!("[参数错误] {}", headline);
    if !usage.is_empty() {
        let localized_usage = localize_usage_text(&usage);
        out.push_str(&format!("\n\n{}", localized_usage));
    }
    out.push_str("\n\n如需查看详细用法，请运行 '--help'。");
    out
}

fn render_help_for_path(path: &[String]) -> Result<String> {
    let mut root = build_cli();
    let mut target: &mut Command = &mut root;
    for seg in path {
        target = target
            .find_subcommand_mut(seg)
            .ok_or_else(|| anyhow!("未知子命令：{}", seg))?;
    }
    let mut buf = Vec::new();
    target.write_long_help(&mut buf)?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

#[tokio::main]
async fn main() -> ExitCode {
    let matches = match build_cli().try_get_matches() {
        Ok(m) => m,
        Err(err) => match err.kind() {
            ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
                print!("{}", err);
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("{}", format_clap_error_zh(&err));
                return ExitCode::from(2);
            }
        },
    };

    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("{}", format_clap_error_zh(&err));
            return ExitCode::from(2);
        }
    };

    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            eprintln!("[错误] {:#}", err);
            ExitCode::from(1)
        }
    }
}

async fn run(cli: Cli) -> Result<ExitCode> {
    let mut cfg = AppConfig::load()?;
    let mut state = PersistentState::load()?;

    let cmd = cli.command.unwrap_or(Commands::Check {
        profile: None,
        auto_heal: false,
        save_snapshot: false,
        json: false,
    });

    match cmd {
        Commands::Check {
            profile,
            auto_heal,
            save_snapshot,
            json,
        } => {
            let prof = profile.map(Into::into).unwrap_or(cfg.policy_profile);
            let report = if auto_heal {
                run_preflight(&cfg, &state, prof, ActionMode::CheckOnly, true, None).await
            } else {
                run_inspection_only(&cfg, &state, prof, ActionMode::CheckOnly, None).await
            };

            if save_snapshot || auto_heal {
                state.record_report(&report, report.verdict == Verdict::Green);
                let _ = state.save();
            }

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_report(&report);
            }
            Ok(verdict_exit_code(report.verdict))
        }

        Commands::Heal { profile, json } => {
            let prof = profile.map(Into::into).unwrap_or(cfg.policy_profile);
            let report = run_preflight(&cfg, &state, prof, ActionMode::CheckOnly, true, None).await;
            state.record_report(&report, report.verdict == Verdict::Green);
            let _ = state.save();

            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_report(&report);
            }
            Ok(verdict_exit_code(report.verdict))
        }

        Commands::Launch {
            target,
            profile,
            auto_heal,
            no_heal,
            confirm_yellow,
            workdir,
            sentinel,
            json,
            extra_args,
        } => {
            let prof = profile.map(Into::into).unwrap_or(cfg.policy_profile);
            let action_mode: ActionMode = target.into();
            let should_heal = resolve_launch_auto_heal(auto_heal, no_heal, cfg.auto_heal_enabled);
            let report = run_preflight(&cfg, &state, prof, action_mode, should_heal, None).await;

            if !json {
                print_report(&report);
            }

            let allow_launch = match report.verdict {
                Verdict::Green => true,
                Verdict::Red => {
                    if !json {
                        eprintln!("\n[已拦截] 存在硬红灯阻断 — 拒绝启动（禁止强制绕过）。");
                    }
                    false
                }
                Verdict::Yellow => {
                    if !report.can_force_launch {
                        false
                    } else if confirm_yellow {
                        true
                    } else if json {
                        false
                    } else {
                        prompt_yellow_confirm(&report)?
                    }
                }
            };

            if !allow_launch {
                state.record_report(&report, false);
                let _ = state.save();
                if json {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                }
                return Ok(verdict_exit_code(report.verdict));
            }

            state.record_report(&report, report.verdict == Verdict::Green);
            let _ = state.save();

            let enable_sentinel = sentinel || cfg.session_sentinel_enabled;
            let launch_opts = LaunchOptions {
                workdir_override: workdir,
                extra_args,
                inherit_terminal: matches!(action_mode, ActionMode::Code)
                    && !enable_sentinel
                    && !json,
                mixed_port: report.network.mixed_port,
            };
            let launch_res = launch_client(&cfg, action_mode, &launch_opts);

            if json {
                let out = serde_json::json!({
                    "report": report,
                    "launch": launch_res,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else if launch_res.launched {
                println!("\n[已启动] {}", launch_res.command_summary);
            } else {
                eprintln!(
                    "\n[启动失败] {}",
                    launch_res.error.as_deref().unwrap_or("未知启动失败原因")
                );
                if let Some(guide) = &launch_res.install_guidance {
                    eprintln!("\n{}\n", guide);
                }
                return Ok(ExitCode::from(1));
            }

            if enable_sentinel {
                let sentinel_baseline = state.last_safe_snapshot.clone().or_else(|| {
                    Some(SafeSnapshot {
                        timestamp: report.timestamp,
                        exit_ip: report.ip_check.anthropic_exit_ip.clone()?,
                        country_code: report.ip_check.anthropic_country.clone()?,
                        asn: report.ip_check.anthropic_asn,
                        org: report.ip_check.anthropic_org.clone(),
                        selector_group: report.routing.primary_selector_group.clone(),
                        selected_node: report.routing.primary_selected_node.clone(),
                        leaf_node: report.routing.primary_leaf_node.clone(),
                        purity_score: report.ip_check.purity_score,
                    })
                });
                if !json {
                    println!(
                        "\n[哨兵] 持续监控已启动（{}模式，每 {} 秒巡检一次）。按 Ctrl+C 停止。",
                        profile_cn(prof),
                        cfg.sentinel_interval_secs
                    );
                }
                let stop = Arc::new(AtomicBool::new(false));
                let stop_c = stop.clone();
                tokio::spawn(async move {
                    let _ = tokio::signal::ctrl_c().await;
                    stop_c.store(true, Ordering::Relaxed);
                });
                let cb = Arc::new(|alert: preflight_core::types::SentinelAlert| {
                    eprintln!(
                        "[哨兵 {}] {} — {}",
                        severity_cn(alert.severity),
                        alert.title,
                        alert.message
                    );
                });
                run_sentinel_loop(cfg, prof, sentinel_baseline, stop, Some(cb)).await;
            }

            Ok(ExitCode::SUCCESS)
        }

        Commands::Nodes { all, json } => {
            let live = fetch_live_mihomo_groups(&cfg).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&live)?);
                return Ok(ExitCode::SUCCESS);
            }
            print!("{}", format_nodes_text(&live, all));
            Ok(ExitCode::SUCCESS)
        }

        Commands::Switch {
            group,
            node,
            no_align,
        } => {
            let msg = manual_switch_node(&cfg, &group, &node, !no_align).await?;
            println!("[成功] {}", msg);
            Ok(ExitCode::SUCCESS)
        }

        Commands::Kill => {
            let ks = manual_kill_claude();
            let pid_list = ks
                .pids
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join("、");
            println!(
                "[终止进程] 已终止 {}/{} 个残留 Claude 进程（PID：{}）",
                ks.killed,
                ks.attempted,
                if pid_list.is_empty() {
                    "无"
                } else {
                    &pid_list
                }
            );
            match manual_close_connections(&cfg).await {
                Ok(cs) => println!(
                    "[连接清理] 已关闭 {}/{} 条活跃 Anthropic 连接",
                    cs.closed, cs.matched
                ),
                Err(e) => eprintln!("[连接清理] 已跳过（Mihomo 连接失败：{}）", e),
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::FlushDns => {
            let msg = manual_flush_dns().await?;
            println!("[DNS] {}", msg);
            Ok(ExitCode::SUCCESS)
        }

        Commands::Sentinel { profile, interval } => {
            let prof = profile.map(Into::into).unwrap_or(cfg.policy_profile);
            if let Some(secs) = interval {
                cfg.sentinel_interval_secs = secs.max(5);
            }
            println!(
                "[哨兵] 正在运行（{}模式，每 {} 秒巡检一次，偏执模式自动止损={}）。按 Ctrl+C 停止。",
                profile_cn(prof),
                cfg.sentinel_interval_secs,
                if cfg.sentinel_auto_kill_in_paranoid {
                    "开启"
                } else {
                    "关闭"
                }
            );
            let stop = Arc::new(AtomicBool::new(false));
            let stop_c = stop.clone();
            tokio::spawn(async move {
                let _ = tokio::signal::ctrl_c().await;
                stop_c.store(true, Ordering::Relaxed);
            });
            let cb = Arc::new(|alert: preflight_core::types::SentinelAlert| {
                eprintln!(
                    "[哨兵 {} {}] {} — {}",
                    severity_cn(alert.severity),
                    alert
                        .timestamp
                        .with_timezone(&chrono::Local)
                        .format("%H:%M:%S"),
                    alert.title,
                    alert.message
                );
            });
            run_sentinel_loop(cfg, prof, state.last_safe_snapshot, stop, Some(cb)).await;
            Ok(ExitCode::SUCCESS)
        }

        Commands::History { limit, json } => {
            if json {
                println!("{}", serde_json::to_string_pretty(&state)?);
                return Ok(ExitCode::SUCCESS);
            }
            print!("{}", format_history_text(&state, limit));
            Ok(ExitCode::SUCCESS)
        }

        Commands::Help { subcommand } => {
            let text = render_help_for_path(&subcommand)?;
            print!("{}", text);
            Ok(ExitCode::SUCCESS)
        }

        Commands::Config { action } => match action {
            ConfigAction::Show => {
                let mut redacted = cfg.clone();
                if !redacted.api_keys.ipqs_api_key.is_empty() {
                    redacted.api_keys.ipqs_api_key = "<已配置>".into();
                }
                if !redacted.api_keys.abuseipdb_api_key.is_empty() {
                    redacted.api_keys.abuseipdb_api_key = "<已配置>".into();
                }
                if !redacted.api_keys.ipinfo_token.is_empty() {
                    redacted.api_keys.ipinfo_token = "<已配置>".into();
                }
                if !redacted.api_keys.ipapi_is_key.is_empty() {
                    redacted.api_keys.ipapi_is_key = "<已配置>".into();
                }
                if !redacted.mihomo_secret_override.is_empty() {
                    redacted.mihomo_secret_override = "<已配置>".into();
                }
                println!("{}", toml::to_string_pretty(&redacted)?);
                Ok(ExitCode::SUCCESS)
            }
            ConfigAction::Path => {
                println!("{}", AppConfig::default_config_path().display());
                Ok(ExitCode::SUCCESS)
            }
            ConfigAction::SetProfile { profile } => {
                cfg.policy_profile = profile.into();
                cfg.save()?;
                println!(
                    "[成功] 默认策略档位已设置为：{}",
                    profile_cn(cfg.policy_profile)
                );
                Ok(ExitCode::SUCCESS)
            }
            ConfigAction::AddWhitelist { group, node } => {
                let entry = WhitelistNode { group, node };
                if !cfg.whitelist_nodes.contains(&entry) {
                    cfg.whitelist_nodes.push(entry);
                    cfg.save()?;
                }
                println!(
                    "[成功] 白名单当前共有 {} 个节点。",
                    cfg.whitelist_nodes.len()
                );
                Ok(ExitCode::SUCCESS)
            }
            ConfigAction::ClearWhitelist => {
                cfg.whitelist_nodes.clear();
                cfg.save()?;
                println!("[成功] 已清空节点白名单。");
                Ok(ExitCode::SUCCESS)
            }
            ConfigAction::SetApiKey { provider, value } => {
                match provider.to_lowercase().as_str() {
                    "ipqs" => cfg.api_keys.ipqs_api_key = value,
                    "abuseipdb" => cfg.api_keys.abuseipdb_api_key = value,
                    "ipinfo" => cfg.api_keys.ipinfo_token = value,
                    "ipapi" | "ipapi.is" => cfg.api_keys.ipapi_is_key = value,
                    other => return Err(anyhow!("未知的 API 密钥提供商：{}", other)),
                }
                cfg.save()?;
                println!("[成功] 已保存 {} 的 API 密钥。", provider);
                Ok(ExitCode::SUCCESS)
            }
            ConfigAction::SetDesktopPath { path } => {
                cfg.claude_desktop_custom_path = path;
                cfg.save()?;
                println!("[成功] 已更新 Claude Desktop 自定义路径。");
                Ok(ExitCode::SUCCESS)
            }
            ConfigAction::SetCodePath { path } => {
                cfg.claude_code_custom_path = path;
                cfg.save()?;
                println!("[成功] 已更新 Claude Code 自定义路径。");
                Ok(ExitCode::SUCCESS)
            }
            ConfigAction::SetEndpoint { endpoint } => {
                let trimmed = endpoint.trim().to_string();
                cfg.mihomo_endpoint_override = trimmed.clone();
                cfg.save()?;
                if trimmed.is_empty() {
                    println!("[成功] 已清除 Mihomo 控制器覆盖（恢复自动发现）。");
                } else {
                    println!("[成功] 已将 Mihomo 控制器覆盖地址更新为：{}。", trimmed);
                }
                Ok(ExitCode::SUCCESS)
            }
        },
    }
}

fn profile_cn(p: PolicyProfile) -> &'static str {
    match p {
        PolicyProfile::Strict => "严格分层",
        PolicyProfile::Paranoid => "偏执锁定",
    }
}

fn severity_cn(s: Severity) -> &'static str {
    match s {
        Severity::Pass => "通过",
        Severity::Info => "提示",
        Severity::Warn => "警告",
        Severity::Fail => "拦截",
    }
}

fn verdict_short_cn(v: Verdict) -> &'static str {
    match v {
        Verdict::Green => "放行",
        Verdict::Yellow => "警告",
        Verdict::Red => "拦截",
    }
}

fn risk_tier_cn(t: RiskTier) -> &'static str {
    match t {
        RiskTier::Low => "低风险",
        RiskTier::Medium => "中风险",
        RiskTier::High => "高风险",
        RiskTier::Unknown => "未知",
    }
}

fn group_type_cn(t: &str) -> &str {
    match t.to_ascii_lowercase().as_str() {
        "selector" => "手动选择",
        "urltest" => "自动测速",
        "fallback" => "故障转移",
        "loadbalance" => "负载均衡",
        "relay" => "链式代理",
        "direct" => "直连",
        "reject" => "拒绝",
        "rejectdrop" | "reject-drop" => "静默丢弃",
        "pass" => "放行",
        "compatible" => "兼容",
        "unknown" => "未知",
        _ => t,
    }
}

fn proxy_target_cn(name: &str) -> &str {
    preflight_core::mihomo::format_proxy_target_zh(name)
}

fn format_nodes_text(live: &preflight_core::LiveMihomoGroupsResponse, all: bool) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Mihomo {}（{}）| AI 主策略组：{} | 当前出站节点：{}",
        live.version,
        preflight_core::mihomo::format_endpoint_display_zh(&live.endpoint),
        live.primary_anthropic_group
            .as_deref()
            .map(proxy_target_cn)
            .unwrap_or("?"),
        live.primary_leaf_node
            .as_deref()
            .map(proxy_target_cn)
            .unwrap_or("?")
    );
    let _ = writeln!(
        out,
        "推荐手动选择策略组：{}\n",
        live.recommended_group
            .as_deref()
            .map(proxy_target_cn)
            .unwrap_or("?")
    );
    for g in live.groups.iter().filter(|g| all || g.selectable) {
        let _ = writeln!(
            out,
            "=== {} [{}]（当前：{}）===",
            proxy_target_cn(&g.name),
            group_type_cn(&g.group_type),
            g.now.as_deref().map(proxy_target_cn).unwrap_or("-")
        );
        for n in &g.nodes {
            let mark = if g.now.as_deref() == Some(n.name.as_str()) {
                "*"
            } else {
                " "
            };
            let region = n.inferred_region.as_deref().unwrap_or("--");
            let flag = if n.is_restricted_region {
                " [受限地区]"
            } else {
                ""
            };
            let delay = n
                .delay_ms
                .map(|d| format!("{}ms", d))
                .unwrap_or_else(|| "未测速".into());
            let _ = writeln!(
                out,
                "  {} {:<36} [{}] 地区={} 延迟={}{}",
                mark,
                proxy_target_cn(&n.name),
                group_type_cn(&n.node_type),
                region,
                delay,
                flag
            );
        }
    }
    out
}

fn format_local_timestamp(ts: chrono::DateTime<chrono::Utc>) -> String {
    ts.with_timezone(&chrono::Local)
        .format("%Y-%m-%d %H:%M:%S")
        .to_string()
}

fn format_history_text(state: &PersistentState, limit: usize) -> String {
    use std::fmt::Write as _;

    let mut out = String::new();
    let _ = writeln!(out, "=== 上次已验证安全快照 ===");
    if let Some(s) = &state.last_safe_snapshot {
        let asn_str = s
            .asn
            .map(|a| format!("AS{}", a))
            .unwrap_or_else(|| "未知".to_string());
        let _ = writeln!(
            out,
            "  时间：{} | IP：{} ({}) | ASN：{} | 节点：{} | 纯净度：{}/100",
            format_local_timestamp(s.timestamp),
            s.exit_ip,
            s.country_code,
            asn_str,
            s.leaf_node.as_deref().map(proxy_target_cn).unwrap_or("?"),
            s.purity_score
        );
    } else {
        let _ = writeln!(out, "  （尚未记录安全快照）");
    }

    let _ = writeln!(out, "\n=== 近期审计历史（最多显示 {} 条）===", limit);
    for h in state.history.iter().take(limit) {
        let _ = writeln!(
            out,
            "  {} | {} | {} | IP={} ({}) | 纯净度={} | 节点={} | 已修复={}",
            format_local_timestamp(h.timestamp),
            verdict_short_cn(h.verdict),
            profile_cn(h.profile),
            h.exit_ip.as_deref().unwrap_or("?"),
            h.country.as_deref().unwrap_or("?"),
            h.purity_score,
            h.leaf_node.as_deref().map(proxy_target_cn).unwrap_or("?"),
            if h.auto_healed { "是" } else { "否" }
        );
    }
    out
}

fn format_domain_route_line(d: &preflight_core::types::DomainRouteResult) -> String {
    let scope = if d.is_core { "核心" } else { "辅助" };
    let status = if d.is_direct_or_reject || d.is_restricted_node {
        "泄漏"
    } else {
        "正常"
    };
    format!(
        " [{}][{}] {:<28} -> {:<14} => {} ({})",
        scope,
        status,
        d.domain,
        proxy_target_cn(&d.target_group),
        proxy_target_cn(&d.leaf_node),
        d.inferred_region.as_deref().unwrap_or("?")
    )
}

fn heal_action_cn(a: &str) -> &str {
    match a {
        "kill_claude_processes" => "终止残留 Claude 进程",
        "close_anthropic_connections" => "关闭 Anthropic 连接",
        "switch_proxy_node" => "切换代理节点",
        "flush_dns" => "刷新 DNS 缓存",
        "reverify_candidate" => "复检候选节点",
        "rollback_proxy_node" => "回滚代理节点",
        "reverify_full" => "全量环境复检",
        other => other,
    }
}

fn resolve_launch_auto_heal(auto_heal: bool, no_heal: bool, config_default: bool) -> bool {
    if auto_heal {
        true
    } else if no_heal {
        false
    } else {
        config_default
    }
}

fn verdict_exit_code(v: Verdict) -> ExitCode {
    match v {
        Verdict::Green => ExitCode::SUCCESS,
        Verdict::Red => ExitCode::from(1),
        Verdict::Yellow => ExitCode::from(2),
    }
}

fn prompt_yellow_confirm(report: &PreflightReport) -> Result<bool> {
    println!("\n[黄灯软警告] 检测到以下软警告项：");
    for w in &report.warning_reasons {
        println!("  - {}", w);
    }
    print!("确认自行承担风险并继续启动？[y/是/N]：");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(matches!(
        input.trim().to_lowercase().as_str(),
        "y" | "yes" | "是"
    ))
}

fn print_report(r: &PreflightReport) {
    let banner = match r.verdict {
        Verdict::Green => "绿灯放行 - 全部合规",
        Verdict::Yellow => "黄灯警告 - 需手动确认",
        Verdict::Red => "红灯拦截 - 禁止启动",
    };

    println!("========================================================================");
    println!(
        " Claude 启动前安全卫士 | 结论：{} | 策略：{} | 耗时：{} ms",
        banner,
        profile_cn(r.profile),
        r.duration_ms
    );
    println!("========================================================================");

    // Summary Card
    println!(
        " Anthropic 出口：{} ({}, {}) | AS{} {} | 纯净度：{}/100（{}）",
        r.ip_check
            .anthropic_exit_ip
            .as_deref()
            .unwrap_or("探测失败"),
        r.ip_check.anthropic_country.as_deref().unwrap_or("??"),
        r.ip_check.anthropic_colo.as_deref().unwrap_or("?"),
        r.ip_check.anthropic_asn.unwrap_or(0),
        r.ip_check.anthropic_org.as_deref().unwrap_or("?"),
        r.ip_check.purity_score,
        risk_tier_cn(r.ip_check.risk_tier)
    );
    println!(
        " 默认代理出口  ：{} ({}, {}) | IPv6 泄漏：{}",
        r.ip_check.default_exit_ip.as_deref().unwrap_or("?"),
        r.ip_check.default_country.as_deref().unwrap_or("?"),
        r.ip_check.default_colo.as_deref().unwrap_or("?"),
        if r.ip_check.ipv6_leak_detected {
            "是"
        } else {
            "否"
        }
    );
    println!(
        " Mihomo 路由   ：{} -> {}（手动选择组：{}）",
        r.routing
            .primary_anthropic_group
            .as_deref()
            .map(proxy_target_cn)
            .unwrap_or("?"),
        r.routing
            .primary_leaf_node
            .as_deref()
            .map(proxy_target_cn)
            .unwrap_or("?"),
        r.routing
            .primary_selector_group
            .as_deref()
            .map(proxy_target_cn)
            .unwrap_or("?")
    );
    println!(
        " TUN 与系统代理：TUN={} | 混合端口 {}={} | 系统代理={}",
        if r.network.tun_adapter_up {
            "运行中"
        } else {
            "未开启"
        },
        r.network.mixed_port,
        if r.network.mixed_port_listening {
            "正常"
        } else {
            "未监听"
        },
        if r.network.system_proxy_enabled {
            r.network.system_proxy_server.as_deref().unwrap_or("已开启")
        } else {
            "未开启"
        }
    );

    println!("\n--- 全量检查清单 ---");
    for c in &r.checks {
        let tag = match c.severity {
            Severity::Pass => "[通过]",
            Severity::Info => "[提示]",
            Severity::Warn => "[警告]",
            Severity::Fail => "[拦截]",
        };
        println!(" {} {}：{}", tag, c.title, c.summary);
        if let Some(detail) = &c.detail {
            println!("        详情：{}", detail);
        }
        if let Some(rem) = &c.remediation {
            println!("        建议：{}", rem);
        }
    }

    if !r.routing.domains.is_empty() {
        println!("\n--- Anthropic 全域名分流审计表 ---");
        for d in &r.routing.domains {
            println!("{}", format_domain_route_line(d));
        }
    }

    if r.heal_log.triggered {
        println!(
            "\n--- 自动修复审计日志（结果={}，切换尝试={} 次）---",
            if r.heal_log.succeeded {
                "成功"
            } else {
                "未完全通过"
            },
            r.heal_log.attempts
        );
        for s in &r.heal_log.steps {
            println!(
                "  [{}] {} ({}ms) {} -> {}",
                if s.success { "成功" } else { "失败" },
                heal_action_cn(&s.action),
                s.duration_ms,
                s.target.as_deref().unwrap_or("-"),
                s.detail
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_auto_heal_and_no_heal_override_config_and_conflict() {
        assert!(resolve_launch_auto_heal(true, false, false));
        assert!(resolve_launch_auto_heal(true, false, true));
        assert!(!resolve_launch_auto_heal(false, true, true));
        assert!(!resolve_launch_auto_heal(false, true, false));
        assert!(resolve_launch_auto_heal(false, false, true));
        assert!(!resolve_launch_auto_heal(false, false, false));

        let parsed_auto =
            Cli::try_parse_from(["claude-preflight-cli", "launch", "desktop", "--auto-heal"])
                .expect("--auto-heal should parse");
        match parsed_auto.command {
            Some(Commands::Launch {
                auto_heal, no_heal, ..
            }) => {
                assert!(auto_heal);
                assert!(!no_heal);
            }
            other => panic!("unexpected command: {:?}", other),
        }

        let parsed_no =
            Cli::try_parse_from(["claude-preflight-cli", "launch", "code", "--no-heal"])
                .expect("--no-heal should parse");
        match parsed_no.command {
            Some(Commands::Launch {
                auto_heal, no_heal, ..
            }) => {
                assert!(!auto_heal);
                assert!(no_heal);
            }
            other => panic!("unexpected command: {:?}", other),
        }

        // Conflicting flags must be rejected by clap
        let conflict = Cli::try_parse_from([
            "claude-preflight-cli",
            "launch",
            "desktop",
            "--auto-heal",
            "--no-heal",
        ]);
        assert!(conflict.is_err(), "--auto-heal and --no-heal must conflict");
    }

    #[test]
    fn config_set_endpoint_parses_value_and_empty_clear() {
        let set_cmd = Cli::try_parse_from([
            "claude-preflight-cli",
            "config",
            "set-endpoint",
            "http://127.0.0.1:9097",
        ])
        .expect("set-endpoint should parse");
        match set_cmd.command {
            Some(Commands::Config {
                action: ConfigAction::SetEndpoint { endpoint },
            }) => assert_eq!(endpoint, "http://127.0.0.1:9097"),
            other => panic!("unexpected command: {:?}", other),
        }

        let clear_cmd = Cli::try_parse_from(["claude-preflight-cli", "config", "set-endpoint", ""])
            .expect("set-endpoint empty string should parse");
        match clear_cmd.command {
            Some(Commands::Config {
                action: ConfigAction::SetEndpoint { endpoint },
            }) => assert_eq!(endpoint, ""),
            other => panic!("unexpected command: {:?}", other),
        }
    }

    #[test]
    fn cli_help_and_errors_are_fully_localized_in_chinese() {
        let forbidden_tokens = [
            "Usage:",
            "Commands:",
            "Options:",
            "Arguments:",
            "Print help",
            "Print version",
            "Print this message",
            "[possible values:",
            "[default:",
            "[COMMAND]",
            "<COMMAND>",
            "[OPTIONS]",
            "<TARGET>",
            "[EXTRA_ARGS]",
            "<PROFILE>",
            "<WORKDIR>",
            "<GROUP>",
            "<NODE>",
            "<LIMIT>",
            "<INTERVAL>",
            "<PROVIDER>",
            "<VALUE>",
            "<PATH>",
            "<ENDPOINT>",
            "<SUBCOMMAND>",
            "[SUBCOMMAND]",
        ];

        for path in [
            vec![],
            vec!["check".to_string()],
            vec!["heal".to_string()],
            vec!["launch".to_string()],
            vec!["nodes".to_string()],
            vec!["switch".to_string()],
            vec!["kill".to_string()],
            vec!["flush-dns".to_string()],
            vec!["sentinel".to_string()],
            vec!["history".to_string()],
            vec!["help".to_string()],
            vec!["config".to_string()],
            vec!["config".to_string(), "show".to_string()],
            vec!["config".to_string(), "path".to_string()],
            vec!["config".to_string(), "set-profile".to_string()],
            vec!["config".to_string(), "add-whitelist".to_string()],
            vec!["config".to_string(), "clear-whitelist".to_string()],
            vec!["config".to_string(), "set-api-key".to_string()],
            vec!["config".to_string(), "set-desktop-path".to_string()],
            vec!["config".to_string(), "set-code-path".to_string()],
            vec!["config".to_string(), "set-endpoint".to_string()],
        ] {
            let text = render_help_for_path(&path).expect("render help");
            assert!(
                text.contains("用法："),
                "missing Chinese Usage heading for {:?}:\n{}",
                path,
                text
            );
            for forbidden in forbidden_tokens {
                assert!(
                    !text.contains(forbidden),
                    "help for {:?} still contains English '{}':\n{}",
                    path,
                    forbidden,
                    text
                );
            }
        }

        // Verify key Chinese placeholders appear in rendered help
        let root_help = render_help_for_path(&[]).unwrap();
        assert!(root_help.contains("[子命令]"));
        assert!(root_help.contains("选项："));

        let check_help = render_help_for_path(&["check".to_string()]).unwrap();
        assert!(check_help.contains("[选项]"));
        assert!(check_help.contains("<策略档位>"));

        let launch_help = render_help_for_path(&["launch".to_string()]).unwrap();
        assert!(launch_help.contains("[选项]"));
        assert!(launch_help.contains("<目标客户端>"));
        assert!(launch_help.contains("<策略档位>"));
        assert!(launch_help.contains("<工作目录>"));
        assert!(launch_help.contains("<透传参数>"));

        let switch_help = render_help_for_path(&["switch".to_string()]).unwrap();
        assert!(switch_help.contains("[选项]"));
        assert!(switch_help.contains("<策略组>"));
        assert!(switch_help.contains("<节点>"));

        let config_help = render_help_for_path(&["config".to_string()]).unwrap();
        assert!(config_help.contains("<子命令>"));

        // Verify parse error localization across multiple clap error kinds
        for bad_args in [
            vec!["claude-preflight-cli", "--bogus-flag"],
            vec!["claude-preflight-cli", "launch"],
            vec!["claude-preflight-cli", "switch"],
            vec!["claude-preflight-cli", "check", "--profile", "badval"],
            vec!["claude-preflight-cli", "check", "--profile"],
            vec!["claude-preflight-cli", "launch", "desktop", "--workdir"],
            vec!["claude-preflight-cli", "sentinel", "--interval"],
            vec!["claude-preflight-cli", "history", "--limit"],
            vec!["claude-preflight-cli", "config"],
            vec![
                "claude-preflight-cli",
                "launch",
                "desktop",
                "--auto-heal",
                "--no-heal",
            ],
        ] {
            let err = build_cli()
                .try_get_matches_from(bad_args.clone())
                .unwrap_err();
            let zh_err = format_clap_error_zh(&err);
            assert!(
                zh_err.starts_with("[参数错误]"),
                "missing Chinese prefix for {:?}: {}",
                bad_args,
                zh_err
            );
            assert!(
                !zh_err.contains("用法： "),
                "stray space after 用法： for {:?}:\n{}",
                bad_args,
                zh_err
            );
            assert!(
                !zh_err.contains("的取值无效：\n") && !zh_err.contains("的取值无效：（"),
                "empty invalid value wording for {:?}:\n{}",
                bad_args,
                zh_err
            );
            for forbidden in [
                "For more information",
                "Usage:",
                "[OPTIONS]",
                "[COMMAND]",
                "<COMMAND>",
                "<PROFILE>",
                "<TARGET>",
                "<GROUP>",
                "<NODE>",
            ] {
                assert!(
                    !zh_err.contains(forbidden),
                    "error for {:?} leaked English '{}':\n{}",
                    bad_args,
                    forbidden,
                    zh_err
                );
            }
        }

        // Missing option value prints clean "缺少取值" and missing config subcommand includes localized usage
        let missing_workdir = format_clap_error_zh(
            &build_cli()
                .try_get_matches_from(["claude-preflight-cli", "launch", "desktop", "--workdir"])
                .unwrap_err(),
        );
        assert!(missing_workdir.contains("参数 --workdir <工作目录> 缺少取值"));

        let missing_profile = format_clap_error_zh(
            &build_cli()
                .try_get_matches_from(["claude-preflight-cli", "check", "--profile"])
                .unwrap_err(),
        );
        assert!(missing_profile
            .contains("参数 --profile <策略档位> 缺少取值（可选值：strict、paranoid）"));

        let missing_config_sub = format_clap_error_zh(
            &build_cli()
                .try_get_matches_from(["claude-preflight-cli", "config"])
                .unwrap_err(),
        );
        assert!(
            missing_config_sub.contains("用法：claude-preflight-cli config <子命令>"),
            "missing usage on bare `config`: {}",
            missing_config_sub
        );

        // Verify node type mapping covers Pass / RejectDrop / Compatible
        assert_eq!(group_type_cn("Pass"), "放行");
        assert_eq!(group_type_cn("RejectDrop"), "静默丢弃");
        assert_eq!(group_type_cn("Compatible"), "兼容");
    }

    #[test]
    fn history_formats_local_timestamps_without_utc_suffix() {
        use chrono::TimeZone;
        use preflight_core::types::AuditHistoryEntry;

        let ts = chrono::Utc
            .with_ymd_and_hms(2026, 6, 15, 10, 30, 45)
            .single()
            .unwrap();
        let expected_local = ts
            .with_timezone(&chrono::Local)
            .format("%Y-%m-%d %H:%M:%S")
            .to_string();

        let state = PersistentState {
            last_safe_snapshot: Some(SafeSnapshot {
                timestamp: ts,
                exit_ip: "198.51.100.19".into(),
                country_code: "JP".into(),
                asn: Some(64512),
                org: Some("ExampleISP".into()),
                selector_group: Some("🏠 家宽".into()),
                selected_node: Some("🇯🇵 东京家宽 · 01".into()),
                leaf_node: Some("🇯🇵 东京家宽 · 01".into()),
                purity_score: 100,
            }),
            history: vec![AuditHistoryEntry {
                timestamp: ts,
                profile: PolicyProfile::Strict,
                action_mode: ActionMode::CheckOnly,
                verdict: Verdict::Green,
                exit_ip: Some("198.51.100.19".into()),
                country: Some("JP".into()),
                asn: Some(64512),
                leaf_node: Some("DIRECT".into()),
                purity_score: 95,
                auto_healed: false,
                blocking_count: 0,
                warning_count: 0,
            }],
        };

        let rendered = format_history_text(&state, 10);
        assert!(
            !rendered.contains("UTC"),
            "history output must not contain UTC label:\n{}",
            rendered
        );
        assert_eq!(
            rendered.matches(&expected_local).count(),
            2,
            "both snapshot and history entry should use local time '{}':\n{}",
            expected_local,
            rendered
        );
        assert!(
            rendered.contains("节点=直连"),
            "special built-in leaf target DIRECT should render as 中文:\n{}",
            rendered
        );
    }

    #[test]
    fn special_proxy_targets_render_in_chinese_without_altering_custom_nodes() {
        assert_eq!(proxy_target_cn("DIRECT"), "直连");
        assert_eq!(proxy_target_cn("REJECT"), "拒绝");
        assert_eq!(proxy_target_cn("REJECT-DROP"), "静默丢弃");
        assert_eq!(proxy_target_cn("PASS"), "放行");
        assert_eq!(proxy_target_cn("GLOBAL"), "全局");
        assert_eq!(proxy_target_cn("🇯🇵 东京家宽 · 01"), "🇯🇵 东京家宽 · 01");

        let route = preflight_core::types::DomainRouteResult {
            domain: "sentry.io".into(),
            is_core: false,
            matched_rule_index: Some(10),
            matched_rule_type: "Match".into(),
            matched_rule_payload: String::new(),
            target_group: "GLOBAL".into(),
            proxy_chain: vec!["GLOBAL".into(), "DIRECT".into()],
            controllable_selector_group: Some("GLOBAL".into()),
            controllable_selected_node: Some("DIRECT".into()),
            leaf_node: "DIRECT".into(),
            inferred_region: None,
            is_direct_or_reject: true,
            is_restricted_node: false,
        };
        let line = format_domain_route_line(&route);
        assert!(line.contains("全局"), "expected 全局 in line: {}", line);
        assert!(line.contains("直连"), "expected 直连 in line: {}", line);
        assert!(
            !line.contains("GLOBAL") && !line.contains("DIRECT"),
            "must not leak raw GLOBAL/DIRECT in report display: {}",
            line
        );

        let live = preflight_core::LiveMihomoGroupsResponse {
            endpoint: r"pipe:\\.\pipe\verge-mihomo-test".into(),
            version: "v1.19.33".into(),
            recommended_group: Some("GLOBAL".into()),
            primary_anthropic_group: Some("GLOBAL".into()),
            primary_leaf_node: Some("DIRECT".into()),
            groups: vec![
                preflight_core::types::MihomoGroupInfo {
                    name: "广告过滤".into(),
                    group_type: "Selector".into(),
                    selectable: true,
                    now: Some("REJECT".into()),
                    nodes: vec![
                        preflight_core::types::MihomoNodeInfo {
                            name: "REJECT".into(),
                            node_type: "Reject".into(),
                            is_group: false,
                            now: None,
                            delay_ms: None,
                            alive: true,
                            inferred_region: None,
                            is_restricted_region: false,
                        },
                        preflight_core::types::MihomoNodeInfo {
                            name: "PASS".into(),
                            node_type: "Pass".into(),
                            is_group: false,
                            now: None,
                            delay_ms: None,
                            alive: true,
                            inferred_region: None,
                            is_restricted_region: false,
                        },
                    ],
                },
                preflight_core::types::MihomoGroupInfo {
                    name: "GLOBAL".into(),
                    group_type: "Selector".into(),
                    selectable: true,
                    now: Some("DIRECT".into()),
                    nodes: vec![preflight_core::types::MihomoNodeInfo {
                        name: "DIRECT".into(),
                        node_type: "Direct".into(),
                        is_group: false,
                        now: None,
                        delay_ms: None,
                        alive: true,
                        inferred_region: None,
                        is_restricted_region: false,
                    }],
                },
            ],
        };
        let nodes_out = format_nodes_text(&live, true);
        assert!(nodes_out.contains("命名管道 \\\\.\\pipe\\verge-mihomo-test"));
        assert!(nodes_out.contains("推荐手动选择策略组：全局"));
        assert!(nodes_out.contains("=== 广告过滤 [手动选择]（当前：拒绝）==="));
        assert!(nodes_out.contains("=== 全局 [手动选择]（当前：直连）==="));
        for forbidden in ["pipe:", "GLOBAL", "DIRECT", "REJECT", "PASS"] {
            assert!(
                !nodes_out.contains(forbidden),
                "nodes output leaked '{}':\n{}",
                forbidden,
                nodes_out
            );
        }
    }
}
