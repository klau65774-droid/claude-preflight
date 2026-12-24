<div align="center">

# Claude 启动前安全卫士（`claude-preflight`）

**专为 Windows 打造的原生独立启动前合规自检、Mihomo 全域名分流审计、多源 IP 纯净度评估与自动修复工具，护航 Claude Desktop 与 Claude Code。**

[![CI](https://github.com/klau65774-droid/claude-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/klau65774-droid/claude-preflight/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/klau65774-droid/claude-preflight?color=d97757)](https://github.com/klau65774-droid/claude-preflight/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg)](#快速开始)

[English](README.md) | **简体中文**

</div>

---

## Demo 演示视频与界面预览

> **完整 1080p 60fps 真机实录演示（72 秒，中文解说 + 手绘圈选 + 深度脱敏）：**
> 前往 [v0.1.0 Release 页面](https://github.com/klau65774-droid/claude-preflight/releases/tag/v0.1.0) 观看或直接下载 [`claude-preflight-demo-1080p60.mp4`](https://github.com/klau65774-droid/claude-preflight/releases/download/v0.1.0/claude-preflight-demo-1080p60.mp4)。

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/demo-red-block.png" alt="偏执模式红灯硬拦截" />
      <br /><sub><b>1. 偏执模式红灯硬拦截</b> — 命中高风险机房节点即刻阻断误启动</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/demo-auto-heal.png" alt="一键自动修复与审计日志" />
      <br /><sub><b>2. 一键自动修复闭环</b> — 自动切白名单家宽、刷新 DNS 并全量复检留痕</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/demo-whitelist.png" alt="Mihomo 实时策略组与有序白名单" />
      <br /><sub><b>3. Mihomo 白名单编排</b> — 直连本机策略组，三栏可视化勾选与优先级排序</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/demo-cli.png" alt="原生 CLI 与 JSON 退出码" />
      <br /><sub><b>4. 原生命令行（`cpf`）</b> — 支持 `--json` 结构化报告与标准退出码</sub>
    </td>
  </tr>
</table>

---

## 项目架构

```text
claude-preflight/
├── crates/
│   ├── preflight-core/   # 共享异步 Rust 引擎（多源 IP 审计、Mihomo 管道/HTTP、分流分析、策略评估、自愈、隔离启动、哨兵）
│   ├── preflight-cli/    # 轻量命令行工具（claude-preflight-cli.exe / cpf），支持中文报告、--json 与标准退出码（0/1/2）
│   └── preflight-gui/    # 原生 Windows Tauri v2 WebView2 桌面端（claude-preflight.exe），支持系统托盘与原生通知告警
└── scripts/
    └── install-shortcuts.ps1  # 一键创建桌面/开始菜单快捷方式并将 cpf 加入用户 PATH
```

## 核心能力

1. **多模式启动与诊断（Windows 原生）**：
   - **启动 Claude Desktop**：自动识别 MSIX 安装包（`Claude_pzs8sxrjxfjjc!Claude`）或自定义 `.exe` 路径。
   - **启动 Claude Code**：自动探测 Windows 原生路径（`%USERPROFILE%\.local\bin\claude.exe`、WinGet、npm、PATH 或自定义路径），支持自定义工作目录与透传参数；仅为子进程注入干净隔离代理环境变量（不污染全局 Windows 环境变量），自动剥离第三方中转 `ANTHROPIC_BASE_URL`。
   - **仅自检与自动修复 / 只读环境诊断**：支持不启动客户端的完整检查修复，以及不终止进程、不切换节点的纯只读诊断。

2. **双策略档位自由切换**：
   - **严格分层（`strict`）**：受限国家/地区（`CN`/`HK`/`MO`/`RU` 等）、IPv6/DNS 泄漏、代理/TUN 失效、冲突 VPN 活跃、残留 Claude 进程/连接、核心 Anthropic 域名泄漏直接**硬红灯拦截**；出口漂移、机房/低纯净度 IP、遥测分流不一致或时区/语言差异触发**黄灯软警告**（可手动确认放行）。
   - **偏执锁定（`paranoid`）**：仅放行白名单国家与已锁定节点/ASN，要求高纯净度与零漂移容忍，所有硬红灯拦截**禁止强制放行**（可选开启时区不匹配硬拦截与哨兵自动终止 Claude 进程止损）。

3. **五大环境自检模块**：
   - **出口 IP 合规、纯净度与跨会话漂移**：直连 `claude.ai`、`api.anthropic.com`、`console.anthropic.com` 发起 Cloudflare Trace 探测，在规则分流模式下精准识别 **Anthropic 真实出口 IP**；并发交叉查询 `ip-api.com`、`ipwho.is`、`ipinfo.io`、`ipquery.io`、`ipapi.is`（默认零密钥开箱即用），预留 **IPQualityScore (IPQS)**、**AbuseIPDB**、**ipinfo 令牌**、**ipapi.is 密钥** 槽位；本地记录上次已验证安全快照与历史审计记录。
   - **Mihomo 全域名分流审计**：自动发现 Windows 命名管道（`\\.\pipe\verge-mihomo-*`）与 Clash Verge Rev 配置，并支持 HTTP `external-controller` 回退。审计核心域名（`claude.ai`、`api.anthropic.com`、`console.anthropic.com`、`statsig.anthropic.com`、`claudeusercontent.com`、`a-cdn.claude.ai`）与遥测域名（`sentry.io`、`statsigapi.net`）的多跳代理链。
   - **残留进程与活跃连接清理**：检测残留的 Claude Desktop / 托盘 / Claude Code 进程及 Mihomo 中仍活跃的 Anthropic 连接。
   - **代理与网络卫生检查**：检查 Mihomo TUN 网卡、Windows 系统代理、Fake-IP（`198.18.0.0/16`）DNS 完整性、IPv6 双栈泄漏、代理环境变量冲突及第三方冲突 VPN 网卡。
   - **Claude Code 配置审计与时钟/时区一致性**：审计环境变量与 `~/.claude/settings.json`、`~/.claude.json` 中的中转残留，校验 SNTP 时钟偏移（自动回退 Cloudflare 时间戳），对比本机时区/语言与出口 IP 时区。

4. **全流程自动修复与失败回滚**：
   终止残留 Claude 进程 → 关闭活跃 Anthropic 连接 → 按「上次安全节点优先，其次用户有序白名单」顺序切换 Mihomo 节点 → 刷新 Windows DNS（`ipconfig /flushdns`）→ 全量复检 → 绿灯后自动启动。若全部候选节点均复检失败，自动将已修改的 Mihomo 策略组回滚至修复前状态，每步耗时与结果完整写入审计日志。

5. **启动后生命周期与可选「持续哨兵」**：
   - 默认模式：启动成功后短暂展示结果并自动优雅退出。
   - 持续哨兵模式：启动后最小化至 Windows 系统托盘，定时巡检节点、TUN 与出口 IP；发现异常发送原生 Windows 桌面通知，偏执模式下可自动终止 Claude 进程止损。

---

## 快速开始

### 方式一：直接下载免编译发布包（推荐）

1. 前往 [GitHub Releases](https://github.com/klau65774-droid/claude-preflight/releases) 下载 `claude-preflight-v0.1.0-windows-x86_64.zip`。
2. 解压至任意本地目录（例如 `C:\Tools\claude-preflight`）。
3. 双击 `claude-preflight.exe` 启动桌面端，或在终端运行 `claude-preflight-cli.exe check`。

> 运行前提：Windows 10/11（需系统内置 Microsoft Edge WebView2 Runtime，Windows 11 默认已自带）。

### 方式二：从源码编译

```powershell
git clone https://github.com/klau65774-droid/claude-preflight.git
cd claude-preflight

# 运行全量单元测试与集成测试
cargo test --workspace

# 编译 Release 可执行文件
cargo build --release

# （可选）创建桌面快捷方式、开始菜单快捷方式，并将 cpf / claude-preflight 加入用户 PATH
powershell -ExecutionPolicy Bypass -File .\scripts\install-shortcuts.ps1
```

---

## 命令行快速参考（`cpf` / `claude-preflight-cli`）

标准退出码：`0` = 绿灯放行，`1` = 硬红灯拦截，`2` = 黄灯软警告。

```powershell
# 只读环境自检（支持中文报告或 JSON 输出）
cpf check
cpf check --profile paranoid --json

# 仅执行全量检查与自动修复（不启动客户端）
cpf heal

# 自检 + 自动修复 + 启动 Claude Desktop / Claude Code
cpf launch desktop
cpf launch desktop --no-heal
cpf launch desktop --sentinel
cpf launch code --workdir C:\Projects\MyRepo -- --verbose

# 查看本机 Mihomo 实时策略组与节点
cpf nodes

# 手动干预与历史审计记录
cpf switch "🏠 家宽" "🇯🇵 东京家宽 · 01"
cpf kill
cpf flush-dns
cpf history
cpf config show
```

配置文件与状态文件保存在 `%APPDATA%\claude-preflight\`（`config.toml` 与 `state.json`），可通过环境变量 `CLAUDE_PREFLIGHT_DATA_DIR` 自定义存储目录。

---

## 隐私与免责声明

- **100% 纯本地运行**：零遥测上报、零远程控制服务器；外发网络请求仅用于 Cloudflare Trace 与 IP 信誉接口查询。
- **密钥本地托管**：可选填写的第三方信誉查询密钥（IPQS / AbuseIPDB / ipinfo / ipapi.is）仅存于本机 `config.toml`，命令行 `config show` 默认自动脱敏展示。
- **免责声明**：本项目为独立开源网络卫生自检工具，与 Anthropic / Claude 官方无任何隶属关系。工具旨在降低常见网络与分流配置异常引发的风控概率，不构成对平台风控策略的绝对担保。

## 开源协议

基于 [MIT License](LICENSE) 开源。
