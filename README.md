<div align="center">

# Claude Preflight Guard (`claude-preflight`)

**A simple one-click safety check for Windows before you open Claude Desktop or Claude Code — helps keep your network clean and avoid preventable account bans.**

[![CI](https://github.com/klau65774-droid/claude-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/klau65774-droid/claude-preflight/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/klau65774-droid/claude-preflight?color=d97757)](https://github.com/klau65774-droid/claude-preflight/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg)](#step-by-step-guide-5-minutes-no-coding-needed)

**English** | **[简体中文保姆级教程（不会用电脑也能看懂）](README.zh-CN.md)**

</div>

> **中文用户请直接点这里**：[**查看零基础简体中文保姆级教程（手把手教到会）**](README.zh-CN.md)

---

## What Does This App Do? (In Plain English)

When you open **Claude Desktop** or **Claude Code** on Windows, your account can get flagged if:
- Your proxy accidentally switched to an **unsupported region** or a **dirty shared datacenter IP**;
- Some Claude domains **bypassed your proxy**, or **IPv6 / DNS leaked** your real network;
- Old **Claude background processes** were still running when you changed nodes;
- An old third-party API relay URL is still sitting in your Claude Code config.

**Claude Preflight Guard works like a quick pre-flight safety check:**
Instead of manually checking your IP, killing background tasks, and switching nodes every time, you just click **one button** inside this app:
- **Green light (Safe)** -> It automatically opens Claude for you.
- **Red or Yellow light (Risk found)** -> It automatically closes leftover Claude processes, switches to one of your pre-selected clean proxy nodes, flushes DNS, re-checks everything, and **only launches Claude once everything is green**.

> **Never used a terminal or written code before? No problem at all.** Everything works with normal mouse clicks. Just follow the 5 steps below.

---

## 72-Second Demo Video & Screenshots

> **Watch the full 1080p 60fps real-machine demo:**
> Direct download: [`claude-preflight-demo-1080p60.mp4`](https://github.com/klau65774-droid/claude-preflight/releases/download/v0.1.0/claude-preflight-demo-1080p60.mp4) (or view on the [v0.1.0 Release page](https://github.com/klau65774-droid/claude-preflight/releases/tag/v0.1.0)).

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/demo-red-block.png" alt="Red light stops risky datacenter node" />
      <br /><sub><b>1. Stops Risky Nodes</b> — Blocks launch immediately when a high-risk IP is detected</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/demo-auto-heal.png" alt="One-click auto-heal switches to clean node" />
      <br /><sub><b>2. One-Click Auto-Heal</b> — Switches to your clean whitelist node, flushes DNS & turns green</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/demo-whitelist.png" alt="Pick safe proxy nodes with mouse clicks" />
      <br /><sub><b>3. Visual Node Whitelist</b> — Reads live nodes from Clash Verge / Mihomo directly</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/demo-cli.png" alt="Optional CLI mode for developers" />
      <br /><sub><b>4. Optional CLI Mode (`cpf`)</b> — For power users & scripts (everyday users can ignore this)</sub>
    </td>
  </tr>
</table>

---

## Before You Start (3 Things to Check)

| Requirement | How to check |
| :--- | :--- |
| **1. Windows 10 or Windows 11 PC** | Currently Windows-only (macOS is not supported yet). |
| **2. Clash Verge Rev (or Mihomo/Clash proxy) running** | **Clash Verge Rev** is detected automatically with zero setup. Other Mihomo/Clash clients also work. |
| **3. Claude Desktop or Claude Code installed** | Whatever Claude app you normally use (you can still run network checks even without Claude installed). |

*(Note: The desktop UI is currently localized in Simplified Chinese; the button names below include both the Chinese labels you will see on screen and their English meanings so you can follow along effortlessly.)*

---

## Step-by-Step Guide (5 Minutes, No Coding Needed)

### Step 1: Download the App

1. Open the **[Latest Release page](https://github.com/klau65774-droid/claude-preflight/releases/latest)**.
2. Scroll down to **Assets** and click **`claude-preflight-v0.1.0-windows-x86_64.zip`** (~6.7 MB) to download it.
3. Ignore the `Source code` files below it — those are only for programmers.

---

### Step 2: Unzip the Folder (Important!)

> **Do not** double-click the app inside the `.zip` preview window — always extract it first.

1. Find `claude-preflight-v0.1.0-windows-x86_64.zip` in your Downloads folder.
2. **Right-click** the `.zip` file and choose **Extract All...** (Windows built-in) or **Extract to `claude-preflight-v0.1.0-windows-x86_64\`** (if you use 7-Zip / WinRAR).
3. Extract it to a simple folder such as `C:\Tools\claude-preflight` or `D:\claude-preflight`.
4. Open the extracted folder. Inside, look for **`claude-preflight.exe`** — that is the desktop app you will use. *(You can ignore `claude-preflight-cli.exe` unless you use the command line.)*

---

### Step 3: Open the App & Put a Shortcut on Your Desktop

1. Double-click **`claude-preflight.exe`**.
2. **If Windows shows a blue "Windows protected your PC" popup:**
   - Windows shows this for free open-source apps that do not pay for a commercial signing certificate. It is not a virus — all source code is public right here.
   - Click **More info**, then click **Run anyway**. (You only have to do this once.)
3. **Create a Desktop shortcut (recommended):**
   - Right-click `claude-preflight.exe` -> (on Windows 11 click **Show more options**) -> **Send to** -> **Desktop (create shortcut)**.
   - Now you can launch Claude safely right from your Desktop every day.

---

### Step 4: Pick Your Trusted Clean Proxy Nodes (One-Time Setup)

This tells the app which clean proxy nodes it should switch to automatically if your current node looks risky.

1. Make sure **Clash Verge Rev** (or your Mihomo proxy app) is running.
2. Click the 2nd tab at the top: **`节点白名单`** *(Node Whitelist)*.
3. Click the blue button **`刷新实时节点`** *(Refresh Live Nodes)* in the top right.
4. Work from left to right across the 3 columns:
   - **Column 1 (`1. 选择策略组`)**: Click the proxy group you use for Claude / AI traffic.
   - **Column 2 (`2. 策略组内节点`)**: Find 1 to 3 clean, reliable nodes in supported countries (such as US, JP, SG, UK — residential IPs are best) and click **`+ 白名单`** *(+ Whitelist)* next to each one.
   - **Column 3 (`3. 自动修复有序白名单`)**: Use **`▲`** / **`▼`** to move your favorite node to **`#1`** (tried first), then click **`保存白名单`** *(Save Whitelist)*.

---

### Step 5: Launch Claude Safely Every Time

1. Click the 1st tab to return to **`主面板`** *(Overview)*.
2. Check the top-right corner and make sure **`自动修复`** *(Auto-Heal)* is **checked**.
3. Click one of the two main launch cards:
   - **`启动 Claude Desktop`** *(Launch Claude Desktop)*
   - **`启动 Claude Code`** *(Launch Claude Code)*
4. Wait 3–8 seconds:
   - **Green banner**: Everything is clean — Claude opens automatically!
   - **Problem detected**: Auto-Heal closes leftover Claude processes, switches to your clean whitelist node, flushes DNS, re-verifies everything, and launches Claude once it turns **Green**.

---

## Understanding the Traffic Lights & Switches

### Traffic-Light Results

| Color | Meaning | What to do |
| :--- | :--- | :--- |
| **Green (Pass)** | Clean IP, supported region, no leaks, no leftover processes. | Nothing — Claude launches automatically. |
| **Yellow (Warning)** | Non-fatal risk (e.g., IP changed since last time, datacenter IP, or timezone mismatch). | Switching to a cleaner residential node is recommended; in Strict mode you may still manually confirm and continue. |
| **Red (Blocked)** | **High risk** (restricted region, IPv6/DNS leak, broken proxy, or active leftover Claude processes). | **Do not force-launch.** Let Auto-Heal fix it, or use the manual repair buttons until the check turns Green. |

### Top Bar Controls

- **`严格分层` (Strict Mode — Recommended for beginners)**: Hard-blocks dangerous issues (restricted countries, leaks, leftover processes); shows a Yellow warning for datacenter IPs or IP changes.
- **`偏执锁定` (Paranoid Mode — Maximum safety)**: Allows only whitelisted countries/nodes with high IP purity and zero IP drift; never allows forcing past a Red block.
- **`自动修复` (Auto-Heal)**: Keep this **checked** so the app fixes issues and switches to your safe whitelist automatically.
- **`持续哨兵` (Sentinel)**: Optional. Minimizes to the Windows tray after launch and alerts you via Windows notifications if your proxy drops or switches while Claude is running.

---

## Frequently Asked Questions (FAQ)

- **It says it cannot connect to Mihomo / Clash — what should I do?**
  Make sure Clash Verge Rev is running. If you use another Mihomo/Clash client with a custom HTTP controller port (e.g. `127.0.0.1:9090`), open the 4th tab **`策略与路径`** *(Settings)*, scroll to **`Clash Verge / Mihomo 高级覆盖`**, enter your controller address and secret, and click **`保存全部设置`** *(Save All Settings)*.
- **Do I need to sign up for any IP API keys (IPQS / AbuseIPDB)?**
  **No!** Five free, zero-key IP intelligence sources are built in and work out of the box. Optional API key slots are only for advanced users.
- **Is it safe? Does it read my Claude password or chats?**
  **100% local, zero telemetry.** It never touches your Claude login or chat history. Outbound traffic is strictly limited to checking your proxy's exit IP and purity.
- **How do I uninstall it?**
  Delete the unzipped folder and desktop shortcut. To remove saved settings too, press `Win + R`, type `%APPDATA%`, press Enter, and delete the `claude-preflight` folder.

---

## For Developers & Power Users (Click to Expand)

<details>
<summary>Expand: CLI reference (<code>cpf</code>), project architecture, and building from source</summary>

### Architecture

```text
claude-preflight/
├── crates/
│   ├── preflight-core/   # Shared async Rust engine (IP intel, Mihomo pipe/HTTP, routing, policy, heal, launcher, sentinel)
│   ├── preflight-cli/    # Fast CLI (`claude-preflight-cli.exe` / `cpf`) with readable reports, --json & exit codes (0/1/2)
│   └── preflight-gui/    # Native Windows Tauri v2 WebView2 desktop app (`claude-preflight.exe`) with system tray
└── scripts/
    └── install-shortcuts.ps1  # Creates Desktop / Start Menu shortcuts and adds `cpf` to User PATH (for source builds)
```

### CLI Reference (`claude-preflight-cli.exe` / `cpf`)

Exit codes: `0` = Green (Safe), `1` = Red (Hard Blocked), `2` = Yellow (Soft Warning).

```powershell
# Read-only preflight check (human-readable or JSON)
cpf check
cpf check --profile paranoid --json

# Run full check + auto-heal without launching Claude
cpf heal

# Preflight + auto-heal + launch Claude Desktop or Claude Code
cpf launch desktop
cpf launch desktop --no-heal
cpf launch desktop --sentinel
cpf launch code --workdir C:\Projects\MyRepo -- --verbose

# Inspect live Mihomo policy groups & nodes
cpf nodes

# Manual actions & audit history
cpf switch "Residential" "JP-Tokyo-Residential-01"
cpf kill
cpf flush-dns
cpf history
cpf config show
```

Configuration and verified safe snapshots are stored locally in `%APPDATA%\claude-preflight\` (`config.toml` and `state.json`). Override via `CLAUDE_PREFLIGHT_DATA_DIR`.

### Build from Source

> Prerequisites: Rust toolchain and Windows 10/11 (with Microsoft Edge WebView2 Runtime).

```powershell
git clone https://github.com/klau65774-droid/claude-preflight.git
cd claude-preflight

# Run full unit & integration test suite
cargo test --workspace

# Build optimized release binaries
cargo build --release

# (Optional) Create Desktop & Start Menu shortcuts and add `cpf` / `claude-preflight` to your User PATH
powershell -ExecutionPolicy Bypass -File .\scripts\install-shortcuts.ps1
```

</details>

---

## Disclaimer & License

- **Disclaimer**: Independent open-source network diagnostics utility; not affiliated with or endorsed by Anthropic or Claude. Helps reduce common network misconfiguration risks, but cannot guarantee account standing.
- **License**: [MIT License](LICENSE).
