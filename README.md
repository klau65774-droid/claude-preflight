<div align="center">

# Claude Preflight Guard (`claude-preflight`)

**Native Windows pre-launch compliance, Mihomo routing audit, IP purity check, and self-healing guard for Claude Desktop & Claude Code.**

[![CI](https://github.com/klau65774-droid/claude-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/klau65774-droid/claude-preflight/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/klau65774-droid/claude-preflight?color=d97757)](https://github.com/klau65774-droid/claude-preflight/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg)](#quick-start)

**English** | [简体中文](README.zh-CN.md)

</div>

---

## Demo Video & Visual Tour

> **Full 1080p 60fps Demo (72s, Chinese voiceover + privacy-redacted real-machine capture):**
> Download or watch [`claude-preflight-demo-1080p60.mp4`](https://github.com/klau65774-droid/claude-preflight/releases/download/v0.1.0/claude-preflight-demo-1080p60.mp4) on the [v0.1.0 Release page](https://github.com/klau65774-droid/claude-preflight/releases/tag/v0.1.0).

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/demo-red-block.png" alt="Paranoid Hard Block on Datacenter IP" />
      <br /><sub><b>1. Paranoid Hard Block</b> — Intercepts high-risk datacenter IP before launch</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/demo-auto-heal.png" alt="One-Click Auto-Heal & Audit Log" />
      <br /><sub><b>2. One-Click Auto-Heal</b> — Switches to residential whitelist, flushes DNS & re-verifies</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/demo-whitelist.png" alt="Mihomo Live Groups & Ordered Whitelist" />
      <br /><sub><b>3. Mihomo Whitelist Manager</b> — Live policy groups & priority-ordered residential nodes</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/demo-cli.png" alt="Native CLI with JSON Output and Exit Codes" />
      <br /><sub><b>4. Native CLI (`cpf`)</b> — Machine-readable `--json` report & standard exit codes</sub>
    </td>
  </tr>
</table>

---

## Why Claude Preflight Guard?

Launching **Claude Desktop** or **Claude Code** on Windows while your proxy is pointing at a restricted region, a dirty datacenter node, a split-exit telemetry route, or a leaking IPv6/DNS interface is one of the fastest ways to trigger account risk flags.

`claude-preflight` acts as a fast, zero-bloat native Rust gatekeeper right before Claude starts:

- **Probes the real Anthropic exit IP** via direct Cloudflare Trace on `claude.ai`, `api.anthropic.com`, and `console.anthropic.com` — accurately reflecting rule-based routing instead of just checking your default proxy.
- **Cross-validates IP purity across multiple sources** (`ip-api.com`, `ipwho.is`, `ipinfo.io`, `ipquery.io`, `ipapi.is` with zero API keys required out of the box, plus optional slots for **IPQualityScore**, **AbuseIPDB**, **ipinfo token**, and **ipapi.is key**).
- **Audits full Mihomo / Clash Verge Rev routing chains** via native Windows named pipes (`\\.\pipe\verge-mihomo-*`) or HTTP `external-controller` fallback, covering both core Anthropic domains and telemetry domains (`sentry.io`, `statsigapi.net`).
- **Auto-heals with automatic rollback**: terminates residual Claude processes, closes lingering Anthropic connections, switches to your last verified safe node or ordered residential whitelist, flushes Windows DNS, and re-runs a full verification. If all candidates fail, modified proxy groups are rolled back cleanly.
- **Isolates Claude Code launch**: injects clean proxy environment variables strictly into the spawned child process (never polluting global Windows env vars) and strips third-party relay `ANTHROPIC_BASE_URL` overrides.
- **Optional background Sentinel**: minimizes to the Windows system tray after launch and continuously watches node, TUN, and exit IP health with native Windows notifications (and optional auto-kill stop-loss in Paranoid mode).

---

## Architecture

```text
claude-preflight/
├── crates/
│   ├── preflight-core/   # Shared async Rust engine (IP intel, Mihomo pipe/HTTP, routing, policy, heal, launcher, sentinel)
│   ├── preflight-cli/    # Fast CLI (`claude-preflight-cli.exe` / `cpf`) with readable reports, --json & exit codes (0/1/2)
│   └── preflight-gui/    # Native Windows Tauri v2 WebView2 desktop app (`claude-preflight.exe`) with system tray
└── scripts/
    └── install-shortcuts.ps1  # Creates Desktop / Start Menu shortcuts and adds `cpf` to user PATH
```

### Dual Policy Profiles

| Profile | Behavior |
| :--- | :--- |
| **Strict Layered (`strict`)** | **Hard Block (Red)**: restricted region (`CN`/`HK`/`MO`/`RU`, etc.), IPv6/DNS leak, broken proxy/TUN, conflicting VPN adapter, residual Claude process/connection, or core Anthropic domain leak.<br>**Soft Warning (Yellow)**: exit IP drift, datacenter/low-purity IP, telemetry split-exit, or timezone/locale mismatch (manual override allowed). |
| **Paranoid Lock (`paranoid`)** | Allows only whitelisted countries and locked nodes/ASNs with high IP purity and zero drift tolerance. **All hard blocks forbid forced launch**, with optional strict timezone blocking and Sentinel auto-kill stop-loss. |

---

## Quick Start

### Option 1: Download Prebuilt Windows Binaries (Recommended)

1. Download `claude-preflight-v0.1.0-windows-x86_64.zip` from [GitHub Releases](https://github.com/klau65774-droid/claude-preflight/releases).
2. Extract to any folder (e.g., `C:\Tools\claude-preflight`).
3. Double-click `claude-preflight.exe` for the desktop GUI, or run `claude-preflight-cli.exe check` in PowerShell / Windows Terminal.

> **Prerequisite**: Windows 10/11 with Microsoft Edge WebView2 Runtime (pre-installed on Windows 11 and modern Windows 10).

### Option 2: Build from Source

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

---

## CLI Reference (`cpf` / `claude-preflight-cli`)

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

Configuration and verified safe snapshots are stored locally in `%APPDATA%\claude-preflight\` (`config.toml` and `state.json`). Override the directory via `CLAUDE_PREFLIGHT_DATA_DIR`.

---

## Privacy & Security

- **100% Local Execution**: No telemetry, no crash upload, and no remote server controlled by this project.
- **Minimal Network Probes**: Outbound requests are strictly limited to Cloudflare trace endpoints and configured IP reputation lookup APIs.
- **Credential Hygiene**: Optional third-party API keys (IPQS, AbuseIPDB, ipinfo, ipapi.is) are stored solely in your local `%APPDATA%\claude-preflight\config.toml` and masked in CLI `config show` output.

---

## Disclaimer

This tool is an independent open-source network diagnostics and pre-launch hygiene utility. It is not affiliated with, endorsed by, or officially connected to Anthropic or Claude. Using this tool helps reduce common network misconfiguration risks, but cannot guarantee account standing against platform policy changes.

## License

Licensed under the [MIT License](LICENSE).
