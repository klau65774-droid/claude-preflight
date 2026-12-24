<div align="center">

# Claude 启动前安全卫士（`claude-preflight`）

**每次打开 Claude 之前帮你先“查一查网络干不干净”的小工具，一键避开导致封号的坑。**

[![CI](https://github.com/klau65774-droid/claude-preflight/actions/workflows/ci.yml/badge.svg)](https://github.com/klau65774-droid/claude-preflight/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/klau65774-droid/claude-preflight?color=d97757)](https://github.com/klau65774-droid/claude-preflight/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform: Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6.svg)](#零基础-5-分钟上手教程)

[English Guide](README.md) | **简体中文（零基础保姆级教程）**

</div>

---

## 这个软件是干嘛的？（用大白话说）

平时用 Claude Desktop 或 Claude Code，最容易被官方封号的几个原因通常是：
- 代理软件不小心切到了**不支持的地区**（比如中国大陆、香港、澳门等）或者**很脏的机房共享 IP**；
- 代理看着开着，但 Claude 后台的几个域名其实**漏出去直连了**，或者 **IPv6 / DNS 漏了真实网络**；
- 后台还有**没关干净的 Claude 进程**，切换节点后新旧 IP 混在一起串台；
- 以前装过第三方中转，配置文件里残留了奇怪的地址。

**本软件就像“出门前的安检门”**：
以后你不用自己提心吊胆去查 IP、清缓存、换节点。**只要点一下本软件里的“启动 Claude”按钮**，它会用几秒钟帮你把上面这些问题全部查一遍：
- 没问题（**绿灯**）：自动帮你打开 Claude；
- 节点不行或有残留进程（**红灯 / 黄灯**）：自动帮你关掉残留进程、切回你挑好的干净节点、清 DNS 缓存、再复查一遍，**确认彻底安全了再帮你打开 Claude**。

> 完全不会写代码、不懂黑框命令行？**完全没关系！** 全程用鼠标点点就能学会，照着下面 5 步走，3 分钟就能用上。

---

## 先看 72 秒实机演示与界面长什么样

> **完整 1080p 演示视频（中文配音，手把手看效果）：**
> 点这里直接下载观看：[`claude-preflight-demo-1080p60.mp4`](https://github.com/klau65774-droid/claude-preflight/releases/download/v0.1.0/claude-preflight-demo-1080p60.mp4)（或前往 [v0.1.0 发布页](https://github.com/klau65774-droid/claude-preflight/releases/tag/v0.1.0)）。

<table>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/demo-red-block.png" alt="红灯拦截风险节点" />
      <br /><sub><b>1. 发现危险立刻拦住</b> — 识别到高风险机房节点，防止误开 Claude</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/demo-auto-heal.png" alt="一键自动修复" />
      <br /><sub><b>2. 自动换干净节点并复检</b> — 自动清进程、切白名单节点、清缓存变绿灯</sub>
    </td>
  </tr>
  <tr>
    <td align="center" width="50%">
      <img src="docs/assets/demo-whitelist.png" alt="勾选常用安全节点" />
      <br /><sub><b>3. 鼠标点选常用安全节点</b> — 直接读取本机代理软件里的节点，不用手打名字</sub>
    </td>
    <td align="center" width="50%">
      <img src="docs/assets/demo-cli.png" alt="进阶命令行模式" />
      <br /><sub><b>4. 进阶命令行模式（可选）</b> — 程序员也能在终端里用，普通用户直接忽略</sub>
    </td>
  </tr>
</table>

---

## 开始前，只需要确认你的电脑满足这 3 个条件

| 需要什么 | 怎么确认自己有没有 |
| :--- | :--- |
| **1. Windows 10 或 Windows 11 电脑** | 本软件目前仅支持 Windows 电脑（不支持苹果 Mac）。 |
| **2. 已安装并打开代理软件** | 推荐使用 **Clash Verge Rev**（会自动识别，不用填任何参数）；其他基于 Mihomo/Clash 内核的软件也支持。 |
| **3. 已安装 Claude Desktop 或 Claude Code** | 电脑里平时本来就能打开 Claude 客户端即可（如果你只用来测网络干不干净，不装 Claude 也能单独运行检查）。 |

---

## 零基础 5 分钟上手教程

> 下面每一步都按实际操作顺序写好，跟着鼠标点就行。

### 第 1 步：下载软件压缩包

1. 点击打开下载页面：**[最新正式版下载页（Releases）](https://github.com/klau65774-droid/claude-preflight/releases/latest)**
2. 往下翻到 **`Assets`**（附件列表），找到并点击下载这一项：
   - **`claude-preflight-v0.1.0-windows-x86_64.zip`**（大约 6.7 MB）
3. **不要下载**下面那两个写着 `Source code` 的文件（那是给程序员看源代码用的）。

---

### 第 2 步：把压缩包解压出来（非常关键）

> **注意**：千万不要直接双击压缩包进去点里面的软件，那样会报错或打不开！**必须先解压。**

1. 打开浏览器下载记录，找到刚下载好的 `claude-preflight-v0.1.0-windows-x86_64.zip`。
2. **鼠标右键**点击这个压缩包，选择 **`全部解压缩...`**（如果你电脑装了 7-Zip / WinRAR / Bandizip，选 **`解压到 claude-preflight-v0.1.0-windows-x86_64\`**）。
3. 建议解压到一个好找且**不包含中文或奇怪符号**的文件夹，例如 `D:\claude-preflight` 或 `C:\Tools\claude-preflight`。
4. 打开解压后的文件夹，你会看到里面有这些文件：
   - **`claude-preflight.exe`** —— 这就是桌面版主程序（**平时只用这一个**！）
   - `claude-preflight-cli.exe` —— 给程序员用的黑框命令行版，普通用户不用管它。

---

### 第 3 步：打开软件（并把它放到桌面方便以后点）

1. 在解压后的文件夹里，**双击 `claude-preflight.exe`**。
2. **如果电脑弹出蓝色窗口提示“Windows 已保护你的电脑”怎么办？**
   - 这是 Windows 对所有“免费开源、没有花钱买微软商业证书”的软件的常规提示，不是病毒。
   - 点击窗口里的 **`更多信息`** -> 再点击右下角出现的 **`仍要运行`** 即可打开。
   - （只要点过这一次，以后再打开就不会再弹了。）
3. **把它放到桌面（强烈建议）**：
   - 以后每次启动 Claude 都要先点它，建议在桌面建个快捷方式：
   - 回到解压文件夹 -> **鼠标右键**点击 `claude-preflight.exe`：
     - **Windows 11**：点 **`显示更多选项`** -> **`发送到`** -> **`桌面快捷方式`**
     - **Windows 10**：直接点 **`发送到`** -> **`桌面快捷方式`**
   - 桌面会出现一个带盾牌图标的快捷方式，你可以右键重命名为 **`Claude 安全启动`**。

---

### 第 4 步：把你平时最稳的干净节点加进“白名单”（只需设置一次）

这样以后如果你不小心连到了脏节点，软件才知道“该帮你自动切到哪个干净节点”。

1. 先确认你的 **Clash Verge Rev** 已经正常打开。
2. 在本软件顶部导航栏里，点击第 2 个标签页：**`节点白名单`**。
3. 点击右上角的蓝色按钮 **`刷新实时节点`**，软件会自动把你代理软件里的节点全部读出来。
4. 按照界面从左到右 3 栏操作：
   - **第 1 栏（`1. 选择策略组`）**：点一下你用来代理 Claude / AI / 国际流量的那个分组（比如你的手动选择组或 AI 专属组）。
   - **第 2 栏（`2. 策略组内节点`）**：找到你平时用的**美国、日本、新加坡、英国**等支持地区里**最稳定、最好是住宅/家宽**的 1 到 3 个节点，点击它右边的 **`+ 白名单`** 按钮（点完会自动保存，按钮会变成“已在白名单”）。
   - **第 3 栏（`3. 自动修复有序白名单`）**：右边会列出你刚才选好的节点。可以用 **`▲`** / **`▼`** 调整顺序——排在 **`#1`** 的节点会最优先使用。
5. 建议顺手点一下右上角的 **`保存白名单`**，确认底部提示保存成功。

---

### 第 5 步：以后每次打开 Claude，只做这一步！

1. 点击顶部第 1 个标签页，回到 **`主面板`**。
2. 看一眼软件最右上角：确认 **`自动修复`** 前面的小方框是**打勾状态**。
3. 点击主界面左上角最显眼的按钮：
   - 用桌面客户端的人 -> 点 **`启动 Claude Desktop`**
   - 用终端写代码的人 -> 点 **`启动 Claude Code`**
4. 等 3 到 8 秒钟，你会看到进度条走完：
   - **一切正常（绿色横幅）**：软件会自动把 Claude 打开，你可以直接开始用了！
   - **发现当前节点不安全或有残留进程**：因为勾选了 **`自动修复`**，软件会自动帮你清理残留进程、切换到你在第 4 步选好的干净节点、刷新 DNS 缓存、再复查一次，确认变成**绿灯**后再帮你打开 Claude！

---

## 一张表看懂：界面上的红绿灯和按钮分别代表什么

### 1. 检查结果三种颜色（红绿灯）

| 颜色 | 是什么意思 | 你需要做什么 |
| :--- | :--- | :--- |
| **绿色（通过）** | 网络干净、地区合规、没有泄漏、没有残留进程。 | 什么都不用做，软件会自动帮你打开 Claude。 |
| **黄色（警告）** | 不是致命错误，但有小风险（例如：本次 IP 和上次不一样了、当前节点看起来像普通机房 IP、或者电脑时区和节点国家不一致）。 | 优先建议换一个更干净的家宽节点再复检；如果确认这个节点自己一直用着没问题，可以在严格模式下手动确认放行。 |
| **红色（拦截）** | **高危风险！** 例如连到了中国大陆/香港等受限地区、发生 IPv6/DNS 泄漏、代理没生效、或者后台还有没关掉的 Claude 进程。 | **绝对不要强行开 Claude！** 直接让软件自动修复，或者在主面板下方「手动干预工具箱」里点对应修复按钮，直到变成绿灯。 |

### 2. 顶部 4 个开关怎么选？（小白推荐配置）

| 位置 | 名称 | 大白话解释 | 新手怎么选 |
| :--- | :--- | :--- | :--- |
| 左上模式切换 | **`严格分层`** | 遇到致命问题（受限地区、泄漏等）直接红灯拦死；遇到机房 IP 或 IP 轻微变动给黄灯提醒，允许你手动决定。 | **新手默认选这个就够了**。 |
| 左上模式切换 | **`偏执锁定`** | 最严模式！只认白名单里的国家和节点，不允许机房低分 IP，不允许 IP 漂移，红灯彻底禁止强开。 | **只用固定家宽 IP、非常在意封号的老手推荐开启**（记得先在「节点白名单」加好节点）。 |
| 右上复选框 | **`自动修复`** | 查出问题时，自动帮你杀残留进程、切白名单节点、清 DNS 并重查。 | **强烈建议一直保持打勾**。 |
| 右上复选框 | **`持续哨兵`** | 打开 Claude 之后，软件不退出，而是缩到电脑右下角托盘里继续帮你盯着；如果用着用着梯子断了或节点变了，立刻弹 Windows 通知提醒你。 | 经常挂机很久的人可以打勾；平时不打勾也完全没问题。 |

### 3. 主界面 4 个大按钮分别干嘛用？

- **`启动 Claude Desktop`**：检查 + 自动修复 + 打开 Claude 桌面客户端（**最常用**）。
- **`启动 Claude Code`**：检查 + 自动修复 + 用干净独立的代理环境打开 Claude Code 终端（不会弄乱你电脑原本的系统环境变量，还会自动屏蔽旧的第三方中转残留）。
- **`仅自检与自动修复`**：只帮你把网络查一遍、修干净，但先不打开 Claude（适合想提前测节点干不干净的时候用）。
- **`只读环境诊断`**：纯粹“看一眼体检报告”，绝对不会关你任何软件，也不会动你任何节点。

---

## 常见问题与救急手册（FAQ）

### Q1：软件提示“无法连接 Mihomo / Clash”怎么办？
1. 先看电脑右下角任务栏，确认你的 **Clash Verge Rev**（或其他 Clash/Mihomo 代理软件）已经打开运行。
2. 如果你用的不是 Clash Verge Rev（比如用的是 Mihomo Party、Clash Nyanpasu 或自己配的内核）：
   - 打开你的代理软件设置，查看里面的 **外部控制地址（External Controller）**（常见是 `127.0.0.1:9090` 或 `127.0.0.1:9097`）和 **密钥（Secret）**。
   - 回到本软件，点顶部第 4 个标签页 **`策略与路径`**，拉到最下面 **`Clash Verge / Mihomo 高级覆盖`**，把地址和密钥填进去，点右下角 **`保存全部设置`** 即可。

### Q2：打开「节点白名单」后，找不到我想选的代理组怎么办？
- 在 **`节点白名单`** 页面右上角，勾选 **`显示全部策略组`**，然后点 **`刷新实时节点`**，就能看到代理软件里的全部分组。

### Q3：点「启动 Claude Desktop」提示找不到客户端或没反应怎么办？
- 默认情况下，软件会自动识别微软商店 / 官方安装包版的 Claude Desktop。
- 如果你是装在自定义位置，请点顶部 **`策略与路径`** 标签页 -> 找到 **`Claude Desktop 自定义可执行文件路径（可选）`** -> 把你的 `Claude.exe` 完整路径（比如 `C:\Users\你的用户名\AppData\Local\AnthropicClaude\Claude.exe`）复制粘贴进去 -> 点右下角 **`保存全部设置`**。

### Q4：我没有装任何额外的 IP 查询密钥（IPQS / AbuseIPDB），能正常用吗？
- **完全可以，开箱即用！** 软件默认自带 5 个免费免密钥的 IP 情报源交叉比对，普通用户**不需要**去注册任何 API Key，直接留空就行。

### Q5：这个软件安全吗？会读取我的 Claude 账号密码或聊天记录吗？
- **100% 纯本地运行，完全不碰账号密码与聊天内容。**
- 没有任何数据上传服务器，不收集隐私。唯一向外发的请求，就是去查你当前代理出口的 IP 归属地和纯净度。
- 所有源代码都在本 GitHub 仓库里完全公开，任何人都可以检查。

### Q6：以后不想用了，怎么彻底卸载？
1. 直接把你第 2 步解压出来的文件夹删掉，再把桌面上建的快捷方式删掉。
2. 如果连配置文件也想清理干净：按键盘 `Win + R`，输入 `%APPDATA%` 回车，找到里面的 **`claude-preflight`** 文件夹删掉即可，系统里不会留任何残留。

---

## 进阶用户与开发者说明（普通用户不用点开）

<details>
<summary>点击展开：命令行工具（<code>cpf</code>）、项目架构与从源码编译方法</summary>

### 1. 项目结构

```text
claude-preflight/
├── crates/
│   ├── preflight-core/   # 共享异步 Rust 引擎（多源 IP 审计、Mihomo 管道/HTTP、全域名分流分析、策略引擎、自愈回滚、隔离启动、哨兵）
│   ├── preflight-cli/    # 轻量命令行工具（claude-preflight-cli.exe / cpf），支持中文报告、--json 与标准退出码（0/1/2）
│   └── preflight-gui/    # 原生 Windows Tauri v2 WebView2 桌面端（claude-preflight.exe），支持系统托盘与原生通知告警
└── scripts/
    └── install-shortcuts.ps1  # 源码编译后一键创建桌面/开始菜单快捷方式并将 cpf 加入用户 PATH
```

### 2. 命令行快速参考（`claude-preflight-cli.exe` / `cpf`）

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

配置文件与状态文件默认保存在 `%APPDATA%\claude-preflight\`（`config.toml` 与 `state.json`），可通过环境变量 `CLAUDE_PREFLIGHT_DATA_DIR` 自定义存储目录。

### 3. 从源码自行编译

> 需要提前安装 Rust 工具链与 Windows 10/11（自带 Microsoft Edge WebView2 Runtime）。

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

</details>

---

## 免责声明与开源协议

- **免责声明**：本项目为独立开源的网络环境自检工具，与 Anthropic / Claude 官方无任何隶属关系。工具旨在帮你排查和规避常见的代理、分流与泄漏问题，降低误触风控的概率，不构成对官方账号状态的绝对保证。
- **开源协议**：基于 [MIT License](LICENSE) 开源。
