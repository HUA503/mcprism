# Launch kit

Ready-to-paste copy for introducing mcprism to MCP users and security engineers.
The post text is written in first person because these communities expect a
person, not a press release. Adapt each post to the channel and your own voice;
don't cross-post identical text everywhere.

**Current release: [v0.43.85](https://github.com/HUA503/mcprism/releases/tag/v0.43.85).**
The copy below reflects the current product and privacy boundaries.
Source review covers MCP tool handlers in JS/TS, Python, Go, Rust, Java, Kotlin,
Swift, C#, Ruby and PHP, with bounded, language-specific helper tracking.

**Latest improvement:** [v0.43.85](https://github.com/HUA503/mcprism/releases/tag/v0.43.85) discovers Pi and ZCode MCP configs and MCP configs bundled with installed GitHub Copilot CLI plugins; it also adds machine-readable inventory verification.

## v0.43.85 release post

**English**

mcprism v0.43.85 is out. `mcprism scan` now discovers MCP servers bundled with
installed GitHub Copilot CLI plugins, alongside the recent Pi and ZCode
discovery support. `mcprism inventory verify --format json` also makes it easier
to enforce inventory changes and coverage warnings in scripts and CI. Local
scans stay offline and do not run plugin code.

Try `mcprism demo` offline, then run `mcprism scan` to review your configured
clients. Download the release from
[GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.85).

**简体中文**

mcprism v0.43.85 已发布。`mcprism scan` 现在能发现 GitHub Copilot CLI 已安装插件附带的
MCP Server，并补齐了近期加入的 Pi、ZCode 配置发现能力。`mcprism inventory verify
--format json` 可将 inventory 变更和覆盖警告接入脚本及 CI。所有本地扫描仍离线运行，
不会执行插件代码。

可先运行 `mcprism demo` 离线体验，再运行 `mcprism scan` 检查已配置的客户端。可从
[GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.85) 下载。

## v0.43.84 release post

**English**

I released mcprism v0.43.84. Scan reports now consistently use the redacted
server target, and `inspect --format json` no longer serializes raw environment
variables, headers, commands or arguments. This release also adds mobile-friendly
HTML reports, bounded Ruby and PHP helper tracing, fewer generic injection
false positives, and CycloneDX SBOMs for release archives.

Try `mcprism demo --source` offline, or install the release from
[GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.84).

**简体中文**

mcprism v0.43.84 修复了凭据可能进入报告的问题：所有扫描报告统一使用脱敏后的
目标信息，`inspect --format json` 不再序列化原始环境变量、请求头、命令或参数。
本次还加入适配手机的 HTML 报告、有限范围的 Ruby/PHP helper 追踪、更少的通用提示注入
误报，以及每个发布压缩包对应的 CycloneDX SBOM。

运行 `mcprism demo --source` 可离线体验，或从
[GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.84) 下载。

## v0.43.83 release post

**English**

I released mcprism v0.43.83 with a Dockerfile scanning fix. Docker's legacy `ENV NAME value` form can contain `=` in the value; mcprism now keeps that as one declaration and still checks secret-like variable names. This avoids missing credentials because part of a value looked like a second assignment.

Try it on a server checkout with `mcprism vet ./path/to/server`, or install the release from [GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.83).

**简体中文**

mcprism v0.43.83 修复了 Dockerfile 扫描：旧式 `ENV NAME value` 中，即使 value 含有 `=`，也会按一个变量声明解析，并继续检查敏感变量名，避免把值里的片段误认为新的赋值而漏报密钥。

可运行 `mcprism vet ./path/to/server` 静态检查源码目录，或从 [GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.83) 安装。

## v0.43.82 release post

**English**

I released mcprism v0.43.82. The offline `mcprism demo --source` now walks through vulnerable MCP tool handlers across all 11 supported languages (10 analyzers; JavaScript and TypeScript share one), including Ruby and PHP. Source review also checks Dockerfiles for likely secrets, unpinned base images, and explicit root users. The demo scans fixed examples without reading your client configs or starting a server; secret values are redacted in findings.

Try it with `mcprism demo --source`, or install the binary from [GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.82).

**简体中文**

我发布了 mcprism v0.43.82。离线命令 `mcprism demo --source` 现在会展示 11 种语言（10 个分析器，JS/TS 共用一个）的 MCP 工具处理函数漏洞样例，包括 Ruby 和 PHP。源码检查也会审查 Dockerfile 中疑似密钥、未固定 digest 的基础镜像和显式 root 用户。Demo 只扫描内置样例，不读取客户端配置，也不会启动 server；报告会遮蔽密钥值。

运行 `mcprism demo --source` 体验，或从 [GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.82) 下载二进制。

## v0.43.81 release post

**English**

I released mcprism v0.43.81 with MCP Apps coverage. When you enable
`--read-content`, mcprism can inspect bounded text from UI resources linked by
tools, without rendering the HTML or calling tools. It also surfaces declared
browser permissions and CSP network origins as informational findings. MCP
inventory v3 fingerprints `_meta` so changes to these declarations can be
reviewed in CI without storing the raw metadata.

Try `mcprism demo` offline, or run `mcprism inspect mcp.json --read-content`
against a trusted MCP server.

**简体中文**

mcprism v0.43.81 增加了 MCP Apps 覆盖：显式开启 `--read-content` 后，可以检查工具
关联界面资源的有限文本，不会渲染 HTML 或调用工具。报告还会提示界面声明的浏览器权限
和 CSP 网络来源。MCP inventory v3 会对 `_meta` 计算指纹，让你在 CI 中审查这些声明
是否变化，同时不在锁文件里保存原始元数据。

可先运行 `mcprism demo` 离线体验，也可以对可信的 MCP server 运行
`mcprism inspect mcp.json --read-content`。

## v0.43.80 release post

**English**

I released mcprism v0.43.80. It now audits platform-specific launch overrides
inside Claude Desktop MCPB bundles and reports when part of a bundle cannot be
covered by source analysis, such as code in excluded build/dependency folders
or packaged executable files. The installers also let you choose a custom
install directory with `MC_PRISM_INSTALL_DIR` on Linux, macOS and Windows.

Try the offline demo with a binary from
[GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.80), or
review a local bundle with `mcprism vet ./server.mcpb`.

**简体中文**

我发布了 mcprism v0.43.80。现在会审查 Claude Desktop MCPB 包中按平台指定的启动
覆盖项；如果部分代码位于扫描排除的依赖/构建目录，或以静态分析无法检查的可执行
文件形式打包，报告会提示覆盖不完整。Linux、macOS 和 Windows 安装脚本也支持通过
`MC_PRISM_INSTALL_DIR` 选择安装目录。

从 [GitHub Release 下载 v0.43.80](https://github.com/HUA503/mcprism/releases/tag/v0.43.80)
后运行 `mcprism demo` 离线体验；审查本地 MCPB 包可运行 `mcprism vet ./server.mcpb`。

## v0.43.79 release post

**English**

I released mcprism v0.43.79. You can now review a Claude Desktop `.mcpb`
bundle before installing it: mcprism checks its manifest, declared tools and
prompts, user-configuration defaults and supported server source without
running the package. This release also improves Go helper tracking and fixes
two source-scanning reliability issues.

Try the offline demo with a binary from
[GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.79), or
review a local bundle with `mcprism vet ./server.mcpb`.

**简体中文**

我发布了 mcprism v0.43.79。现在可以在安装 Claude Desktop 扩展前，静态审查
`.mcpb` 包：检查 manifest、声明的 tools 和 prompts、用户配置默认值，以及支持的
server 源码；扫描不会运行扩展包。本次还改进了 Go helper 追踪，并修复了两项源码
扫描稳定性问题。

从 [GitHub Release 下载 v0.43.79](https://github.com/HUA503/mcprism/releases/tag/v0.43.79)
后运行 `mcprism demo` 离线体验；审查本地扩展包可运行 `mcprism vet ./server.mcpb`。

## v0.43.78 release post

**English**

I released mcprism v0.43.78 with discovery for MCP servers bundled in
installed Claude Code plugins. `mcprism scan` checks plugin `.mcp.json` files,
inline `mcpServers` definitions and manifest-referenced config files. Scans
stay local and static: mcprism does not start the plugin or its server. It
reviews installed plugin caches, which can include a plugin disabled in the
current project.

Install from
[GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.78),
then run `mcprism scan`.

**简体中文**

我发布了 mcprism v0.43.78，新增 Claude Code 插件内 MCP Server 的自动发现，
支持扫描插件 `.mcp.json`、`plugin.json` 内联 `mcpServers` 以及清单引用的配置文件。
扫描在本地静态完成，不会启动插件或其中的 Server。它会检查已安装插件缓存，
因此也可能包含当前项目中未启用的插件。

从 [GitHub Release 下载 v0.43.78](https://github.com/HUA503/mcprism/releases/tag/v0.43.78)
后，运行 `mcprism scan` 即可。

## v0.43.77 release post

**English**

I released mcprism v0.43.77 with JS/TS security checks for Bun and Deno
process execution. It flags MCP tool input that chooses the executable or
changes arguments passed to `Bun.spawn`, `Bun.spawnSync` or an executed
`Deno.Command`. The checks are static; mcprism does not run the MCP server.
Local scans stay on your machine, and live inspection remains opt-in without
calling tools.

Try the offline demo: install from
[GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.77),
then run `mcprism demo`.

**简体中文**

我发布了 mcprism v0.43.77，新增 JS/TS 对 Bun 和 Deno 进程启动的安全检查，
可以发现 MCP 工具输入控制可执行文件，或改变传给 `Bun.spawn`、
`Bun.spawnSync` 和实际启动的 `Deno.Command` 的参数。这些检查是静态分析，
不会运行 MCP Server。本地扫描数据保留在本机；实时检查需主动开启，且不会调用工具。

安装后运行 `mcprism demo` 可离线体验：
[GitHub Release 下载页](https://github.com/HUA503/mcprism/releases/tag/v0.43.77)。


## v0.43.76 release post

**English**

I released mcprism v0.43.76 with new static Python checks for Windows
`os.startfile`. It flags MCP tool inputs that control launch paths, arguments,
or working directories that can redirect relative paths to unexpected files.
It does not run the server. Local scans stay on your machine; live inspection
remains opt-in and does not call tools.

Try the offline demo: install from
[GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.76),
then run `mcprism demo`.

**简体中文**

我发布了 mcprism v0.43.76，新增对 Windows `os.startfile` 的 Python 静态扫描，
可以发现 MCP 工具参数控制启动路径、启动参数，或通过工作目录改变相对路径
指向的情况。扫描不会运行 MCP Server，也不会上传本地数据；实时检查需主动开启，
且不会调用工具。

安装后运行 `mcprism demo` 可离线体验：
[GitHub Release 下载页](https://github.com/HUA503/mcprism/releases/tag/v0.43.76)。

## v0.43.75 release post

**English**

I released mcprism v0.43.75. It scans MCP server configs and supported source
code before an AI client connects, and its reports now make hidden Unicode
formatting characters visible as code points. This release also expands
prompt-injection coverage and improves terminal report readability. Local
scans stay on your machine; live inspection is opt-in and does not call tools.

Try the offline demo: install from
[GitHub Releases](https://github.com/HUA503/mcprism/releases/tag/v0.43.75),
then run `mcprism demo`.

**简体中文**

我发布了 mcprism v0.43.75。它可以在 AI 客户端连接 MCP Server 前扫描配置和
支持的源码；新版报告会把隐藏的 Unicode 格式字符显示为码点，并改进提示注入
检测和终端报告可读性。本地扫描不会上传数据；实时检查需主动开启，且不会调用工具。

安装后运行 `mcprism demo` 可离线体验：
[GitHub Release 下载页](https://github.com/HUA503/mcprism/releases/tag/v0.43.75)。

## The hook

**One line**
mcprism is a single Go binary for checking MCP server configs, source code, and
official Registry metadata before an AI agent uses them.

**The problem in one sentence**
The MCP server you add to Claude or Cursor is a package from the internet that
runs on your machine with your credentials, and the client does not audit it.

**Why this and not an existing scanner**
mcprism is one Go binary with no runtime dependencies. Local config and source
scans run offline; Registry commands fetch public metadata from the official MCP
Registry; live probing is opt-in. When probing, it lists tools without invoking
them; optional `--read-content` checks bounded prompt/resource text without
calling tools. It brings policy and CI checks to MCP server review, and
Go source analysis follows tool-controlled inputs through exported helpers
in local module packages; Rust directory scans follow explicitly imported
helpers inside the same Cargo package. Both have bounded traversal. It
automatically discovers configs from Amp, LibreChat, Mistral Vibe, Kilo Code, Claude, Codex, Pi, Cursor, VS Code, Windsurf,
Cline, Roo Code, Gemini CLI, Qwen Code, Antigravity, OpenCode, ZCode, Kiro, Amazon Q,
GitHub Copilot CLI, Trae, OpenClaw, Hermes Agent, and Zed.
For ongoing review, `inventory save` and `inventory verify` detect changes to
tools, resources, resource templates, and prompts, including metadata; the lock
stores fingerprints and opaque resource IDs, not raw descriptions, schemas,
metadata, or resource URIs. The
GitHub Action can enforce that check in CI.
Automatic config discovery includes GitHub Copilot CLI's user and
repository-level MCP configurations and its installed plugins' bundled MCP
configs, ZCode's user, workspace, and shared `.agents/mcp.json` configurations,
plus Zed's user, project, and agent-profile settings.
Inventory commands connect to the server to enumerate MCP capabilities, so run
them on a dedicated runner without secrets.

**Title candidates**
- Show HN: mcprism, one Go binary to check MCP servers before an AI connects
- Show HN: Scan MCP servers for shell and secrets before my AI agent runs them
- Your AI agent's MCP servers can run shell on your machine

---

## Hacker News (Show HN)

**Where:** https://news.ycombinator.com/submit
**Title:** Show HN: mcprism – check MCP servers before your AI connects
**URL:** https://github.com/HUA503/mcprism
**First comment / text (paste as the first comment after submitting):**

```
Hi HN. I built mcprism, a security scanner for MCP (Model Context Protocol) servers.

MCP lets AI clients connect to tools and data from third-party servers. Those
servers can run with your user permissions, read local files, and reach the
network, so I wanted a way to review them before connecting.

mcprism checks discovered client configs and supported local source code. With
explicit live probing, it lists tool and resource metadata without calling
tools. Local scans run offline and don't upload configs or reports; Registry
lookups fetch public metadata, and live probing is opt-in.

Source review includes Ruby and PHP and an offline vulnerable-source demo across
all 11 supported languages (10 analyzers; JavaScript and TypeScript share one).
It also checks Docker build files for likely secrets, unpinned base images and
explicit root users.

Try the built-in, offline demo (the installer verifies the release checksum):

```sh
curl -fsSL https://raw.githubusercontent.com/HUA503/mcprism/main/install.sh | sh
mcprism demo
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/HUA503/mcprism/main/install.ps1 | iex
mcprism demo
```

The scanner covers config risks, secrets, source-code paths to process, network
and file sinks, and suspicious instructions in server metadata. It emits readable
reports plus SARIF, JUnit and CycloneDX for CI. The analysis is deterministic
and bounded, not a proof of safety; source checks are language-specific and
metadata checks use known patterns, so findings need review.

Project and release: https://github.com/HUA503/mcprism
MCP attack-surface examples: https://github.com/HUA503/mcprism/blob/main/docs/MCP-ATTACK-SURFACE.md

If you try it, what MCP client or server should I make easier to review? I'd
also appreciate examples of false positives or confusing results.
```

---

## Reddit

Use the account you already use. r/netsec has account-age and karma rules and
wants original research, so lead with the writeup. The user-facing subs accept
a tool post if the text is honest about what it is.

### r/netsec
**Title:** Your AI agent's MCP servers can run shell on your machine
**Body:**
```
Writeup of the MCP (Model Context Protocol) trust model, with the configs and tool descriptions a hostile server uses: remote code piped to a shell at launch, prompt injection in tool descriptions, secret theft from the inherited environment, and reaching the cloud metadata endpoint. Includes a scanner I wrote to check servers before connecting.

https://github.com/HUA503/mcprism/blob/main/docs/MCP-ATTACK-SURFACE.md
```

### r/cybersecurity
**Title:** I built a local-first MCP server security scanner in Go
**Body:**
```
MCP is how Claude, Cursor and Copilot connect to third-party tools. A local MCP server is a package that runs on your machine as your user, inherits your env (cloud and API keys), can run shell and can talk to the network. The client starts it but doesn't audit it.

mcprism scans the config and the server's MCP capabilities before you connect: remote-code-in-shell launch commands, injected instructions in tool descriptions, secrets by type and entropy, and network targets like 169.254.169.254. It outputs a score and grade mapped to OWASP MCP. MCP inventory locks can also detect changes to tools, resources, templates, and prompts between trusted reviews.

It's a single Go binary with no runtime dependencies. Local config and source
scans run offline; registry checks fetch public metadata, and live probes are
opt-in. It has policy-as-code and SARIF/JUnit output for CI. A clean scan is
not proof of safety; it helps surface checkable risks before you trust a package.
MCP inventory locks can flag changes to tool, resource, resource template, and prompt definitions.

https://github.com/HUA503/mcprism
```

### r/devsecops
**Title:** Scan MCP servers in CI with SARIF and JUnit output (single Go binary)
**Body:**
```
We started treating MCP configs like dependencies: scan them in CI and gate on
the result. mcprism is a Go binary with no runtime dependencies. Local config
and source scans run offline; the optional Registry commands fetch public
metadata, and live probing is opt-in. It reads launch commands, checks source
code and tool metadata, and flags shell+network risks, injected descriptions,
secrets, and metadata endpoints. YAML policies and SARIF, JUnit XML, CycloneDX,
and CSV output let teams gate on a score or grade. The GitHub Action also lists
source paths skipped by analysis bounds and exposes `coverage-warning-count`.

https://github.com/HUA503/mcprism
```

### r/ChatGPTCoding (also works in r/ClaudeAI, r/cursor)
**Title:** Check an MCP server before adding it to your AI client
**Body:**
```
Quick PSA. Every MCP server you add runs code on your machine with your keys in the environment. A bad one can run shell commands or read your AWS/OpenAI tokens and send them out, and the app doesn't check it for you.

I wrote mcprism to check MCP servers before connecting them. It reviews the
launch config and source code, can inspect capability metadata without invoking tools,
and gives each server a grade. Local scans are offline; Registry checks fetch
public metadata, and live probing is opt-in. It is one Go binary and works in CI.
For ongoing changes, save an MCP inventory lock and verify it in CI; this opt-in
check connects to the server and should run without secrets.

https://github.com/HUA503/mcprism
```

---

## X / Twitter

Post with the demo GIF (assets/demo.gif) attached.

```
The MCP servers you add to Claude or Cursor are packages from the internet that run on your machine with your AWS, GitHub and OpenAI keys.

A malicious one can run shell and exfiltrate them. The client doesn't audit this.

mcprism is one Go binary for checking MCP servers before you connect:
· remote-code-in-shell launch commands
· injected instructions in tool descriptions
· leaked secrets, metadata endpoints
· policy-as-code, SARIF/JUnit for CI

Go, no runtime dependencies. Local scans stay on your machine; Registry lookups
fetch public metadata from the official MCP Registry, and live probing is opt-in.

https://github.com/HUA503/mcprism
```

---

## Chinese channels

For every post, distinguish local offline scans from online Registry lookups.
The Registry commands send the search term or server name to the official MCP
Registry for public metadata; they never start or connect to the listed server.

### V2EX (/go/create 或 /go/programmer)
**Title:** mcprism：MCP 安全扫描器，支持 Registry、源码和 CI
**Body:**
```
MCP 现在 Claude、Cursor、VS Code 都内置了，但加一个 server 基本等于在本机跑一个网上的包（npx -y、pip/uv 或远程 URL）。这个进程以你的用户身份运行，继承环境变量里的 AWS、GitHub、OpenAI 密钥，能执行 shell、能联网，客户端默认不会审查它。被抢注或重新发布的包就是供应链问题。

mcprism 可以在连接前静态扫描 server 配置和源码：识别管道执行远程脚本的启动命令、按类型和熵识别密钥、检查云元数据等网络目标，给出 0-100 分和 A-F 评级，映射 OWASP MCP。主动开启动态探测后，它会枚举工具并检查描述里的注入指令，但不会调用工具。

源码分析遇到文件大小、目录深度或总源码量限制时会明确列出跳过的路径；GitHub Action 也会显示覆盖警告数量，避免把受限扫描误当作完整扫描。

单个 Go 二进制，无运行时依赖。本地配置和源码扫描离线运行；Registry 命令会查询官方目录的公开元数据，动态探测则需显式开启。支持 YAML 策略和 SARIF/JUnit/CycloneDX，可放进 CI 按评级设门禁。还可保存 MCP 能力定义指纹，发现 tools、resources、资源模板和 prompts 的变化，并在 CI 中拦截未经审查的变化。`mcprism scan` 可检查 Amp、LibreChat、Mistral Vibe、Kilo Code、Claude、Codex 及其已安装插件内置的 MCP server（包括 Codex 和 ChatGPT 桌面端插件）、Pi（用户级 `~/.pi/agent/mcp.json` 和项目级 `.pi/mcp.json`）、LM Studio、Jan、Warp、AnythingLLM Desktop、Cursor、VS Code、Windsurf、Cline、Roo Code、Gemini CLI、OpenCode、OpenClaw、Hermes Agent、Kiro、Amazon Q、GitHub Copilot CLI、Trae 等客户端的 MCP 配置；Trae 项目配置使用 `.trae/mcp.json`，需在 IDE 中开启 **Enable Project MCP**；`mcprism vet` 可在添加前审查一个包、URL、启动命令或本地源码目录。

Cherry Studio 的 MCP server 可从“设置 → MCP → MCP 服务器 → 添加 → 导出为 JSON”导出。将官方 `mcp-servers.json` 文件放在项目目录或其父目录后，`mcprism scan` 会自动发现；应用内部状态不会被读取。

Open WebUI 将 MCP 连接保存在管理员界面而非本地配置文件，mcprism 不会自动发现；管理员可按[审查指南](https://github.com/HUA503/mcprism/blob/main/docs/OPEN-WEBUI.zh-CN.md)检查 Streamable HTTP 端点。

中文攻击面分析（含示例）：https://github.com/HUA503/mcprism/blob/main/docs/MCP-ATTACK-SURFACE.zh-CN.md
安装原生二进制并离线体验 demo：https://hua503.github.io/mcprism/zh-cn/#try-it
仓库：https://github.com/HUA503/mcprism
```

### 即刻 / 朋友圈（短）
```
给 AI 接入的 MCP server 会以你的权限访问工具和数据，配置不当或恶意实现可能带来安全风险。

mcprism 可以检查配置、部分源码和官方 MCP Registry 中公开的启动/远程连接信息，也能在用户显式开启时枚举 MCP 能力元数据（不会调用工具）。本地配置和源码扫描离线运行；Registry 查询会访问官方目录；动态探测会连接目标。单个 Go 二进制，还可接入 CI；保存 MCP 能力指纹后，也能在下次接入时发现 tools、resources、资源模板和 prompts 的定义变化。
最新版、无需 npm 的安装方式和离线 demo：https://hua503.github.io/mcprism/zh-cn/#try-it
https://github.com/HUA503/mcprism
```

---

## What to do, in order

1. **Find real early users.** Ask MCP maintainers and security engineers to try a concrete workflow and share honest feedback. Invite a star only when someone finds the project useful; avoid coordinated or artificial star activity.
2. **Post to one or two places where your account has history.** Start with Show HN and one Reddit sub; don't cross-post the same text across many subs the same day.
3. **Timing.** Choose a weekday window when your target audience is likely to be online, then stay available to answer questions. Test timing with actual engagement rather than relying on a fixed schedule.
4. **Post X with the GIF**, and reply with the thread if you have follow-ups.
5. **Use the repository social preview.** GitHub's repository page currently serves the social preview (verified Dec 3, 2026). The source image is [`assets/social-preview.jpg`](../assets/social-preview.jpg), 1280 × 640 and under 1 MB. Pair shared posts with the release link and check the card after publishing.
6. **Watch the proposal issue** at
   https://github.com/bh-rat/awesome-mcp-enterprise/issues/154. It is still open
   and has no approval label. Update its release and project evidence only after
   the maintainers approve it; do not open a listing PR before then.
7. **Reply to comments early.** The first hour of discussion decides how far a Show HN or Reddit post travels.

## Tracking

| Channel | Posted | Result | Notes |
| --- | --- | --- | --- |
| Show HN |  |  |  |
| Reddit (which sub) |  |  |  |
| X |  |  |  |
| V2EX |  |  |  |
| [GitHub Discussions](https://github.com/HUA503/mcprism/discussions) | Enabled Dec 2, 2026; start-here thread refreshed Dec 3; [v0.43.81 announcement](https://github.com/HUA503/mcprism/discussions/274) posted Dec 10 | The bilingual getting-started thread [#263](https://github.com/HUA503/mcprism/discussions/263) leads with native installs and an offline demo, and explains incomplete discovery. The follow-up shows how to filter auto-discovery to one client. | Community |
| [npm](https://www.npmjs.com/package/mcprism) | v0.43.62 remains `latest`; publishing v0.43.81 was attempted twice on Dec 10 and failed with registry 404 during `npm publish` | Optional launcher. Ordinary releases do not publish npm. The manual workflow uses Node 26.14.0 with bundled npm 11.21.2 for OIDC publishing, without a separate global npm install. Before retrying, the owner must verify or recreate the npm Trusted Publisher for `HUA503/mcprism` / `release.yml` and allow direct `npm publish`. The old package rejects valid `--fail-on` values until a newer version is published. | Distribution |
| WinGet | [PR #494059](https://github.com/microsoft/winget-pkgs/pull/494059) merged Dec 3, 2026; [update PR #496768](https://github.com/microsoft/winget-pkgs/pull/496768) for v0.43.75 merged Dec 4; [v0.43.81 PR #502479](https://github.com/microsoft/winget-pkgs/pull/502479) merged Dec 10; [v0.43.83 PR #503021](https://github.com/microsoft/winget-pkgs/pull/503021) merged Dec 11; [v0.43.84 PR #503094](https://github.com/microsoft/winget-pkgs/pull/503094) remains open as a draft | The official catalog currently includes v0.43.83 (verified against the current `winget-pkgs` manifest directory). The local manifests are prepared for v0.43.85, but the existing v0.43.84 first-package PR is still a draft awaiting community review, so v0.43.85 has not been submitted to WinGet. | Distribution |
| VS Code Marketplace | Pending publisher setup | `release.yml` supports OIDC publishing after the `hua503` publisher configures trusted publishing and `VSCODE_MARKETPLACE_PUBLISH=true`. Until then, the matching VSIX is available from GitHub Releases. | Distribution |
| [Open VSX](https://open-vsx.org/extension/hua503/mcprism) | Pending initial publication | `release.yml` has a stable-release-only OIDC job gated by `OPEN_VSX_PUBLISH=true`. Open VSX requires one manual token-based upload before Trusted Publishing can be registered. See [setup steps](OPEN-VSX-PUBLISHING.md). | Distribution |
| JetBrains Marketplace | Pending initial manual upload | `release.yml` now has a gated publishing job. Upload a stable ZIP once to create/configure the Marketplace entry, then add `JETBRAINS_MARKETPLACE_TOKEN` and set `JETBRAINS_MARKETPLACE_PUBLISH=true`; subsequent stable releases publish automatically. See [setup steps](JETBRAINS-PUBLISHING.md). | Distribution |
| [Project website](https://hua503.github.io/mcprism/) | Live Dec 3, 2026 | Bilingual English/Chinese landing page deployed from `main` with GitHub Pages Actions; release workflow now triggers a deployment after updating version pins. Repository homepage points here; all nine README language editions link to the site. | Discovery and onboarding |
| GitHub Actions Marketplace | Not listed (checked Dec 10, 2026; Marketplace search returns 0 results) | The public repository has one root composite action. Listing copy and owner publishing steps are prepared in [the Marketplace guide](GITHUB-ACTION-MARKETPLACE.md); the owner must accept the Developer Agreement and complete the release UI's 2FA step. Add the listing link to the READMEs and site once it is live. | Distribution |
| [awesome-agent-security](https://github.com/basitalisandhu/awesome-agent-security/pull/38) | PR #38 ready for review Dec 10, 2026 | Adds mcprism to the MCP server and skills scanner list; entry describes offline-first config/source/metadata review, CI policy gates and opt-in live inspection without tool calls. The list requires maintained, documented projects and one-sentence descriptions. | Agent security tools |
| [awesome-agentic-mcp-security](https://github.com/mcp-security-project/awesome-agentic-mcp-security/pull/44) | Open and mergeable; listing refreshed Dec 11, 2026 | Rebased onto upstream main `26db873` per the maintainer's Nov 10 request; entry now names all 11 supported SAST languages (10 analyzers; JavaScript and TypeScript share one), including Ruby and PHP, while retaining static-by-default scans and opt-in live inspection that never calls tools; awaiting review | MCP Scanners |
| [AIM-Intelligence/awesome-mcp-security](https://github.com/AIM-Intelligence/awesome-mcp-security/pull/78) | PR #78 opened and marked ready for review Dec 10, 2026 | Adds mcprism to the Tools list; contribution guide accepts PRs, and the repository had no mcprism entry when checked. Awaiting maintainer review | MCP security tools |
| [awesome-ai-pentesting](https://github.com/skyvanguard/awesome-ai-pentesting/pull/28) | PR #28 opened Dec 11, 2026; open and mergeable | Adds mcprism to AI Security, which accepts tools that protect AI systems without using AI/ML. README format and checker tests pass; link check reports two existing 530 errors from the maintainer's own website, not the mcprism URL; rerun is unavailable to this account | AI security tools |
| [Puliczek/awesome-mcp-security](https://github.com/Puliczek/awesome-mcp-security/pull/405) | Closed by maintainer Nov 30, 2026 | Revisit only after meeting the published criteria: 50+ stars, at least 3 months of project history, and a commit within the prior 6 months; current repo has 4 stars | Tools and code |
| [awesome-mcp-enterprise](https://github.com/bh-rat/awesome-mcp-enterprise/issues/154) | Open; no labels (checked Dec 10, 2026; last updated Sep 30) | Proposal still links to v0.2.0; refresh its evidence to v0.43.81 only if maintainers approve the proposal. Do not open a PR before `approved-for-pr`. | Emerging list |
| mcp.so / Glama |  |  | These catalog servers; list only if a tools section applies |

