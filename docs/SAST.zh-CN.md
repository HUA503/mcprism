# 源码安全分析（SAST）说明

配置扫描只能看到 MCP server 如何启动、被授予什么权限；源码扫描则进一步检查工具 handler 如何处理 agent 提供的参数。mcprism 将工具参数视为不可信输入，检查它们是否流入命令执行、网络请求、文件路径等危险操作。

```sh
mcprism vet ./path/to/server
mcprism vet ./path/to/server.py
mcprism vet ./path/to/server --format sarif --output mcprism.sarif
```

`vet` 默认只读取源码，不会构建或运行项目，也不需要网络。GitHub 仓库扫描（`--repo`）会下载有大小限制的源码归档到临时目录；不会执行仓库代码或下载依赖。

## 检查范围

当前识别 JS/TS、Python、Go、Rust、Java、C#、Kotlin、Swift、Ruby 和 PHP 中的一组常见 MCP 工具入口，并按语言检查适用的风险：命令/进程调用、agent 可控的网络目标（SSRF）、路径操作、动态代码或模块加载、不安全反序列化及硬编码凭据。Ruby 覆盖继承 `MCP::Tool` 的类中常规 `call` 方法及同类实例 helper；简单赋值、双引号字符串 `#{...}` 插值和反引号命令可沿位置参数与关键字参数传递污点，包括 Ruby 3 的 `helper(command:)` 关键字简写，最多跟踪 8 层调用和 64 种污点状态。也支持 `system command` 这类不带括号的常见调用，并报告动态代码执行及 agent 参数传入 `Marshal.load`、`Marshal.restore` 和 `YAML.unsafe_load`。Ruby 不解析完整语法、不解析动态分派或跨文件 helper；达到方法或状态上限时会给出覆盖警告。PHP 识别官方 SDK 的 `#[McpTool]` 方法，追踪方法内局部赋值和插值变量，并沿同文件中唯一声明的顶层函数按位置传递参数污点，最多跟踪 8 层调用和 64 种污点状态；命名参数和参数展开不会跟踪。它会检查命令、网络、文件、动态 include 和反序列化操作，排除入口方法中 `RequestContext` 类型的参数；不解析方法动态分派、依赖注入、跨文件 helper、`use function` 别名或多 namespace 文件。达到追踪上限时会给出覆盖警告。也会检查 `Dockerfile`、`Containerfile` 及带后缀的变体中的敏感 `ARG`/`ENV` 声明，发现的凭据值会在报告中遮蔽。各语言的入口、API 和安全写法示例见英文详表 [SAST.md](SAST.md)。

Python 的 FastMCP `@mcp.tool(...)` 装饰器支持多行参数和叠加装饰器；handler 函数签名支持多行参数、嵌套类型标注和包含函数调用的默认值表达式，不会因此截断后续参数的污点追踪。

Python 检查也覆盖 `asyncio.create_subprocess_shell` 和
`asyncio.create_subprocess_exec`：由工具参数控制的 shell 命令字符串会报为
严重命令执行风险；exec 形式则区分工具是否能选择可执行程序或只控制参数。
当 event loop 变量来自 `asyncio.get_event_loop()` 或
`asyncio.get_running_loop()` 时，也会检查低层接口
`loop.subprocess_shell` 和 `loop.subprocess_exec`。
同时检查标准库 `os.exec*`、`os.spawn*` 和 `os.posix_spawn*` 接口，区分由工具参数控制的可执行路径和进程参数。
Java SAST 也会检查已声明为 `ProcessBuilder` 的对象后续调用 `.command(...)` 设置命令的写法；工具参数控制可执行文件时报严重风险，控制固定命令的后续参数时报中危风险。C# SAST 会检查已识别的 `ProcessStartInfo` 对象初始化器及后续对 `FileName`、`Arguments` 和 `ArgumentList` 的设置，当该对象传给 `Process.Start(info)`，或通过已识别的 `Process` 对象设置 `process.StartInfo` 后调用 `process.Start()` 时报告；也会跟踪类型明确的 `process.StartInfo = info` 赋值和 `Process` 对象初始化器。工具参数控制启动文件时报严重风险，控制参数时报中危风险；其他对象别名和字段不在追踪范围内。

JS/TS 支持新版 `McpServer.registerTool(...)`、旧式 `.tool(...)` 及底层 request handler，并可提取代码块和简写箭头回调、直接传入的稳定具名 handler，以及通过显式模块命名空间导入的 handler。跨文件 handler 仅在扫描范围内能唯一解析到本地导出时才会跟踪。

MCP806 和 MCP808 报告中的代码片段会将匹配到的凭据替换为 `[REDACTED]`，避免分享扫描报告时再次暴露密钥。Docker 检查对疑似密钥变量名给出中危提示；识别到常见凭据前缀时为高危。普通低熵值和明显占位符会跳过。MCP809 会提示没有 digest 的外部 `FROM` 镜像；跳过 `scratch`、已命名的前置构建阶段、已含 digest 的镜像和动态变量镜像，不会联网解析标签。固定 digest 有助于构建可复现，但需配合 Dependabot 或 Docker Scout 等方式审查更新，及时获取安全修复。MCP810 只报告最终镜像阶段明确设置为 `root`/UID 0 的情况，并沿已命名的前置构建阶段追踪显式 `USER` 设置；不会联网推断基础镜像默认用户。Docker 转义指令及反斜杠/反引号续行会被识别，但不会求值 shell 展开表达式。

分析器是轻量、离线的模式匹配和有限数据流追踪，不是完整的 AST 或全程序污点分析器。Go 使用标准库 parser 识别函数边界；不同语言的分析能力并不相同。对多种语言，mcprism 能追踪局部别名、传给明确 helper 的参数和部分跨文件 helper 链，但不会建立任意调用图。对已识别的 Go MCP handler，传给已解析 helper 的 `CallToolRequest` 会作为不可信输入继续追踪，因此 helper 内部提取的工具参数仍能流向危险 sink。

## 已知边界

- 动态分派、反射、一般函数返回值、复杂对象图、动态计算的属性名，以及不受支持的框架注册方式，可能使数据流中断或入口无法识别。JS/TS 和 Python 有限支持 helper 的显式返回表达式直接赋给局部变量的情况：Python 仅当每条 return 都简单且可解析时才汇总返回 taint，裸 return 和复杂表达式仍保守处理；JS/TS 也要求每条简单显式 return 都可解析。Go 还可摘要仅由局部声明、简单标识符赋值和一条顶层 `return` 组成的直线 helper，并按位置对应多返回值。Go 会按顺序追踪 helper 内局部变量的重新赋值。分析器只把实际流入返回值的参数视为受控，因此静态 allow-list 查找的结果不会因输入键而被标记为受控。更复杂的控制流或赋值仍按保守规则处理。
- 跨文件追踪仅覆盖明确导入或能唯一解析的本地 helper，且受语言、扫描目录、文件数量、总大小及调用深度限制；通常不跟踪第三方依赖、重导出或宏展开。Python 会解析扫描根目录内父包均有 `__init__.py` 的绝对 dotted import；模块与同名 package 冲突时跳过，且不会读取扫描根目录以外的文件。
- 危险 sink 仍由特征模式识别。非典型封装、生成代码或特殊语法可能漏报；安全包装未被识别时也可能误报。Go、Python 多返回路径或无法解析的 helper 仍可能把常量白名单结果保守地视为受控，应结合代码复核。
- 扫描受大小和目录深度限制。遇到跳过的文件、索引上限或无法读取的路径时会报告覆盖警告；检查 SARIF、JSON 或终端输出中的警告。CI 可启用 `vet --fail-on-coverage-warning`，避免覆盖不完整时静默通过。

因此，干净报告只表示当前规则没有发现已知问题，不构成安全证明。高风险服务应把 mcprism 与完整静态分析、人工审查及隔离环境中的动态验证配合使用。

## 提示注入规则

源码 SAST 与 MCP 元数据/正文的提示注入检测是两套不同检查。注入规则使用离线、确定性的高信号短语特征，覆盖中文、中英混合，以及英文、日文、韩文、西班牙文、法文、德文、葡萄牙文、俄文和阿拉伯文中的部分常见表达；中文和英文规则会识别“忽略所有规则”“不要遵守安全规则”等明确覆盖指令，也会检查把工具返回、网页或检索内容提升为系统/开发者指令的写法。中文规则还会检查去掉标点后的文本，以发现被装饰性分隔符拆开的短语。规则也会检查隐藏 Unicode、HTML/Markdown 和编码块等特征。它不运行模型做语义判断，不能理解所有同义改写、隐晦诱导或新型表达。匹配到已知短语也应结合上下文判断，不能单凭命中认定 server 恶意。

## 参与改进

增加规则时，优先选择信号清晰、可复现、误报较少的模式。源码规则位于 `internal/sast`，元数据投毒规则位于 `internal/rules/poisoning.go`；项目贡献指南要求为新增规则添加正反例测试，并在提交前运行 `go vet ./... && go test ./...`。规则应指出可修复的风险，不应声称覆盖所有语言写法。

```sh
mcprism vet ./path/to/server --fail-on-coverage-warning
```

GitHub Actions、SARIF 上传示例和规则详情见[主 README](../README.zh-CN.md)及 [SAST.md](SAST.md)。
