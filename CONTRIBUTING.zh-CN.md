# 参与贡献 mcprism

感谢你想帮助改进 mcprism！无论是报告误报/漏报、完善文档、添加客户端支持，还是修复代码，都欢迎参与。

## 开始开发

需要 Go **1.25 或更高版本**。

```sh
git clone https://github.com/HUA503/mcprism.git
cd mcprism

go build ./...                 # 构建所有包
go run ./cmd/mcprism demo      # 查看内置示例
go vet ./...                   # 静态检查
gofmt -l .                     # 应无输出
go test ./...                  # 运行全部测试
```

## 代码结构

```text
cmd/mcprism/            CLI 入口（Cobra）
internal/config/        配置解析、客户端自动发现
internal/protocol/      MCP JSON-RPC、stdio、HTTP/SSE 客户端
internal/rules/         配置、能力、元数据和提示注入规则
internal/sast/          各语言源码分析与数据流追踪
internal/policy/        profile、规则覆盖、抑制和 CI 门禁
internal/report/        table、JSON、SARIF、Markdown、HTML、JUnit、CSV、CycloneDX
internal/registry/      MCP Registry 客户端和 package 审计
internal/inventory/     MCP 能力清单锁文件和变更检查
internal/baseline/      发现项基线比较
internal/tui/           交互式终端界面
editors/                VS Code 和 JetBrains 集成
npm/                    可选的 npm 启动包
examples/               示例配置和模拟 server
docs/                   架构、规则、SAST、策略和集成说明
```

## 改进检测

先判断改动属于哪类检查：

- 配置、能力和工具/提示元数据检查放在 `internal/rules/`，对应测试放在 `internal/rules`。
- handler 到危险 sink 的源码数据流检查放在 `internal/sast/`，对应的易受攻击和安全代码样例放在 `internal/sast`。

好的检测应当**确定性强、信号明确、误报少**，无需 LLM 或网络。新增检查时，请提供：

1. 稳定的 `MCP###` 规则编号，并尽可能映射到 OWASP MCP 风险，见 [`docs/RULES.md`](docs/RULES.md)。
2. 清晰的 `Evidence`、`Description`、`Advice`，以及可用的 `References`。
3. 能复现问题的回归样例；适用时也提供不会误报的安全反例。
4. `docs/RULES.md` 中的规则说明，以及相关中英文 README 更新。

源码规则的支持范围因语言而异。若增加语言入口、helper 追踪或 sink，请同步更新 [`docs/SAST.md`](docs/SAST.md)，明确列出能力和边界，避免把有限追踪描述成完整程序分析。

更改客户端配置支持时，请更新对应示例和中英文 README。若功能会影响其他语言的客户端说明，也请检查 `docs/i18n/` 下对应的内容。

## 提交和 PR

- 使用 [Conventional Commits](https://www.conventionalcommits.org/)，例如 `feat: detect X`、`fix: avoid Y false positive`、`docs: clarify Z`。
- 每个 PR 聚焦一个逻辑变更，并说明改了什么、为什么改；如果有关联 issue，请附上链接。
- 提交前运行 `gofmt`、`go vet ./...` 和 `go test ./...`；也可先运行改动涉及的包测试，例如 `go test ./internal/sast`。
- 新规则要包含正例和适用的安全反例，避免提交密钥或其他无关改动。

## 反馈问题和安全漏洞

- 误报、漏报和建议：使用 [检测反馈表](https://github.com/HUA503/mcprism/issues/new?template=detection_feedback.yml)。可以用中文或英文填写。只提供最小化、脱敏的复现片段；不要上传原始配置、扫描报告、专有源码、凭据、私有 URL、用户名或敏感路径。
- Bug 和功能建议：通过仓库的 issue 模板提交，发帖前搜索是否已有相同问题。
- mcprism 本身的安全漏洞：**不要公开发 issue**，请按 [`SECURITY.md`](SECURITY.md) 私下报告。

所有贡献均根据项目的 [MIT 许可证](LICENSE)发布。英文版见 [`CONTRIBUTING.md`](CONTRIBUTING.md)。
