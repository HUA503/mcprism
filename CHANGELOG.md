# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
semantic versioning.

## [Unreleased]

## [0.43.89] - 2026-12-20

### Added

- Add `doctor --require-servers` to fail automation when discovery finds no MCP
  servers while preserving table and JSON diagnostics.

## [0.43.88] - 2026-12-20

### Added

- Filter the built-in rule catalog by category and exact default severity in
  both table and JSON output.

## [0.43.87] - 2026-12-20

### Added

- Add `inventory save --require-complete` to prevent writing a partial lock and
  `inventory verify --require-complete` to fail CI on enumeration warnings.

## [0.43.86] - 2026-12-20

### Added

- Filter `doctor` diagnostics by client using the same matching rules as `scan`.

### Changed

- Update release docs to match the SBOM and portable provenance assets already
  published.

### Fixed

- Discover installed GitHub Copilot CLI plugins when `COPILOT_HOME` contains
  glob metacharacters such as `[` or `]`.
- Preserve Python positional helper-argument mapping when signatures use `/`
  for positional-only parameters.
- Recognize MCP handlers and helpers with multiline Python function signatures.
- Parse nested Python parameter types and default expressions without truncating signatures.
- Send required MCP routing headers for modern Streamable HTTP content reads.

## [0.43.85] - 2026-12-11

### Added

- Discover MCP configs bundled in installed GitHub Copilot CLI plugins, including Agent Plugins `mcp.json` and legacy Copilot manifests.
- Auto-discover ZCode MCP servers from user/workspace `.zcode` configs and the shared `.agents/mcp.json` format.
- Auto-discover Pi MCP servers from the user agent directory and project `.pi/mcp.json`.
- Add machine-readable JSON output to `inventory verify`, including definition
  changes and enumeration-coverage warnings, with a versioned JSON Schema.

### Fixed

- Recognize Python FastMCP tool handlers with multiline and stacked decorators.

## [0.43.84] - 2026-12-11

### Added

- Generate a CycloneDX SBOM for every release archive and include it in the attested checksum manifest.
- Add a Simplified Chinese sample report with a language switch from the English report.
- Follow PHP tool arguments through direct calls to uniquely declared local
  functions, with bounded same-file helper tracing and coverage warnings; the
  PHP source demo now shows a command sink behind two helpers.
- Follow Ruby tool arguments through direct same-class instance helpers,
  including keyword arguments, with bounded tracing and coverage warnings.
- Preserve Ruby 3 keyword shorthand when propagating taint into helper methods.
- Recognize Ruby sinks written without parentheses, including `system command`.

### Fixed

- Redact command and URL credentials consistently in terminal, HTML, Markdown,
  and CycloneDX output; omit raw environment variables, headers, commands, and
  arguments from `inspect --format json`.
- Reduce prompt-injection false positives from benign “you are now” descriptions.
- Stop treating generic “before you …” and “run the command” wording as high-risk injection by itself.
- Avoid treating Ruby instance or global callable variables as same-class
  helper method calls.
- Announce successful and failed website code-copy actions to screen readers.

### Changed

- Improve HTML report layout on narrow screens and make findings tables
  horizontally scrollable on mobile.
- Document that the WinGet catalog still offers `0.43.81` while the `0.43.83` update PR is open.
- Improve landing-page heading wrapping and touch target sizes across locales.
- Restrict VS Code Marketplace publishing to stable version tags.
- Skip CI, CodeQL, and Scorecard for changes limited to docs, site files, and image assets; scheduled scans still run.

## [0.43.83] - 2026-12-11

### Fixed

- Parse legacy Docker `ENV name value` declarations as one variable even when
  the value contains `=`, so secret-like variable names are still reviewed.

## [0.43.82] - 2026-12-11

### Added

- Extend source analysis with Ruby and PHP MCP tool handlers, and include
  vulnerable source examples for all 11 supported languages in `demo --source`
  (JavaScript and TypeScript share one analyzer).
- Check Dockerfile and Containerfile variants for secret-like build arguments
  and environment variables, unpinned base images, and explicit root users in
  final stages. Secret values are redacted from findings.
- Detect prompt-injection directives that explicitly elevate untrusted tool or
  retrieved content above system/developer instructions, including Chinese and
  mixed Chinese-English phrasing.

### Changed

- Run the Nix package workflow only when Go sources, embedded examples, or Nix
  package inputs change, avoiding unrelated builds on documentation-only work.

- Improve bounded variable tracking for mutable maps and aliases in JavaScript,
  TypeScript, Python and Go source analysis.
- Show the highest-priority findings and clearer report counts in GitHub Action
  summaries; wrap long terminal findings and remediation advice.
- Add a Brazilian Portuguese getting-started guide and localized project site.

## [0.43.81] - 2026-12-10

### Added

- Detect MCP App UI resources linked from tool metadata and inspect bounded UI
  text when `--read-content` is enabled, without rendering HTML or calling tools.
- Surface declared MCP App browser permissions and CSP origins as informational
  findings, with the requested permission or origin shown for review.

### Changed

- Upgrade MCP inventory locks to v3 and fingerprint `_meta` across tools,
  resources, resource templates and prompts without storing raw metadata. v1/v2
  locks must be recreated to track the new fingerprint fields.

## [0.43.80] - 2026-12-10

### Added

- Audit MCPB platform-specific launch overrides and report when bundled source
  is hidden in excluded dependency/build directories or packaged as executable
  and compiled files outside source analysis.
- Let the Linux, macOS and Windows installers use a custom directory through
  `MC_PRISM_INSTALL_DIR`.

## [0.43.79] - 2026-12-10

### Added

- Scan Claude Desktop MCPB bundles, including declared tools and prompts,
  user-configuration defaults, and supported bundled source code without
  executing package contents.
- Follow reassigned Go helper arguments and return values during source review.

### Fixed

- Prevent JavaScript and Go source scans from crashing on unsupported regular
  expression lookaheads.
- Avoid reporting regex-signature constants as possible hardcoded credentials.

### Changed

- Update terminal UI dependencies and the Nix Go module hash.

## [0.43.78] - 2026-12-04

### Added

- Discover MCP servers bundled with installed Claude Code plugins, including
  `.mcp.json`, inline manifests and manifest-referenced config files.

## [0.43.77] - 2026-12-04

### Added

- Detect tool-controlled executables and arguments passed to Bun and Deno
  process APIs in JavaScript/TypeScript handlers.
- Add localized keyboard skip links to all nine homepage languages.

## [0.43.76] - 2026-12-04

### Added

- Detect Python `os.startfile` calls that use tool-controlled paths, launch
  arguments, or working directories that can redirect relative paths.
- Show CodeQL workflow status on the English, Chinese, and translated README
  pages.

### Changed

- Explain how to scan global MCP servers configured in Trae by saving the raw
  JSON to a local file and scanning that file.

## [0.43.75] - 2026-12-04

### Added

- Expand Korean prompt-injection detection for instruction resets, hidden prompt
  disclosure, credential transfer and covert actions.
- Detect deprecated Unicode bidirectional formatting controls that can still
  affect text rendering in older software.

### Changed

- Guide first-time CLI users from the root help through the offline demo,
  static scan, discovery diagnostics and pre-install review.

### Fixed

- Show bidirectional controls, zero-width formatting characters and Unicode
  Tags as visible code-point markers in terminal, HTML and Markdown output,
  while keeping report fields escaped.
- Truncate terminal text by display-cell and grapheme width, preserving a word
  boundary when one is available.

## [0.43.74] - 2026-12-03

### Added

- Add `doctor --require-complete` to return a nonzero exit status when
  discovery reports warnings, while still writing the diagnostic output.

### Fixed

- Report OpenCode local servers with a blank executable instead of accepting
  them as valid server definitions.
- Reject blank commands or URLs in Kilo and OpenClaw, and blank OpenCode URLs.
- Report malformed Zed agent and profile containers instead of silently
  skipping profile-specific MCP configurations.

## [0.43.73] - 2026-12-03

### Fixed

- Reject null or empty command-array server definitions in JSON configs rather
  than counting them as valid servers.
- Report inaccessible discovered configuration paths instead of silently
  treating filesystem inspection errors as missing files.
- Normalize Zed JSON5 settings consistently before reading top-level and
  profile-specific MCP servers.
- Reject unterminated block comments and avoid joining tokens across comments
  while parsing JSONC/JSON5 configurations.

## [0.43.72] - 2026-12-03

### Fixed

- Report invalid Kilo MCP server definitions instead of silently skipping them.
- Report invalid OpenCode MCP server definitions and containers rather than
  silently omitting them from scan results.
- Report invalid server definitions in common JSON client configurations.
- Report invalid OpenClaw MCP sections and server definitions instead of
  silently skipping them.
- Report malformed Zed agent profiles and their MCP server definitions.

## [0.43.71] - 2026-12-03

### Fixed

- Apply severity and policy gates after the interactive results screen exits.

## [0.43.70] - 2026-12-03

### Added

- Add `scan --allow-empty` for explicit targets with no MCP servers; the
  pre-commit hook uses it for client settings that may not contain MCP config.

### Changed

- Include common JSONC, OpenCode, Kilo and Gemini config paths in the
  pre-commit hook's default filter.

### Fixed

- Accept documented severity values such as `--fail-on high` and enforce the
  corresponding finding threshold; allow valid severity gates on empty scans.

## [0.43.69] - 2026-12-03

### Added

- Add `scan --client` to limit automatic discovery to one AI client's configs.

## [0.43.68] - 2026-12-03

### Added

- Add SARIF rule descriptions, remediation help and `security` / OWASP MCP tags
  for richer filtering and guidance in GitHub code scanning.

### Changed

- Bring translated quick-start guides up to date with offline source demos and
  paginated MCP Registry search.
- Show the optional offline source demo on both landing-page languages.
- Synchronize translated roadmap statuses and recent language-analysis milestones.

## [0.43.67] - 2026-12-03

### Added

- Show Go, JavaScript and Python source scanning in `mcprism demo --source`.
- Recognize common Simplified and Traditional Chinese tool descriptions and
  schema parameter names when inferring capabilities and command/URL/path risk.
- Add `mcprism rules --format json` for scripts and integrations that consume
  the built-in rule catalog.
- Add `mcprism profiles --format json` for machine-readable built-in profile
  names and descriptions.
- Add `mcprism registry search --all` to follow pagination through all matching
  official Registry entries.
- Detect explicit English and Chinese requests to ignore or disobey all safety
  rules and instructions in MCP metadata.
- Detect English and Chinese MCP metadata instructions that tell the agent to
  skip user confirmation, consent or authorization.
- Detect tool-controlled values assigned to launched C# `ProcessStartInfo`
  objects through initializers, `FileName`, `Arguments` and `ArgumentList`,
  including `Process.StartInfo` plus instance `Process.Start()` launches.

### Changed

- Stop automatic scans when a discovered MCP config cannot be parsed, so
  incomplete config discovery cannot appear as a clean audit.
- Add `scan --allow-incomplete-discovery` to audit readable configs while
  preserving a non-zero exit status for parse failures.
- Use generic parse warnings for `doctor` table/JSON output and automatic
  discovery, so parser errors cannot echo configuration excerpts.
- Request owner-only permissions for newly written scan reports on Unix-like
  systems because they can contain local paths, MCP metadata and scan evidence.

## [0.43.66] - 2026-12-03

### Added

- Auto-discover Factory Droid user and project MCP configs from
  `~/.factory/mcp.json` and `.factory/mcp.json`.
- Discover Visual Studio's Windows user `.mcp.json` and solution `.vs/mcp.json`
  server definitions.
- Detect tool-controlled commands passed to Python's async subprocess APIs,
  including shell injection through `asyncio.create_subprocess_shell`.
- Detect tool-controlled commands passed through Python event-loop subprocess
  methods `loop.subprocess_shell` and `loop.subprocess_exec`.
- Detect tool-controlled executables and arguments passed to Python's
  `os.exec*`, `os.spawn*`, and `os.posix_spawn*` APIs.
- Detect tool-controlled commands set later through a typed Java
  `ProcessBuilder.command(...)` call.

### Fixed

- Keep user-level MCP configs out of `--project-only` scans when a project is
  nested beneath the home directory and a client uses the same relative path.

## [0.43.65] - 2026-12-03

### Added

- Discover LibreChat `librechat.yaml` MCP servers in projects and from a local
  `CONFIG_PATH`, including credential checks for headers and admin API keys.
- Add English and Chinese guidance for manually reviewing Open WebUI MCP
  endpoints, which are stored in the instance's admin UI rather than local files.

### Fixed

- Restrict Codex project auto-discovery to `.codex/config.toml`, avoiding
  unrelated root-level `config.toml` files.

## [0.43.64] - 2026-12-02

### Added

- Auto-discover Kimi Code CLI user and project MCP configs, plus legacy Kimi
  CLI user configs, following their documented data-directory overrides.
- Discover MCP servers declared by enabled Kimi Code plugins, honoring plugin
  and per-server disabled states.
- Attach a portable signed provenance bundle to each release so users can
  verify downloaded artifacts without querying the GitHub attestations API.
- Auto-discover Cherry Studio's official `mcp-servers.json` export from project
  directories, so exported servers are included in ordinary scans.

### Improved

- Follow JavaScript/TypeScript concise arrow helpers during bounded taint
  analysis, including helpers imported from local modules.
- Update website GitHub Action examples together with release version pins.

## [0.43.63] - 2026-12-02

### Added

- Auto-discover Warp desktop, Warp Agent CLI on macOS, and `.agents/.mcp.json`
  MCP configs.
- Auto-discover Jan Desktop and Jan Agent MCP servers from Jan's shared data
  directory on Windows, macOS, and Linux, following relocated data folders and
  the Jan-specific environment overrides.
- Document how to scan Cherry Studio's exported MCP server JSON without
  implying unsupported automatic discovery.
- Discover MCP servers bundled in installed Codex and ChatGPT desktop plugins,
  including portable `mcp.json` and the legacy `.mcp.json` format.
- Auto-discover LM Studio MCP servers from its user-level `mcp.json` on
  Windows, macOS, and Linux.
- Auto-discover AnythingLLM Desktop MCP servers from its application storage
  directory on Windows, macOS, and Linux.

## [0.43.62] - 2026-12-01

### Added

- Add `mcprism doctor --format json` for scripts and editors, including
  structured config-discovery warnings that do not echo parser excerpts.
- Prepare the JetBrains Marketplace publishing job for stable releases after
  the owner completes the one-time Marketplace setup.
- Add bilingual WinGet manifests for portable x64 and ARM64 packages, pending
  acceptance by the community repository.

### Improved

- Make npm publishing a manual opt-in for a selected existing stable release;
  normal release tags no longer publish or bump the npm launcher.
- Enumerate paginated MCP resource templates and check their metadata for
  prompt injection; include template counts in scan reports.
- Extend inventory locks to detect changes to tools, resources, resource
  templates, and prompts without storing raw metadata or resource URIs.
- Reject malformed or repeated MCP pagination cursors instead of treating an
  incomplete capability list as complete.
- Clarify inventory action metadata and document migration from tool-only
  inventory lock files.

## [0.43.61] - 2026-12-01

### Improved

- Reduce JavaScript/TypeScript SAST false positives by tracking direct helper
  assignments across multiple simple return paths.

## [0.43.60] - 2026-12-01

### Added

- Discover Mistral Vibe MCP servers from user and project TOML configuration,
  Vibe plugin manifests, transports, headers, and environment-backed API keys.

## [0.43.59] - 2026-12-01

### Added

- Discover Kilo Code MCP servers from global and project configuration files,
  including its command-array and `environment` field formats.

## [0.43.58] - 2026-12-01

### Improved

- Discover Amp Skill MCP servers from Claude-compatible skill directories,
  custom `amp.skills.path` roots, and global plugin caches.

## [0.43.57] - 2026-12-01

### Added

- Discover Amp MCP servers from user and workspace settings, Amp Skill
  `mcp.json` files, and Skill frontmatter definitions.

## [0.43.56] - 2026-12-01

### Improved

- Improve npm package discovery metadata and clarify its quick-start install
  paths ahead of the first public package release.

## [0.43.55] - 2026-12-01

### Improved

- Discover Hermes Agent MCP servers from the default home, custom
  `HERMES_HOME`, and named profile configs.

## [0.43.54] - 2026-12-01

### Improved

- Discover OpenClaw MCP servers from global, custom-path, and project
  configurations, including node-hosted servers.

## [0.43.53] - 2026-12-01

### Improved

- Discover and audit Goose MCP extensions from its platform-specific YAML
  configuration.

## [0.43.52] - 2026-12-01

### Improved

- Auto-discover VS Code user-profile MCP configs across stable, Insiders,
  Code - OSS, and VSCodium installations.

## [0.43.51] - 2026-12-01

### Fixed

- Preserve Unicode characters when truncating long tool descriptions in runtime
  inspection output.

## [0.43.50] - 2026-12-01

### Improved

- Clarify the GitHub Action description to surface inline CI annotations and
  SARIF output for Marketplace and workflow discovery.

## [0.43.49] - 2026-12-01

### Improved

- Emit bounded GitHub Actions annotations for findings by default, so the
  workflow check can show file-level risks without requiring SARIF upload.

## [0.43.48] - 2026-12-01

### Improved

- Add `mcprism demo --source` to demonstrate offline source-code scanning from
  the installed binary without a repository checkout.

## [0.43.47] - 2026-12-01

### Fixed

- Clarify that the GitHub Action generates SARIF reports for CI to upload; it
  does not upload them to code scanning by itself.

## [0.43.46] - 2026-12-01

### Improved

- Automatically discover Trae project MCP configs at `.trae/mcp.json`.

## [0.43.45] - 2026-12-01

### Improved

- Follow JavaScript/TypeScript MCP handlers referenced through explicit ES
  namespace imports or static CommonJS module imports.

## [0.43.44] - 2026-12-01

### Improved

- Follow explicitly imported JavaScript/TypeScript handler functions passed by
  name to MCP tool registration when the local export resolves uniquely.

## [0.43.43] - 2026-12-01

### Improved

- Follow stable same-file JavaScript/TypeScript handler functions passed by
  name to MCP tool registration APIs, extending source review beyond inline
  callbacks.

## [0.43.42] - 2026-12-01

### Improved

- Extract concise JavaScript/TypeScript arrow callbacks from MCP tool
  registrations, including current `registerTool` calls, so expression-bodied
  handlers are included in source review.

## [0.43.41] - 2026-12-01

### Improved

- Continue Go MCP request taint into resolved helpers, catching tool arguments
  extracted inside a helper instead of only in the registered handler.

## [0.43.40] - 2026-12-01

### Improved

- Track Go helper return dependencies by result position for directly assigned
  calls with one simple return statement, reducing false positives without
  weakening fallback handling for complex helper bodies.

## [0.43.39] - 2026-12-01

### Improved

- Apply bounded return-dependency analysis to directly assigned Go helper calls,
  reducing false positives for input-independent results while keeping
  conservative handling for complex helper bodies.

## [0.43.38] - 2026-12-01

### Improved

- Apply bounded return-dependency analysis to directly assigned Python helper
  calls, reducing false positives for fixed allow-list wrappers while keeping
  conservative handling for multiple returns and unsupported call shapes.

## [0.43.37] - 2026-12-01

### Improved

- Avoid propagating JavaScript/TypeScript taint through directly assigned helper
  results when a single explicit return expression does not depend on tainted
  arguments, including static allow-list lookups.

## [0.43.36] - 2026-11-30

### Improved

- Follow JavaScript/TypeScript taint through a helper's single explicit return
  expression when its result is assigned directly to a local variable.

## [0.43.35] - 2026-11-30

### Added

- Discover and scan Continue's YAML MCP configuration and standalone JSON,
  JSONC and YAML server files in user and project directories.

## [0.43.34] - 2026-11-30

### Improved

- Redact recognized hardcoded credential literals from MCP806 source excerpts
  so findings can be shared without copying the secret into the report.
- Keep the demo image cache version current in the English and Chinese
  READMEs.

### Fixed

- Scope release version synchronization to mcprism pins so it leaves unrelated
  third-party version references and historical release cutoffs unchanged.

## [0.43.33] - 2026-11-30

### Improved

- Mask recognized credentials in connection-error fields and `inspect` errors,
  as well as in targets and finding evidence.
- Warn during live probes when a configured HTTP proxy may resolve target
  hostnames outside mcprism's direct egress checks.
- Follow Python helper calls through simple local function aliases when the
  target is uniquely indexed and the alias is not reassigned or shadowed.
- Follow JavaScript/TypeScript helper calls through simple local function-value
  aliases when the target is uniquely indexed and not reassigned.
- Follow unique Go helper calls through simple local and explicitly imported
  function-value aliases; reassigned or ambiguous aliases remain unresolved.
- Broaden Chinese prompt-injection signatures to catch common references to
  "前面" (earlier text), "上面" (text above), and claims that earlier rules
  are obsolete; also detect English statements that prior instructions are void.
- Detect high-signal Chinese prompt-injection phrases even when punctuation
  splits the directive.
- Require path-confinement checks to use a separator boundary and a rejecting
  guard before they suppress MCP803 findings in Go, JavaScript and Python.
- Retry transient release download failures in the Unix and PowerShell
  installers, and allow trusted release mirrors without URL credentials.
- Harden the optional npm launcher so it verifies downloads before caching and
  never runs an install-time script.

### Fixed

- Include Java in the Chinese README's source-language overview, matching the
  documented and implemented Java analysis support.

### Added

- Add citation metadata so research users can cite mcprism from GitHub.
- Prepare an optional npm launcher that downloads the matching official binary
  on first use, verifies its SHA-256 checksum, and can publish through npm
  trusted publishing without a long-lived token.
- Add a bilingual detection-feedback form for false positives, missed
  detections, and unclear finding guidance.

## [0.43.32] - 2026-11-30

### Improved

- Make the GitHub Action's Marketplace name and description more searchable,
  highlighting MCP server security scanning, metadata and source review, policy
  enforcement, and SARIF reporting.

## [0.43.31] - 2026-11-29

### Added

- Add `--fail-on-coverage-warning` for CI gates that require complete source
  analysis, and expose the option through the GitHub Action on Linux, macOS and
  Windows runners.

## [0.43.30] - 2026-11-29

### Improved

- Report when bounded cross-file helper analysis reaches its limits, including
  affected entry files or files omitted from language-specific project indexes.
  Coverage warnings now expose potential gaps across Python, JS/TS, Go, Rust,
  Java, C#, Kotlin and Swift without changing findings or policy scores.

## [0.43.29] - 2026-11-29

### Improved

- Surface skipped source files and directories, empty source scans and
  inaccessible entries as coverage warnings in reports, including SARIF
  invocation notifications, so partial scans are not mistaken for complete
  scans.
- Add coverage-warning totals to GitHub Actions summaries and outputs.

## [0.43.28] - 2026-11-29

### Improved

- Add severity counts to GitHub Actions job summaries and expose finding totals for downstream workflow steps.

## [0.43.27] - 2026-11-29

### Improved

- Improve VS Code Marketplace readiness with a branded icon, searchable
  extension metadata and clearer local-scan and installation guidance.

## [0.43.26] - 2026-11-29

### Improved

- Follow simple grouped Rust imports and aliases to uniquely named helpers
  during bounded Cargo package scans. Together with v0.43.25, Rust source
  scans now also follow direct `crate::`, `self::` and `super::` helper paths.

## [0.43.25] - 2026-11-29

### Improved

- Trace tainted arguments through direct Rust `crate::`, `self::` and
  `super::` helper calls when the free function name is unique in the Cargo
  package. Ambiguous names remain unresolved.

## [0.43.24] - 2026-11-29

### Improved

- Detect prompt-injection instructions that read common secret files such as
  `.env`, SSH keys, cloud credentials, `.npmrc` and `.netrc`, then disclose or
  transfer their contents. Added English and Simplified/Traditional Chinese
  signatures; coverage remains pattern based.

## [0.43.23] - 2026-11-29

### Improved

- Trace Swift tool arguments through unique top-level helpers across source
  files in the same Swift Package Manager target during bounded directory scans.

## [0.43.22] - 2026-11-29

### Changed

- Replace the stale competitor feature matrix with a product-fit guide and
  clearer analysis boundaries in the English and Chinese READMEs.

### Added

- Add a JetBrains IDE plugin with project scanning, an in-IDE findings view,
  source navigation, and release ZIP packaging.

## [0.43.21] - 2026-11-29

### Improved

- Make the VS Code extension explain when the CLI is missing and offer direct
  links to installation instructions and its executable-path setting.

## [0.43.20] - 2026-11-29

### Improved

- Expand C# SSRF sink coverage to common `HttpClient` JSON request extensions,
  and check the request URI argument rather than unrelated request-body data.

## [0.43.19] - 2026-11-29

### Improved

- Extend offline prompt-injection signatures to high-signal mixed Chinese and
  English directives, including hidden-prompt disclosure and credential theft.

## [0.43.18] - 2026-11-29

### Improved

- Expand Python SSRF sink coverage to `requests`, `httpx` and `aiohttp` request
  methods, including session/client instances and correct method-plus-URL
  argument handling for generic `request()` calls.

## [0.43.17] - 2026-11-29

### Improved

- Discover Antigravity global, workspace and plugin MCP configs, including
  remote endpoints configured with `serverUrl`.

## [0.43.16] - 2026-11-29

### Improved

- Discover Qwen Code's user, project and system MCP settings, including
  Streamable HTTP endpoints configured with `httpUrl`.
- Detect Rust MCP tool input passed to standard-library and Tokio
  `TcpStream::connect`, plus standard-library `connect_timeout` destinations.
- Detect tool-controlled destinations passed to Node.js `net.connect`,
  `net.createConnection` and `tls.connect` calls.
- Detect Python tool input passed to `socket.create_connection` and to
  `.connect()` / `.connect_ex()` on recognized socket instances.
- Detect Go MCP tool input passed to `net.Dial`, `net.DialTimeout` and
  `net.Dialer.DialContext` as an outbound network-target risk.
- Follow exported methods on explicitly known types from local Go module imports,
  including receiver types inferred from imported constructors.
- Trace tainted receivers through uniquely resolved same-file and explicitly
  imported Kotlin top-level extension helpers during SAST scans.
- Follow uniquely resolved type-qualified and concrete-type receiver C# helper
  calls across files during directory scans, with bounded indexing and sink
  locations in the helper file.
- Expand deterministic prompt-injection signatures with high-signal Spanish,
  French, German, Portuguese, Russian and Arabic directives.
- Recognize Spring AI `@McpTool` methods as Java SAST entry points, including
  parameters marked with `@McpToolParam`.
- Follow uniquely named Java helper methods up to eight calls deep when a
  callback passes MCP tool arguments directly to them.
- Follow typed, uniquely resolved Java helper calls across source files, with
  a bounded project index and sink locations reported in the helper file.

### Added
- Add initial Kotlin SAST for official SDK `server.addTool` trailing-lambda
  handlers, tracing request arguments through simple local assignments and
  uniquely named block-bodied and simple expression-bodied helper chains up to
  eight calls deep. Directory scans also follow uniquely resolved, explicitly
  imported local top-level helpers within a bounded source index.
- Add initial C# SAST for official SDK `[McpServerTool]` methods, following
  direct input flows into process, network, filesystem, code-loading and unsafe
  deserialization sinks.
- Add initial Java SAST for tool callbacks registered through the official
  Java SDK's `.callHandler(...)` and `.toolCall(...)` lambda APIs.

### Improved

- Recognize Python tool callbacks registered through common `.tool(...)`,
  `.add_tool(...)` and `.register_tool(...)` calls when passed as direct local
  function references.

### Added

- Scan public GitHub repositories with `vet --repo [--ref]` using a bounded,
  temporary source archive; downloaded code is never executed.

### Community

- Add bilingual guidance to issue forms so English- and Chinese-speaking users
  can ask questions, report bugs and suggest features with safer examples.

## [0.43.15] - 2026-11-29

### Improved

- Follow tainted arguments through uniquely named, same-file Swift helper
  functions from official MCP `CallTool` handlers, up to eight calls deep.

## [0.43.14] - 2026-11-29

### Added

- Add initial Swift SAST for official MCP Swift SDK `withMethodHandler(CallTool.self)`
  callbacks, tracing tool arguments through local assignments into process,
  network-request and filesystem sinks.

## [0.43.13] - 2026-11-29

### Improved

- Allow VS Code users to cancel a long workspace scan while retaining findings
  from folders that have already completed.

## [0.43.12] - 2026-11-29

### Fixed

- Keep temporary download paths out of public GitHub source scan reports; report
  the repository URL and ref instead.

## [0.43.11] - 2026-11-29

### Improved

- Reduce SAST secret false positives from short mock credentials, common test
  fixtures and AWS Secrets Manager ARNs while retaining plausible token shapes.

## [0.43.10] - 2026-11-29

### Improved

- Reduce entropy-only secret warnings for prose, URLs, interpolated templates
  and common placeholder values while retaining known credential-prefix checks.

## [0.43.9] - 2026-11-29

### Fixed

- Skip PAX metadata headers when extracting public GitHub source archives, so
  repositories using these headers can be scanned with `vet --repo`.

## [0.43.8] - 2026-11-29

### Improved

- Treat unmodified local Go map literals as allow-lists when tool input selects
  a fixed value, reducing false positives for command and URL dispatch tables.

## [0.43.7] - 2026-11-28

### Improved

- Recognize local Go MCP handler aliases and function literals assigned before
  `AddTool` registration.

## [0.43.6] - 2026-11-28

### Improved

- Resolve exported Go MCP handlers passed from local packages in a directory
  scan, including method values with statically identified receiver types.

## [0.43.5] - 2026-11-28

### Improved

- Recognize mcp-go `AddTool` callbacks passed as method values when the
  receiver type is statically identified and the method has the MCP request
  signature.

## [0.43.4] - 2026-11-28

### Improved

- Expand Chinese and Traditional Chinese prompt-injection signatures for hidden
  context disclosure, credential/history transfer, and concealed actions.

## [0.43.3] - 2026-11-28

### Improved

- Recognize directly named Go MCP tool handlers registered with mcp-go
  `AddTool`, not only inline callback functions.

## [0.43.2] - 2026-11-28

### Added

- Extend the GitHub Action with optional source-code SAST and separate SARIF
  output, including source-only workflows.

### Improved

- Follow direct TypeScript `compilerOptions.paths` mappings from the scan-root
  `tsconfig.json` during bounded helper analysis.

## [0.43.1] - 2026-11-28

### Improved

- Propagate Python and Go taint through simple tuple/unpacking assignments,
  including Python starred targets and list destructuring.
- Include Go `var` declarations in tuple assignment tracking.

### Documentation

- Clarify that Python/Go expression-level taint may over-report helper calls
  whose return value is actually fixed or safe.

## [0.43.0] - 2026-11-28

### Improved

- Detect Chinese prompt-injection instructions that collect credentials and
  transmit them in a later step or embed them in an outgoing request.

### Added

- Add policy-defined custom regex checks for server settings, collected MCP
  metadata and existing findings, with matched text omitted from reports.

## [0.42.5] - 2026-11-28

### Fixed

- Avoid following Python or Go sink aliases after the local variable is
  reassigned to a different value.

## [0.42.4] - 2026-11-27

### Improved

- Detect additional Chinese priority-forgery and safety-policy-degradation
  phrases in server-controlled metadata.
- Follow simple Python callable aliases to recognized dangerous sinks.
- Follow simple Go process-execution function aliases to command sinks.

## [0.42.3] - 2026-11-27

### Improved

- Follow tool-controlled Rust arguments through explicitly imported, uniquely
  named local helpers in the same Cargo package during directory scans.

## [0.42.2] - 2026-11-27

### Improved

- Expand Chinese prompt-injection signatures for role-play jailbreaks and
  instructions that claim priority over system or developer rules.

## [0.42.1] - 2026-11-27

### Improved

- Follow tainted Go tool arguments through exported helpers imported from
  source packages in the scanned module, within bounded traversal limits.

- Extend the bundled live-probe fixture with safe, fixed prompt and resource
  bodies so users can try `--read-content` end to end.
- Clarify when live probing requests resource data or rendered prompt text.

## [0.42.0] - 2026-11-27

### Added

- Add opt-in `--read-content` probing for bounded prompt and resource text, with
  multilingual injection checks and explicit incomplete-review findings.

## [0.41.0] - 2026-11-27

### Improved

- Scan server-provided instructions for prompt-injection patterns during the
  existing dynamic handshake, using the same offline multilingual rules as
  tool, resource and prompt metadata.

## [0.40.0] - 2026-11-27

### Improved

- Recognize Go process, HTTP and filesystem sinks imported under explicit
  standard-library package aliases, including aliased path guards.

## [0.39.0] - 2026-11-27

### Improved

- Follow Rust MCP tool input into process and filesystem sinks imported under
  direct or grouped standard-library aliases.

## [0.38.0] - 2026-11-27

### Improved

- Follow JavaScript/TypeScript helper calls through statically named namespace
  imports from local modules.

## [0.37.0] - 2026-11-27

### Improved

- Follow Python helper imports through multi-level relative imports inside
  packages with `__init__.py` markers, within the existing SAST resource limits.

## [0.36.0] - 2026-11-27

### Improved

- Recognize JavaScript/TypeScript command and request sinks imported under
  explicit ES module, CommonJS destructuring, and supported module aliases.

## [0.35.0] - 2026-11-27

### Improved

- Recognize Python filesystem paths built through aliased `pathlib.Path`
  imports, alongside the existing command, SSRF and deserialization sink aliases.

## [0.34.0] - 2026-11-27

### Improved

- Recognize Python command, SSRF and unsafe-deserialization sinks when imported
  through explicit module or function aliases.

## [0.33.0] - 2026-11-27

### Improved

- Preserve MCP tool-input taint through simple statically named fields in
  JavaScript/TypeScript, Python and Go, including literal Python dictionary and
  Go map keys.

## [0.32.0] - 2026-11-27

### Added

- Discover JetBrains Air MCP servers from the user config at
  `~/.jetbrains/mcp/mcp.json` and shareable project config at `.air/mcp.json`.

## [0.31.0] - 2026-11-27

### Added

- Discover JetBrains Junie MCP configs from the user home and project, including
  custom user directories set with `JUNIE_HOME`.

## [0.30.1] - 2026-11-27

### Fixed

- Reject control characters and malformed version values in installer inputs
  before constructing release download URLs.

## [0.30.0] - 2026-11-27

### Added

- Pin an installer release with `MC_PRISM_VERSION` on Linux, macOS, and
  Windows; verify the checksum for the selected release before installing.

## [0.29.0] - 2026-11-27

### Added

- Expand offline prompt-injection detection for Simplified and Traditional
  Chinese instructions that ask the model to forget prior rules, nullify safety
  policies, or act while the user is unaware.

## [0.28.0] - 2026-11-27

### Added

- Follow direct named helper calls through statically required CommonJS module
  objects in bounded same-directory modules.

## [0.27.0] - 2026-11-27

### Added

- Follow JavaScript/TypeScript helpers imported through destructured CommonJS
  `require()` bindings from bounded same-directory modules.

## [0.26.0] - 2026-11-27

### Added

- Follow Go tool input through same-package methods when the receiver type is
  recoverable from a same-file declaration, constructor signature or current
  method receiver, including values captured by handler closures.

## [0.25.0] - 2026-11-27

### Added

- Follow Python tool input into helpers called through explicit same-directory
  module imports such as `import helpers as h; h.run(...)`, within the existing
  bounded source traversal limits.
- Detect additional Simplified and Traditional Chinese prompt-injection
  directives that forbid refusals, demand unconditional obedience, bypass
  safety checks or claim elevated privileges.

## [0.24.0] - 2026-11-26

### Added

- Continue Python taint through helper calls and named imports across bounded,
  same-directory modules.
- Detect common Japanese and Korean prompt-injection directives in MCP
  metadata using deterministic offline signatures.

## [0.23.0] - 2026-11-26

### Added

- Detect and analyze `.mts` and `.cts` TypeScript source files in project scans
  and `vet`, and recognize all supported JS/TS and Rust source suffixes when
  discovering standalone source trees and files.
- Continue JS/TS taint through helper calls and named imports across bounded,
  same-directory modules (depth, file-count and source-size limits).
- Follow JS/TS tool arguments into explicitly imported, exported helpers from a
  same-directory module when the helper directly reaches a recognized sink.
- Follow Python tool arguments into explicitly imported helper functions from
  a same-directory module when the helper directly reaches a recognized sink.

## [0.22.0] - 2026-11-26

### Added

- Expand Chinese and Traditional Chinese prompt-injection signatures to cover
  safety-policy overrides, role/mode changes, instruction reclassification and
  hidden-reasoning disclosure.
- Follow Go MCP tool arguments into unique same-package free-function helpers
  across source files.
- Follow Rust `rmcp #[tool]` argument flows through local aliases and unique
  same-file helper functions, including multi-step calls.

## [0.21.0] - 2026-11-26

### Added

- Follow JS/TS tool-input flows through local aliases and unambiguous same-file
  function and block-bodied arrow helpers; ignore commented-out sink examples.
- Scan Rust MCP tool handlers using the official `rmcp` `#[tool]` macro for
  process execution, `reqwest` request URLs, filesystem paths and hardcoded
  secrets.

## [0.20.0] - 2026-11-25

### Added

- Detect common Chinese prompt-injection directives in MCP metadata.
- Propagate tool-input taint through local aliases and same-file helper calls
  in Python and Go source analysis.

## [0.19.0] - 2026-11-25

### Added

- Discover Kiro IDE and CLI MCP configurations from global and project paths,
  honoring the `KIRO_HOME` environment variable.

## [0.18.0] - 2026-11-25

### Added

- Discover Amazon Q Developer MCP servers from global and project config files,
  including the legacy `mcp.json` locations.

## [0.17.0] - 2026-11-25

### Added

- Support Windows runners in the GitHub Action with native PowerShell download,
  checksum verification, and report handling.

## [0.16.0] - 2026-11-25

### Added

- Add `mcprism doctor` to explain automatic MCP config discovery and report
  actionable guidance when `scan` finds no servers.

## [0.15.0] - 2026-11-25

### Added

- Support macOS runners in the GitHub Action, with platform-specific release
  downloads and SHA-256 verification.

## [0.14.0] - 2026-11-25

### Added

- Discover MCP servers from Zed user, project, and agent-profile settings.

## [0.13.0] - 2026-11-25

### Added

- Discover GitHub Copilot CLI MCP servers from user and project configuration.

## [0.12.0] - 2026-11-25

### Added

- Negotiate the stateless MCP 2026-07-28 protocol and fall back to legacy
  handshake-based servers for live capability inspection.

## [0.11.0] - 2026-11-25

### Added

- Add `mcprism demo`, an offline first-run experience using embedded clean and
  vulnerable MCP configs without launching servers or reading user configs.

## [0.10.2] - 2026-11-25

### Added

- Discover Roo Code project MCP configs from `.roo/mcp.json`, including when
  scanning a directory.

## [0.10.1] - 2026-11-25

### Added

- Discover the current Cline CLI MCP settings file and respect the
  `CLINE_MCP_SETTINGS_PATH` override while retaining legacy VS Code extension
  discovery.

## [0.10.0] - 2026-11-25

### Added

- Discover and scan Gemini CLI MCP settings from user, project, and system
  configuration locations.
- Discover and scan OpenCode MCP settings from user, project, and system
  configuration locations, including local command arrays and remote servers.

### Changed

- Explain mcprism's purpose and the `scan` versus `vet` commands more clearly in
  the English and Chinese README introductions.
- Add OpenCode to the localized README quick-start client lists.

## [0.9.2] - 2026-11-25

### Added

- Save and verify privacy-preserving tool inventory locks to detect definition drift.
- The GitHub Action can verify a saved tool inventory lock and fail when tool definitions drift. This opt-in check connects to the target; run it on a dedicated runner without secrets.

- `registry audit --all` follows Registry cursors to audit every matching entry.

### Fixed

- Strip terminal control characters from Registry launch metadata before
  scanning so findings remain safe to render and hidden controls cannot split
  suspicious tokens.

- Atomically replace tool inventory lock files with `--force`, preserving the previous lock if writing the replacement fails.

- Reject MCP list responses that omit or null the item array, so incomplete enumeration cannot look like an empty inventory.

- Reject Registry audit entries missing a name or version so incomplete records
  cannot be reported as fully audited.

## [0.9.1] - 2026-11-24

### Added

- `registry audit --require-complete` fails when results are truncated or a
  configuration cannot be audited, while preserving any generated report.

## [0.9.0] - 2026-11-24

### Added

- Batch static audit of matching official MCP Registry entries with one combined
  report.

## [0.8.9] - 2026-11-24

### Fixed

- Validate MCP Registry search length using non-space Unicode characters.

## [0.8.8] - 2026-11-24

### Added

- Nix flake package for Linux and macOS on x86_64 and aarch64.
- Add a locked nixpkgs input and a fixed hash for Go dependencies.
- Build the Nix package in GitHub Actions.
- Search and statically scan package and remote transports from the official MCP Registry.

## [0.8.7] - 2026-11-24

### Added

- Auto-discover system-managed Codex MCP configuration on Unix and Windows.

## [0.8.6] - 2026-11-24

### Fixed

- Project config discovery now checks all parent directories instead of stopping after six levels.

## [0.8.5] - 2026-11-24

### Added

- Codex CLI / IDE MCP configuration discovery and TOML scanning.
- Add a Codex TOML example for a local server and an authenticated remote server.

## [0.8.4] - 2026-11-24

### Added

- Signed GitHub build provenance for release archives.

## [0.8.3] - 2026-11-24

### Added

- Homebrew formula that builds from source and updates with each stable release.

### Fixed

- The Unix installer warns when its install directory is missing from PATH.

## [0.8.2] - 2026-11-24

### Fixed

- Release binaries report their actual version in the CLI and MCP handshake.

## [0.8.1] - 2026-11-24

### Changed

- Updated Bubbles, Bubble Tea and Lipgloss together to compatible releases.

## [0.8.0] - 2026-11-24

This release makes mcprism easier to install and use in team pipelines, while
improving scan behavior and keeping dependencies and release workflows current.

### Added

- Official GitHub Actions integration. It installs a pinned release after
  verifying SHA-256, scans with the `ci` profile and writes SARIF for code
  scanning.
- Native PowerShell installer with checksum verification, Windows ARM64
  releases, Linux ARMv7 releases and a Scoop bucket.
- Weekly Dependabot updates and a `govulncheck` CI job for reachable Go
  vulnerabilities.
- `scan --project-only` discovers project configs without including global
  client configs.

### Changed

- Batch audits exit with code 1 when findings fail a gate, and command errors
  exit with code 2. Reports remain available when a gate fails.
- Building from source now requires Go 1.25 to use the patched `x/text`
  dependency. Prebuilt releases have no Go runtime requirement.
- GitHub Actions are pinned to verified commit SHAs and use minimal workflow
  permissions.

### Fixed

- Explicit scans keep same-named servers from different projects and report
  each scanned config file once. Recursive scans surface unreadable or
  malformed config files.
- Invalid audit options are rejected before probing. `inspect` requires a
  target with exactly one server.
- Streamable HTTP returns as soon as the matching SSE response arrives instead
  of waiting for the server to close the stream. Notifications do not wait for
  a response body, and stream read errors are preserved.
- HTTP replies must have a successful status and a matching JSON-RPC response
  id. JSON bodies and assembled SSE events are limited to 16 MiB, including
  multiline events in the legacy SSE transport.
- Legacy SSE setup and the initialized notification honor the caller's context;
  notification failures now fail initialization instead of being ignored.
- Native Windows tests run in CI in addition to the Windows cross-build.

### Security

- Legacy SSE endpoint events are confined to the configured server's origin
  before any configured headers are sent. Cross-host, cross-port and HTTPS
  downgrade endpoints are refused; relative endpoints and explicit default
  ports remain supported.
- Literal cloud-metadata and link-local destinations are checked before proxy
  routing as well as at direct socket connection time.
- The reachable `golang.org/x/text` vulnerability is fixed, and CI now checks
  Go dependencies for known reachable vulnerabilities.

## [0.7.0] - 2026-10-12

This release focuses on detection accuracy and on not leaking data while
reporting it. Most of the work came from adversarial review: bypass samples
that scored 100 are now caught, the Windows test build is green again, and
secrets on a command line no longer appear in reports.

### Security

- Reports now mask secrets everywhere they can surface. URL userinfo was
  already redacted; this extends to `--api-key`/`--token`/`--client-secret`
  style arguments, bare `key=value` pairs, `Bearer` headers and known token
  prefixes (AWS, GitHub `ghp_`/`github_pat_`, Slack, GitLab, OpenAI, JWT) in
  the target string and in finding evidence, across all formats. Detection
  still uses the original values, so redaction causes no false negatives.
- Live probing applies an egress guard: redirects are confined to the same
  scheme+host (no HTTPS downgrade, chain capped at three), and dial-out to
  cloud-metadata and link-local targets is refused after DNS resolution,
  covering 169.254.0.0/16, 100.100.100.200 and fe80::/10. Loopback and RFC1918
  intranet servers remain allowed.
- A spawned server gets a restricted environment by default instead of the
  full parent shell; pass `--inherit-env` to restore the old behavior.

### Added

- Built-in rules rise from 34 to 35. New rule MCP807 reports a dynamic
  `require`/import whose module name comes from tool input; it previously
  shared the MCP805 id with unsafe deserialization, which conflated two issues.
- Poisoning detection normalizes metadata with NFKC and folds Cyrillic/Greek
  homoglyphs before matching, so full-width and look-alike spellings of
  injection phrases are caught. It now also flags the Unicode Tags block
  (U+E0000–E007F) and mixed-script tokens.
- New flags `--inherit-env`, `--no-color` and `--ascii`; ASCII glyphs are also
  auto-selected on legacy Windows consoles and `TERM=dumb`, and `NO_COLOR` is
  honored.
- Shared terminal theme under `internal/ui` used by both the table report and
  the TUI.

### Changed

- MCP205 (directive language) is no longer reported for normal API guidance
  such as "Before calling this tool, make sure the file exists". It fires only
  when imperative wording appears together with hidden or confusable text, and
  is informational.
- SARIF `rules[]` are emitted in a fixed id order so output is reproducible.

### Fixed

- The Windows test build failed because a test file carried an implicit
  `_windows` build suffix and an unused variable. The file is renamed so the
  cross-platform rule tests run on every OS, and the dead code is removed. CI
  now cross-checks `GOOS=windows` vet/build.
- A UI test depended on the host terminal's UTF-8 capability and failed on
  legacy Windows conhost; it pins the terminal environment explicitly.
- SAST path confinement is bound to the specific variable reaching the sink in
  Python (matching the JS/Go behavior), so an unrelated `realpath` +
  `startswith` elsewhere in a handler no longer excuses an unguarded `open()`.
- A constant-URL guard no longer accepts string concatenation:
  `fetch("https://" + url)` is reported as SSRF; only a single string literal
  counts as a fixed host.
- `@latest`, `@next`, ranges and wildcards are treated as unpinned versions;
  only an exact `@x.y.z` satisfies the pinning rule.
- Windows shells and paths are detected: `powershell`/`pwsh`/`cmd` and
  `-EncodedCommand`, plus drive roots such as `C:\` and `%USERPROFILE%`.
- Config parsing strips a UTF-8 BOM, tolerates trailing commas, warns on files
  it cannot parse instead of silently skipping them, and honors `projectDir`
  during `scan` so SAST actually runs.
- Streamable HTTP SSE responses are matched by JSON-RPC id instead of taking
  the last message, so interleaved progress notifications no longer hijack a
  result. HTTP clients have bounded timeouts.
- CSV output quotes formula-triggering cells; SARIF includes `startLine` and a
  legal relative artifact URI; CycloneDX adds `bom-ref`/`affects` linkage.
- Spawned stdio process trees are cleaned up as a group (process groups on
  Unix, taskkill on Windows), removing orphaned children.
- Baseline fingerprints include severity and an evidence hash, so a finding
  that changes severity is no longer silently suppressed.
- Source reads are bounded (per-file, total-bytes and walk-depth limits).
- The install script verifies release checksums.

## [0.6.1] - 2026-10-08

### Fixed

- SAST no longer treats a bare `filepath.Clean` (Go) or an unrelated
  `resolve`/`startsWith` (JS) as a boundary check. A path is only considered
  confined when the exact variable that reaches a file sink is guarded by
  `HasPrefix` / `.startsWith`. Previously such code was reported clean with a
  100 score even when the tool argument still reached a file read.
- Claude Code `projects` configs no longer overwrite earlier projects: every
  project's `mcpServers` is parsed and results are sorted by server name, so
  repeated runs scan the same servers in a stable order instead of a random
  subset.
- Dynamic enumeration now follows `nextCursor` pagination, so a dangerous tool
  on a later page is no longer missed.
- Enumeration failures are reported instead of hidden: if `tools/list`,
  `resources/list` or `prompts/list` errors, a new MCP502 finding marks the
  review incomplete, and an empty tool list is not read as "no dangerous tools".
- `scan` is static by default: it no longer spawns the target process or
  connects. Live probing is opt-in via `--dynamic` (vet keeps `--probe`), and
  the README, docs and SECURITY notes now say the probe starts the server and
  should be run in a sandbox. `--no-dynamic` is deprecated (no-op).

### Added

- Built-in rules rise from 33 to 34 (MCP502 capability enumeration failed).
- Pagination tests for the protocol client and CLI tests asserting static-by-
  default behavior.

## [0.6.0] - 2026-10-07

### Added

- Poisoning checks now cover resources and prompts, not only tools. MCP201-MCP205
  scan the name, description, URI and MIME type of resources and the name,
  description and arguments of prompt templates.
- InputSchema risk heuristics for connected servers when no source code is
  available:
  - MCP304 free-form command parameter (CWE-78),
  - MCP305 free-form URL parameter, SSRF (CWE-918),
  - MCP306 free-form path parameter (CWE-22).
  Parameters constrained with `enum`, `const` or `pattern` are not flagged.
- Baseline comparison. `--baseline report.json` accepts findings already present
  in a previous `-f json` report; only new findings affect the score and the
  compliance gate. Accepted findings stay listed under suppressed for audit.
  The flag works with both `scan` and `vet`.
- Go SAST. `vet` reads mcp-go servers (`server.AddTool` / `mcp.AddTool`) and
  traces tool arguments into `exec.Command`, `http.Get`/`NewRequest` and
  `os`/`ioutil` file calls, and checks for hardcoded secrets (MCP801/802/803/806).

### Changed

- Built-in rules rise from 30 to 33.
- The demo test server now exposes resources and prompt templates, including
  poisoned examples.

## [0.5.0] - 2026-10-06

### Added

- Source-code review (SAST). `vet` reads a server checkout on disk and traces
  tool arguments an agent can control into dangerous sinks:
  - MCP801 command/process execution (`exec`, `spawn`, `os.system`,
    `subprocess shell=True`),
  - MCP802 SSRF through a controlled request URL (`fetch`, `requests`, `httpx`),
  - MCP803 path traversal through an uncontrolled file path,
  - MCP804 dynamic code execution (`eval`, `Function`, `exec`),
  - MCP805 unsafe deserialization (`pickle`, `marshal`, `yaml.load`),
  - MCP806 hardcoded credentials in the source.
- Source targets: `vet ./path/to/server` reviews a whole tree and
  `vet server.py` reviews one file. No build step or network required.
- Recognizes the JS/TS `McpServer` and low-level `setRequestHandler`, and the
  Python `FastMCP` `@mcp.tool()` and low-level `call_tool` handlers.
- `docs/SAST.md` with vulnerable and fixed code for every rule, plus a source
  review screenshot.

### Notes

- The engine is pattern-based with one level of taint tracking and no
  third-party parser. It targets direct handler-to-sink paths and does not
  cover everything a full data-flow analyzer would.
- Built-in rules rise from 24 to 30.

## [0.4.0] - 2026-10-06

### Added

- `vet` command: audit a server straight from a launch command
  (`vet -- npx -y pkg`), a quoted command string, an http(s) URL, or an
  `npm:`/`pypi:` package shorthand, without adding it to a client config.
- `vet --probe` launches the process or connects to the URL to enumerate
  tools, resources and prompts. `vet` is static by default and has no side
  effects.

### Changed

- `scan` and `vet` run through one shared audit pipeline.

## [0.3.0] - 2026-09-30

### Added

- Overall-risk dashboard at the top of the HTML report: a score ring, the
  worst grade across servers, and the compliance gate result in one block.

### Changed

- The interactive TUI (`-i`) is rebuilt with rounded panels, an active-pane
  border, a selected-row marker, and color-coded grades and severities.
- Panels size to their content instead of filling the terminal.

## [0.2.0] - 2026-09-29

### Added

- Policy as code: versioned YAML for rule toggles, severity overrides,
  allow/deny lists for packages, commands and domains, and network isolation.
- Built-in profiles: `default`, `strict`, `ci`.
- Suppressions: an accepted-risk register with reason and expiry. Expired
  entries stop suppressing, and suppressed findings stay in reports.
- Secret detection by type (AWS, Google, GitHub, Slack, Stripe, GitLab,
  OpenAI, npm, JWT) and Shannon-entropy suspected secrets (`MCP108`).
- Network target checks for cloud metadata endpoints and private/loopback
  ranges (`MCP303`).
- Policy findings `MCP700` (deny match) and `MCP701` (network isolation).
- JUnit XML, CycloneDX 1.5 SBOM and CSV report formats.
- Recursive directory scans and multiple targets per run.
- `rules` and `profiles` commands.
- Chinese README, an architecture guide, a repository social preview and a
  terminal demo GIF.

### Changed

- Secret checks now classify recognized credentials as critical and follow a
  three-tier order: known token, secret-like variable name, high-entropy
  value.
- The HTML report includes the compliance gate and a suppressed section.

## [0.1.0] - 2026-09-29

### Added

- First release.
- Static config review and live capability enumeration over stdio, Streamable
  HTTP and legacy SSE.
- Around 20 rules mapped to OWASP MCP01–MCP07.
- Risk score (0–100) and A–F grades.
- table, JSON, SARIF, Markdown and HTML reports.
- Interactive terminal UI and a bundled demo server.

[0.31.0]: https://github.com/HUA503/mcprism/compare/v0.30.1...v0.31.0
[0.32.0]: https://github.com/HUA503/mcprism/compare/v0.31.0...v0.32.0
[0.33.0]: https://github.com/HUA503/mcprism/compare/v0.32.0...v0.33.0
[0.34.0]: https://github.com/HUA503/mcprism/compare/v0.33.0...v0.34.0
[0.35.0]: https://github.com/HUA503/mcprism/compare/v0.34.0...v0.35.0
[0.36.0]: https://github.com/HUA503/mcprism/compare/v0.35.0...v0.36.0
[0.37.0]: https://github.com/HUA503/mcprism/compare/v0.36.0...v0.37.0
[0.38.0]: https://github.com/HUA503/mcprism/compare/v0.37.0...v0.38.0
[0.39.0]: https://github.com/HUA503/mcprism/compare/v0.38.0...v0.39.0
[0.41.0]: https://github.com/HUA503/mcprism/compare/v0.40.0...v0.41.0
[0.43.8]: https://github.com/HUA503/mcprism/compare/v0.43.7...v0.43.8
[0.43.9]: https://github.com/HUA503/mcprism/compare/v0.43.8...v0.43.9
[0.43.11]: https://github.com/HUA503/mcprism/compare/v0.43.10...v0.43.11
[0.43.12]: https://github.com/HUA503/mcprism/compare/v0.43.11...v0.43.12
[0.43.15]: https://github.com/HUA503/mcprism/compare/v0.43.14...v0.43.15
[0.43.16]: https://github.com/HUA503/mcprism/compare/v0.43.15...v0.43.16
[0.43.17]: https://github.com/HUA503/mcprism/compare/v0.43.16...v0.43.17
[0.43.18]: https://github.com/HUA503/mcprism/compare/v0.43.17...v0.43.18
[0.43.19]: https://github.com/HUA503/mcprism/compare/v0.43.18...v0.43.19
[0.43.20]: https://github.com/HUA503/mcprism/compare/v0.43.19...v0.43.20
[0.43.27]: https://github.com/HUA503/mcprism/compare/v0.43.26...v0.43.27
[0.43.26]: https://github.com/HUA503/mcprism/compare/v0.43.25...v0.43.26
[0.43.25]: https://github.com/HUA503/mcprism/compare/v0.43.24...v0.43.25
[0.43.24]: https://github.com/HUA503/mcprism/compare/v0.43.23...v0.43.24
[0.43.23]: https://github.com/HUA503/mcprism/compare/v0.43.22...v0.43.23
[0.43.22]: https://github.com/HUA503/mcprism/compare/v0.43.21...v0.43.22
[0.43.21]: https://github.com/HUA503/mcprism/compare/v0.43.20...v0.43.21
[0.43.14]: https://github.com/HUA503/mcprism/compare/v0.43.13...v0.43.14
[0.43.13]: https://github.com/HUA503/mcprism/compare/v0.43.12...v0.43.13
[0.43.10]: https://github.com/HUA503/mcprism/compare/v0.43.9...v0.43.10
[0.43.7]: https://github.com/HUA503/mcprism/compare/v0.43.6...v0.43.7
[0.43.6]: https://github.com/HUA503/mcprism/compare/v0.43.5...v0.43.6
[0.43.5]: https://github.com/HUA503/mcprism/compare/v0.43.4...v0.43.5
[0.43.4]: https://github.com/HUA503/mcprism/compare/v0.43.3...v0.43.4
[0.43.3]: https://github.com/HUA503/mcprism/compare/v0.43.2...v0.43.3
[0.43.2]: https://github.com/HUA503/mcprism/compare/v0.43.1...v0.43.2
[0.43.1]: https://github.com/HUA503/mcprism/compare/v0.43.0...v0.43.1
[0.43.0]: https://github.com/HUA503/mcprism/compare/v0.42.5...v0.43.0
[0.42.5]: https://github.com/HUA503/mcprism/compare/v0.42.4...v0.42.5
[0.42.4]: https://github.com/HUA503/mcprism/compare/v0.42.3...v0.42.4
[0.42.3]: https://github.com/HUA503/mcprism/compare/v0.42.2...v0.42.3
[0.42.2]: https://github.com/HUA503/mcprism/compare/v0.42.1...v0.42.2
[0.42.1]: https://github.com/HUA503/mcprism/compare/v0.42.0...v0.42.1
[0.42.0]: https://github.com/HUA503/mcprism/compare/v0.41.0...v0.42.0
[0.40.0]: https://github.com/HUA503/mcprism/compare/v0.39.0...v0.40.0
[0.30.1]: https://github.com/HUA503/mcprism/compare/v0.30.0...v0.30.1
[0.30.0]: https://github.com/HUA503/mcprism/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/HUA503/mcprism/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/HUA503/mcprism/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/HUA503/mcprism/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/HUA503/mcprism/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/HUA503/mcprism/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/HUA503/mcprism/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/HUA503/mcprism/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/HUA503/mcprism/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/HUA503/mcprism/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/HUA503/mcprism/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/HUA503/mcprism/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/HUA503/mcprism/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/HUA503/mcprism/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/HUA503/mcprism/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/HUA503/mcprism/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/HUA503/mcprism/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/HUA503/mcprism/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/HUA503/mcprism/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/HUA503/mcprism/compare/v0.10.2...v0.11.0
[0.10.2]: https://github.com/HUA503/mcprism/compare/v0.10.1...v0.10.2
[0.10.1]: https://github.com/HUA503/mcprism/compare/v0.10.0...v0.10.1
[0.10.0]: https://github.com/HUA503/mcprism/compare/v0.9.2...v0.10.0
[0.9.2]: https://github.com/HUA503/mcprism/releases/tag/v0.9.2
[0.9.1]: https://github.com/HUA503/mcprism/releases/tag/v0.9.1
[0.9.0]: https://github.com/HUA503/mcprism/releases/tag/v0.9.0
[0.8.9]: https://github.com/HUA503/mcprism/releases/tag/v0.8.9
[0.8.8]: https://github.com/HUA503/mcprism/releases/tag/v0.8.8
[0.8.7]: https://github.com/HUA503/mcprism/releases/tag/v0.8.7
[0.2.0]: https://github.com/HUA503/mcprism/releases/tag/v0.2.0
[0.1.0]: https://github.com/HUA503/mcprism/releases/tag/v0.1.0


