package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
)

type candPath struct {
	path   string
	client string
	scope  string
}

// Missing paths (including a non-directory parent) are normal discovery
// candidates; other filesystem errors mean coverage is incomplete.
func discoveryStatFailed(err error) bool {
	return err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR)
}

type kimiPluginOptions struct {
	id          string
	enabled     bool
	serverState map[string]bool
}

// DiscoveryWarning describes a candidate config path that could not be
// inspected or parsed. Message stays generic so machine-readable output never
// echoes arbitrary config text from parser errors.
type DiscoveryWarning struct {
	Code    string `json:"code"`
	Client  string `json:"client"`
	Scope   string `json:"scope"`
	Path    string `json:"path"`
	Message string `json:"message"`
}

// Discover finds project configs in projectDir and its ancestors, and user
// configs when includeGlobal is true.
func Discover(projectDir string, includeGlobal bool) ([]*ClientFile, error) {
	files, warnings, err := DiscoverWithWarnings(projectDir, includeGlobal)
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "mcprism: warning: MCP config %s: %s\n", warning.Path, warning.Message)
	}
	return files, err
}

// DiscoverWithWarnings returns access and parse failures as structured
// warnings instead of writing them to stderr.
func DiscoverWithWarnings(projectDir string, includeGlobal bool) ([]*ClientFile, []DiscoveryWarning, error) {
	var paths []candPath
	globalPaths := globalCandidates()
	kimiPlugins := map[string]kimiPluginOptions{}
	if includeGlobal {
		home, _ := os.UserHomeDir()
		claudeConfigDir := os.Getenv("CLAUDE_CONFIG_DIR")
		if claudeConfigDir == "" {
			claudeConfigDir = filepath.Join(home, ".claude")
		}
		globalPaths = append(globalPaths, claudeCodePluginCandidates(claudeConfigDir)...)
		kimiCodeHome := os.Getenv("KIMI_CODE_HOME")
		if kimiCodeHome == "" {
			kimiCodeHome = filepath.Join(home, ".kimi-code")
		}
		pluginPaths, pluginOptions := kimiCodePluginCandidates(kimiCodeHome)
		globalPaths = append(globalPaths, pluginPaths...)
		kimiPlugins = pluginOptions
		paths = append(paths, globalPaths...)
	}
	globalPathSet := make(map[string]struct{}, len(globalPaths))
	for _, candidate := range globalPaths {
		globalPathSet[candidatePathKey(candidate.path)] = struct{}{}
	}
	home, _ := os.UserHomeDir()
	for _, root := range []string{
		filepath.Join(home, ".config", "agents", "skills"),
		filepath.Join(home, ".agents", "skills"),
		filepath.Join(home, ".config", "amp", "skills"),
		filepath.Join(home, ".claude", "skills"),
		filepath.Join(home, ".claude", "plugins", "cache"),
	} {
		for _, candidate := range ampSkillCandidates(root, "global") {
			globalPathSet[candidatePathKey(candidate.path)] = struct{}{}
		}
	}
	if projectDir != "" {
		for _, candidate := range projectCandidates(projectDir) {
			if _, isGlobal := globalPathSet[candidatePathKey(candidate.path)]; isGlobal {
				continue
			}
			paths = append(paths, candidate)
		}
	}
	if includeGlobal {
		home, _ := os.UserHomeDir()
		for _, root := range []string{
			filepath.Join(home, ".config", "agents", "skills"),
			filepath.Join(home, ".agents", "skills"),
			filepath.Join(home, ".config", "amp", "skills"),
			filepath.Join(home, ".claude", "skills"),
			filepath.Join(home, ".claude", "plugins", "cache"),
		} {
			paths = append(paths, ampSkillCandidates(root, "global")...)
		}
		workspaceRoot := projectDir
		if workspaceRoot == "" {
			workspaceRoot, _ = os.Getwd()
		}
		for _, candidate := range globalPaths {
			if candidate.client != "amp" {
				continue
			}
			if data, err := os.ReadFile(candidate.path); err == nil {
				if roots, err := ampSkillPaths(data, workspaceRoot); err == nil {
					for _, root := range roots {
						paths = append(paths, ampSkillCandidates(root, "global")...)
					}
				}
			}
		}
	}

	seen := map[string]bool{}
	var files []*ClientFile
	var warnings []DiscoveryWarning
	for _, p := range paths {
		if p.path == "" || seen[p.path] {
			continue
		}
		info, err := os.Stat(p.path)
		if err != nil {
			if discoveryStatFailed(err) {
				seen[p.path] = true
				warnings = append(warnings, DiscoveryWarning{
					Code: "CONFIG_STAT_FAILED", Client: p.client, Scope: p.scope,
					Path: p.path, Message: "Could not inspect discovered MCP config path.",
				})
			}
			continue
		}
		if info.IsDir() {
			continue
		}
		seen[p.path] = true
		cf, err := ParseFile(p.path, p.client, p.scope)
		if err != nil {
			if errors.Is(err, errNoMCPServersTable) {
				continue
			}
			// A file that exists but cannot be parsed may be a real MCP config the
			// user expects to be checked. Return the fact without exposing parser
			// excerpts in machine-readable output.
			warnings = append(warnings, DiscoveryWarning{
				Code: "CONFIG_PARSE_FAILED", Client: p.client, Scope: p.scope,
				Path: p.path, Message: "Could not parse discovered MCP config.",
			})
			continue
		}
		if p.client == "kimi-code-plugin" {
			options := kimiPlugins[p.path]
			cf.Servers = filterKimiPluginServers(cf.Servers, options.id, options.enabled, options.serverState)
		}
		if len(cf.Servers) > 0 {
			files = append(files, cf)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, warnings, nil
}

func globalCandidates() []candPath {
	home, _ := os.UserHomeDir()
	cfgDir, _ := os.UserConfigDir()
	var out []candPath

	add := func(client, scope, path string) {
		if path != "" {
			out = append(out, candPath{path, client, scope})
		}
	}
	// LibreChat uses CONFIG_PATH for a custom config file. Do not fetch URL
	// values from this setting; mcprism keeps config discovery local/offline.
	if configPath := strings.TrimSpace(os.Getenv("CONFIG_PATH")); configPath != "" &&
		!strings.HasPrefix(strings.ToLower(configPath), "http://") &&
		!strings.HasPrefix(strings.ToLower(configPath), "https://") {
		if absolutePath, err := filepath.Abs(configPath); err == nil {
			add("librechat", "global", absolutePath)
		}
	}

	// Claude Desktop
	switch runtime.GOOS {
	case "darwin":
		add("claude-desktop", "global", filepath.Join(home, "Library/Application Support/Claude/claude_desktop_config.json"))
	default:
		// Windows 与 Linux 都落在用户配置目录下的 Claude/ 中
		add("claude-desktop", "global", filepath.Join(cfgDir, "Claude", "claude_desktop_config.json"))
	}

	// Claude Code（顶层 mcpServers + projects.<path>.mcpServers）
	add("claude-code", "global", filepath.Join(home, ".claude.json"))

	// Pi reads user-level MCP servers from its agent directory. The directory
	// can be relocated with PI_CODING_AGENT_DIR.
	piAgentDir := os.Getenv("PI_CODING_AGENT_DIR")
	if piAgentDir == "" {
		piAgentDir = filepath.Join(home, ".pi", "agent")
	} else if !filepath.IsAbs(piAgentDir) {
		if absolute, err := filepath.Abs(piAgentDir); err == nil {
			piAgentDir = absolute
		}
	}
	add("pi", "global", filepath.Join(piAgentDir, "mcp.json"))

	// ZCode keeps its dedicated user MCP config under .zcode/cli. It also
	// supports the shared .agents/mcp.json format used by several agents.
	add("zcode", "global", filepath.Join(home, ".zcode", "cli", "config.json"))
	add("generic", "global", filepath.Join(home, ".agents", "mcp.json"))

	if runtime.GOOS == "windows" {
		// Visual Studio uses a per-user .mcp.json in addition to solution files.
		add("visual-studio", "global", filepath.Join(home, ".mcp.json"))
	}

	// Factory Droid stores user MCP servers in ~/.factory/mcp.json.
	add("factory-droid", "global", filepath.Join(home, ".factory", "mcp.json"))

	// Cursor 全局
	add("cursor", "global", filepath.Join(home, ".cursor", "mcp.json"))

	// Warp file-based MCP configs are shared across platforms from the home dir.
	add("warp", "global", filepath.Join(home, ".warp", ".mcp.json"))
	add("warp", "global", filepath.Join(home, ".warp-oss", ".mcp.json"))
	add("warp", "global", filepath.Join(home, ".agents", ".mcp.json"))
	if runtime.GOOS == "darwin" {
		// Warp Agent CLI documents a separate global config on macOS.
		add("warp", "global", filepath.Join(home, ".warp_cli", ".mcp.json"))
	}

	// LM Studio follows Cursor's mcp.json format in its user data directory.
	add("lm-studio", "global", filepath.Join(home, ".lmstudio", "mcp.json"))

	// Jan Desktop and Jan Agent share mcp_config.json in Jan's data folder.
	for _, path := range janMCPConfigPaths(home, cfgDir) {
		add("jan", "global", path)
	}

	// AnythingLLM Desktop stores its MCP config under the application storage directory.
	anythingLLMStorage := filepath.Join(cfgDir, "anythingllm-desktop", "storage")
	if runtime.GOOS == "darwin" {
		anythingLLMStorage = filepath.Join(home, "Library", "Application Support", "anythingllm-desktop", "storage")
	}
	add("anythingllm", "global", filepath.Join(anythingLLMStorage, "plugins", "anythingllm_mcp_servers.json"))

	// Windsurf
	add("windsurf", "global", filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"))

	// Cline CLI uses a user-level settings file and supports an explicit path
	// override. Keep the VS Code extension locations below for older installs.
	clineSettings := os.Getenv("CLINE_MCP_SETTINGS_PATH")
	if clineSettings == "" {
		clineSettings = filepath.Join(home, ".cline", "data", "settings", "cline_mcp_settings.json")
	}
	add("cline", "global", clineSettings)

	// Cline / Roo Code（VS Code 衍生存储）
	for _, editor := range []string{"Code", "Code - Insiders", "Code - OSS", "VSCodium"} {
		base := filepath.Join(cfgDir, editor, "User", "globalStorage")
		add("cline", "global", filepath.Join(base, "saoudrizwan.claude-dev", "settings", "cline_mcp_settings.json"))
		add("roo-code", "global", filepath.Join(base, "rooveterinaryinc.roo-cline", "settings", "mcp_settings.json"))

		// VS Code's editor-managed MCP config is stored per user profile.
		userDir := filepath.Join(cfgDir, editor, "User")
		add("vscode", "global", filepath.Join(userDir, "mcp.json"))
		if profiles, err := filepath.Glob(filepath.Join(userDir, "profiles", "*", "mcp.json")); err == nil {
			for _, profile := range profiles {
				add("vscode", "global", profile)
			}
		}
	}

	// Continue
	add("continue", "global", filepath.Join(home, ".continue", "config.json"))
	continueHome := filepath.Join(home, ".continue")
	add("continue", "global", filepath.Join(continueHome, "config.yaml"))
	add("continue", "global", filepath.Join(continueHome, "config.yml"))
	for _, pattern := range []string{"*.yaml", "*.yml", "*.json", "*.jsonc"} {
		if configs, err := filepath.Glob(filepath.Join(continueHome, "mcpServers", pattern)); err == nil {
			for _, path := range configs {
				add("continue", "global", path)
			}
		}
	}

	// Goose stores user MCP extensions in its config.yaml. Its Windows app
	// keeps the same file under %APPDATA%/Block/goose/config/.
	gooseConfig := filepath.Join(home, ".config", "goose", "config.yaml")
	if runtime.GOOS == "windows" {
		gooseConfig = filepath.Join(cfgDir, "Block", "goose", "config", "config.yaml")
	} else if xdgConfigHome := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(xdgConfigHome) {
		gooseConfig = filepath.Join(xdgConfigHome, "goose", "config.yaml")
	}
	add("goose", "global", gooseConfig)

	// Zed MCP servers are stored in the user's settings file.
	add("zed", "global", filepath.Join(cfgDir, "zed", "settings.json"))
	add("zed", "global", filepath.Join(home, ".config", "zed", "settings.json"))
	add("zed", "global", filepath.Join(home, ".zed", "settings.json"))

	// GitHub Copilot CLI keeps user MCP servers under COPILOT_HOME (or ~/.copilot).
	copilotHome := os.Getenv("COPILOT_HOME")
	if copilotHome == "" {
		copilotHome = filepath.Join(home, ".copilot")
	}
	add("github-copilot-cli", "global", filepath.Join(copilotHome, "mcp-config.json"))
	out = append(out, githubCopilotPluginCandidates(copilotHome)...)

	// Amazon Q Developer IDE stores its default agent and legacy MCP config here.
	amazonQDir := filepath.Join(home, ".aws", "amazonq")
	add("amazon-q", "global", filepath.Join(amazonQDir, "agents", "default.json"))
	add("amazon-q", "global", filepath.Join(amazonQDir, "mcp.json"))

	// Kiro IDE and CLI share a user-level MCP config. KIRO_HOME can relocate it.
	kiroHome := os.Getenv("KIRO_HOME")
	if kiroHome == "" {
		kiroHome = filepath.Join(home, ".kiro")
	}
	add("kiro", "global", filepath.Join(kiroHome, "settings", "mcp.json"))

	// Gemini CLI user settings use JSON with a top-level mcpServers object.
	add("gemini-cli", "global", filepath.Join(home, ".gemini", "settings.json"))

	// OpenCode user settings use mcp.servers in opencode.json(c).
	openCodeUserDir := filepath.Join(home, ".config", "opencode")
	for _, name := range []string{"opencode.json", "opencode.jsonc"} {
		add("opencode", "global", filepath.Join(openCodeUserDir, name))
	}

	// Kimi Code CLI stores MCP servers in mcp.json under its data root.
	kimiCodeHome := os.Getenv("KIMI_CODE_HOME")
	if kimiCodeHome == "" {
		kimiCodeHome = filepath.Join(home, ".kimi-code")
	}
	add("kimi-code", "global", filepath.Join(kimiCodeHome, "mcp.json"))
	// The legacy Kimi CLI uses a separate data root and config file.
	kimiShareDir := os.Getenv("KIMI_SHARE_DIR")
	if kimiShareDir == "" {
		kimiShareDir = filepath.Join(home, ".kimi")
	}
	add("kimi-cli", "global", filepath.Join(kimiShareDir, "mcp.json"))

	// Kilo Code stores MCP servers in its main kilo.json(c) settings file.
	for _, name := range []string{"kilo.json", "kilo.jsonc", "config.json"} {
		add("kilo-code", "global", filepath.Join(home, ".config", "kilo", name))
	}

	// Mistral Vibe uses config.toml under ~/.vibe, relocatable with VIBE_HOME.
	vibeHome := os.Getenv("VIBE_HOME")
	if vibeHome == "" {
		vibeHome = filepath.Join(home, ".vibe")
	}
	add("mistral-vibe", "global", filepath.Join(vibeHome, "config.toml"))
	if plugins, err := filepath.Glob(filepath.Join(vibeHome, "plugins", "*", "mcp.json")); err == nil {
		for _, pluginConfig := range plugins {
			add("mistral-vibe", "global", pluginConfig)
		}
	}

	// Amp stores user MCP servers under the dotted amp.mcpServers setting.
	for _, name := range []string{"settings.json", "settings.jsonc"} {
		add("amp", "global", filepath.Join(home, ".config", "amp", name))
	}

	// OpenClaw reads its JSON5 configuration from ~/.openclaw/openclaw.json;
	// OPENCLAW_CONFIG_PATH can point at a custom active config file.
	openClawConfig := os.Getenv("OPENCLAW_CONFIG_PATH")
	if openClawConfig == "" {
		openClawConfig = filepath.Join(home, ".openclaw", "openclaw.json")
	}
	add("openclaw", "global", openClawConfig)

	// Hermes Agent keeps MCP definitions in the active home config. Profiles
	// are separate homes under profiles/<name> and may each define servers.
	hermesHomes := []string{filepath.Join(home, ".hermes")}
	if hermesHome := os.Getenv("HERMES_HOME"); hermesHome != "" {
		hermesHomes = append(hermesHomes, hermesHome)
	}
	for _, hermesHome := range hermesHomes {
		add("hermes-agent", "global", filepath.Join(hermesHome, "config.yaml"))
		if profiles, err := filepath.Glob(filepath.Join(hermesHome, "profiles", "*", "config.yaml")); err == nil {
			for _, profile := range profiles {
				add("hermes-agent", "global", profile)
			}
		}
	}

	// Junie CLI and the JetBrains IDE plugin share this MCP configuration.
	junieHome := os.Getenv("JUNIE_HOME")
	if junieHome == "" {
		junieHome = filepath.Join(home, ".junie")
	}
	add("junie", "global", filepath.Join(junieHome, "mcp", "mcp.json"))

	// JetBrains Air in IDEs keeps shared user MCP servers in this file.
	add("jetbrains-air", "global", filepath.Join(home, ".jetbrains", "mcp", "mcp.json"))

	// Gemini CLI supports system defaults and system overrides. The documented
	// environment variables replace the corresponding platform default paths.
	geminiDefaults := os.Getenv("GEMINI_CLI_SYSTEM_DEFAULTS_PATH")
	geminiSettings := os.Getenv("GEMINI_CLI_SYSTEM_SETTINGS_PATH")
	if geminiDefaults == "" || geminiSettings == "" {
		var geminiSystemDir string
		switch runtime.GOOS {
		case "darwin":
			geminiSystemDir = filepath.Join(string(filepath.Separator), "Library", "Application Support", "GeminiCli")
		case "windows":
			programData := os.Getenv("ProgramData")
			if programData == "" {
				systemDrive := os.Getenv("SystemDrive")
				if systemDrive == "" {
					systemDrive = `C:`
				}
				programData = filepath.Join(systemDrive+string(filepath.Separator), "ProgramData")
			}
			geminiSystemDir = filepath.Join(programData, "gemini-cli")
		default:
			geminiSystemDir = filepath.Join(string(filepath.Separator), "etc", "gemini-cli")
		}
		if geminiDefaults == "" {
			geminiDefaults = filepath.Join(geminiSystemDir, "system-defaults.json")
		}
		if geminiSettings == "" {
			geminiSettings = filepath.Join(geminiSystemDir, "settings.json")
		}
	}
	add("gemini-cli", "system-defaults", geminiDefaults)
	add("gemini-cli", "system", geminiSettings)

	// Qwen Code stores MCP servers in settings.json at user, project and
	// system scope. Its system paths and overrides follow the official docs.
	add("qwen-code", "global", filepath.Join(home, ".qwen", "settings.json"))
	qwenDefaults := os.Getenv("QWEN_CODE_SYSTEM_DEFAULTS_PATH")
	qwenSettings := os.Getenv("QWEN_CODE_SYSTEM_SETTINGS_PATH")
	if qwenDefaults == "" || qwenSettings == "" {
		var qwenSystemDir string
		switch runtime.GOOS {
		case "darwin":
			qwenSystemDir = filepath.Join(string(filepath.Separator), "Library", "Application Support", "QwenCode")
		case "windows":
			programData := os.Getenv("ProgramData")
			if programData == "" {
				systemDrive := os.Getenv("SystemDrive")
				if systemDrive == "" {
					systemDrive = `C:`
				}
				programData = filepath.Join(systemDrive+string(filepath.Separator), "ProgramData")
			}
			qwenSystemDir = filepath.Join(programData, "qwen-code")
		default:
			qwenSystemDir = filepath.Join(string(filepath.Separator), "etc", "qwen-code")
		}
		if qwenDefaults == "" {
			qwenDefaults = filepath.Join(qwenSystemDir, "system-defaults.json")
		}
		if qwenSettings == "" {
			qwenSettings = filepath.Join(qwenSystemDir, "settings.json")
		}
	}
	add("qwen-code", "system-defaults", qwenDefaults)
	add("qwen-code", "system", qwenSettings)

	// Antigravity App, IDE and CLI share this user MCP config. Installed
	// plugins can add their own mcp_config.json files under the plugin root.
	antigravityConfigDir := filepath.Join(home, ".gemini", "config")
	add("antigravity", "global", filepath.Join(antigravityConfigDir, "mcp_config.json"))
	if pluginConfigs, err := filepath.Glob(filepath.Join(antigravityConfigDir, "plugins", "*", "mcp_config.json")); err == nil {
		for _, pluginConfig := range pluginConfigs {
			add("antigravity", "global", pluginConfig)
		}
	}

	// Codex CLI / IDE use TOML, with CODEX_HOME allowing a custom config dir.
	codexHome := os.Getenv("CODEX_HOME")
	if codexHome == "" {
		codexHome = filepath.Join(home, ".codex")
	}
	add("codex", "global", filepath.Join(codexHome, "config.toml"))
	// Codex plugins can bundle MCP servers in mcp.json. Installed plugin copies
	// live under plugins/cache/<marketplace>/<plugin>/<version>; older Codex
	// compatibility packages use .mcp.json instead. Prefer the portable file
	// when both are present to avoid reporting the same servers twice.
	if pluginDirs, err := filepath.Glob(filepath.Join(codexHome, "plugins", "cache", "*", "*", "*")); err == nil {
		for _, pluginDir := range pluginDirs {
			portableConfig := filepath.Join(pluginDir, "mcp.json")
			if _, err := os.Stat(portableConfig); err == nil {
				add("codex-plugin", "global", portableConfig)
				continue
			}
			add("codex-plugin", "global", filepath.Join(pluginDir, ".mcp.json"))
		}
	}

	// Codex can also receive MCP servers from system-managed configuration.
	if runtime.GOOS == "windows" {
		programData := os.Getenv("ProgramData")
		if programData == "" {
			systemDrive := os.Getenv("SystemDrive")
			if systemDrive == "" {
				systemDrive = `C:`
			}
			programData = filepath.Join(systemDrive+string(filepath.Separator), "ProgramData")
		}
		add("codex", "system", filepath.Join(programData, "OpenAI", "Codex", "config.toml"))
	} else {
		add("codex", "system", filepath.Join(string(filepath.Separator), "etc", "codex", "config.toml"))
	}

	// OpenCode machine-wide settings follow its documented system config directory.
	var openCodeSystemDir string
	switch runtime.GOOS {
	case "darwin":
		openCodeSystemDir = filepath.Join(string(filepath.Separator), "Library", "Application Support", "opencode")
	case "windows":
		programData := os.Getenv("ProgramData")
		if programData == "" {
			systemDrive := os.Getenv("SystemDrive")
			if systemDrive == "" {
				systemDrive = `C:`
			}
			programData = filepath.Join(systemDrive+string(filepath.Separator), "ProgramData")
		}
		openCodeSystemDir = filepath.Join(programData, "opencode")
	default:
		openCodeSystemDir = filepath.Join(string(filepath.Separator), "etc", "opencode")
	}
	for _, name := range []string{"opencode.json", "opencode.jsonc"} {
		add("opencode", "system", filepath.Join(openCodeSystemDir, name))
	}

	return out
}

type kimiInstalledFile struct {
	Plugins []struct {
		ID           string `json:"id"`
		Root         string `json:"root"`
		Enabled      bool   `json:"enabled"`
		Capabilities struct {
			MCPServers map[string]struct {
				Enabled bool `json:"enabled"`
			} `json:"mcpServers"`
		} `json:"capabilities"`
	} `json:"plugins"`
}

func kimiCodePluginCandidates(kimiCodeHome string) ([]candPath, map[string]kimiPluginOptions) {
	optionsByPath := map[string]kimiPluginOptions{}
	data, err := os.ReadFile(filepath.Join(kimiCodeHome, "plugins", "installed.json"))
	if err != nil {
		return nil, optionsByPath
	}
	var installed kimiInstalledFile
	if json.Unmarshal(data, &installed) != nil {
		return nil, optionsByPath
	}
	var out []candPath
	for _, plugin := range installed.Plugins {
		if !plugin.Enabled || strings.TrimSpace(plugin.ID) == "" || strings.TrimSpace(plugin.Root) == "" {
			continue
		}
		manifest := filepath.Join(plugin.Root, "kimi.plugin.json")
		if _, err := os.Stat(manifest); err != nil {
			manifest = filepath.Join(plugin.Root, ".kimi-plugin", "plugin.json")
		}
		states := make(map[string]bool, len(plugin.Capabilities.MCPServers))
		for name, state := range plugin.Capabilities.MCPServers {
			states[name] = state.Enabled
		}
		out = append(out, candPath{manifest, "kimi-code-plugin", "global"})
		optionsByPath[manifest] = kimiPluginOptions{id: plugin.ID, enabled: plugin.Enabled, serverState: states}
	}
	return out, optionsByPath
}

type claudeInstalledPlugins struct {
	Plugins map[string][]struct {
		InstallPath string `json:"installPath"`
	} `json:"plugins"`
}

type claudePluginManifest struct {
	MCPServers json.RawMessage `json:"mcpServers"`
}

// claudeCodePluginCandidates follows Claude Code's installed plugin manifest,
// but only reads configs that resolve inside the configured plugin cache.
func claudeCodePluginCandidates(configDir string) []candPath {
	cacheDir := os.Getenv("CLAUDE_CODE_PLUGIN_CACHE_DIR")
	if cacheDir == "" {
		cacheDir = filepath.Join(configDir, "plugins", "cache")
	}
	installedPath := filepath.Join(configDir, "plugins", "installed_plugins.json")
	data, err := os.ReadFile(installedPath)
	if err != nil {
		return nil
	}
	var installed claudeInstalledPlugins
	if json.Unmarshal(data, &installed) != nil {
		return nil
	}
	cacheRoot, err := filepath.EvalSymlinks(cacheDir)
	if err != nil {
		return nil
	}
	cacheRoot, err = filepath.Abs(cacheRoot)
	if err != nil {
		return nil
	}

	var out []candPath
	seen := map[string]bool{}
	add := func(root, path string) {
		resolved, err := filepath.EvalSymlinks(path)
		if err != nil {
			return
		}
		resolved, err = filepath.Abs(resolved)
		if err != nil || !pathWithin(root, resolved) || seen[candidatePathKey(resolved)] {
			return
		}
		seen[candidatePathKey(resolved)] = true
		out = append(out, candPath{resolved, "claude-code-plugin", "global"})
	}
	for _, installs := range installed.Plugins {
		for _, plugin := range installs {
			installPath, err := filepath.EvalSymlinks(plugin.InstallPath)
			if err != nil {
				continue
			}
			installPath, err = filepath.Abs(installPath)
			if err != nil || !pathWithin(cacheRoot, installPath) {
				continue
			}
			manifestPath := filepath.Join(installPath, ".claude-plugin", "plugin.json")
			manifestResolved, manifestErr := filepath.EvalSymlinks(manifestPath)
			if manifestErr == nil {
				manifestResolved, manifestErr = filepath.Abs(manifestResolved)
			}
			if manifestErr == nil && !pathWithin(installPath, manifestResolved) {
				manifestErr = os.ErrNotExist
			}
			var manifestData []byte
			if manifestErr == nil {
				manifestData, manifestErr = os.ReadFile(manifestResolved)
			}
			if manifestErr != nil {
				add(installPath, filepath.Join(installPath, ".mcp.json"))
				continue
			}
			manifestPath = manifestResolved
			var manifest claudePluginManifest
			if json.Unmarshal(manifestData, &manifest) != nil || len(manifest.MCPServers) == 0 || string(manifest.MCPServers) == "null" {
				add(installPath, filepath.Join(installPath, ".mcp.json"))
				continue
			}
			var configRel string
			if json.Unmarshal(manifest.MCPServers, &configRel) == nil {
				configPath := filepath.Join(installPath, filepath.FromSlash(configRel))
				if pathWithin(installPath, configPath) {
					add(installPath, configPath)
				}
				continue
			}
			var inline map[string]json.RawMessage
			if json.Unmarshal(manifest.MCPServers, &inline) == nil {
				add(installPath, manifestPath)
			}
		}
	}
	return out
}

func pathWithin(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
}

// githubCopilotPluginCandidates follows the Copilot CLI installed-plugin
// layout. Agent Plugins use a fixed root mcp.json; legacy plugins can use an
// inline mcpServers map or point mcpServers at a config file.
func githubCopilotPluginCandidates(copilotHome string) []candPath {
	if strings.TrimSpace(copilotHome) == "" {
		return nil
	}
	marketplaces, err := os.ReadDir(filepath.Join(copilotHome, "installed-plugins"))
	if err != nil {
		return nil
	}
	var pluginDirs []string
	for _, marketplace := range marketplaces {
		marketplacePath := filepath.Join(copilotHome, "installed-plugins", marketplace.Name())
		marketplaceInfo, err := os.Stat(marketplacePath)
		if err != nil || !marketplaceInfo.IsDir() {
			continue
		}
		plugins, err := os.ReadDir(marketplacePath)
		if err != nil {
			continue
		}
		for _, plugin := range plugins {
			pluginPath := filepath.Join(marketplacePath, plugin.Name())
			pluginInfo, err := os.Stat(pluginPath)
			if err == nil && pluginInfo.IsDir() {
				pluginDirs = append(pluginDirs, pluginPath)
			}
		}
	}
	var out []candPath
	seen := map[string]bool{}
	for _, pluginDir := range pluginDirs {
		root, err := filepath.EvalSymlinks(pluginDir)
		if err != nil {
			continue
		}
		root, err = filepath.Abs(root)
		if err != nil {
			continue
		}
		info, err := os.Stat(root)
		if err != nil || !info.IsDir() {
			continue
		}
		add := func(path string) bool {
			resolved, err := filepath.EvalSymlinks(path)
			if err != nil {
				return false
			}
			resolved, err = filepath.Abs(resolved)
			if err != nil || !pathWithin(root, resolved) || seen[candidatePathKey(resolved)] {
				return false
			}
			info, err := os.Stat(resolved)
			if err != nil || !info.Mode().IsRegular() {
				return false
			}
			seen[candidatePathKey(resolved)] = true
			out = append(out, candPath{resolved, "github-copilot-plugin", "global"})
			return true
		}
		if add(filepath.Join(root, "mcp.json")) {
			continue
		}

		manifestPaths := []string{
			filepath.Join(root, "plugin.json"),
			filepath.Join(root, ".plugin", "plugin.json"),
			filepath.Join(root, ".claude-plugin", "plugin.json"),
		}
		manifestFound := false
		for _, manifestPath := range manifestPaths {
			resolvedManifest, err := filepath.EvalSymlinks(manifestPath)
			if err != nil {
				continue
			}
			resolvedManifest, err = filepath.Abs(resolvedManifest)
			if err != nil || !pathWithin(root, resolvedManifest) {
				continue
			}
			manifestData, err := os.ReadFile(resolvedManifest)
			if err != nil {
				continue
			}
			cleaned := stripTrailingCommas(stripJSONC(manifestData))
			var manifest map[string]json.RawMessage
			if json.Unmarshal(cleaned, &manifest) != nil || len(manifest["mcpServers"]) == 0 || string(manifest["mcpServers"]) == "null" {
				continue
			}
			var configRel string
			if json.Unmarshal(manifest["mcpServers"], &configRel) == nil {
				if filepath.IsAbs(configRel) {
					manifestFound = true
					break
				}
				configPath := filepath.Join(root, filepath.FromSlash(configRel))
				if add(configPath) {
					manifestFound = true
					break
				}
				continue
			}
			var inline map[string]json.RawMessage
			if json.Unmarshal(manifest["mcpServers"], &inline) == nil && add(resolvedManifest) {
				manifestFound = true
				break
			}
		}
		if manifestFound {
			continue
		}
		add(filepath.Join(root, ".mcp.json"))
	}
	return out
}

func filterKimiPluginServers(servers []*Server, pluginID string, pluginEnabled bool, states map[string]bool) []*Server {
	if !pluginEnabled {
		return nil
	}
	filtered := servers[:0]
	for _, server := range servers {
		if enabled, overridden := states[server.Name]; overridden && !enabled {
			continue
		}
		server.Name = pluginID + "/" + server.Name
		filtered = append(filtered, server)
	}
	return filtered
}

func ampSkillCandidates(root, scope string) []candPath {
	var out []candPath
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if entry.IsDir() {
			rel, relErr := filepath.Rel(root, path)
			if relErr == nil && rel != "." && strings.Count(filepath.Clean(rel), string(filepath.Separator)) >= 5 {
				return filepath.SkipDir
			}
			if path != root && skipDirName(entry.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.EqualFold(entry.Name(), "SKILL.md") {
			out = append(out, candPath{path, "amp", scope})
		} else if strings.EqualFold(entry.Name(), "mcp.json") {
			skillPath := filepath.Join(filepath.Dir(path), "SKILL.md")
			if data, err := os.ReadFile(skillPath); err == nil {
				if _, present, err := ampSkillMCPFrontmatter(data); err == nil && present {
					return nil
				}
				out = append(out, candPath{path, "amp", scope})
			}
		}
		return nil
	})
	return out
}

// janMCPConfigPaths returns Jan's default MCP config locations and follows the
// app's own data-folder setting when Jan has been relocated. Jan's settings
// file is small, user-owned JSON; only absolute data_folder values are used.
func janMCPConfigPaths(home, cfgDir string) []string {
	dataRoot := filepath.Join(home, ".local", "share")
	switch runtime.GOOS {
	case "darwin":
		dataRoot = filepath.Join(home, "Library", "Application Support")
	case "windows":
		dataRoot = cfgDir
	default:
		if xdgDataHome := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(xdgDataHome) {
			dataRoot = xdgDataHome
		}
	}

	roots := []string{dataRoot}
	// Flatpak uses a sandboxed XDG data root instead of the host's default.
	if runtime.GOOS == "linux" {
		roots = append(roots, filepath.Join(home, ".var", "app", "ai.jan.Jan", "data"))
	}
	if janDataRoot := os.Getenv("JAN_DATA_ROOT"); filepath.IsAbs(janDataRoot) {
		roots = append(roots, janDataRoot)
	}

	var paths []string
	seen := make(map[string]bool)
	add := func(path string) {
		if path == "" || seen[path] {
			return
		}
		seen[path] = true
		paths = append(paths, path)
	}

	// JAN_DATA_FOLDER overrides Jan's settings file and names the active data
	// directory itself.
	if janDataFolder := os.Getenv("JAN_DATA_FOLDER"); filepath.IsAbs(janDataFolder) {
		add(filepath.Join(janDataFolder, "mcp_config.json"))
	}

	for _, root := range roots {
		settings := filepath.Join(root, "Jan", "settings.json")
		add(filepath.Join(root, "Jan", "data", "mcp_config.json"))
		if runtime.GOOS == "linux" {
			// Older native Linux installs stored the app configuration under
			// XDG_CONFIG_HOME/Jan while keeping MCP data under XDG_DATA_HOME.
			if xdgConfigHome := os.Getenv("XDG_CONFIG_HOME"); filepath.IsAbs(xdgConfigHome) {
				addJanDataFolderFromSettings(filepath.Join(xdgConfigHome, "Jan", "settings.json"), add)
			}
			addJanDataFolderFromSettings(filepath.Join(home, ".config", "Jan", "settings.json"), add)
		}
		addJanDataFolderFromSettings(settings, add)
	}
	return paths
}

func addJanDataFolderFromSettings(settingsPath string, add func(string)) {
	file, err := os.Open(settingsPath)
	if err != nil {
		return
	}
	defer file.Close()
	var settings struct {
		DataFolder string `json:"data_folder"`
	}
	if json.NewDecoder(io.LimitReader(file, 64<<10)).Decode(&settings) == nil && filepath.IsAbs(settings.DataFolder) {
		add(filepath.Join(settings.DataFolder, "mcp_config.json"))
	}
}

func projectCandidates(dir string) []candPath {
	var out []candPath
	d := dir
	for d != "" {
		out = append(out,
			candPath{filepath.Join(d, "librechat.yaml"), "librechat", "project"},
			candPath{filepath.Join(d, "mcp-servers.json"), "cherry-studio", "project"},
			candPath{filepath.Join(d, ".mcp.json"), "generic", "project"},
			candPath{filepath.Join(d, ".pi", "mcp.json"), "pi", "project"},
			candPath{filepath.Join(d, ".zcode", "config.json"), "zcode", "project"},
			candPath{filepath.Join(d, ".agents", "mcp.json"), "generic", "project"},
			candPath{filepath.Join(d, ".agents", ".mcp.json"), "warp", "project"},
			candPath{filepath.Join(d, ".vs", "mcp.json"), "visual-studio", "project"},
			candPath{filepath.Join(d, ".junie", "mcp", "mcp.json"), "junie", "project"},
			candPath{filepath.Join(d, ".air", "mcp.json"), "jetbrains-air", "project"},
			candPath{filepath.Join(d, ".github", "mcp.json"), "github-copilot-cli", "project"},
			candPath{filepath.Join(d, ".zed", "settings.json"), "zed", "project"},
			candPath{filepath.Join(d, ".cursor", "mcp.json"), "cursor", "project"},
			candPath{filepath.Join(d, ".vscode", "mcp.json"), "vscode", "project"},
			candPath{filepath.Join(d, ".roo", "mcp.json"), "roo-code", "project"},
			candPath{filepath.Join(d, ".amazonq", "default.json"), "amazon-q", "project"},
			candPath{filepath.Join(d, ".amazonq", "mcp.json"), "amazon-q", "project"},
			candPath{filepath.Join(d, ".kiro", "settings", "mcp.json"), "kiro", "project"},
			candPath{filepath.Join(d, ".gemini", "settings.json"), "gemini-cli", "project"},
			candPath{filepath.Join(d, ".qwen", "settings.json"), "qwen-code", "project"},
			candPath{filepath.Join(d, ".agents", "mcp_config.json"), "antigravity", "project"},
			candPath{filepath.Join(d, ".trae", "mcp.json"), "trae", "project"},
			candPath{filepath.Join(d, "opencode.json"), "opencode", "project"},
			candPath{filepath.Join(d, "opencode.jsonc"), "opencode", "project"},
			candPath{filepath.Join(d, "openclaw.json"), "openclaw", "project"},
			candPath{filepath.Join(d, "kilo.json"), "kilo-code", "project"},
			candPath{filepath.Join(d, "kilo.jsonc"), "kilo-code", "project"},
			candPath{filepath.Join(d, ".kilo", "kilo.json"), "kilo-code", "project"},
			candPath{filepath.Join(d, ".kilo", "kilo.jsonc"), "kilo-code", "project"},
			candPath{filepath.Join(d, ".amp", "settings.json"), "amp", "project"},
			candPath{filepath.Join(d, ".amp", "settings.jsonc"), "amp", "project"},
			candPath{filepath.Join(d, ".opencode", "opencode.json"), "opencode", "project"},
			candPath{filepath.Join(d, ".opencode", "opencode.jsonc"), "opencode", "project"},
			candPath{filepath.Join(d, ".codex", "config.toml"), "codex", "project"},
			candPath{filepath.Join(d, ".vibe", "config.toml"), "mistral-vibe", "project"},
			candPath{filepath.Join(d, ".continue", "config.yaml"), "continue", "project"},
			candPath{filepath.Join(d, ".continue", "config.yml"), "continue", "project"},
			candPath{filepath.Join(d, ".hermes", "config.yaml"), "hermes-agent", "project"},
			candPath{filepath.Join(d, ".kimi-code", "mcp.json"), "kimi-code", "project"},
		)
		out = append(out, candPath{filepath.Join(d, ".factory", "mcp.json"), "factory-droid", "project"})
		for _, skillsDir := range []string{".agents/skills", ".claude/skills", ".amp/skills"} {
			out = append(out, ampSkillCandidates(filepath.Join(d, skillsDir), "project")...)
		}
		if plugins, err := filepath.Glob(filepath.Join(d, ".vibe", "plugins", "*", "mcp.json")); err == nil {
			for _, pluginConfig := range plugins {
				out = append(out, candPath{pluginConfig, "mistral-vibe", "project"})
			}
		}
		for _, settingsName := range []string{"settings.json", "settings.jsonc"} {
			settingsPath := filepath.Join(d, ".amp", settingsName)
			if data, err := os.ReadFile(settingsPath); err == nil {
				if roots, err := ampSkillPaths(data, d); err == nil {
					for _, root := range roots {
						out = append(out, ampSkillCandidates(root, "project")...)
					}
				}
			}
		}
		for _, pattern := range []string{"*.yaml", "*.yml", "*.json", "*.jsonc"} {
			if configs, err := filepath.Glob(filepath.Join(d, ".continue", "mcpServers", pattern)); err == nil {
				for _, path := range configs {
					out = append(out, candPath{path, "continue", "project"})
				}
			}
		}
		if pluginConfigs, err := filepath.Glob(filepath.Join(d, ".agents", "plugins", "*", "mcp_config.json")); err == nil {
			for _, pluginConfig := range pluginConfigs {
				out = append(out, candPath{pluginConfig, "antigravity", "project"})
			}
		}
		parent := filepath.Dir(d)
		if parent == d {
			break
		}
		d = parent
	}
	return out
}

func candidatePathKey(path string) string {
	if absolute, err := filepath.Abs(path); err == nil {
		path = absolute
	}
	path = filepath.Clean(path)
	if runtime.GOOS == "windows" {
		path = strings.ToLower(path)
	}
	return path
}
