package config

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
)

var knownConfigNames = map[string]bool{
	"claude_desktop_config.json": true,
	"mcp.json":                   true,
	".mcp.json":                  true,
	"opencode.json":              true,
	"opencode.jsonc":             true,
	"openclaw.json":              true,
	"kilo.json":                  true,
	"kilo.jsonc":                 true,
}

func isConfigName(base string) bool {
	if knownConfigNames[base] {
		return true
	}
	return strings.HasSuffix(base, ".mcp.json")
}

func skipDirName(name string) bool {
	switch name {
	case "node_modules", ".git", "dist", "bin", "vendor", ".cache":
		return true
	}
	return false
}

// WalkDir recursively finds and parses MCP config files under root. It looks
// for the common config names, LibreChat YAML, Codex and Mistral Vibe TOML config files,
// Mistral Vibe plugins, Gemini CLI settings, Amp and Kilo Code settings,
// Amp Skills, Goose, Hermes Agent, OpenClaw,
// OpenCode, JetBrains Air, Trae and Continue configs,
// and any *.mcp.json file,
// skipping dependency and build directories.
func WalkDir(root string) ([]*ClientFile, error) {
	var out []*ClientFile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if p != root && skipDirName(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		isLibreChatConfig := strings.EqualFold(d.Name(), "librechat.yaml")
		isCodexConfig := d.Name() == "config.toml" && filepath.Base(filepath.Dir(p)) == ".codex"
		isMistralVibeConfig := d.Name() == "config.toml" && filepath.Base(filepath.Dir(p)) == ".vibe"
		isMistralVibePlugin := d.Name() == "mcp.json" && filepath.Base(filepath.Dir(filepath.Dir(p))) == "plugins" && filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(p)))) == ".vibe"
		isGeminiConfig := d.Name() == "settings.json" &&
			(filepath.Base(filepath.Dir(p)) == ".gemini" ||
				(filepath.Base(root) == ".gemini" && filepath.Clean(filepath.Dir(p)) == filepath.Clean(root)))
		isQwenConfig := d.Name() == "settings.json" && filepath.Base(filepath.Dir(p)) == ".qwen"
		isAntigravityConfig := d.Name() == "mcp_config.json" && isAntigravityConfigPath(p)
		isOpenClawConfig := d.Name() == "openclaw.json"
		isKiloConfig := strings.EqualFold(d.Name(), "kilo.json") || strings.EqualFold(d.Name(), "kilo.jsonc")
		isAmpConfig := (d.Name() == "settings.json" || d.Name() == "settings.jsonc") && filepath.Base(filepath.Dir(p)) == ".amp"
		isAmpSkill := (strings.EqualFold(d.Name(), "SKILL.md") || strings.EqualFold(d.Name(), "mcp.json")) && isAmpSkillPath(root, p)
		isOpenCodeConfig := d.Name() == "opencode.json" || d.Name() == "opencode.jsonc"
		isZCodeConfig := d.Name() == "config.json" && filepath.Base(filepath.Dir(p)) == ".zcode"
		isSharedAgentsMCPConfig := d.Name() == "mcp.json" && filepath.Base(filepath.Dir(p)) == ".agents"
		isJunieConfig := d.Name() == "mcp.json" &&
			filepath.Base(filepath.Dir(p)) == "mcp" &&
			filepath.Base(filepath.Dir(filepath.Dir(p))) == ".junie"
		isJetBrainsAirConfig := d.Name() == "mcp.json" && filepath.Base(filepath.Dir(p)) == ".air"
		isRooCodeConfig := d.Name() == "mcp.json" && filepath.Base(filepath.Dir(p)) == ".roo"
		isCopilotProjectConfig := d.Name() == "mcp.json" && filepath.Base(filepath.Dir(p)) == ".github"
		isZedConfig := d.Name() == "settings.json" && filepath.Base(filepath.Dir(p)) == ".zed"
		isTraeConfig := d.Name() == "mcp.json" && filepath.Base(filepath.Dir(p)) == ".trae"
		isContinueConfig := isContinueConfigPath(p)
		isGooseConfig := isGooseConfigPath(p)
		isHermesConfig := isHermesConfigPath(p)
		if !isConfigName(d.Name()) && !isLibreChatConfig && !isCodexConfig && !isMistralVibeConfig && !isMistralVibePlugin && !isGeminiConfig && !isQwenConfig && !isAntigravityConfig && !isOpenClawConfig && !isKiloConfig && !isAmpConfig && !isAmpSkill && !isOpenCodeConfig && !isZCodeConfig && !isRooCodeConfig && !isCopilotProjectConfig && !isZedConfig && !isTraeConfig && !isContinueConfig && !isGooseConfig && !isHermesConfig {
			return nil
		}
		client := "walk"
		if isLibreChatConfig {
			client = "librechat"
		} else if filepath.Ext(p) == ".toml" {
			client = "codex"
			if isMistralVibeConfig {
				client = "mistral-vibe"
			}
		} else if isMistralVibePlugin {
			client = "mistral-vibe"
		} else if isGeminiConfig {
			client = "gemini-cli"
		} else if isQwenConfig {
			client = "qwen-code"
		} else if isAntigravityConfig {
			client = "antigravity"
		} else if isOpenClawConfig {
			client = "openclaw"
		} else if isKiloConfig {
			client = "kilo-code"
		} else if isAmpConfig || isAmpSkill {
			client = "amp"
		} else if isOpenCodeConfig {
			client = "opencode"
		} else if isZCodeConfig {
			client = "zcode"
		} else if isSharedAgentsMCPConfig {
			client = "generic"
		} else if isJunieConfig {
			client = "junie"
		} else if isJetBrainsAirConfig {
			client = "jetbrains-air"
		} else if isRooCodeConfig {
			client = "roo-code"
		} else if isCopilotProjectConfig {
			client = "github-copilot-cli"
		} else if isZedConfig {
			client = "zed"
		} else if isTraeConfig {
			client = "trae"
		} else if isContinueConfig {
			client = "continue"
		} else if isGooseConfig {
			client = "goose"
		} else if isHermesConfig {
			client = "hermes-agent"
		} else if d.Name() == ".mcp.json" {
			client = "generic"
		}
		cf, err := ParseFile(p, client, "project")
		if err != nil {
			if errors.Is(err, errNoMCPServersTable) {
				return nil
			}
			return err
		}
		if len(cf.Servers) > 0 {
			out = append(out, cf)
		}
		return nil
	})
	return out, err
}

func isAmpSkillPath(root, path string) bool {
	rel, err := filepath.Rel(root, filepath.Dir(path))
	if err != nil || rel == "." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	parts := strings.Split(filepath.Clean(rel), string(filepath.Separator))
	for i := 0; i+1 < len(parts); i++ {
		if parts[i+1] == "skills" && (parts[i] == ".agents" || parts[i] == ".claude" || parts[i] == ".amp") {
			return true
		}
	}
	return false
}

func isHermesConfigPath(path string) bool {
	if filepath.Base(path) != "config.yaml" {
		return false
	}
	parent := filepath.Base(filepath.Dir(path))
	grandparent := filepath.Base(filepath.Dir(filepath.Dir(path)))
	greatGrandparent := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(path))))
	return parent == ".hermes" || (grandparent == ".hermes" && parent == "profiles") ||
		(greatGrandparent == ".hermes" && grandparent == "profiles")
}

func isGooseConfigPath(path string) bool {
	if filepath.Base(path) != "config.yaml" {
		return false
	}
	parent := filepath.Base(filepath.Dir(path))
	grandparent := filepath.Base(filepath.Dir(filepath.Dir(path)))
	return (parent == "goose" && grandparent == ".config") ||
		(parent == "config" && grandparent == "goose")
}

func isContinueConfigPath(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	if ext != ".yaml" && ext != ".yml" && ext != ".json" && ext != ".jsonc" {
		return false
	}
	parent := filepath.Base(filepath.Dir(path))
	if parent == ".continue" && (filepath.Base(path) == "config.yaml" || filepath.Base(path) == "config.yml") {
		return true
	}
	return parent == "mcpServers" && filepath.Base(filepath.Dir(filepath.Dir(path))) == ".continue"
}

func isAntigravityConfigPath(filePath string) bool {
	parent := filepath.Dir(filePath)
	grandparent := filepath.Dir(parent)
	greatGrandparent := filepath.Dir(grandparent)
	if filepath.Base(parent) == ".agents" {
		return true
	}
	if filepath.Base(grandparent) == "plugins" && filepath.Base(greatGrandparent) == ".agents" {
		return true
	}
	if filepath.Base(parent) == "config" && filepath.Base(grandparent) == ".gemini" {
		return true
	}
	return filepath.Base(grandparent) == "plugins" && filepath.Base(greatGrandparent) == "config" &&
		filepath.Base(filepath.Dir(greatGrandparent)) == ".gemini"
}
