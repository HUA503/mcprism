package config

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type ampSkillFrontmatter struct {
	MCPServers yaml.Node `yaml:"mcpServers"`
}

// ampSkillPaths reads Amp's configured additional skill roots. Relative paths
// are resolved against the workspace root, as Amp does.
func ampSkillPaths(data []byte, workspaceRoot string) ([]string, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var root map[string]json.RawMessage
	if err := json.Unmarshal(stripTrailingCommas(stripJSONC(data)), &root); err != nil {
		return nil, err
	}
	raw := root["amp.skills.path"]
	if len(raw) == 0 {
		var amp map[string]json.RawMessage
		if err := json.Unmarshal(root["amp"], &amp); err == nil {
			raw = amp["skills.path"]
			if len(raw) == 0 {
				var skills map[string]json.RawMessage
				if err := json.Unmarshal(amp["skills"], &skills); err == nil {
					raw = skills["path"]
				}
			}
		}
	}
	var configured string
	if len(raw) == 0 || json.Unmarshal(raw, &configured) != nil || strings.TrimSpace(configured) == "" {
		return nil, nil
	}
	paths := filepath.SplitList(configured)
	if runtime.GOOS == "windows" {
		paths = strings.Split(configured, ";")
	}
	home, _ := os.UserHomeDir()
	var out []string
	for _, path := range paths {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		if path == "~" {
			path = home
		} else if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
			path = filepath.Join(home, path[2:])
		}
		if !filepath.IsAbs(path) && workspaceRoot != "" {
			path = filepath.Join(workspaceRoot, path)
		}
		out = append(out, filepath.Clean(path))
	}
	return out, nil
}

// ParseAmpBytes reads Amp's dotted settings key and nested settings form.
func ParseAmpBytes(data []byte) ([]*Server, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cleaned := stripTrailingCommas(stripJSONC(data))
	var root map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return nil, err
	}
	var raw json.RawMessage
	if value, ok := root["amp.mcpServers"]; ok {
		raw = value
	} else if ampRaw, ok := root["amp"]; ok {
		var amp map[string]json.RawMessage
		if err := json.Unmarshal(ampRaw, &amp); err == nil {
			raw = amp["mcpServers"]
		}
	}
	if len(raw) == 0 {
		return nil, nil
	}
	wrapper, err := json.Marshal(map[string]json.RawMessage{"mcpServers": raw})
	if err != nil {
		return nil, err
	}
	return ParseBytes(wrapper)
}

// ParseAmpSkillBytes reads a Skill's mcp.json, whose root maps server names
// directly to MCP server definitions rather than wrapping them in mcpServers.
func ParseAmpSkillBytes(data []byte) ([]*Server, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cleaned := stripTrailingCommas(stripJSONC(data))
	var root map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(root))
	for name := range root {
		names = append(names, name)
	}
	sort.Strings(names)
	var out []*Server
	for _, name := range names {
		server, err := decodeServer(name, root[name])
		if err != nil || server.Transport == "" {
			continue
		}
		out = append(out, server)
	}
	return out, nil
}

// ParseAmpSkillMarkdown reads MCP servers from an Amp Skill's YAML frontmatter.
func ParseAmpSkillMarkdown(data []byte) ([]*Server, error) {
	mcpServers, present, err := ampSkillMCPFrontmatter(data)
	if err != nil {
		return nil, err
	}
	if !present || mcpServers.Tag == "!!null" {
		return nil, nil
	}
	var entries any
	if err := mcpServers.Decode(&entries); err != nil {
		return nil, err
	}
	data, err = json.Marshal(entries)
	if err != nil {
		return nil, err
	}
	return ParseAmpSkillBytes(data)
}

func ampSkillMCPFrontmatter(data []byte) (yaml.Node, bool, error) {
	text := string(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF}))
	if !strings.HasPrefix(text, "---\n") && !strings.HasPrefix(text, "---\r\n") {
		return yaml.Node{}, false, nil
	}
	text = strings.TrimPrefix(text, "---")
	end := strings.Index(text, "\n---")
	if end < 0 {
		return yaml.Node{}, false, nil
	}
	var frontmatter ampSkillFrontmatter
	if err := yaml.Unmarshal([]byte(text[:end]), &frontmatter); err != nil {
		return yaml.Node{}, false, err
	}
	return frontmatter.MCPServers, frontmatter.MCPServers.Kind != 0, nil
}
