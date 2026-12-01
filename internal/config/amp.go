package config

import (
	"bytes"
	"encoding/json"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

type ampSkillFrontmatter struct {
	MCPServers yaml.Node `yaml:"mcpServers"`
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
	text := strings.TrimPrefix(string(bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})), "---")
	end := strings.Index(text, "\n---")
	if end < 0 {
		return nil, nil
	}
	var frontmatter ampSkillFrontmatter
	if err := yaml.Unmarshal([]byte(text[:end]), &frontmatter); err != nil {
		return nil, err
	}
	if frontmatter.MCPServers.Kind == 0 || frontmatter.MCPServers.Tag == "!!null" {
		return nil, nil
	}
	var entries any
	if err := frontmatter.MCPServers.Decode(&entries); err != nil {
		return nil, err
	}
	data, err := json.Marshal(entries)
	if err != nil {
		return nil, err
	}
	return ParseAmpSkillBytes(data)
}
