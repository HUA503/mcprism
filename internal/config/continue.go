package config

import (
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

type continueYAMLConfig struct {
	MCPServers yaml.Node `yaml:"mcpServers"`
}

// ParseContinueYAML reads the mcpServers section from Continue's YAML config.
func ParseContinueYAML(data []byte) ([]*Server, error) {
	var config continueYAMLConfig
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, err
	}
	if config.MCPServers.Kind == 0 {
		return nil, errNoMCPServersTable
	}
	if config.MCPServers.Kind == yaml.ScalarNode && config.MCPServers.Tag == "!!null" {
		return nil, errNoMCPServersTable
	}

	var entries []*yaml.Node
	switch config.MCPServers.Kind {
	case yaml.SequenceNode:
		entries = config.MCPServers.Content
	case yaml.MappingNode:
		entries = make([]*yaml.Node, 0, len(config.MCPServers.Content)/2)
		for i := 1; i < len(config.MCPServers.Content); i += 2 {
			entries = append(entries, config.MCPServers.Content[i])
		}
	default:
		return nil, fmt.Errorf("mcpServers must be a YAML sequence or mapping")
	}

	servers := make([]*Server, 0, len(entries))
	for i, entry := range entries {
		var value any
		if err := entry.Decode(&value); err != nil {
			continue
		}
		raw, err := json.Marshal(value)
		if err != nil {
			continue
		}
		name := continueYAMLServerName(value)
		if name == "" && config.MCPServers.Kind == yaml.MappingNode {
			name = config.MCPServers.Content[i*2].Value
		}
		if name == "" {
			name = fmt.Sprintf("server-%d", i+1)
		}
		server, err := decodeServer(name, raw)
		if err == nil && server != nil && server.Transport != "" {
			servers = append(servers, server)
		}
	}
	return servers, nil
}

func continueYAMLServerName(value any) string {
	fields, ok := value.(map[string]any)
	if !ok {
		return ""
	}
	name, _ := fields["name"].(string)
	return strings.TrimSpace(name)
}
