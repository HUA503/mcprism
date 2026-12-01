package config

import (
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

type gooseYAMLConfig struct {
	Extensions yaml.Node `yaml:"extensions"`
}

type gooseExtension struct {
	Name    string            `yaml:"name"`
	Type    string            `yaml:"type"`
	Command string            `yaml:"cmd"`
	Args    []string          `yaml:"args"`
	Env     map[string]string `yaml:"envs"`
	URI     string            `yaml:"uri"`
	Headers map[string]string `yaml:"headers"`
}

// ParseGooseYAML reads MCP extensions from Goose's user config.yaml.
func ParseGooseYAML(data []byte) ([]*Server, error) {
	var cfg gooseYAMLConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.Extensions.Kind == 0 || (cfg.Extensions.Kind == yaml.ScalarNode && cfg.Extensions.Tag == "!!null") {
		return nil, errNoMCPServersTable
	}
	if cfg.Extensions.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("Goose extensions must be a mapping")
	}

	servers := make([]*Server, 0, len(cfg.Extensions.Content)/2)
	for i := 0; i+1 < len(cfg.Extensions.Content); i += 2 {
		id := strings.TrimSpace(cfg.Extensions.Content[i].Value)
		var extension gooseExtension
		if err := cfg.Extensions.Content[i+1].Decode(&extension); err != nil {
			continue
		}

		typeName := strings.ToLower(strings.TrimSpace(extension.Type))
		transport := ""
		switch typeName {
		case "stdio":
			if strings.TrimSpace(extension.Command) == "" {
				continue
			}
			transport = "stdio"
		case "streamable_http", "streamable-http", "http":
			if strings.TrimSpace(extension.URI) == "" {
				continue
			}
			transport = "http"
		default:
			// Goose's extensions map also contains built-ins and settings that
			// are not MCP servers. Only analyze supported MCP transports.
			continue
		}

		name := strings.TrimSpace(extension.Name)
		if name == "" {
			name = id
		}
		normalized, err := json.Marshal(map[string]any{
			"name":    name,
			"type":    transport,
			"command": extension.Command,
			"args":    extension.Args,
			"env":     extension.Env,
			"url":     extension.URI,
			"headers": extension.Headers,
		})
		if err != nil {
			continue
		}
		server, err := decodeServer(name, normalized)
		if err == nil && server != nil && server.Transport != "" {
			servers = append(servers, server)
		}
	}
	return servers, nil
}
