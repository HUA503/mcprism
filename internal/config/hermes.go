package config

import (
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

type hermesYAMLConfig struct {
	MCPServers yaml.Node `yaml:"mcp_servers"`
}

type hermesServerConfig struct {
	Transport        string `yaml:"transport"`
	Cwd              string `yaml:"cwd"`
	WorkingDirectory string `yaml:"working_directory"`
}

// ParseHermesYAML reads Hermes Agent's top-level mcp_servers map. Server
// definitions are normalized to the shared config model while the serialized
// entry is retained as Raw for the existing configuration security rules.
func ParseHermesYAML(data []byte) ([]*Server, error) {
	var cfg hermesYAMLConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.MCPServers.Kind == 0 || (cfg.MCPServers.Kind == yaml.ScalarNode && cfg.MCPServers.Tag == "!!null") {
		return nil, errNoMCPServersTable
	}
	if cfg.MCPServers.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("Hermes mcp_servers must be a mapping")
	}

	servers := make([]*Server, 0, len(cfg.MCPServers.Content)/2)
	for i := 0; i+1 < len(cfg.MCPServers.Content); i += 2 {
		name := strings.TrimSpace(cfg.MCPServers.Content[i].Value)
		if name == "" {
			continue
		}
		entry := cfg.MCPServers.Content[i+1]
		var value any
		if err := entry.Decode(&value); err != nil {
			continue
		}
		raw, err := json.Marshal(value)
		if err != nil {
			continue
		}
		server, err := decodeServer(name, raw)
		if err != nil || server == nil || server.Transport == "" {
			continue
		}

		var config hermesServerConfig
		if err := entry.Decode(&config); err == nil {
			if server.Cwd == "" {
				server.Cwd = config.Cwd
				if server.Cwd == "" {
					server.Cwd = config.WorkingDirectory
				}
			}
			if server.URL != "" {
				switch strings.ToLower(strings.TrimSpace(config.Transport)) {
				case "sse":
					server.Transport = TransportSSE
				case "", "http", "streamable-http", "streamablehttp":
					server.Transport = TransportHTTP
				default:
					continue
				}
			}
		}
		servers = append(servers, server)
	}
	return servers, nil
}
