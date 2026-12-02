package config

import (
	"encoding/json"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

type libreChatYAMLConfig struct {
	MCPServers yaml.Node `yaml:"mcpServers"`
}

type libreChatAPIKeyConfig struct {
	Source            string `yaml:"source"`
	Key               string `yaml:"key"`
	AuthorizationType string `yaml:"authorization_type"`
	CustomHeader      string `yaml:"custom_header"`
}

type libreChatServerConfig struct {
	Type    string                `yaml:"type"`
	Command string                `yaml:"command"`
	Args    []string              `yaml:"args"`
	Env     map[string]string     `yaml:"env"`
	URL     string                `yaml:"url"`
	Headers map[string]string     `yaml:"headers"`
	Cwd     string                `yaml:"cwd"`
	APIKey  libreChatAPIKeyConfig `yaml:"apiKey"`
}

// ParseLibreChatYAML reads LibreChat's top-level mcpServers mapping. Only
// transports mcprism can inspect are returned; websocket entries are skipped.
func ParseLibreChatYAML(data []byte) ([]*Server, error) {
	var cfg libreChatYAMLConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	if cfg.MCPServers.Kind == 0 || (cfg.MCPServers.Kind == yaml.ScalarNode && cfg.MCPServers.Tag == "!!null") {
		return nil, errNoMCPServersTable
	}
	if cfg.MCPServers.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("LibreChat mcpServers must be a mapping")
	}

	servers := make([]*Server, 0, len(cfg.MCPServers.Content)/2)
	for i := 0; i+1 < len(cfg.MCPServers.Content); i += 2 {
		name := strings.TrimSpace(cfg.MCPServers.Content[i].Value)
		entry := cfg.MCPServers.Content[i+1]
		if name == "" {
			continue
		}

		var config libreChatServerConfig
		if err := entry.Decode(&config); err != nil {
			continue
		}
		typeName := strings.ToLower(strings.TrimSpace(config.Type))
		if typeName == "websocket" || strings.HasPrefix(strings.ToLower(config.URL), "ws://") || strings.HasPrefix(strings.ToLower(config.URL), "wss://") {
			continue
		}
		if typeName != "" && typeName != "stdio" && typeName != "sse" && typeName != "http" && typeName != "streamable-http" && typeName != "streamablehttp" {
			continue
		}
		if typeName == "stdio" && strings.TrimSpace(config.Command) == "" {
			continue
		}
		if (typeName == "sse" || typeName == "http" || typeName == "streamable-http" || typeName == "streamablehttp") && strings.TrimSpace(config.URL) == "" {
			continue
		}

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
		server.Cwd = config.Cwd

		// LibreChat's structured admin API key is sent as an HTTP header. Map
		// that header into the shared model so ordinary credential rules inspect
		// it and explicit probes use the configured authentication scheme.
		if strings.EqualFold(strings.TrimSpace(config.APIKey.Source), "admin") && strings.TrimSpace(config.APIKey.Key) != "" {
			if server.Headers == nil {
				server.Headers = make(map[string]string)
			}
			headerName, headerValue := libreChatAPIKeyHeader(config.APIKey)
			if headerName != "" {
				server.Headers[headerName] = headerValue
			}
		}
		servers = append(servers, server)
	}
	return servers, nil
}

func libreChatAPIKeyHeader(apiKey libreChatAPIKeyConfig) (string, string) {
	key := strings.TrimSpace(apiKey.Key)
	switch strings.ToLower(strings.TrimSpace(apiKey.AuthorizationType)) {
	case "bearer":
		return "Authorization", "Bearer " + key
	case "basic":
		return "Authorization", "Basic " + key
	case "custom":
		header := strings.TrimSpace(apiKey.CustomHeader)
		if header == "" {
			header = "X-Api-Key"
		}
		return header, key
	default:
		return "", ""
	}
}
