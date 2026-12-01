package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

type vibeServerDTO struct {
	Name         string            `json:"name"`
	Transport    string            `json:"transport"`
	Command      string            `json:"command"`
	Args         []string          `json:"args"`
	Env          map[string]string `json:"env"`
	URL          string            `json:"url"`
	Headers      map[string]string `json:"headers"`
	APIKeyEnv    string            `json:"api_key_env"`
	APIKeyHeader string            `json:"api_key_header"`
	APIKeyFormat string            `json:"api_key_format"`
	Auth         *vibeAuthDTO      `json:"auth"`
}

type vibeAuthDTO struct {
	Type         string            `json:"type"`
	Headers      map[string]string `json:"headers"`
	APIKeyEnv    string            `json:"api_key_env"`
	APIKeyHeader string            `json:"api_key_header"`
	APIKeyFormat string            `json:"api_key_format"`
}

// ParseMistralVibeTOML reads Mistral Vibe's [[mcp_servers]] array tables.
// It preserves the original server entry and never resolves environment values.
func ParseMistralVibeTOML(data []byte) ([]*Server, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	var root map[string]any
	if err := toml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	entries, ok := root["mcp_servers"].([]any)
	if !ok || len(entries) == 0 {
		return nil, nil
	}
	var servers []*Server
	for _, entry := range entries {
		raw, err := json.Marshal(entry)
		if err != nil {
			continue
		}
		server, err := decodeMistralVibeServer(raw)
		if err != nil {
			continue
		}
		servers = append(servers, server)
	}
	return servers, nil
}

func decodeMistralVibeServer(raw json.RawMessage) (*Server, error) {
	var dto vibeServerDTO
	if err := json.Unmarshal(raw, &dto); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(dto.Name)
	if name == "" {
		return nil, fmt.Errorf("Mistral Vibe MCP server has no name")
	}
	server := &Server{
		Name:    name,
		Command: dto.Command,
		Args:    dto.Args,
		Env:     dto.Env,
		URL:     dto.URL,
		Headers: map[string]string{},
		Raw:     append(json.RawMessage(nil), raw...),
	}
	for key, value := range dto.Headers {
		server.Headers[key] = value
	}
	apiKeyEnv := dto.APIKeyEnv
	apiKeyHeader := dto.APIKeyHeader
	apiKeyFormat := dto.APIKeyFormat
	if dto.Auth != nil {
		for key, value := range dto.Auth.Headers {
			server.Headers[key] = value
		}
		if apiKeyEnv == "" {
			apiKeyEnv = dto.Auth.APIKeyEnv
		}
		if apiKeyHeader == "" {
			apiKeyHeader = dto.Auth.APIKeyHeader
		}
		if apiKeyFormat == "" {
			apiKeyFormat = dto.Auth.APIKeyFormat
		}
	}
	if apiKeyEnv != "" {
		if apiKeyHeader == "" {
			apiKeyHeader = "Authorization"
		}
		if apiKeyFormat == "" {
			apiKeyFormat = "Bearer {token}"
		}
		server.Headers[apiKeyHeader] = strings.ReplaceAll(apiKeyFormat, "{token}", "${"+apiKeyEnv+"}")
	}
	if len(server.Headers) == 0 {
		server.Headers = nil
	}

	switch strings.ToLower(strings.TrimSpace(dto.Transport)) {
	case "stdio":
		if server.Command == "" {
			return nil, fmt.Errorf("stdio MCP server %q has no command", name)
		}
		server.Transport = TransportStdio
	case "http", "streamable-http":
		if server.URL == "" {
			return nil, fmt.Errorf("HTTP MCP server %q has no URL", name)
		}
		server.Transport = TransportHTTP
	default:
		switch {
		case server.Command != "":
			server.Transport = TransportStdio
		case server.URL != "":
			server.Transport = TransportHTTP
		default:
			return nil, fmt.Errorf("MCP server %q has neither command nor URL", name)
		}
	}
	return server, nil
}
