package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

type kiloServerDTO struct {
	Type        string            `json:"type"`
	Command     json.RawMessage   `json:"command"`
	Environment map[string]string `json:"environment"`
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
}

// ParseKiloBytes reads Kilo Code's mcp map, whose local command is an argv
// array and whose environment variables use the `environment` field.
func ParseKiloBytes(data []byte) ([]*Server, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cleaned := stripTrailingCommas(stripJSONC(data))
	var root map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return nil, err
	}
	var entries map[string]json.RawMessage
	raw, present := root["mcp"]
	if !present || string(raw) == "null" {
		return nil, nil
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("invalid Kilo mcp configuration: %w", err)
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	var servers []*Server
	for _, name := range names {
		server, err := decodeKiloServer(name, entries[name])
		if err != nil {
			return nil, fmt.Errorf("invalid Kilo MCP server %q: %w", name, err)
		}
		servers = append(servers, server)
	}
	return servers, nil
}

func decodeKiloServer(name string, raw json.RawMessage) (*Server, error) {
	var dto kiloServerDTO
	if err := json.Unmarshal(raw, &dto); err != nil {
		return nil, err
	}
	s := &Server{
		Name:    name,
		Env:     dto.Environment,
		URL:     dto.URL,
		Headers: dto.Headers,
		Raw:     append(json.RawMessage(nil), raw...),
	}

	var command []string
	if len(dto.Command) > 0 {
		if err := json.Unmarshal(dto.Command, &command); err != nil {
			var single string
			if stringErr := json.Unmarshal(dto.Command, &single); stringErr != nil {
				return nil, err
			}
			command = []string{single}
		}
	}

	switch strings.ToLower(strings.TrimSpace(dto.Type)) {
	case "local", "stdio":
		if len(command) == 0 || strings.TrimSpace(command[0]) == "" {
			return nil, fmt.Errorf("local Kilo MCP server %q has no command", name)
		}
		s.Transport = TransportStdio
		s.Command = command[0]
		s.Args = command[1:]
	case "remote", "http", "sse":
		if strings.TrimSpace(dto.URL) == "" {
			return nil, fmt.Errorf("remote Kilo MCP server %q has no URL", name)
		}
		s.Transport = TransportHTTP
		if strings.EqualFold(strings.TrimSpace(dto.Type), "sse") || strings.Contains(strings.ToLower(dto.URL), "/sse") {
			s.Transport = TransportSSE
		}
	default:
		switch {
		case len(command) > 0 && strings.TrimSpace(command[0]) != "":
			s.Transport = TransportStdio
			s.Command = command[0]
			s.Args = command[1:]
		case strings.TrimSpace(dto.URL) != "":
			s.Transport = TransportHTTP
			if strings.Contains(strings.ToLower(dto.URL), "/sse") {
				s.Transport = TransportSSE
			}
		default:
			return nil, fmt.Errorf("Kilo MCP server %q has neither command nor URL", name)
		}
	}
	return s, nil
}
