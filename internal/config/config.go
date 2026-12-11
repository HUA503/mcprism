// Package config 定义 MCP server 配置模型，并负责解析各类 MCP 客户端配置文件。
//
// mcprism 同时理解多种主流 MCP 客户端的配置格式（LibreChat、Amp、Kilo Code、Claude Desktop、Claude Code、Pi、
// Mistral Vibe、Codex、Gemini CLI、OpenClaw、Hermes Agent、OpenCode、LM Studio、AnythingLLM、Cursor、VS Code/Copilot、Windsurf、Cline 等），包括 JSON、TOML 和 YAML。
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Transport 是 MCP server 的传输方式。
type Transport string

const (
	// TransportStdio 表示通过子进程标准输入输出通信（newline-delimited JSON-RPC）。
	TransportStdio Transport = "stdio"
	// TransportHTTP 表示 Streamable HTTP（单端点 POST，可返回 SSE 流）。
	TransportHTTP Transport = "http"
	// TransportSSE 表示旧版 HTTP+SSE 传输（GET /sse 建立事件流 + POST 发消息）。
	TransportSSE Transport = "sse"
)

// Server 描述一个被配置的 MCP server。
type Server struct {
	Name      string            `json:"name"`
	Transport Transport         `json:"transport"`
	Command   string            `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
	URL       string            `json:"url,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Cwd       string            `json:"cwd,omitempty"`

	// ProjectDir is the root of a server implementation checked out on disk.
	// When set, mcprism runs source-code review over it in addition to the
	// configuration checks.
	ProjectDir string `json:"projectDir,omitempty"`
	// ProjectURL identifies a remote source repository scanned into ProjectDir.
	// It is internal provenance and must not be serialized as MCP configuration.
	ProjectURL string `json:"-"`
	// ProjectFiles limits source review to specific files. When empty, the
	// whole ProjectDir is reviewed.
	ProjectFiles []string `json:"projectFiles,omitempty"`

	// Source 是该定义所在配置文件的绝对路径。
	Source string `json:"source,omitempty"`
	// Client 是客户端标识（如 claude-desktop、cursor）。
	Client string `json:"client,omitempty"`
	// Scope 是 global 或 project。
	Scope string `json:"scope,omitempty"`

	// Raw 保存原始 JSON 定义，供供应链规则做深入分析。
	Raw json.RawMessage `json:"-"`
}

// Target 返回该 server 的人类可读目标描述。
func (s *Server) Target() string {
	switch {
	case s.ProjectURL != "":
		return "source repository: " + s.ProjectURL
	case s.Transport == TransportStdio && s.Command != "":
		return strings.TrimSpace(s.Command + " " + strings.Join(s.Args, " "))
	case s.URL != "":
		return s.URL
	case s.ProjectDir != "":
		if len(s.ProjectFiles) == 1 {
			return "source file: " + s.ProjectFiles[0]
		}
		return "source tree: " + s.ProjectDir
	}
	return ""
}

// ClientFile 表示一个已发现的 MCP 客户端配置文件。
type ClientFile struct {
	Path    string    `json:"path"`
	Client  string    `json:"client"`
	Scope   string    `json:"scope"`
	Servers []*Server `json:"servers"`
}

// ParseFile 解析单个配置文件。
func ParseFile(path, client, scope string) (*ClientFile, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var servers []*Server
	if client == "librechat" || strings.EqualFold(filepath.Base(path), "librechat.yaml") {
		servers, err = ParseLibreChatYAML(data)
	} else if client == "goose" {
		servers, err = ParseGooseYAML(data)
	} else if client == "hermes-agent" {
		servers, err = ParseHermesYAML(data)
	} else if client == "kimi-code-plugin" {
		servers, err = ParseKimiPluginBytes(data, "")
	} else if client == "kimi-code" && scope == "project" {
		servers, err = ParseKimiCodeBytes(data)
	} else if client == "amp" {
		if strings.EqualFold(filepath.Base(path), "SKILL.md") {
			servers, err = ParseAmpSkillMarkdown(data)
		} else if strings.EqualFold(filepath.Base(path), "mcp.json") {
			servers, err = ParseAmpSkillBytes(data)
		} else {
			servers, err = ParseAmpBytes(data)
		}
	} else if client == "kilo-code" || strings.EqualFold(filepath.Base(path), "kilo.json") || strings.EqualFold(filepath.Base(path), "kilo.jsonc") {
		servers, err = ParseKiloBytes(data)
	} else if client == "mistral-vibe" {
		if strings.EqualFold(filepath.Ext(path), ".toml") {
			servers, err = ParseMistralVibeTOML(data)
		} else {
			servers, err = ParseBytes(data)
		}
	} else if filepath.Base(path) == "config.toml" && filepath.Base(filepath.Dir(path)) == ".vibe" {
		servers, err = ParseMistralVibeTOML(data)
	} else if strings.EqualFold(filepath.Ext(path), ".toml") {
		servers, err = ParseCodexTOML(data)
	} else if strings.EqualFold(filepath.Ext(path), ".yaml") || strings.EqualFold(filepath.Ext(path), ".yml") {
		servers, err = ParseContinueYAML(data)
	} else if client == "zed" || (filepath.Base(path) == "settings.json" && filepath.Base(filepath.Dir(path)) == "zed") {
		servers, err = ParseZedBytes(data)
	} else if client == "antigravity" {
		servers, err = ParseAntigravityBytes(data)
	} else if client == "github-copilot-cli" || filepath.Base(path) == ".mcp.json" {
		servers, err = ParseCopilotBytes(data)
	} else if strings.EqualFold(filepath.Base(path), "opencode.json") || strings.EqualFold(filepath.Base(path), "opencode.jsonc") {
		servers, err = ParseOpenCodeBytes(data)
	} else if client == "zcode" {
		servers, err = ParseZCodeBytes(data)
	} else if strings.EqualFold(filepath.Base(path), "openclaw.json") {
		servers, err = ParseOpenClawBytes(data)
	} else {
		servers, err = ParseBytes(data)
		if err == nil && len(servers) == 0 && strings.EqualFold(filepath.Base(path), "mcp.json") {
			// Amp Skills store server definitions as a bare name-to-definition map.
			servers, err = ParseAmpSkillBytes(data)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	for _, s := range servers {
		s.Source = path
		s.Client = client
		s.Scope = scope
	}
	return &ClientFile{Path: path, Client: client, Scope: scope, Servers: servers}, nil
}

// ParseAntigravityBytes treats remote url aliases as Streamable HTTP, as
// Antigravity does not support the legacy HTTP+SSE transport.
func ParseAntigravityBytes(data []byte) ([]*Server, error) {
	servers, err := ParseBytes(data)
	if err != nil {
		return nil, err
	}
	for _, server := range servers {
		if server.Command == "" && server.URL != "" {
			server.Transport = TransportHTTP
		}
	}
	return servers, nil
}

// ParseZedBytes reads Zed's top-level context_servers and profile-specific
// context_servers maps from JSON/JSONC settings.
func ParseZedBytes(data []byte) ([]*Server, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cleaned := normalizeJSON5(data)
	servers, err := ParseBytes(cleaned)
	if err != nil {
		return nil, err
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return nil, err
	}
	var agent map[string]json.RawMessage
	if len(root["agent"]) == 0 || string(root["agent"]) == "null" {
		return servers, nil
	}
	if err := json.Unmarshal(root["agent"], &agent); err != nil {
		return nil, fmt.Errorf("invalid Zed agent settings: %w", err)
	}
	var profiles map[string]json.RawMessage
	if len(agent["profiles"]) == 0 || string(agent["profiles"]) == "null" {
		return servers, nil
	}
	if err := json.Unmarshal(agent["profiles"], &profiles); err != nil {
		return nil, fmt.Errorf("invalid Zed agent profiles: %w", err)
	}
	profileNames := make([]string, 0, len(profiles))
	for name := range profiles {
		profileNames = append(profileNames, name)
	}
	sort.Strings(profileNames)
	for _, name := range profileNames {
		var profile map[string]json.RawMessage
		if err := json.Unmarshal(profiles[name], &profile); err != nil {
			return nil, fmt.Errorf("invalid Zed agent profile %q: %w", name, err)
		}
		raw := profile["context_servers"]
		if len(raw) == 0 {
			continue
		}
		wrapped, err := json.Marshal(map[string]json.RawMessage{"mcpServers": raw})
		if err != nil {
			return nil, fmt.Errorf("invalid Zed agent profile %q: %w", name, err)
		}
		profileServers, err := ParseBytes(wrapped)
		if err != nil {
			return nil, fmt.Errorf("invalid Zed agent profile %q: %w", name, err)
		}
		for _, server := range profileServers {
			server.Name = name + "/" + server.Name
			servers = append(servers, server)
		}
	}
	return servers, nil
}

// normalizeJSON5 handles the JSON5 syntax commonly used by OpenClaw configs:
// comments, single-quoted strings, unquoted identifier keys, and trailing
// commas. It leaves ordinary JSON strings and values unchanged.
func normalizeJSON5(data []byte) []byte {
	var clean bytes.Buffer
	for i := 0; i < len(data); {
		c := data[i]
		if c == '"' || c == '\'' {
			quote := c
			i++
			clean.WriteByte('"')
			for i < len(data) {
				c = data[i]
				if c == '\\' && i+1 < len(data) {
					next := data[i+1]
					if quote == '\'' && next == '\'' {
						clean.WriteByte('\'')
					} else if quote == '\'' && next == '"' {
						clean.WriteString(`\"`)
					} else {
						clean.WriteByte(c)
						clean.WriteByte(next)
					}
					i += 2
					continue
				}
				if c == quote {
					clean.WriteByte('"')
					i++
					break
				}
				if quote == '\'' && c == '"' {
					clean.WriteString(`\"`)
				} else {
					clean.WriteByte(c)
				}
				i++
			}
			continue
		}
		if c == '/' && i+1 < len(data) && data[i+1] == '/' {
			i += 2
			for i < len(data) && data[i] != '\n' {
				i++
			}
			clean.WriteByte('\n')
			continue
		}
		if c == '/' && i+1 < len(data) && data[i+1] == '*' {
			i += 2
			clean.WriteByte(' ')
			for i+1 < len(data) && !(data[i] == '*' && data[i+1] == '/') {
				if data[i] == '\n' {
					clean.WriteByte('\n')
				}
				i++
			}
			if i+1 < len(data) {
				i += 2
			} else {
				clean.WriteByte('/') // Preserve a syntax error for an unterminated comment.
			}
			continue
		}
		clean.WriteByte(c)
		i++
	}

	input := clean.Bytes()
	var quoted bytes.Buffer
	for i := 0; i < len(input); {
		if input[i] == '"' {
			quoted.WriteByte(input[i])
			i++
			for i < len(input) {
				c := input[i]
				quoted.WriteByte(c)
				i++
				if c == '\\' && i < len(input) {
					quoted.WriteByte(input[i])
					i++
				} else if c == '"' {
					break
				}
			}
			continue
		}
		if isJSON5IdentifierStart(input[i]) {
			start := i
			i++
			for i < len(input) && isJSON5IdentifierPart(input[i]) {
				i++
			}
			end := i
			for i < len(input) && (input[i] == ' ' || input[i] == '\t' || input[i] == '\r' || input[i] == '\n') {
				i++
			}
			if i < len(input) && input[i] == ':' {
				quoted.WriteString(strconv.Quote(string(input[start:end])))
			} else {
				quoted.Write(input[start:end])
				quoted.Write(input[end:i])
			}
			continue
		}
		quoted.WriteByte(input[i])
		i++
	}
	return stripTrailingCommas(quoted.Bytes())
}

func isJSON5IdentifierStart(c byte) bool {
	return c == '_' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isJSON5IdentifierPart(c byte) bool {
	return isJSON5IdentifierStart(c) || (c >= '0' && c <= '9')
}

// ParseCopilotBytes supports GitHub Copilot CLI's mcpServers object and its
// project-level bare server map. A bare map is only considered when no known
// MCP wrapper key is present, so unrelated config keys are not treated as
// servers.
func ParseCopilotBytes(data []byte) ([]*Server, error) {
	servers, err := ParseBytes(data)
	if err != nil || len(servers) > 0 {
		return servers, err
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cleaned := stripTrailingCommas(stripJSONC(data))
	var root map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return nil, err
	}
	for _, key := range []string{"mcpServers", "servers", "projects"} {
		if _, ok := root[key]; ok {
			return nil, nil
		}
	}
	names := make([]string, 0, len(root))
	for name := range root {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		server, err := decodeServer(name, root[name])
		if err == nil && server != nil && (server.Command != "" || server.URL != "") {
			servers = append(servers, server)
		}
	}
	return servers, nil
}

// ParseOpenCodeBytes extracts OpenCode's mcp.servers definitions from JSON/JSONC.
func ParseOpenCodeBytes(data []byte) ([]*Server, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cleaned := stripTrailingCommas(stripJSONC(data))
	var root map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return nil, err
	}
	var mcp map[string]json.RawMessage
	if len(root["mcp"]) == 0 || string(root["mcp"]) == "null" {
		return nil, nil
	}
	if err := json.Unmarshal(root["mcp"], &mcp); err != nil {
		return nil, fmt.Errorf("invalid OpenCode mcp configuration: %w", err)
	}
	var entries map[string]json.RawMessage
	if len(mcp["servers"]) == 0 || string(mcp["servers"]) == "null" {
		return nil, nil
	}
	if err := json.Unmarshal(mcp["servers"], &entries); err != nil {
		return nil, fmt.Errorf("invalid OpenCode mcp.servers: %w", err)
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	servers := make([]*Server, 0, len(names))
	for _, name := range names {
		server, err := decodeOpenCodeServer(name, entries[name])
		if err != nil {
			return nil, fmt.Errorf("invalid OpenCode MCP server %q: %w", name, err)
		}
		if server == nil {
			return nil, fmt.Errorf("invalid OpenCode MCP server %q: missing or unsupported type, command, or URL", name)
		}
		servers = append(servers, server)
	}
	return servers, nil
}

// ParseZCodeBytes extracts ZCode's mcp.servers map from JSON/JSONC.
// ZCode uses command + args + env for stdio servers, and url + headers for
// remote servers. Its remote transport defaults to Streamable HTTP.
func ParseZCodeBytes(data []byte) ([]*Server, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cleaned := stripTrailingCommas(stripJSONC(data))
	var root map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return nil, err
	}
	if len(root["mcp"]) == 0 || string(root["mcp"]) == "null" {
		return nil, nil
	}
	var mcp map[string]json.RawMessage
	if err := json.Unmarshal(root["mcp"], &mcp); err != nil {
		return nil, fmt.Errorf("invalid ZCode mcp configuration: %w", err)
	}
	if len(mcp["servers"]) == 0 || string(mcp["servers"]) == "null" {
		return nil, nil
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(mcp["servers"], &entries); err != nil {
		return nil, fmt.Errorf("invalid ZCode mcp.servers: %w", err)
	}
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	servers := make([]*Server, 0, len(names))
	for _, name := range names {
		var dto struct {
			Command   string            `json:"command"`
			Args      []string          `json:"args"`
			Env       map[string]string `json:"env"`
			URL       string            `json:"url"`
			Type      string            `json:"type"`
			Transport string            `json:"transport"`
			Headers   map[string]string `json:"headers"`
			Cwd       string            `json:"cwd"`
		}
		if err := json.Unmarshal(entries[name], &dto); err != nil {
			return nil, fmt.Errorf("invalid ZCode MCP server %q: %w", name, err)
		}
		server := &Server{Name: name, Command: dto.Command, Args: dto.Args, Env: dto.Env,
			URL: dto.URL, Headers: dto.Headers, Cwd: dto.Cwd,
			Raw: append(json.RawMessage(nil), entries[name]...)}
		if strings.TrimSpace(dto.Command) != "" {
			server.Transport = TransportStdio
			servers = append(servers, server)
			continue
		}
		if strings.TrimSpace(dto.URL) == "" {
			return nil, fmt.Errorf("invalid ZCode MCP server %q: missing command or URL", name)
		}
		transport := strings.ToLower(strings.TrimSpace(dto.Transport))
		if transport == "" {
			transport = strings.ToLower(strings.TrimSpace(dto.Type))
		}
		switch transport {
		case "sse", "http+sse":
			server.Transport = TransportSSE
		case "", "http", "streamable-http", "streamablehttp":
			server.Transport = TransportHTTP
		default:
			return nil, fmt.Errorf("invalid ZCode MCP server %q: unsupported transport %q", name, transport)
		}
		servers = append(servers, server)
	}
	return servers, nil
}

// ParseOpenClawBytes extracts OpenClaw-managed and node-hosted MCP servers
// from openclaw.json. OpenClaw uses JSON5, so comments and trailing commas are
// accepted just like the other JSONC-compatible config readers.
func ParseOpenClawBytes(data []byte) ([]*Server, error) {
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	cleaned := stripTrailingCommas(stripJSONC(data))
	var root map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return nil, err
	}
	var out []*Server
	for _, key := range []string{"mcp", "nodeHost"} {
		if len(root[key]) == 0 || string(root[key]) == "null" {
			continue
		}
		var section map[string]json.RawMessage
		if err := json.Unmarshal(root[key], &section); err != nil {
			return nil, fmt.Errorf("invalid OpenClaw %s configuration: %w", key, err)
		}
		if key == "nodeHost" {
			if len(section["mcp"]) == 0 || string(section["mcp"]) == "null" {
				continue
			}
			var nodeMCP map[string]json.RawMessage
			if err := json.Unmarshal(section["mcp"], &nodeMCP); err != nil {
				return nil, fmt.Errorf("invalid OpenClaw nodeHost.mcp: %w", err)
			}
			section = nodeMCP
		}
		if len(section["servers"]) == 0 || string(section["servers"]) == "null" {
			continue
		}
		var entries map[string]json.RawMessage
		if err := json.Unmarshal(section["servers"], &entries); err != nil {
			return nil, fmt.Errorf("invalid OpenClaw %s MCP servers: %w", key, err)
		}
		names := make([]string, 0, len(entries))
		for name := range entries {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			server, err := decodeOpenClawServer(name, entries[name])
			if err != nil {
				return nil, fmt.Errorf("invalid OpenClaw MCP server %q: %w", name, err)
			}
			if server == nil {
				return nil, fmt.Errorf("invalid OpenClaw MCP server %q: missing command or URL, or unsupported transport", name)
			}
			out = append(out, server)
		}
	}
	return out, nil
}

type openClawServerDTO struct {
	Command          string            `json:"command"`
	Args             []string          `json:"args"`
	Env              map[string]string `json:"env"`
	URL              string            `json:"url"`
	Transport        string            `json:"transport"`
	Headers          map[string]string `json:"headers"`
	Cwd              string            `json:"cwd"`
	WorkingDirectory string            `json:"workingDirectory"`
}

func decodeOpenClawServer(name string, raw json.RawMessage) (*Server, error) {
	var dto openClawServerDTO
	if err := json.Unmarshal(raw, &dto); err != nil {
		return nil, err
	}
	server := &Server{
		Name: name, Command: dto.Command, Args: dto.Args, Env: dto.Env,
		URL: dto.URL, Headers: dto.Headers,
		Cwd: dto.Cwd, Raw: append(json.RawMessage(nil), raw...),
	}
	if server.Cwd == "" {
		server.Cwd = dto.WorkingDirectory
	}
	if strings.TrimSpace(dto.Command) != "" {
		server.Transport = TransportStdio
		return server, nil
	}
	if strings.TrimSpace(dto.URL) == "" {
		return nil, nil
	}
	switch strings.ToLower(dto.Transport) {
	case "", "sse":
		server.Transport = TransportSSE
	case "http", "streamable-http", "streamablehttp":
		server.Transport = TransportHTTP
	default:
		return nil, nil
	}
	return server, nil
}

type openCodeServerDTO struct {
	Type        string            `json:"type"`
	Command     []string          `json:"command"`
	URL         string            `json:"url"`
	Headers     map[string]string `json:"headers"`
	Environment map[string]string `json:"environment"`
	Cwd         string            `json:"cwd"`
}

func decodeOpenCodeServer(name string, raw json.RawMessage) (*Server, error) {
	var dto openCodeServerDTO
	if err := json.Unmarshal(raw, &dto); err != nil {
		return nil, err
	}
	server := &Server{
		Name:    name,
		URL:     dto.URL,
		Headers: dto.Headers,
		Env:     dto.Environment,
		Cwd:     dto.Cwd,
		Raw:     append(json.RawMessage(nil), raw...),
	}
	switch strings.ToLower(dto.Type) {
	case "local":
		if len(dto.Command) == 0 || strings.TrimSpace(dto.Command[0]) == "" {
			return nil, nil
		}
		server.Transport = TransportStdio
		server.Command = dto.Command[0]
		server.Args = dto.Command[1:]
	case "remote":
		if strings.TrimSpace(dto.URL) == "" {
			return nil, nil
		}
		server.Transport = TransportHTTP
	default:
		return nil, nil
	}
	return server, nil
}

// ParseBytes 从 JSON/JSONC 字节中提取所有 server。
// 支持 mcpServers / servers 根键，以及 Claude Code 的 projects.<path>.mcpServers。
func ParseBytes(data []byte) ([]*Server, error) {
	// Editors on Windows (Notepad, PowerShell redirection) often save a UTF-8 BOM.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	// Remove comments first, then trailing commas (common in .vscode/mcp.json).
	cleaned := stripTrailingCommas(stripJSONC(data))
	var root map[string]json.RawMessage
	if err := json.Unmarshal(cleaned, &root); err != nil {
		return nil, err
	}

	var candidates []json.RawMessage
	for _, key := range []string{"mcpServers", "servers", "context_servers"} {
		if raw, ok := root[key]; ok {
			candidates = append(candidates, raw)
		}
	}
	// Claude Code：projects.<path>.mcpServers。每个项目用独立键，避免后一个
	// 项目覆盖前一个，否则前面的 server 会被静默丢弃。
	if projectsRaw, ok := root["projects"]; ok {
		var projects map[string]json.RawMessage
		if err := json.Unmarshal(projectsRaw, &projects); err == nil {
			paths := make([]string, 0, len(projects))
			for path := range projects {
				paths = append(paths, path)
			}
			sort.Strings(paths)
			for _, path := range paths {
				var pobj map[string]json.RawMessage
				if err := json.Unmarshal(projects[path], &pobj); err == nil {
					if mcp, ok := pobj["mcpServers"]; ok {
						candidates = append(candidates, mcp)
					}
				}
			}
		}
	}

	var out []*Server
	for _, raw := range candidates {
		// 标准形态：对象映射
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(raw, &obj); err == nil {
			names := make([]string, 0, len(obj))
			for n := range obj {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, name := range names {
				s, err := decodeServer(name, obj[name])
				if err != nil {
					return nil, fmt.Errorf("invalid MCP server %q: %w", name, err)
				}
				out = append(out, s)
			}
			continue
		}
		// 数组形态（部分客户端）
		var arr []json.RawMessage
		if err := json.Unmarshal(raw, &arr); err == nil {
			for i, item := range arr {
				name := fmt.Sprintf("server-%d", i+1)
				s, err := decodeServer(name, item)
				if err != nil {
					return nil, fmt.Errorf("invalid MCP server %q: %w", name, err)
				}
				out = append(out, s)
			}
			continue
		}
		return nil, fmt.Errorf("MCP server definitions must be an object or array")
	}
	// Preserve root and project order when multiple entries share a name.
	sort.SliceStable(out, func(a, b int) bool { return out[a].Name < out[b].Name })
	return out, nil
}

// ParseKimiCodeBytes ignores project-level partial overrides that only change
// enablement or tool filters. They inherit the connection from the user config
// and are not standalone servers to audit.
func ParseKimiCodeBytes(data []byte) ([]*Server, error) {
	servers, err := ParseBytes(data)
	if err != nil {
		return nil, err
	}
	out := servers[:0]
	for _, server := range servers {
		if strings.TrimSpace(server.Command) == "" && strings.TrimSpace(server.URL) == "" {
			continue
		}
		out = append(out, server)
	}
	return out, nil
}

// ParseKimiPluginBytes extracts MCP server declarations from a Kimi Code
// plugin manifest. Plugin-specific enablement is applied by discovery.
func ParseKimiPluginBytes(data []byte, pluginID string) ([]*Server, error) {
	var manifest struct {
		MCPServers map[string]json.RawMessage `json:"mcpServers"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	servers := make([]*Server, 0, len(manifest.MCPServers))
	names := make([]string, 0, len(manifest.MCPServers))
	for name := range manifest.MCPServers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		raw := manifest.MCPServers[name]
		var state struct {
			Enabled *bool `json:"enabled"`
		}
		if err := json.Unmarshal(raw, &state); err != nil {
			continue
		}
		if state.Enabled != nil && !*state.Enabled {
			continue
		}
		server, err := decodeServer(name, raw)
		if err != nil {
			continue
		}
		if pluginID != "" {
			server.Name = pluginID + "/" + name
		}
		servers = append(servers, server)
	}
	return servers, nil
}

// serverDTO 用于解码单个 server 定义。
type serverDTO struct {
	Command      string            `json:"command"`
	Args         []string          `json:"args"`
	Env          map[string]string `json:"env"`
	URL          string            `json:"url"`
	HTTPURL      string            `json:"httpUrl"`
	ServerURL    string            `json:"serverUrl"`
	Type         string            `json:"type"`
	Headers      map[string]string `json:"headers"`
	Cwd          string            `json:"cwd"`
	Name         string            `json:"name"`
	ProjectDir   string            `json:"projectDir"`
	ProjectFiles []string          `json:"projectFiles"`
}

func decodeServer(name string, raw json.RawMessage) (*Server, error) {
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, fmt.Errorf("server definition is null")
	}
	// 数组形态：["npx","-y","pkg"]
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		if len(arr) == 0 || strings.TrimSpace(arr[0]) == "" {
			return nil, fmt.Errorf("server command array is empty")
		}
		return &Server{
			Name:      name,
			Transport: TransportStdio,
			Command:   arr[0],
			Args:      arr[1:],
			Raw:       append(json.RawMessage(nil), raw...),
		}, nil
	}

	var dto serverDTO
	if err := json.Unmarshal(raw, &dto); err != nil {
		return nil, err
	}
	s := &Server{
		Name:         name,
		Args:         dto.Args,
		Env:          dto.Env,
		URL:          dto.URL,
		Headers:      dto.Headers,
		Cwd:          dto.Cwd,
		ProjectDir:   dto.ProjectDir,
		ProjectFiles: dto.ProjectFiles,
		Raw:          append(json.RawMessage(nil), raw...),
	}
	if dto.Name != "" {
		s.Name = dto.Name
	}
	if dto.ServerURL != "" {
		s.URL = dto.ServerURL
	} else if dto.HTTPURL != "" {
		s.URL = dto.HTTPURL
	}

	switch strings.ToLower(dto.Type) {
	case "sse":
		s.Transport = TransportSSE
	case "http", "streamable-http", "streamablehttp":
		s.Transport = TransportHTTP
	default:
		if dto.ServerURL != "" || dto.HTTPURL != "" {
			s.Transport = TransportHTTP
		} else if dto.URL != "" {
			if strings.Contains(dto.URL, "/sse") {
				s.Transport = TransportSSE
			} else {
				s.Transport = TransportHTTP
			}
		} else if dto.Command != "" {
			s.Transport = TransportStdio
			s.Command = dto.Command
		}
	}
	return s, nil
}

// stripJSONC 移除 JSONC 风格注释（// 行注释与 /* 块注释 */），保留字符串内容。
func stripJSONC(data []byte) []byte {
	var out bytes.Buffer
	i, n := 0, len(data)
	inString := false
	for i < n {
		c := data[i]
		if inString {
			out.WriteByte(c)
			if c == '\\' && i+1 < n {
				out.WriteByte(data[i+1])
				i += 2
				continue
			}
			if c == '"' {
				inString = false
			}
			i++
			continue
		}
		switch {
		case c == '"':
			inString = true
			out.WriteByte(c)
			i++
		case c == '/' && i+1 < n && data[i+1] == '/':
			i += 2
			for i < n && data[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < n && data[i+1] == '*':
			i += 2
			out.WriteByte(' ')
			for i+1 < n && !(data[i] == '*' && data[i+1] == '/') {
				i++
			}
			if i+1 < n {
				i += 2
			} else {
				out.WriteByte('/') // Preserve a syntax error for an unterminated comment.
				i = n
			}
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.Bytes()
}

// stripTrailingCommas removes a comma that directly precedes a closing brace or
// bracket (ignoring whitespace), so VS Code-style JSONC with trailing commas
// parses. Commas inside strings are left untouched.
func stripTrailingCommas(data []byte) []byte {
	var out bytes.Buffer
	i, n := 0, len(data)
	inString := false
	for i < n {
		c := data[i]
		if inString {
			out.WriteByte(c)
			if c == '\\' && i+1 < n {
				out.WriteByte(data[i+1])
				i += 2
				continue
			}
			if c == '"' {
				inString = false
			}
			i++
			continue
		}
		switch {
		case c == '"':
			inString = true
			out.WriteByte(c)
			i++
		case c == ',':
			j := i + 1
			for j < n && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r') {
				j++
			}
			if j < n && (data[j] == '}' || data[j] == ']') {
				i++ // trailing comma: drop it
				continue
			}
			out.WriteByte(c)
			i++
		default:
			out.WriteByte(c)
			i++
		}
	}
	return out.Bytes()
}
