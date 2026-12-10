package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/HUA503/mcprism/internal/config"
	"github.com/HUA503/mcprism/internal/protocol"
	"github.com/HUA503/mcprism/internal/rules"
	"github.com/HUA503/mcprism/internal/sast"
)

const (
	maxMCPBArchiveBytes  = 100 << 20
	maxMCPBExpandedBytes = 128 << 20
	maxMCPBEntries       = 20000
	maxMCPBManifestBytes = 1 << 20
)

// loadMCPBBundle extracts a bounded MCPB archive without following links or
// executing its contents. The caller owns the returned directory and must
// remove it after the static audit.
func loadMCPBBundle(filename string) ([]*config.Server, staticCapabilities, string, error) {
	info, err := os.Stat(filename)
	if err != nil {
		return nil, staticCapabilities{}, "", fmt.Errorf("read MCPB bundle: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, staticCapabilities{}, "", fmt.Errorf("MCPB bundle must be a regular file")
	}
	if info.Size() > maxMCPBArchiveBytes {
		return nil, staticCapabilities{}, "", fmt.Errorf("MCPB bundle exceeds the %d MiB compressed size limit", maxMCPBArchiveBytes>>20)
	}
	archive, err := os.ReadFile(filename)
	if err != nil {
		return nil, staticCapabilities{}, "", fmt.Errorf("read MCPB bundle: %w", err)
	}
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return nil, staticCapabilities{}, "", fmt.Errorf("invalid MCPB ZIP archive: %w", err)
	}
	if len(reader.File) > maxMCPBEntries {
		return nil, staticCapabilities{}, "", fmt.Errorf("MCPB bundle exceeds the %d-entry limit", maxMCPBEntries)
	}

	tmp, err := os.MkdirTemp("", "mcprism-mcpb-*")
	if err != nil {
		return nil, staticCapabilities{}, "", fmt.Errorf("create temporary MCPB scan directory: %w", err)
	}
	cleanup := func(err error) ([]*config.Server, staticCapabilities, string, error) {
		_ = os.RemoveAll(tmp)
		return nil, staticCapabilities{}, "", err
	}
	seen := make(map[string]bool, len(reader.File))
	var expanded int64
	for _, entry := range reader.File {
		name := strings.TrimSuffix(entry.Name, "/")
		if name == "" || strings.Contains(name, "\\") || !filepath.IsLocal(filepath.FromSlash(name)) {
			return cleanup(fmt.Errorf("MCPB bundle contains an unsafe path"))
		}
		clean := path.Clean(name)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
			return cleanup(fmt.Errorf("MCPB bundle contains an unsafe path"))
		}
		rel := filepath.FromSlash(clean)
		if seen[rel] {
			return cleanup(fmt.Errorf("MCPB bundle contains duplicate paths"))
		}
		seen[rel] = true
		if entry.UncompressedSize64 > maxMCPBExpandedBytes || expanded+int64(entry.UncompressedSize64) > maxMCPBExpandedBytes {
			return cleanup(fmt.Errorf("expanded MCPB bundle exceeds the %d MiB limit", maxMCPBExpandedBytes>>20))
		}
		target := filepath.Join(tmp, rel)
		if entry.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return cleanup(fmt.Errorf("extract MCPB directory: %w", err))
			}
			continue
		}
		if !entry.Mode().IsRegular() {
			return cleanup(fmt.Errorf("MCPB bundle contains a non-regular file"))
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return cleanup(fmt.Errorf("extract MCPB directory: %w", err))
		}
		source, err := entry.Open()
		if err != nil {
			return cleanup(fmt.Errorf("read MCPB entry: %w", err))
		}
		file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if err != nil {
			_ = source.Close()
			return cleanup(fmt.Errorf("extract MCPB file: %w", err))
		}
		written, copyErr := io.CopyN(file, source, int64(entry.UncompressedSize64))
		var extra [1]byte
		var extraN int
		var extraErr error
		if copyErr == nil && written == int64(entry.UncompressedSize64) {
			extraN, extraErr = source.Read(extra[:])
		}
		closeSourceErr := source.Close()
		closeFileErr := file.Close()
		if copyErr != nil || extraN != 0 || extraErr != io.EOF || closeSourceErr != nil || closeFileErr != nil || written != int64(entry.UncompressedSize64) {
			return cleanup(fmt.Errorf("extract MCPB file: archive entry size does not match its contents"))
		}
		expanded += written
	}

	manifestPath := filepath.Join(tmp, "manifest.json")
	manifestData, err := os.ReadFile(manifestPath)
	if err != nil {
		return cleanup(fmt.Errorf("MCPB bundle must contain a root manifest.json: %w", err))
	}
	if len(manifestData) > maxMCPBManifestBytes {
		return cleanup(fmt.Errorf("MCPB manifest exceeds the %d MiB limit", maxMCPBManifestBytes>>20))
	}
	var manifest struct {
		Name    string          `json:"name"`
		Tools   []protocol.Tool `json:"tools"`
		Prompts []struct {
			Name        string   `json:"name"`
			Description string   `json:"description,omitempty"`
			Arguments   []string `json:"arguments,omitempty"`
			Text        string   `json:"text"`
		} `json:"prompts"`
		UserConfig map[string]struct {
			Default json.RawMessage `json:"default"`
		} `json:"user_config"`
		Server struct {
			MCPConfig json.RawMessage `json:"mcp_config"`
		} `json:"server"`
	}
	if err := json.Unmarshal(manifestData, &manifest); err != nil {
		return cleanup(fmt.Errorf("parse MCPB manifest: %w", err))
	}
	if len(manifest.Server.MCPConfig) == 0 || string(manifest.Server.MCPConfig) == "null" {
		return cleanup(fmt.Errorf("MCPB manifest does not define server.mcp_config"))
	}
	name := strings.TrimSpace(manifest.Name)
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(filename), filepath.Ext(filename))
	}
	var mcpConfig map[string]json.RawMessage
	if err := json.Unmarshal(manifest.Server.MCPConfig, &mcpConfig); err != nil || mcpConfig == nil {
		if err == nil {
			err = fmt.Errorf("server.mcp_config must be an object")
		}
		return cleanup(fmt.Errorf("parse MCPB server configuration: %w", err))
	}
	platformOverridesRaw := mcpConfig["platform_overrides"]
	delete(mcpConfig, "platform_overrides")
	baseServer, err := parseMCPBServerConfig(name, mcpConfig, tmp, "vet (MCPB bundle: "+filepath.Base(filename)+")")
	if err != nil {
		return cleanup(fmt.Errorf("parse MCPB server configuration: %w", err))
	}
	caps := staticCapabilities{
		Tools: manifest.Tools,
	}
	paths := make([]string, 0, len(reader.File))
	for _, entry := range reader.File {
		paths = append(paths, entry.Name)
	}
	if count, directories := sast.SkippedSourceInventory(paths); count > 0 {
		caps.CoverageWarnings = append(caps.CoverageWarnings, fmt.Sprintf(
			"SAST skipped %d supported source file(s) inside excluded dependency/build directories (%s); these files were not analyzed.",
			count, strings.Join(directories, ", "),
		))
	}
	binaryCount := 0
	for _, entry := range reader.File {
		if entry.FileInfo().IsDir() {
			continue
		}
		if sast.IsSupportedSourceFile(entry.Name) {
			continue
		}
		ext := strings.ToLower(filepath.Ext(entry.Name))
		if entry.Mode()&0111 != 0 || ext == ".exe" || ext == ".dll" || ext == ".so" || ext == ".dylib" || ext == ".bin" || ext == ".wasm" {
			binaryCount++
		}
	}
	if binaryCount > 0 {
		caps.CoverageWarnings = append(caps.CoverageWarnings, fmt.Sprintf(
			"MCPB bundle contains %d executable or compiled file(s) outside supported source analysis.",
			binaryCount,
		))
	}
	configKeys := make([]string, 0, len(manifest.UserConfig))
	for key := range manifest.UserConfig {
		configKeys = append(configKeys, key)
	}
	sort.Strings(configKeys)
	for _, key := range configKeys {
		rawDefault := manifest.UserConfig[key].Default
		if len(rawDefault) == 0 {
			continue
		}
		var value string
		if err := json.Unmarshal(rawDefault, &value); err != nil || value == "" {
			continue
		}
		caps.ConfigValues = append(caps.ConfigValues, rules.StaticConfigValue{
			Location: "user_config." + key + ".default",
			Key:      key,
			Value:    value,
			Channel:  "MCPB user configuration default",
		})
	}
	for _, prompt := range manifest.Prompts {
		arguments := make([]protocol.PromptArgument, 0, len(prompt.Arguments))
		for _, name := range prompt.Arguments {
			arguments = append(arguments, protocol.PromptArgument{Name: name})
		}
		caps.Prompts = append(caps.Prompts, protocol.Prompt{
			Name:        prompt.Name,
			Description: prompt.Description,
			Arguments:   arguments,
		})
		if prompt.Text != "" {
			caps.ContentText = append(caps.ContentText, rules.ContentText{
				Kind: "prompt",
				Name: prompt.Name,
				Text: prompt.Text,
			})
		}
	}
	servers := []*config.Server{baseServer}
	if len(platformOverridesRaw) > 0 && string(platformOverridesRaw) != "null" {
		var overrides map[string]json.RawMessage
		if err := json.Unmarshal(platformOverridesRaw, &overrides); err != nil || overrides == nil {
			if err == nil {
				err = fmt.Errorf("platform_overrides must be an object")
			}
			return cleanup(fmt.Errorf("parse MCPB platform overrides: %w", err))
		}
		platforms := make([]string, 0, len(overrides))
		for platform := range overrides {
			platforms = append(platforms, platform)
		}
		sort.Strings(platforms)
		for _, platform := range platforms {
			var override map[string]json.RawMessage
			if err := json.Unmarshal(overrides[platform], &override); err != nil || override == nil {
				if err == nil {
					err = fmt.Errorf("override must be an object")
				}
				return cleanup(fmt.Errorf("parse MCPB %s platform override: %w", platform, err))
			}
			merged := make(map[string]json.RawMessage, len(mcpConfig)+len(override))
			for key, value := range mcpConfig {
				merged[key] = value
			}
			for key, value := range override {
				if key == "env" {
					baseEnv := map[string]json.RawMessage{}
					if raw := merged[key]; len(raw) > 0 && string(raw) != "null" {
						if err := json.Unmarshal(raw, &baseEnv); err != nil {
							return cleanup(fmt.Errorf("parse MCPB base environment: %w", err))
						}
					}
					var overrideEnv map[string]json.RawMessage
					if err := json.Unmarshal(value, &overrideEnv); err != nil || overrideEnv == nil {
						if err == nil {
							err = fmt.Errorf("override environment must be an object")
						}
						return cleanup(fmt.Errorf("parse MCPB %s platform environment: %w", platform, err))
					}
					for envKey, envValue := range overrideEnv {
						baseEnv[envKey] = envValue
					}
					value, err = json.Marshal(baseEnv)
					if err != nil {
						return cleanup(fmt.Errorf("prepare MCPB %s platform environment: %w", platform, err))
					}
				}
				merged[key] = value
			}
			variant, err := parseMCPBServerConfig(name+" ["+platform+"]", merged, "", "vet (MCPB bundle: "+filepath.Base(filename)+"; platform: "+platform+")")
			if err != nil {
				return cleanup(fmt.Errorf("parse MCPB %s platform configuration: %w", platform, err))
			}
			servers = append(servers, variant)
		}
	}
	return servers, caps, tmp, nil
}

func parseMCPBServerConfig(name string, mcpConfig map[string]json.RawMessage, projectDir, source string) (*config.Server, error) {
	wrapped, err := json.Marshal(map[string]any{"mcpServers": map[string]any{name: mcpConfig}})
	if err != nil {
		return nil, fmt.Errorf("prepare server configuration: %w", err)
	}
	servers, err := config.ParseBytes(wrapped)
	if err != nil {
		return nil, err
	}
	if len(servers) != 1 {
		return nil, fmt.Errorf("manifest did not produce exactly one MCP server")
	}
	server := servers[0]
	server.ProjectDir = projectDir
	server.Source = source
	return server, nil
}
