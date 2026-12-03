package config

import (
	"strings"
	"testing"
)

func TestParseReportsInvalidServerAlongsideValidServer(t *testing.T) {
	for _, input := range []string{
		`{"mcpServers":{"good":{"command":"node"},"bad":{"command":42}}}`,
		`{"mcpServers":[{"command":"node"},{"command":42}]}`,
		`{"mcpServers":"invalid"}`,
		`{"mcpServers":{"bad":null}}`,
		`{"mcpServers":{"bad":[]}}`,
		`{"mcpServers":{"bad":[""]}}`,
	} {
		if _, err := ParseBytes([]byte(input)); err == nil || !strings.Contains(err.Error(), "MCP server") {
			t.Fatalf("expected a descriptive error for %s, got %v", input, err)
		}
	}
}
