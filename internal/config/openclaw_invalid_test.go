package config

import (
	"strings"
	"testing"
)

func TestOpenClawInvalidEntriesAreReported(t *testing.T) {
	input := `{"mcp":{"servers":{"good":{"command":"node"},"bad":{"url":"https://example.com","transport":"unknown"}}}}`
	if _, err := ParseOpenClawBytes([]byte(input)); err == nil || !strings.Contains(err.Error(), "bad") {
		t.Fatalf("expected error identifying bad server, got %v", err)
	}
	if _, err := ParseOpenClawBytes([]byte(`{"nodeHost":{"mcp":{"servers":[]}}}`)); err == nil {
		t.Fatal("expected invalid server container error")
	}
	if _, err := ParseOpenClawBytes([]byte(`{"mcp":{"servers":{"bad":{"command":" ","url":" "}}}}`)); err == nil {
		t.Fatal("expected blank target error")
	}
	if servers, err := ParseOpenClawBytes([]byte(`{"nodeHost":{"enabled":true}}`)); err != nil || len(servers) != 0 {
		t.Fatalf("unrelated node settings: %v, %v", servers, err)
	}
}
