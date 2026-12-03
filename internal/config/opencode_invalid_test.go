package config

import (
	"strings"
	"testing"
)

func TestOpenCodeInvalidEntriesAreReported(t *testing.T) {
	data := []byte(`{"mcp":{"servers":{"good":{"type":"local","command":["node","server.js"]},"bad":{"type":"remote"}}}}`)
	if _, err := ParseOpenCodeBytes(data); err == nil || !strings.Contains(err.Error(), "bad") {
		t.Fatalf("expected error identifying bad server, got %v", err)
	}
	if _, err := ParseOpenCodeBytes([]byte(`{"mcp":{"servers":[]}}`)); err == nil {
		t.Fatal("expected invalid servers container error")
	}
	if _, err := ParseOpenCodeBytes([]byte(`{"mcp":{"servers":{"bad":{"type":"local","command":[" "]}}}}`)); err == nil {
		t.Fatal("expected empty executable error")
	}
	if _, err := ParseOpenCodeBytes([]byte(`{"mcp":{"servers":{"bad":{"type":"remote","url":" "}}}}`)); err == nil {
		t.Fatal("expected empty URL error")
	}
	if servers, err := ParseOpenCodeBytes([]byte(`{"theme":"dark"}`)); err != nil || len(servers) != 0 {
		t.Fatalf("unrelated settings: %v, %v", servers, err)
	}
}
