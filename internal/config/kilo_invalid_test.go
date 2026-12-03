package config

import (
	"strings"
	"testing"
)

func TestKiloInvalidEntriesAreReported(t *testing.T) {
	data := []byte(`{"mcp":{"good":{"type":"local","command":["node","server.js"]},"bad":{"type":"local","command":[]}}}`)
	if _, err := ParseKiloBytes(data); err == nil || !strings.Contains(err.Error(), "bad") {
		t.Fatalf("expected error identifying bad server, got %v", err)
	}
	if _, err := ParseKiloBytes([]byte(`{"mcp":[]}`)); err == nil {
		t.Fatal("expected invalid mcp container error")
	}
	if servers, err := ParseKiloBytes([]byte(`{"theme":"dark"}`)); err != nil || len(servers) != 0 {
		t.Fatalf("unrelated settings: %v, %v", servers, err)
	}
}
