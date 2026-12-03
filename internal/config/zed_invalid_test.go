package config

import (
	"strings"
	"testing"
)

func TestZedReportsInvalidProfileServers(t *testing.T) {
	input := `{"agent":{"profiles":{"good":{"context_servers":{"safe":{"command":"node"}}},"broken":{"context_servers":{"bad":{"command":42}}}}}}`
	if _, err := ParseZedBytes([]byte(input)); err == nil || !strings.Contains(err.Error(), "broken") {
		t.Fatalf("expected error identifying profile, got %v", err)
	}
}
