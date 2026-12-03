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

func TestZedReportsInvalidProfileContainers(t *testing.T) {
	for _, input := range []string{`{"agent":[]}`, `{"agent":{"profiles":[]}}`} {
		if _, err := ParseZedBytes([]byte(input)); err == nil {
			t.Fatalf("expected invalid agent configuration error: %s", input)
		}
	}
	if servers, err := ParseZedBytes([]byte(`{"agent":{"profiles":{}}}`)); err != nil || len(servers) != 0 {
		t.Fatalf("empty profiles should be valid: %v, %v", servers, err)
	}
}

func TestZedParsesJSON5ProfileAndTopLevel(t *testing.T) {
	input := `{context_servers: {top: {command: 'node'}}, agent: {profiles: {work: {context_servers: {nested: {command: 'python'}}}}}}`
	servers, err := ParseZedBytes([]byte(input))
	if err != nil || len(servers) != 2 {
		t.Fatalf("expected two Zed servers, got %v, %v", servers, err)
	}
}
