package config

import "testing"

func TestRejectInvalidBlockComments(t *testing.T) {
	for _, parse := range []struct {
		name string
		fn   func([]byte) ([]*Server, error)
	}{{"jsonc", ParseBytes}, {"zed", ParseZedBytes}} {
		for _, input := range []string{`{"mcpServers":{}} /* unfinished`, `{"mcpServers":{}, "value": tr/*x*/ue}`} {
			t.Run(parse.name+input, func(t *testing.T) {
				if _, err := parse.fn([]byte(input)); err == nil {
					t.Fatalf("expected invalid comment to fail: %s", input)
				}
			})
		}
	}
}
