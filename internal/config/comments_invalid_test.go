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

func TestValidCommentsAndCommentMarkersInStrings(t *testing.T) {
	input := `{"mcpServers": {"example": {"command": "node", /* comment */ "args": ["https://example.com/a/*literal*/", "//literal"]}}}`
	for _, parse := range []struct {
		name string
		fn   func([]byte) ([]*Server, error)
	}{{"jsonc", ParseBytes}, {"zed", ParseZedBytes}} {
		t.Run(parse.name, func(t *testing.T) {
			servers, err := parse.fn([]byte(input))
			if err != nil || len(servers) != 1 {
				t.Fatalf("expected one server, got %v, %v", servers, err)
			}
			if len(servers[0].Args) != 2 || servers[0].Args[0] != "https://example.com/a/*literal*/" || servers[0].Args[1] != "//literal" {
				t.Fatalf("comment markers changed: %v", servers[0].Args)
			}
		})
	}
}
