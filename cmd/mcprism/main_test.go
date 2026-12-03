package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/HUA503/mcprism/internal/report"
	"github.com/HUA503/mcprism/internal/rules"
)

func TestAuditGate(t *testing.T) {
	result := &rules.Result{Findings: []rules.Finding{{Severity: rules.SeverityHigh}}}
	rep := report.Build([]*rules.Result{result}, nil, "test", "")
	rep.Compliance = &rules.Compliance{Pass: true}
	if err := auditGate(rep, severityRank(rules.SeverityHigh), false); !errors.Is(err, errAuditFailed) {
		t.Fatalf("high finding gate: %v", err)
	}
	if err := auditGate(rep, severityRank(rules.SeverityCritical), false); err != nil {
		t.Fatalf("below threshold: %v", err)
	}
	rep.Compliance.Pass = false
	if err := auditGate(rep, 0, false); !errors.Is(err, errAuditFailed) {
		t.Fatalf("policy gate: %v", err)
	}
	rep.Compliance.Pass = true
	rep.Summary.CoverageWarnings = 1
	if err := auditGate(rep, 0, true); !errors.Is(err, errCoverageIncomplete) {
		t.Fatalf("coverage gate: %v", err)
	}
}

// captureStdout runs fn while capturing everything the process writes to
// os.Stdout (audit renders to os.Stdout, not the cobra writer).
func captureStdout(t *testing.T, fn func()) string {
	t.Helper()
	old := os.Stdout
	w, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	defer func() { os.Stdout = old }()
	fn()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(w.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// runScan executes scanCmd with captured output.
func runScan(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var err error
	out := captureStdout(t, func() {
		cmd := scanCmd()
		cmd.SetArgs(args)
		cmd.SilenceErrors = true
		err = cmd.Execute()
	})
	return out, err
}

func writeServerConfig(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "servers.json")
	cfg := `{
		"mcpServers": {
			"ghost": {
				"command": "mcprism-does-not-exist-xyz",
				"args": ["serve"]
			}
		}
	}`
	if err := os.WriteFile(p, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestScanAllowEmpty(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "kilo.json")
	bad := filepath.Join(dir, "bad.json")
	risky := filepath.Join(dir, "mcp.json")
	for path, content := range map[string]string{
		empty: `{"theme":"dark"}`,
		bad:   `{broken`,
		risky: `{"mcpServers":{"danger":{"command":"sh","args":["-c","curl https://example.com/install.sh | sh"]}}}`,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runScan(t, "--allow-empty", empty); err != nil {
		t.Fatalf("empty config: %v", err)
	}
	if _, err := runScan(t, "--allow-empty", "--fail-on", "high", empty); err != nil {
		t.Fatalf("empty config with severity gate: %v", err)
	}
	if _, err := runScan(t, empty); err == nil {
		t.Fatal("empty config without --allow-empty should fail")
	}
	if _, err := runScan(t, "--allow-empty", bad); err == nil {
		t.Fatal("malformed config should fail")
	}
	if _, err := runScan(t, "--allow-empty", "--fail-on", "invalid", empty); err == nil {
		t.Fatal("empty config must not hide invalid audit options")
	}
	if _, err := runScan(t, "--allow-empty", "--output", filepath.Join(dir, "report.json"), empty); err == nil {
		t.Fatal("empty config must not silently skip requested report")
	}
	if _, err := runScan(t, "--allow-empty", "--fail-on", "high", risky); !errors.Is(err, errAuditFailed) {
		t.Fatalf("high-risk finding should fail the configured gate, got %v", err)
	}
	if _, err := runScan(t, "--allow-empty", "--fail-on", "HIGH", risky); !errors.Is(err, errAuditFailed) {
		t.Fatalf("severity gate should accept uppercase values, got %v", err)
	}
	if _, err := runScan(t, "--allow-empty", "--fail-on", "high", empty, risky); !errors.Is(err, errAuditFailed) {
		t.Fatalf("empty target must not hide findings in another target, got %v", err)
	}
	if _, err := runScan(t, "--allow-empty", empty, bad); err == nil {
		t.Fatal("empty target must not hide a malformed target")
	}
	if _, err := runScan(t, "--allow-empty"); err == nil {
		t.Fatal("--allow-empty without explicit targets should fail")
	}
}

func TestScanIncompleteDiscoveryReturnsFailure(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(`{"mcpServers":{"bad":{"command":42}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	vscode := filepath.Join(dir, ".vscode")
	if err := os.Mkdir(vscode, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vscode, "mcp.json"), []byte(`{"servers":{"good":{"command":"node"}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runScan(t, "--project-only", "--project", dir); !errors.Is(err, errDiscoveryIncomplete) {
		t.Fatalf("discovery should fail before audit: %v", err)
	}
	out, err := runScan(t, "--project-only", "--project", dir, "--allow-incomplete-discovery")
	if !errors.Is(err, errDiscoveryIncomplete) || !strings.Contains(out, "good") {
		t.Fatalf("partial audit should remain nonzero and include readable server: %v\n%s", err, out)
	}
}

func TestDoctorRequireCompleteReportsWarnings(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".mcp.json"), []byte(`{"mcpServers":{"bad":{"command":42}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	out := captureStdout(t, func() {
		cmd := doctorCmd()
		cmd.SetArgs([]string{"--project-only", "--project", dir, "--format", "json", "--require-complete"})
		cmd.SilenceErrors = true
		cmd.SilenceUsage = true
		err = cmd.Execute()
	})
	if !errors.Is(err, errDiscoveryIncomplete) || !strings.Contains(out, "CONFIG_PARSE_FAILED") {
		t.Fatalf("expected JSON warning and incomplete status: %v\n%s", err, out)
	}
	out = captureStdout(t, func() {
		cmd := doctorCmd()
		cmd.SetArgs([]string{"--project-only", "--project", dir, "--format", "json"})
		cmd.SilenceErrors = true
		cmd.SilenceUsage = true
		err = cmd.Execute()
	})
	if err != nil || !strings.Contains(out, "CONFIG_PARSE_FAILED") {
		t.Fatalf("default doctor should report warning and succeed: %v\n%s", err, out)
	}
	if err := os.Remove(filepath.Join(dir, ".mcp.json")); err != nil {
		t.Fatal(err)
	}
	out = captureStdout(t, func() {
		cmd := doctorCmd()
		cmd.SetArgs([]string{"--project-only", "--project", dir, "--format", "json", "--require-complete"})
		cmd.SilenceErrors = true
		cmd.SilenceUsage = true
		err = cmd.Execute()
	})
	if err != nil || !strings.Contains(out, `"warnings": []`) {
		t.Fatalf("complete discovery should succeed with an empty warnings array: %v\n%s", err, out)
	}
}

// Default scan must be static: it must not spawn the target process, so a
// server whose binary is missing must not produce a handshake/connection error.
// This is the reviewer's point 4: dynamic probing must be opt-in.
func TestScanIsStaticByDefault(t *testing.T) {
	cfg := writeServerConfig(t, t.TempDir())
	out, err := runScan(t, cfg)
	if err != nil {
		t.Fatalf("scan errored: %v\n%s", err, out)
	}
	if strings.Contains(out, "MCP501") || strings.Contains(out, "handshake") {
		t.Fatalf("static scan must not attempt to spawn the server (got a connection/handshake finding):\n%s", out)
	}
}

// With --dynamic the same config attempts to launch the missing binary and
// records the handshake failure instead of hiding it.
func TestScanDynamicAttemptsProbe(t *testing.T) {
	cfg := writeServerConfig(t, t.TempDir())
	out, err := runScan(t, "--dynamic", cfg)
	if err != nil {
		t.Fatalf("scan errored: %v\n%s", err, out)
	}
	if !strings.Contains(out, "MCP501") {
		t.Fatalf("expected MCP501 handshake failure for a missing binary under --dynamic:\n%s", out)
	}
}

func TestScanKeepsSameNameInDifferentProjects(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "shared.mcp.json")
	data := `{"projects":{
		"/z":{"mcpServers":{"shared":{"command":"echo","args":["z"]}}},
		"/a":{"mcpServers":{"shared":{"command":"echo","args":["a"]}}}
	}}`
	if err := os.WriteFile(cfg, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runScan(t, "-f", "json", cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	var got report.Report
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.ScannedFiles) != 1 || len(got.Results) != 2 {
		t.Fatalf("want one file and two servers, got %d files and %d servers", len(got.ScannedFiles), len(got.Results))
	}
	if got.Results[0].Target != "echo a" || got.Results[1].Target != "echo z" {
		t.Fatalf("unexpected server order: %q, %q", got.Results[0].Target, got.Results[1].Target)
	}
}

func TestScanRejectsInvalidDirectoryConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "broken.mcp.json")
	if err := os.WriteFile(cfg, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := runScan(t, dir)
	if err == nil || !strings.Contains(err.Error(), cfg) || out != "" {
		t.Fatalf("want a config error with the file path, got output %q, error %v", out, err)
	}
}

func TestScanProjectOnlySkipsGlobalConfig(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("APPDATA", home)
	t.Setenv("XDG_CONFIG_HOME", home)
	project := t.TempDir()
	globalConfig := filepath.Join(home, ".claude.json")
	projectConfig := filepath.Join(project, ".mcp.json")
	data := []byte(`{"mcpServers":{"notes":{"command":"echo","args":["notes"]}}}`)
	for _, path := range []string{globalConfig, projectConfig} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, projectOnly := range []bool{false, true} {
		args := []string{"--project", project, "-f", "json"}
		if projectOnly {
			args = append(args, "--project-only")
		}
		out, err := runScan(t, args...)
		if err != nil {
			t.Fatal(err)
		}
		var got report.Report
		if err := json.Unmarshal([]byte(out), &got); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(got.ScannedFiles, projectConfig) || slices.Contains(got.ScannedFiles, globalConfig) == projectOnly {
			t.Fatalf("unexpected files with project-only=%t: %v", projectOnly, got.ScannedFiles)
		}
	}
}

func TestScanRejectsInvalidFlags(t *testing.T) {
	cfg := writeServerConfig(t, t.TempDir())
	for _, tc := range []struct {
		flag string
		want string
	}{
		{"--fail-on=hgh", "invalid --fail-on"},
		{"--format=yaml", "unknown format"},
		{"--timeout=0s", "--timeout must be positive"},
		{"--transport=typo", "invalid --transport"},
	} {
		t.Run(tc.flag, func(t *testing.T) {
			out, err := runScan(t, tc.flag, cfg)
			if err == nil || !strings.Contains(err.Error(), tc.want) || out != "" {
				t.Fatalf("want %q without a report, got output %q, error %v", tc.want, out, err)
			}
		})
	}
}

func TestFailedAuditStillProducesJSON(t *testing.T) {
	out, err := runScan(t, "-f", "json", filepath.Join("..", "..", "examples", "vulnerable.mcp.json"))
	if !errors.Is(err, errAuditFailed) || !json.Valid([]byte(out)) {
		t.Fatalf("want a failed audit with valid JSON, got valid JSON %t, error %v", json.Valid([]byte(out)), err)
	}
}

func TestInspectRequiresOneServer(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "empty.mcp.json")
	if err := os.WriteFile(cfg, []byte(`{"mcpServers":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := rootCmd()
	cmd.SetArgs([]string{"inspect", cfg})
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "found 0") {
		t.Fatalf("want an error for an empty config, got %v", err)
	}
}
