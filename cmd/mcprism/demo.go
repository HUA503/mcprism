package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/HUA503/mcprism/examples"
	"github.com/HUA503/mcprism/internal/config"
	"github.com/spf13/cobra"
)

func demoCmd() *cobra.Command {
	var format, output string
	var includeSource bool
	cmd := &cobra.Command{
		Use:   "demo",
		Short: "Try mcprism with built-in safe and vulnerable examples",
		Long: `Run an offline scan of built-in MCP configuration examples.
The demo does not read your configuration, start a server, or make network
requests. Findings in the vulnerable example are expected; the command exits
successfully after it renders the report. With --source, it also writes
embedded vulnerable Go, JavaScript, Python, Rust, Java, Kotlin, Swift, C#,
Ruby, and PHP source samples to a temporary directory, scans them statically,
and removes the directory before exiting.
The sample code is never executed.`,
		Args: cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			names := []string{"clean.mcp.json", "vulnerable.mcp.json"}
			var servers []*config.Server
			var sources []string
			for _, name := range names {
				data, err := examples.FS.ReadFile(name)
				if err != nil {
					return fmt.Errorf("load built-in demo %s: %w", name, err)
				}
				parsed, err := config.ParseBytes(data)
				if err != nil {
					return fmt.Errorf("parse built-in demo %s: %w", name, err)
				}
				source := "embedded:examples/" + name
				for _, server := range parsed {
					server.Source = source
					server.Client = "demo"
					server.Scope = "example"
				}
				servers = append(servers, parsed...)
				sources = append(sources, source)
			}
			if includeSource {
				dir, err := os.MkdirTemp("", "mcprism-demo-source-")
				if err != nil {
					return fmt.Errorf("create temporary source demo: %w", err)
				}
				defer os.RemoveAll(dir)
				for _, sample := range []struct{ embedded, filename string }{
					{embedded: "server.go.txt", filename: "server.go"},
					{embedded: "server.js", filename: "server.js"},
					{embedded: "server.py", filename: "server.py"},
					{embedded: "server.rs", filename: "server.rs"},
					{embedded: "server.java", filename: "server.java"},
					{embedded: "server.kt", filename: "server.kt"},
					{embedded: "server.swift", filename: "server.swift"},
					{embedded: "server.cs", filename: "server.cs"},
					{embedded: "server.rb", filename: "server.rb"},
					{embedded: "server.php", filename: "server.php"},
				} {
					embeddedPath := filepath.ToSlash(filepath.Join("demo-sast", sample.embedded))
					data, err := examples.FS.ReadFile(embeddedPath)
					if err != nil {
						return fmt.Errorf("load built-in source demo %s: %w", sample.filename, err)
					}
					path := filepath.Join(dir, sample.filename)
					if err := os.WriteFile(path, data, 0o600); err != nil {
						return fmt.Errorf("write temporary source demo %s: %w", sample.filename, err)
					}
				}
				servers = append(servers, &config.Server{
					Name: "vulnerable-source-examples", ProjectDir: dir,
					Client: "demo", Scope: "example",
				})
				sources = append(sources, "embedded:examples/demo-sast (JavaScript/TypeScript, Python, Go, Rust, Java, Kotlin, Swift, C#, Ruby, PHP)")
			}

			err := audit(servers, sources, false, auditOpts{
				format:  format,
				output:  output,
				timeout: 10 * time.Second,
			})
			if errors.Is(err, errAuditFailed) {
				return nil
			}
			return err
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", "table", "output format: table|json|sarif|md|html|junit|cyclonedx|csv")
	cmd.Flags().StringVarP(&output, "output", "o", "", "write the report to a file instead of stdout")
	cmd.Flags().BoolVar(&includeSource, "source", false, "also scan built-in vulnerable source examples for all supported languages")
	return cmd
}
