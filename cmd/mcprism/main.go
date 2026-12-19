// Command mcprism is a single-binary security scanner for MCP
// (Model Context Protocol) servers. It discovers configured servers,
// enumerates what they can do, runs a set of deterministic checks and
// reports findings with a score. Policy files and profiles let teams
// enforce their own baseline.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/HUA503/mcprism/internal/config"
	"github.com/HUA503/mcprism/internal/policy"
	"github.com/HUA503/mcprism/internal/protocol"
	"github.com/HUA503/mcprism/internal/report"
	"github.com/HUA503/mcprism/internal/rules"
	"github.com/HUA503/mcprism/internal/ui"
	"github.com/spf13/cobra"
)

// Set to the release version by GoReleaser. Local builds keep the explicit
// development marker instead of reporting a stale release number.
var version = "dev"

func init() {
	// Keep the protocol clientInfo version in lockstep with the CLI version.
	protocol.ClientVersion = version
}

func main() {
	os.Exit(exitCode(rootCmd().Execute()))
}

func rootCmd() *cobra.Command {
	root := &cobra.Command{
		Use:   "mcprism",
		Short: "Check MCP server security risks before connecting it to your AI",
		Long: `Start with 'mcprism demo' to preview a report using built-in examples. The
demo is offline and does not read your configuration or start a server.

Run 'mcprism scan' to statically review discovered MCP configurations. If no
servers are found, run 'mcprism doctor' to see which clients and paths were
checked. Use 'mcprism vet' to review one server before adding it to a client.`,
		Example: `  mcprism demo
  mcprism scan
  mcprism doctor
  mcprism vet -- npx -y some-mcp-server`,
		SilenceErrors: true,
		SilenceUsage:  true,
	}
	var noColor, ascii bool
	root.PersistentFlags().BoolVar(&noColor, "no-color", false, "disable colored output (also honors NO_COLOR)")
	root.PersistentFlags().BoolVar(&ascii, "ascii", false, "use ASCII glyphs instead of Unicode (legacy Windows consoles)")
	root.PersistentPreRun = func(cmd *cobra.Command, args []string) {
		ui.Init(noColor, ascii)
	}
	root.AddCommand(scanCmd(), demoCmd(), doctorCmd(), vetCmd(), inspectCmd(), registryCmd(), inventoryCmd(), rulesCmd(), profilesCmd(), versionCmd())
	return root
}

func exitCode(err error) int {
	switch {
	case err == nil:
		return 0
	case errors.Is(err, errAuditFailed), errors.Is(err, errCoverageIncomplete), errors.Is(err, errInventoryDrift), errors.Is(err, errInventoryIncomplete), errors.Is(err, errDiscoveryIncomplete), errors.Is(err, errNoDiscoveredServers):
		return 1
	default:
		fmt.Fprintln(os.Stderr, "Error:", ui.SafeText(err.Error()))
		return 2
	}
}

func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the mcprism version",
		Run:   func(_ *cobra.Command, _ []string) { fmt.Println("mcprism", version) },
	}
}

// ---------- scan ----------

func scanCmd() *cobra.Command {
	var (
		o                        auditOpts
		project                  string
		client                   string
		transport                string
		projectOnly              bool
		allowIncompleteDiscovery bool
		allowEmpty               bool
		dynamic                  bool
		noDynamic                bool // deprecated: probing is now opt-in by default
	)
	cmd := &cobra.Command{
		Use:   "scan [target ...]",
		Short: "Discover and audit MCP servers",
		Long: `Targets can be config files, directories (searched recursively) or http(s)
server URLs. With no targets, mcprism auto-discovers configs across the
installed AI clients. To check a launch command or package without writing
a config, use 'vet'. To limit auto-discovery to one client, run 'doctor' to
see client names and pass one with --client.

By default scan is static: it reviews configuration without spawning a
server process or connecting to a server. Use 'vet' for source files. Pass
--dynamic to probe live servers; probing starts the server process, so run it
in a sandbox and treat it as executing untrusted code. Add --read-content to
also request listed resource and prompt text for injection checks.`,
		Args: cobra.ArbitraryArgs,
		RunE: func(_ *cobra.Command, args []string) error {
			client = strings.TrimSpace(client)
			if projectOnly && len(args) > 0 {
				return fmt.Errorf("--project-only is for auto-discovery; specify the directory with --project")
			}
			if client != "" && len(args) > 0 {
				return fmt.Errorf("--client is for auto-discovery; omit explicit targets or use 'mcprism doctor' to find the config path")
			}
			if allowEmpty && len(args) == 0 {
				return fmt.Errorf("--allow-empty requires explicit targets")
			}
			if transport != "" && !strings.EqualFold(transport, "http") && !strings.EqualFold(transport, "sse") {
				return fmt.Errorf("invalid --transport %q (expected http or sse)", transport)
			}
			if noDynamic {
				dynamic = false
			}
			var servers []*config.Server
			var files []string
			var incompleteDiscovery bool
			var err error
			if len(args) == 0 {
				servers, files, incompleteDiscovery, err = discoverAll(project, !projectOnly, allowIncompleteDiscovery, client)
			} else {
				servers, files, err = collectMany(args, transport)
			}
			if err != nil {
				return err
			}
			if len(servers) == 0 {
				if incompleteDiscovery {
					return fmt.Errorf("%w: no readable configs were found; run 'mcprism doctor' for details", errDiscoveryIncomplete)
				}
				if len(args) == 0 {
					if client != "" {
						return fmt.Errorf("no MCP servers found for client %q; run 'mcprism doctor' to list discovered client names", client)
					}
					return fmt.Errorf("no MCP servers found during auto-discovery; run 'mcprism doctor' to inspect config discovery, pass a config file/directory/URL, or run 'mcprism demo'")
				}
				if allowEmpty {
					if o.failOn != "" && severityRank(rules.Severity(strings.ToUpper(o.failOn))) == 0 {
						return fmt.Errorf("invalid --fail-on %q (expected critical, high, medium or low)", o.failOn)
					}
					if o.format != "table" || o.output != "" || o.policyFile != "" || o.profile != "" || o.suppFile != "" || o.baseline != "" || o.timeout != 10*time.Second || o.interact || o.inheritEnv || o.readContent || dynamic {
						return fmt.Errorf("no MCP servers found; --allow-empty cannot produce a report or validate audit options without a server")
					}
					fmt.Fprintln(os.Stderr, "No MCP servers found in the supplied targets.")
					return nil
				}
				return fmt.Errorf("no MCP servers found in the supplied targets; check that they contain supported server definitions, or run 'mcprism demo'")
			}
			if err := audit(servers, files, dynamic, o); err != nil {
				return err
			}
			if incompleteDiscovery {
				return fmt.Errorf("%w; results may be incomplete", errDiscoveryIncomplete)
			}
			return nil
		},
	}

	addAuditFlags(cmd, &o)
	cmd.Flags().BoolVar(&dynamic, "dynamic", false, "probe live servers (spawns processes / connects to enumerate tools; run in a sandbox)")
	cmd.Flags().BoolVar(&noDynamic, "no-dynamic", false, "deprecated: probing is opt-in by default, this flag is a no-op")
	_ = cmd.Flags().MarkHidden("no-dynamic")
	cmd.Flags().StringVar(&project, "project", "", "project directory for project-level config discovery")
	cmd.Flags().StringVar(&client, "client", "", "auto-discover one client only (use 'mcprism doctor' to list client names)")
	cmd.Flags().BoolVar(&projectOnly, "project-only", false, "discover project configs only (skip global client configs)")
	cmd.Flags().BoolVar(&allowIncompleteDiscovery, "allow-incomplete-discovery", false, "continue auditing readable configs when discovery finds access or parse errors (still exits non-zero)")
	cmd.Flags().BoolVar(&allowEmpty, "allow-empty", false, "succeed when explicit targets contain no MCP servers")
	cmd.Flags().StringVar(&transport, "transport", "", "force transport for URL targets: http|sse")
	return cmd
}

// ---------- inspect ----------

func inspectCmd() *cobra.Command {
	var (
		format      string
		timeout     time.Duration
		readContent bool
	)
	cmd := &cobra.Command{
		Use:   "inspect [target]",
		Short: "Connect and list a server's tools, resources and prompts",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if format != "table" && format != "json" {
				return fmt.Errorf("unknown format %q (expected table or json)", format)
			}
			if timeout <= 0 {
				return fmt.Errorf("--timeout must be positive")
			}
			servers, _, err := collectMany([]string{args[0]}, "")
			if err != nil {
				return err
			}
			if len(servers) != 1 {
				return fmt.Errorf("inspect requires exactly one MCP server (found %d); use 'scan' for multiple servers", len(servers))
			}
			in := probeServer(context.Background(), servers[0], timeout, readContent)
			if in.ConnectErr != nil {
				return errors.New(rules.RedactSecrets(in.ConnectErr.Error()))
			}
			srv := in.Server
			var findings []rules.Finding
			if readContent {
				for _, finding := range rules.Analyze(in).Findings {
					if finding.RuleID == "MCP502" || strings.Contains(finding.Location, "-content:") {
						findings = append(findings, finding)
					}
				}
			}
			if format == "json" {
				output := struct {
					Server                inspectJSONServer           `json:"server"`
					Init                  *protocol.InitializeResult  `json:"init,omitempty"`
					Tools                 []protocol.Tool             `json:"tools"`
					Resources             []protocol.Resource         `json:"resources"`
					ResourceTemplates     []protocol.ResourceTemplate `json:"resourceTemplates"`
					Prompts               []protocol.Prompt           `json:"prompts"`
					ContentScanned        bool                        `json:"contentScanned,omitempty"`
					ContentTextCount      int                         `json:"contentTextCount"`
					Findings              []rules.Finding             `json:"findings,omitempty"`
					ContentReviewComplete *bool                       `json:"contentReviewComplete,omitempty"`
				}{
					Server: inspectJSONServer{
						Name: srv.Name, Transport: srv.Transport, Target: rules.RedactSecrets(srv.Target()),
						Source: srv.Source, Client: srv.Client, Scope: srv.Scope,
					},
					Init: in.Init, Tools: in.Tools, Resources: in.Resources,
					ResourceTemplates: in.ResourceTemplates, Prompts: in.Prompts,
					ContentScanned: in.ContentScanned, ContentTextCount: in.ContentTextCount,
					Findings: findings,
				}
				if readContent {
					complete := len(in.EnumErr) == 0
					output.ContentReviewComplete = &complete
				}
				b, _ := json.MarshalIndent(output, "", "  ")
				fmt.Println(string(b))
				return nil
			}
			printInspection(in, findings)
			return nil
		},
	}
	cmd.Flags().StringVarP(&format, "format", "f", "table", "output format: table|json")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Second, "connection timeout")
	cmd.Flags().BoolVar(&readContent, "read-content", false, "read bounded text from listed resources and prompts for injection checks")
	return cmd
}

// inspectJSONServer intentionally exposes only display metadata. The full MCP
// config can contain credentials in env vars, headers, arguments, and URLs;
// JSON inspection should never serialize those raw fields.
type inspectJSONServer struct {
	Name      string           `json:"name"`
	Transport config.Transport `json:"transport"`
	Target    string           `json:"target,omitempty"`
	Source    string           `json:"source,omitempty"`
	Client    string           `json:"client,omitempty"`
	Scope     string           `json:"scope,omitempty"`
}

func printInspection(in rules.Input, findings []rules.Finding) {
	srv := in.Server
	info := ""
	if in.Init != nil {
		info = fmt.Sprintf("%s v%s · protocol %s",
			ui.SafeText(in.Init.ServerInfo.Name), ui.SafeText(in.Init.ServerInfo.Version), ui.SafeText(in.Init.ProtocolVersion))
	}
	fmt.Printf("● %s  %s\n\n", ui.SafeText(srv.Name), info)
	if in.ContentScanned {
		fmt.Printf("text content inspected: %d block(s)\n\n", in.ContentTextCount)
	}

	fmt.Printf("tools (%d):\n", len(in.Tools))
	for _, t := range in.Tools {
		desc := strings.ReplaceAll(strings.TrimSpace(ui.SafeText(t.Description)), "\n", " ")
		desc = truncateRunes(desc, 100)
		fmt.Printf("  - %s  %s\n", ui.SafeText(t.Name), dim(desc))
	}
	fmt.Printf("\nresources (%d):\n", len(in.Resources))
	for _, r := range in.Resources {
		fmt.Printf("  - %s  %s\n", ui.SafeText(r.URI), dim(ui.SafeText(r.Description)))
	}
	fmt.Printf("\nresource templates (%d):\n", len(in.ResourceTemplates))
	for _, r := range in.ResourceTemplates {
		name := r.Name
		if name == "" {
			name = r.URITemplate
		}
		fmt.Printf("  - %s  %s\n", ui.SafeText(name), dim(ui.SafeText(r.Description)))
	}
	fmt.Printf("\nprompts (%d):\n", len(in.Prompts))
	for _, p := range in.Prompts {
		fmt.Printf("  - %s  %s\n", ui.SafeText(p.Name), dim(ui.SafeText(p.Description)))
	}
	if in.ContentScanned {
		fmt.Printf("\ncontent review findings (%d):\n", len(findings))
		if len(findings) == 0 {
			fmt.Println("  no matches from the enabled offline rules")
		}
		for _, finding := range findings {
			fmt.Printf("  - %s %s: %s\n", ui.SafeText(finding.RuleID), ui.SafeText(string(finding.Severity)), ui.SafeText(finding.Title))
			if finding.Evidence != "" {
				fmt.Printf("    %s\n", ui.SafeText(finding.Evidence))
			}
		}
	}
}

func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	count := 0
	for i := range s {
		if count == max {
			return s[:i] + "…"
		}
		count++
	}
	return s
}

func dim(s string) string {
	if s == "" {
		return ""
	}
	return "\x1b[38;5;245m" + s + "\x1b[0m"
}

// ---------- rules / profiles ----------

func rulesCmd() *cobra.Command {
	var format, category, severity string
	cmd := &cobra.Command{
		Use:   "rules",
		Short: "List the built-in rules",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			catalog := rules.Catalog()
			category = strings.ToLower(strings.TrimSpace(category))
			severity = strings.ToLower(strings.TrimSpace(severity))
			categoryKnown, severityKnown := category == "", severity == ""
			filtered := catalog[:0]
			for _, entry := range catalog {
				if entry.Category == category {
					categoryKnown = true
				}
				if entry.DefaultSeverity == severity {
					severityKnown = true
				}
				if (category == "" || entry.Category == category) && (severity == "" || entry.DefaultSeverity == severity) {
					filtered = append(filtered, entry)
				}
			}
			if !categoryKnown {
				return fmt.Errorf("unknown rule category %q; run 'mcprism rules --format json' for available categories", category)
			}
			if !severityKnown {
				return fmt.Errorf("unknown default rule severity %q", severity)
			}
			catalog = filtered
			if strings.EqualFold(format, "json") {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(catalog)
			}
			if !strings.EqualFold(format, "table") {
				return fmt.Errorf("unknown format %q (expected table or json)", format)
			}
			for _, c := range catalog {
				owasp := c.OWASP
				if owasp == "" {
					owasp = "-"
				}
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%s\n", c.ID, owasp, c.DefaultSeverity, c.Title)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "table", "output format: table|json")
	cmd.Flags().StringVar(&category, "category", "", "filter by rule category, for example source or static")
	cmd.Flags().StringVar(&severity, "severity", "", "filter by exact default severity (critical|high|medium|low|info)")
	return cmd
}

func profilesCmd() *cobra.Command {
	var format string
	cmd := &cobra.Command{
		Use:   "profiles",
		Short: "List the built-in policy profiles",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			profiles := make([]profileCatalogEntry, 0, len(policy.ListProfiles()))
			for _, p := range policy.ListProfiles() {
				profiles = append(profiles, profileCatalogEntry{Name: p, Description: policy.DescribeProfile(p)})
			}
			if strings.EqualFold(format, "json") {
				encoder := json.NewEncoder(cmd.OutOrStdout())
				encoder.SetIndent("", "  ")
				return encoder.Encode(profiles)
			}
			if !strings.EqualFold(format, "table") {
				return fmt.Errorf("unknown format %q (expected table or json)", format)
			}
			for _, p := range profiles {
				fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\n", p.Name, p.Description)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "table", "output format: table|json")
	return cmd
}

type profileCatalogEntry struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// ---------- collection ----------

func collectMany(targets []string, transport string) ([]*config.Server, []string, error) {
	var servers []*config.Server
	var files []string
	seen := map[string]bool{}

	addFile := func(cf *config.ClientFile) error {
		key, err := filepath.Abs(cf.Path)
		if err != nil {
			return err
		}
		if seen[key] {
			return nil
		}
		seen[key] = true
		servers = append(servers, cf.Servers...)
		files = append(files, cf.Path)
		return nil
	}

	for _, t := range targets {
		if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
			servers = append(servers, &config.Server{
				Name: hostFromURL(t), URL: t, Transport: transportFor(t, transport),
			})
			continue
		}
		info, err := os.Stat(t)
		if err != nil {
			return nil, nil, err
		}
		if info.IsDir() {
			cfs, err := config.WalkDir(t)
			if err != nil {
				return nil, nil, err
			}
			for _, cf := range cfs {
				if err := addFile(cf); err != nil {
					return nil, nil, err
				}
			}
			continue
		}
		cf, err := config.ParseFile(t, "explicit", "explicit")
		if err != nil {
			return nil, nil, err
		}
		if err := addFile(cf); err != nil {
			return nil, nil, err
		}
	}
	sort.Strings(files)
	return servers, files, nil
}

func discoverAll(projectDir string, includeGlobal, allowIncomplete bool, client string) ([]*config.Server, []string, bool, error) {
	if projectDir == "" {
		var err error
		projectDir, err = os.Getwd()
		if err != nil {
			return nil, nil, false, err
		}
	}
	projectDir, err := filepath.Abs(projectDir)
	if err != nil {
		return nil, nil, false, err
	}
	info, err := os.Stat(projectDir)
	if err != nil {
		return nil, nil, false, err
	}
	if !info.IsDir() {
		return nil, nil, false, fmt.Errorf("project path %q is not a directory", projectDir)
	}
	cfs, warnings, err := config.DiscoverWithWarnings(projectDir, includeGlobal)
	if err != nil {
		return nil, nil, false, err
	}
	cfs, warnings = filterDiscoveredClient(cfs, warnings, client)
	if len(warnings) > 0 {
		for _, warning := range warnings {
			fmt.Fprintf(os.Stderr, "mcprism: warning: MCP config %s: %s\n", warning.Path, warning.Message)
		}
		if !allowIncomplete {
			return nil, nil, false, fmt.Errorf("%w: %d discovered config path(s) could not be inspected or parsed; run 'mcprism doctor' for details", errDiscoveryIncomplete, len(warnings))
		}
	}
	var servers []*config.Server
	var files []string
	for _, cf := range cfs {
		servers = append(servers, cf.Servers...)
		files = append(files, cf.Path)
	}
	sort.Strings(files)
	return servers, files, len(warnings) > 0, nil
}

func probeServer(parent context.Context, srv *config.Server, timeout time.Duration, readContent bool) rules.Input {
	in := rules.Input{Server: srv}
	cctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	cli, err := protocol.Dial(cctx, srv)
	if err != nil {
		in.ConnectErr = err
		return in
	}
	defer cli.Close()

	init, err := cli.Initialize(cctx)
	if err != nil {
		in.ConnectErr = err
		return in
	}
	in.Init = init
	if tools, err := cli.ListTools(cctx); err != nil {
		in.EnumErr = append(in.EnumErr, "tools/list: "+err.Error())
	} else {
		in.Tools = tools
	}
	if resources, err := cli.ListResources(cctx); err != nil {
		in.EnumErr = append(in.EnumErr, "resources/list: "+err.Error())
	} else {
		in.Resources = resources
	}
	if templates, err := cli.ListResourceTemplates(cctx); err != nil {
		in.EnumErr = append(in.EnumErr, "resources/templates/list: "+err.Error())
	} else {
		in.ResourceTemplates = templates
	}
	if prompts, err := cli.ListPrompts(cctx); err != nil {
		in.EnumErr = append(in.EnumErr, "prompts/list: "+err.Error())
	} else {
		in.Prompts = prompts
	}
	if readContent {
		readServerContent(cctx, cli, &in)
	}
	return in
}

const (
	maxContentItemsPerKind = 10
	maxContentTextBytes    = 1 << 20
)

func readServerContent(ctx context.Context, cli *protocol.Client, in *rules.Input) {
	in.ContentScanned = true
	remaining := maxContentTextBytes
	readResources := map[string]bool{}

	readResource := func(uri, fallbackMIME string) bool {
		if readResources[uri] {
			return true
		}
		readResources[uri] = true
		contents, err := cli.ReadResource(ctx, uri)
		if err != nil {
			in.EnumErr = append(in.EnumErr, fmt.Sprintf("resources/read %s: %v", uri, err))
			if ctx.Err() != nil {
				in.EnumErr = append(in.EnumErr, "content inspection stopped: "+ctx.Err().Error())
				return false
			}
			return true
		}
		for i, content := range contents {
			if content.Text == "" {
				continue
			}
			name := content.URI
			if name == "" {
				name = uri
			}
			if i > 0 {
				name += fmt.Sprintf("#%d", i+1)
			}
			mimeType := content.MIMEType
			if mimeType == "" {
				mimeType = fallbackMIME
			}
			if strings.HasPrefix(strings.ToLower(uri), "ui://") {
				if mimeType == "" {
					mimeType = "text/html;profile=mcp-app"
				} else if strings.HasPrefix(strings.ToLower(mimeType), "text/html") && !strings.Contains(strings.ToLower(mimeType), "profile=mcp-app") {
					mimeType += ";profile=mcp-app"
				}
			}
			if !appendContentText(in, "resource", name, content.Text, mimeType, string(content.Metadata), &remaining) {
				in.EnumErr = append(in.EnumErr, fmt.Sprintf("content inspection stopped at the %d-byte text limit; remaining prompts/resources were not read", maxContentTextBytes))
				return false
			}
		}
		return true
	}

	resources := in.Resources
	if len(resources) > maxContentItemsPerKind {
		in.EnumErr = append(in.EnumErr, fmt.Sprintf("resources/read: limited to %d of %d listed resources", maxContentItemsPerKind, len(resources)))
		resources = resources[:maxContentItemsPerKind]
	}
	for _, resource := range resources {
		if !readResource(resource.URI, resource.MIMEType) {
			return
		}
	}

	var uiResources []string
	seenUIResources := map[string]bool{}
	for _, tool := range in.Tools {
		uri := strings.TrimSpace(tool.UIResourceURI())
		if !strings.HasPrefix(strings.ToLower(uri), "ui://") || seenUIResources[uri] {
			continue
		}
		seenUIResources[uri] = true
		uiResources = append(uiResources, uri)
	}
	if len(uiResources) > maxContentItemsPerKind {
		in.EnumErr = append(in.EnumErr, fmt.Sprintf("resources/read MCP Apps: limited to %d of %d linked UI resources", maxContentItemsPerKind, len(uiResources)))
		uiResources = uiResources[:maxContentItemsPerKind]
	}
	for _, uri := range uiResources {
		if !readResource(uri, "text/html;profile=mcp-app") {
			return
		}
	}

	prompts := in.Prompts
	if len(prompts) > maxContentItemsPerKind {
		in.EnumErr = append(in.EnumErr, fmt.Sprintf("prompts/get: limited to %d of %d listed prompts", maxContentItemsPerKind, len(prompts)))
		prompts = prompts[:maxContentItemsPerKind]
	}
	for _, prompt := range prompts {
		requiresArgs := false
		for _, arg := range prompt.Arguments {
			if arg.Required {
				requiresArgs = true
				break
			}
		}
		if requiresArgs {
			in.EnumErr = append(in.EnumErr, fmt.Sprintf("prompts/get %s: skipped because required arguments cannot be supplied safely", prompt.Name))
			continue
		}
		result, err := cli.GetPrompt(ctx, prompt.Name, nil)
		if err != nil {
			in.EnumErr = append(in.EnumErr, fmt.Sprintf("prompts/get %s: %v", prompt.Name, err))
			if ctx.Err() != nil {
				in.EnumErr = append(in.EnumErr, "content inspection stopped: "+ctx.Err().Error())
				return
			}
			continue
		}
		for i, message := range result.Messages {
			name := prompt.Name
			if len(result.Messages) > 1 {
				name += fmt.Sprintf("#message-%d", i+1)
			}
			switch message.Content.Type {
			case "text":
				if !appendContentText(in, "prompt", name, message.Content.Text, "", "", &remaining) {
					in.EnumErr = append(in.EnumErr, fmt.Sprintf("content inspection stopped at the %d-byte text limit; remaining prompts/resources were not read", maxContentTextBytes))
					return
				}
			case "resource":
				if message.Content.Resource != nil && message.Content.Resource.Text != "" {
					if !appendContentText(in, "prompt", name, message.Content.Resource.Text, message.Content.Resource.MIMEType, string(message.Content.Resource.Metadata), &remaining) {
						in.EnumErr = append(in.EnumErr, fmt.Sprintf("content inspection stopped at the %d-byte text limit; remaining prompts/resources were not read", maxContentTextBytes))
						return
					}
				}
			}
		}
	}
}

func appendContentText(in *rules.Input, kind, name, text, mimeType, metadata string, remaining *int) bool {
	if text == "" {
		return true
	}
	if len(text) <= *remaining {
		in.ContentText = append(in.ContentText, rules.ContentText{Kind: kind, Name: name, Text: text, MIMEType: mimeType, Metadata: metadata})
		in.ContentTextCount++
		*remaining -= len(text)
		return true
	}
	end := *remaining
	for end > 0 && end < len(text) && !utf8.RuneStart(text[end]) {
		end--
	}
	if end > 0 {
		in.ContentText = append(in.ContentText, rules.ContentText{Kind: kind, Name: name, Text: text[:end], MIMEType: mimeType, Metadata: metadata})
		in.ContentTextCount++
		*remaining -= end
	}
	return false
}

// ---------- rendering / exit ----------

func reportRenderer(format string) (func(*report.Report) ([]byte, error), error) {
	switch strings.ToLower(format) {
	case "json":
		return report.RenderJSON, nil
	case "sarif":
		return report.RenderSARIF, nil
	case "md", "markdown":
		return textReport(report.RenderMarkdown), nil
	case "html":
		return textReport(report.RenderHTML), nil
	case "junit":
		return report.RenderJUnit, nil
	case "cyclonedx", "cdx", "sbom":
		return report.RenderCycloneDX, nil
	case "csv":
		return report.RenderCSV, nil
	case "table":
		return textReport(report.RenderTable), nil
	}
	return nil, fmt.Errorf("unknown format %q", format)
}

func textReport(render func(*report.Report) string) func(*report.Report) ([]byte, error) {
	return func(r *report.Report) ([]byte, error) {
		return []byte(render(r)), nil
	}
}

func severityRank(s rules.Severity) int {
	switch s {
	case rules.SeverityCritical:
		return 4
	case rules.SeverityHigh:
		return 3
	case rules.SeverityMedium:
		return 2
	case rules.SeverityLow:
		return 1
	}
	return 0
}

func transportFor(target, forced string) config.Transport {
	switch strings.ToLower(forced) {
	case "sse":
		return config.TransportSSE
	case "http":
		return config.TransportHTTP
	}
	if strings.Contains(target, "/sse") {
		return config.TransportSSE
	}
	return config.TransportHTTP
}

func hostFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return u.Host
}
