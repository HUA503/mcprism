package report

import (
	"fmt"
	"html"
	"strings"

	"github.com/HUA503/mcprism/internal/rules"
	"github.com/HUA503/mcprism/internal/ui"
)

func mdCell(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return "—"
	}
	return strings.ReplaceAll(mdText(s), "|", "\\|")
}

// mdText escapes untrusted values used as Markdown prose, including raw HTML.
func mdText(s string) string {
	s = ui.SafeText(s)
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = html.EscapeString(s)
	return strings.NewReplacer(
		"\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_",
		"{", "\\{", "}", "\\}", "[", "\\[", "]", "\\]",
		"#", "\\#", "+", "\\+", "-", "\\-", ".", "\\.",
		"!", "\\!", ">", "\\>",
	).Replace(s)
}

// mdCode uses a delimiter longer than any backtick run in the value, so
// attacker-controlled names and paths cannot break out of an inline code span.
func mdCode(s string) string {
	s = ui.SafeText(s)
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	maxRun, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			if run > maxRun {
				maxRun = run
			}
		} else {
			run = 0
		}
	}
	delimiter := strings.Repeat("`", maxRun+1)
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") {
		s = " " + s + " "
	}
	return delimiter + s + delimiter
}

func capList(c rules.Capabilities) string {
	var out []string
	if c.CanShell {
		out = append(out, "shell")
	}
	if c.CanWriteFiles {
		out = append(out, "write-files")
	}
	if c.CanReadFiles {
		out = append(out, "read-files")
	}
	if c.CanNetwork {
		out = append(out, "network")
	}
	if c.CanAccessDB {
		out = append(out, "database")
	}
	if c.CanBrowser {
		out = append(out, "browser")
	}
	if c.CanSendEmail {
		out = append(out, "email")
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ", ")
}

// RenderMarkdown 渲染可提交到仓库 / issue 的 Markdown 报告。
func RenderMarkdown(r *Report) string {
	var b strings.Builder
	b.WriteString("# mcprism security report\n\n")
	b.WriteString(fmt.Sprintf("> Generated at **%s** · mcprism `v%s`\n\n", r.GeneratedAt, r.Version))

	s := r.Summary
	b.WriteString("## Summary\n\n")
	b.WriteString("| Servers | Reachable | Tools | Resource templates | Findings | Coverage warnings | CRIT | HIGH | MED | LOW |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|\n")
	b.WriteString(fmt.Sprintf("| %d | %d | %d | %d | %d | %d | %d | %d | %d | %d |\n\n",
		s.Servers, s.Connected, s.Tools, s.ResourceTemplates, s.Findings, s.CoverageWarnings, s.Critical, s.High, s.Medium, s.Low))

	for _, res := range r.Results {
		srv := res.Server
		b.WriteString(fmt.Sprintf("## %s  `grade %s`\n\n", mdText(srv.Name), mdText(res.Grade)))
		b.WriteString(fmt.Sprintf("- **Target:** %s\n", mdCode(safeTarget(res))))
		if srv.Source != "" {
			b.WriteString(fmt.Sprintf("- **Source:** %s (%s)\n", mdCode(srv.Source), mdText(srv.Client)))
		}
		b.WriteString(fmt.Sprintf("- **Connected:** %v\n", res.Connected))
		if res.ContentScanned {
			b.WriteString(fmt.Sprintf("- **Prompt/resource text inspected:** %d block(s)\n", res.ContentTextCount))
		}
		b.WriteString(fmt.Sprintf("- **Capabilities:** %s\n", capList(res.Capabilities)))
		for _, warning := range res.CoverageWarnings {
			b.WriteString(fmt.Sprintf("- **Scan coverage warning:** %s\n", mdCell(warning)))
		}
		b.WriteString("\n")

		if len(res.Findings) == 0 {
			if len(res.CoverageWarnings) > 0 {
				b.WriteString("No findings in the analyzed source; scan coverage was incomplete.\n\n")
			} else {
				b.WriteString("No issues detected.\n\n")
			}
			continue
		}
		b.WriteString("| Severity | Rule | Title | Location | Evidence | Advice |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, f := range res.Findings {
			b.WriteString(fmt.Sprintf("| %s | %s | %s | %s | %s | %s |\n",
				f.Severity, f.RuleID, mdCell(f.Title), mdCell(f.Location),
				mdCell(f.Evidence), mdCell(f.Advice)))
		}
		b.WriteString("\n")
	}
	return b.String()
}
