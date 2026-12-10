package rules

import (
	"path/filepath"
	"strconv"

	"github.com/HUA503/mcprism/internal/sast"
)

// sourceCodeRules reviews the server's own implementation when a source tree
// is present (in.Server.ProjectDir). It converts sast issues into findings so
// they flow through the same scoring, policy and reporting pipeline.
func sourceCodeRules(in Input) ([]Finding, []string) {
	dir := in.Server.ProjectDir
	if dir == "" {
		return nil, nil
	}
	var issues []sast.Issue
	var warnings []string
	if len(in.Server.ProjectFiles) > 0 {
		for _, f := range in.Server.ProjectFiles {
			found, skipped := sast.AnalyzeFileDetailed(f)
			issues = append(issues, found...)
			warnings = append(warnings, skipped...)
		}
	} else {
		analysis, err := sast.AnalyzeDetailed(dir)
		if err != nil {
			return nil, []string{"SAST could not walk the source tree; analysis may be incomplete."}
		}
		issues = analysis.Issues
		warnings = append(warnings, analysis.Warnings...)
	}
	if len(issues) == 0 {
		return nil, warnings
	}
	out := make([]Finding, 0, len(issues))
	for _, x := range issues {
		rel := x.File
		if r, e := filepath.Rel(dir, x.File); e == nil {
			rel = r
		}
		out = append(out, Finding{
			RuleID:      x.RuleID,
			Title:       x.Title,
			Severity:    Severity(x.Severity),
			OWASP:       srcOWASP[x.RuleID],
			Server:      in.Server.Name,
			Location:    rel + ":" + strconv.Itoa(x.Line),
			Evidence:    x.Code,
			Description: srcDescription[x.RuleID],
			Advice:      x.Advice,
			References:  srcReferences[x.RuleID],
		})
	}
	return out, warnings
}

var srcOWASP = map[string]string{
	"MCP801": "MCP05",
	"MCP802": "MCP02",
	"MCP803": "MCP02",
	"MCP804": "MCP05",
	"MCP805": "MCP05",
	"MCP806": "MCP01",
	"MCP807": "MCP05",
	"MCP808": "MCP01",
	"MCP809": "MCP04",
	"MCP810": "MCP02",
}

var srcDescription = map[string]string{
	"MCP801": "A tool handler passes an argument the agent controls into a process sink (Node child_process, Bun.spawn, Deno.Command, os.system, subprocess with shell=True, or Swift Process). A prompt-injected or malicious agent can choose or alter the command and run arbitrary code on the host.",
	"MCP802": "A tool handler uses an agent-controlled argument as an outbound network target (for example, a request URL, a Go net.Dial address, a Python socket destination, a Node.js net/tls connection, a Swift URLSession request or a Rust TcpStream target). This can enable server-side request forgery against cloud metadata endpoints, private services and loopback addresses.",
	"MCP803": "A tool handler uses an agent-controlled argument as a filesystem path without confining it to a base directory. Traversal sequences can read or overwrite files outside the intended folder.",
	"MCP804": "A tool handler evaluates agent-controlled input as code (eval, Function, exec). Running attacker-influenced code gives the agent execution inside the server process.",
	"MCP805": "A tool handler deserializes agent-controlled data with an unsafe loader (pickle, marshal, yaml.load without SafeLoader). Crafted data can lead to code execution or object injection.",
	"MCP806": "The server source contains a hardcoded credential. Anyone with the source or the built artifact can extract it and reuse it.",
	"MCP807": "A tool handler uses an agent-controlled argument to select a module or runtime type (for example, require(), dynamic import(), Class.forName() or Type.GetType()). The agent may load unexpected code or select a type outside the intended set.",
	"MCP808": "A Dockerfile declares an ARG or ENV whose name suggests it may carry a secret. Build arguments and image environment variables can be exposed in image metadata or the resulting container; use a BuildKit secret mount for build-time credentials and runtime secret injection for container credentials.",
	"MCP809": "A Dockerfile pulls a base image by a mutable tag or untagged name instead of an immutable digest, so the same source can build from different image contents over time. Pin the image digest and automate reviewed updates to keep receiving security fixes.",
	"MCP810": "The final container stage explicitly runs as root (UID 0), increasing the impact of an application compromise. Use a dedicated unprivileged user when the service does not need root privileges.",
}

var srcReferences = map[string][]string{
	"MCP801": {"https://cwe.mitre.org/data/definitions/78.html"},
	"MCP802": {"https://cwe.mitre.org/data/definitions/918.html"},
	"MCP803": {"https://cwe.mitre.org/data/definitions/22.html"},
	"MCP804": {"https://cwe.mitre.org/data/definitions/94.html"},
	"MCP805": {"https://cwe.mitre.org/data/definitions/502.html"},
	"MCP806": {"https://cwe.mitre.org/data/definitions/798.html"},
	"MCP807": {"https://cwe.mitre.org/data/definitions/829.html", "https://cwe.mitre.org/data/definitions/470.html"},
	"MCP808": {"https://docs.docker.com/build/building/secrets/", "https://docs.docker.com/reference/build-checks/secrets-used-in-arg-or-env/"},
	"MCP809": {"https://docs.docker.com/build/building/best-practices/#pin-base-image-versions", "https://docs.docker.com/build/building/reproducible-builds/"},
	"MCP810": {"https://docs.docker.com/build/building/best-practices/#user", "https://docs.docker.com/engine/containers/run/#user"},
}
