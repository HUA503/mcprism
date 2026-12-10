package rules

import (
	"regexp"
	"strings"

	"github.com/HUA503/mcprism/internal/config"
)

// configServer 是 config.Server 的简写别名。
type configServer = config.Server

var secretKeyRe = regexp.MustCompile(`(?i)(token|secret|password|passwd|api[_-]?key|private[_-]?key|credential|authorization|access[_-]?key|client[_-]?secret)`)

var liveTokenPrefixes = []string{"sk-", "ghp_", "github_pat_", "xoxb", "xoxp", "AKIA", "AIza", "glpat-", "eyJ", "gho_", "nvapi-"}

var dangerousFlags = map[string]struct {
	sev    Severity
	desc   string
	advice string
}{
	"--allow-all":                      {SeverityHigh, "The server/agent is launched with all permissions granted, removing per-action consent.", "Grant only the specific permissions required."},
	"--all-permissions":                {SeverityHigh, "All permissions are enabled at once.", "Scope permissions to individual actions."},
	"--dangerously-skip-permissions":   {SeverityCritical, "Permission checks are completely bypassed.", "Never skip permission checks; run with the minimum privilege set."},
	"--no-sandbox":                     {SeverityHigh, "The sandbox is disabled, so the process runs without isolation.", "Keep the sandbox enabled; mount only required directories."},
	"--disable-gpu-sandbox":            {SeverityHigh, "The GPU sandbox is disabled.", "Avoid disabling sandbox layers."},
	"--disable-web-security":           {SeverityHigh, "Browser web security is disabled.", "Do not disable web security outside throwaway environments."},
	"--insecure":                       {SeverityMedium, "TLS certificate verification is disabled.", "Leave certificate verification enabled; fix the root cause."},
	"--allow-running-insecure-content": {SeverityMedium, "The browser is allowed to load insecure mixed content.", "Block insecure mixed content."},
}

func staticConfigRules(in Input) []Finding {
	var f []Finding
	s := in.Server

	// 1. 环境变量中的凭据：已知 token 类型 > secret-like 变量名 > 高熵疑似
	for k, v := range s.Env {
		f = append(f, configCredentialFindings(s.Name, "env."+k, k, v, "environment")...)
	}
	for k, v := range s.Headers {
		f = append(f, configCredentialFindings(s.Name, "header."+k, k, v, "request header")...)
	}
	for _, value := range in.ConfigValues {
		f = append(f, configCredentialFindings(s.Name, value.Location, value.Key, value.Value, value.Channel)...)
	}

	// 2. 明文 HTTP
	if strings.HasPrefix(s.URL, "http://") {
		sev := SeverityMedium
		evidence := s.URL
		if hasAuthHeader(s) {
			sev = SeverityHigh
			evidence += " (request carries an Authorization header)"
		}
		f = append(f, Finding{
			RuleID: "MCP102", Title: "Cleartext HTTP transport",
			Severity: sev, OWASP: "MCP01", Server: s.Name, Evidence: evidence,
			Description: "Traffic to the server, including credentials and data, is sent over unencrypted HTTP and can be intercepted or modified on the network.",
			Advice:      "Use HTTPS or an encrypted tunnel for remote MCP servers.",
		})
	}

	// 3. 文件系统 server 被授予过宽目录
	if strings.Contains(strings.ToLower(s.Target()), "filesystem") {
		for _, a := range s.Args {
			if isOverbroadPath(a) {
				f = append(f, Finding{
					RuleID: "MCP103", Title: "Filesystem server granted a broad directory",
					Severity: SeverityHigh, OWASP: "MCP02", Server: s.Name, Evidence: "directory: " + a,
					Description: "The filesystem server is scoped to a root or home directory, giving the agent access to sensitive files such as SSH keys, credentials and configuration.",
					Advice:      "Scope the filesystem server to the smallest project-specific directory it actually needs.",
					References:  []string{"https://github.com/modelcontextprotocol/servers/tree/main/src/filesystem"},
				})
			}
		}
	}

	// 4. shell 下载并执行远程代码（含 PowerShell iwr|iex 与编码命令）
	if isShell(s.Command) {
		script := shellScript(s.Args)
		if downloadsAndExecutes(script) || hasEncodedShellCommand(s.Args) {
			f = append(f, Finding{
				RuleID: "MCP104", Title: "Remote code fetched and executed by shell",
				Severity: SeverityCritical, OWASP: "MCP05", Server: s.Name, Evidence: script,
				Description: "The configuration runs a shell that downloads content from a remote URL and pipes it to an interpreter (curl|sh or PowerShell iwr|iex style), or runs a base64-encoded command — arbitrary code execution with no integrity verification.",
				Advice:      "Avoid curl|sh and iwr|iex; vendor the script, verify a checksum or signature, and pin the exact version over HTTPS. Never run opaque -EncodedCommand payloads.",
			})
		}
	}

	// 5. 宽松 / 不安全标志
	for _, a := range s.Args {
		if d, ok := dangerousFlags[strings.ToLower(a)]; ok {
			f = append(f, Finding{
				RuleID: "MCP105", Title: "Sandbox or permission checks disabled",
				Severity: d.sev, OWASP: "MCP02", Server: s.Name, Evidence: "flag: " + a,
				Description: d.desc,
				Advice:      d.advice,
			})
		}
	}

	// 6. 远程包未固定版本
	if isFetcher(s.Command) {
		pkg, pinned := extractPackage(s.Args)
		if pkg != "" && !pinned {
			f = append(f, Finding{
				RuleID: "MCP106", Title: "Server package not pinned to a version",
				Severity: SeverityMedium, OWASP: "MCP04", Server: s.Name, Evidence: "package: " + pkg,
				Description: "The server is launched from an unpinned package, so the newest code is fetched on each run. A publisher can change behavior after you approved the server (rug pull).",
				Advice:      "Pin an exact version (name@version for npm, name==version for Python) and upgrade deliberately.",
			})
		}
	}

	// 7. No static credential is visible in the config (informational only).
	// MCP clients may manage OAuth sessions outside this file, and servers may
	// use credential headers such as X-API-Key instead of Authorization.
	if isRemote(s) && !hasCredentialHeader(s) && !envHasToken(s.Env) {
		f = append(f, Finding{
			RuleID: "MCP107", Title: "No static authentication credential found in remote config",
			Severity: SeverityInfo, OWASP: "MCP07", Server: s.Name, Evidence: s.URL,
			Description: "No Authorization header or credential-looking custom header is present in this config. Some MCP clients manage OAuth sessions outside the config file, so this finding does not prove the endpoint accepts anonymous access.",
			Advice:      "Check whether the MCP client supplies OAuth or other credentials outside this file. If the endpoint is private, verify that the client enforces authentication; suppress this informational finding when public access is intentional.",
		})
	}
	return f
}

func configCredentialFindings(server, location, key, value, channel string) []Finding {
	if value == "" || isVarReference(value) || isPlaceholder(value) {
		return nil
	}
	token := strings.TrimSpace(value)
	for _, prefix := range []string{"Bearer ", "Basic "} {
		if strings.HasPrefix(strings.ToLower(token), strings.ToLower(prefix)) {
			token = strings.TrimSpace(token[len(prefix):])
			break
		}
	}
	if kind, ok := detectKnownToken(token); ok {
		return []Finding{{
			RuleID: "MCP101", Title: "Known credential type embedded in configuration",
			Severity: SeverityCritical, OWASP: "MCP01", Server: server, Location: location,
			Evidence:    key + "=" + maskSecret(value) + " (" + kind + ")",
			Description: "A recognizable credential is embedded in the configuration and placed in a " + channel + ". The server or anyone with access to the configuration can read and use it.",
			Advice:      "Reference the secret from an environment variable or secret manager instead of hardcoding it; rotate any credential that was committed.",
			References:  []string{"https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/"},
		}}
	}
	if secretKeyRe.MatchString(key) {
		return []Finding{{
			RuleID: "MCP101", Title: "Long-lived credential embedded in configuration",
			Severity: SeverityHigh, OWASP: "MCP01", Server: server, Location: location,
			Evidence:    key + "=" + maskSecret(value),
			Description: "A secret is embedded in the configuration and placed in a " + channel + ". The server or anyone with access to the configuration can read and use it.",
			Advice:      "Reference the secret from an environment variable or secret manager instead of hardcoding it; rotate any credential that was committed.",
			References:  []string{"https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications/"},
		}}
	}
	if len(value) >= 20 && shannonEntropy(value) >= 4.5 {
		return []Finding{{
			RuleID: "MCP108", Title: "High-entropy value that may be a secret",
			Severity: SeverityMedium, OWASP: "MCP01", Server: server, Location: location,
			Evidence:    key + "=" + maskSecret(value),
			Description: "The value has high character entropy, which is typical of generated credentials or API keys, even though the configuration key does not advertise it.",
			Advice:      "Check whether this is a secret and, if so, move it to a secret manager and rotate it. Non-sensitive values can be suppressed with a documented reason.",
		}}
	}
	return nil
}

// ---------- helpers ----------

func isVarReference(v string) bool {
	v = strings.TrimSpace(v)
	for _, prefix := range []string{"Bearer ", "Basic "} {
		if strings.HasPrefix(strings.ToLower(v), strings.ToLower(prefix)) {
			v = strings.TrimSpace(v[len(prefix):])
			break
		}
	}
	return strings.HasPrefix(v, "${") && strings.HasSuffix(v, "}") ||
		strings.HasPrefix(v, "{{") && strings.HasSuffix(v, "}}") ||
		strings.HasPrefix(v, "$")
}

func isPlaceholder(v string) bool {
	l := strings.ToLower(v)
	for _, p := range []string{"your-", "changeme", "example", "replace", "xxxx", "todo", "<"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

func looksLikeLiveToken(v string) bool {
	for _, p := range liveTokenPrefixes {
		if strings.HasPrefix(v, p) {
			return true
		}
	}
	return false
}

func maskSecret(v string) string {
	if len(v) <= 8 {
		return strings.Repeat("*", len(v))
	}
	return v[:4] + strings.Repeat("*", 6) + v[len(v)-2:]
}

func hasAuthHeader(s *configServer) bool {
	for k := range s.Headers {
		if strings.EqualFold(k, "authorization") {
			return true
		}
	}
	return false
}

func hasCredentialHeader(s *configServer) bool {
	for k, v := range s.Headers {
		if strings.TrimSpace(v) != "" && secretKeyRe.MatchString(k) {
			return true
		}
	}
	return false
}

func isOverbroadPath(a string) bool {
	// Normalize Windows separators and case so a Linux CI can still flag a
	// Windows-shaped config (C:\, C:\Users, %USERPROFILE%).
	n := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(a), "\\", "/"))
	switch n {
	case "/", "/home", "/root", "/users", "/etc", "/usr", "/var",
		"~", "$home", "$homepath", "/home/user", "/users/shared",
		"%userprofile%", "%homepath%", "c:/users":
		return true
	}
	// A drive root such as C:\ or C:/ grants the whole volume.
	if winDriveRootRe.MatchString(n) {
		return true
	}
	return false
}

var winDriveRootRe = regexp.MustCompile(`^[a-z]:/?$`)

// baseNameCross returns the lowercased executable base name treating both /
// and \ as separators, so Windows commands are recognized when the scan runs
// on Linux/macOS and vice versa. Extensions used on Windows are stripped.
func baseNameCross(cmd string) string {
	p := strings.ToLower(strings.ReplaceAll(cmd, "\\", "/"))
	if i := strings.LastIndex(p, "/"); i >= 0 {
		p = p[i+1:]
	}
	for _, ext := range []string{".exe", ".cmd", ".bat", ".com"} {
		p = strings.TrimSuffix(p, ext)
	}
	return p
}

func isShell(cmd string) bool {
	switch baseNameCross(cmd) {
	case "bash", "sh", "zsh", "ash", "dash", "ksh", "fish", "tcsh", "csh",
		"powershell", "pwsh", "windows-powershell", "cmd":
		return true
	}
	return false
}

// shellFlags are the argument forms that introduce an inline command across
// POSIX shells and PowerShell.
var shellCommandFlags = map[string]bool{
	"-c": true, "-command": true, "--command": true, "/c": true, "/k": true,
}

// encodedShellFlags mark an obfuscated, base64-encoded command that cannot be
// inspected as text.
var encodedShellFlags = map[string]bool{
	"-enc": true, "-encodedcommand": true, "/e": true, "/encodedcommand": true,
}

func shellScript(args []string) string {
	for i, a := range args {
		la := strings.ToLower(a)
		if shellCommandFlags[la] && i+1 < len(args) {
			return strings.Join(args[i+1:], " ")
		}
	}
	return strings.Join(args, " ")
}

func hasEncodedShellCommand(args []string) bool {
	for _, a := range args {
		if encodedShellFlags[strings.ToLower(a)] {
			return true
		}
	}
	return false
}

func downloadsAndExecutes(script string) bool {
	l := strings.ToLower(script)
	fetches := strings.Contains(l, "curl") || strings.Contains(l, "wget") ||
		strings.Contains(l, "iwr ") || strings.Contains(l, "invoke-webrequest") ||
		strings.Contains(l, "irm ") || strings.Contains(l, "invoke-restmethod")
	executes := strings.Contains(l, "| sh") || strings.Contains(l, "|sh") ||
		strings.Contains(l, "| bash") || strings.Contains(l, "|bash") ||
		strings.Contains(l, "| zsh") || strings.Contains(l, "eval ") ||
		strings.Contains(l, "|$sh") || strings.Contains(l, "| $") ||
		strings.Contains(l, "| iex") || strings.Contains(l, "|iex") ||
		strings.Contains(l, "iex(") || strings.Contains(l, "invoke-expression")
	return fetches && executes
}

func isFetcher(cmd string) bool {
	switch baseNameCross(cmd) {
	case "npx", "npm", "bunx", "uvx", "pipx", "pnpm", "yarn", "deno", "dnx":
		return true
	}
	return false
}

func extractPackage(args []string) (string, bool) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") || a == "" {
			continue
		}
		// 跳过明显的路径
		if strings.HasPrefix(a, "/") || strings.HasPrefix(a, "./") {
			continue
		}
		return a, isPinned(a)
	}
	return "", false
}

// exactVersionRe matches an exact x.y.z (optionally v-prefixed, with a
// prerelease/build suffix). Ranges (^, ~, *), partial versions (1.2) and
// floating tags (latest, next, main) do not match.
var exactVersionRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$`)

// versionPart extracts the version specifier after the last npm "@" or a
// Python "==". A leading scoped "@" (e.g. @scope/pkg with no version) is not
// treated as a separator.
func versionPart(pkg string) string {
	if i := strings.Index(pkg, "=="); i >= 0 {
		return strings.TrimPrefix(pkg[i+2:], "=")
	}
	if i := strings.LastIndex(pkg, "@"); i > 0 {
		return pkg[i+1:]
	}
	return ""
}

func isPinned(pkg string) bool {
	ver := strings.TrimSpace(versionPart(pkg))
	if ver == "" {
		return false
	}
	return exactVersionRe.MatchString(ver)
}

func isRemote(s *configServer) bool {
	return s.Transport == "http" || s.Transport == "sse"
}

func envHasToken(env map[string]string) bool {
	for k := range env {
		if secretKeyRe.MatchString(k) {
			return true
		}
	}
	return false
}
