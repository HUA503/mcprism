package sast

import (
	"regexp"
	"strings"
)

// Ruby analysis is deliberately bounded to MCP::Tool classes and their
// conventional call methods. It tracks assignments within one handler body;
// it does not parse Ruby or follow helpers across files.
var (
	rubyMCPToolClassRe = regexp.MustCompile(`^\s*class\s+[A-Z_]\w*\s*<\s*MCP::Tool\b`)
	rubyCallDefRe      = regexp.MustCompile(`^\s*def\s+(?:self\.)?call\s*\(([^)]*)\)`)
	rubyClassSelfRe    = regexp.MustCompile(`^\s*class\s*<<\s*self\s*$`)
	rubyParamNameRe    = regexp.MustCompile(`(?:\A|,)\s*(?:\*\*?|&)?\s*([a-z_]\w*)`)
	rubyAssignRe       = regexp.MustCompile(`^\s*([a-z_]\w*)\s*(?:\|\|=|&&=|[+*/%.-]?=)\s*(.*)$`)
	rubyBacktickRe     = regexp.MustCompile("`([^`\\n]*)`")
	rubySinkRe         = regexp.MustCompile(`\b(?:Kernel\.)?(?:system|exec|spawn|` +
		`Open3\.(?:capture\w*|popen\w*|pipeline\w*)|IO\.popen|` +
		`eval|instance_eval|class_eval|` +
		`Net::HTTP\.(?:get|post|start|request)|` +
		`(?:URI\.open|open|File\.(?:open|read|write|binread|binwrite|delete|unlink)))\s*\(`)
	rubyUnsafeDeserializeRe = regexp.MustCompile(`\b(?:Marshal\.(?:load|restore)|YAML\.unsafe_load)\s*\(`)
)

type rubyHandler struct {
	params []string
	lines  []srcLine
}

func analyzeRuby(path string) []Issue {
	lines, src := readLines(path)
	if src == "" {
		return nil
	}
	var handlers []rubyHandler
	for i := 0; i < len(lines); i++ {
		if !rubyMCPToolClassRe.MatchString(lines[i].text) {
			continue
		}
		classIndent := indentOf(lines[i].text)
		classEnd := len(lines)
		for j := i + 1; j < len(lines); j++ {
			if strings.TrimSpace(lines[j].text) == "end" && indentOf(lines[j].text) <= classIndent {
				classEnd = j
				break
			}
		}
		classSelfIndent := -1
		for j := i + 1; j < classEnd; j++ {
			text := strings.TrimSpace(lines[j].text)
			if rubyClassSelfRe.MatchString(lines[j].text) {
				classSelfIndent = indentOf(lines[j].text)
				continue
			}
			match := rubyCallDefRe.FindStringSubmatch(lines[j].text)
			if match == nil {
				if text == "end" && classSelfIndent >= 0 && indentOf(lines[j].text) <= classSelfIndent {
					classSelfIndent = -1
				}
				continue
			}
			defIndent := indentOf(lines[j].text)
			// Accept self.call directly, or call inside class << self.
			if !strings.Contains(strings.TrimSpace(lines[j].text), "def self.call") && classSelfIndent < 0 {
				continue
			}
			end := j + 1
			for end < classEnd {
				if strings.TrimSpace(lines[end].text) == "end" && indentOf(lines[end].text) <= defIndent {
					break
				}
				end++
			}
			if end >= classEnd {
				continue
			}
			params := rubyParameters(match[1])
			if len(params) == 0 {
				continue
			}
			handlers = append(handlers, rubyHandler{params: params, lines: lines[j+1 : end]})
			j = end
		}
		i = classEnd
	}
	var out []Issue
	for _, handler := range handlers {
		out = append(out, scanRubyHandler(path, handler)...)
	}
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line.text), "#") {
			continue
		}
		out = append(out, lineSecretIssues(path, line)...)
	}
	return dedupIssues(out)
}

func rubyParameters(text string) []string {
	var params []string
	for _, match := range rubyParamNameRe.FindAllStringSubmatch(text, -1) {
		name := match[1]
		if name != "server_context" && name != "context" && name != "server" {
			params = append(params, name)
		}
	}
	return params
}

func scanRubyHandler(path string, handler rubyHandler) []Issue {
	tainted := make(map[string]bool, len(handler.params))
	for _, param := range handler.params {
		tainted[param] = true
	}
	exprIsTainted := func(expr string) bool {
		return rubyExpressionIsTainted(expr, tainted)
	}
	for changed := true; changed; {
		changed = false
		for _, line := range handler.lines {
			if match := rubyAssignRe.FindStringSubmatch(rubyCodeBeforeComment(line.text)); match != nil && !tainted[match[1]] && exprIsTainted(match[2]) {
				tainted[match[1]] = true
				changed = true
			}
		}
	}
	var out []Issue
	for _, line := range handler.lines {
		code := rubyCodeBeforeComment(line.text)
		for _, match := range rubyBacktickRe.FindAllStringSubmatchIndex(code, -1) {
			if match[2] < 0 || !exprIsTainted(code[match[2]:match[3]]) {
				continue
			}
			out = append(out, Issue{RuleID: "MCP801", Title: "Tool argument reaches Ruby backtick command execution", Severity: SeverityCritical, File: path, Line: line.num, Code: trimCode(line.text), Advice: "Do not interpolate tool input into a backtick command. Use a fixed executable and validate each argument against an allow-list."})
		}
		for _, match := range rubyUnsafeDeserializeRe.FindAllStringIndex(code, -1) {
			open := strings.LastIndexByte(code[match[0]:match[1]], '(') + match[0]
			close := matchClose(code, open, '(', ')')
			if close < 0 || !exprIsTainted(code[open+1:close]) {
				continue
			}
			out = append(out, Issue{RuleID: "MCP805", Title: "Unsafe deserialization of tool input", Severity: SeverityHigh, File: path, Line: line.num, Code: trimCode(line.text), Advice: "Do not deserialize agent-controlled data with Marshal or YAML.unsafe_load. Prefer JSON or another safe data format."})
		}
		for _, match := range rubySinkRe.FindAllStringIndex(code, -1) {
			open := strings.LastIndexByte(code[match[0]:match[1]], '(') + match[0]
			close := matchClose(code, open, '(', ')')
			if close < 0 {
				continue
			}
			sink := code[match[0]:match[1]]
			ruleID, title, severity, advice := "MCP803", "Tool argument reaches a Ruby filesystem operation", SeverityHigh,
				"Resolve the path against a fixed base directory and verify the normalized path remains inside it."
			if strings.Contains(sink, "eval") {
				ruleID, title, severity, advice = "MCP804", "Dynamic code execution", SeverityHigh,
					"Remove eval. Isolate any code that must run and never feed it agent-controlled input."
				if exprIsTainted(code[open+1 : close]) {
					title, severity = "Tool argument passed to dynamic code execution", SeverityCritical
				}
			} else if !exprIsTainted(code[open+1 : close]) {
				continue
			} else if strings.Contains(sink, "system") || strings.Contains(sink, "exec") || strings.Contains(sink, "spawn") || strings.Contains(sink, "Open3") || strings.Contains(sink, "IO.popen") {
				ruleID, title, severity, advice = "MCP801", "Tool argument reaches Ruby command execution", SeverityCritical,
					"Never pass tool input to shell or dynamic evaluation APIs. Use a fixed executable and validate each argument against an allow-list."
			} else if strings.Contains(sink, "Net::HTTP") || strings.Contains(sink, "URI.open") {
				ruleID, title, severity, advice = "MCP802", "Tool argument controls a Ruby network request", SeverityHigh,
					"Use a fixed destination or allow-list approved hosts, and reject private and link-local addresses after URL parsing."
			}
			out = append(out, Issue{RuleID: ruleID, Title: title, Severity: severity, File: path, Line: line.num, Code: trimCode(line.text), Advice: advice})
		}
	}
	return out
}

// rubyCodeBeforeComment removes a line comment without truncating quoted
// strings. Keeping double-quoted interpolation intact is necessary to trace
// code such as system("echo #{arguments[:command]}").
func rubyCodeBeforeComment(line string) string {
	var quote byte
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '`':
			quote = c
		case '#':
			return line[:i]
		}
	}
	return line
}

// rubyExpressionIsTainted checks identifiers in executable Ruby expressions
// and interpolation bodies, while ignoring ordinary literal text and symbols.
func rubyExpressionIsTainted(expr string, tainted map[string]bool) bool {
	for i := 0; i < len(expr); {
		if expr[i] == '\'' || expr[i] == '"' || expr[i] == '`' {
			quote := expr[i]
			i++
			for i < len(expr) {
				if expr[i] == '\\' {
					i += 2
					continue
				}
				if expr[i] == quote {
					i++
					break
				}
				if quote != '\'' && expr[i] == '#' && i+1 < len(expr) && expr[i+1] == '{' {
					close := matchClose(expr, i+1, '{', '}')
					if close < 0 {
						i += 2
						continue
					}
					if rubyExpressionIsTainted(expr[i+2:close], tainted) {
						return true
					}
					i = close + 1
					continue
				}
				i++
			}
			continue
		}
		if isRubyIdentifierStart(expr[i]) {
			start := i
			i++
			for i < len(expr) && (isRubyIdentifierStart(expr[i]) || expr[i] >= '0' && expr[i] <= '9') {
				i++
			}
			name := expr[start:i]
			if tainted[name] && (start == 0 || expr[start-1] != ':' && expr[start-1] != '.') {
				return true
			}
			continue
		}
		i++
	}
	return false
}

func isRubyIdentifierStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
