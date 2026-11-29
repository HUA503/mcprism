package sast

import (
	"regexp"
	"strconv"
	"strings"
)

// Swift analysis recognizes tool-call closures registered with the official
// MCP Swift SDK's Server.withMethodHandler(CallTool.self) API. It is a bounded
// lexical pass: it does not type-check Swift or resolve helpers across files.
var (
	swiftToolHandlerRe = regexp.MustCompile(`\.\s*withMethodHandler\s*\(\s*CallTool\s*\.\s*self\s*\)\s*\{\s*([A-Za-z_][A-Za-z0-9_]*)\s+in\b`)
	swiftFunctionRe    = regexp.MustCompile(`(?s)\bfunc\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]+>\s*)?\(([^()]*)\)\s*(?:(?:async|throws|rethrows)\s*)*(?:->\s*[^{}]+)?\{`)
	swiftCallRe        = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	swiftLetVarRe      = regexp.MustCompile(`\b(?:let|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?\s*=\s*([^\n;]+)`)
	swiftPropAssignRe  = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(arguments|executableURL)\s*=\s*([^\n;]+)`)
	swiftProcessRe     = regexp.MustCompile(`\bProcess\s*\(`)
	swiftRunRe         = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*run\s*\(`)
	swiftNetCallRe     = regexp.MustCompile(`\b(?:data\s*\(\s*(?:from|for)\s*:|upload\s*\(\s*for\s*:|download\s*\(\s*for\s*:)`)
	swiftFileCallRe    = regexp.MustCompile(`(?:\b(?:Data|String)\s*\(\s*(?:contentsOf|contentsOfFile)\s*:|\bFileHandle\s*\(\s*for(?:Reading|Writing)AtPath\s*:|\bFileHandle\s*\(\s*for(?:Reading|Writing)From\s*:|\b(?:contents|createFile|removeItem|attributesOfItem|fileExists|createDirectory|contentsOfDirectory)\s*\(\s*at(?:Path)?\s*:|\b(?:open|fopen)\s*\()`)
	swiftSystemCallRe  = regexp.MustCompile(`\b(?:system|popen|execv|execve|posix_spawn)\s*\(`)
)

const maxSwiftHelperDepth = 8

type swiftFunction struct {
	name      string
	params    []string
	body      string
	startLine int
}

type swiftHandler struct {
	name      string
	request   string
	seeded    map[string]bool
	body      string
	startLine int
	depth     int
}

func analyzeSwift(path string) []Issue {
	lines, src := readLines(path)
	if src == "" {
		return nil
	}
	code := maskSwiftNonCode(src)
	var out []Issue
	for _, line := range maskedLines(lines, maskSwiftComments) {
		out = append(out, lineSecretIssues(path, line)...)
	}
	functions := extractSwiftFunctions(code)
	var queue []swiftHandler
	for _, match := range swiftToolHandlerRe.FindAllStringSubmatchIndex(code, -1) {
		param := code[match[2]:match[3]]
		open := strings.LastIndexByte(code[match[0]:match[1]], '{') + match[0]
		close := matchClose(code, open, '{', '}')
		if close < 0 {
			continue
		}
		bodyStart := open + 1
		body := code[bodyStart:close]
		baseLine := strings.Count(src[:bodyStart], "\n") + 1
		queue = append(queue, swiftHandler{
			name: "tool@" + strconv.Itoa(baseLine), request: param,
			body: body, startLine: baseLine,
		})
	}
	seen := map[string]bool{}
	for head := 0; head < len(queue); head++ {
		handler := queue[head]
		key := handler.name + "::" + javaTaintKey(handler.name, handler.seeded)
		if seen[key] {
			continue
		}
		seen[key] = true
		issues, helpers := scanSwiftToolBody(path, lines, handler, functions)
		out = append(out, issues...)
		queue = append(queue, helpers...)
	}
	return dedupIssues(out)
}

func extractSwiftFunctions(code string) map[string]swiftFunction {
	functions := map[string]swiftFunction{}
	counts := map[string]int{}
	ambiguous := map[string]bool{}
	for _, match := range swiftFunctionRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[match[2]:match[3]]
		counts[name]++
		if counts[name] > 1 {
			delete(functions, name)
			ambiguous[name] = true
			continue
		}
		if ambiguous[name] {
			continue
		}
		open := strings.LastIndexByte(code[match[0]:match[1]], '{') + match[0]
		close := matchClose(code, open, '{', '}')
		if close < 0 {
			continue
		}
		functions[name] = swiftFunction{
			name: name, params: swiftParameterNames(code[match[4]:match[5]]),
			body: code[open+1 : close], startLine: strings.Count(code[:open+1], "\n") + 1,
		}
	}
	return functions
}

func swiftParameterNames(text string) []string {
	var names []string
	for _, param := range splitJavaTopLevel(text) {
		declaration := strings.TrimSpace(strings.SplitN(param, "=", 2)[0])
		if colon := strings.IndexByte(declaration, ':'); colon >= 0 {
			declaration = declaration[:colon]
		}
		ids := regexp.MustCompile(`[A-Za-z_][A-Za-z0-9_]*`).FindAllString(declaration, -1)
		if len(ids) != 0 {
			names = append(names, ids[len(ids)-1])
		}
	}
	return names
}

func scanSwiftToolBody(path string, lines []srcLine, handler swiftHandler, functions map[string]swiftFunction) ([]Issue, []swiftHandler) {
	body := handler.body
	tainted := map[string]bool{}
	for name := range handler.seeded {
		tainted[name] = true
	}
	var source *regexp.Regexp
	if handler.request != "" {
		source = regexp.MustCompile(`\b` + regexp.QuoteMeta(handler.request) + `\s*\.\s*arguments\b`)
	}
	exprIsTainted := func(expr string) bool {
		if source != nil && source.MatchString(expr) {
			return true
		}
		for name := range tainted {
			if regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\b`).MatchString(expr) {
				return true
			}
		}
		return false
	}
	for changed := true; changed; {
		changed = false
		for _, match := range swiftLetVarRe.FindAllStringSubmatch(body, -1) {
			if !tainted[match[1]] && exprIsTainted(match[2]) {
				tainted[match[1]] = true
				changed = true
			}
		}
	}
	lineAt := func(offset int) int { return handler.startLine + strings.Count(body[:offset], "\n") }
	codeAt := func(line int) string {
		if line > 0 && line <= len(lines) {
			return trimCode(lines[line-1].text)
		}
		return ""
	}
	var out []Issue
	var helpers []swiftHandler
	addSink := func(pattern *regexp.Regexp, ruleID, title string, severity Severity, advice string) {
		for _, match := range pattern.FindAllStringIndex(body, -1) {
			open := strings.LastIndexByte(body[match[0]:match[1]], '(')
			if open < 0 {
				continue
			}
			open += match[0]
			close := matchClose(body, open, '(', ')')
			if close < 0 || !exprIsTainted(body[open+1:close]) {
				continue
			}
			line := lineAt(match[0])
			out = append(out, Issue{RuleID: ruleID, Title: title, Severity: severity, File: path, Line: line, Code: codeAt(line), Advice: advice})
		}
	}

	// Foundation.Process takes executable and arguments through mutable
	// properties, so pair tainted assignments with run() on that same object.
	processVars := map[string]bool{}
	for _, match := range swiftLetVarRe.FindAllStringSubmatch(body, -1) {
		if swiftProcessRe.MatchString(match[2]) {
			processVars[match[1]] = true
		}
	}
	processInputs := map[string]bool{}
	for _, match := range swiftPropAssignRe.FindAllStringSubmatchIndex(body, -1) {
		variable, expr := body[match[2]:match[3]], body[match[6]:match[7]]
		if processVars[variable] && exprIsTainted(expr) {
			processInputs[variable] = true
		}
	}
	for _, match := range swiftRunRe.FindAllStringSubmatchIndex(body, -1) {
		variable := body[match[2]:match[3]]
		if !processVars[variable] || !processInputs[variable] {
			continue
		}
		line := lineAt(match[0])
		out = append(out, Issue{RuleID: "MCP801", Title: "Tool argument reaches Swift process execution", Severity: SeverityCritical, File: path, Line: line, Code: codeAt(line), Advice: "Use a fixed executable and validate each argument against an allow-list before launching a process."})
	}
	for _, match := range swiftProcessRe.FindAllStringIndex(body, -1) {
		open := strings.LastIndexByte(body[match[0]:match[1]], '(') + match[0]
		close := matchClose(body, open, '(', ')')
		if close >= 0 && exprIsTainted(body[open+1:close]) {
			line := lineAt(match[0])
			out = append(out, Issue{RuleID: "MCP801", Title: "Tool argument reaches Swift process execution", Severity: SeverityCritical, File: path, Line: line, Code: codeAt(line), Advice: "Use a fixed executable and validate each argument against an allow-list before launching a process."})
		}
	}
	addSink(swiftSystemCallRe, "MCP801", "Tool argument reaches Swift process execution", SeverityCritical,
		"Do not pass tool arguments to shell or process APIs. Use a fixed executable and validate each argument against an allow-list.")

	// Report a network target only when it reaches a URLSession request method.
	addSink(swiftNetCallRe, "MCP802", "Tool argument controls a Swift network request", SeverityHigh,
		"Use a fixed destination or allow-list approved hosts, and reject private and link-local addresses after URL parsing.")
	addSink(swiftFileCallRe, "MCP803", "Tool argument reaches a Swift filesystem path", SeverityHigh,
		"Resolve the path against a fixed base directory and verify the normalized path remains inside that directory.")
	if handler.depth < maxSwiftHelperDepth {
		for _, match := range swiftCallRe.FindAllStringSubmatchIndex(body, -1) {
			name := body[match[2]:match[3]]
			function, ok := functions[name]
			if !ok || len(function.params) == 0 {
				continue
			}
			open := strings.LastIndexByte(body[match[0]:match[1]], '(') + match[0]
			close := matchClose(body, open, '(', ')')
			if close < 0 {
				continue
			}
			args := splitJavaTopLevel(body[open+1 : close])
			if len(args) != len(function.params) {
				continue
			}
			seeded := map[string]bool{}
			for i, arg := range args {
				if exprIsTainted(arg) {
					seeded[function.params[i]] = true
				}
			}
			if len(seeded) == 0 {
				continue
			}
			helpers = append(helpers, swiftHandler{
				name: function.name, seeded: seeded, body: function.body,
				startLine: function.startLine, depth: handler.depth + 1,
			})
		}
	}
	return out, helpers
}

// maskSwiftNonCode preserves offsets and line numbers while hiding comments
// and string literals before delimiter matching. String interpolation is
// intentionally opaque in this lightweight pass.
func maskSwiftNonCode(src string) string {
	return maskSwift(src, true)
}

// maskSwiftComments retains strings so secret assignments stay visible while
// excluding comments from MCP806 matching.
func maskSwiftComments(src string) string {
	return maskSwift(src, false)
}

func maskSwift(src string, hideStrings bool) string {
	b := []byte(src)
	mask := func(i int) {
		if b[i] != '\n' && b[i] != '\r' {
			b[i] = ' '
		}
	}
	for i := 0; i < len(b); {
		if i+1 < len(b) && b[i] == '/' && b[i+1] == '/' {
			for i < len(b) && b[i] != '\n' {
				mask(i)
				i++
			}
			continue
		}
		if i+1 < len(b) && b[i] == '/' && b[i+1] == '*' {
			depth := 1
			mask(i)
			mask(i + 1)
			i += 2
			for i < len(b) && depth > 0 {
				if i+1 < len(b) && b[i] == '/' && b[i+1] == '*' {
					depth++
					mask(i)
					mask(i + 1)
					i += 2
				} else if i+1 < len(b) && b[i] == '*' && b[i+1] == '/' {
					depth--
					mask(i)
					mask(i + 1)
					i += 2
				} else {
					mask(i)
					i++
				}
			}
			continue
		}
		if b[i] != '"' {
			i++
			continue
		}
		start := i
		hashes := 0
		for start-hashes-1 >= 0 && b[start-hashes-1] == '#' {
			hashes++
		}
		quotes := 1
		if i+2 < len(b) && b[i+1] == '"' && b[i+2] == '"' {
			quotes = 3
		}
		if hideStrings {
			for j := 0; j < hashes; j++ {
				mask(i - hashes + j)
			}
			for j := 0; j < quotes; j++ {
				mask(i + j)
			}
		}
		i += quotes
		for i < len(b) {
			if b[i] == '\\' && hashes == 0 && i+1 < len(b) {
				if hideStrings {
					mask(i)
					mask(i + 1)
				}
				i += 2
				continue
			}
			if b[i] == '"' {
				match := true
				for j := 1; j < quotes; j++ {
					if i+j >= len(b) || b[i+j] != '"' {
						match = false
						break
					}
				}
				if match {
					end := i + quotes
					for j := 0; j < hashes; j++ {
						if end+j >= len(b) || b[end+j] != '#' {
							match = false
							break
						}
					}
					if match {
						if hideStrings {
							for j := 0; j < quotes+hashes; j++ {
								mask(i + j)
							}
						}
						i += quotes + hashes
						break
					}
				}
			}
			if hideStrings {
				mask(i)
			}
			i++
		}
	}
	return string(b)
}
