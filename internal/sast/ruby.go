package sast

import (
	"regexp"
	"strings"
)

// Ruby analysis is deliberately bounded to MCP::Tool classes and their
// conventional call methods. It tracks assignments and direct same-class
// helper calls; it does not parse Ruby or resolve cross-file methods.
var (
	rubyMCPToolClassRe = regexp.MustCompile(`^\s*class\s+[A-Z_]\w*\s*<\s*MCP::Tool\b`)
	rubyMethodDefRe    = regexp.MustCompile(`^\s*def\s+(?:(self)\.)?([a-z_]\w*[!?=]?)\s*\(([^)]*)\)`)
	rubyClassSelfRe    = regexp.MustCompile(`^\s*class\s*<<\s*self\s*$`)
	rubyFormalParamRe  = regexp.MustCompile(`^\s*(\*\*?|&)?\s*([a-z_]\w*)`)
	rubyNamedArgRe     = regexp.MustCompile(`^\s*([a-z_]\w*)\s*:\s*(.*)$`)
	rubyHelperCallRe   = regexp.MustCompile(`\b([a-z_]\w*[!?]?)\s*\(`)
	rubyAssignRe       = regexp.MustCompile(`^\s*([a-z_]\w*)\s*(?:\|\|=|&&=|[+*/%.-]?=)\s*(.*)$`)
	rubyBacktickRe     = regexp.MustCompile("`([^`\\n]*)`")
	rubySinkRe         = regexp.MustCompile(`\b(?:Kernel\.)?(?:system|exec|spawn|` +
		`Open3\.(?:capture\w*|popen\w*|pipeline\w*)|IO\.popen|` +
		`eval|instance_eval|class_eval|` +
		`Net::HTTP\.(?:get|post|start|request)|` +
		`(?:URI\.open|open|File\.(?:open|read|write|binread|binwrite|delete|unlink)))\s*\(`)
	rubyBareSinkRe = regexp.MustCompile(`\b((?:Kernel\.)?(?:system|exec|spawn|` +
		`Open3\.(?:capture\w*|popen\w*|pipeline\w*)|IO\.popen|` +
		`eval|instance_eval|class_eval|` +
		`Net::HTTP\.(?:get|post|start|request)|` +
		`(?:URI\.open|open|File\.(?:open|read|write|binread|binwrite|delete|unlink))))\s+(.+)$`)
	rubyUnsafeDeserializeRe     = regexp.MustCompile(`\b(?:Marshal\.(?:load|restore)|YAML\.unsafe_load)\s*\(`)
	rubyUnsafeDeserializeBareRe = regexp.MustCompile(`\b(?:Marshal\.(?:load|restore)|YAML\.unsafe_load)\s+(.+)$`)
)

const (
	maxRubyHelperDepth  = 8
	maxRubyHelperStates = 64
	maxRubyMethods      = 256
)

type rubyParameter struct {
	name     string
	keyword  bool
	variadic bool
}

type rubyHandler struct {
	name          string
	singleton     bool
	params        []rubyParameter
	taintedParams []string
	taintOverride bool
	lines         []srcLine
}

func analyzeRuby(path string) []Issue {
	issues, _ := analyzeRubyDetailed(path)
	return issues
}

func analyzeRubyDetailed(path string) ([]Issue, bool) {
	lines, src := readLines(path)
	if src == "" {
		return nil, false
	}
	var out []Issue
	limited := false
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
		var methods []rubyHandler
		for j := i + 1; j < classEnd; j++ {
			text := strings.TrimSpace(lines[j].text)
			if rubyClassSelfRe.MatchString(lines[j].text) {
				classSelfIndent = indentOf(lines[j].text)
				continue
			}
			match := rubyMethodDefRe.FindStringSubmatch(lines[j].text)
			if match == nil {
				if text == "end" && classSelfIndent >= 0 && indentOf(lines[j].text) <= classSelfIndent {
					classSelfIndent = -1
				}
				continue
			}
			defIndent := indentOf(lines[j].text)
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
			params := rubyFormalParameters(match[3])
			methods = append(methods, rubyHandler{
				name: match[2], singleton: match[1] != "" || classSelfIndent >= 0,
				params: params, lines: lines[j+1 : end],
			})
			j = end
		}
		helperMethods, indexLimited := indexRubyMethods(methods)
		hasCallHandler := false
		for _, method := range methods {
			if method.name != "call" {
				continue
			}
			hasCallHandler = true
			handler := method
			handler.taintOverride = true
			handler.taintedParams = rubyToolInputParameters(method.params)
			issues, handlerLimited := scanRubyHandlerGraph(path, handler, helperMethods)
			out = append(out, issues...)
			limited = limited || handlerLimited
		}
		limited = limited || indexLimited && hasCallHandler
		i = classEnd
	}
	for _, line := range lines {
		if strings.HasPrefix(strings.TrimSpace(line.text), "#") {
			continue
		}
		out = append(out, lineSecretIssues(path, line)...)
	}
	return dedupIssues(out), limited
}

func rubyFormalParameters(text string) []rubyParameter {
	var params []rubyParameter
	for _, item := range splitCallArgs(text) {
		if match := rubyFormalParamRe.FindStringSubmatch(item); match != nil {
			params = append(params, rubyParameter{
				name: match[2], keyword: strings.Contains(item, ":"), variadic: match[1] != "",
			})
		} else {
			params = append(params, rubyParameter{})
		}
	}
	return params
}

func rubyToolInputParameters(params []rubyParameter) []string {
	var sources []string
	for _, param := range params {
		if param.name != "" && param.name != "server_context" && param.name != "context" && param.name != "server" {
			sources = append(sources, param.name)
		}
	}
	return sources
}

func rubyMethodKey(method rubyHandler) string {
	scope := "instance:"
	if method.singleton {
		scope = "class:"
	}
	return scope + method.name
}

func indexRubyMethods(methods []rubyHandler) (map[string]rubyHandler, bool) {
	indexed := map[string]rubyHandler{}
	ambiguous := map[string]bool{}
	limited := len(methods) > maxRubyMethods
	if limited {
		methods = methods[:maxRubyMethods]
	}
	for _, method := range methods {
		key := rubyMethodKey(method)
		if _, exists := indexed[key]; exists {
			delete(indexed, key)
			ambiguous[key] = true
			continue
		}
		if !ambiguous[key] {
			indexed[key] = method
		}
	}
	return indexed, limited
}

func scanRubyHandler(path string, handler rubyHandler) []Issue {
	tainted := make(map[string]bool, len(handler.params))
	if handler.taintOverride {
		for _, param := range handler.taintedParams {
			tainted[param] = true
		}
	} else {
		for _, param := range handler.params {
			if param.name != "" {
				tainted[param.name] = true
			}
		}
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
			if !rubyCallIsExecutable(code, match[0]) {
				continue
			}
			open := strings.LastIndexByte(code[match[0]:match[1]], '(') + match[0]
			close := matchClose(code, open, '(', ')')
			if close < 0 || !exprIsTainted(code[open+1:close]) {
				continue
			}
			out = append(out, Issue{RuleID: "MCP805", Title: "Unsafe deserialization of tool input", Severity: SeverityHigh, File: path, Line: line.num, Code: trimCode(line.text), Advice: "Do not deserialize agent-controlled data with Marshal or YAML.unsafe_load. Prefer JSON or another safe data format."})
		}
		for _, match := range rubyUnsafeDeserializeBareRe.FindAllStringSubmatchIndex(code, -1) {
			if !rubyCallIsExecutable(code, match[0]) || strings.TrimSpace(code[match[2]:match[3]]) == "" || !exprIsTainted(code[match[2]:match[3]]) {
				continue
			}
			out = append(out, Issue{RuleID: "MCP805", Title: "Unsafe deserialization of tool input", Severity: SeverityHigh, File: path, Line: line.num, Code: trimCode(line.text), Advice: "Do not deserialize agent-controlled data with Marshal or YAML.unsafe_load. Prefer JSON or another safe data format."})
		}
		for _, match := range rubySinkRe.FindAllStringIndex(code, -1) {
			if !rubyCallIsExecutable(code, match[0]) {
				continue
			}
			open := strings.LastIndexByte(code[match[0]:match[1]], '(') + match[0]
			close := matchClose(code, open, '(', ')')
			if close < 0 {
				continue
			}
			sink := strings.TrimSpace(strings.TrimSuffix(code[match[0]:match[1]], "("))
			if issue := rubySinkIssue(path, line, sink, code[open+1:close], tainted); issue != nil {
				out = append(out, *issue)
			}
		}
		for _, match := range rubyBareSinkRe.FindAllStringSubmatchIndex(code, -1) {
			if !rubyCallIsExecutable(code, match[0]) {
				continue
			}
			args := strings.TrimSpace(code[match[4]:match[5]])
			sink := code[match[2]:match[3]]
			assignment := rubyAssignRe.FindStringSubmatch(code)
			if args == "" || strings.HasPrefix(args, "(") ||
				(assignment != nil && strings.TrimPrefix(sink, "Kernel.") == assignment[1]) {
				continue
			}
			if issue := rubySinkIssue(path, line, sink, args, tainted); issue != nil {
				out = append(out, *issue)
			}
		}
	}
	return out
}

func rubySinkIssue(path string, line srcLine, sink, args string, tainted map[string]bool) *Issue {
	ruleID, title, severity, advice := "MCP803", "Tool argument reaches a Ruby filesystem operation", SeverityHigh,
		"Resolve the path against a fixed base directory and verify the normalized path remains inside it."
	if strings.Contains(sink, "eval") {
		ruleID, title, severity, advice = "MCP804", "Dynamic code execution", SeverityHigh,
			"Remove eval. Isolate any code that must run and never feed it agent-controlled input."
		if rubyExpressionIsTainted(args, tainted) {
			title, severity = "Tool argument passed to dynamic code execution", SeverityCritical
		}
	} else if !rubyExpressionIsTainted(args, tainted) {
		return nil
	} else if strings.Contains(sink, "system") || strings.Contains(sink, "exec") || strings.Contains(sink, "spawn") || strings.Contains(sink, "Open3") || strings.Contains(sink, "IO.popen") {
		ruleID, title, severity, advice = "MCP801", "Tool argument reaches Ruby command execution", SeverityCritical,
			"Never pass tool input to shell or dynamic evaluation APIs. Use a fixed executable and validate each argument against an allow-list."
	} else if strings.Contains(sink, "Net::HTTP") || strings.Contains(sink, "URI.open") {
		ruleID, title, severity, advice = "MCP802", "Tool argument controls a Ruby network request", SeverityHigh,
			"Use a fixed destination or allow-list approved hosts, and reject private and link-local addresses after URL parsing."
	}
	return &Issue{RuleID: ruleID, Title: title, Severity: severity, File: path, Line: line.num, Code: trimCode(line.text), Advice: advice}
}

func scanRubyHandlerGraph(path string, entry rubyHandler, methods map[string]rubyHandler) ([]Issue, bool) {
	type state struct {
		method rubyHandler
		taint  []string
		depth  int
	}
	stateKey := func(method rubyHandler, taint []string) string {
		return rubyMethodKey(method) + ":" + strings.Join(taint, ",")
	}
	start := entry.taintedParams
	queue := []state{{method: entry, taint: start}}
	seen := map[string]bool{stateKey(entry, start): true}
	var out []Issue
	limited := false
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		handler := current.method
		handler.taintOverride = true
		handler.taintedParams = current.taint
		out = append(out, scanRubyHandler(path, handler)...)
		if current.depth >= maxRubyHelperDepth {
			if rubyHandlerHasHelperCall(handler, methods) {
				limited = true
			}
			continue
		}
		tainted := make(map[string]bool, len(current.taint))
		for _, name := range current.taint {
			tainted[name] = true
		}
		for _, line := range handler.lines {
			code := rubyCodeBeforeComment(line.text)
			for _, call := range rubyHelperCallRe.FindAllStringSubmatchIndex(code, -1) {
				name := code[call[2]:call[3]]
				callee, ok := methods["instance:"+name]
				if !ok || !rubyCallIsExecutable(code, call[0]) {
					continue
				}
				open := call[1]
				close := matchClose(code, open, '(', ')')
				if close < 0 {
					continue
				}
				callTaint := rubyCallTaintedParameters(code[open+1:close], callee.params, tainted)
				if len(callTaint) == 0 {
					continue
				}
				nextKey := stateKey(callee, callTaint)
				if seen[nextKey] {
					continue
				}
				if len(seen) >= maxRubyHelperStates {
					limited = true
					continue
				}
				seen[nextKey] = true
				queue = append(queue, state{method: callee, taint: callTaint, depth: current.depth + 1})
			}
		}
	}
	return out, limited
}

func rubyHandlerHasHelperCall(handler rubyHandler, methods map[string]rubyHandler) bool {
	for _, line := range handler.lines {
		code := rubyCodeBeforeComment(line.text)
		for _, call := range rubyHelperCallRe.FindAllStringSubmatchIndex(code, -1) {
			if _, ok := methods["instance:"+code[call[2]:call[3]]]; ok && rubyCallIsExecutable(code, call[0]) {
				return true
			}
		}
	}
	return false
}

func rubyCallIsExecutable(code string, at int) bool {
	if at > 0 && (code[at-1] == '.' || code[at-1] == ':' || code[at-1] == '@' || code[at-1] == '$' || isRubyIdentifierStart(code[at-1])) {
		return false
	}
	var quote byte
	escaped := false
	for i := 0; i < at; i++ {
		c := code[i]
		if quote != 0 {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' || c == '`' {
			quote = c
		}
	}
	return quote == 0
}

func rubyCallTaintedParameters(text string, params []rubyParameter, tainted map[string]bool) []string {
	args := splitCallArgs(text)
	byName := make(map[string]string)
	for _, arg := range args {
		if match := rubyNamedArgRe.FindStringSubmatch(arg); match != nil {
			byName[match[1]] = match[2]
		}
	}
	var out []string
	position := 0
	for _, param := range params {
		if param.name == "" || param.variadic {
			return nil
		}
		var expr string
		if param.keyword {
			var provided bool
			expr, provided = byName[param.name]
			if !provided {
				continue
			}
			// Ruby 3 allows `helper(command:)` as shorthand for
			// `helper(command: command)`.
			if strings.TrimSpace(expr) == "" {
				expr = param.name
			}
		} else {
			for position < len(args) && rubyNamedArgRe.MatchString(args[position]) {
				position++
			}
			if position >= len(args) {
				continue
			}
			expr = args[position]
			position++
		}
		if rubyExpressionIsTainted(expr, tainted) {
			out = append(out, param.name)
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
