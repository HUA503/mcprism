package sast

import (
	"regexp"
	"strings"
)

// PHP analysis recognizes the official MCP PHP SDK's #[McpTool] methods. The
// pass is lexical: it tracks local variables and PHP string interpolation in a
// single method, but does not resolve framework containers or cross-file calls.
var (
	phpMcpToolAttributeRe = regexp.MustCompile(`(?i)#\[\s*(?:\\?[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)*\\)?McpTool\b`)
	phpMethodAfterAttrRe  = regexp.MustCompile(`(?is)^\s*(?:(?:#\[[^\]]*\])\s*)*(?:(?:public|protected|private|static|final|abstract)\s+)*function\s*&?\s*([A-Za-z_]\w*)\s*\(`)
	phpParamNameRe        = regexp.MustCompile(`\$([A-Za-z_]\w*)`)
	phpContextParamRe     = regexp.MustCompile(`\bRequestContext\b`)
	phpAssignmentRe       = regexp.MustCompile(`(?m)^\s*\$([A-Za-z_]\w*)\s*(?:\|\|=|&&=|[+*/%.-]?=)\s*([^\n;]*)(?:;|$)`)
	phpEvalRe             = regexp.MustCompile(`\beval\s*\(`)
	phpIncludeRe          = regexp.MustCompile(`\b(?:include|include_once|require|require_once)\s*(?:\(|\s+)`)
	phpProcessRe          = regexp.MustCompile(`\b(?:exec|system|passthru|shell_exec|popen|proc_open|pcntl_exec|Process::fromShellCommandline)\s*\(`)
	phpNetworkRe          = regexp.MustCompile(`\b(?:curl_init|Http::(?:get|post|put|patch|delete|request)|[A-Za-z_]\w*->request)\s*\(`)
	phpCurlSetURLRe       = regexp.MustCompile(`\bcurl_setopt\s*\(`)
	phpFileRe             = regexp.MustCompile(`\b(?:file_get_contents|file_put_contents|fopen|readfile|unlink|is_file|file_exists|mkdir|scandir|copy|rename|opendir)\s*\(`)
	phpUnserializeRe      = regexp.MustCompile(`\bunserialize\s*\(`)
	phpURLLiteralRe       = regexp.MustCompile(`(?i)https?://|ftp://`)
)

type phpHandler struct {
	params    []string
	body      string
	startLine int
}

func analyzePHP(path string) []Issue {
	lines, src := readLines(path)
	if src == "" {
		return nil
	}
	code := maskPHP(src, true)
	var handlers []phpHandler
	for _, attr := range phpMcpToolAttributeRe.FindAllStringIndex(code, -1) {
		open := strings.IndexByte(code[attr[0]:attr[1]], '[') + attr[0]
		attrEnd := matchClose(code, open, '[', ']')
		if attrEnd < 0 {
			continue
		}
		declaration := code[attrEnd+1:]
		method := phpMethodAfterAttrRe.FindStringSubmatchIndex(declaration)
		if method == nil {
			continue
		}
		declOffset := attrEnd + 1
		methodMatch := declaration[method[0]:method[1]]
		paramOpen := strings.LastIndexByte(methodMatch, '(') + declOffset + method[0]
		paramClose := matchClose(code, paramOpen, '(', ')')
		if paramClose < 0 {
			continue
		}
		params := phpParameters(src[paramOpen+1 : paramClose])
		bodyOpenRel := strings.IndexByte(code[paramClose+1:], '{')
		if bodyOpenRel < 0 {
			continue
		}
		bodyOpen := paramClose + 1 + bodyOpenRel
		if semi := strings.IndexByte(code[paramClose+1:bodyOpen], ';'); semi >= 0 {
			continue
		}
		bodyClose := matchClose(code, bodyOpen, '{', '}')
		if bodyClose < 0 {
			continue
		}
		handlers = append(handlers, phpHandler{
			params: params, body: src[bodyOpen+1 : bodyClose],
			startLine: strings.Count(src[:bodyOpen+1], "\n") + 1,
		})
	}
	var out []Issue
	for _, handler := range handlers {
		out = append(out, scanPHPHandler(path, lines, handler)...)
	}
	masked := strings.Split(maskPHP(src, false), "\n")
	for i, line := range lines {
		if i < len(masked) {
			line.text = masked[i]
			line.original = masked[i]
		}
		out = append(out, lineSecretIssues(path, line)...)
	}
	return dedupIssues(out)
}

func phpParameters(text string) []string {
	var params []string
	for _, parameter := range splitCallArgs(text) {
		if phpContextParamRe.MatchString(parameter) {
			continue
		}
		if match := phpParamNameRe.FindStringSubmatch(parameter); match != nil {
			params = append(params, match[1])
		}
	}
	return params
}

func scanPHPHandler(path string, fileLines []srcLine, handler phpHandler) []Issue {
	code := maskPHP(handler.body, false)
	syntax := maskPHP(handler.body, true)
	tainted := make(map[string]bool, len(handler.params))
	urlTainted := map[string]bool{}
	for _, param := range handler.params {
		tainted[param] = true
		lower := strings.ToLower(param)
		if strings.Contains(lower, "url") || strings.Contains(lower, "uri") || strings.Contains(lower, "endpoint") {
			urlTainted[param] = true
		}
	}
	exprIsTainted := func(expr string) bool { return phpExpressionIsTainted(expr, tainted) }
	for changed := true; changed; {
		changed = false
		for _, match := range phpAssignmentRe.FindAllStringSubmatch(code, -1) {
			if !tainted[match[1]] && exprIsTainted(match[2]) {
				tainted[match[1]] = true
				changed = true
			}
			if !urlTainted[match[1]] {
				for _, ref := range phpParamNameRe.FindAllStringSubmatch(match[2], -1) {
					if urlTainted[ref[1]] {
						urlTainted[match[1]] = true
						changed = true
						break
					}
				}
			}
		}
	}
	lineAt := func(offset int) int { return handler.startLine + strings.Count(handler.body[:offset], "\n") }
	codeAt := func(line int) string {
		if line > 0 && line <= len(fileLines) {
			return trimCode(fileLines[line-1].text)
		}
		return ""
	}
	var out []Issue
	for _, command := range phpBacktickCommands(handler.body) {
		if !exprIsTainted(handler.body[command[0]:command[1]]) {
			continue
		}
		line := lineAt(command[0])
		out = append(out, Issue{RuleID: "MCP801", Title: "Tool argument reaches PHP backtick command execution", Severity: SeverityCritical, File: path, Line: line, Code: codeAt(line), Advice: "Do not interpolate tool input into a backtick command. Use a fixed executable and validate each argument against an allow-list."})
	}
	addCallFindings := func(pattern *regexp.Regexp, ruleID, title string, severity Severity, advice string) {
		for _, match := range pattern.FindAllStringIndex(syntax, -1) {
			open := strings.LastIndexByte(code[match[0]:match[1]], '(') + match[0]
			close := matchClose(code, open, '(', ')')
			if close < 0 {
				continue
			}
			if !exprIsTainted(code[open+1 : close]) {
				continue
			}
			line := lineAt(match[0])
			out = append(out, Issue{RuleID: ruleID, Title: title, Severity: severity, File: path, Line: line, Code: codeAt(line), Advice: advice})
		}
	}
	for _, match := range phpEvalRe.FindAllStringIndex(syntax, -1) {
		open := strings.LastIndexByte(code[match[0]:match[1]], '(') + match[0]
		close := matchClose(code, open, '(', ')')
		if close < 0 {
			continue
		}
		line := lineAt(match[0])
		title, severity, advice := "Dynamic code execution", SeverityHigh, "Remove eval. Isolate any code that must run and never feed it agent-controlled input."
		if exprIsTainted(code[open+1 : close]) {
			title, severity, advice = "Tool argument passed to dynamic code execution", SeverityCritical, "Never evaluate agent-controlled input as PHP code."
		}
		out = append(out, Issue{RuleID: "MCP804", Title: title, Severity: severity, File: path, Line: line, Code: codeAt(line), Advice: advice})
	}
	addCallFindings(phpProcessRe, "MCP801", "Tool argument reaches PHP process execution", SeverityCritical,
		"Do not pass tool input to a shell or process API. Use a fixed executable and validate each argument against an allow-list.")
	addCallFindings(phpNetworkRe, "MCP802", "Tool argument controls a PHP network request", SeverityHigh,
		"Use a fixed destination or allow-list approved hosts, and reject private and link-local addresses after URL parsing.")
	for _, match := range phpCurlSetURLRe.FindAllStringIndex(syntax, -1) {
		open := strings.LastIndexByte(code[match[0]:match[1]], '(') + match[0]
		close := matchClose(code, open, '(', ')')
		if close < 0 {
			continue
		}
		args := splitCallArgs(code[open+1 : close])
		if len(args) < 3 || !strings.Contains(args[1], "CURLOPT_URL") || !exprIsTainted(args[2]) {
			continue
		}
		line := lineAt(match[0])
		out = append(out, Issue{RuleID: "MCP802", Title: "Tool argument controls a cURL destination", Severity: SeverityHigh, File: path, Line: line, Code: codeAt(line), Advice: "Use a fixed destination or allow-list approved hosts, and reject private and link-local addresses after URL parsing."})
	}
	for _, match := range phpFileRe.FindAllStringIndex(syntax, -1) {
		open := strings.LastIndexByte(code[match[0]:match[1]], '(') + match[0]
		close := matchClose(code, open, '(', ')')
		if close < 0 {
			continue
		}
		args := splitCallArgs(code[open+1 : close])
		if len(args) == 0 {
			continue
		}
		controlledPath := exprIsTainted(args[0])
		sink := syntax[match[0]:match[1]]
		if strings.Contains(sink, "copy") || strings.Contains(sink, "rename") {
			for _, arg := range args[1:2] {
				controlledPath = controlledPath || exprIsTainted(arg)
			}
		}
		if !controlledPath {
			continue
		}
		ruleID, title := "MCP803", "Tool argument reaches a PHP filesystem path"
		if strings.Contains(sink, "file_get_contents") && phpURLIntent(args[0], urlTainted) {
			ruleID, title = "MCP802", "Tool argument controls a PHP URL wrapper request"
		}
		line := lineAt(match[0])
		advice := "Resolve the path against a fixed base directory and verify the normalized path remains inside it."
		if ruleID == "MCP802" {
			advice = "Use a fixed destination or allow-list approved hosts, and reject private and link-local addresses after URL parsing."
		}
		out = append(out, Issue{RuleID: ruleID, Title: title, Severity: SeverityHigh, File: path, Line: line, Code: codeAt(line), Advice: advice})
	}
	addCallFindings(phpUnserializeRe, "MCP805", "Unsafe deserialization of tool input", SeverityHigh,
		"Do not pass agent-controlled data to unserialize. Prefer JSON or another safe data format.")
	for _, match := range phpIncludeRe.FindAllStringIndex(syntax, -1) {
		end := strings.IndexByte(code[match[0]:], '\n')
		if end < 0 {
			end = len(code)
		} else {
			end += match[0]
		}
		if !exprIsTainted(code[match[0]:end]) {
			continue
		}
		line := lineAt(match[0])
		out = append(out, Issue{RuleID: "MCP804", Title: "Tool argument controls a PHP include", Severity: SeverityCritical, File: path, Line: line, Code: codeAt(line), Advice: "Do not include files selected by tool input. Use a fixed mapping to trusted application files."})
	}
	return dedupIssues(out)
}

func phpURLIntent(args string, urlTainted map[string]bool) bool {
	if phpURLLiteralRe.MatchString(args) {
		return true
	}
	for name := range urlTainted {
		if regexp.MustCompile(`\$` + regexp.QuoteMeta(name) + `\b`).MatchString(args) {
			return true
		}
	}
	return false
}

func phpExpressionIsTainted(expr string, tainted map[string]bool) bool {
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
				if quote != '\'' && expr[i] == '$' {
					if name := phpVariableAt(expr, i); name != "" && tainted[name] {
						return true
					}
				}
				i++
			}
			continue
		}
		if expr[i] == '\\' {
			i += 2
			continue
		}
		if expr[i] == '$' {
			if name := phpVariableAt(expr, i); name != "" && tainted[name] {
				return true
			}
		}
		i++
	}
	return false
}

func phpVariableAt(text string, start int) string {
	if start+1 >= len(text) || !isPHPIdentifierStart(text[start+1]) {
		return ""
	}
	i := start + 2
	for i < len(text) && (isPHPIdentifierStart(text[i]) || text[i] >= '0' && text[i] <= '9') {
		i++
	}
	return text[start+1 : i]
}

func isPHPIdentifierStart(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// phpBacktickCommands returns shell command expression ranges outside strings
// and comments, leaving PHP interpolation intact for the taint pass.
func phpBacktickCommands(src string) [][2]int {
	var commands [][2]int
	for i := 0; i < len(src); {
		if src[i] == '\'' || src[i] == '"' {
			quote := src[i]
			i++
			for i < len(src) {
				if src[i] == '\\' {
					i += 2
					continue
				}
				if src[i] == quote {
					i++
					break
				}
				i++
			}
			continue
		}
		if src[i] == '/' && i+1 < len(src) && (src[i+1] == '/' || src[i+1] == '*') || src[i] == '#' && !(i+1 < len(src) && src[i+1] == '[') {
			if src[i] == '/' && i+1 < len(src) && src[i+1] == '*' {
				if end := strings.Index(src[i+2:], "*/"); end >= 0 {
					i += end + 4
				} else {
					return commands
				}
			} else {
				for i < len(src) && src[i] != '\n' && src[i] != '\r' {
					i++
				}
			}
			continue
		}
		if src[i] != '`' {
			i++
			continue
		}
		start := i + 1
		i++
		for i < len(src) {
			if src[i] == '\\' {
				i += 2
				continue
			}
			if src[i] == '`' {
				commands = append(commands, [2]int{start, i})
				i++
				break
			}
			i++
		}
	}
	return commands
}

func maskPHP(src string, hideStrings bool) string {
	b := []byte(src)
	mask := func(i int) {
		if b[i] != '\n' && b[i] != '\r' {
			b[i] = ' '
		}
	}
	for i := 0; i < len(b); {
		if b[i] == '\'' || b[i] == '"' || b[i] == '`' {
			quote, start := b[i], i
			i++
			for i < len(b) {
				if b[i] == '\\' {
					i += 2
					continue
				}
				if b[i] == quote {
					i++
					break
				}
				i++
			}
			if hideStrings {
				for j := start; j < i && j < len(b); j++ {
					mask(j)
				}
			}
			continue
		}
		if b[i] == '/' && i+1 < len(b) && b[i+1] == '/' || b[i] == '#' && !(i+1 < len(b) && b[i+1] == '[') {
			start := i
			for i < len(b) && b[i] != '\n' && b[i] != '\r' {
				i++
			}
			for j := start; j < i; j++ {
				mask(j)
			}
			continue
		}
		if b[i] == '/' && i+1 < len(b) && b[i+1] == '*' {
			start := i
			i += 2
			for i+1 < len(b) && !(b[i] == '*' && b[i+1] == '/') {
				i++
			}
			if i+1 < len(b) {
				i += 2
			}
			for j := start; j < i; j++ {
				mask(j)
			}
			continue
		}
		i++
	}
	return string(b)
}
