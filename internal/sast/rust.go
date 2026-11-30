package sast

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	maxRustModuleDepth = 8
	maxRustModuleFiles = 64
	maxRustModuleBytes = 16 << 20
)

type rustHelperIndex struct {
	byPackage      map[string]map[string]handlerBlock
	byFile         map[string]map[string]handlerBlock
	sources        map[string]string
	roots          map[string]string
	limited        []string
	limitedEntries map[string]bool
}

// analyzeRust supports the official rmcp #[tool] macro and bounded taint flow
// through unambiguous same-file helpers. It does not expand macros or resolve
// trait-based dispatch.
func analyzeRust(path string) []Issue {
	return analyzeRustWithIndex(path, nil)
}

func analyzeRustWithIndex(path string, index *rustHelperIndex) []Issue {
	lines, src := readLines(path)
	if src == "" {
		return nil
	}
	code := maskRustCode(src)
	var out []Issue
	if strings.Contains(code, "rmcp") {
		functions := extractRustFunctions(src, code)
		for name, block := range functions {
			block.path = filepath.Clean(path)
			functions[name] = block
		}
		var packageFunctions map[string]handlerBlock
		var sources map[string]string
		var functionsByPath map[string]map[string]handlerBlock
		if index != nil {
			if root := index.roots[filepath.Clean(path)]; root != "" {
				functions = index.byFile[filepath.Clean(path)]
				packageFunctions = index.byPackage[root]
				sources = index.sources
				functionsByPath = index.byFile
			}
		}
		for _, block := range extractRustHandlers(src, code) {
			block.path = filepath.Clean(path)
			var limitedEntries map[string]bool
			if index != nil {
				limitedEntries = index.limitedEntries
			}
			out = append(out, scanReachableRust(path, src, block, functions, packageFunctions, sources, functionsByPath, limitedEntries)...)
		}
	}
	for _, line := range maskedLines(lines, maskRustComments) {
		out = append(out, lineSecretIssues(path, line)...)
	}
	out = append(out, rustSecretIssues(path, src)...)
	return dedupIssues(out)
}

// buildRustHelperIndex indexes uniquely named Rust free functions within each
// Cargo package. Cross-file resolution only follows explicit crate/self/super
// imports; ambiguous names and files outside Cargo packages stay unresolved.
func buildRustHelperIndex(paths []string, scanRoot string) *rustHelperIndex {
	index := &rustHelperIndex{
		byPackage:      map[string]map[string]handlerBlock{},
		byFile:         map[string]map[string]handlerBlock{},
		sources:        map[string]string{},
		roots:          map[string]string{},
		limitedEntries: map[string]bool{},
	}
	bytesByRoot := map[string]int64{}
	filesByRoot := map[string]int{}
	ambiguous := map[string]map[string]bool{}
	sorted := append([]string(nil), paths...)
	sort.Strings(sorted)
	for _, rawPath := range sorted {
		if !strings.EqualFold(filepath.Ext(rawPath), ".rs") {
			continue
		}
		path := filepath.Clean(rawPath)
		root, ok := rustCargoRoot(path, scanRoot)
		if !ok {
			continue
		}
		if !rustCrossFileEligible(path, root) {
			continue
		}
		if filesByRoot[root] >= maxRustModuleFiles {
			index.limited = append(index.limited, path)
			continue
		}
		info, err := os.Stat(path)
		if err != nil || info.Size() > maxSourceFileSize {
			continue
		}
		if bytesByRoot[root]+info.Size() > maxRustModuleBytes {
			index.limited = append(index.limited, path)
			continue
		}
		_, src := readLines(path)
		if src == "" {
			continue
		}
		filesByRoot[root]++
		bytesByRoot[root] += int64(len(src))
		code := maskRustCode(src)
		functions := extractRustFunctions(src, code)
		for name, block := range functions {
			block.path = path
			functions[name] = block
		}
		index.byFile[path] = functions
		index.sources[path] = src
		index.roots[path] = root
		if index.byPackage[root] == nil {
			index.byPackage[root] = map[string]handlerBlock{}
			ambiguous[root] = map[string]bool{}
		}
		for name, block := range functions {
			if ambiguous[root][name] {
				continue
			}
			if _, exists := index.byPackage[root][name]; exists {
				delete(index.byPackage[root], name)
				ambiguous[root][name] = true
				continue
			}
			block.path = path
			index.byPackage[root][name] = block
		}
	}
	return index
}

func rustCargoRoot(path, scanRoot string) (string, bool) {
	dir, err := filepath.Abs(filepath.Dir(path))
	if err != nil {
		return "", false
	}
	limit, err := filepath.Abs(scanRoot)
	if err != nil {
		return "", false
	}
	for depth := 0; depth <= maxWalkDepth; depth++ {
		if hasFile(dir, "Cargo.toml") {
			return dir, true
		}
		if dir == limit {
			break
		}
		rel, relErr := filepath.Rel(limit, dir)
		if relErr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return "", false
}

func rustCrossFileEligible(path, packageRoot string) bool {
	absPath, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(packageRoot, absPath)
	if err != nil {
		return false
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for _, part := range parts {
		switch part {
		case "tests", "examples", "benches":
			return false
		}
	}
	return !(len(parts) >= 3 && parts[0] == "src" && parts[1] == "bin")
}

var rustToolAttributeRe = regexp.MustCompile(`(?m)#\[\s*(?:rmcp::)?tool(?:\s*\([^]]*\))?\s*\]`)
var rustToolFunctionRe = regexp.MustCompile(`(?s)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_]\w*)\s*\(`)

func extractRustHandlers(src, code string) []handlerBlock {
	var out []handlerBlock
	for _, attr := range rustToolAttributeRe.FindAllStringIndex(code, -1) {
		rest := code[attr[1]:]
		fn := rustToolFunctionRe.FindStringSubmatchIndex(rest)
		if fn == nil {
			continue
		}
		fnStart := attr[1] + fn[0]
		fnName := code[attr[1]+fn[2] : attr[1]+fn[3]]
		open := strings.IndexByte(code[fnStart:attr[1]+fn[1]], '(') + fnStart
		close := rustMatchClose(code, open, '(', ')')
		if close < 0 {
			continue
		}
		bodyOpen := strings.IndexByte(code[close+1:], '{')
		if bodyOpen < 0 {
			continue
		}
		bodyOpen += close + 1
		bodyClose := rustMatchClose(code, bodyOpen, '{', '}')
		if bodyClose < 0 {
			continue
		}
		params := rustToolParameters(code[open+1 : close])
		out = append(out, handlerBlock{
			name: fnName, params: params,
			lines: linesRange(src, bodyOpen, bodyClose+1),
		})
	}
	return out
}

var rustFunctionRe = regexp.MustCompile(`\bfn\s+([A-Za-z_]\w*)(?:\s*<[^>{}]*>)?\s*\(`)

// extractRustFunctions indexes same-file functions with unique names. A helper
// whose name is repeated (for example, methods on multiple types) is omitted
// rather than resolving a call to the wrong body.
func extractRustFunctions(src, code string) map[string]handlerBlock {
	functions := map[string]handlerBlock{}
	ambiguous := map[string]bool{}
	toolNames := map[string]bool{}
	for _, handler := range extractRustHandlers(src, code) {
		toolNames[handler.name] = true
	}
	for _, m := range rustFunctionRe.FindAllStringSubmatchIndex(code, -1) {
		name := code[m[2]:m[3]]
		if toolNames[name] || ambiguous[name] {
			continue
		}
		open := m[1] - 1
		close := rustMatchClose(code, open, '(', ')')
		if close < 0 {
			continue
		}
		bodyOpen := strings.IndexByte(code[close+1:], '{')
		if bodyOpen < 0 {
			continue
		}
		bodyOpen += close + 1
		bodyClose := rustMatchClose(code, bodyOpen, '{', '}')
		if bodyClose < 0 {
			continue
		}
		if _, exists := functions[name]; exists {
			delete(functions, name)
			ambiguous[name] = true
			continue
		}
		functions[name] = handlerBlock{
			name: name, params: rustFunctionParameters(code[open+1 : close]),
			lines: linesRange(src, bodyOpen, bodyClose+1),
		}
	}
	return functions
}

func rustFunctionParameters(src string) []string {
	var names []string
	for _, param := range splitRustComma(src) {
		param = strings.TrimSpace(param)
		if param == "" {
			continue
		}
		if param == "self" || strings.HasPrefix(param, "self:") || strings.HasPrefix(param, "&self") || strings.HasPrefix(param, "&mut self") {
			continue
		}
		pattern := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(rustPatternBeforeType(param), "mut "), "ref "))
		if isRustIdent(pattern) {
			names = append(names, pattern)
		} else {
			// Preserve argument positions for unsupported destructuring patterns.
			names = append(names, "")
		}
	}
	return names
}

var rustLocalHelperUseRe = regexp.MustCompile(`(?ms)^\s*use\s+((?:crate|self|super)::.*?);`)
var rustQualifiedLocalCallPrefixRe = regexp.MustCompile(`\b(?:crate|self|super)::(?:[A-Za-z_]\w*::)*$`)

func rustLocalHelperImports(src string) map[string]string {
	imports := map[string]string{}
	ambiguous := map[string]bool{}
	add := func(alias, name string) {
		if alias == "" || name == "" || ambiguous[alias] {
			return
		}
		if prior, ok := imports[alias]; ok && prior != name {
			delete(imports, alias)
			ambiguous[alias] = true
			return
		}
		imports[alias] = name
	}

	var addTree func(string)
	addTree = func(tree string) {
		tree = strings.TrimSpace(tree)
		open := strings.IndexByte(tree, '{')
		if open >= 0 {
			close := rustMatchClose(tree, open, '{', '}')
			if close < 0 {
				return
			}
			prefix := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(tree[:open]), "::"))
			suffix := strings.TrimSpace(tree[close+1:])
			for _, item := range splitRustComma(tree[open+1 : close]) {
				child := strings.TrimSpace(item)
				if prefix != "" {
					child = prefix + "::" + child
				}
				if suffix != "" {
					child += " " + suffix
				}
				addTree(child)
			}
			return
		}

		if strings.HasSuffix(tree, "::*") || tree == "*" {
			return
		}
		alias := ""
		if as := strings.LastIndex(tree, " as "); as >= 0 {
			alias = strings.TrimSpace(tree[as+len(" as "):])
			tree = strings.TrimSpace(tree[:as])
		}
		parts := strings.Split(tree, "::")
		name := strings.TrimSpace(parts[len(parts)-1])
		// `self` imports a module namespace, not a free function.
		if name == "" || name == "self" {
			return
		}
		if alias == "" {
			alias = name
		}
		add(alias, name)
	}

	for _, m := range rustLocalHelperUseRe.FindAllStringSubmatch(maskRustCode(src), -1) {
		addTree(m[1])
	}
	return imports
}

func scanReachableRust(path, src string, entry handlerBlock, functions, packageFunctions map[string]handlerBlock, sources map[string]string, functionsByPath map[string]map[string]handlerBlock, limitedEntries map[string]bool) []Issue {
	taintedByName := map[string]map[string]bool{}
	processedByName := map[string]map[string]bool{}
	queue := []handlerBlock{entry}
	seenFiles := map[string]bool{filepath.Clean(entry.path): true}
	entryPath := filepath.Clean(entry.path)
	seenBytes := int64(len(src))
	callRe := regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\(`)
	var out []Issue
	for head := 0; head < len(queue); head++ {
		block := queue[head]
		blockPath := filepath.Clean(block.path)
		blockSrc := src
		blockFunctions := functions
		if indexed, ok := sources[blockPath]; ok {
			blockSrc = indexed
		}
		if indexed, ok := functionsByPath[blockPath]; ok {
			blockFunctions = indexed
		}
		seed := rustTaintedNames(block.lines, block.params)
		known := taintedByName[block.name]
		if known == nil {
			known = map[string]bool{}
			taintedByName[block.name] = known
		}
		for name := range seed {
			known[name] = true
		}
		processed := processedByName[block.name]
		if processed == nil {
			processed = map[string]bool{}
			processedByName[block.name] = processed
		}
		pending := false
		for name := range known {
			if !processed[name] {
				pending = true
				processed[name] = true
			}
		}
		if !pending && head > 0 {
			continue
		}
		params := make([]string, 0, len(known))
		for name := range known {
			params = append(params, name)
		}
		block.params = params
		scanPath := blockPath
		if scanPath == "." || scanPath == "" {
			scanPath = path
		}
		out = append(out, scanRustBlock(scanPath, blockSrc, block)...)

		text := maskRustCode(joinLines(block.lines))
		ctrl := rustTaintedNames(block.lines, params)
		imports := rustLocalHelperImports(blockSrc)
		for _, call := range callRe.FindAllStringSubmatchIndex(text, -1) {
			name := text[call[2]:call[3]]
			qualified := rustQualifiedLocalCallPrefixRe.MatchString(text[:call[0]])
			var helper handlerBlock
			var ok bool
			imported := false
			if qualified {
				// Direct crate/self/super paths are resolved only when the free
				// function name is unique in the Cargo package. A same-file
				// fallback preserves bounded single-file analysis.
				helper, ok = packageFunctions[name]
				if !ok && packageFunctions == nil {
					helper, ok = blockFunctions[name]
					ok = ok && filepath.Clean(helper.path) == blockPath
				}
				imported = ok
			} else {
				helper, ok = blockFunctions[name]
				if !ok {
					if target, exists := imports[name]; exists {
						helper, ok = packageFunctions[target]
						imported = ok
					}
				}
			}
			if !ok || !qualified && call[0] > 0 && text[call[0]-1] == ':' {
				continue
			}
			crossFile := imported && filepath.Clean(helper.path) != blockPath
			if call[0] > 0 && text[call[0]-1] == '.' {
				receiver := strings.TrimSpace(text[:call[0]-1])
				if !strings.HasSuffix(receiver, "self") {
					continue
				}
				receiver = strings.TrimSuffix(receiver, "self")
				if receiver != "" {
					last := receiver[len(receiver)-1]
					if isRustIdent(string(last)) || last == '.' {
						continue
					}
				}
			}
			open := call[1] - 1
			close := rustMatchClose(text, open, '(', ')')
			if close < 0 {
				continue
			}
			args := splitRustComma(text[open+1 : close])
			for i, param := range helper.params {
				if i >= len(args) {
					break
				}
				if param == "" {
					continue
				}
				if !rustControllable(args[i], ctrl) {
					continue
				}
				if crossFile {
					helperPath := filepath.Clean(helper.path)
					if block.rustModuleDepth >= maxRustModuleDepth {
						if limitedEntries != nil {
							limitedEntries[entryPath] = true
						}
						continue
					}
					if !seenFiles[helperPath] {
						if len(seenFiles) >= maxRustModuleFiles {
							if limitedEntries != nil {
								limitedEntries[entryPath] = true
							}
							continue
						}
						sourceBytes := int64(len(sources[helperPath]))
						if sourceBytes == 0 {
							continue
						}
						if seenBytes+sourceBytes > maxRustModuleBytes {
							if limitedEntries != nil {
								limitedEntries[entryPath] = true
							}
							continue
						}
						seenFiles[helperPath] = true
						seenBytes += sourceBytes
					}
				}
				stateName := helper.name
				if taintedByName[stateName] == nil {
					taintedByName[stateName] = map[string]bool{}
				}
				if !taintedByName[stateName][param] {
					taintedByName[stateName][param] = true
					child := helper
					child.params = []string{param}
					child.rustModuleDepth = block.rustModuleDepth
					if crossFile {
						child.rustModuleDepth++
					}
					queue = append(queue, child)
				}
			}
		}
	}
	return out
}

func rustToolParameters(src string) []string {
	var names []string
	for _, param := range splitRustComma(src) {
		param = strings.TrimSpace(param)
		if param == "" || param == "self" || strings.HasPrefix(param, "&self") {
			continue
		}
		pattern := rustPatternBeforeType(param)
		if pattern == "" {
			continue
		}
		if open := strings.Index(pattern, "Parameters("); open >= 0 {
			start := open + len("Parameters")
			end := rustMatchClose(pattern, start, '(', ')')
			if end >= 0 {
				pattern = pattern[start+1 : end]
			}
		}
		if open := strings.IndexByte(pattern, '{'); open >= 0 {
			if close := rustMatchClose(pattern, open, '{', '}'); close > open {
				for _, field := range splitRustComma(pattern[open+1 : close]) {
					field = strings.TrimSpace(field)
					if field == "" || field == ".." {
						continue
					}
					if _, rhs := splitRustTopColon(field); rhs != "" {
						field = rhs
					}
					field = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(field, "mut "), "ref "))
					if isRustIdent(field) {
						names = append(names, field)
					}
				}
				continue
			}
		}
		if open := strings.LastIndexByte(pattern, '('); open >= 0 {
			if close := rustMatchClose(pattern, open, '(', ')'); close > open {
				pattern = strings.TrimSpace(pattern[open+1 : close])
			}
		}
		pattern = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(pattern, "mut "), "ref "))
		if isRustIdent(pattern) {
			names = append(names, pattern)
		}
	}
	return dedupStrings(names)
}

func rustPatternBeforeType(param string) string {
	paren, bracket, brace, angle := 0, 0, 0, 0
	for i := 0; i < len(param); i++ {
		switch param[i] {
		case '(':
			paren++
		case ')':
			paren--
		case '[':
			bracket++
		case ']':
			bracket--
		case '{':
			brace++
		case '}':
			brace--
		case '<':
			angle++
		case '>':
			if angle > 0 {
				angle--
			}
		case ':':
			if paren == 0 && bracket == 0 && brace == 0 && angle == 0 &&
				(i+1 == len(param) || param[i+1] != ':') && (i == 0 || param[i-1] != ':') {
				return strings.TrimSpace(param[:i])
			}
		}
	}
	return strings.TrimSpace(param)
}

func splitRustTopColon(s string) (string, string) {
	paren, bracket, brace, angle := 0, 0, 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			paren++
		case ')':
			paren--
		case '[':
			bracket++
		case ']':
			bracket--
		case '{':
			brace++
		case '}':
			brace--
		case '<':
			angle++
		case '>':
			if angle > 0 {
				angle--
			}
		case ':':
			if paren == 0 && bracket == 0 && brace == 0 && angle == 0 &&
				(i+1 == len(s) || s[i+1] != ':') && (i == 0 || s[i-1] != ':') {
				return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:])
			}
		}
	}
	return strings.TrimSpace(s), ""
}

func splitRustComma(s string) []string {
	var out []string
	start := 0
	paren, bracket, brace, angle := 0, 0, 0, 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			paren++
		case ')':
			paren--
		case '[':
			bracket++
		case ']':
			bracket--
		case '{':
			brace++
		case '}':
			brace--
		case '<':
			angle++
		case '>':
			if angle > 0 {
				angle--
			}
		case ',':
			if paren == 0 && bracket == 0 && brace == 0 && angle == 0 {
				out = append(out, strings.TrimSpace(s[start:i]))
				start = i + 1
			}
		}
	}
	if tail := strings.TrimSpace(s[start:]); tail != "" {
		out = append(out, tail)
	}
	return out
}

func scanRustBlock(path, src string, b handlerBlock) []Issue {
	if len(b.lines) == 0 {
		return nil
	}
	text := maskRustCode(joinLines(b.lines))
	raw := joinLines(b.lines)
	baseLine := b.lines[0].num
	off2line := func(off int) int { return baseLine + strings.Count(text[:off], "\n") }
	tainted := rustTaintedNames(b.lines, b.params)
	var out []Issue

	commandNames := rustStdImportNames(src, "process::Command", "Command")
	commandType := rustNameAlternation(commandNames)
	commandHeadRe := regexp.MustCompile(`\b` + commandType + `\s*::\s*new`)
	commandRe := regexp.MustCompile(commandHeadRe.String() + `\s*\(`)
	for _, m := range commandRe.FindAllStringIndex(text, -1) {
		open := m[1] - 1
		close := rustMatchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		first, rest := splitTopComma(text[open+1 : close])
		line := off2line(open)
		codeLine := lineText(b, line)
		switch {
		case rustControllable(first, tainted):
			out = append(out, issue(path, "MCP801", "Tool input chooses the process to run", SeverityCritical, line, codeLine,
				"Use a fixed executable and pass validated arguments. Never let tool input select a program."))
		case rustControllable(rest, tainted):
			out = append(out, issue(path, "MCP801", "Tool input passed to process arguments", SeverityMedium, line, codeLine,
				"Validate process arguments against an allow-list and avoid shell interpreters."))
		}
	}

	if commandHeadRe.MatchString(text) {
		argRe := regexp.MustCompile(`\.args?\s*\(`)
		shellModeRe := regexp.MustCompile(`(?s)` + commandHeadRe.String() + `\s*\(\s*["'](?:sh|bash|cmd|powershell)["']\s*\).*?\.arg\s*\(\s*["'](?:-c|/c)["']`)
		shellSource := maskRustComments(raw)
		for _, m := range argRe.FindAllStringIndex(text, -1) {
			open := m[1] - 1
			close := rustMatchClose(text, open, '(', ')')
			if close < 0 {
				continue
			}
			arg := text[open+1 : close]
			if !rustControllable(arg, tainted) {
				continue
			}
			line := off2line(open)
			severity, title := SeverityMedium, "Tool input passed to process arguments"
			advice := "Validate process arguments against an allow-list and avoid shell interpreters."
			chainStart := -1
			for _, head := range commandHeadRe.FindAllStringIndex(raw[:m[0]], -1) {
				chainStart = head[0]
			}
			if chainStart >= 0 && shellModeRe.MatchString(shellSource[chainStart:m[0]]) {
				severity, title = SeverityCritical, "Tool input passed to an OS shell"
				advice = "Do not pass tool input to sh -c or another shell. Use a fixed executable and validated argument array."
			}
			out = append(out, issue(path, "MCP801", title, severity, line, lineText(b, line), advice))
		}
	}

	if strings.Contains(maskRustCode(src), "reqwest") {
		networkRe := regexp.MustCompile(`\b(?:reqwest::get|[A-Za-z_]\w*\.(?:get|post|put|delete))\s*\(`)
		for _, m := range networkRe.FindAllStringIndex(text, -1) {
			open := m[1] - 1
			close := rustMatchClose(text, open, '(', ')')
			if close < 0 {
				continue
			}
			first, _ := splitTopComma(text[open+1 : close])
			if rustControllable(first, tainted) {
				line := off2line(open)
				out = append(out, issue(path, "MCP802", "Tool input controls a request URL (SSRF)", SeverityHigh, line, lineText(b, line),
					"Do not let tool input choose the request host. Pin a base URL or allow-list hosts and block metadata and private ranges."))
			}
		}
	}

	for _, networkType := range []struct {
		names   []string
		methods string
	}{
		{rustImportedTypeNames(src, "std::net", "TcpStream"), `(?:connect|connect_timeout)`},
		{rustImportedTypeNames(src, "tokio::net", "TcpStream"), `connect`},
	} {
		tcpConnectRe := regexp.MustCompile(`\b` + rustNameAlternation(networkType.names) + `\s*::\s*` + networkType.methods + `\s*\(`)
		for _, m := range tcpConnectRe.FindAllStringIndex(text, -1) {
			open := m[1] - 1
			close := rustMatchClose(text, open, '(', ')')
			if close < 0 {
				continue
			}
			address, _ := splitTopComma(text[open+1 : close])
			if !rustControllable(address, tainted) {
				continue
			}
			line := off2line(open)
			out = append(out, issue(path, "MCP802", "Tool input controls an outbound network target (SSRF)", SeverityHigh, line, lineText(b, line),
				"Use a fixed destination or allow-list approved hosts, and reject private, loopback and link-local addresses after resolving the target."))
		}
	}

	fileNames := rustStdImportNames(src, "fs::File", "File")
	fileTypes := rustNameAlternation(fileNames)
	fileRe := regexp.MustCompile(`\b(?:(?:std::|tokio::)?fs::(?:read|read_to_string|read_link|write|remove_file|remove_dir|metadata|canonicalize|create_dir_all|read_dir)|(?:std::)?fs::File::|` + fileTypes + `::)(?:open|create)\s*\(`)
	for _, m := range fileRe.FindAllStringIndex(text, -1) {
		open := m[1] - 1
		close := rustMatchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		first, _ := splitTopComma(text[open+1 : close])
		if !rustControllable(first, tainted) || rustPathGuarded(first, text) {
			continue
		}
		line := off2line(open)
		out = append(out, issue(path, "MCP803", "Tool input used as a filesystem path", SeverityHigh, line, lineText(b, line),
			"Canonicalize the path, confirm it remains under an approved base directory, and reject traversal and symlink escapes."))
	}
	return out
}

// rustStdImportNames returns the canonical type and aliases from explicit
// standard-library imports, including direct and grouped `use` forms.
func rustStdImportNames(src, path, canonical string) []string {
	names := map[string]bool{canonical: true}
	importRe := regexp.MustCompile(`(?m)^\s*use\s+std::` + regexp.QuoteMeta(path) + `(?:\s+as\s+([A-Za-z_]\w*))?\s*;`)
	for _, m := range importRe.FindAllStringSubmatch(src, -1) {
		if m[1] != "" {
			names[m[1]] = true
		}
	}
	if separator := strings.LastIndex(path, "::"); separator >= 0 {
		parent, itemName := path[:separator], path[separator+2:]
		groupedImportRe := regexp.MustCompile(`(?m)^\s*use\s+std::` + regexp.QuoteMeta(parent) + `::\{([^}]*)\}\s*;`)
		for _, m := range groupedImportRe.FindAllStringSubmatch(src, -1) {
			for _, item := range strings.Split(m[1], ",") {
				fields := strings.Fields(strings.TrimSpace(item))
				if len(fields) == 1 && fields[0] == itemName {
					continue
				}
				if len(fields) == 3 && fields[0] == itemName && fields[1] == "as" && isIdent(fields[2]) {
					names[fields[2]] = true
				}
			}
		}
	}
	result := make([]string, 0, len(names))
	for name := range names {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func rustImportedTypeNames(src, modulePath, canonical string) []string {
	names := map[string]bool{modulePath + "::" + canonical: true}
	directImport := regexp.MustCompile(`(?m)^\s*use\s+` + regexp.QuoteMeta(modulePath) + `::` + regexp.QuoteMeta(canonical) + `(?:\s+as\s+([A-Za-z_]\w*))?\s*;`)
	for _, match := range directImport.FindAllStringSubmatch(src, -1) {
		alias := match[1]
		if alias == "" {
			alias = canonical
		}
		names[alias] = true
	}
	groupedImport := regexp.MustCompile(`(?m)^\s*use\s+` + regexp.QuoteMeta(modulePath) + `::\{([^}]*)\}\s*;`)
	for _, match := range groupedImport.FindAllStringSubmatch(src, -1) {
		for _, item := range strings.Split(match[1], ",") {
			fields := strings.Fields(strings.TrimSpace(item))
			if len(fields) == 1 && fields[0] == canonical {
				names[canonical] = true
			}
			if len(fields) == 3 && fields[0] == canonical && fields[1] == "as" && isIdent(fields[2]) {
				names[fields[2]] = true
			}
		}
	}
	result := make([]string, 0, len(names))
	for name := range names {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}

func rustNameAlternation(names []string) string {
	quoted := make([]string, 0, len(names))
	for _, name := range names {
		quoted = append(quoted, regexp.QuoteMeta(name))
	}
	return `(?:` + strings.Join(quoted, `|`) + `)`
}

func rustTaintedNames(lines []srcLine, seeds []string) map[string]bool {
	set := map[string]bool{}
	for _, name := range seeds {
		if isRustIdent(name) {
			set[name] = true
		}
	}
	assign := regexp.MustCompile(`\blet\s+(?:mut\s+)?([^=;]+?)\s*=\s*([^;]+)`)
	code := maskRustCode(joinLines(lines))
	codeLines := strings.Split(code, "\n")
	for changed := true; changed; {
		changed = false
		for i := range lines {
			if i >= len(codeLines) {
				continue
			}
			for _, m := range assign.FindAllStringSubmatch(codeLines[i], -1) {
				lhs, _ := splitRustTopColon(strings.TrimSpace(m[1]))
				lhs = strings.TrimSpace(strings.TrimPrefix(lhs, "mut "))
				if isRustIdent(lhs) && !set[lhs] && rustControllable(m[2], set) {
					set[lhs] = true
					changed = true
				}
			}
		}
	}
	return set
}

func rustControllable(expr string, names map[string]bool) bool {
	for name := range names {
		if containsWord(expr, name) {
			return true
		}
	}
	return false
}

func rustPathGuarded(arg, body string) bool {
	arg = strings.TrimSpace(arg)
	if !isRustIdent(arg) {
		return false
	}
	name := regexp.QuoteMeta(arg)
	assignedCanonicalPath := regexp.MustCompile(`\blet\s+(?:mut\s+)?` + name + `\s*=\s*[^;\n]*(?:\.canonicalize\s*\(\)|(?:std::|tokio::)?fs::canonicalize\s*\()`).MatchString(body)
	checked := regexp.MustCompile(`\b` + name + `\.starts_with\s*\(`).MatchString(body)
	return assignedCanonicalPath && checked
}

func rustMatchClose(src string, open int, left, right byte) int {
	if open < 0 || open >= len(src) || src[open] != left {
		return -1
	}
	depth := 0
	for i := open; i < len(src); i++ {
		if src[i] == left {
			depth++
		} else if src[i] == right {
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func isRustIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if (r != '_' && !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z')) &&
			(i == 0 || r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func rustSecretIssues(path, src string) []Issue {
	masked := maskRustComments(src)
	lines := strings.Split(masked, "\n")
	original := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	secret := regexp.MustCompile(`(?i)\b(?:const|static)\s+([A-Za-z_]\w*)\s*:\s*[^=]+?=\s*"([^"\n]{8,})"`)
	var out []Issue
	for i, line := range lines {
		m := secret.FindStringSubmatch(line)
		if m == nil || isPlaceholderVal(m[2]) {
			continue
		}
		known := isKnownSecretValue(m[2])
		if known || secretNameRe.MatchString(m[1]) && len(m[2]) >= 14 && shannon(m[2]) >= 3.8 {
			if i < len(original) {
				severity, title := SeverityMedium, "Possible hardcoded secret in Rust source"
				if known {
					severity, title = SeverityHigh, "Hardcoded secret in Rust source"
				}
				out = append(out, issue(path, "MCP806", title, severity, i+1, redactSecretValue(original[i], m[2]),
					"Move credentials to an environment variable or secret store and rotate any exposed value."))
			}
		}
	}
	return out
}

// maskRustComments preserves offsets and newlines while removing line and
// nested block comments. String literals are skipped so comment markers inside
// them remain untouched.
func maskRustComments(src string) string { return rustMask(src, false) }

// maskRustCode additionally blanks string and character literals so delimiters
// or sink-like examples inside literals cannot be mistaken for executable code.
func maskRustCode(src string) string { return rustMask(src, true) }

func rustMask(src string, maskStrings bool) string {
	b := []byte(src)
	mask := func(start, end int) {
		for j := start; j < end && j < len(b); j++ {
			if b[j] != '\n' {
				b[j] = ' '
			}
		}
	}
	for i := 0; i < len(b); {
		if b[i] == '/' && i+1 < len(b) && b[i+1] == '/' {
			start := i
			i += 2
			for i < len(b) && b[i] != '\n' {
				i++
			}
			mask(start, i)
			continue
		}
		if b[i] == '/' && i+1 < len(b) && b[i+1] == '*' {
			start, depth := i, 1
			i += 2
			for i < len(b) && depth > 0 {
				if i+1 < len(b) && b[i] == '/' && b[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < len(b) && b[i] == '*' && b[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			mask(start, i)
			continue
		}
		// Raw strings use r###"..."### and byte raw strings use br###"..."###.
		rawStart := i
		prefix := i
		if b[prefix] == 'b' && prefix+1 < len(b) && b[prefix+1] == 'r' {
			prefix++
		}
		if b[prefix] == 'r' {
			q := prefix + 1
			for q < len(b) && b[q] == '#' {
				q++
			}
			if q < len(b) && b[q] == '"' {
				hashes := q - prefix - 1
				end := q + 1
				for end < len(b) {
					if b[end] == '"' {
						x := end + 1
						for n := 0; n < hashes && x < len(b) && b[x] == '#'; n++ {
							x++
						}
						if x-end == hashes+1 {
							end = x
							break
						}
					}
					end++
				}
				if maskStrings {
					mask(rawStart, end)
				}
				i = end
				continue
			}
		}
		quote := i
		if b[i] == 'b' && i+1 < len(b) && (b[i+1] == '"' || b[i+1] == '\'') {
			quote++
		}
		if b[quote] == '"' {
			start := i
			i = quote + 1
			for i < len(b) {
				if b[i] == '\\' {
					i += 2
				} else if b[i] == '"' {
					i++
					break
				} else {
					i++
				}
			}
			if maskStrings {
				mask(start, i)
			}
			continue
		}
		if b[quote] == '\'' {
			start := i
			j := quote + 1
			for j < len(b) && b[j] != '\n' {
				if b[j] == '\\' {
					j += 2
					continue
				}
				if b[j] == '\'' {
					i = j + 1
					if maskStrings {
						mask(start, i)
					}
					break
				}
				j++
			}
			if i == start {
				i++ // Rust lifetime, such as 'a or 'static.
			}
			continue
		}
		i++
	}
	return string(b)
}

func dedupStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
