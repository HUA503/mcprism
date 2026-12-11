package sast

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	maxPythonModuleDepth = 8
	maxPythonModuleFiles = 64
	maxPythonModuleBytes = 16 << 20
)

type pythonFunctionScopes struct {
	functions  map[string]map[string]handlerBlock
	staticMaps map[string]map[string]bool
	imports    map[string]pythonImports
	root       string
	bytes      int64
	files      int
	limited    bool
}

type pythonImports struct {
	modules          map[string]string
	calls            map[string]string
	ambiguousModules map[string]bool
	ambiguousCalls   map[string]bool
}

func analyzePython(path string) []Issue {
	issues, _ := analyzePythonDetailed(path)
	return issues
}

func analyzePythonDetailed(path string, scanRoots ...string) ([]Issue, bool) {
	lines, src := readLines(path)
	if src == "" {
		return nil, false
	}
	var out []Issue
	rootBytes := int64(len(src))
	if info, err := os.Stat(path); err == nil {
		rootBytes = info.Size()
	}
	root := filepath.Dir(path)
	if len(scanRoots) > 0 && strings.TrimSpace(scanRoots[0]) != "" {
		root = scanRoots[0]
		if info, err := os.Stat(root); err == nil && !info.IsDir() {
			root = filepath.Dir(root)
		}
	}
	if absoluteRoot, err := filepath.Abs(root); err == nil {
		root = absoluteRoot
	}
	scopes := &pythonFunctionScopes{
		functions:  map[string]map[string]handlerBlock{},
		staticMaps: map[string]map[string]bool{},
		imports:    map[string]pythonImports{},
		root:       root,
		bytes:      rootBytes,
		files:      1,
	}
	buildPythonFunctionScope(path, lines, 0, scopes)
	for _, b := range extractPythonHandlers(lines) {
		b.path = path
		out = append(out, scanReachablePython(path, b, scopes)...)
	}
	for _, b := range extractPythonRegisteredHandlers(lines, extractPythonFunctions(lines)) {
		b.path = path
		out = append(out, scanReachablePython(path, b, scopes)...)
	}
	for _, l := range maskedPythonLines(lines) {
		out = append(out, lineSecretIssues(path, l)...)
	}
	return dedupIssues(out), scopes.limited
}

// ---------- handler extraction ----------

var pyToolDecRe = regexp.MustCompile(`@[\w\.]+\.(tool|call_tool)\b`)
var pyDefRe = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)
var pyCallRe = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\(`)
var pyAssignmentTargetRe = regexp.MustCompile(`^\s*([A-Za-z_]\w*)(?:\s*:\s*[^=]+)?\s*=\s*(.*?)\s*$`)
var pyKeywordArgRe = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*=\s*(.*)$`)
var pyNestedDefRe = regexp.MustCompile(`^(?:async\s+)?def\b`)
var pyReturnExprRe = regexp.MustCompile(`^return\s+(.+?)\s*(?:#.*)?$`)
var pyCallableExprRe = regexp.MustCompile(`^[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*$`)
var pyFromImportRe = regexp.MustCompile(`^from\s+(\.*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*|\.+)\s+import\s+(.+?)\s*$`)
var pyImportRe = regexp.MustCompile(`^import\s+(.+?)\s*$`)
var pyFieldAssignRe = regexp.MustCompile(`^\s*([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*|\s*\[[^\n]+\]))\s*(\*\*=|//=|\+=|-=|\*=|/=|%=|\|=|&=|\^=|>>=|<<=|=)\s*(.*)$`)
var pyFieldBaseRe = regexp.MustCompile(`^([A-Za-z_]\w*)\s*(?:\.|\[)`)
var pyAbsoluteWindowsPathRe = regexp.MustCompile(`^(?:[rRuU])?["'](?:[A-Za-z]:[/\\]|[/\\]{2})`)

// pythonImportStatements joins parenthesized or backslash-continued imports
// before parsing. Sink alias tracking and local-helper resolution share this
// path so multiline imports behave consistently.
func pythonImportStatements(lines []srcLine, topLevelOnly bool) []string {
	var statements []string
	var parts []string
	depth := 0
	continued := false
	for _, line := range maskedPythonLines(lines) {
		text := strings.TrimSpace(line.text)
		if len(parts) == 0 {
			if text == "" || topLevelOnly && indentOf(line.text) != 0 {
				continue
			}
			if !strings.HasPrefix(text, "import ") && !strings.HasPrefix(text, "from ") {
				continue
			}
		} else if text == "" && !continued && depth == 0 {
			statements = append(statements, strings.Join(parts, " "))
			parts = nil
			continue
		}

		backslash := strings.HasSuffix(text, "\\")
		if backslash {
			text = strings.TrimSpace(strings.TrimSuffix(text, "\\"))
		}
		parts = append(parts, text)
		depth += strings.Count(text, "(") - strings.Count(text, ")")
		continued = backslash
		if depth <= 0 && !continued {
			statements = append(statements, strings.Join(parts, " "))
			parts = nil
			depth = 0
		}
	}
	if len(parts) > 0 {
		statements = append(statements, strings.Join(parts, " "))
	}
	return statements
}

func parsePythonImports(lines []srcLine, topLevelOnly bool) pythonImports {
	imports := pythonImports{
		modules: map[string]string{}, calls: map[string]string{},
		ambiguousModules: map[string]bool{}, ambiguousCalls: map[string]bool{},
	}
	add := func(dst map[string]string, ambiguous map[string]bool, alias, target string) {
		if alias == "" || ambiguous[alias] {
			return
		}
		if prior, exists := dst[alias]; exists && prior != target {
			delete(dst, alias)
			ambiguous[alias] = true
			return
		}
		dst[alias] = target
	}
	for _, text := range pythonImportStatements(lines, topLevelOnly) {
		if m := pyImportRe.FindStringSubmatch(text); m != nil {
			for _, item := range strings.Split(m[1], ",") {
				fields := strings.Fields(strings.TrimSpace(item))
				if len(fields) == 0 || (len(fields) != 1 && (len(fields) != 3 || fields[1] != "as")) {
					continue
				}
				module := fields[0]
				if len(fields) == 3 {
					add(imports.modules, imports.ambiguousModules, fields[2], module)
				} else if len(fields) == 1 {
					// `import package.submodule` binds the top-level package name.
					alias := module
					if dot := strings.IndexByte(alias, '.'); dot >= 0 {
						alias = alias[:dot]
					}
					add(imports.modules, imports.ambiguousModules, alias, module)
				}
			}
			continue
		}
		m := pyFromImportRe.FindStringSubmatch(text)
		if m == nil || strings.HasPrefix(m[1], ".") {
			continue
		}
		for _, item := range strings.Split(strings.Trim(strings.TrimSpace(m[2]), "()"), ",") {
			fields := strings.Fields(strings.TrimSpace(item))
			if len(fields) == 0 || (len(fields) != 1 && (len(fields) != 3 || fields[1] != "as")) {
				continue
			}
			name, alias := fields[0], fields[0]
			if len(fields) == 3 {
				alias = fields[2]
			}
			if isIdent(name) && isIdent(alias) {
				add(imports.calls, imports.ambiguousCalls, alias, m[1]+"."+name)
			}
		}
	}
	return imports
}

type pythonCall struct {
	start, end int
	canonical  string
}

func pythonCalls(text string, imports pythonImports, targets ...string) []pythonCall {
	var calls []pythonCall
	seen := map[string]bool{}
	callableAliases := pythonCallableAliases(text, imports)
	for _, target := range targets {
		names := map[string]bool{target: true}
		for alias, canonical := range imports.calls {
			if canonical == target {
				names[alias] = true
			}
		}
		for alias, module := range imports.modules {
			if strings.HasPrefix(target, module+".") {
				names[alias+strings.TrimPrefix(target, module)] = true
			}
		}
		for alias, canonical := range callableAliases {
			if canonical == target {
				names[alias] = true
			}
		}
		alternatives := make([]string, 0, len(names))
		for name := range names {
			alternatives = append(alternatives, regexp.QuoteMeta(name))
		}
		re := regexp.MustCompile(`\b(?:` + strings.Join(alternatives, "|") + `)\s*\(`)
		for _, match := range re.FindAllStringIndex(text, -1) {
			key := fmt.Sprintf("%d:%d:%s", match[0], match[1], target)
			if !seen[key] {
				seen[key] = true
				calls = append(calls, pythonCall{start: match[0], end: match[1], canonical: target})
			}
		}
	}
	sort.Slice(calls, func(i, j int) bool { return calls[i].start < calls[j].start })
	return calls
}

// pythonHTTPURLArgument selects the URL across simple verb calls and generic
// request/stream methods, whose first positional argument is the HTTP method.
func pythonHTTPURLArgument(args, target string) string {
	var positional []string
	for _, arg := range splitCallArgs(args) {
		if m := pyKeywordArgRe.FindStringSubmatch(arg); m != nil {
			if m[1] == "url" {
				return strings.TrimSpace(m[2])
			}
			continue
		}
		positional = append(positional, strings.TrimSpace(arg))
	}
	index := 0
	if strings.HasSuffix(target, ".request") || strings.HasSuffix(target, ".stream") {
		index = 1 // requests/httpx.request(method, url, ...)
	}
	if index >= len(positional) {
		return ""
	}
	return positional[index]
}

func pythonCommandArgument(args, keyword string) string {
	for _, arg := range splitCallArgs(args) {
		if match := pyKeywordArgRe.FindStringSubmatch(arg); match != nil {
			if match[1] == keyword {
				return strings.TrimSpace(match[2])
			}
			continue
		}
		return strings.TrimSpace(arg)
	}
	return ""
}

func pythonAsyncioLoopReceivers(text string, imports pythonImports) map[string]bool {
	getters := []string{"asyncio.get_event_loop", "asyncio.get_running_loop"}
	receivers := map[string]bool{}
	ambiguous := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		match := pyAssignmentTargetRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		name, expression := match[1], strings.TrimSpace(match[2])
		isLoop := false
		for _, call := range pythonCalls(expression, imports, getters...) {
			open := call.end - 1
			close := matchClose(expression, open, '(', ')')
			if close >= 0 && strings.TrimSpace(expression[:call.start]) == "" && strings.TrimSpace(expression[close+1:]) == "" {
				isLoop = true
				break
			}
		}
		if ambiguous[name] {
			continue
		}
		if prior, exists := receivers[name]; exists {
			if prior != isLoop || !isLoop {
				delete(receivers, name)
				ambiguous[name] = true
			}
			continue
		}
		if isLoop {
			receivers[name] = true
		}
	}
	return receivers
}

func pythonPositionalArguments(args string) []string {
	var positional []string
	for _, arg := range splitCallArgs(args) {
		if pyKeywordArgRe.MatchString(arg) {
			continue
		}
		positional = append(positional, strings.TrimSpace(arg))
	}
	return positional
}

func pythonOSProcessTargets() []string {
	return []string{
		"os.execl", "os.execle", "os.execlp", "os.execlpe",
		"os.execv", "os.execve", "os.execvp", "os.execvpe",
		"os.spawnl", "os.spawnle", "os.spawnlp", "os.spawnlpe",
		"os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe",
		"os.posix_spawn", "os.posix_spawnp",
		"os.startfile",
	}
}

func pythonOSProcessArgumentIndexes(call string) (pathIndex, argsIndex int, ok bool) {
	switch {
	case call == "os.startfile":
		return 0, 2, true // path, operation, arguments
	case strings.HasPrefix(call, "os.spawn"):
		return 1, 2, true // mode, file, args...
	case strings.HasPrefix(call, "os.exec"), strings.HasPrefix(call, "os.posix_spawn"):
		return 0, 1, true // file/path, args...
	default:
		return 0, 0, false
	}
}

// pythonHTTPClientReceivers recognizes explicitly constructed HTTP clients;
// unknown receivers are left alone to avoid treating arbitrary .get() methods
// as network sinks.
func pythonHTTPClientReceivers(text string, imports pythonImports) map[string]bool {
	constructors := []string{"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient", "aiohttp.ClientSession"}
	assignments := map[string]string{}
	ambiguous := map[string]bool{}
	contextClients := map[string]bool{}
	withClientRe := regexp.MustCompile(`^\s*(?:async\s+)?with\s+(.+?)\s+as\s+([A-Za-z_]\w*)\s*:`)
	for _, line := range strings.Split(text, "\n") {
		if m := withClientRe.FindStringSubmatch(line); m != nil {
			expression, name := strings.TrimSpace(m[1]), m[2]
			for _, constructor := range pythonCalls(expression, imports, constructors...) {
				open := constructor.end - 1
				close := matchClose(expression, open, '(', ')')
				if close >= 0 && strings.TrimSpace(expression[:constructor.start]) == "" && strings.TrimSpace(expression[close+1:]) == "" {
					contextClients[name] = true
					break
				}
			}
		}
		m := pyAssignmentTargetRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, expression := m[1], strings.TrimSpace(m[2])
		isHTTPClient := false
		for _, constructor := range pythonCalls(expression, imports, constructors...) {
			open := constructor.end - 1
			close := matchClose(expression, open, '(', ')')
			if close >= 0 && strings.TrimSpace(expression[:constructor.start]) == "" && strings.TrimSpace(expression[close+1:]) == "" {
				isHTTPClient = true
				break
			}
		}
		if prior, exists := assignments[name]; exists {
			if prior != expression {
				delete(assignments, name)
				ambiguous[name] = true
			}
			continue
		}
		if isHTTPClient && !ambiguous[name] {
			assignments[name] = expression
		} else if ambiguous[name] {
			delete(assignments, name)
		}
	}
	clients := make(map[string]bool, len(assignments))
	for name := range assignments {
		clients[name] = true
	}
	for name := range contextClients {
		if !ambiguous[name] {
			clients[name] = true
		}
	}
	return clients
}

// pythonCallableAliases follows simple local assignments of imported callables,
// such as `run = subprocess.run` or `fetch = httpx.get`. This catches common
// sink indirection while omitting names reassigned to a different or dynamic value.
func pythonCallableAliases(text string, imports pythonImports) map[string]string {
	assignments := map[string]string{}
	ambiguous := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		m := pyAssignmentTargetRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		alias, expr := m[1], strings.ReplaceAll(m[2], " ", "")
		if strings.HasPrefix(strings.TrimSpace(expr), "=") {
			continue
		}
		if !pyCallableExprRe.MatchString(m[2]) {
			delete(assignments, alias)
			ambiguous[alias] = true
			continue
		}
		if prior, exists := assignments[alias]; exists && prior != expr {
			delete(assignments, alias)
			ambiguous[alias] = true
			continue
		}
		if !ambiguous[alias] {
			assignments[alias] = expr
		}
	}

	aliases := map[string]string{}
	for changed := true; changed; {
		changed = false
		for alias, expr := range assignments {
			if ambiguous[alias] {
				continue
			}
			canonical := aliases[expr]
			if canonical == "" {
				canonical = imports.calls[expr]
			}
			if canonical == "" {
				for moduleAlias, module := range imports.modules {
					if expr == moduleAlias || strings.HasPrefix(expr, moduleAlias+".") {
						canonical = module + strings.TrimPrefix(expr, moduleAlias)
						break
					}
				}
			}
			if canonical == "" && strings.Contains(expr, ".") {
				canonical = expr
			}
			if canonical != "" && aliases[alias] != canonical {
				aliases[alias] = canonical
				changed = true
			}
		}
	}
	return aliases
}

func mergePythonImports(base, local pythonImports) pythonImports {
	merged := pythonImports{
		modules: map[string]string{}, calls: map[string]string{},
		ambiguousModules: map[string]bool{}, ambiguousCalls: map[string]bool{},
	}
	for alias, target := range base.modules {
		merged.modules[alias] = target
	}
	for alias, target := range local.modules {
		merged.modules[alias] = target
	}
	for alias, target := range base.calls {
		merged.calls[alias] = target
	}
	for alias := range local.ambiguousModules {
		delete(merged.modules, alias)
		merged.ambiguousModules[alias] = true
	}
	for alias := range local.ambiguousCalls {
		delete(merged.calls, alias)
		merged.ambiguousCalls[alias] = true
	}
	for alias, target := range local.calls {
		if !merged.ambiguousCalls[alias] {
			merged.calls[alias] = target
		}
	}
	for alias, target := range local.modules {
		if !merged.ambiguousModules[alias] {
			merged.modules[alias] = target
		}
	}
	return merged
}

func buildPythonFunctionScope(path string, lines []srcLine, depth int, scopes *pythonFunctionScopes) map[string]handlerBlock {
	key := filepath.Clean(path)
	if functions, ok := scopes.functions[key]; ok {
		return functions
	}
	functions := extractPythonFunctions(lines)
	for name, helper := range functions {
		helper.path = path
		functions[name] = helper
	}
	// Store the partial scope before recursion so circular imports terminate.
	scopes.functions[key] = functions
	scopes.staticMaps[key] = pyStaticMapNames(lines, nil)
	scopes.imports[key] = parsePythonImports(lines, true)
	localNames := map[string]bool{}
	masked := maskedPythonLines(lines)
	for i := 0; i < len(masked); i++ {
		name, _, defEnd, ok := parsePyDefAt(masked, i)
		if ok {
			localNames[name] = true
			i = defEnd
		}
	}
	mergePythonImportedFunctions(path, lines, functions, localNames, depth, scopes)
	return functions
}

// mergePythonImportedFunctions resolves explicit imports from bounded local
// Python modules. Ambiguous aliases and star imports stay unresolved.
func mergePythonImportedFunctions(path string, lines []srcLine, functions map[string]handlerBlock, localNames map[string]bool, depth int, scopes *pythonFunctionScopes) {
	type importedHelper struct {
		block handlerBlock
		count int
	}
	candidates := map[string]importedHelper{}
	for _, text := range pythonImportStatements(lines, false) {
		if m := pyImportRe.FindStringSubmatch(text); m != nil {
			for _, item := range strings.Split(m[1], ",") {
				fields := strings.Fields(strings.TrimSpace(item))
				if len(fields) == 0 || (len(fields) != 1 && (len(fields) != 3 || fields[1] != "as")) {
					continue
				}
				module := fields[0]
				alias := module
				if len(fields) == 3 {
					alias = fields[2]
				} else if dot := strings.LastIndexByte(alias, '.'); dot >= 0 {
					alias = alias[:dot]
				}
				modulePath := pythonLocalModulePath(path, module, scopes.root)
				if modulePath == "" || localNames[alias] {
					continue
				}
				moduleFunctions, ok := pythonImportedScope(modulePath, depth, scopes)
				if !ok {
					continue
				}
				prefix := alias
				if len(fields) == 1 {
					prefix += strings.TrimPrefix(module, alias)
				}
				for name, helper := range moduleFunctions {
					// Import only definitions from the target module itself. Dotted
					// keys already represent its own explicitly imported helpers.
					if strings.Contains(name, ".") {
						continue
					}
					key := prefix + "." + name
					if localNames[key] {
						continue
					}
					helper.name = key
					functions[key] = helper
				}
			}
			continue
		}
		m := pyFromImportRe.FindStringSubmatch(text)
		if m == nil {
			continue
		}
		modulePath := pythonLocalModulePath(path, m[1], scopes.root)
		if modulePath == "" {
			continue
		}
		moduleFunctions, ok := pythonImportedScope(modulePath, depth, scopes)
		if !ok {
			continue
		}
		for _, item := range strings.Split(strings.Trim(strings.TrimSpace(m[2]), "()"), ",") {
			fields := strings.Fields(strings.TrimSpace(item))
			if len(fields) == 0 || fields[0] == "*" {
				continue
			}
			original, alias := fields[0], fields[0]
			if len(fields) == 3 && fields[1] == "as" {
				alias = fields[2]
			} else if len(fields) != 1 {
				continue
			}
			helper, exists := moduleFunctions[original]
			if !exists || localNames[alias] {
				continue
			}
			helper.name = alias
			candidate := candidates[alias]
			candidate.block = helper
			candidate.count++
			candidates[alias] = candidate
		}
	}
	for alias, candidate := range candidates {
		if candidate.count != 1 || localNames[alias] {
			continue
		}
		functions[alias] = candidate.block
	}
}

func pythonImportedScope(modulePath string, depth int, scopes *pythonFunctionScopes) (map[string]handlerBlock, bool) {
	moduleKey := filepath.Clean(modulePath)
	if functions, ok := scopes.functions[moduleKey]; ok {
		return functions, true
	}
	if scopes.files >= maxPythonModuleFiles || depth >= maxPythonModuleDepth {
		scopes.limited = true
		return nil, false
	}
	info, err := os.Lstat(modulePath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSourceFileSize ||
		scopes.bytes+info.Size() > maxPythonModuleBytes {
		if info != nil && (info.Size() > maxSourceFileSize || scopes.bytes+info.Size() > maxPythonModuleBytes) {
			scopes.limited = true
		}
		return nil, false
	}
	moduleLines, moduleSrc := readLines(modulePath)
	if moduleSrc == "" || scopes.bytes+int64(len(moduleSrc)) > maxPythonModuleBytes {
		if moduleSrc != "" {
			scopes.limited = true
		}
		return nil, false
	}
	scopes.bytes += info.Size()
	scopes.files++
	return buildPythonFunctionScope(modulePath, moduleLines, depth+1, scopes), true
}

func pythonLocalModulePath(path, module, root string) string {
	dotCount := len(module) - len(strings.TrimLeft(module, "."))
	name := module[dotCount:]
	if strings.TrimSpace(root) == "" {
		root = filepath.Dir(path)
	}
	root, err := filepath.Abs(root)
	if err != nil {
		return ""
	}
	path, err = filepath.Abs(path)
	if err != nil || !pythonPathWithin(root, path) {
		return ""
	}
	baseDir := filepath.Dir(path)
	if dotCount > 0 {
		// A single leading dot is relative to this package directory; each
		// additional dot moves up one package level. Require an explicit
		// package marker before each ascent so a hostile import cannot make a
		// single-file scan read arbitrary parent directories.
		for i := 1; i < dotCount; i++ {
			if filepath.Clean(baseDir) == filepath.Clean(root) {
				return ""
			}
			marker, err := os.Lstat(filepath.Join(baseDir, "__init__.py"))
			if err != nil || !marker.Mode().IsRegular() {
				return ""
			}
			baseDir = filepath.Dir(baseDir)
		}
		if dotCount > 1 {
			marker, err := os.Lstat(filepath.Join(baseDir, "__init__.py"))
			if err != nil || !marker.Mode().IsRegular() {
				return ""
			}
		}
	} else {
		baseDir = root
	}
	var parts []string
	if name != "" {
		parts = strings.Split(name, ".")
	}
	for index, part := range parts {
		if !isIdent(part) {
			return ""
		}
		if dotCount == 0 && index < len(parts)-1 {
			marker, err := os.Lstat(filepath.Join(baseDir, filepath.Join(parts[:index+1]...), "__init__.py"))
			if err != nil || !marker.Mode().IsRegular() {
				return ""
			}
		}
	}
	var candidates []string
	if name == "" {
		candidates = []string{filepath.Join(baseDir, "__init__.py")}
	} else {
		modulePath := filepath.Join(baseDir, filepath.Join(parts...))
		candidates = []string{modulePath + ".py", filepath.Join(modulePath, "__init__.py")}
	}
	var candidate string
	for _, option := range candidates {
		info, statErr := os.Lstat(option)
		if statErr == nil && info.Mode().IsRegular() {
			if candidate != "" {
				return "" // A module and package with the same name are ambiguous.
			}
			candidate = option
		}
	}
	if candidate == "" || !pythonPathWithin(root, candidate) {
		return ""
	}
	resolvedRoot, rootErr := filepath.EvalSymlinks(root)
	resolvedCandidate, candidateErr := filepath.EvalSymlinks(candidate)
	if rootErr != nil || candidateErr != nil || !pythonPathWithin(resolvedRoot, resolvedCandidate) {
		return ""
	}
	info, err := os.Stat(resolvedCandidate)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxSourceFileSize {
		return ""
	}
	return resolvedCandidate
}

func pythonPathWithin(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil || filepath.IsAbs(rel) || rel == ".." {
		return false
	}
	return !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func extractPythonHandlers(lines []srcLine) []handlerBlock {
	var blocks []handlerBlock
	n := len(lines)
	masked := maskedPythonLines(lines)
	for i := 0; i < n; i++ {
		t := strings.TrimSpace(lines[i].text)
		if !strings.HasPrefix(t, "@") || !pyToolDecRe.MatchString(t) {
			continue
		}
		isCallTool := strings.Contains(t, "call_tool")
		decoratorEnd, ok := pythonDecoratorEnd(lines, i)
		if !ok {
			continue
		}
		// Skip stacked decorators, including multiline SDK decorators, to reach
		// the function definition without mistaking decorator arguments for code.
		j := decoratorEnd + 1
		for j < n {
			tt := strings.TrimSpace(lines[j].text)
			if tt == "" || strings.HasPrefix(tt, "#") {
				j++
				continue
			}
			if strings.HasPrefix(tt, "@") {
				if pyToolDecRe.MatchString(tt) && strings.Contains(tt, "call_tool") {
					isCallTool = true
				}
				end, ok := pythonDecoratorEnd(lines, j)
				if !ok {
					break
				}
				j = end + 1
				continue
			}
			break
		}
		if j >= n {
			continue
		}
		fnName, params, defEnd, ok := parsePyDefAt(masked, j)
		if !ok {
			continue
		}
		baseIndent := indentOf(lines[j].text)
		body := pyBodyRangeFrom(lines, defEnd+1, baseIndent)
		if body == nil {
			continue
		}
		if isCallTool {
			params = append(params, "arguments")
		}
		blocks = append(blocks, handlerBlock{name: fnName, params: params, pyParams: append([]string(nil), params...), lines: body})
		i = defEnd
	}
	return blocks
}

// pythonDecoratorEnd returns the last line of a decorator. It tracks quoted
// strings so a parenthesis in a tool title or description cannot end a
// multiline decorator early.
func pythonDecoratorEnd(lines []srcLine, start int) (int, bool) {
	depth := 0
	opened := false
	var quote byte
	triple := false
	for lineIndex := start; lineIndex < len(lines); lineIndex++ {
		line := lines[lineIndex].text
		for i := 0; i < len(line); i++ {
			ch := line[i]
			if quote != 0 {
				if ch == '\\' {
					i++
					continue
				}
				if triple && i+2 < len(line) && ch == quote && line[i+1] == quote && line[i+2] == quote {
					quote, triple = 0, false
					i += 2
					continue
				}
				if !triple && ch == quote {
					quote = 0
				}
				continue
			}
			if ch == '\'' || ch == '"' {
				quote = ch
				triple = i+2 < len(line) && line[i+1] == ch && line[i+2] == ch
				if triple {
					i += 2
				}
				continue
			}
			switch ch {
			case '(':
				opened = true
				depth++
			case ')':
				if opened {
					depth--
					if depth == 0 {
						return lineIndex, true
					}
				}
			}
		}
		if !opened {
			return lineIndex, true
		}
	}
	return 0, false
}

var pyRegisteredToolCallRe = regexp.MustCompile(`\.\s*(add_tool|register_tool|addTool|registerTool|tool)\s*\(`)

// extractPythonRegisteredHandlers recognizes callback functions passed to
// common tool-registration methods, in addition to decorator-based SDKs. It
// only follows a direct reference to an unambiguous function defined locally.
func extractPythonRegisteredHandlers(sourceLines []srcLine, functions map[string]handlerBlock) []handlerBlock {
	lines := maskedPythonLines(sourceLines)
	var masked strings.Builder
	for i, line := range lines {
		if i > 0 {
			masked.WriteByte('\n')
		}
		masked.WriteString(line.text)
	}
	text := masked.String()
	var out []handlerBlock
	seen := map[string]bool{}
	for _, match := range pyRegisteredToolCallRe.FindAllStringSubmatchIndex(text, -1) {
		open := strings.IndexByte(text[match[0]:match[1]], '(')
		if open < 0 {
			continue
		}
		open += match[0]
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		var positional []string
		var callback string
		for _, arg := range splitCallArgs(text[open+1 : close]) {
			if eq := strings.IndexByte(arg, '='); eq >= 0 {
				key, value := strings.TrimSpace(arg[:eq]), strings.TrimSpace(arg[eq+1:])
				switch key {
				case "handler", "callback", "func", "function":
					callback = value
				}
			} else {
				positional = append(positional, strings.TrimSpace(arg))
			}
		}
		if callback == "" && len(positional) > 0 {
			callback = positional[len(positional)-1]
		}
		if !isIdent(callback) || seen[callback] {
			continue
		}
		block, ok := functions[callback]
		if !ok {
			continue
		}
		block.name = callback
		out = append(out, block)
		seen[callback] = true
	}
	return out
}

func parsePyDef(line string) (string, []string, bool) {
	match := pyDefRe.FindStringSubmatchIndex(line)
	if match == nil {
		return "", nil, false
	}
	open := strings.LastIndexByte(line[:match[1]], '(')
	close := pythonMatchingDelimiter(line, open)
	if open < 0 || close < 0 {
		return "", nil, false
	}
	var params []string
	for _, p := range splitPythonTopLevel(line[open+1:close], ',') {
		p = strings.TrimSpace(p)
		if p == "/" || p == "*" {
			continue
		}
		if eq := pythonTopLevelIndex(p, '='); eq >= 0 {
			p = strings.TrimSpace(p[:eq])
		}
		if ci := pythonTopLevelIndex(p, ':'); ci >= 0 {
			p = strings.TrimSpace(p[:ci])
		}
		p = strings.TrimLeft(p, "*")
		if p == "" || p == "self" || p == "cls" {
			continue
		}
		params = append(params, p)
	}
	return line[match[2]:match[3]], params, true
}

// pythonMatchingDelimiter finds the matching close for an opening parenthesis,
// while ignoring delimiters inside strings and nested (), [] and {} literals.
func pythonMatchingDelimiter(text string, start int) int {
	if start < 0 || start >= len(text) || text[start] != '(' {
		return -1
	}
	stack := []byte{'('}
	var quote byte
	triple := false
	for i := start + 1; i < len(text); i++ {
		ch := text[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if triple && i+2 < len(text) && ch == quote && text[i+1] == quote && text[i+2] == quote {
				quote, triple = 0, false
				i += 2
				continue
			}
			if !triple && ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			triple = i+2 < len(text) && text[i+1] == ch && text[i+2] == ch
			if triple {
				i += 2
			}
			continue
		}
		switch ch {
		case '(', '[', '{':
			stack = append(stack, ch)
		case ')', ']', '}':
			if len(stack) == 0 || !pythonDelimitersMatch(stack[len(stack)-1], ch) {
				return -1
			}
			stack = stack[:len(stack)-1]
			if len(stack) == 0 {
				return i
			}
		}
	}
	return -1
}

func pythonDelimitersMatch(open, close byte) bool {
	return open == '(' && close == ')' || open == '[' && close == ']' || open == '{' && close == '}'
}

func splitPythonTopLevel(text string, delimiter byte) []string {
	var out []string
	start := 0
	stack := make([]byte, 0, 4)
	var quote byte
	triple := false
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if triple && i+2 < len(text) && ch == quote && text[i+1] == quote && text[i+2] == quote {
				quote, triple = 0, false
				i += 2
				continue
			}
			if !triple && ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			triple = i+2 < len(text) && text[i+1] == ch && text[i+2] == ch
			if triple {
				i += 2
			}
			continue
		}
		switch ch {
		case '(', '[', '{':
			stack = append(stack, ch)
		case ')', ']', '}':
			if len(stack) > 0 && pythonDelimitersMatch(stack[len(stack)-1], ch) {
				stack = stack[:len(stack)-1]
			}
		default:
			if ch == delimiter && len(stack) == 0 {
				out = append(out, text[start:i])
				start = i + 1
			}
		}
	}
	return append(out, text[start:])
}

func pythonTopLevelIndex(text string, target byte) int {
	stack := make([]byte, 0, 4)
	var quote byte
	triple := false
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if quote != 0 {
			if ch == '\\' {
				i++
				continue
			}
			if triple && i+2 < len(text) && ch == quote && text[i+1] == quote && text[i+2] == quote {
				quote, triple = 0, false
				i += 2
				continue
			}
			if !triple && ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			triple = i+2 < len(text) && text[i+1] == ch && text[i+2] == ch
			if triple {
				i += 2
			}
			continue
		}
		switch ch {
		case '(', '[', '{':
			stack = append(stack, ch)
		case ')', ']', '}':
			if len(stack) > 0 && pythonDelimitersMatch(stack[len(stack)-1], ch) {
				stack = stack[:len(stack)-1]
			}
		default:
			if ch == target && len(stack) == 0 {
				return i
			}
		}
	}
	return -1
}

// parsePyDefAt parses a comment-masked function signature that may span several
// lines and returns the final signature line so callers can start scanning at
// its body.
func parsePyDefAt(lines []srcLine, start int) (string, []string, int, bool) {
	if start < 0 || start >= len(lines) {
		return "", nil, start, false
	}
	definition := strings.TrimSpace(lines[start].text)
	if !strings.HasPrefix(definition, "def ") && !strings.HasPrefix(definition, "async def ") {
		return "", nil, start, false
	}
	end, ok := pythonDecoratorEnd(lines, start)
	if !ok {
		return "", nil, start, false
	}
	header := joinLines(lines[start : end+1])
	name, params, ok := parsePyDef(header)
	return name, params, end, ok
}

// extractPythonFunctions indexes unambiguous same-file function definitions.
// Ambiguous names (for example methods with the same short name) are omitted
// so a call cannot taint an unrelated body.
func extractPythonFunctions(lines []srcLine) map[string]handlerBlock {
	functions := map[string]handlerBlock{}
	ambiguous := map[string]bool{}
	masked := maskedPythonLines(lines)
	for i := 0; i < len(lines); i++ {
		name, params, defEnd, ok := parsePyDefAt(masked, i)
		if !ok || ambiguous[name] {
			continue
		}
		body := pyBodyRangeFrom(lines, defEnd+1, indentOf(lines[i].text))
		if body == nil {
			continue
		}
		if _, exists := functions[name]; exists {
			delete(functions, name)
			ambiguous[name] = true
			continue
		}
		functions[name] = handlerBlock{name: name, params: params, pyParams: append([]string(nil), params...), lines: body}
		i = defEnd
	}
	return functions
}

// scanReachablePython follows tainted positional/keyword arguments through
// unambiguous same-file helpers and explicitly imported, same-directory
// modules. Each helper is scanned only for parameters reached from tool input.
func scanReachablePython(path string, entry handlerBlock, scopes *pythonFunctionScopes) []Issue {
	taintedByName := map[string]map[string]bool{}
	processedByName := map[string]map[string]bool{}
	queue := []handlerBlock{entry}
	var out []Issue
	for head := 0; head < len(queue); head++ {
		block := queue[head]
		declaredParams := block.pyParams
		if declaredParams == nil {
			declaredParams = block.params
		}
		blockPath := block.path
		if blockPath == "" {
			blockPath = path
		}
		moduleKey := filepath.Clean(blockPath)
		functions := scopes.functions[moduleKey]
		staticMaps := scopes.staticMaps[moduleKey]
		seed := pyTaintedNamesWithHelpers(block.lines, block.params, staticMaps, functions, scopes.staticMaps)
		stateKey := moduleKey + "::" + block.name
		known := taintedByName[stateKey]
		if known == nil {
			known = map[string]bool{}
			taintedByName[stateKey] = known
		}
		for _, name := range seed {
			known[name] = true
		}
		processed := processedByName[stateKey]
		if processed == nil {
			processed = map[string]bool{}
			processedByName[stateKey] = processed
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
		issuePath := block.path
		if issuePath == "" {
			issuePath = path
		}
		imports := mergePythonImports(scopes.imports[moduleKey], parsePythonImports(block.lines, false))
		out = append(out, scanPythonBlock(issuePath, block, imports)...)

		text := maskPythonComments(joinLines(block.lines))
		helperAliases, localCallableNames := pythonLocalFunctionAliases(block.lines, declaredParams, functions)
		for _, call := range pyCallRe.FindAllStringSubmatchIndex(text, -1) {
			name := text[call[2]:call[3]]
			helper, ok := helperAliases[name]
			if !ok && !localCallableNames[name] {
				helper, ok = functions[name]
			}
			if call[0] > 0 && text[call[0]-1] == '.' {
				// Resolve only an explicitly imported module alias. Other selector
				// calls may be methods on unrelated objects with the same name.
				selectorStart := call[0] - 1
				for selectorStart > 0 && (isIdentByte(text[selectorStart-1]) || text[selectorStart-1] == '.') {
					selectorStart--
				}
				selector := strings.Trim(text[selectorStart:call[0]-1], ".") + "." + name
				resolved, explicit := functions[selector]
				if explicit {
					helper = resolved
					ok = true
				} else if !ok || (helper.path != "" && filepath.Clean(helper.path) != filepath.Clean(blockPath)) {
					continue
				}
			}
			if !ok {
				continue
			}
			open := call[1] - 1
			close := matchClose(text, open, '(', ')')
			if close < 0 {
				continue
			}
			args := splitCallArgs(text[open+1 : close])
			for i, arg := range args {
				param := pythonParamForArg(arg, i, helper.params)
				if param == "" || !pyControllable(arg, params) {
					continue
				}
				helperPath := helper.path
				if helperPath == "" {
					helperPath = blockPath
				}
				helperKey := filepath.Clean(helperPath) + "::" + helper.name
				if taintedByName[helperKey] == nil {
					taintedByName[helperKey] = map[string]bool{}
				}
				if !taintedByName[helperKey][param] {
					taintedByName[helperKey][param] = true
					child := helper
					child.params = []string{param}
					queue = append(queue, child)
				}
			}
		}
	}
	return out
}

// pythonLocalFunctionAliases follows stable local names assigned to helper
// functions, such as `run = execute` or `run = helpers.execute`. Reassigned,
// parameter-shadowing and dynamic aliases are intentionally left unresolved.
func pythonLocalFunctionAliases(lines []srcLine, params []string, functions map[string]handlerBlock) (map[string]handlerBlock, map[string]bool) {
	values := map[string]map[string]bool{}
	invalid := map[string]bool{}
	localNames := map[string]bool{}
	for _, param := range params {
		invalid[param] = true
		localNames[param] = true
	}
	for _, line := range strings.Split(maskPythonComments(joinLines(lines)), "\n") {
		match := pyAssignmentTargetRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		name := match[1]
		localNames[name] = true
		value := strings.Join(strings.Fields(strings.TrimSpace(match[2])), "")
		if invalid[name] || !pyCallableExprRe.MatchString(value) {
			invalid[name] = true
			continue
		}
		if values[name] == nil {
			values[name] = map[string]bool{}
		}
		values[name][value] = true
	}

	aliases := map[string]handlerBlock{}
	for changed := true; changed; {
		changed = false
		for name, candidates := range values {
			if invalid[name] || len(candidates) != 1 {
				continue
			}
			if _, exists := aliases[name]; exists {
				continue
			}
			var target string
			for candidate := range candidates {
				target = candidate
			}
			if invalid[target] {
				continue
			}
			helper, ok := functions[target]
			if !ok {
				helper, ok = aliases[target]
			}
			if ok {
				aliases[name] = helper
				changed = true
			}
		}
	}
	return aliases, localNames
}

func pythonParamForArg(arg string, position int, params []string) string {
	if eq := strings.Index(arg, "="); eq > 0 && (eq+1 >= len(arg) || arg[eq+1] != '=') {
		name := strings.TrimSpace(arg[:eq])
		for _, p := range params {
			if p == name {
				return p
			}
		}
		return ""
	}
	if position >= 0 && position < len(params) {
		return params[position]
	}
	return ""
}

func pyTaintedNames(lines []srcLine, seeds []string, fileStaticMaps map[string]bool) []string {
	return pyTaintedNamesWithHelpers(lines, seeds, fileStaticMaps, nil, nil)
}

func pyTaintedNamesWithHelpers(lines []srcLine, seeds []string, fileStaticMaps map[string]bool, functions map[string]handlerBlock, staticMapsByPath map[string]map[string]bool) []string {
	set := map[string]bool{}
	for _, name := range seeds {
		if name != "" {
			set[name] = true
		}
	}
	assign := regexp.MustCompile(`^\s*([A-Za-z_]\w*)(?:\s*:[^=]+)?\s*=\s*(.*)$`)
	tupleAssign := regexp.MustCompile(`^\s*[\(\[]?\s*((?:\*?[A-Za-z_]\w*\s*,\s*)+\*?[A-Za-z_]\w*\s*,?)\s*[\)\]]?\s*=\s*(.*)$`)
	mapText := joinLines(maskedPythonLines(lines))
	helperAliases, _ := pythonLocalFunctionAliases(lines, seeds, functions)
	for changed := true; changed; {
		changed = false
		staticMaps := pyStaticMapNames(lines, set)
		for name := range fileStaticMaps {
			staticMaps[name] = true
		}
		// A map literal stops being a static allow-list after a tainted field
		// assignment. Keep subsequent lookups in the taint flow.
		for name := range set {
			if m := pyFieldBaseRe.FindStringSubmatch(name); m != nil {
				delete(staticMaps, m[1])
			}
		}
		params := make([]string, 0, len(set))
		for name := range set {
			params = append(params, name)
		}
		for _, line := range maskedPythonLines(lines) {
			if m := tupleAssign.FindStringSubmatch(line.text); m != nil &&
				!strings.HasPrefix(strings.TrimSpace(m[2]), "=") && pyControllable(m[2], params) {
				for _, target := range strings.Split(strings.TrimSuffix(m[1], ","), ",") {
					target = strings.TrimPrefix(strings.TrimSpace(target), "*")
					if isPyIdent(target) && !set[target] {
						set[target] = true
						changed = true
					}
				}
			}
			if field := pyFieldAssignRe.FindStringSubmatch(line.text); field != nil {
				target := normalizeTaintTarget(field[1])
				if !strings.HasPrefix(strings.TrimSpace(field[3]), "=") && pyControllable(field[3], params) {
					if !set[target] {
						set[target] = true
						changed = true
					}
					if base := pyDynamicMapBase(target); base != "" {
						for alias := range pyMapAliasNames(mapText, base) {
							if !set[alias] {
								set[alias] = true
								changed = true
							}
						}
					}
				}
			}
			m := assign.FindStringSubmatch(line.text)
			if m == nil || strings.HasPrefix(strings.TrimSpace(m[2]), "=") || set[m[1]] ||
				pyStaticMapLookup(m[2], staticMaps) || !pyControllable(m[2], params) {
				continue
			}
			if understood, resultTainted := pyHelperCallReturnTaint(m[2], params, staticMaps, helperAliases, functions, staticMapsByPath); understood && !resultTainted {
				continue
			}
			set[m[1]] = true
			changed = true
		}
	}
	out := make([]string, 0, len(set))
	for name := range set {
		out = append(out, name)
	}
	return out
}

// pySimpleReturnedParams finds the parameters that reach simple explicit
// return expressions. Nested definitions, lambdas, bare returns and multiline
// expressions are left for the conservative fallback.
func pySimpleReturnedParams(helper handlerBlock, staticMaps map[string]bool) (map[string]bool, bool) {
	var returns []string
	insideNested := false
	nestedIndent := -1
	for _, line := range maskedPythonLines(helper.lines) {
		trimmed := strings.TrimSpace(line.text)
		if trimmed == "" {
			continue
		}
		indent := indentOf(line.text)
		if insideNested {
			if indent > nestedIndent {
				continue
			}
			insideNested = false
		}
		if pyNestedDefRe.MatchString(trimmed) {
			insideNested = true
			nestedIndent = indent
			continue
		}
		if strings.Contains(trimmed, "lambda ") {
			return nil, false
		}
		match := pyReturnExprRe.FindStringSubmatch(trimmed)
		if match != nil {
			returns = append(returns, strings.TrimSpace(match[1]))
		} else if trimmed == "return" || strings.HasPrefix(trimmed, "return ") {
			return nil, false
		}
	}
	if len(returns) == 0 {
		return nil, false
	}
	// Reject unbalanced delimiters; any return expression likely continues on
	// another line and cannot be summarized by this bounded parser.
	for _, expr := range returns {
		if expr == "" || strings.HasSuffix(expr, "\\") {
			return nil, false
		}
		for _, pair := range [][2]byte{{'(', ')'}, {'[', ']'}, {'{', '}'}} {
			if strings.Count(expr, string(pair[0])) != strings.Count(expr, string(pair[1])) {
				return nil, false
			}
		}
	}
	result := map[string]bool{}
	for _, param := range helper.params {
		if param == "" {
			continue
		}
		tainted := pyTaintedNames(helper.lines, []string{param}, staticMaps)
		for _, expr := range returns {
			if !pyStaticMapLookup(expr, staticMaps) && pyControllable(expr, tainted) {
				result[param] = true
				break
			}
		}
	}
	return result, true
}

// pyHelperCallReturnTaint handles only a direct helper call assigned as a
// whole expression. Understood helpers propagate only parameters that affect
// at least one explicit return; other forms use the normal conservative rule.
func pyHelperCallReturnTaint(expr string, tainted []string, staticMaps map[string]bool, aliases, functions map[string]handlerBlock, staticMapsByPath map[string]map[string]bool) (bool, bool) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(expr), "await "))
	calls := pyCallRe.FindAllStringSubmatchIndex(trimmed, -1)
	if len(calls) == 0 {
		return false, false
	}
	call := calls[0]
	calleeStart := call[0]
	for calleeStart > 0 && (isIdentByte(trimmed[calleeStart-1]) || trimmed[calleeStart-1] == '.') {
		calleeStart--
	}
	if strings.TrimSpace(trimmed[:calleeStart]) != "" {
		return false, false
	}
	callee := strings.Trim(trimmed[calleeStart:call[3]], ".")
	helper, ok := aliases[callee]
	if !ok {
		helper, ok = functions[callee]
	}
	if strings.Contains(callee, ".") {
		if resolved, explicit := functions[callee]; explicit {
			helper = resolved
			ok = true
		} else if !ok || helper.path != "" {
			return false, false
		}
	}
	if !ok {
		return false, false
	}
	open := call[1] - 1
	close := matchClose(trimmed, open, '(', ')')
	if close < 0 || strings.TrimSpace(trimmed[close+1:]) != "" {
		return false, false
	}
	helperStaticMaps := staticMaps
	if helper.path != "" {
		if importedMaps, exists := staticMapsByPath[filepath.Clean(helper.path)]; exists {
			helperStaticMaps = importedMaps
		}
	}
	returnedParams, complete := pySimpleReturnedParams(helper, helperStaticMaps)
	if !complete {
		return false, false
	}
	args := splitCallArgs(trimmed[open+1 : close])
	for i, arg := range args {
		param := pythonParamForArg(arg, i, helper.params)
		if (param == "" || strings.HasPrefix(strings.TrimSpace(arg), "*")) && pyControllable(arg, tainted) {
			return false, false
		}
		if returnedParams[param] && pyControllable(arg, tainted) {
			return true, true
		}
	}
	return true, false
}

// pyStaticMapNames finds literal maps whose values do not depend on tainted
// handler input. Selecting one of their fixed values by a tool argument is an
// allow-list choice, not propagation of the argument as an executable value.
func pyStaticMapNames(lines []srcLine, tainted map[string]bool) map[string]bool {
	text := joinLines(maskedPythonLines(lines))
	mapStart := regexp.MustCompile(`(?m)^\s*([A-Za-z_]\w*)\s*=\s*\{`)
	names := map[string]bool{}
	for _, m := range mapStart.FindAllStringSubmatchIndex(text, -1) {
		name := text[m[2]:m[3]]
		open := m[1] - 1
		close := matchClose(text, open, '{', '}')
		if close < 0 {
			continue
		}
		body := text[open+1 : close]
		dependsOnInput := false
		for name := range tainted {
			if containsWord(body, name) {
				dependsOnInput = true
				break
			}
		}
		if !dependsOnInput && !pyStaticMapModified(text, name, m[0]) {
			names[name] = true
		}
	}
	return names
}

// pyStaticMapModified excludes dictionaries that are reassigned or mutated
// after their literal declaration. Treating those as fixed allow-lists can
// hide tool input that is written into the map before a lookup.
func pyStaticMapModified(text, name string, declarationStart int) bool {
	quoted := regexp.QuoteMeta(name)
	wholeAssignment := regexp.MustCompile(`(?m)^\s*` + quoted + `\s*=`)
	for _, match := range wholeAssignment.FindAllStringIndex(text, -1) {
		if match[0] != declarationStart && (match[1] == len(text) || text[match[1]] != '=') {
			return true
		}
	}
	if pyMapMutation(text, name) {
		return true
	}
	// An alias alone does not make a fixed allow-list dynamic. Invalidate it
	// only when a name that aliases the map is itself mutated.
	aliases := pyMapAliasNames(text, name)
	for alias := range aliases {
		if alias != name && pyMapMutation(text, alias) {
			return true
		}
	}
	return false
}

func pyMapAliasNames(text, name string) map[string]bool {
	aliases := map[string]bool{name: true}
	aliasAssignment := regexp.MustCompile(`(?m)^\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*$`)
	assignments := aliasAssignment.FindAllStringSubmatch(text, -1)
	for changed := true; changed; {
		changed = false
		for _, assignment := range assignments {
			alias, target := assignment[1], assignment[2]
			if aliases[target] && !aliases[alias] {
				aliases[alias] = true
				changed = true
			}
		}
	}
	return aliases
}

func pyMapMutation(text, name string) bool {
	quoted := regexp.QuoteMeta(name)
	wholeMutation := regexp.MustCompile(`(?m)^\s*` + quoted + `\s*(\+=|\|=)`)
	if wholeMutation.MatchString(text) {
		return true
	}
	fieldAssignment := regexp.MustCompile(`(?m)^\s*` + quoted + `\s*\[[^\n]+\]\s*(\+\+|--|\+=|-=|\*=|/=|//=|%=|\|=|&=|\^=|>>=|<<=|=)`)
	for _, match := range fieldAssignment.FindAllStringIndex(text, -1) {
		if match[1] == len(text) || text[match[1]] != '=' {
			return true
		}
	}
	deletion := regexp.MustCompile(`(?m)^\s*del\s+` + quoted + `\s*\[`)
	if deletion.MatchString(text) {
		return true
	}
	mutatingMethod := regexp.MustCompile(`(?m)^\s*` + quoted + `\s*\.\s*(clear|pop|popitem|setdefault|update)\s*\(`)
	if mutatingMethod.MatchString(text) {
		return true
	}
	return false
}

func pyStaticMapLookup(expr string, staticMaps map[string]bool) bool {
	m := regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*\[[^\]]+\]\s*$`).FindStringSubmatch(expr)
	return m != nil && staticMaps[m[1]]
}

func pyDynamicMapBase(target string) string {
	m := regexp.MustCompile(`^([A-Za-z_]\w*)\s*\[\s*(.+?)\s*\]$`).FindStringSubmatch(target)
	if m == nil {
		return ""
	}
	key := strings.TrimSpace(m[2])
	if len(key) >= 2 && (key[0] == '\'' || key[0] == '"') && key[len(key)-1] == key[0] {
		return ""
	}
	return m[1]
}

func pyBodyRangeFrom(lines []srcLine, bodyStart, baseIndent int) []srcLine {
	var out []srcLine
	started := false
	for k := bodyStart; k < len(lines); k++ {
		t := lines[k].text
		if strings.TrimSpace(t) == "" {
			if started {
				out = append(out, lines[k])
			}
			continue
		}
		if indentOf(t) <= baseIndent {
			break
		}
		started = true
		out = append(out, lines[k])
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1].text) == "" {
		out = out[:len(out)-1]
	}
	return out
}

func indentOf(s string) int {
	return len(s) - len(strings.TrimLeft(s, " \t"))
}

// ---------- sink scanning ----------

func scanPythonBlock(path string, b handlerBlock, imports pythonImports) []Issue {
	var out []Issue
	text := maskPythonComments(joinLines(b.lines))
	baseLine := b.lines[0].num
	off2line := func(off int) int { return baseLine + strings.Count(text[:off], "\n") }

	// 1. process execution
	cmdTargets := []string{
		"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen",
		"subprocess.check_output", "subprocess.check_call",
		"asyncio.create_subprocess_shell", "asyncio.create_subprocess_exec",
	}
	for _, call := range pythonCalls(text, imports, cmdTargets...) {
		open := call.end - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		arg := text[open+1 : close]
		firstArg, rest := splitTopComma(arg)
		line := off2line(call.start)
		code := lineText(b, line)
		switch {
		case call.canonical == "os.system" || call.canonical == "os.popen":
			if pyControllable(firstArg, b.params) {
				out = append(out, issue(path, "MCP801", "Tool argument passed to an OS shell", SeverityCritical, line, code,
					"Don't run a shell over agent input. Use subprocess with a fixed command and an argument list, or an allow-list."))
			}
		case call.canonical == "asyncio.create_subprocess_shell":
			command := pythonCommandArgument(arg, "cmd")
			if pyControllable(command, b.params) {
				out = append(out, issue(path, "MCP801", "Tool argument passed to an async OS shell", SeverityCritical, line, code,
					"Do not build a shell command from tool input. Use create_subprocess_exec with a fixed program and validated arguments."))
			}
		case call.canonical == "asyncio.create_subprocess_exec":
			program := pythonCommandArgument(arg, "program")
			switch {
			case pyControllable(program, b.params):
				out = append(out, issue(path, "MCP801", "Tool input chooses an executable", SeverityCritical, line, code,
					"Fix the executable and validate tool input against an allow-list."))
			case pyControllable(arg, b.params):
				out = append(out, issue(path, "MCP801", "Tool input passed into subprocess arguments", SeverityMedium, line, code,
					"Validate arguments against an allow-list to prevent argument injection."))
			}
		case strings.Contains(arg, "shell=True") && pyControllable(arg, b.params):
			out = append(out, issue(path, "MCP801", "shell=True used with tool input", SeverityCritical, line, code,
				"Remove shell=True and pass a fixed command with an argument list, or validate against an allow-list."))
		case pyControllable(firstArg, b.params):
			out = append(out, issue(path, "MCP801", "Tool input chooses the command to run", SeverityCritical, line, code,
				"Fix the command and validate tool input against an allow-list."))
		case pyControllable(rest, b.params):
			out = append(out, issue(path, "MCP801", "Tool input passed into subprocess arguments", SeverityMedium, line, code,
				"Validate arguments against an allow-list to prevent argument injection."))
		}
	}
	for _, call := range pythonCalls(text, imports, pythonOSProcessTargets()...) {
		open := call.end - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		args := pythonPositionalArguments(text[open+1 : close])
		pathIndex, argsIndex, ok := pythonOSProcessArgumentIndexes(call.canonical)
		if !ok {
			continue
		}
		line := off2line(call.start)
		code := lineText(b, line)
		if call.canonical == "os.startfile" {
			callArgs := text[open+1 : close]
			launchPath := pythonCommandArgument(callArgs, "path")
			var launchArgs string
			var cwd string
			for _, part := range splitCallArgs(callArgs) {
				if match := pyKeywordArgRe.FindStringSubmatch(part); match != nil {
					switch match[1] {
					case "arguments":
						launchArgs = strings.TrimSpace(match[2])
					case "cwd":
						cwd = strings.TrimSpace(match[2])
					}
				}
			}
			if len(args) > argsIndex {
				launchArgs = strings.TrimSpace(strings.Join(args[argsIndex:], ","))
			}
			if len(args) > 3 {
				cwd = args[3]
			}
			switch {
			case pyControllable(launchPath, b.params):
				out = append(out, issue(path, "MCP801", "Tool input chooses a file to launch", SeverityCritical, line, code,
					"Restrict paths to an allow-list of files that are safe to open; do not pass agent-controlled paths to os.startfile."))
			case pyControllable(cwd, b.params) && !pyAbsoluteWindowsPathRe.MatchString(strings.TrimSpace(launchPath)):
				out = append(out, issue(path, "MCP801", "Tool input controls the working directory for a relative file launch", SeverityCritical, line, code,
					"Use an absolute, trusted file path or a fixed working directory; do not let agent input select where os.startfile resolves a relative path."))
			case pyControllable(launchArgs, b.params):
				out = append(out, issue(path, "MCP801", "Tool input passed to a launched program", SeverityMedium, line, code,
					"Validate arguments against an allow-list before opening a file with os.startfile."))
			}
			continue
		}
		if len(args) <= pathIndex {
			continue
		}
		switch {
		case pyControllable(args[pathIndex], b.params):
			out = append(out, issue(path, "MCP801", "Tool input chooses an executable", SeverityCritical, line, code,
				"Fix the executable and validate tool input against an allow-list."))
		case len(args) > argsIndex && pyControllable(strings.Join(args[argsIndex:], ","), b.params):
			out = append(out, issue(path, "MCP801", "Tool input passed into process arguments", SeverityMedium, line, code,
				"Validate process arguments against an allow-list to prevent argument injection."))
		}
	}
	for receiver := range pythonAsyncioLoopReceivers(text, imports) {
		methodRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(receiver) + `\s*\.\s*(subprocess_shell|subprocess_exec)\s*\(`)
		for _, match := range methodRe.FindAllStringSubmatchIndex(text, -1) {
			open := match[1] - 1
			close := matchClose(text, open, '(', ')')
			if close < 0 {
				continue
			}
			args := pythonPositionalArguments(text[open+1 : close])
			if len(args) < 2 {
				continue
			}
			line := off2line(match[0])
			code := lineText(b, line)
			if text[match[2]:match[3]] == "subprocess_shell" { // The second positional argument is cmd.
				if pyControllable(args[1], b.params) {
					out = append(out, issue(path, "MCP801", "Tool argument passed to an async OS shell", SeverityCritical, line, code,
						"Do not build a shell command from tool input. Use subprocess_exec with a fixed program and validated arguments."))
				}
				continue
			}
			switch {
			case pyControllable(args[1], b.params):
				out = append(out, issue(path, "MCP801", "Tool input chooses an executable", SeverityCritical, line, code,
					"Fix the executable and validate tool input against an allow-list."))
			case pyControllable(strings.Join(args[2:], ","), b.params):
				out = append(out, issue(path, "MCP801", "Tool input passed into subprocess arguments", SeverityMedium, line, code,
					"Validate arguments against an allow-list to prevent argument injection."))
			}
		}
	}

	// 2. dynamic code execution
	dynRe := regexp.MustCompile(`\b(eval|exec)\s*\(`)
	for _, m := range dynRe.FindAllStringIndex(text, -1) {
		open := m[1] - 1
		close := matchClose(text, open, '(', ')')
		arg := text[open+1 : close]
		line := off2line(m[0])
		code := lineText(b, line)
		sev, title := SeverityHigh, "Dynamic code execution"
		if pyControllable(arg, b.params) {
			sev, title = SeverityCritical, "Tool argument passed to dynamic code execution"
		}
		out = append(out, issue(path, "MCP804", title, sev, line, code,
			"Remove eval/exec. Isolate any code that must run and never feed it agent-controlled input."))
	}

	// 3. outbound network (SSRF)
	netTargets := []string{
		"requests.get", "requests.post", "requests.put", "requests.patch",
		"requests.delete", "requests.head", "requests.options", "requests.request",
		"httpx.get", "httpx.post", "httpx.put", "httpx.patch",
		"httpx.delete", "httpx.head", "httpx.options", "httpx.request",
		"aiohttp.request",
		"urllib.request.urlopen", "urllib.urlopen", "urlopen",
	}
	for _, call := range pythonCalls(text, imports, netTargets...) {
		open := call.end - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		arg := text[open+1 : close]
		urlArg := pythonHTTPURLArgument(arg, call.canonical)
		if urlArg == "" {
			continue
		}
		line := off2line(call.start)
		code := lineText(b, line)
		if pyControllable(urlArg, b.params) && !isConstURLArg(urlArg) {
			out = append(out, issue(path, "MCP802", "Tool argument controls a request URL (SSRF)", SeverityHigh, line, code,
				"Pin a constant base URL or allow-list hosts, and block metadata endpoints and private ranges."))
		}
	}
	for receiver := range pythonHTTPClientReceivers(text, imports) {
		methodRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(receiver) + `\s*\.\s*(get|post|put|patch|delete|head|options|request|stream|ws_connect)\s*\(`)
		for _, match := range methodRe.FindAllStringIndex(text, -1) {
			open := strings.LastIndex(text[match[0]:match[1]], "(") + match[0]
			close := matchClose(text, open, '(', ')')
			if close < 0 {
				continue
			}
			method := strings.TrimSpace(text[match[0]:open])
			if dot := strings.LastIndex(method, "."); dot >= 0 {
				method = method[dot+1:]
			}
			urlArg := pythonHTTPURLArgument(text[open+1:close], "http-client."+method)
			if !pyControllable(urlArg, b.params) || isConstURLArg(urlArg) {
				continue
			}
			line := off2line(match[0])
			out = append(out, issue(path, "MCP802", "Tool argument controls a request URL (SSRF)", SeverityHigh, line, lineText(b, line),
				"Pin a constant base URL or allow-list hosts, and block metadata endpoints and private ranges."))
		}
	}
	for _, call := range pythonCalls(text, imports, "socket.create_connection") {
		open := call.end - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		address, _ := splitTopComma(text[open+1 : close])
		if !pyControllable(address, b.params) {
			continue
		}
		line := off2line(call.start)
		out = append(out, issue(path, "MCP802", "Tool argument controls an outbound network target (SSRF)", SeverityHigh, line, lineText(b, line),
			"Use a fixed destination or allow-list approved hosts, and reject private, loopback and link-local addresses after resolving the target."))
	}
	socketVars := map[string]bool{}
	socketAssignments := map[string]string{}
	ambiguousSockets := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		assignment := pyAssignmentTargetRe.FindStringSubmatch(line)
		if assignment == nil {
			continue
		}
		name, expression := assignment[1], strings.TrimSpace(assignment[2])
		isSocket := false
		for _, constructor := range pythonCalls(expression, imports, "socket.socket") {
			open := constructor.end - 1
			close := matchClose(expression, open, '(', ')')
			if close >= 0 && strings.TrimSpace(expression[:constructor.start]) == "" && strings.TrimSpace(expression[close+1:]) == "" {
				isSocket = true
				break
			}
		}
		if prior, exists := socketAssignments[name]; exists {
			if prior != expression {
				delete(socketVars, name)
				delete(socketAssignments, name)
				ambiguousSockets[name] = true
			}
		} else if isSocket && !ambiguousSockets[name] {
			socketVars[name] = true
			socketAssignments[name] = expression
		}
	}
	for receiver := range socketVars {
		connectRe := regexp.MustCompile(`\b` + regexp.QuoteMeta(receiver) + `\s*\.\s*(connect|connect_ex)\s*\(`)
		for _, match := range connectRe.FindAllStringIndex(text, -1) {
			open := match[1] - 1
			close := matchClose(text, open, '(', ')')
			if close < 0 {
				continue
			}
			address, _ := splitTopComma(text[open+1 : close])
			if !pyControllable(address, b.params) {
				continue
			}
			line := off2line(match[0])
			out = append(out, issue(path, "MCP802", "Tool argument controls an outbound network target (SSRF)", SeverityHigh, line, lineText(b, line),
				"Use a fixed destination or allow-list approved hosts, and reject private, loopback and link-local addresses after resolving the target."))
		}
	}

	// 4. filesystem paths. A path is confined only when the exact variable that
	// reaches open()/Path() is guarded by .startswith. A startswith check on a
	// different variable must not silence the finding for an unguarded sink.
	guarded := pyGuardedVars(text, b.params)
	openRe := regexp.MustCompile(`\bopen\s*\(`)
	for _, m := range openRe.FindAllStringIndex(text, -1) {
		open := m[1] - 1
		close := matchClose(text, open, '(', ')')
		arg := text[open+1 : close]
		firstArg, _ := splitTopComma(arg)
		line := off2line(m[0])
		code := lineText(b, line)
		if isPyPathConfined(firstArg, guarded) {
			continue
		}
		if pyControllable(firstArg, b.params) {
			out = append(out, issue(path, "MCP803", "Tool argument used as a file path", SeverityHigh, line, code,
				"Resolve the real path and check it against the base plus os.sep; a bare startswith(base) accepts sibling paths."))
		}
	}
	// Path(tool input) combined with read_text/write_text.
	for _, call := range pythonCalls(text, imports, "pathlib.Path", "Path") {
		open := call.end - 1
		close := matchClose(text, open, '(', ')')
		arg := text[open+1 : close]
		line := off2line(call.start)
		code := lineText(b, line)
		if isPyPathConfined(arg, guarded) {
			continue
		}
		if pyControllable(arg, b.params) &&
			(regexp.MustCompile(`read_text|write_text`).MatchString(text)) {
			out = append(out, issue(path, "MCP803", "Tool input builds a path used for file access", SeverityHigh, line, code,
				"Resolve the real path and confirm it stays inside one base directory before reading or writing."))
		}
	}

	// 5. unsafe deserialization
	deserTargets := []string{"pickle.loads", "pickle.load", "marshal.loads", "yaml.load"}
	for _, call := range pythonCalls(text, imports, deserTargets...) {
		open := call.end - 1
		close := matchClose(text, open, '(', ')')
		arg := text[open+1 : close]
		line := off2line(call.start)
		code := lineText(b, line)
		if call.canonical == "yaml.load" && strings.Contains(arg, "SafeLoader") {
			continue
		}
		title := "Unsafe deserialization of untrusted data"
		advice := "Do not deserialize untrusted data with pickle/marshal. For YAML use safe_load or SafeLoader."
		if call.canonical == "yaml.load" {
			title = "yaml.load without a safe loader"
			advice = "Use yaml.safe_load or yaml.load(..., Loader=yaml.SafeLoader)."
		}
		out = append(out, issue(path, "MCP805", title, SeverityHigh, line, code, advice))
	}
	return out
}

func pyControllable(expr string, params []string) bool {
	expr = normalizeTaintTarget(expr)
	for _, p := range params {
		if p != "" && containsWord(expr, normalizeTaintTarget(p)) {
			return true
		}
	}
	return strings.Contains(expr, "arguments")
}

// pyGuardedVars recognizes a realpath result rejected unless it begins with
// the base plus a path separator. A raw startswith(base) check accepts sibling
// paths such as /safe-evil.
func pyGuardedVars(text string, params []string) map[string]bool {
	set := map[string]bool{}
	lines := strings.Split(text, "\n")
	ifRe := regexp.MustCompile(`^\s*if\s+not\s+([A-Za-z_]\w*)\.startswith\s*\(`)
	offset := 0
	for i, line := range lines {
		match := ifRe.FindStringSubmatchIndex(line)
		if match == nil {
			offset += len(line) + 1
			continue
		}
		pathName := line[match[2]:match[3]]
		callOpen := offset + match[1] - 1
		callClose := matchClose(text, callOpen, '(', ')')
		if callClose < 0 {
			offset += len(line) + 1
			continue
		}
		args := splitCallArgs(text[callOpen+1 : callClose])
		if len(args) != 1 {
			offset += len(line) + 1
			continue
		}
		boundary := regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*\+\s*[A-Za-z_]\w*\.sep\s*$`).FindStringSubmatch(args[0])
		if boundary == nil || pyControllable(boundary[1], params) || !pyStaticStringBase(lines, boundary[1]) || !pyPathResolvedUnder(lines, pathName, boundary[1]) {
			offset += len(line) + 1
			continue
		}
		lineEnd := strings.IndexByte(text[callClose+1:], '\n')
		if lineEnd < 0 {
			lineEnd = len(text)
		} else {
			lineEnd += callClose + 1
		}
		if strings.TrimSpace(text[callClose+1:lineEnd]) != ":" || !pyGuardBodyRejects(lines, i, indentOf(line)) {
			offset += len(line) + 1
			continue
		}
		set[pathName] = true
		offset += len(line) + 1
	}
	return set
}

func pyStaticStringBase(lines []string, base string) bool {
	re := regexp.MustCompile(`^\s*` + regexp.QuoteMeta(base) + `\s*=\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')\s*(?:#.*)?$`)
	for _, line := range lines {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

func pyPathResolvedUnder(lines []string, pathName, base string) bool {
	assignment := regexp.MustCompile(`^\s*` + regexp.QuoteMeta(pathName) + `\s*=\s*(.*)$`)
	realpath := regexp.MustCompile(`\b(?:[A-Za-z_]\w*\.)*realpath\s*\(`)
	join := regexp.MustCompile(`\b(?:[A-Za-z_]\w*\.)*join\s*\(\s*` + regexp.QuoteMeta(base) + `\s*,`)
	for _, line := range lines {
		match := assignment.FindStringSubmatch(line)
		if match != nil && realpath.MatchString(match[1]) && join.MatchString(match[1]) {
			return true
		}
	}
	return false
}

func pyGuardBodyRejects(lines []string, ifLine, ifIndent int) bool {
	for i := ifLine + 1; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if indentOf(lines[i]) <= ifIndent {
			return false
		}
		return regexp.MustCompile(`^(?:raise\b|return\b|sys\.exit\s*\()`).MatchString(trimmed)
	}
	return false
}

// isPyPathConfined reports whether the expression reaching a file sink is a
// single variable that carries a startswith boundary guard.
func isPyPathConfined(expr string, guarded map[string]bool) bool {
	e := strings.TrimSpace(expr)
	if !isPyIdent(e) {
		return false
	}
	return guarded[e]
}

func isPyIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		switch {
		case r == '_', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}
