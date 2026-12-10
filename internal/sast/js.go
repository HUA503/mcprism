package sast

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

const (
	maxJSModuleDepth = 8
	maxJSModuleFiles = 64
	maxJSModuleBytes = 16 << 20
	maxTSConfigBytes = 1 << 20
)

var (
	jsLocalAssignmentRe   = regexp.MustCompile(`^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)(?:\s*:\s*[^=]+)?\s*=\s*(.*)$`)
	jsCallableValueRe     = regexp.MustCompile(`^[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*$`)
	jsLocalDeclRe         = regexp.MustCompile(`\b(?:const|let|var|function|class)\s+([A-Za-z_$][\w$]*)`)
	jsLocalFunctionDeclRe = regexp.MustCompile(`\bfunction\s+([A-Za-z_$][\w$]*)\s*\(`)
	jsLocalArrowDeclRe    = regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*[^=]+)?\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>`)
)

type jsFunctionScopes struct {
	functions   map[string]map[string]handlerBlock
	staticMaps  map[string]map[string]string
	exports     map[string]map[string]bool
	sinkImports map[string]jsSinkImports
	root        string
	pathAliases []jsPathAlias
	bytes       int64
	files       int
	limited     bool
}

type jsPathAlias struct {
	pattern string
	baseURL string
	targets []string
}

type jsSinkImports struct {
	calls            map[string]string
	modules          map[string]string
	ambiguousCalls   map[string]bool
	ambiguousModules map[string]bool
}

func analyzeJS(path string) []Issue {
	return analyzeJSWithRoot(path, filepath.Dir(path))
}

func analyzeJSWithRoot(path, root string) []Issue {
	return analyzeJSWithPathAliases(path, root, loadJSPathAliases(root))
}

func analyzeJSWithPathAliases(path, root string, pathAliases []jsPathAlias) []Issue {
	issues, _ := analyzeJSWithPathAliasesDetailed(path, root, pathAliases)
	return issues
}

func analyzeJSWithPathAliasesDetailed(path, root string, pathAliases []jsPathAlias) ([]Issue, bool) {
	lines, src := readLines(path)
	if src == "" {
		return nil, false
	}
	var out []Issue
	scopes := &jsFunctionScopes{
		functions:   map[string]map[string]handlerBlock{},
		staticMaps:  map[string]map[string]string{},
		exports:     map[string]map[string]bool{},
		sinkImports: map[string]jsSinkImports{},
		root:        root,
		pathAliases: pathAliases,
		bytes:       int64(len(src)),
		files:       1,
	}
	buildJSFunctionScope(path, src, 0, scopes)
	for _, b := range extractJSHandlers(maskJSComments(src), scopes.functions[filepath.Clean(path)]) {
		b.path = path
		out = append(out, scanReachableJS(path, b, scopes)...)
	}
	for _, l := range maskedLines(lines, maskJSComments) {
		out = append(out, lineSecretIssues(path, l)...)
	}
	return dedupIssues(out), scopes.limited
}

// ---------- handler extraction ----------

var jsHandlerRe = regexp.MustCompile(`(?:\.tool|setRequestHandler|registerTool)\s*\(`)
var jsNamedImportRe = regexp.MustCompile(`(?s)\bimport\s*\{([^}]*)\}\s*from\s*["']([^"']+)["']`)

func canonicalJSSinkImport(module, imported string) string {
	module = strings.TrimPrefix(module, "node:")
	switch module {
	case "child_process":
		switch imported {
		case "exec", "execSync", "execFile", "spawn", "spawnSync":
			return imported
		}
	case "axios":
		if imported == "default" {
			return "axios"
		}
		switch imported {
		case "get", "post", "put", "request":
			return "axios." + imported
		}
	case "got":
		if imported == "default" || imported == "got" {
			return "got"
		}
	case "request":
		if imported == "default" || imported == "request" {
			return "request"
		}
	case "node-fetch", "undici":
		if imported == "fetch" || imported == "default" {
			return "fetch"
		}
	case "http", "https":
		if imported == "get" {
			return module + ".get"
		}
	case "net":
		switch imported {
		case "connect", "createConnection":
			return module + "." + imported
		}
	case "tls":
		if imported == "connect" {
			return module + ".connect"
		}
	}
	return ""
}

func parseJSSinkImports(src string) jsSinkImports {
	imports := jsSinkImports{
		calls: map[string]string{}, modules: map[string]string{},
		ambiguousCalls: map[string]bool{}, ambiguousModules: map[string]bool{},
	}
	add := func(dst map[string]string, ambiguous map[string]bool, alias, canonical string) {
		if alias == "" || ambiguous[alias] {
			return
		}
		if prior, ok := dst[alias]; ok && prior != canonical {
			delete(dst, alias)
			ambiguous[alias] = true
			return
		}
		dst[alias] = canonical
	}
	text := maskJSComments(src)
	structure := maskJSCode(text)
	for _, m := range jsNamedImportRe.FindAllStringSubmatchIndex(text, -1) {
		if m[1]-m[0] < len("import") || structure[m[0]:m[0]+len("import")] != "import" {
			continue
		}
		module := text[m[4]:m[5]]
		for _, item := range splitCallArgs(text[m[2]:m[3]]) {
			fields := strings.Fields(strings.TrimSpace(item))
			if len(fields) == 0 {
				continue
			}
			imported, alias := fields[0], fields[0]
			if len(fields) == 3 && fields[1] == "as" {
				alias = fields[2]
			} else if len(fields) != 1 {
				continue
			}
			if canonical := canonicalJSSinkImport(module, imported); canonical != "" {
				add(imports.calls, imports.ambiguousCalls, alias, canonical)
			}
		}
	}
	defaultImport := regexp.MustCompile(`\bimport\s+([A-Za-z_$][\w$]*)(?:\s*,\s*\{([^}]*)\})?\s+from\s*["']([^"']+)["']`)
	for _, m := range defaultImport.FindAllStringSubmatchIndex(text, -1) {
		alias := text[m[2]:m[3]]
		moduleText := text[m[6]:m[7]]
		module := strings.TrimPrefix(moduleText, "node:")
		if canonical := canonicalJSSinkImport(moduleText, "default"); canonical != "" {
			add(imports.calls, imports.ambiguousCalls, alias, canonical)
		} else {
			switch module {
			case "child_process", "axios", "got", "request", "node-fetch", "undici", "http", "https", "net", "tls":
				add(imports.modules, imports.ambiguousModules, alias, module)
			}
		}
		if m[4] >= 0 {
			for _, item := range splitCallArgs(text[m[4]:m[5]]) {
				fields := strings.Fields(strings.TrimSpace(item))
				if len(fields) == 0 {
					continue
				}
				imported, namedAlias := fields[0], fields[0]
				if len(fields) == 3 && fields[1] == "as" {
					namedAlias = fields[2]
				} else if len(fields) != 1 {
					continue
				}
				if canonical := canonicalJSSinkImport(moduleText, imported); canonical != "" {
					add(imports.calls, imports.ambiguousCalls, namedAlias, canonical)
				}
			}
		}
	}
	namespaceImport := regexp.MustCompile(`\bimport\s+\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s*["']([^"']+)["']`)
	for _, m := range namespaceImport.FindAllStringSubmatch(text, -1) {
		module := strings.TrimPrefix(m[2], "node:")
		switch module {
		case "child_process", "axios", "got", "request", "node-fetch", "undici", "http", "https", "net", "tls":
			add(imports.modules, imports.ambiguousModules, m[1], module)
		}
	}
	for _, pattern := range []string{
		`\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*["']([^"']+)["']\s*\)`,
	} {
		re := regexp.MustCompile(pattern)
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			for _, item := range splitCallArgs(m[1]) {
				item = strings.TrimSpace(item)
				fields := strings.Fields(item)
				if len(fields) == 0 {
					continue
				}
				imported, alias := fields[0], fields[0]
				if colon := strings.IndexByte(item, ':'); colon >= 0 {
					imported = strings.TrimSpace(item[:colon])
					alias = strings.TrimSpace(item[colon+1:])
					if imported == "" || alias == "" {
						continue
					}
				} else if len(fields) != 1 {
					continue
				}
				if canonical := canonicalJSSinkImport(m[2], imported); canonical != "" {
					add(imports.calls, imports.ambiguousCalls, alias, canonical)
				}
			}
		}
	}
	requireModule := regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*["']([^"']+)["']\s*\)`)
	for _, m := range requireModule.FindAllStringSubmatch(text, -1) {
		module := strings.TrimPrefix(m[2], "node:")
		switch module {
		case "child_process", "axios", "got", "request", "node-fetch", "undici", "http", "https", "net", "tls":
			add(imports.modules, imports.ambiguousModules, m[1], module)
		}
	}
	return imports
}

func mergeJSSinkImports(base, local jsSinkImports) jsSinkImports {
	merged := jsSinkImports{
		calls: map[string]string{}, modules: map[string]string{},
		ambiguousCalls: map[string]bool{}, ambiguousModules: map[string]bool{},
	}
	for alias, canonical := range base.calls {
		merged.calls[alias] = canonical
	}
	for alias, module := range base.modules {
		merged.modules[alias] = module
	}
	for alias := range local.ambiguousCalls {
		delete(merged.calls, alias)
		merged.ambiguousCalls[alias] = true
	}
	for alias := range local.ambiguousModules {
		delete(merged.modules, alias)
		merged.ambiguousModules[alias] = true
	}
	for alias, canonical := range local.calls {
		if !merged.ambiguousCalls[alias] {
			merged.calls[alias] = canonical
		}
	}
	for alias, module := range local.modules {
		if !merged.ambiguousModules[alias] {
			merged.modules[alias] = module
		}
	}
	return merged
}

type jsSinkCall struct {
	start, end int
	canonical  string
}

func jsSinkCalls(text string, imports jsSinkImports, targets ...string) []jsSinkCall {
	var calls []jsSinkCall
	seen := map[string]bool{}
	for _, target := range targets {
		names := map[string]bool{target: true}
		for alias, canonical := range imports.calls {
			if canonical == target {
				names[alias] = true
			}
		}
		for alias, module := range imports.modules {
			if target == module {
				names[alias] = true
			} else if strings.HasPrefix(target, module+".") {
				names[alias+strings.TrimPrefix(target, module)] = true
			}
		}
		alternatives := make([]string, 0, len(names))
		for name := range names {
			alternatives = append(alternatives, regexp.QuoteMeta(name))
		}
		re := regexp.MustCompile(`\b(?:` + strings.Join(alternatives, "|") + `)\s*\(`)
		for _, match := range re.FindAllStringIndex(text, -1) {
			key := itoa(match[0]) + ":" + itoa(match[1]) + ":" + target
			if !seen[key] {
				seen[key] = true
				calls = append(calls, jsSinkCall{match[0], match[1], target})
			}
		}
	}
	sort.Slice(calls, func(i, j int) bool { return calls[i].start < calls[j].start })
	return calls
}

func buildJSFunctionScope(path, src string, depth int, scopes *jsFunctionScopes) map[string]handlerBlock {
	key := filepath.Clean(path)
	if functions, ok := scopes.functions[key]; ok {
		return functions
	}
	functions := extractJSFunctions(src)
	for name, helper := range functions {
		helper.path = path
		functions[name] = helper
	}
	// Save a partial scope before descending so circular imports terminate.
	scopes.functions[key] = functions
	scopes.staticMaps[key] = jsStaticMapNames(src)
	scopes.exports[key] = jsExportedFunctionNames(src)
	if scopes.exports[key]["default"] {
		structure := maskJSCode(src)
		defaultFunction := regexp.MustCompile(`\bexport\s+default\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`)
		defaultIdentifier := regexp.MustCompile(`\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*(?:;|\n|$)`)
		name := ""
		if m := defaultFunction.FindStringSubmatch(structure); m != nil {
			name = m[1]
		} else if m := defaultIdentifier.FindStringSubmatch(structure); m != nil {
			name = m[1]
		}
		if helper, ok := functions[name]; ok {
			helper.name = "default"
			functions["default"] = helper
		} else {
			delete(scopes.exports[key], "default")
		}
	}
	scopes.sinkImports[key] = parseJSSinkImports(src)
	localNames := map[string]bool{}
	for name := range functions {
		localNames[name] = true
	}
	declared := regexp.MustCompile(`\b(?:const|let|var|function|class)\s+([A-Za-z_$][\w$]*)`)
	for _, m := range declared.FindAllStringSubmatch(maskJSCode(src), -1) {
		localNames[m[1]] = true
	}
	mergeJSImportedFunctions(path, src, functions, localNames, depth, scopes)
	return functions
}

// mergeJSImportedFunctions resolves named/default ES imports and static CommonJS
// require imports from bounded relative source modules under the scan root.
// Only exported helpers imported under unambiguous local names are added; package imports
// and star exports are not.
func mergeJSImportedFunctions(path, src string, functions map[string]handlerBlock, localNames map[string]bool, depth int, scopes *jsFunctionScopes) {
	type binding struct {
		original string
		alias    string
	}
	type candidate struct {
		block handlerBlock
		count int
	}
	candidates := map[string]candidate{}
	text := maskJSComments(src)
	structure := maskJSCode(src)
	loadModule := func(module string) (map[string]handlerBlock, map[string]bool) {
		modulePath := jsLocalModulePath(path, module, scopes.root, scopes.pathAliases)
		if modulePath == "" {
			return nil, nil
		}
		moduleKey := filepath.Clean(modulePath)
		moduleFunctions, ok := scopes.functions[moduleKey]
		if !ok {
			if scopes.files >= maxJSModuleFiles || depth >= maxJSModuleDepth {
				scopes.limited = true
				return nil, nil
			}
			info, err := os.Lstat(modulePath)
			if err != nil || !info.Mode().IsRegular() {
				return nil, nil
			}
			if info.Size() > maxSourceFileSize {
				scopes.limited = true
				return nil, nil
			}
			if scopes.bytes+info.Size() > maxJSModuleBytes {
				scopes.limited = true
				return nil, nil
			}
			moduleBytes, err := os.ReadFile(modulePath)
			if err != nil {
				return nil, nil
			}
			scopes.bytes += int64(len(moduleBytes))
			scopes.files++
			moduleFunctions = buildJSFunctionScope(modulePath, string(moduleBytes), depth+1, scopes)
		}
		return moduleFunctions, scopes.exports[moduleKey]
	}
	addBindings := func(moduleFunctions map[string]handlerBlock, exported map[string]bool, bindings []binding) {
		for _, item := range bindings {
			helper, exists := moduleFunctions[item.original]
			if !exported[item.original] {
				exists = false
			}
			if !exists || localNames[item.alias] {
				continue
			}
			helper.name = item.alias
			c := candidates[item.alias]
			c.block = helper
			c.count++
			candidates[item.alias] = c
		}
	}
	merge := func(module string, bindings []binding) {
		moduleFunctions, exported := loadModule(module)
		addBindings(moduleFunctions, exported, bindings)
	}
	parseBindings := func(items string, separator string) []binding {
		var bindings []binding
		for _, item := range splitCallArgs(items) {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			original, alias := item, item
			if separator == ":" {
				if colon := strings.IndexByte(item, ':'); colon >= 0 {
					original = strings.TrimSpace(item[:colon])
					alias = strings.TrimSpace(item[colon+1:])
				}
			} else {
				fields := strings.Fields(item)
				if len(fields) == 3 && fields[1] == separator {
					original, alias = fields[0], fields[2]
				} else if len(fields) != 1 {
					continue
				} else {
					original = fields[0]
					alias = fields[0]
				}
			}
			if original == "" || alias == "" {
				continue
			}
			bindings = append(bindings, binding{original: original, alias: alias})
		}
		return bindings
	}
	for _, m := range jsNamedImportRe.FindAllStringSubmatchIndex(text, -1) {
		if m[1]-m[0] < len("import") || structure[m[0]:m[0]+len("import")] != "import" {
			continue
		}
		merge(text[m[4]:m[5]], parseBindings(text[m[2]:m[3]], "as"))
	}

	// Default imports, including default-plus-named imports, are followed only
	// when the local module has one statically recognized default function
	// export. The module loader records that export
	// under the synthetic name "default"; default-exported values are not guessed.
	defaultImport := regexp.MustCompile(`\bimport\s+([A-Za-z_$][\w$]*)(?:\s*,\s*\{([^}]*)\})?\s+from\s*["']([^"']+)["']`)
	for _, m := range defaultImport.FindAllStringSubmatchIndex(text, -1) {
		if m[1]-m[0] < len("import") || structure[m[0]:m[0]+len("import")] != "import" {
			continue
		}
		bindings := []binding{{original: "default", alias: text[m[2]:m[3]]}}
		if m[4] >= 0 {
			bindings = append(bindings, parseBindings(text[m[4]:m[5]], "as")...)
		}
		merge(text[m[6]:m[7]], bindings)
	}

	// Namespace imports expose exported helpers through a static property
	// selector, e.g. `import * as helpers from "./helpers"; helpers.run(x)`.
	namespaceImport := regexp.MustCompile(`\bimport\s*\*\s+as\s+([A-Za-z_$][\w$]*)\s+from\s*["']([^"']+)["']`)
	for _, m := range namespaceImport.FindAllStringSubmatchIndex(text, -1) {
		if m[1]-m[0] < len("import") || structure[m[0]:m[0]+len("import")] != "import" {
			continue
		}
		moduleFunctions, exported := loadModule(text[m[4]:m[5]])
		namespace := text[m[2]:m[3]]
		var bindings []binding
		for name := range exported {
			if _, ok := moduleFunctions[name]; ok {
				bindings = append(bindings, binding{original: name, alias: namespace + "." + name})
			}
		}
		addBindings(moduleFunctions, exported, bindings)
	}

	// CommonJS destructured requires are static only when the requested module
	// is a quoted relative path and the binding appears in a variable declaration.
	requireImport := regexp.MustCompile(`\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*["']([^"']+)["']\s*\)`)
	for _, m := range requireImport.FindAllStringSubmatchIndex(text, -1) {
		fields := strings.Fields(structure[m[0]:m[1]])
		if len(fields) == 0 {
			continue
		}
		declaration := fields[0]
		if declaration != "const" && declaration != "let" && declaration != "var" {
			continue
		}
		merge(text[m[4]:m[5]], parseBindings(text[m[2]:m[3]], ":"))
	}

	// Static module-object requires are followed only for direct named property
	// calls such as helpers.run(command).
	requireModule := regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*["']([^"']+)["']\s*\)`)
	for _, m := range requireModule.FindAllStringSubmatchIndex(text, -1) {
		fields := strings.Fields(structure[m[0]:m[1]])
		if len(fields) == 0 {
			continue
		}
		declaration := fields[0]
		if declaration != "const" && declaration != "let" && declaration != "var" {
			continue
		}
		moduleFunctions, exported := loadModule(text[m[4]:m[5]])
		var bindings []binding
		for name := range exported {
			if _, ok := moduleFunctions[name]; ok {
				bindings = append(bindings, binding{original: name, alias: text[m[2]:m[3]] + "." + name})
			}
		}
		addBindings(moduleFunctions, exported, bindings)
	}
	for alias, c := range candidates {
		if c.count == 1 && !localNames[alias] {
			functions[alias] = c.block
		}
	}
}

func jsLocalModulePath(path, module, root string, aliases []jsPathAlias) string {
	if strings.HasPrefix(module, "./") || strings.HasPrefix(module, "../") {
		base := filepath.Clean(filepath.Join(filepath.Dir(path), filepath.FromSlash(module)))
		if resolved := jsLocalSourcePath(base, root); resolved != "" {
			return resolved
		}
	}
	for _, alias := range aliases {
		wildcard, ok := matchJSPathAlias(alias.pattern, module)
		if !ok {
			continue
		}
		for _, target := range alias.targets {
			target = strings.Replace(target, "*", wildcard, 1)
			base := filepath.Clean(filepath.Join(alias.baseURL, filepath.FromSlash(target)))
			if resolved := jsLocalSourcePath(base, root); resolved != "" {
				return resolved
			}
		}
	}
	return ""
}

func jsLocalSourcePath(base, root string) string {
	ext := filepath.Ext(base)
	if ext != "" && !isJSSourceExt(ext) {
		return ""
	}
	candidates := []string{base}
	switch ext {
	case "":
		for _, candidateExt := range []string{".ts", ".tsx", ".mts", ".cts", ".js", ".jsx", ".mjs", ".cjs"} {
			candidates = append(candidates, base+candidateExt)
		}
	case ".js":
		candidates = append(candidates, strings.TrimSuffix(base, ext)+".ts", strings.TrimSuffix(base, ext)+".tsx")
	case ".mjs":
		candidates = append(candidates, strings.TrimSuffix(base, ext)+".mts")
	case ".cjs":
		candidates = append(candidates, strings.TrimSuffix(base, ext)+".cts")
	}
	for _, candidate := range candidates {
		if !jsPathWithinRoot(root, candidate) {
			continue
		}
		if info, err := os.Lstat(candidate); err == nil && info.Mode().IsRegular() && info.Size() <= maxSourceFileSize {
			return candidate
		}
	}
	return ""
}

func matchJSPathAlias(pattern, module string) (string, bool) {
	star := strings.IndexByte(pattern, '*')
	if star < 0 {
		return "", module == pattern
	}
	if strings.IndexByte(pattern[star+1:], '*') >= 0 {
		return "", false
	}
	prefix, suffix := pattern[:star], pattern[star+1:]
	if !strings.HasPrefix(module, prefix) || !strings.HasSuffix(module, suffix) || len(module) < len(prefix)+len(suffix) {
		return "", false
	}
	return module[len(prefix) : len(module)-len(suffix)], true
}

func loadJSPathAliases(root string) []jsPathAlias {
	configPath := filepath.Join(root, "tsconfig.json")
	info, err := os.Lstat(configPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxTSConfigBytes {
		return nil
	}
	data, err := os.ReadFile(configPath)
	if err != nil {
		return nil
	}
	var config struct {
		CompilerOptions struct {
			BaseURL string              `json:"baseUrl"`
			Paths   map[string][]string `json:"paths"`
		} `json:"compilerOptions"`
	}
	if json.Unmarshal(cleanTSConfigJSONC(data), &config) != nil || len(config.CompilerOptions.Paths) == 0 {
		return nil
	}
	baseRoot, err := filepath.Abs(root)
	if err != nil {
		return nil
	}
	baseURL := baseRoot
	if config.CompilerOptions.BaseURL != "" {
		baseURL = filepath.FromSlash(config.CompilerOptions.BaseURL)
		if !filepath.IsAbs(baseURL) {
			baseURL = filepath.Join(baseRoot, baseURL)
		}
	}
	var aliases []jsPathAlias
	for pattern, targets := range config.CompilerOptions.Paths {
		if pattern == "" || strings.Count(pattern, "*") > 1 || len(targets) == 0 {
			continue
		}
		validTargets := make([]string, 0, len(targets))
		for _, target := range targets {
			if target != "" && strings.Count(target, "*") <= 1 {
				validTargets = append(validTargets, target)
			}
		}
		if len(validTargets) > 0 {
			aliases = append(aliases, jsPathAlias{pattern: pattern, baseURL: baseURL, targets: validTargets})
		}
	}
	sort.Slice(aliases, func(i, j int) bool {
		leftStar, rightStar := strings.IndexByte(aliases[i].pattern, '*'), strings.IndexByte(aliases[j].pattern, '*')
		leftPrefix, rightPrefix := leftStar, rightStar
		if leftStar < 0 {
			leftPrefix = len(aliases[i].pattern)
		}
		if rightStar < 0 {
			rightPrefix = len(aliases[j].pattern)
		}
		if leftPrefix != rightPrefix {
			return leftPrefix > rightPrefix
		}
		leftSuffix, rightSuffix := len(aliases[i].pattern)-leftPrefix-1, len(aliases[j].pattern)-rightPrefix-1
		if leftStar < 0 {
			leftSuffix = 0
		}
		if rightStar < 0 {
			rightSuffix = 0
		}
		if leftSuffix != rightSuffix {
			return leftSuffix > rightSuffix
		}
		return aliases[i].pattern < aliases[j].pattern
	})
	return aliases
}

func cleanTSConfigJSONC(data []byte) []byte {
	cleaned := stripTSConfigComments(data)
	inString, escaped := false, false
	for i := 0; i < len(cleaned); i++ {
		if inString {
			if escaped {
				escaped = false
			} else if cleaned[i] == '\\' {
				escaped = true
			} else if cleaned[i] == '"' {
				inString = false
			}
			continue
		}
		if cleaned[i] == '"' {
			inString = true
			continue
		}
		if cleaned[i] != ',' {
			continue
		}
		next := i + 1
		for next < len(cleaned) && (cleaned[next] == ' ' || cleaned[next] == '\t' || cleaned[next] == '\r' || cleaned[next] == '\n') {
			next++
		}
		if next < len(cleaned) && (cleaned[next] == '}' || cleaned[next] == ']') {
			cleaned[i] = ' '
		}
	}
	return cleaned
}

func stripTSConfigComments(data []byte) []byte {
	cleaned := append([]byte(nil), data...)
	inString, escaped := false, false
	for i := 0; i < len(cleaned); i++ {
		if inString {
			if escaped {
				escaped = false
			} else if cleaned[i] == '\\' {
				escaped = true
			} else if cleaned[i] == '"' {
				inString = false
			}
			continue
		}
		if cleaned[i] == '"' {
			inString = true
			continue
		}
		if cleaned[i] != '/' || i+1 >= len(cleaned) {
			continue
		}
		if cleaned[i+1] == '/' {
			for i < len(cleaned) && cleaned[i] != '\n' {
				if cleaned[i] != '\r' {
					cleaned[i] = ' '
				}
				i++
			}
		} else if cleaned[i+1] == '*' {
			cleaned[i], cleaned[i+1] = ' ', ' '
			i += 2
			for i < len(cleaned) {
				if cleaned[i] == '*' && i+1 < len(cleaned) && cleaned[i+1] == '/' {
					cleaned[i], cleaned[i+1] = ' ', ' '
					i++
					break
				}
				if cleaned[i] != '\n' && cleaned[i] != '\r' {
					cleaned[i] = ' '
				}
				i++
			}
		}
	}
	return cleaned
}

func isJSSourceExt(ext string) bool {
	switch strings.ToLower(ext) {
	case ".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs":
		return true
	default:
		return false
	}
}

func jsPathWithinRoot(root, candidate string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	candidateAbs, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	inside := func(base, target string) bool {
		rel, err := filepath.Rel(base, target)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
	}
	if !inside(rootAbs, candidateAbs) {
		return false
	}
	rootReal, err := filepath.EvalSymlinks(rootAbs)
	if err != nil {
		return false
	}
	candidateReal, err := filepath.EvalSymlinks(candidateAbs)
	if err != nil || !inside(rootReal, candidateReal) {
		return false
	}
	rel, err := filepath.Rel(rootAbs, candidateAbs)
	if err != nil {
		return false
	}
	for _, part := range strings.Split(filepath.Dir(rel), string(filepath.Separator)) {
		if part != "." && IsSkippedDir(part) {
			return false
		}
	}
	return true
}

func jsExportedFunctionNames(src string) map[string]bool {
	structure := maskJSCode(src)
	names := map[string]bool{}
	exportFunction := regexp.MustCompile(`\bexport\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`)
	exportVariable := regexp.MustCompile(`\bexport\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=`)
	for _, re := range []*regexp.Regexp{exportFunction, exportVariable} {
		for _, m := range re.FindAllStringSubmatch(structure, -1) {
			names[m[1]] = true
		}
	}
	// Support default-exported named functions and identifiers bound to a
	// locally indexed helper. Anonymous/default expressions need parsing and
	// intentionally remain unresolved.
	defaultFunction := regexp.MustCompile(`\bexport\s+default\s+(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(`)
	for range defaultFunction.FindAllStringSubmatch(structure, -1) {
		names["default"] = true
	}
	defaultIdentifier := regexp.MustCompile(`\bexport\s+default\s+([A-Za-z_$][\w$]*)\s*(?:;|\n|$)`)
	for _, m := range defaultIdentifier.FindAllStringSubmatch(structure, -1) {
		if _, indexed := extractJSFunctions(src)[m[1]]; indexed {
			names["default"] = true
		}
	}
	// Support the common CommonJS pattern `module.exports = { runHelper }`.
	// Only same-name shorthand properties are resolved, avoiding guesses about
	// getters, computed properties, or arbitrary export expressions.
	moduleExports := regexp.MustCompile(`\bmodule\s*\.\s*exports\s*=\s*\{([^{}]*)\}`)
	identifier := regexp.MustCompile(`^[A-Za-z_$][\w$]*$`)
	for _, m := range moduleExports.FindAllStringSubmatch(structure, -1) {
		for _, property := range splitCallArgs(m[1]) {
			property = strings.TrimSpace(property)
			if identifier.MatchString(property) {
				names[property] = true
			}
		}
	}
	moduleExportAssignment := regexp.MustCompile(`\b(?:module\s*\.\s*exports|exports)\s*\.\s*([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\b`)
	for _, m := range moduleExportAssignment.FindAllStringSubmatch(structure, -1) {
		if m[1] == m[2] {
			names[m[1]] = true
		}
	}
	return names
}

func extractJSHandlers(src string, functions map[string]handlerBlock) []handlerBlock {
	var blocks []handlerBlock
	structure := maskJSCode(src)
	for _, m := range jsHandlerRe.FindAllStringIndex(structure, -1) {
		openParen := m[1] - 1
		closeParen := matchClose(src, openParen, '(', ')')
		if closeParen < 0 {
			continue
		}
		argText := src[openParen+1 : closeParen]
		body, params := jsHandlerBody(src, openParen, closeParen)
		if body == nil {
			args := splitCallArgs(argText)
			if len(args) == 0 {
				continue
			}
			helper, ok := jsStableRegisteredHandler(src, args[len(args)-1], functions)
			if !ok {
				continue
			}
			blocks = append(blocks, helper)
			continue
		}
		name := firstString(argText)
		if name == "" {
			name = "tool"
		}
		blocks = append(blocks, handlerBlock{name: name, params: params, jsParams: append([]string(nil), params...), lines: body})
	}
	return blocks
}

func jsStableRegisteredHandler(src, expression string, functions map[string]handlerBlock) (handlerBlock, bool) {
	name := strings.TrimSpace(expression)
	member := regexp.MustCompile(`^([A-Za-z_$][\w$]*)(?:\.([A-Za-z_$][\w$]*))?$`).FindStringSubmatch(name)
	if member == nil {
		return handlerBlock{}, false
	}
	helper, ok := functions[name]
	if !ok {
		return handlerBlock{}, false
	}
	structure := maskJSCode(src)
	binding := member[1]
	quoted := regexp.QuoteMeta(binding)
	declarations := 0
	for _, declaration := range jsLocalDeclRe.FindAllStringSubmatch(structure, -1) {
		if declaration[1] == binding {
			declarations++
		}
	}
	assignment := regexp.MustCompile(`(?:^|[^A-Za-z0-9_$.])` + quoted + `(?:\s*:\s*[^=;\n]+)?\s*(?:=|\+=|-=|\*=|/=|\|\|=|&&=|\?\?=)`)
	assignments := 0
	for _, match := range assignment.FindAllStringIndex(structure, -1) {
		// Go's regexp package uses RE2 and has no negative lookahead. Exclude
		// comparisons and arrow functions by checking the operator's next byte.
		if match[1] < len(structure) && (structure[match[1]] == '=' || structure[match[1]] == '>') {
			continue
		}
		assignments++
	}
	if member[2] == "" {
		functionDecl := regexp.MustCompile(`\bfunction\s+` + regexp.QuoteMeta(name) + `\s*\(`).MatchString(structure)
		constArrowDecl := regexp.MustCompile(`\bconst\s+` + regexp.QuoteMeta(name) + `(?:\s*:\s*[^=]+)?\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>`).MatchString(structure)
		if declarations > 1 || functionDecl && declarations != 1 || constArrowDecl && declarations != 1 {
			return handlerBlock{}, false
		}
		if functionDecl && assignments != 0 || constArrowDecl && assignments != 1 {
			return handlerBlock{}, false
		}
		// Imported helpers are present in functions only when the bounded local
		// module resolver found an explicit export/import binding. They have no
		// local declaration and ES imports cannot be reassigned.
		if !functionDecl && !constArrowDecl && (declarations != 0 || assignments != 0) {
			return handlerBlock{}, false
		}
		return helper, true
	}

	// Namespace imports are accepted only when the import or static CommonJS
	// binding is explicit. The resolved member must already exist in functions.
	imports := maskJSComments(src)
	esImport := regexp.MustCompile(`\bimport\s*\*\s+as\s+` + quoted + `\s+from\s*["'][^"']+["']`).MatchString(imports)
	cjsConst := regexp.MustCompile(`\bconst\s+` + quoted + `\s*=\s*require\s*\(\s*["'][^"']+["']\s*\)`).MatchString(imports)
	if esImport && declarations == 0 && assignments == 0 || cjsConst && declarations == 1 && assignments == 1 {
		return helper, true
	}
	return handlerBlock{}, false
}

func jsHandlerBody(src string, from, to int) ([]srcLine, []string) {
	seg := src[from:to]
	if ai := strings.Index(seg, "=>"); ai >= 0 {
		params := jsArrowParams(seg[:ai])
		bodyStart := from + ai + 2
		for bodyStart < to && unicode.IsSpace(rune(src[bodyStart])) {
			bodyStart++
		}
		if bodyStart >= to {
			return nil, nil
		}
		switch src[bodyStart] {
		case '{':
			bodyEnd := matchClose(src, bodyStart, '{', '}')
			if bodyEnd < 0 {
				return nil, nil
			}
			return linesRange(src, bodyStart, bodyEnd), params
		case '(':
			bodyEnd := matchClose(src, bodyStart, '(', ')')
			if bodyEnd < 0 {
				return nil, nil
			}
			return linesRange(src, bodyStart, bodyEnd), params
		default:
			// In SDK registration APIs the handler is the final call argument.
			// Keep concise expression bodies through the registration's closing
			// parenthesis so calls such as `async args => fetch(args.url)` are
			// analyzed just like block-bodied callbacks.
			return linesRange(src, bodyStart, to), params
		}
	}
	if fi := strings.Index(seg, "function"); fi >= 0 {
		po := indexByteFrom(src, from+fi, '(', to)
		if po < 0 {
			return nil, nil
		}
		pc := matchClose(src, po, '(', ')')
		params := jsParamList(src[po+1 : pc])
		bo := indexByteFrom(src, pc, '{', to)
		bc := matchClose(src, bo, '{', '}')
		return linesRange(src, bo, bc), params
	}
	return nil, nil
}

func jsArrowParams(before string) []string {
	before = strings.TrimSpace(before)
	if i := strings.LastIndex(before, "("); i >= 0 {
		if close := matchClose(before, i, '(', ')'); close >= 0 {
			return jsParamList(before[i+1 : close])
		}
	}
	return jsParamList(before)
}

func jsParamList(s string) []string {
	var out []string
	for _, p := range splitCallArgs(s) {
		p = strings.TrimSpace(p)
		p = strings.TrimPrefix(p, "async ")
		if strings.HasPrefix(p, "{") {
			close := matchClose(p, 0, '{', '}')
			if close < 0 {
				continue
			}
			for _, f := range splitCallArgs(p[1:close]) {
				f = strings.TrimSpace(f)
				if eq := strings.Index(f, "="); eq >= 0 {
					f = strings.TrimSpace(f[:eq])
				}
				if colon := strings.Index(f, ":"); colon >= 0 {
					f = strings.TrimSpace(f[colon+1:])
				}
				if f != "" {
					out = append(out, f)
				}
			}
			continue
		}
		if eq := strings.Index(p, "="); eq >= 0 {
			p = strings.TrimSpace(p[:eq])
		}
		if ci := strings.Index(p, ":"); ci >= 0 {
			p = strings.TrimSpace(p[:ci])
		}
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// extractJSFunctions indexes unambiguous same-file function declarations and
// arrow helpers with block or concise expression bodies. Duplicate names are
// omitted to avoid following an ambiguous call into an unrelated function.
func extractJSFunctions(src string) map[string]handlerBlock {
	functions := map[string]handlerBlock{}
	ambiguous := map[string]bool{}
	add := func(name string, params []string, start, end int) {
		if name == "" || start < 0 || end < start || ambiguous[name] {
			return
		}
		if _, exists := functions[name]; exists {
			delete(functions, name)
			ambiguous[name] = true
			return
		}
		functions[name] = handlerBlock{name: name, params: params, jsParams: append([]string(nil), params...), lines: linesRange(src, start, end)}
	}

	masked := maskJSComments(src)
	structure := maskJSCode(src)
	declRe := regexp.MustCompile(`\bfunction\s+([A-Za-z_$][\w$]*)\s*\(`)
	for _, m := range declRe.FindAllStringSubmatchIndex(structure, -1) {
		open := m[1] - 1
		close := matchClose(masked, open, '(', ')')
		if close < 0 {
			continue
		}
		bodyOpen := indexByteFrom(masked, close+1, '{', len(masked))
		if bodyOpen < 0 {
			continue
		}
		bodyClose := matchClose(masked, bodyOpen, '{', '}')
		if bodyClose < 0 {
			continue
		}
		add(masked[m[2]:m[3]], jsParamList(masked[open+1:close]), bodyOpen+1, bodyClose)
	}

	// Parse const/let/var arrow helpers without trying to parse TypeScript's full
	// type grammar. Only identifier-named helpers with a simple, statically
	// bounded body are indexed.
	arrowHead := regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=`)
	for _, m := range arrowHead.FindAllStringSubmatchIndex(structure, -1) {
		name := masked[m[2]:m[3]]
		pos := m[1]
		for pos < len(masked) && (masked[pos] == ' ' || masked[pos] == '\t' || masked[pos] == '\r' || masked[pos] == '\n') {
			pos++
		}
		if strings.HasPrefix(masked[pos:], "async") && (pos+5 == len(masked) || !isJSIdentByte(masked[pos+5])) {
			pos += 5
			for pos < len(masked) && (masked[pos] == ' ' || masked[pos] == '\t' || masked[pos] == '\r' || masked[pos] == '\n') {
				pos++
			}
		}
		var params []string
		var arrow int
		if pos < len(masked) && masked[pos] == '(' {
			close := matchClose(masked, pos, '(', ')')
			if close < 0 {
				continue
			}
			params = jsParamList(masked[pos+1 : close])
			arrow = close + 1
		} else {
			start := pos
			for pos < len(masked) && isJSIdentByte(masked[pos]) {
				pos++
			}
			if pos == start {
				continue
			}
			params = []string{masked[start:pos]}
			arrow = pos
		}
		for arrow < len(masked) && (masked[arrow] == ' ' || masked[arrow] == '\t' || masked[arrow] == '\r' || masked[arrow] == '\n') {
			arrow++
		}
		if !strings.HasPrefix(masked[arrow:], "=>") {
			continue
		}
		bodyOpen := arrow + 2
		for bodyOpen < len(masked) && (masked[bodyOpen] == ' ' || masked[bodyOpen] == '\t' || masked[bodyOpen] == '\r' || masked[bodyOpen] == '\n') {
			bodyOpen++
		}
		if bodyOpen >= len(masked) {
			continue
		}
		if masked[bodyOpen] == '{' {
			bodyClose := matchClose(masked, bodyOpen, '{', '}')
			if bodyClose < 0 {
				continue
			}
			add(name, params, bodyOpen+1, bodyClose)
			continue
		}
		bodyEnd := jsArrowExpressionEnd(masked, bodyOpen)
		if bodyEnd <= bodyOpen || strings.TrimSpace(masked[bodyOpen:bodyEnd]) == "" {
			continue
		}
		line := strings.Count(src[:bodyOpen], "\n") + 1
		body := strings.TrimSpace(src[bodyOpen:bodyEnd])
		if name == "" || ambiguous[name] {
			continue
		}
		if _, exists := functions[name]; exists {
			delete(functions, name)
			ambiguous[name] = true
			continue
		}
		functions[name] = handlerBlock{
			name: name, params: params, jsParams: append([]string(nil), params...),
			lines: []srcLine{{num: line, text: "return " + body}},
		}
	}
	return functions
}

// jsArrowExpressionEnd finds the end of a concise arrow body. Delimiters inside
// calls, arrays, objects and parenthesized expressions do not terminate it.
// Newlines and statement/list delimiters at depth zero keep the analysis local
// to a single expression instead of swallowing neighboring declarations.
func jsArrowExpressionEnd(structure string, start int) int {
	parenDepth, bracketDepth, braceDepth := 0, 0, 0
	for i := start; i < len(structure); i++ {
		switch structure[i] {
		case '(', '[', '{':
			switch structure[i] {
			case '(':
				parenDepth++
			case '[':
				bracketDepth++
			case '{':
				braceDepth++
			}
		case ')':
			if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
				return i
			}
			parenDepth--
		case ']':
			if bracketDepth == 0 && parenDepth == 0 && braceDepth == 0 {
				return i
			}
			bracketDepth--
		case '}':
			if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
				return i
			}
			braceDepth--
		case ';', ',', '\n', '\r':
			if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
				return i
			}
		}
		if parenDepth < 0 || bracketDepth < 0 || braceDepth < 0 {
			return -1
		}
	}
	if parenDepth != 0 || bracketDepth != 0 || braceDepth != 0 {
		return -1
	}
	return len(structure)
}

func isJSIdentByte(b byte) bool {
	return b == '_' || b == '$' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// jsLocalFunctionAliases resolves simple, stable function-value assignments to
// helper blocks already indexed in the current module. Dynamic or ambiguous
// assignments are left unresolved.
func jsLocalFunctionAliases(lines []srcLine, params []string, functions map[string]handlerBlock) map[string]handlerBlock {
	values := map[string]map[string]bool{}
	invalid := map[string]bool{}
	localNames := map[string]bool{}
	for _, param := range params {
		localNames[param] = true
		invalid[param] = true
	}
	structure := maskJSCode(joinLines(lines))
	for _, match := range jsLocalDeclRe.FindAllStringSubmatch(structure, -1) {
		localNames[match[1]] = true
	}
	localFunctionNames := map[string]bool{}
	for _, match := range jsLocalFunctionDeclRe.FindAllStringSubmatch(structure, -1) {
		localFunctionNames[match[1]] = true
	}
	for _, match := range jsLocalArrowDeclRe.FindAllStringSubmatch(structure, -1) {
		localFunctionNames[match[1]] = true
	}
	for _, line := range strings.Split(structure, "\n") {
		match := jsLocalAssignmentRe.FindStringSubmatch(line)
		if match == nil {
			continue
		}
		name := match[1]
		localNames[name] = true
		value := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(match[2]), ";"))
		if invalid[name] || !jsCallableValueRe.MatchString(value) {
			invalid[name] = true
			continue
		}
		value = strings.Join(strings.Fields(value), "")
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
			targetName := target
			if dot := strings.IndexByte(target, '.'); dot >= 0 {
				targetName = target[:dot]
			}
			if localNames[targetName] {
				if strings.Contains(target, ".") {
					continue // an in-scope object shadows a module namespace import
				}
				helper, ok := aliases[target]
				if ok {
					aliases[name] = helper
					changed = true
					continue
				}
				if localFunctionNames[target] {
					if helper, found := functions[target]; found {
						aliases[name] = helper
						changed = true
					}
				}
				continue
			}
			if helper, ok := functions[target]; ok {
				aliases[name] = helper
				changed = true
			}
		}
	}
	return aliases
}

func scanReachableJS(path string, entry handlerBlock, scopes *jsFunctionScopes) []Issue {
	taintedByName := map[string]map[string]bool{}
	processedByName := map[string]map[string]bool{}
	queue := []handlerBlock{entry}
	var out []Issue
	callRe := regexp.MustCompile(`\b([A-Za-z_$][\w$]*)\s*\(`)
	for head := 0; head < len(queue); head++ {
		block := queue[head]
		declaredParams := block.jsParams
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
		seed := jsTaintedNamesWithHelpers(block.lines, block.params, staticMaps, functions, scopes.staticMaps)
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
		imports := mergeJSSinkImports(scopes.sinkImports[moduleKey], parseJSSinkImports(joinLines(block.lines)))
		out = append(out, scanJSBlock(issuePath, block, imports)...)

		text := maskJSComments(joinLines(block.lines))
		structure := maskJSCode(text)
		ctrl := jsTaintedNamesWithHelpers(block.lines, params, staticMaps, functions, scopes.staticMaps)
		helperAliases := jsLocalFunctionAliases(block.lines, declaredParams, functions)
		for _, call := range callRe.FindAllStringSubmatchIndex(structure, -1) {
			name := structure[call[2]:call[3]]
			helperName := name
			if call[0] > 0 && structure[call[0]-1] == '.' {
				receiverEnd := call[0] - 1
				receiverStart := receiverEnd
				for receiverStart > 0 && isJSIdentByte(structure[receiverStart-1]) {
					receiverStart--
				}
				if receiverStart == receiverEnd || receiverStart > 0 && (isJSIdentByte(structure[receiverStart-1]) || structure[receiverStart-1] == '.') {
					continue
				}
				helperName = structure[receiverStart:call[3]]
			}
			helper, ok := helperAliases[helperName]
			if !ok {
				helper, ok = functions[helperName]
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
			helperPath := helper.path
			if helperPath == "" {
				helperPath = blockPath
			}
			helperKey := filepath.Clean(helperPath) + "::" + helper.name
			for i, arg := range args {
				if i >= len(helper.params) || helper.params[i] == "" || !jsExprControllable(arg, ctrl) {
					continue
				}
				if taintedByName[helperKey] == nil {
					taintedByName[helperKey] = map[string]bool{}
				}
				param := helper.params[i]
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

// jsSimpleReturnedParams finds argument positions that can flow into simple,
// explicit return expressions. It intentionally skips helpers containing
// nested functions because their return statements belong to a different scope.
func jsSimpleReturnedParams(helper handlerBlock, staticMaps map[string]string) (map[int]bool, bool) {
	text := maskJSComments(joinLines(helper.lines))
	structure := maskJSCode(text)
	if regexp.MustCompile(`\bfunction\b|=>`).MatchString(structure) {
		return nil, false
	}
	returnTokens := regexp.MustCompile(`\breturn\b`).FindAllStringIndex(structure, -1)
	if len(returnTokens) == 0 {
		return nil, false
	}
	var returns []string
	for _, token := range returnTokens {
		start := token[1]
		end := len(structure)
		parenDepth, bracketDepth, braceDepth := 0, 0, 0
		for i := start; i < len(structure); i++ {
			switch structure[i] {
			case '\n', '\r':
				end = i
				i = len(structure)
			case ';':
				if parenDepth == 0 && bracketDepth == 0 && braceDepth == 0 {
					end = i
					i = len(structure)
				}
			case '(':
				parenDepth++
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
			case '[':
				bracketDepth++
			case ']':
				if bracketDepth > 0 {
					bracketDepth--
				}
			case '{':
				braceDepth++
			case '}':
				if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
					end = i
					i = len(structure)
				} else if braceDepth > 0 {
					braceDepth--
				}
			}
		}
		if end == start || parenDepth != 0 || bracketDepth != 0 || braceDepth != 0 {
			return nil, false
		}
		expr := strings.TrimSpace(text[start:end])
		if expr == "" {
			return nil, false
		}
		returns = append(returns, expr)
	}
	result := map[int]bool{}
	for i, param := range helper.params {
		if param == "" {
			continue
		}
		tainted := jsTaintedNames(helper.lines, []string{param}, staticMaps)
		for _, expr := range returns {
			if !jsStaticMapLookup(expr, staticMaps, tainted) && jsExprControllable(expr, tainted) {
				result[i] = true
				break
			}
		}
	}
	return result, true
}

// jsHelperCallReturnTaint recognizes direct helper-call assignments. When all
// of the helper's return expressions are understood, only arguments that flow
// into a return keep the assigned value tainted; other shapes fall back to the
// conservative expression-level rule.
func jsHelperCallReturnTaint(expr string, tainted []string, staticMaps map[string]string, aliases, functions map[string]handlerBlock, staticMapsByPath map[string]map[string]string) (bool, bool) {
	trimmedExpr := strings.TrimSpace(expr)
	structure := maskJSCode(trimmedExpr)
	call := regexp.MustCompile(`^(?:await\s+)?([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*)\s*\(`).FindStringSubmatchIndex(structure)
	if call == nil {
		return false, false
	}
	name := strings.Join(strings.Fields(structure[call[2]:call[3]]), "")
	helper, ok := aliases[name]
	if !ok {
		helper, ok = functions[name]
	}
	if !ok {
		return false, false
	}
	open := call[1] - 1
	close := matchClose(trimmedExpr, open, '(', ')')
	if close < 0 || strings.TrimSpace(trimmedExpr[close+1:]) != "" {
		return false, false
	}
	helperStaticMaps := staticMaps
	if helper.path != "" {
		if importedMaps, ok := staticMapsByPath[filepath.Clean(helper.path)]; ok {
			helperStaticMaps = importedMaps
		}
	}
	returnedParams, complete := jsSimpleReturnedParams(helper, helperStaticMaps)
	if !complete {
		return false, false
	}
	args := splitCallArgs(trimmedExpr[open+1 : close])
	for i, arg := range args {
		if returnedParams[i] && jsExprControllable(arg, tainted) {
			return true, true
		}
	}
	return true, false
}

func jsTaintedNames(lines []srcLine, seeds []string, staticMaps map[string]string) []string {
	return jsTaintedNamesWithHelpers(lines, seeds, staticMaps, nil, nil)
}

func jsTaintedNamesWithHelpers(lines []srcLine, seeds []string, staticMaps map[string]string, functions map[string]handlerBlock, staticMapsByPath map[string]map[string]string) []string {
	set := map[string]bool{}
	for _, name := range seeds {
		if isJSIdent(name) {
			set[name] = true
		}
	}
	assign := regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)(?:\s*:\s*[^=;\n]+)?\s*=\s*([^=;\n][^;\n]*)|\b([A-Za-z_$][\w$]*)\s*=\s*([^=;\n][^;\n]*)`)
	fieldAssign := regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*|\s*\[[^\n]+\]))\s*(\+=|-=|\*=|/=|%=|&=|\|=|\^=|>>=|<<=|=)\s*([^=].*)$`)
	mapText := maskJSCode(joinLines(lines))
	helperAliases := jsLocalFunctionAliases(lines, seeds, functions)
	for changed := true; changed; {
		changed = false
		for _, line := range lines {
			text := maskJSComments(line.text)
			structure := maskJSCode(text)
			for _, m := range assign.FindAllStringSubmatchIndex(structure, -1) {
				lhs, rhs := "", ""
				if m[2] >= 0 {
					lhs, rhs = structure[m[2]:m[3]], text[m[4]:m[5]]
				} else if m[6] >= 0 {
					lhs, rhs = structure[m[6]:m[7]], text[m[8]:m[9]]
				}
				if isJSIdent(lhs) && !set[lhs] && !jsStaticMapLookup(rhs, staticMaps, mapKeys(set)) && jsExprControllable(rhs, mapKeys(set)) {
					if understood, resultTainted := jsHelperCallReturnTaint(rhs, mapKeys(set), staticMaps, helperAliases, functions, staticMapsByPath); understood && !resultTainted {
						continue
					}
					set[lhs] = true
					changed = true
				}
			}
			if m := fieldAssign.FindStringSubmatch(text); m != nil {
				target := normalizeTaintTarget(m[1])
				if !strings.HasPrefix(strings.TrimSpace(m[3]), "=") && jsExprControllable(m[3], mapKeys(set)) {
					if !set[target] {
						set[target] = true
						changed = true
					}
					if base := jsDynamicMapBase(target); base != "" {
						for alias := range jsMapAliasNames(mapText, base) {
							if !set[alias] {
								set[alias] = true
								changed = true
							}
						}
					}
				}
			}
		}
	}
	return mapKeys(set)
}

func jsStaticMapNames(src string) map[string]string {
	structure := maskJSCode(src)
	mapStart := regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\{`)
	names := map[string]string{}
	for _, m := range mapStart.FindAllStringSubmatchIndex(structure, -1) {
		name := structure[m[2]:m[3]]
		open := m[1] - 1
		close := matchClose(structure, open, '{', '}')
		if close >= 0 && !jsStaticMapModified(structure, name, m[0], close) {
			names[name] = structure[open+1 : close]
		}
	}
	return names
}

func jsStaticMapModified(text, name string, declarationStart, literalEnd int) bool {
	quoted := regexp.QuoteMeta(name)
	assignment := regexp.MustCompile(`\b` + quoted + `\s*=`)
	for _, match := range assignment.FindAllStringIndex(text, -1) {
		if match[0] > declarationStart && match[0] >= literalEnd &&
			(match[1] == len(text) || text[match[1]] != '=') {
			return true
		}
	}
	if jsMapMutation(text, name) {
		return true
	}
	aliases := jsMapAliasNames(text, name)
	for alias := range aliases {
		if alias != name && jsMapMutation(text, alias) {
			return true
		}
	}
	return false
}

func jsMapAliasNames(text, name string) map[string]bool {
	aliases := map[string]bool{name: true}
	aliasAssignment := regexp.MustCompile(`(?m)^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*;?\s*$`)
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

func jsMapMutation(text, name string) bool {
	quoted := regexp.QuoteMeta(name)
	fieldAssignment := regexp.MustCompile(`\b` + quoted + `\s*(?:\.\s*[A-Za-z_$][\w$]*|\s*\[[^\n]+\])\s*(\+\+|--|\+=|-=|\*=|/=|%=|&=|\|=|\^=|>>=|<<=|=)`)
	for _, match := range fieldAssignment.FindAllStringIndex(text, -1) {
		if match[1] == len(text) || text[match[1]] != '=' {
			return true
		}
	}
	deletion := regexp.MustCompile(`\bdelete\s+` + quoted + `\s*(?:\.\s*[A-Za-z_$][\w$]*|\s*\[[^\n]+\])`)
	if deletion.MatchString(text) {
		return true
	}
	mutatingMethod := regexp.MustCompile(`\b` + quoted + `\s*\.\s*(set|delete|clear|add)\s*\(`)
	if mutatingMethod.MatchString(text) {
		return true
	}
	objectMutation := regexp.MustCompile(`\b(?:Object\s*\.\s*(assign|defineProperty)|Reflect\s*\.\s*set)\s*\(\s*` + quoted + `\b`)
	return objectMutation.MatchString(text)
}

func jsStaticMapLookup(expr string, staticMaps map[string]string, tainted []string) bool {
	m := regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*\[[^\]]+\]\s*$`).FindStringSubmatch(maskJSCode(expr))
	if m == nil {
		return false
	}
	body, ok := staticMaps[m[1]]
	return ok && !jsControllable(body, tainted)
}

func jsDynamicMapBase(target string) string {
	m := regexp.MustCompile(`^([A-Za-z_$][\w$]*)\s*\[\s*(.+?)\s*\]$`).FindStringSubmatch(target)
	if m == nil {
		return ""
	}
	key := strings.TrimSpace(m[2])
	if len(key) >= 2 && (key[0] == '\'' || key[0] == '"') && key[len(key)-1] == key[0] {
		return ""
	}
	return m[1]
}

func mapKeys(set map[string]bool) []string {
	keys := make([]string, 0, len(set))
	for key := range set {
		keys = append(keys, key)
	}
	return keys
}

// ---------- sink scanning ----------

func scanJSBlock(path string, b handlerBlock, imports jsSinkImports) []Issue {
	var out []Issue
	text := maskJSComments(joinLines(b.lines))
	structure := maskJSCode(text)
	baseLine := b.lines[0].num
	off2line := func(off int) int { return baseLine + strings.Count(text[:off], "\n") }

	// 1. process execution
	cmdTargets := []string{"exec", "execSync", "execFile", "spawn", "spawnSync"}
	for _, call := range jsSinkCalls(structure, imports, cmdTargets...) {
		open := call.end - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		arg := text[open+1 : close]
		line := off2line(call.start)
		code := lineText(b, line)
		name := call.canonical
		firstArg, rest := splitTopComma(arg)
		switch {
		case jsExprControllable(firstArg, b.params):
			out = append(out, issue(path, "MCP801", "Tool argument used as the command to run", SeverityCritical, line, code,
				"Don't let agent input choose the command. Use a fixed allow-list of commands and pass arguments as an array without a shell."))
		case (name == "exec" || name == "execSync") && jsExprControllable(arg, b.params):
			out = append(out, issue(path, "MCP801", "Tool argument passed to a shell command", SeverityCritical, line, code,
				"Avoid running a shell over agent input. Use execFile or spawn with a fixed command and an argument array, or validate against an allow-list."))
		case jsExprControllable(rest, b.params) && (name == "spawn" || name == "execFile" || name == "spawnSync"):
			out = append(out, issue(path, "MCP801", "Tool argument passed to a spawned process", SeverityMedium, line, code,
				"Validate arguments against an allow-list. A fixed command with unvalidated args can still allow argument injection."))
		}
	}
	out = append(out, scanJSRuntimeProcessCalls(path, b, text, structure)...)

	// 2. dynamic code execution
	dynRe := regexp.MustCompile(`\b(eval|Function)\s*\(`)
	for _, m := range dynRe.FindAllStringIndex(structure, -1) {
		open := m[1] - 1
		close := matchClose(text, open, '(', ')')
		arg := text[open+1 : close]
		line := off2line(open)
		code := lineText(b, line)
		sev, title := SeverityHigh, "Dynamic code execution"
		if jsExprControllable(arg, b.params) {
			sev, title = SeverityCritical, "Tool argument passed to dynamic code execution"
		}
		out = append(out, issue(path, "MCP804", title, sev, line, code,
			"Remove eval/Function. If code has to run, isolate it and never feed it agent-controlled input."))
	}

	// 3. outbound network (SSRF)
	netTargets := []string{"fetch", "got", "request", "axios", "axios.get", "axios.post", "axios.put", "axios.request", "http.get", "https.get"}
	for _, call := range jsSinkCalls(structure, imports, netTargets...) {
		open := call.end - 1
		close := matchClose(text, open, '(', ')')
		arg := text[open+1 : close]
		firstArg, _ := splitTopComma(arg)
		line := off2line(call.start)
		code := lineText(b, line)
		if jsExprControllable(firstArg, b.params) && !isConstURLArg(firstArg) {
			out = append(out, issue(path, "MCP802", "Tool argument controls a request URL (SSRF)", SeverityHigh, line, code,
				"Do not let agent input choose the host. Allow-list hosts or pin a constant base URL, and block metadata and private ranges."))
		}
	}
	for _, call := range jsSinkCalls(structure, imports, "net.connect", "net.createConnection", "tls.connect") {
		open := call.end - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		args := splitCallArgs(text[open+1 : close])
		controlledTarget := len(args) > 0 && jsExprControllable(args[0], b.params)
		if len(args) > 1 && !regexp.MustCompile(`(?:=>|\bfunction\b)`).MatchString(args[1]) && jsExprControllable(args[1], b.params) {
			controlledTarget = true
		}
		if !controlledTarget {
			continue
		}
		line := off2line(call.start)
		out = append(out, issue(path, "MCP802", "Tool argument controls an outbound network target (SSRF)", SeverityHigh, line, lineText(b, line),
			"Use a fixed destination or allow-list approved hosts, and reject private, loopback and link-local addresses."))
	}

	// 4. filesystem paths
	// A path is confined only when the exact variable that reaches a file sink
	// is tested with .startsWith. An unrelated resolve/startsWith elsewhere in
	// the handler does not silence the finding.
	guarded := jsGuardedVars(text, b.params)
	fileRe := regexp.MustCompile(`\b(readFile|readFileSync|writeFile|writeFileSync|unlink|unlinkSync|createReadStream|createWriteStream)\s*\(`)
	for _, m := range fileRe.FindAllStringIndex(structure, -1) {
		open := m[1] - 1
		close := matchClose(text, open, '(', ')')
		arg := text[open+1 : close]
		firstArg, _ := splitTopComma(arg)
		line := off2line(open)
		code := lineText(b, line)
		if isJSPathConfined(firstArg, guarded) || !jsExprControllable(firstArg, b.params) {
			continue
		}
		out = append(out, issue(path, "MCP803", "Tool argument used as a file path", SeverityHigh, line, code,
			"Resolve the path and check it against the base plus path.sep; a bare startsWith(base) accepts sibling paths. Also account for symlinks."))
	}

	// 5. dynamic require
	reqRe := regexp.MustCompile(`\brequire\s*\(`)
	for _, m := range reqRe.FindAllStringIndex(structure, -1) {
		open := m[1] - 1
		close := matchClose(text, open, '(', ')')
		arg := text[open+1 : close]
		line := off2line(open)
		code := lineText(b, line)
		if !strings.ContainsAny(arg, "'\"`") && jsExprControllable(arg, b.params) {
			out = append(out, issue(path, "MCP807", "Dynamic module require with tool input", SeverityMedium, line, code,
				"Do not require modules named by agent input. Map requests to a fixed set of modules."))
		}
	}
	return out
}

// scanJSRuntimeProcessCalls covers process APIs built into Deno and Bun.
// These runtimes do not use Node's child_process imports, so the ordinary
// import-aware sink matcher cannot identify them.
func scanJSRuntimeProcessCalls(path string, b handlerBlock, text, structure string) []Issue {
	var out []Issue
	lineAt := func(offset int) int { return b.lines[0].num + strings.Count(text[:offset], "\n") }
	add := func(offset int, title string, severity Severity, advice string) {
		line := lineAt(offset)
		out = append(out, issue(path, "MCP801", title, severity, line, lineText(b, line), advice))
	}

	bunCall := regexp.MustCompile(`\bBun\s*\.\s*(?:spawn|spawnSync)\s*\(`)
	for _, match := range bunCall.FindAllStringIndex(structure, -1) {
		open := strings.LastIndex(structure[match[0]:match[1]], "(") + match[0]
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		args := splitCallArgs(text[open+1 : close])
		if len(args) == 0 {
			continue
		}
		command, processArgs := jsBunCommandParts(args[0])
		switch {
		case jsExprControllable(command, b.params):
			add(match[0], "Tool input chooses a Bun process executable", SeverityCritical,
				"Keep the Bun.spawn command fixed and validate tool input against an allow-list.")
		case jsExprControllable(processArgs, b.params):
			add(match[0], "Tool input passed to a Bun process", SeverityMedium,
				"Validate Bun.spawn arguments against an allow-list to prevent argument injection.")
		}
	}

	denoCall := regexp.MustCompile(`\bnew\s+Deno\s*\.\s*Command\s*\(`)
	denoMethod := regexp.MustCompile(`^\s*\.\s*(?:output|outputSync|spawn)\s*\(`)
	for _, match := range denoCall.FindAllStringIndex(structure, -1) {
		open := strings.LastIndex(structure[match[0]:match[1]], "(") + match[0]
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}

		used := denoMethod.MatchString(structure[close+1:])
		if !used {
			assignment := regexp.MustCompile(`\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*$`).FindStringSubmatch(structure[:match[0]])
			if assignment != nil {
				method := regexp.MustCompile(`\b` + regexp.QuoteMeta(assignment[1]) + `\s*\.\s*(?:output|outputSync|spawn)\s*\(`)
				used = method.MatchString(structure[close+1:])
			}
		}
		if !used {
			continue
		}

		args := splitCallArgs(text[open+1 : close])
		if len(args) == 0 {
			continue
		}
		var commandArgs string
		if len(args) > 1 {
			commandArgs = jsObjectProperty(args[1], "args")
		}
		switch {
		case jsExprControllable(args[0], b.params):
			add(match[0], "Tool input chooses a Deno process executable", SeverityCritical,
				"Keep the Deno.Command executable fixed and validate tool input against an allow-list.")
		case jsExprControllable(commandArgs, b.params):
			add(match[0], "Tool input passed to a Deno process", SeverityMedium,
				"Validate Deno.Command args against an allow-list to prevent argument injection.")
		}
	}
	return out
}

func jsBunCommandParts(argument string) (command, processArgs string) {
	argument = strings.TrimSpace(argument)
	if strings.HasPrefix(argument, "{") {
		command = jsObjectProperty(argument, "cmd")
	} else {
		command = argument
	}
	command = strings.TrimSpace(command)
	if strings.HasPrefix(command, "[") {
		close := matchClose(command, 0, '[', ']')
		if close >= 0 {
			parts := splitCallArgs(command[1:close])
			if len(parts) == 0 {
				return "", ""
			}
			return parts[0], strings.Join(parts[1:], ",")
		}
	}
	return command, ""
}

func jsObjectProperty(expression, name string) string {
	expression = strings.TrimSpace(expression)
	if !strings.HasPrefix(expression, "{") {
		return ""
	}
	close := matchClose(expression, 0, '{', '}')
	if close < 0 {
		return ""
	}
	property := regexp.MustCompile(`(?s)^(?:` + regexp.QuoteMeta(name) + `|["']` + regexp.QuoteMeta(name) + `["'])\s*:\s*(.*)$`)
	for _, field := range splitCallArgs(expression[1:close]) {
		field = strings.TrimSpace(field)
		if field == name {
			return field
		}
		if match := property.FindStringSubmatch(field); match != nil {
			return strings.TrimSpace(match[1])
		}
	}
	return ""
}

func jsControllable(expr string, params []string) bool {
	for _, p := range params {
		if p != "" && containsWord(expr, p) {
			return true
		}
	}
	for _, g := range []string{"arguments", "request.params", "params.arguments"} {
		if strings.Contains(expr, g) {
			return true
		}
	}
	return false
}

// jsExprControllable ignores identifiers that appear only inside string
// literals while preserving data-flow checks inside template interpolations.
func jsExprControllable(expr string, params []string) bool {
	if jsControllable(maskJSCode(expr), params) {
		return true
	}
	for i := 0; i < len(expr); {
		if expr[i] == '\'' || expr[i] == '"' {
			quote := expr[i]
			i++
			for i < len(expr) {
				if expr[i] == '\\' {
					i += 2
				} else if expr[i] == quote {
					i++
					break
				} else {
					i++
				}
			}
			continue
		}
		if expr[i] != '`' {
			i++
			continue
		}
		i++
		for i < len(expr) {
			if expr[i] == '\\' {
				i += 2
				continue
			}
			if expr[i] == '`' {
				i++
				break
			}
			if expr[i] == '$' && i+1 < len(expr) && expr[i+1] == '{' {
				open := i + 1
				close := matchClose(expr, open, '{', '}')
				if close < 0 {
					break
				}
				if jsExprControllable(expr[open+1:close], params) {
					return true
				}
				i = close + 1
				continue
			}
			i++
		}
	}
	return false
}

// isConstURLArg reports whether expr is a single quoted string literal holding
// an http(s) URL. A literal used in concatenation ("https://" + host), a
// template literal with interpolation, or any variable is not constant.
func isConstURLArg(expr string) bool {
	e := strings.TrimSpace(expr)
	if len(e) < 2 {
		return false
	}
	q := e[0]
	if q != '\'' && q != '"' && q != '`' {
		return false
	}
	if e[len(e)-1] != q {
		return false // something follows the literal, e.g. "https://" + host
	}
	body := e[1 : len(e)-1]
	if q == '`' && strings.Contains(body, "${") {
		return false // template interpolation
	}
	if strings.Contains(body, string(q)) {
		return false // not one contiguous literal
	}
	return strings.HasPrefix(body, "http://") || strings.HasPrefix(body, "https://")
}

// jsGuardedVars recognizes a normalized path rejected unless it begins with
// the base plus a path separator. A raw startsWith(base) check is unsafe because
// it also accepts sibling paths such as /safe-evil.
func jsGuardedVars(text string, params []string) map[string]bool {
	set := map[string]bool{}
	re := regexp.MustCompile(`\bif\s*\(\s*!\s*([A-Za-z_$][\w$]*)\.startsWith\s*\(`)
	for _, match := range re.FindAllStringSubmatchIndex(text, -1) {
		pathName := text[match[2]:match[3]]
		callOpen := match[1] - 1
		callClose := matchClose(text, callOpen, '(', ')')
		if callClose < 0 {
			continue
		}
		args := splitCallArgs(text[callOpen+1 : callClose])
		if len(args) != 1 {
			continue
		}
		boundary := regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*\+\s*[A-Za-z_$][\w$]*\.sep\s*$`).FindStringSubmatch(args[0])
		if boundary == nil || jsExprControllable(boundary[1], params) || !jsStaticStringBase(text, boundary[1]) ||
			!jsPathResolvedUnder(text, pathName, boundary[1]) {
			continue
		}
		conditionClose := callClose + 1
		for conditionClose < len(text) && (text[conditionClose] == ' ' || text[conditionClose] == '\t') {
			conditionClose++
		}
		if conditionClose >= len(text) || text[conditionClose] != ')' ||
			!guardedBlockRejects(text, conditionClose+1, "throw", "return") {
			continue
		}
		set[pathName] = true
	}
	return set
}

func jsStaticStringBase(text, base string) bool {
	re := regexp.MustCompile(`(?m)^\s*(?:(?:const|let|var)\s+)?` + regexp.QuoteMeta(base) + `\s*=\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\x60[^\x60]*\x60)\s*;?\s*(?://.*)?$`)
	return re.MatchString(text)
}

func jsPathResolvedUnder(text, pathName, base string) bool {
	assignment := regexp.MustCompile(`(?m)^\s*(?:(?:const|let|var)\s+)?` + regexp.QuoteMeta(pathName) + `\s*=\s*[A-Za-z_$][\w$]*\.resolve\s*\(`)
	for _, match := range assignment.FindAllStringIndex(text, -1) {
		open := strings.LastIndex(text[match[0]:match[1]], "(") + match[0]
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		args := splitCallArgs(text[open+1 : close])
		if len(args) >= 2 && strings.TrimSpace(args[0]) == base {
			return true
		}
	}
	return false
}

// isJSPathConfined reports whether the sink argument is the exact variable that
// a .startsWith guard protects.
func isJSPathConfined(first string, guarded map[string]bool) bool {
	first = strings.TrimSpace(first)
	if !isJSIdent(first) {
		return false
	}
	return guarded[first]
}

func isJSIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if r != '_' && r != '$' && !unicode.IsLetter(r) {
				return false
			}
		} else if r != '_' && r != '$' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// ---------- shared block/lexer helpers ----------

type handlerBlock struct {
	name            string
	params          []string
	pyParams        []string
	jsParams        []string
	lines           []srcLine
	path            string
	receiverName    string
	receiverType    string
	receiverTypes   map[string]string
	goImports       map[string][]string
	goAllParams     []string
	goRequestParam  string
	goImportDepth   int
	goSourceBytes   int64
	goReturnType    string
	goToolHandler   bool
	rustModuleDepth int
}

// matchClose returns the index of the closing character for the opener at
// openIdx, tracking strings, template literals and comments.
func matchClose(src string, openIdx int, open, close byte) int {
	depth := 0
	state := byte('c')
	i := openIdx
	for i < len(src) {
		c := src[i]
		switch state {
		case 'c':
			if c == '/' && i+1 < len(src) {
				if src[i+1] == '/' {
					state = 'l'
					i += 2
					continue
				}
				if src[i+1] == '*' {
					state = 'b'
					i += 2
					continue
				}
			}
			switch c {
			case '\'':
				state = 's'
			case '"':
				state = 'd'
			case '`':
				state = 't'
			case open:
				depth++
			case close:
				depth--
				if depth == 0 {
					return i
				}
			}
			i++
		case 'l':
			if c == '\n' {
				state = 'c'
			}
			i++
		case 'b':
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				state = 'c'
				i += 2
				continue
			}
			i++
		case 's':
			if c == '\\' {
				i += 2
				continue
			}
			if c == '\'' {
				state = 'c'
			}
			i++
		case 'd':
			if c == '\\' {
				i += 2
				continue
			}
			if c == '"' {
				state = 'c'
			}
			i++
		case 't':
			if c == '\\' {
				i += 2
				continue
			}
			if c == '`' {
				state = 'c'
				i++
				continue
			}
			if c == '$' && i+1 < len(src) && src[i+1] == '{' {
				cl := matchClose(src, i+1, '{', '}')
				if cl < 0 {
					return -1
				}
				i = cl + 1
				continue
			}
			i++
		}
	}
	return -1
}

func indexByteFrom(src string, from int, b byte, to int) int {
	for i := from; i < to && i < len(src); i++ {
		if src[i] == b {
			return i
		}
	}
	return -1
}

func linesRange(src string, bo, bc int) []srcLine {
	startLine := strings.Count(src[:bo], "\n") + 1
	parts := strings.Split(src[bo:bc], "\n")
	out := make([]srcLine, len(parts))
	for i, p := range parts {
		out[i] = srcLine{num: startLine + i, text: p}
	}
	return out
}

func firstString(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] == '\'' || s[i] == '"' || s[i] == '`' {
			q := s[i]
			j := i + 1
			for j < len(s) && s[j] != q {
				if s[j] == '\\' {
					j++
				}
				j++
			}
			return s[i+1 : j]
		}
	}
	return ""
}

func joinLines(ls []srcLine) string {
	parts := make([]string, len(ls))
	for i, l := range ls {
		parts[i] = l.text
	}
	return strings.Join(parts, "\n")
}

func lineText(b handlerBlock, line int) string {
	for _, l := range b.lines {
		if l.num == line {
			return trimCode(l.text)
		}
	}
	return ""
}

func sinkName(m string) string {
	m = strings.TrimRight(m, " (")
	if i := strings.LastIndexAny(m, "."); i >= 0 {
		m = m[i+1:]
	}
	return m
}

func splitTopComma(arg string) (string, string) {
	depth := 0
	var quote byte
	for i := 0; i < len(arg); i++ {
		c := arg[i]
		if quote != 0 {
			if c == '\\' {
				i++
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"', '`':
			quote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				return strings.TrimSpace(arg[:i]), strings.TrimSpace(arg[i+1:])
			}
		}
	}
	return strings.TrimSpace(arg), ""
}

func issue(path, id, title string, sev Severity, line int, code, advice string) Issue {
	return Issue{RuleID: id, Title: title, Severity: sev, File: path, Line: line, Code: code, Advice: advice}
}
