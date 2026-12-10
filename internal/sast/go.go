package sast

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

func analyzeGo(path string) []Issue {
	_, functions := extractGoPackageFunctions(path)
	return analyzeGoWithFunctions(path, functions, nil)
}

func analyzeGoWithFunctions(path string, functions map[string]handlerBlock, index *goHelperIndex) []Issue {
	lines, src := readLines(path)
	if src == "" {
		return nil
	}
	fileReceiverTypes := goFileReceiverTypes(src)
	// Keep same-file helpers and resolve methods when the selector's receiver
	// type can be identified without guessing from a short method name.
	allFunctions := make(map[string]handlerBlock, len(functions))
	for name, helper := range functions {
		allFunctions[name] = helper
	}
	for name, helper := range extractGoFunctions(src) {
		if _, exists := allFunctions[name]; !exists {
			helper.path = path
			helper.receiverTypes = fileReceiverTypes
			allFunctions[name] = helper
		}
	}
	var out []Issue
	for _, b := range extractGoHandlersWithFunctions(maskGoComments(src), functions, index) {
		if b.path == "" {
			b.path = path
		}
		if b.receiverTypes == nil {
			b.receiverTypes = fileReceiverTypes
		}
		out = append(out, scanReachableGo(path, b, allFunctions, index)...)
	}
	for _, l := range maskedGoLines(lines) {
		out = append(out, goLineSecretIssues(path, l)...)
	}
	return dedupIssues(out)
}

// goPackageName returns a source file's declared package name.
func goPackageName(path string) (string, bool) {
	src, err := os.ReadFile(path)
	if err != nil || len(src) > maxSourceFileSize {
		return "", false
	}
	fset := token.NewFileSet()
	file, _ := parser.ParseFile(fset, path, src, parser.PackageClauseOnly)
	if file == nil || file.Name == nil {
		return "", false
	}
	return file.Name.Name, true
}

func goImportAliasesFromSource(src string) map[string][]string {
	fset := token.NewFileSet()
	file, _ := parser.ParseFile(fset, "", src, parser.AllErrors)
	return goImportAliasesFromAST(file)
}

func goImportAliasesFromAST(file *ast.File) map[string][]string {
	aliases := map[string][]string{}
	if file == nil {
		return aliases
	}
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil || importPath == "" {
			continue
		}
		name := filepath.Base(importPath)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		if !isGoIdent(name) || name == "_" || name == "." {
			continue
		}
		aliases[importPath] = append(aliases[importPath], name)
	}
	return aliases
}

func goImportNamePattern(imports map[string][]string, importPath, fallback string) string {
	names := goImportNames(imports, importPath, fallback)
	ordered := make([]string, 0, len(names))
	for _, name := range names {
		ordered = append(ordered, regexp.QuoteMeta(name))
	}
	return `(?:` + strings.Join(ordered, `|`) + `)`
}

func goImportNames(imports map[string][]string, importPath, fallback string) []string {
	names := map[string]bool{fallback: true}
	for _, name := range imports[importPath] {
		if isGoIdent(name) {
			names[name] = true
		}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	return ordered
}

var goAssignmentTargetRe = regexp.MustCompile(`^\s*(?:var\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*(.*?)\s*$`)
var goCallableExprRe = regexp.MustCompile(`^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$`)

// goCallableAliases follows simple local function-value assignments for known
// sinks, omitting names reassigned to a different or dynamic value.
func goCallableAliases(lines []srcLine, targets []string) map[string]string {
	assignments := map[string]string{}
	ambiguous := map[string]bool{}
	for _, line := range maskedGoLines(lines) {
		m := goAssignmentTargetRe.FindStringSubmatch(line.text)
		if m == nil {
			continue
		}
		alias, expr := m[1], m[2]
		if strings.HasPrefix(strings.TrimSpace(expr), "=") {
			continue
		}
		if !goCallableExprRe.MatchString(expr) {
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
	known := map[string]bool{}
	for _, target := range targets {
		known[target] = true
	}
	for changed := true; changed; {
		changed = false
		for alias, expr := range assignments {
			if ambiguous[alias] {
				continue
			}
			canonical := expr
			if prior, ok := aliases[expr]; ok {
				canonical = prior
			}
			if !known[canonical] || aliases[alias] == canonical {
				continue
			}
			aliases[alias] = canonical
			changed = true
		}
	}
	return aliases
}

type goFunctionAlias struct {
	helper   handlerBlock
	imported bool
}

// goLocalFunctionAliases resolves simple local function-value assignments to
// uniquely indexed local or imported helpers. Reassigned, shadowed, or
// expression-valued aliases are discarded rather than guessed.
func goLocalFunctionAliases(lines []srcLine, params []string, functions map[string]handlerBlock, imports map[string][]string, index *goHelperIndex) map[string]goFunctionAlias {
	values := map[string]map[string]bool{}
	invalid := map[string]bool{}
	localNames := map[string]bool{}
	for _, param := range params {
		localNames[param] = true
	}
	for _, line := range maskedGoLines(lines) {
		match := goAssignmentTargetRe.FindStringSubmatch(line.text)
		if match == nil {
			continue
		}
		name, value := match[1], strings.TrimSpace(match[2])
		localNames[name] = true
		if !goCallableExprRe.MatchString(value) {
			invalid[name] = true
			continue
		}
		value = strings.Join(strings.Fields(value), "")
		if values[name] == nil {
			values[name] = map[string]bool{}
		}
		values[name][value] = true
	}

	aliases := map[string]goFunctionAlias{}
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
			if localNames[target] {
				alias, ok := aliases[target]
				if !ok {
					continue
				}
				aliases[name] = alias
				changed = true
				continue
			}
			if helper, ok := functions[target]; ok {
				aliases[name] = goFunctionAlias{helper: helper}
				changed = true
				continue
			}
			if index != nil {
				if dot := strings.LastIndexByte(target, '.'); dot > 0 && !strings.Contains(target[:dot], ".") {
					importPath := goImportedPathForAlias(imports, target[:dot])
					if packageFunctions, found := index.importedFunctions[importPath]; found {
						if helper, found := packageFunctions[target[dot+1:]]; found {
							aliases[name] = goFunctionAlias{helper: helper, imported: true}
							changed = true
						}
					}
				}
			}
		}
	}
	return aliases
}

func goCallableNames(targets []string, aliases map[string]string) string {
	names := map[string]bool{}
	for _, target := range targets {
		names[target] = true
	}
	for alias, target := range aliases {
		if target != "" {
			names[alias] = true
		}
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, regexp.QuoteMeta(name))
	}
	sort.Strings(ordered)
	return `(?:` + strings.Join(ordered, `|`) + `)`
}

const (
	maxGoImportDepth = 8
	maxGoImportFiles = 64
	maxGoImportBytes = 16 << 20
)

type goHelperIndex struct {
	packages          map[string]map[string]handlerBlock
	packageByFile     map[string]string
	importedFunctions map[string]map[string]handlerBlock
	limitedEntries    map[string]bool
}

func goPackageKey(dir, pkg string) string { return filepath.Clean(dir) + "|" + pkg }

// buildGoHelperIndex resolves only package imports that map to source files
// already inside the scanned tree. go.mod files provide import-path mapping;
// no module downloads or build commands are run.
func buildGoHelperIndex(sourcePaths []string) *goHelperIndex {
	idx := &goHelperIndex{
		packages:          map[string]map[string]handlerBlock{},
		packageByFile:     map[string]string{},
		importedFunctions: map[string]map[string]handlerBlock{},
		limitedEntries:    map[string]bool{},
	}
	type packageInfo struct {
		dir, name, importPath string
		functions             map[string]handlerBlock
	}
	packages := map[string]packageInfo{}
	for _, filePath := range sourcePaths {
		if !strings.EqualFold(filepath.Ext(filePath), ".go") || strings.HasSuffix(filepath.Base(filePath), "_test.go") {
			continue
		}
		pkg, ok := goPackageName(filePath)
		if !ok {
			continue
		}
		dir := filepath.Dir(filePath)
		key := goPackageKey(dir, pkg)
		if _, ok := packages[key]; !ok {
			_, functions := extractGoPackageFunctions(filePath)
			modulePath, moduleRoot, hasModule := goNearestModule(dir)
			importPath := ""
			if hasModule {
				rel, err := filepath.Rel(moduleRoot, dir)
				if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
					if rel == "." {
						importPath = modulePath
					} else {
						importPath = strings.TrimSuffix(modulePath, "/") + "/" + filepath.ToSlash(rel)
					}
				}
			}
			packages[key] = packageInfo{dir: dir, name: pkg, importPath: importPath, functions: functions}
		}
		idx.packageByFile[filepath.Clean(filePath)] = key
	}
	idx.packages = make(map[string]map[string]handlerBlock, len(packages))
	for key, info := range packages {
		idx.packages[key] = info.functions
	}
	type importPackage struct {
		functions map[string]handlerBlock
		ambiguous bool
	}
	byImport := map[string]importPackage{}
	for _, info := range packages {
		if info.importPath == "" {
			continue
		}
		current, exists := byImport[info.importPath]
		if exists {
			current.ambiguous = true
			current.functions = nil
			byImport[info.importPath] = current
			continue
		}
		current.functions = map[string]handlerBlock{}
		for name, helper := range info.functions {
			if strings.HasPrefix(name, "@") {
				separator := strings.LastIndexByte(name, '.')
				if separator < 0 || separator == len(name)-1 {
					continue
				}
				methodName := name[separator+1:]
				first, _ := utf8.DecodeRuneInString(methodName)
				if !unicode.IsUpper(first) {
					continue
				}
				current.functions[name] = helper
				continue
			}
			if name == "" {
				continue
			}
			first, _ := utf8.DecodeRuneInString(name)
			if !unicode.IsUpper(first) {
				continue
			}
			current.functions[name] = helper
		}
		byImport[info.importPath] = current
	}
	for importPath, pkg := range byImport {
		if !pkg.ambiguous && len(pkg.functions) > 0 {
			idx.importedFunctions[importPath] = pkg.functions
		}
	}
	return idx
}

var goModuleDirective = regexp.MustCompile(`(?m)^\s*module\s+([^\s]+)`)

func goNearestModule(dir string) (modulePath, moduleRoot string, ok bool) {
	current := filepath.Clean(dir)
	for depth := 0; depth < maxWalkDepth+4; depth++ {
		modFile := filepath.Join(current, "go.mod")
		info, err := os.Stat(modFile)
		if err == nil && info.Mode().IsRegular() && info.Size() <= 1<<20 {
			data, err := os.ReadFile(modFile)
			if err == nil {
				if match := goModuleDirective.FindSubmatch(data); len(match) == 2 {
					modulePath = strings.TrimSpace(string(match[1]))
					if strings.HasPrefix(modulePath, `"`) {
						if unquoted, err := strconv.Unquote(modulePath); err == nil {
							modulePath = unquoted
						}
					}
					if modulePath != "" {
						return modulePath, current, true
					}
				}
			}
		}
		parent := filepath.Dir(current)
		if parent == current {
			break
		}
		current = parent
	}
	return "", "", false
}

func goImportedPathForAlias(imports map[string][]string, alias string) string {
	if alias == "" {
		return ""
	}
	found := ""
	for importPath, aliases := range imports {
		for _, name := range aliases {
			if name != alias {
				continue
			}
			if found != "" && found != importPath {
				return ""
			}
			found = importPath
		}
	}
	return found
}

func goPackageReturnTypes(path, pkgName string) map[string]string {
	returns := map[string]string{}
	counts := map[string]int{}
	dirEntries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(dirEntries) > 256 {
		return goFunctionReturnTypesFromPath(path)
	}
	var total int64
	for _, entry := range dirEntries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".go") {
			continue
		}
		filePath := filepath.Join(filepath.Dir(path), entry.Name())
		info, err := entry.Info()
		if err != nil || info.Size() > maxSourceFileSize {
			continue
		}
		total += info.Size()
		if total > 16<<20 {
			break
		}
		src, err := os.ReadFile(filePath)
		if err != nil {
			continue
		}
		fset := token.NewFileSet()
		file, _ := parser.ParseFile(fset, filePath, src, parser.AllErrors)
		if file == nil || file.Name == nil || file.Name.Name != pkgName {
			continue
		}
		for key, typ := range goFunctionReturnTypes(file) {
			counts[key]++
			if counts[key] > 1 {
				delete(returns, key)
				continue
			}
			returns[key] = typ
		}
	}
	return returns
}

func goFunctionReturnTypesFromPath(path string) map[string]string {
	_, src := readLines(path)
	fset := token.NewFileSet()
	file, _ := parser.ParseFile(fset, path, src, parser.AllErrors)
	return goFunctionReturnTypes(file)
}

func goFunctionReturnTypes(file *ast.File) map[string]string {
	returns := map[string]string{}
	if file == nil {
		return returns
	}
	counts := map[string]int{}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil {
			continue
		}
		typ := ""
		if fn.Type.Results != nil && len(fn.Type.Results.List) > 0 {
			typ = goTypeName(fn.Type.Results.List[0].Type)
		}
		key := goConstructorTypeKey(fn.Name.Name)
		counts[key]++
		if counts[key] > 1 {
			delete(returns, key)
			continue
		}
		returns[key] = typ
	}
	return returns
}

func goConstructorTypeKey(name string) string {
	return "\x00constructor:" + name
}

// extractGoPackageFunctions indexes same-package free functions, constructor
// return types and methods from sibling files. Methods are keyed by receiver
// type and name so a call only resolves when its selector receiver has a known
// local type. Size and file-count caps keep discovery bounded for hostile trees.
func extractGoPackageFunctions(path string) (string, map[string]handlerBlock) {
	functions := map[string]handlerBlock{}
	counts := map[string]int{}
	methodCounts := map[string]int{}
	pkgName, ok := goPackageName(path)
	if !ok {
		return "", functions
	}
	dirEntries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(dirEntries) > 256 {
		return pkgName, extractGoFunctionsFromPath(path)
	}
	packageReturnTypes := goPackageReturnTypes(path, pkgName)
	var total int64
	for _, entry := range dirEntries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".go") {
			continue
		}
		filePath := filepath.Join(filepath.Dir(path), entry.Name())
		info, err := entry.Info()
		if err != nil || info.Size() > maxSourceFileSize {
			continue
		}
		total += info.Size()
		if total > 16<<20 {
			break
		}
		src, err := os.ReadFile(filePath)
		if err != nil {
			continue
		}
		fset := token.NewFileSet()
		file, _ := parser.ParseFile(fset, filePath, src, parser.ParseComments|parser.AllErrors)
		if file == nil || file.Name == nil || file.Name.Name != pkgName {
			continue
		}
		imports := goImportAliasesFromAST(file)
		fileReceiverTypes := goReceiverTypesFromAST(file, packageReturnTypes)
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Body == nil {
				continue
			}
			block := goFunctionBlock(string(src), fset, fn, filePath, imports)
			block.receiverTypes = fileReceiverTypes
			block.goToolHandler = goMCPToolHandler(fn.Type, file)
			block.goRequestParam = goMCPRequestParam(fn.Type, file)
			if fn.Recv == nil {
				name := fn.Name.Name
				counts[name]++
				if counts[name] > 1 {
					delete(functions, name)
					continue
				}
				block.name = name
				functions[name] = block
				continue
			}
			key := goMethodKey(block.receiverType, fn.Name.Name)
			if key == "" {
				continue
			}
			methodCounts[key]++
			if methodCounts[key] > 1 {
				delete(functions, key)
				continue
			}
			block.name = key
			functions[key] = block
		}
	}
	return pkgName, functions
}

func extractGoFunctionsFromPath(path string) map[string]handlerBlock {
	_, src := readLines(path)
	return extractGoFunctions(src)
}

// ---------- handler extraction ----------

var goCallRe = regexp.MustCompile(`\b([A-Za-z_]\w*)\s*\(`)

// extractGoHandlers finds mcp-go tool registrations (server.AddTool / mcp.AddTool)
// and returns each tool's callback body. It accepts inline function literals
// and directly named handlers with the MCP CallToolRequest signature.
var goAddToolRe = regexp.MustCompile(`\.?AddTool\s*\(`)

func extractGoHandlers(src string) []handlerBlock {
	return extractGoHandlersWithFunctions(src, extractGoFunctions(src), nil)
}

func extractGoHandlersWithFunctions(src string, functions map[string]handlerBlock, index *goHelperIndex) []handlerBlock {
	var out []handlerBlock
	imports := goImportAliasesFromSource(src)
	// Keep inline callback extraction tolerant of incomplete source snippets.
	// AnalyzeFile is also used on fragments that are not valid Go compilation
	// units, where go/parser will not build an AST node for a top-level call.
	for _, match := range goAddToolRe.FindAllStringIndex(src, -1) {
		openParen := match[1] - 1
		closeParen := matchClose(src, openParen, '(', ')')
		if closeParen < 0 {
			continue
		}
		segment := src[openParen:closeParen]
		funcIndex := strings.LastIndex(segment, "func(")
		if funcIndex < 0 {
			continue
		}
		absFunc := openParen + funcIndex
		paramsOpen := indexByteFrom(src, absFunc, '(', closeParen)
		paramsClose := matchClose(src, paramsOpen, '(', ')')
		if paramsClose < 0 {
			continue
		}
		bodyOpen := indexByteFrom(src, paramsClose, '{', closeParen)
		if bodyOpen < 0 {
			continue
		}
		bodyClose := matchClose(src, bodyOpen, '{', '}')
		if bodyClose < 0 {
			continue
		}
		name := firstString(src[openParen+1 : absFunc])
		if name == "" {
			name = "tool"
		}
		out = append(out, handlerBlock{name: name, lines: linesRange(src, bodyOpen, bodyClose), goImports: imports})
	}

	// Named handlers need AST resolution so we can verify their MCP request
	// signature and locate their body, including declarations in sibling files.
	fset := token.NewFileSet()
	file, _ := parser.ParseFile(fset, "", src, parser.AllErrors)
	if file == nil {
		return out
	}
	knownTypes := goFunctionReturnTypes(file)
	if index != nil {
		for importPath, aliases := range imports {
			packageFunctions, found := index.importedFunctions[importPath]
			if !found {
				continue
			}
			for name, helper := range packageFunctions {
				if strings.HasPrefix(name, "@") || helper.goReturnType == "" {
					continue
				}
				for _, alias := range aliases {
					knownTypes[goConstructorTypeKey(alias+"."+name)] = alias + "." + helper.goReturnType
				}
			}
		}
	}
	receiverTypes := goReceiverTypesFromAST(file, knownTypes)
	ast.Inspect(file, func(node ast.Node) bool {
		call, ok := node.(*ast.CallExpr)
		if !ok || len(call.Args) == 0 {
			return true
		}
		selector, ok := call.Fun.(*ast.SelectorExpr)
		if !ok || selector.Sel.Name != "AddTool" {
			return true
		}
		callback := call.Args[len(call.Args)-1]
		bindings := goCallbackBindingsAt(file, call.Pos())
		block, found := resolveGoMCPCallback(callback, bindings, file, fset, src, imports, functions, receiverTypes, index, map[string]bool{})
		if !found {
			return true
		}
		// The registered callback is an entry point, but its context and
		// request parameters are not themselves tainted values. Argument
		// extraction in its body seeds taint as it does for inline handlers.
		block.params = nil
		out = append(out, block)
		return true
	})
	return out
}

type goCallbackBinding struct {
	expr     ast.Expr
	declared bool
}

func goCallbackBindingsAt(file *ast.File, pos token.Pos) map[string]goCallbackBinding {
	bindings := map[string]goCallbackBinding{}
	if file == nil {
		return bindings
	}
	type blockSpan struct {
		block *ast.BlockStmt
		span  int
	}
	var blocks []blockSpan
	var functionScopes []struct {
		node ast.Node
		span int
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.BlockStmt:
			if n.Lbrace <= pos && pos <= n.Rbrace {
				blocks = append(blocks, blockSpan{block: n, span: int(n.End() - n.Pos())})
			}
		case *ast.FuncDecl:
			if n.Body != nil && n.Body.Pos() <= pos && pos <= n.Body.End() {
				functionScopes = append(functionScopes, struct {
					node ast.Node
					span int
				}{node: n, span: int(n.Body.End() - n.Body.Pos())})
			}
		case *ast.FuncLit:
			if n.Body != nil && n.Body.Pos() <= pos && pos <= n.Body.End() {
				functionScopes = append(functionScopes, struct {
					node ast.Node
					span int
				}{node: n, span: int(n.Body.End() - n.Body.Pos())})
			}
		}
		return true
	})
	sort.Slice(blocks, func(i, j int) bool { return blocks[i].span > blocks[j].span })
	sort.Slice(functionScopes, func(i, j int) bool { return functionScopes[i].span > functionScopes[j].span })
	for _, scope := range functionScopes {
		switch fn := scope.node.(type) {
		case *ast.FuncDecl:
			if fn.Recv != nil {
				for _, field := range fn.Recv.List {
					for _, name := range field.Names {
						bindings[name.Name] = goCallbackBinding{declared: true}
					}
				}
			}
			if fn.Type.Params != nil {
				for _, field := range fn.Type.Params.List {
					for _, name := range field.Names {
						bindings[name.Name] = goCallbackBinding{declared: true}
					}
				}
			}
		case *ast.FuncLit:
			if fn.Type.Params != nil {
				for _, field := range fn.Type.Params.List {
					for _, name := range field.Names {
						bindings[name.Name] = goCallbackBinding{declared: true}
					}
				}
			}
		}
	}
	bind := func(lhs ast.Expr, rhs ast.Expr) {
		name, ok := lhs.(*ast.Ident)
		if !ok || name.Name == "_" {
			return
		}
		bindings[name.Name] = goCallbackBinding{expr: rhs, declared: true}
	}
	for _, span := range blocks {
		for _, stmt := range span.block.List {
			if stmt.Pos() >= pos {
				break
			}
			switch n := stmt.(type) {
			case *ast.DeclStmt:
				decl, ok := n.Decl.(*ast.GenDecl)
				if !ok {
					continue
				}
				for _, spec := range decl.Specs {
					values, ok := spec.(*ast.ValueSpec)
					if !ok {
						continue
					}
					for i, name := range values.Names {
						var rhs ast.Expr
						if i < len(values.Values) {
							rhs = values.Values[i]
						}
						bind(name, rhs)
					}
				}
			case *ast.AssignStmt:
				for i, lhs := range n.Lhs {
					var rhs ast.Expr
					if len(n.Lhs) == len(n.Rhs) && i < len(n.Rhs) {
						rhs = n.Rhs[i]
					}
					bind(lhs, rhs)
				}
			}
		}
	}
	return bindings
}

func resolveGoMCPCallback(expr ast.Expr, bindings map[string]goCallbackBinding, file *ast.File, fset *token.FileSet, src string, imports map[string][]string, functions map[string]handlerBlock, receiverTypes map[string]string, index *goHelperIndex, visiting map[string]bool) (handlerBlock, bool) {
	switch handler := expr.(type) {
	case *ast.ParenExpr:
		return resolveGoMCPCallback(handler.X, bindings, file, fset, src, imports, functions, receiverTypes, index, visiting)
	case *ast.Ident:
		if binding, found := bindings[handler.Name]; found {
			if !binding.declared || binding.expr == nil || visiting[handler.Name] {
				return handlerBlock{}, false
			}
			visiting[handler.Name] = true
			block, ok := resolveGoMCPCallback(binding.expr, bindings, file, fset, src, imports, functions, receiverTypes, index, visiting)
			delete(visiting, handler.Name)
			return block, ok
		}
		block, found := functions[handler.Name]
		return block, found && block.goToolHandler
	case *ast.FuncLit:
		if handler.Body == nil || !goMCPToolHandler(handler.Type, file) {
			return handlerBlock{}, false
		}
		var params []string
		if handler.Type.Params != nil {
			for _, field := range handler.Type.Params.List {
				if len(field.Names) == 0 {
					params = append(params, "")
					continue
				}
				for _, param := range field.Names {
					params = append(params, param.Name)
				}
			}
		}
		open := fset.Position(handler.Body.Lbrace).Offset
		close := fset.Position(handler.Body.Rbrace).Offset
		return handlerBlock{
			name: "tool", params: params, goAllParams: append([]string(nil), params...),
			goRequestParam: goMCPRequestParam(handler.Type, file),
			lines:          linesRange(src, open, close), goImports: goImportAliasesFromAST(file),
		}, true
	case *ast.SelectorExpr:
		return resolveGoMCPSelectorHandler(handler, imports, functions, receiverTypes, index)
	default:
		return handlerBlock{}, false
	}
}

func resolveGoMCPSelectorHandler(handler *ast.SelectorExpr, imports map[string][]string, functions map[string]handlerBlock, receiverTypes map[string]string, index *goHelperIndex) (handlerBlock, bool) {
	if receiver, ok := handler.X.(*ast.Ident); ok {
		if importPath := goImportedPathForAlias(imports, receiver.Name); importPath != "" {
			if index == nil {
				return handlerBlock{}, false
			}
			packageFunctions, found := index.importedFunctions[importPath]
			if !found {
				return handlerBlock{}, false
			}
			block, found := packageFunctions[handler.Sel.Name]
			return block, found && block.goToolHandler
		}
	}

	receiverType := goExprType(handler.X, receiverTypes)
	if dot := strings.IndexByte(receiverType, '.'); dot > 0 && index != nil {
		if importPath := goImportedPathForAlias(imports, receiverType[:dot]); importPath != "" {
			if packageFunctions, found := index.importedFunctions[importPath]; found {
				block, found := packageFunctions[goMethodKey(receiverType[dot+1:], handler.Sel.Name)]
				return block, found && block.goToolHandler
			}
			return handlerBlock{}, false
		}
	}
	return resolveGoMCPMethod(functions, receiverType, handler.Sel.Name)
}

func resolveGoMCPMethod(functions map[string]handlerBlock, receiverType, methodName string) (handlerBlock, bool) {
	if receiverType != "" {
		block, ok := functions[goMethodKey(receiverType, methodName)]
		return block, ok && block.goToolHandler
	}
	// If local type inference cannot identify the receiver, accept only one
	// same-named method in the package with the exact MCP handler signature.
	var match handlerBlock
	found := false
	for key, block := range functions {
		if !strings.HasPrefix(key, "@") || !strings.HasSuffix(key, "."+methodName) || !block.goToolHandler {
			continue
		}
		if found {
			return handlerBlock{}, false
		}
		match = block
		found = true
	}
	return match, found
}

func goMCPToolHandler(fn *ast.FuncType, file *ast.File) bool {
	if fn == nil || fn.Params == nil || len(fn.Params.List) != 2 || len(fn.Params.List[0].Names) != 1 || len(fn.Params.List[1].Names) != 1 {
		return false
	}
	imports := goImportAliasesFromAST(file)
	contextAliases, mcpAliases := map[string]bool{}, map[string]bool{}
	for importPath, aliases := range imports {
		for _, alias := range aliases {
			if importPath == "context" {
				contextAliases[alias] = true
			}
			if strings.HasSuffix(importPath, "/mcp") && strings.Contains(importPath, "mcp") {
				mcpAliases[alias] = true
			}
		}
	}
	contextType, ok := fn.Params.List[0].Type.(*ast.SelectorExpr)
	if !ok || contextType.Sel.Name != "Context" {
		return false
	}
	contextPackage, ok := contextType.X.(*ast.Ident)
	if !ok || !contextAliases[contextPackage.Name] {
		return false
	}
	requestType := fn.Params.List[1].Type
	if pointer, ok := requestType.(*ast.StarExpr); ok {
		requestType = pointer.X
	}
	requestSelector, ok := requestType.(*ast.SelectorExpr)
	if !ok || requestSelector.Sel.Name != "CallToolRequest" {
		return false
	}
	requestPackage, ok := requestSelector.X.(*ast.Ident)
	return ok && mcpAliases[requestPackage.Name]
}

func goMCPRequestParam(fn *ast.FuncType, file *ast.File) string {
	if !goMCPToolHandler(fn, file) {
		return ""
	}
	return fn.Params.List[1].Names[0].Name
}

func extractGoFunctions(src string) map[string]handlerBlock {
	functions := map[string]handlerBlock{}
	ambiguous := map[string]bool{}
	methods := map[string]handlerBlock{}
	ambiguousMethods := map[string]bool{}
	fset := token.NewFileSet()
	file, _ := parser.ParseFile(fset, "", src, parser.ParseComments|parser.AllErrors)
	if file == nil {
		return functions
	}
	imports := goImportAliasesFromAST(file)
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Body == nil {
			continue
		}
		block := goFunctionBlock(src, fset, fn, "", imports)
		block.receiverTypes = goReceiverTypesFromAST(file, goFunctionReturnTypes(file))
		block.goToolHandler = goMCPToolHandler(fn.Type, file)
		block.goRequestParam = goMCPRequestParam(fn.Type, file)
		if fn.Recv != nil {
			key := goMethodKey(block.receiverType, fn.Name.Name)
			if key != "" && !ambiguousMethods[key] {
				if _, exists := methods[key]; exists {
					delete(methods, key)
					ambiguousMethods[key] = true
				} else {
					block.name = key
					methods[key] = block
				}
			}
		}
		name := fn.Name.Name
		if ambiguous[name] {
			continue
		}
		if _, exists := functions[name]; exists {
			delete(functions, name)
			ambiguous[name] = true
			continue
		}
		block.name = name
		functions[name] = block
	}
	for key, block := range methods {
		functions[key] = block
	}
	return functions
}

func goFunctionBlock(src string, fset *token.FileSet, fn *ast.FuncDecl, path string, imports map[string][]string) handlerBlock {
	var params []string
	if fn.Type.Params != nil {
		for _, field := range fn.Type.Params.List {
			if len(field.Names) == 0 {
				params = append(params, "")
				continue
			}
			for _, param := range field.Names {
				params = append(params, param.Name)
			}
		}
	}
	block := handlerBlock{
		name: fn.Name.Name, params: params, goAllParams: append([]string(nil), params...),
		lines: linesRange(src, fset.Position(fn.Body.Lbrace).Offset, fset.Position(fn.Body.Rbrace).Offset+1), path: path,
		goImports: imports, goSourceBytes: int64(len(src)),
	}
	if fn.Type.Results != nil && len(fn.Type.Results.List) > 0 {
		block.goReturnType = goTypeName(fn.Type.Results.List[0].Type)
	}
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		field := fn.Recv.List[0]
		block.receiverType = goTypeName(field.Type)
		if len(field.Names) > 0 {
			block.receiverName = field.Names[0].Name
		}
	}
	return block
}

func goTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.StarExpr:
		return goTypeName(t.X)
	case *ast.IndexExpr:
		return goTypeName(t.X)
	case *ast.IndexListExpr:
		return goTypeName(t.X)
	case *ast.SelectorExpr:
		if pkg, ok := t.X.(*ast.Ident); ok {
			return pkg.Name + "." + t.Sel.Name
		}
	}
	return ""
}

func goMethodKey(receiverType, name string) string {
	if receiverType == "" || name == "" {
		return ""
	}
	return "@" + receiverType + "." + name
}

func goLocalReceiverTypes(lines []srcLine, knownTypes map[string]string) map[string]string {
	body := joinLines(lines)
	body = strings.TrimSpace(body)
	if open := strings.IndexByte(body, '{'); open >= 0 && strings.TrimSpace(body[:open]) == "" {
		if close := matchClose(body, open, '{', '}'); close >= 0 {
			body = body[open+1 : close]
		} else {
			body = body[open+1:]
		}
	}
	wrapped := "package mcprismscan\nfunc _() {\n" + body + "\n}"
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", wrapped, 0)
	if err != nil {
		return map[string]string{}
	}
	return goReceiverTypesFromAST(file, knownTypes)
}

func goFileReceiverTypes(src string) map[string]string {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", src, parser.AllErrors)
	if err != nil {
		return map[string]string{}
	}
	return goReceiverTypesFromAST(file, goFunctionReturnTypes(file))
}

func goReceiverTypesFromAST(file *ast.File, knownTypes map[string]string) map[string]string {
	types := make(map[string]string, len(knownTypes))
	for name, typ := range knownTypes {
		types[name] = typ
	}
	ambiguous := map[string]bool{}
	declarations := map[string]int{}
	typeAlias := [][2]string{}
	setType := func(name, typ string) {
		if name == "" || name == "_" || typ == "" || ambiguous[name] {
			return
		}
		if current := types[name]; current != "" && current != typ {
			delete(types, name)
			ambiguous[name] = true
			return
		}
		types[name] = typ
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.ValueSpec:
			typ := goTypeName(n.Type)
			for _, name := range n.Names {
				declarations[name.Name]++
				setType(name.Name, typ)
			}
			for i, value := range n.Values {
				if i < len(n.Names) && n.Type == nil {
					setType(n.Names[i].Name, goExprType(value, types))
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				id, ok := lhs.(*ast.Ident)
				if !ok || i >= len(n.Rhs) {
					continue
				}
				if n.Tok == token.DEFINE {
					declarations[id.Name]++
				}
				if rhs, ok := n.Rhs[i].(*ast.Ident); ok {
					typeAlias = append(typeAlias, [2]string{id.Name, rhs.Name})
					continue
				}
				setType(id.Name, goExprType(n.Rhs[i], types))
			}
		}
		return true
	})
	for changed := true; changed; {
		changed = false
		for _, alias := range typeAlias {
			if typ := types[alias[1]]; typ != "" && types[alias[0]] == "" && !ambiguous[alias[0]] {
				setType(alias[0], typ)
				changed = true
			}
		}
	}
	for name, count := range declarations {
		if count > 1 {
			delete(types, name)
			ambiguous[name] = true
		}
	}
	return types
}

func goExprType(expr ast.Expr, known map[string]string) string {
	switch e := expr.(type) {
	case *ast.CompositeLit:
		return goTypeName(e.Type)
	case *ast.UnaryExpr:
		if e.Op == token.AND {
			return goExprType(e.X, known)
		}
	case *ast.CallExpr:
		if id, ok := e.Fun.(*ast.Ident); ok && id.Name == "new" && len(e.Args) == 1 {
			return goTypeName(e.Args[0])
		}
		if id, ok := e.Fun.(*ast.Ident); ok {
			return known[goConstructorTypeKey(id.Name)]
		}
		if selector, ok := e.Fun.(*ast.SelectorExpr); ok {
			if pkg, ok := selector.X.(*ast.Ident); ok {
				return known[goConstructorTypeKey(pkg.Name+"."+selector.Sel.Name)]
			}
		}
	case *ast.Ident:
		return known[e.Name]
	}
	return ""
}

func goSelectorReceiver(text string, callStart int) string {
	if callStart < 2 || text[callStart-1] != '.' {
		return ""
	}
	end := callStart - 1
	start := end - 1
	for start >= 0 && isIdentByte(text[start]) {
		start--
	}
	name := text[start+1 : end]
	if !isIdent(name) {
		return ""
	}
	return name
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 {
			if r != '_' && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') {
				return false
			}
		} else if r != '_' && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z') && (r < '0' || r > '9') {
			return false
		}
	}
	return true
}

func scanReachableGo(path string, entry handlerBlock, functions map[string]handlerBlock, index *goHelperIndex) []Issue {
	taintedByName := map[string]map[string]bool{}
	processedByName := map[string]map[string]bool{}
	queue := []handlerBlock{entry}
	importedFiles := map[string]bool{}
	entryFile := filepath.Clean(entry.path)
	var importedBytes int64
	var out []Issue
	for head := 0; head < len(queue); head++ {
		block := queue[head]
		blockFunctions := functions
		if index != nil && block.path != "" {
			if packageKey := index.packageByFile[filepath.Clean(block.path)]; packageKey != "" {
				if packageFunctions, ok := index.packages[packageKey]; ok {
					blockFunctions = packageFunctions
				}
			}
		}
		seed := goTaintedNamesWithHelpers(block.lines, block.params, blockFunctions, block.goAllParams)
		if block.goRequestParam != "" {
			seed[block.goRequestParam] = true
		}
		blockKey := block.name
		if block.path != "" {
			blockKey = filepath.Clean(block.path) + "::" + block.name
		}
		known := taintedByName[blockKey]
		if known == nil {
			known = map[string]bool{}
			taintedByName[blockKey] = known
		}
		for name := range seed {
			known[name] = true
		}
		processed := processedByName[blockKey]
		if processed == nil {
			processed = map[string]bool{}
			processedByName[blockKey] = processed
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
		blockPath := issuePath
		out = append(out, scanGoBlockWithTaint(issuePath, block, params, blockFunctions)...)

		text := maskGoComments(joinLines(block.lines))
		ctrl := goTaintedNamesWithHelpers(block.lines, params, blockFunctions, block.goAllParams)
		staticMaps := goStaticMapNames(block.lines, ctrl)
		helperAliases := goLocalFunctionAliases(block.lines, params, blockFunctions, block.goImports, index)
		knownTypes := make(map[string]string, len(block.receiverTypes)+8)
		for name, typ := range block.receiverTypes {
			knownTypes[name] = typ
		}
		if index != nil {
			for importPath, aliases := range block.goImports {
				packageFunctions, found := index.importedFunctions[importPath]
				if !found {
					continue
				}
				for name, helper := range packageFunctions {
					if strings.HasPrefix(name, "@") || helper.goReturnType == "" {
						continue
					}
					for _, alias := range aliases {
						knownTypes[goConstructorTypeKey(alias+"."+name)] = alias + "." + helper.goReturnType
					}
				}
			}
		}
		receiverTypes := goLocalReceiverTypes(block.lines, knownTypes)
		if block.receiverName != "" && block.receiverType != "" {
			receiverTypes[block.receiverName] = block.receiverType
		}
		for _, call := range goCallRe.FindAllStringSubmatchIndex(text, -1) {
			name := text[call[2]:call[3]]
			helper, ok := blockFunctions[name]
			importedCall := false
			if !ok {
				if alias, found := helperAliases[name]; found {
					helper, ok, importedCall = alias.helper, true, alias.imported
				}
			}
			if call[0] > 0 && text[call[0]-1] == '.' {
				receiver := goSelectorReceiver(text, call[0])
				if typ := receiverTypes[receiver]; typ != "" {
					if dot := strings.IndexByte(typ, '.'); dot > 0 && index != nil {
						importPath := goImportedPathForAlias(block.goImports, typ[:dot])
						if packageFunctions, found := index.importedFunctions[importPath]; found {
							helper, ok = packageFunctions[goMethodKey(typ[dot+1:], name)]
							importedCall = ok
						} else {
							ok = false
						}
					} else if method, found := blockFunctions[goMethodKey(typ, name)]; found {
						helper, ok = method, true
					} else {
						ok = false
					}
				} else if importPath := goImportedPathForAlias(block.goImports, receiver); importPath != "" && index != nil {
					if packageFunctions, found := index.importedFunctions[importPath]; found {
						helper, ok = packageFunctions[name]
						importedCall = ok
					} else {
						ok = false
					}
				} else if !ok || helper.path == "" || filepath.Clean(helper.path) != filepath.Clean(blockPath) {
					// The selector's receiver type is unknown. Do not map it to a
					// same-named helper from another file by method name alone.
					ok = false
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
				if i >= len(helper.params) || helper.params[i] == "" || !goExprControllable(arg, ctrl, staticMaps) {
					continue
				}
				child := helper
				if importedCall {
					if block.goImportDepth >= maxGoImportDepth {
						if index != nil {
							index.limitedEntries[entryFile] = true
						}
						continue
					}
					child.goImportDepth = block.goImportDepth + 1
				} else {
					child.goImportDepth = block.goImportDepth
				}
				fileKey := filepath.Clean(child.path)
				if fileKey != entryFile && !importedFiles[fileKey] {
					if len(importedFiles) >= maxGoImportFiles || importedBytes+child.goSourceBytes > maxGoImportBytes {
						if index != nil {
							index.limitedEntries[entryFile] = true
						}
						continue
					}
					importedFiles[fileKey] = true
					importedBytes += child.goSourceBytes
				}
				helperName := helper.name
				if helperName == "" {
					helperName = name
				}
				helperKey := filepath.Clean(helper.path) + "::" + helperName
				if taintedByName[helperKey] == nil {
					taintedByName[helperKey] = map[string]bool{}
				}
				param := helper.params[i]
				if !taintedByName[helperKey][param] {
					taintedByName[helperKey][param] = true
					child.params = []string{param}
					queue = append(queue, child)
				}
			}
		}
	}
	return out
}

// ---------- sink scanning ----------

func scanGoBlock(path string, b handlerBlock) []Issue {
	return scanGoBlockWithTaint(path, b, nil, nil)
}

func scanGoBlockWithTaint(path string, b handlerBlock, seeds []string, functions map[string]handlerBlock) []Issue {
	var out []Issue
	text := maskGoComments(joinLines(b.lines))
	baseLine := b.lines[0].num
	off2line := func(off int) int { return baseLine + strings.Count(text[:off], "\n") }

	ctrl := goTaintedNamesWithHelpers(b.lines, seeds, functions, b.goAllParams)
	staticMaps := goStaticMapNames(b.lines, ctrl)

	// 1. process execution (MCP801)
	var cmdTargets []string
	for _, pkg := range goImportNames(b.goImports, "os/exec", "exec") {
		cmdTargets = append(cmdTargets, pkg+".Command", pkg+".CommandContext")
	}
	for _, pkg := range goImportNames(b.goImports, "os", "os") {
		cmdTargets = append(cmdTargets, pkg+".StartProcess")
	}
	for _, pkg := range goImportNames(b.goImports, "syscall", "syscall") {
		cmdTargets = append(cmdTargets, pkg+".Exec")
	}
	cmdNames := goCallableNames(cmdTargets, goCallableAliases(b.lines, cmdTargets))
	cmdRe := regexp.MustCompile(`\b` + cmdNames + `\s*\(`)
	for _, m := range cmdRe.FindAllStringIndex(text, -1) {
		open := m[1] - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		arg := text[open+1 : close]
		first, rest := splitTopComma(arg)
		line := off2line(open)
		code := lineText(b, line)
		switch {
		case goExprControllable(first, ctrl, staticMaps):
			out = append(out, issue(path, "MCP801", "Tool argument used as the command to run", SeverityCritical, line, code,
				"Don't let agent input choose the command. Use a fixed allow-list and pass arguments without a shell."))
		case goHasShellConst(arg) && goExprControllable(rest, ctrl, staticMaps):
			out = append(out, issue(path, "MCP801", "Tool argument passed to an OS shell", SeverityCritical, line, code,
				"Avoid running a shell over agent input. Call exec.Command with a fixed program and validated arguments, no sh -c."))
		case goExprControllable(rest, ctrl, staticMaps):
			out = append(out, issue(path, "MCP801", "Tool argument passed to a fixed command", SeverityMedium, line, code,
				"Validate arguments against an allow-list. A fixed command with unvalidated args can still allow argument injection."))
		}
	}

	// 2. outbound network (MCP802 / SSRF)
	httpPkg := goImportNamePattern(b.goImports, "net/http", "http")
	simpleURL := regexp.MustCompile(`\b` + httpPkg + `\.(Get|Post|Head|PostForm)\s*\(`)
	for _, m := range simpleURL.FindAllStringIndex(text, -1) {
		open := m[1] - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		first, _ := splitTopComma(text[open+1 : close])
		line := off2line(open)
		code := lineText(b, line)
		if goExprControllable(first, ctrl, staticMaps) && !isConstURLArg(first) {
			out = append(out, issue(path, "MCP802", "Tool argument controls a request URL (SSRF)", SeverityHigh, line, code,
				"Do not let agent input choose the host. Pin a constant base URL or allow-list hosts, and block metadata and private ranges."))
		}
	}
	newReq := regexp.MustCompile(`\b` + httpPkg + `\.NewRequest(?:WithContext)?\s*\(`)
	for _, m := range newReq.FindAllStringIndex(text, -1) {
		open := m[1] - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		arg := text[open+1 : close]
		_, afterMethod := splitTopComma(arg)
		urlArg, _ := splitTopComma(afterMethod)
		line := off2line(open)
		code := lineText(b, line)
		if goExprControllable(urlArg, ctrl, staticMaps) && !isConstURLArg(urlArg) {
			out = append(out, issue(path, "MCP802", "Tool argument controls a request URL (SSRF)", SeverityHigh, line, code,
				"NewRequest takes the URL as its second argument. Pin a constant base URL or allow-list hosts, and block metadata and private ranges."))
		}
	}

	// net.Dial accepts a network address rather than a URL, but untrusted
	// addresses can still reach internal services and metadata endpoints.
	netPkg := goImportNamePattern(b.goImports, "net", "net")
	dialCalls := regexp.MustCompile(`\b` + netPkg + `\.(Dial|DialTimeout)\s*\(`)
	for _, m := range dialCalls.FindAllStringIndex(text, -1) {
		open := m[1] - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		args := splitCallArgs(text[open+1 : close])
		if len(args) < 2 || !goExprControllable(args[1], ctrl, staticMaps) {
			continue
		}
		line := off2line(open)
		out = append(out, issue(path, "MCP802", "Tool argument controls an outbound network target (SSRF)", SeverityHigh, line, lineText(b, line),
			"Use a fixed destination or allow-list approved hosts, and reject private, loopback and link-local addresses after resolving the target."))
	}
	var dialerNames []string
	for name, typ := range goLocalReceiverTypes(b.lines, b.receiverTypes) {
		for _, alias := range goImportNames(b.goImports, "net", "net") {
			if typ == alias+".Dialer" {
				dialerNames = append(dialerNames, name)
				break
			}
		}
	}
	if len(dialerNames) > 0 {
		quoted := make([]string, 0, len(dialerNames))
		for _, name := range dialerNames {
			quoted = append(quoted, regexp.QuoteMeta(name))
		}
		dialContext := regexp.MustCompile(`\b(?:` + strings.Join(quoted, "|") + `)\s*\.\s*DialContext\s*\(`)
		for _, m := range dialContext.FindAllStringIndex(text, -1) {
			open := m[1] - 1
			close := matchClose(text, open, '(', ')')
			if close < 0 {
				continue
			}
			args := splitCallArgs(text[open+1 : close])
			if len(args) < 3 || !goExprControllable(args[2], ctrl, staticMaps) {
				continue
			}
			line := off2line(open)
			out = append(out, issue(path, "MCP802", "Tool argument controls an outbound network target (SSRF)", SeverityHigh, line, lineText(b, line),
				"Use a fixed destination or allow-list approved hosts, and reject private, loopback and link-local addresses after resolving the target."))
		}
	}

	// 3. filesystem paths (MCP803)
	// A path is confined only when the exact variable that reaches a file sink
	// is guarded by HasPrefix. A bare filepath.Clean is not a boundary check: it
	// normalizes the path but does not stop ../ traversal, so it must not silence
	// the finding. The guard is bound to the sink argument, not to the handler.
	guarded := goGuardedVars(maskedGoLines(b.lines), b.goImports)
	filePkg := `(?:` + goImportNamePattern(b.goImports, "os", "os") + `|` + goImportNamePattern(b.goImports, "io/ioutil", "ioutil") + `)`
	fileRe := regexp.MustCompile(`\b` + filePkg + `\.(Open|OpenFile|ReadFile|Create|WriteFile)\s*\(`)
	filepathPkg := goImportNamePattern(b.goImports, "path/filepath", "filepath")
	filepathJoinRe := regexp.MustCompile(`\b` + filepathPkg + `\.Join\s*\(`)
	for _, m := range fileRe.FindAllStringIndex(text, -1) {
		open := m[1] - 1
		close := matchClose(text, open, '(', ')')
		if close < 0 {
			continue
		}
		first, _ := splitTopComma(text[open+1 : close])
		line := off2line(open)
		code := lineText(b, line)
		pathJoined := filepathJoinRe.MatchString(first)
		switch {
		case isGoPathConfined(first, guarded):
			continue
		case goExprControllable(first, ctrl, staticMaps) && !pathJoined:
			out = append(out, issue(path, "MCP803", "Tool argument used as a file path", SeverityHigh, line, code,
				"Resolve the path and confirm it starts with the base plus filepath.Separator; a bare HasPrefix(base) accepts sibling paths. filepath.Clean alone is not a boundary check."))
		case goExprControllable(first, ctrl, staticMaps):
			out = append(out, issue(path, "MCP803", "Joined path without a base-directory check", SeverityMedium, line, code,
				"filepath.Join does not stop ../ traversal. Compare against the resolved base plus filepath.Separator, and account for symlinks."))
		}
	}

	return out
}

// goControllableVars collects local variables assigned from tool arguments:
// req.RequireString, req.GetString or req.Params.Arguments[...].
func goControllableVars(ls []srcLine) map[string]bool {
	set := map[string]bool{}
	for _, l := range maskedGoLines(ls) {
		t := l.text
		if !strings.Contains(t, "RequireString(") && !strings.Contains(t, ".GetString(") &&
			!strings.Contains(t, "Arguments[") && !strings.Contains(t, "GetArguments(") {
			continue
		}
		i := strings.Index(t, ":=")
		if i < 0 {
			continue
		}
		lhs := strings.TrimSpace(t[:i])
		first := strings.TrimSpace(strings.Split(lhs, ",")[0])
		if isGoIdent(first) {
			set[first] = true
		}
	}
	return set
}

// goTaintedNames extends direct MCP argument extraction to simple local aliases.
func goTaintedNames(ls []srcLine, seeds []string) map[string]bool {
	return goTaintedNamesWithHelpers(ls, seeds, nil)
}

func goTaintedNamesWithHelpers(ls []srcLine, seeds []string, functions map[string]handlerBlock, functionParams ...[]string) map[string]bool {
	set := goControllableVars(ls)
	mapText := maskGoComments(joinLines(ls))
	fieldAssign := regexp.MustCompile(`^\s*([A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*|\s*\[[^\n]+\]))\s*(\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=|=)\s*([^=].*)$`)
	for _, name := range seeds {
		if isGoIdent(name) {
			set[name] = true
		}
	}
	for changed := true; changed; {
		changed = false
		staticMaps := goStaticMapNames(ls, set)
		for _, line := range maskedGoLines(ls) {
			t := strings.TrimSpace(line.text)
			i := strings.Index(t, ":=")
			width := 2
			if i < 0 {
				i = strings.Index(t, "=")
				width = 1
				if i < 0 || i+1 < len(t) && t[i+1] == '=' || i > 0 && t[i-1] == '=' {
					continue
				}
			}
			lhs := strings.TrimSpace(t[:i])
			rhs := strings.TrimSpace(t[i+width:])
			targets := goAssignmentTargets(lhs)
			rhsValues := splitCallArgs(rhs)
			if len(targets) > 1 && len(rhsValues) == len(targets) {
				for i, target := range targets {
					if goExprControllable(rhsValues[i], set, staticMaps) && !set[target] {
						set[target] = true
						changed = true
					}
				}
			} else if goExprControllable(rhs, set, staticMaps) {
				if understood, results := goHelperCallReturnTaint(rhs, set, staticMaps, functions, ls, functionParams); understood {
					if len(targets) == len(results) {
						for i, target := range targets {
							if target != "_" && results[i] && !set[target] {
								set[target] = true
								changed = true
							}
						}
						continue
					}
				}
				if goDirectInputSource(rhs) && len(targets) > 1 {
					targets = targets[:1]
				}
				for _, target := range targets {
					if !set[target] {
						set[target] = true
						changed = true
					}
				}
			}
			if m := fieldAssign.FindStringSubmatch(t); m != nil {
				target := normalizeTaintTarget(m[1])
				if !strings.HasPrefix(strings.TrimSpace(m[3]), "=") && goExprControllable(m[3], set, staticMaps) {
					if !set[target] {
						set[target] = true
						changed = true
					}
					if base := goDynamicMapBase(target); base != "" {
						if !set[base] {
							set[base] = true
							changed = true
						}
						for alias := range goMapAliasNames(mapText, base) {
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
	return set
}

// goSimpleReturnedParams summarizes straight-line helpers that end in one
// top-level return. Local declarations and assignments to simple identifiers
// are tracked in order, so overwritten values do not keep tainting the result.
// Control flow and other statement shapes deliberately fall back to the
// conservative expression-level analysis.
func goSimpleReturnedParams(helper handlerBlock) ([]map[int]bool, bool) {
	body := joinLines(helper.lines)
	if goDirectInputSource(maskGoComments(body)) {
		return nil, false
	}
	wrapped := "package mcprismscan\nfunc _() " + body
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "", wrapped, parser.AllErrors)
	if err != nil || len(file.Decls) != 1 {
		return nil, false
	}
	decl, ok := file.Decls[0].(*ast.FuncDecl)
	if !ok || decl.Body == nil || len(decl.Body.List) == 0 {
		return nil, false
	}
	returned, ok := decl.Body.List[len(decl.Body.List)-1].(*ast.ReturnStmt)
	if !ok || len(returned.Results) == 0 {
		return nil, false
	}
	helperTaint := goControllableVars(helper.lines)
	for _, param := range helper.params {
		for name := range goTaintedNames(helper.lines, []string{param}) {
			helperTaint[name] = true
		}
	}
	staticMaps := goStaticMapNames(helper.lines, helperTaint)
	expressionText := func(expr ast.Expr) (string, bool) {
		start, end := fset.Position(expr.Pos()).Offset, fset.Position(expr.End()).Offset
		if start < 0 || end > len(wrapped) || start >= end {
			return "", false
		}
		return strings.TrimSpace(wrapped[start:end]), true
	}
	results := make([]map[int]bool, len(returned.Results))
	for resultIndex, returnedExpr := range returned.Results {
		if _, ok := expressionText(returnedExpr); !ok {
			return nil, false
		}
		dependencies := map[int]bool{}
		for i, param := range helper.params {
			if !isGoIdent(param) {
				continue
			}
			tainted := map[string]bool{param: true}
			for _, stmt := range decl.Body.List[:len(decl.Body.List)-1] {
				switch stmt := stmt.(type) {
				case *ast.AssignStmt:
					if (stmt.Tok != token.DEFINE && stmt.Tok != token.ASSIGN) || len(stmt.Lhs) != len(stmt.Rhs) {
						return nil, false
					}
					rhsTainted := make([]bool, len(stmt.Rhs))
					for i, rhs := range stmt.Rhs {
						expr, ok := expressionText(rhs)
						if !ok {
							return nil, false
						}
						rhsTainted[i] = goExprControllable(expr, tainted, staticMaps)
					}
					for i, lhs := range stmt.Lhs {
						target, ok := lhs.(*ast.Ident)
						if !ok {
							return nil, false
						}
						if target.Name == "_" {
							continue
						}
						if rhsTainted[i] {
							tainted[target.Name] = true
						} else {
							delete(tainted, target.Name)
						}
					}
				case *ast.DeclStmt:
					gen, ok := stmt.Decl.(*ast.GenDecl)
					if !ok || (gen.Tok != token.VAR && gen.Tok != token.CONST) {
						return nil, false
					}
					for _, spec := range gen.Specs {
						valueSpec, ok := spec.(*ast.ValueSpec)
						if !ok || len(valueSpec.Values) != 0 && len(valueSpec.Names) != len(valueSpec.Values) {
							return nil, false
						}
						valueTainted := make([]bool, len(valueSpec.Values))
						for i, value := range valueSpec.Values {
							rhs, ok := expressionText(value)
							if !ok {
								return nil, false
							}
							valueTainted[i] = goExprControllable(rhs, tainted, staticMaps)
						}
						for i, target := range valueSpec.Names {
							if target.Name == "_" {
								continue
							}
							if len(valueSpec.Values) == 0 {
								delete(tainted, target.Name)
								continue
							}
							if valueTainted[i] {
								tainted[target.Name] = true
							} else {
								delete(tainted, target.Name)
							}
						}
					}
				default:
					return nil, false
				}
			}
			expr, _ := expressionText(returnedExpr)
			if goExprControllable(expr, tainted, staticMaps) {
				dependencies[i] = true
			}
		}
		results[resultIndex] = dependencies
	}
	return results, true
}

// goHelperCallReturnTaint prevents unrelated call arguments from tainting
// directly assigned helper results. Unknown helpers and complex return shapes
// remain conservative.
func goHelperCallReturnTaint(expr string, tainted, staticMaps map[string]bool, functions map[string]handlerBlock, lines []srcLine, functionParams [][]string) (bool, []bool) {
	trimmed := strings.TrimSpace(expr)
	call := regexp.MustCompile(`^([A-Za-z_]\w*)\s*\(`).FindStringSubmatchIndex(trimmed)
	if call == nil {
		return false, nil
	}
	name := trimmed[call[2]:call[3]]
	for _, params := range functionParams {
		for _, param := range params {
			if param == name {
				return false, nil
			}
		}
	}
	for _, line := range maskedGoLines(lines) {
		t := strings.TrimSpace(line.text)
		i := strings.Index(t, ":=")
		if i < 0 {
			i = strings.Index(t, "=")
			if i < 0 || i+1 < len(t) && t[i+1] == '=' || i > 0 && t[i-1] == '=' {
				continue
			}
		}
		for _, target := range goAssignmentTargets(t[:i]) {
			if target == name {
				return false, nil
			}
		}
	}
	helper, ok := functions[name]
	if !ok {
		return false, nil
	}
	open := call[1] - 1
	close := matchClose(trimmed, open, '(', ')')
	if close < 0 || strings.TrimSpace(trimmed[close+1:]) != "" {
		return false, nil
	}
	returned, complete := goSimpleReturnedParams(helper)
	if !complete {
		return false, nil
	}
	args := splitCallArgs(trimmed[open+1 : close])
	if len(args) != len(helper.params) {
		return false, nil
	}
	results := make([]bool, len(returned))
	for resultIndex, dependencies := range returned {
		for i, arg := range args {
			if dependencies[i] && goExprControllable(arg, tainted, staticMaps) {
				results[resultIndex] = true
				break
			}
		}
	}
	return true, results
}

var goVarDeclTargetsRe = regexp.MustCompile(`^([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)(?:\s+.*)?$`)

func goAssignmentTargets(lhs string) []string {
	lhs = strings.TrimSpace(lhs)
	lhs = strings.TrimPrefix(lhs, "(")
	lhs = strings.TrimSuffix(lhs, ")")
	if strings.HasPrefix(lhs, "var ") {
		decl := strings.TrimSpace(strings.TrimPrefix(lhs, "var "))
		if m := goVarDeclTargetsRe.FindStringSubmatch(decl); m != nil {
			lhs = m[1]
		}
	}
	var targets []string
	for _, target := range splitCallArgs(lhs) {
		target = strings.TrimSpace(target)
		if isGoIdent(target) {
			targets = append(targets, target)
		}
	}
	return targets
}

var goMapLiteralStartRe = regexp.MustCompile(`(?m)^\s*(?:var\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*map\s*\[[^\]]+\]\s*[^\n{}]*\{`)
var goMapLookupRe = regexp.MustCompile(`^\s*([A-Za-z_]\w*)\s*\[[^\]]+\]\s*$`)

// goStaticMapNames recognizes local map literals whose values do not depend on
// tool input. Selecting one of these fixed values by a tool argument is an
// allow-list choice, not taint flowing into the selected string. Maps that are
// reassigned, edited by key, deleted from, or themselves tainted are excluded.
func goStaticMapNames(ls []srcLine, tainted map[string]bool) map[string]bool {
	text := maskGoComments(joinLines(ls))
	static := map[string]bool{}
	for _, match := range goMapLiteralStartRe.FindAllStringSubmatchIndex(text, -1) {
		name := text[match[2]:match[3]]
		if tainted[name] {
			continue
		}
		open := match[1] - 1
		close := matchClose(text, open, '{', '}')
		if close < 0 {
			continue
		}
		body := text[open+1 : close]
		dependsOnInput := false
		for input := range tainted {
			if containsWord(body, input) {
				dependsOnInput = true
				break
			}
		}
		if dependsOnInput {
			continue
		}
		declarationStart := match[0]
		mutated := goMapMutation(text, name)
		mapReassign := regexp.MustCompile(`\b` + regexp.QuoteMeta(name) + `\s*=`)
		for _, assignment := range mapReassign.FindAllStringIndex(text, -1) {
			if assignment[1] < len(text) && text[assignment[1]] == '=' {
				continue
			}
			if assignment[0] > declarationStart && assignment[0] >= close {
				mutated = true
				break
			}
		}
		aliases := goMapAliasNames(text, name)
		for alias := range aliases {
			if alias != name && goMapMutation(text, alias) {
				mutated = true
				break
			}
		}
		if !mutated {
			static[name] = true
		}
	}
	return static
}

func goMapAliasNames(text, name string) map[string]bool {
	aliases := map[string]bool{name: true}
	aliasAssignment := regexp.MustCompile(`(?m)^\s*(?:var\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*([A-Za-z_]\w*)\s*$`)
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

func goMapMutation(text, name string) bool {
	quoted := regexp.QuoteMeta(name)
	mapWrite := regexp.MustCompile(`\b` + quoted + `\s*\[[^\]]+\]\s*(\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=|=)`)
	mapDelete := regexp.MustCompile(`\bdelete\s*\(\s*` + quoted + `\s*,`)
	clearMap := regexp.MustCompile(`\bclear\s*\(\s*` + quoted + `\s*\)`)
	return hasNonEqualityAssignment(text, mapWrite) || mapDelete.MatchString(text) || clearMap.MatchString(text)
}

// hasNonEqualityAssignment reports whether re matches an assignment operator
// rather than the first '=' in a == comparison. Go's regexp engine does not
// support the negative lookahead previously used here.
func hasNonEqualityAssignment(text string, re *regexp.Regexp) bool {
	for _, match := range re.FindAllStringIndex(text, -1) {
		if match[1] == len(text) || text[match[1]] != '=' {
			return true
		}
	}
	return false
}

func goStaticMapLookup(expr string, staticMaps map[string]bool) bool {
	match := goMapLookupRe.FindStringSubmatch(expr)
	return match != nil && staticMaps[match[1]]
}

func goDynamicMapBase(target string) string {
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

func goExprControllable(expr string, ctrl map[string]bool, staticMapSets ...map[string]bool) bool {
	if len(staticMapSets) > 0 && goStaticMapLookup(expr, staticMapSets[0]) {
		return false
	}
	if goDirectInputSource(expr) {
		return true
	}
	expr = normalizeTaintTarget(expr)
	for v := range ctrl {
		if containsWord(expr, normalizeTaintTarget(v)) {
			return true
		}
	}
	return false
}

func goDirectInputSource(expr string) bool {
	return strings.Contains(expr, "RequireString(") || strings.Contains(expr, ".GetString(") ||
		strings.Contains(expr, "Arguments[") || strings.Contains(expr, "GetArguments(")
}

func goHasShellConst(arg string) bool {
	for _, s := range []string{`"sh"`, `"bash"`, `"/bin/sh"`, `"/bin/bash"`, `"-c"`, `"sh",`, `"bash",`} {
		if strings.Contains(arg, s) {
			return true
		}
	}
	return false
}

func isGoIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		ok := r == '_' || unicode.IsLetter(r)
		if i > 0 {
			ok = ok || unicode.IsDigit(r)
		}
		if !ok {
			return false
		}
	}
	return true
}

// goGuardedVars recognizes a filepath.Join result rejected unless it begins
// with the base plus a path separator. HasPrefix(path, base) alone accepts
// sibling paths such as /safe-evil.
func goGuardedVars(ls []srcLine, imports map[string][]string) map[string]bool {
	set := map[string]bool{}
	stringsPkg := goImportNamePattern(imports, "strings", "strings")
	filepathPkg := goImportNamePattern(imports, "path/filepath", "filepath")
	text := joinLines(ls)
	prefixRe := regexp.MustCompile(`\bif\s*!\s*` + stringsPkg + `\.HasPrefix\s*\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*\+\s*string\s*\(\s*` + filepathPkg + `\.Separator\s*\)\s*\)\s*\{\s*(?:return|panic)\b`)
	for _, match := range prefixRe.FindAllStringSubmatchIndex(text, -1) {
		pathName := text[match[2]:match[3]]
		base := text[match[4]:match[5]]
		joined := regexp.MustCompile(`(?m)^\s*(?:var\s+)?` + regexp.QuoteMeta(pathName) + `\s*(?::=|=)\s*` + filepathPkg + `\.Join\s*\(\s*` + regexp.QuoteMeta(base) + `\s*,`).MatchString(text)
		if !joined || !goStaticStringBase(text, base) {
			continue
		}
		set[pathName] = true
	}
	return set
}

func goStaticStringBase(text, base string) bool {
	re := regexp.MustCompile(`(?m)^\s*(?:var\s+)?` + regexp.QuoteMeta(base) + `\s*(?::=|=)\s*(?:"(?:\\.|[^"\\])*"|\x60[^\x60]*\x60)\s*(?://.*)?$`)
	return re.MatchString(text)
}

// isGoPathConfined reports whether the sink argument is the exact variable that
// a HasPrefix guard protects. An unrelated guard on another variable does not
// silence the finding.
func isGoPathConfined(first string, guarded map[string]bool) bool {
	first = strings.TrimSpace(first)
	return isGoIdent(first) && guarded[first]
}

// ---------- hardcoded secrets (MCP806) ----------

var goSecretRe = regexp.MustCompile(
	`(?:const\s+)?([A-Za-z_]\w*)\s*(?::=|=)\s*(?:"([^"]{8,})"|` + "`" + `([^` + "`" + `]{8,})` + "`" + `)`)

func goLineSecretIssues(path string, l srcLine) []Issue {
	t := l.text
	if isSecretAllowlisted(l) {
		return nil
	}
	if strings.Contains(t, "Getenv(") || strings.Contains(t, "LookupEnv(") {
		return nil
	}
	m := goSecretRe.FindStringSubmatch(t)
	if m == nil {
		return nil
	}
	name := m[1]
	val := m[2]
	if val == "" {
		val = m[3]
	}
	if isPlaceholderVal(val) {
		return nil
	}
	known := isKnownSecretValue(val)
	switch {
	case known:
		return []Issue{{
			RuleID: "MCP806", Title: "Hardcoded secret in server source",
			Severity: SeverityHigh, File: path, Line: l.num, Code: trimCode(redactSecretValue(t, val)),
			Advice: "Load the secret from an environment variable or secret store and rotate the exposed value.",
		}}
	case secretNameRe.MatchString(name) && isOpaqueSecretCandidate(val) && len(val) >= 14 && shannon(val) >= 3.8:
		return []Issue{{
			RuleID: "MCP806", Title: "Possible hardcoded secret in server source",
			Severity: SeverityMedium, File: path, Line: l.num, Code: trimCode(redactSecretValue(t, val)),
			Advice: "Confirm whether this is a credential; if it is, move it to a secret store and rotate it.",
		}}
	}
	return nil
}
