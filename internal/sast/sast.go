package sast

import (
	"fmt"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Limits keep a hostile or huge source tree (a single giant bundle, a deeply
// nested checkout, node_modules that escaped filtering) from exhausting
// memory during a scan.
const (
	maxSourceFileSize   = 2 << 20  // skip a source file larger than 2 MiB
	maxTotalSourceBytes = 64 << 20 // stop after 64 MiB of source read
	maxWalkDepth        = 12       // do not descend more than 12 directories deep
)

// Analysis contains source findings and coverage warnings. A warning means
// that one or more supported source files or directories were not analyzed.
type Analysis struct {
	Issues   []Issue
	Warnings []string
}

// Analyze walks a source tree and returns issues found in supported files.
// Dependency and build directories are skipped, and oversized files / trees
// are bounded to avoid denial-of-service via disk or memory.
func Analyze(root string) ([]Issue, error) {
	analysis, err := AnalyzeDetailed(root)
	return analysis.Issues, err
}

// AnalyzeDetailed reports when safety limits or filesystem errors leave part
// of a source tree outside the analysis scope.
func AnalyzeDetailed(root string) (Analysis, error) {
	var analysis Analysis
	var sourcePaths []string
	var oversizedFiles, inaccessibleEntries, deepDirectories []string
	var totalBytes int64
	byteLimitReached := false
	byteLimitPath := ""
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			inaccessibleEntries = append(inaccessibleEntries, p)
			return nil
		}
		if d.IsDir() {
			if p != root {
				if IsSkippedDir(d.Name()) {
					return filepath.SkipDir
				}
				if rel, e := filepath.Rel(root, p); e == nil && depthOf(rel) > maxWalkDepth {
					deepDirectories = append(deepDirectories, rel)
					return filepath.SkipDir
				}
			}
			return nil
		}
		if !sourceExtSupported(d.Name()) {
			return nil
		}
		if info, e := d.Info(); e == nil {
			if info.Size() > maxSourceFileSize {
				oversizedFiles = append(oversizedFiles, p)
				return nil
			}
			if totalBytes+info.Size() > maxTotalSourceBytes {
				byteLimitReached = true
				byteLimitPath = p
				return filepath.SkipAll
			}
			totalBytes += info.Size()
		} else {
			inaccessibleEntries = append(inaccessibleEntries, p)
			return nil
		}
		sourcePaths = append(sourcePaths, p)
		return nil
	})
	if err != nil {
		return analysis, err
	}
	goIndex := buildGoHelperIndex(sourcePaths)
	rustIndex := buildRustHelperIndex(sourcePaths, root)
	javaIndex := buildJavaProjectIndex(sourcePaths)
	csharpIndex := buildCSharpProjectIndex(sourcePaths)
	kotlinIndex := buildKotlinProjectIndex(sourcePaths)
	swiftIndex := buildSwiftProjectIndex(sourcePaths, root)
	jsPathAliases := loadJSPathAliases(root)
	var issues []Issue
	var pythonHelperLimited, jsHelperLimited, phpHelperLimited, rubyHelperLimited []string
	pythonRoot := root
	if info, statErr := os.Stat(root); statErr == nil && !info.IsDir() {
		pythonRoot = filepath.Dir(root)
	}
	for _, p := range sourcePaths {
		file, openErr := os.Open(p)
		if openErr != nil {
			inaccessibleEntries = append(inaccessibleEntries, p)
			continue
		}
		_ = file.Close()
		if strings.EqualFold(filepath.Ext(p), ".go") {
			pkg, ok := goPackageName(p)
			if ok {
				functions := goIndex.packages[goPackageKey(filepath.Dir(p), pkg)]
				issues = append(issues, analyzeGoWithFunctions(p, functions, goIndex)...)
				continue
			}
		}
		if strings.EqualFold(filepath.Ext(p), ".rs") {
			issues = append(issues, analyzeRustWithIndex(p, rustIndex)...)
			continue
		}
		if strings.EqualFold(filepath.Ext(p), ".java") {
			issues = append(issues, analyzeJavaWithIndex(p, javaIndex)...)
			continue
		}
		if strings.EqualFold(filepath.Ext(p), ".cs") {
			issues = append(issues, analyzeCSharpWithIndex(p, csharpIndex)...)
			continue
		}
		if strings.EqualFold(filepath.Ext(p), ".kt") || strings.EqualFold(filepath.Ext(p), ".kts") {
			issues = append(issues, analyzeKotlinWithIndex(p, kotlinIndex)...)
			continue
		}
		if strings.EqualFold(filepath.Ext(p), ".swift") {
			issues = append(issues, analyzeSwiftWithIndex(p, swiftIndex)...)
			continue
		}
		if strings.EqualFold(filepath.Ext(p), ".rb") {
			rubyIssues, limited := analyzeRubyDetailed(p)
			issues = append(issues, rubyIssues...)
			if limited {
				rubyHelperLimited = append(rubyHelperLimited, p)
			}
			continue
		}
		if strings.EqualFold(filepath.Ext(p), ".php") {
			phpIssues, limited := analyzePHPDetailed(p)
			issues = append(issues, phpIssues...)
			if limited {
				phpHelperLimited = append(phpHelperLimited, p)
			}
			continue
		}
		if isDockerfileName(p) {
			issues = append(issues, analyzeDockerfile(p)...)
			continue
		}
		if isJSSourceExt(filepath.Ext(p)) {
			jsIssues, limited := analyzeJSWithPathAliasesDetailed(p, root, jsPathAliases)
			issues = append(issues, jsIssues...)
			if limited {
				jsHelperLimited = append(jsHelperLimited, p)
			}
			continue
		}
		if strings.EqualFold(filepath.Ext(p), ".py") {
			pythonIssues, limited := analyzePythonDetailed(p, pythonRoot)
			issues = append(issues, pythonIssues...)
			if limited {
				pythonHelperLimited = append(pythonHelperLimited, p)
			}
			continue
		}
		issues = append(issues, AnalyzeFile(p)...)
	}
	if len(pythonHelperLimited) > 0 {
		analysis.Warnings = append(analysis.Warnings, crossFileLimitWarning("Python", len(pythonHelperLimited), coverageSamples(root, pythonHelperLimited)))
	}
	if len(jsHelperLimited) > 0 {
		analysis.Warnings = append(analysis.Warnings, crossFileLimitWarning("JavaScript/TypeScript", len(jsHelperLimited), coverageSamples(root, jsHelperLimited)))
	}
	if len(phpHelperLimited) > 0 {
		analysis.Warnings = append(analysis.Warnings, phpHelperLimitWarning(len(phpHelperLimited), coverageSamples(root, phpHelperLimited)))
	}
	if len(rubyHelperLimited) > 0 {
		analysis.Warnings = append(analysis.Warnings, rubyHelperLimitWarning(len(rubyHelperLimited), coverageSamples(root, rubyHelperLimited)))
	}
	for _, limited := range []struct {
		language string
		entries  map[string]bool
	}{
		{"Go", goIndex.limitedEntries},
		{"Rust", rustIndex.limitedEntries},
	} {
		paths := limitedEntryPaths(limited.entries)
		if len(paths) > 0 {
			analysis.Warnings = append(analysis.Warnings, crossFileLimitWarning(limited.language, len(paths), coverageSamples(root, paths)))
		}
	}
	for _, limited := range []struct {
		language string
		paths    []string
	}{
		{"Java", javaIndex.limited},
		{"Rust", rustIndex.limited},
		{"C#", csharpIndex.limited},
		{"Kotlin", kotlinIndex.limited},
		{"Swift", swiftIndex.limited},
	} {
		if len(limited.paths) > 0 {
			analysis.Warnings = append(analysis.Warnings, projectIndexLimitWarning(limited.language, len(limited.paths), coverageSamples(root, limited.paths)))
		}
	}
	if len(oversizedFiles) > 0 {
		analysis.Warnings = append(analysis.Warnings, fmt.Sprintf("SAST skipped %d supported source file(s) above the 2 MiB per-file limit (not analyzed): %s.", len(oversizedFiles), coverageSamples(root, oversizedFiles)))
	}
	if byteLimitReached {
		analysis.Warnings = append(analysis.Warnings, fmt.Sprintf("SAST reached the 64 MiB source-tree limit; remaining supported files were not analyzed. First skipped path: %s.", coveragePath(root, byteLimitPath)))
	}
	if len(deepDirectories) > 0 {
		analysis.Warnings = append(analysis.Warnings, fmt.Sprintf("SAST skipped %d source-tree directory branch(es) deeper than 12 levels; their contents were not analyzed: %s.", len(deepDirectories), coverageSamples(root, deepDirectories)))
	}
	if len(inaccessibleEntries) > 0 {
		analysis.Warnings = append(analysis.Warnings, fmt.Sprintf("SAST could not inspect %d filesystem entry/entries; analysis may be incomplete: %s.", len(inaccessibleEntries), coverageSamples(root, inaccessibleEntries)))
	}
	analysis.Issues = issues
	if len(sourcePaths) == 0 {
		analysis.Warnings = append(analysis.Warnings, "SAST found no supported source files; no source handlers were analyzed.")
	}
	return analysis, nil
}

func coveragePath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err == nil {
		if rel == "." {
			path = filepath.Base(path)
		} else {
			path = rel
		}
	}
	path = filepath.ToSlash(path)
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, path)
}

func crossFileLimitWarning(language string, count int, samples string) string {
	return fmt.Sprintf("SAST stopped following %s cross-file helpers at an analysis limit for %d entry file(s) (8 imports deep, 64 files, 16 MiB per entry file, or 2 MiB per imported file); some helper flows may be untracked. Entry files: %s.", language, count, samples)
}

func phpHelperLimitWarning(count int, samples string) string {
	return fmt.Sprintf("SAST stopped following PHP helper calls at an analysis limit for %d entry file(s) (8 calls deep, 64 taint states, 256 functions or 64 class scopes indexed); some helper flows may be untracked. Entry files: %s.", count, samples)
}

func rubyHelperLimitWarning(count int, samples string) string {
	return fmt.Sprintf("Ruby same-file MCP tool helper tracing reached its limit in %d file(s). Some helper paths may be missing; review manually. Files: %s", count, samples)
}

func projectIndexLimitWarning(language string, count int, samples string) string {
	return fmt.Sprintf("SAST could not add %d %s source file(s) to its cross-file helper index because the 64-file or 16 MiB project-index limit was reached; cross-file flows involving them may be untracked. Skipped files: %s.", count, language, samples)
}

func limitedEntryPaths(entries map[string]bool) []string {
	paths := make([]string, 0, len(entries))
	for path := range entries {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths
}

func coverageSamples(root string, paths []string) string {
	limit := min(len(paths), 5)
	samples := make([]string, 0, limit+1)
	for _, path := range paths[:limit] {
		samples = append(samples, coveragePath(root, path))
	}
	if len(paths) > limit {
		samples = append(samples, fmt.Sprintf("and %d more", len(paths)-limit))
	}
	return strings.Join(samples, ", ")
}

func depthOf(rel string) int {
	rel = strings.TrimSpace(rel)
	if rel == "" || rel == "." {
		return 0
	}
	return strings.Count(filepath.ToSlash(rel), "/") + 1
}

func sourceExtSupported(name string) bool {
	if isDockerfileName(name) {
		return true
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs", ".py", ".go", ".rs", ".java", ".cs", ".kt", ".kts", ".swift", ".rb", ".php":
		return true
	}
	return false
}

func isDockerfileName(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	if base == "dockerfile" || base == "containerfile" ||
		strings.HasSuffix(base, ".dockerfile") || strings.HasSuffix(base, ".containerfile") {
		return true
	}
	if strings.HasPrefix(base, "dockerfile.") || strings.HasPrefix(base, "containerfile.") {
		switch strings.ToLower(filepath.Ext(base)) {
		case ".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs", ".py", ".go", ".rs", ".java", ".cs", ".kt", ".kts", ".swift", ".rb", ".php":
			return false
		default:
			return true
		}
	}
	return false
}

// IsSupportedSourceFile reports whether source analysis recognizes the file's
// extension, independent of whether it is inside an excluded directory.
func IsSupportedSourceFile(name string) bool {
	return sourceExtSupported(name)
}

// AnalyzeFile reviews a single source file. Unsupported or oversized files
// return nothing.
func AnalyzeFile(path string) []Issue {
	issues, _ := AnalyzeFileDetailed(path)
	return issues
}

// AnalyzeFileDetailed reports when a supported file cannot be analyzed.
func AnalyzeFileDetailed(path string) ([]Issue, []string) {
	if !sourceExtSupported(path) {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, []string{fmt.Sprintf("SAST could not inspect source file %s; analysis may be incomplete.", coveragePath(filepath.Dir(path), path))}
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, []string{fmt.Sprintf("SAST could not read source file %s; analysis may be incomplete.", coveragePath(filepath.Dir(path), path))}
	}
	_ = file.Close()
	if info.Size() > maxSourceFileSize {
		return nil, []string{fmt.Sprintf("SAST skipped supported source file %s above the 2 MiB per-file limit (not analyzed).", coveragePath(filepath.Dir(path), path))}
	}
	if isDockerfileName(path) {
		return analyzeDockerfile(path), nil
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".js", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".mjs", ".cjs":
		issues, limited := analyzeJSWithPathAliasesDetailed(path, filepath.Dir(path), loadJSPathAliases(filepath.Dir(path)))
		if limited {
			return issues, []string{crossFileLimitWarning("JavaScript/TypeScript", 1, coveragePath(filepath.Dir(path), path))}
		}
		return issues, nil
	case ".py":
		issues, limited := analyzePythonDetailed(path)
		if limited {
			return issues, []string{crossFileLimitWarning("Python", 1, coveragePath(filepath.Dir(path), path))}
		}
		return issues, nil
	case ".go":
		return analyzeGo(path), nil
	case ".rs":
		return analyzeRust(path), nil
	case ".java":
		return analyzeJava(path), nil
	case ".cs":
		return analyzeCSharp(path), nil
	case ".kt", ".kts":
		return analyzeKotlin(path), nil
	case ".swift":
		return analyzeSwift(path), nil
	case ".rb":
		issues, limited := analyzeRubyDetailed(path)
		if limited {
			return issues, []string{rubyHelperLimitWarning(1, coveragePath(filepath.Dir(path), path))}
		}
		return issues, nil
	case ".php":
		issues, limited := analyzePHPDetailed(path)
		if limited {
			return issues, []string{phpHelperLimitWarning(1, coveragePath(filepath.Dir(path), path))}
		}
		return issues, nil
	}
	return nil, nil
}

// IsSourceProject reports whether a directory looks like an MCP server source
// tree: it contains a supported project manifest or at least one source file.
func IsSourceProject(dir string) bool {
	if hasFile(dir, "package.json") || hasFile(dir, "pyproject.toml") || hasFile(dir, "Cargo.toml") || hasFile(dir, "Package.swift") || hasFile(dir, "Gemfile") || hasFileGlob(dir, "*.gemspec") || hasFile(dir, "composer.json") ||
		hasFile(dir, "setup.py") || hasFile(dir, "go.mod") || hasFile(dir, "pom.xml") ||
		hasFile(dir, "build.gradle") || hasFile(dir, "build.gradle.kts") || hasFileGlob(dir, "*.csproj") || hasFileGlob(dir, "*.sln") {
		return true
	}
	found := false
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if found || err != nil {
			return nil
		}
		if d.IsDir() {
			if p != dir && IsSkippedDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if sourceExtSupported(d.Name()) {
			found = true
		}
		return nil
	})
	return found
}

func hasFile(dir, name string) bool {
	info, err := os.Stat(filepath.Join(dir, name))
	return err == nil && !info.IsDir()
}

func hasFileGlob(dir, pattern string) bool {
	matches, err := filepath.Glob(filepath.Join(dir, pattern))
	if err != nil {
		return false
	}
	for _, path := range matches {
		if info, e := os.Stat(path); e == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

// IsSkippedDir reports whether source analysis deliberately excludes a
// dependency, build-output, or generated cache directory with this name.
func IsSkippedDir(n string) bool {
	switch n {
	case "node_modules", ".git", "dist", "build", "bin", "obj", "target", "vendor", "venv", ".venv",
		"__pycache__", ".cache", ".mypy_cache", ".pytest_cache", "eggs", ".eggs", ".gradle", "out":
		return true
	}
	return false
}

// SkippedSourceInventory counts supported source files located below
// directories that SAST deliberately excludes and returns those directory
// names in sorted order. It lets archive scanners report reduced coverage
// without extracting or reading every bundled dependency.
func SkippedSourceInventory(paths []string) (int, []string) {
	count := 0
	directories := make(map[string]bool)
	for _, path := range paths {
		if !sourceExtSupported(path) {
			continue
		}
		parts := strings.Split(filepath.ToSlash(filepath.Dir(path)), "/")
		for _, part := range parts {
			if IsSkippedDir(part) {
				count++
				directories[part] = true
				break
			}
		}
	}
	if count == 0 {
		return 0, nil
	}
	out := make([]string, 0, len(directories))
	for directory := range directories {
		out = append(out, directory)
	}
	sort.Strings(out)
	return count, out
}

func readLines(path string) ([]srcLine, string) {
	// Defense in depth: AnalyzeFile already gates on size, but direct callers
	// and future code paths must not be able to slurp an unbounded file.
	if info, err := os.Stat(path); err == nil && info.Size() > maxSourceFileSize {
		return nil, ""
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, ""
	}
	raw := strings.ReplaceAll(string(data), "\r\n", "\n")
	parts := strings.Split(raw, "\n")
	out := make([]srcLine, len(parts))
	allowlistedBlock := false
	for i, p := range parts {
		previous := ""
		if allowlistedBlock {
			previous = "pragma: allowlist secret"
		} else if i > 0 {
			previous = parts[i-1]
		}
		out[i] = srcLine{num: i + 1, text: p, original: p, previous: previous}
		if strings.TrimSpace(p) == "" {
			allowlistedBlock = false
		} else if isSecretAllowlistMarker(p) {
			allowlistedBlock = true
		}
	}
	return out, raw
}

// ---------- shared secret detection (MCP806) ----------

var secretAssignRe = regexp.MustCompile(`(?:const|let|var|private|readonly)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*[:=]\s*["'` + "`" + `]([^"'` + "`" + `]{8,})["'` + "`" + `]`)

var secretNameRe = regexp.MustCompile(`(?i)(token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|client[_-]?secret|credential|(?:^|[^a-z0-9])auth(?:orization)?(?:[^a-z0-9]|$))`)

var knownSecretPrefixes = []string{
	"sk-", "ghp_", "github_pat_", "xoxb", "xoxp", "xoxa", "AKIA", "AIza",
	"glpat-", "gho_", "nvapi-", "SG.", "RKM-",
}

var secretFixtureWords = []string{
	"the", "and", "with", "from", "inside", "outside", "allowed", "directory",
	"example", "test", "sample", "dummy", "fake", "placeholder", "redacted",
	"comprehensive", "fixture", "mock", "expected", "invalid",
}

func lineSecretIssues(path string, l srcLine) []Issue {
	text := l.text
	if isSecretAllowlisted(l) {
		return nil
	}
	if strings.Contains(text, "process.env") || strings.Contains(text, "os.environ") ||
		strings.Contains(text, "getenv(") {
		return nil
	}
	m := secretAssignRe.FindStringSubmatch(text)
	if m == nil {
		return nil
	}
	name, val := m[1], m[2]
	if isPlaceholderVal(val) {
		return nil
	}
	known := isKnownSecretValue(val)
	switch {
	case known:
		return []Issue{{
			RuleID: "MCP806", Title: "Hardcoded secret in server source",
			Severity: SeverityHigh, File: path, Line: l.num, Code: trimCode(redactSecretValue(text, val)),
			Advice: "Load the secret from an environment variable or secret store and rotate the exposed value.",
		}}
	case secretNameRe.MatchString(name) && isOpaqueSecretCandidate(val) && len(val) >= 14 && shannon(val) >= 3.8:
		return []Issue{{
			RuleID: "MCP806", Title: "Possible hardcoded secret in server source",
			Severity: SeverityMedium, File: path, Line: l.num, Code: trimCode(redactSecretValue(text, val)),
			Advice: "Confirm whether this is a credential; if it is, move it to a secret store and rotate it.",
		}}
	}
	return nil
}

// redactSecretValue keeps the source context useful while preventing MCP806
// reports from copying the credential they are meant to protect.
func redactSecretValue(code, value string) string {
	if value == "" {
		return code
	}
	return strings.ReplaceAll(code, value, "[REDACTED]")
}

func isSecretAllowlisted(l srcLine) bool {
	for _, text := range []string{l.original, l.previous} {
		if isSecretAllowlistMarker(text) {
			return true
		}
	}
	return false
}

func isSecretAllowlistMarker(text string) bool {
	lower := strings.ToLower(text)
	return strings.Contains(lower, "pragma: allowlist secret") || strings.Contains(lower, "gitleaks:allow")
}

func isPlaceholderVal(v string) bool {
	l := strings.ToLower(strings.NewReplacer("_", " ", "-", " ").Replace(v))
	for _, p := range []string{"example", "changeme", "your ", "xxxx", "todo", "replace", "<", "dummy", "sample", "placeholder", "redacted", "fake", "device token", "test token", "mock token", "next token", "new key", "fixed value", "unsupported", "not valid base64", "input service op"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	// This is the public jwt.io example token, commonly copied into tests.
	if strings.Contains(v, "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c") {
		return true
	}
	parts := strings.Split(v, ".")
	if len(parts) == 3 && strings.HasPrefix(parts[0], "eyJ") && len(parts[2]) < 20 {
		// Malformed, short-signature JWT-shaped values are common parser-test
		// inputs and cannot be valid signed bearer tokens.
		return true
	}
	return false
}

// isKnownSecretValue requires a plausible token shape for prefixes that are
// commonly copied into tests as short labels (for example gho_device_token,
// sk-new-key, and AKIATEST). Prefix-only matching made those fixtures look like
// live credentials in public MCP repositories.
func isKnownSecretValue(v string) bool {
	for _, prefix := range knownSecretPrefixes {
		if !strings.HasPrefix(v, prefix) {
			continue
		}
		switch prefix {
		case "AKIA":
			return len(v) == 20
		case "AIza":
			return len(v) >= 30
		case "sk-":
			return len(v) >= 24
		case "ghp_", "github_pat_", "gho_":
			return len(v) >= 36
		case "xoxb", "xoxp", "xoxa":
			return len(v) >= 24
		case "glpat-", "RKM-":
			return len(v) >= 20
		case "nvapi-", "SG.":
			return len(v) >= 30
		}
	}
	return false
}

// isOpaqueSecretCandidate rejects prose, URLs, regex signatures, and
// interpolated templates from the entropy-only fallback. Known credential
// prefixes are checked separately above and remain reportable even when they
// contain punctuation.
func isOpaqueSecretCandidate(v string) bool {
	if strings.ContainsAny(v, " \t\r\n") || strings.Contains(v, "://") ||
		strings.Contains(strings.ToLower(v), "arn:aws:secretsmanager:") ||
		strings.ContainsAny(v, "`${}<>%") || strings.Contains(v, "(?") {
		return false
	}
	lower := strings.ToLower(v)
	for _, word := range secretFixtureWords {
		if containsWord(lower, word) {
			return false
		}
	}
	return true
}

func shannon(s string) float64 {
	if s == "" {
		return 0
	}
	freq := map[rune]int{}
	for _, r := range s {
		freq[r]++
	}
	var h float64
	n := float64(len(s))
	for _, c := range freq {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// ---------- small text helpers ----------

func trimCode(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 160 {
		s = s[:160] + "…"
	}
	return s
}

func containsWord(text, word string) bool {
	idx := 0
	for {
		i := strings.Index(text[idx:], word)
		if i < 0 {
			return false
		}
		start := idx + i
		end := start + len(word)
		before := byte(' ')
		after := byte(' ')
		if start > 0 {
			before = text[start-1]
		}
		if end < len(text) {
			after = text[end]
		}
		if !isIdentByte(before) && !isIdentByte(after) {
			return true
		}
		idx = end
	}
}

// normalizeTaintTarget canonicalizes whitespace and quote style in a narrow
// static field/map-key expression so writes and reads can match exactly.
func normalizeTaintTarget(expr string) string {
	expr = strings.Join(strings.Fields(expr), "")
	return strings.ReplaceAll(expr, "'", `"`)
}

func isIdentByte(b byte) bool {
	return b == '_' || (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || b == '$'
}

func dedupIssues(in []Issue) []Issue {
	seen := map[string]bool{}
	out := make([]Issue, 0, len(in))
	for _, x := range in {
		key := x.RuleID + "|" + x.File + "|" + itoa(x.Line) + "|" + x.Code
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, x)
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	neg := n < 0
	if neg {
		n = -n
	}
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	if neg {
		b = append([]byte{'-'}, b...)
	}
	return string(b)
}
