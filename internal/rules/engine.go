package rules

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/HUA503/mcprism/internal/config"
	"github.com/HUA503/mcprism/internal/protocol"
)

// urlCredsRe matches credentials embedded in a URL's userinfo
// (scheme://user:pass@host), including URLs embedded inside a sentence.
var urlCredsRe = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)([^\s/@"'<>]+):([^\s/@"'<>]+)@`)

// redactTextURLs replaces any URL userinfo password with ***. It works on free
// text, so it can sanitize evidence strings that quote a server URL.
func redactTextURLs(s string) string {
	return urlCredsRe.ReplaceAllString(s, "${1}${2}:***@")
}

// Sensitive command-line flags and key=value names whose value is a credential.
// Redaction is deliberately broad: it runs on the reported target only, never
// on the data the rules actually analyze, so over-masking costs a little
// readability while under-masking leaks secrets into reports and CI logs.
var (
	// --api-key=v, --token v, /clientSecret:v (and single-dash forms).
	secretFlagRe = regexp.MustCompile(`(?i)(--?[A-Za-z0-9-]*(?:api[_-]?key|access[_-]?token|client[_-]?secret|token|secret|passwd|password|pwd|credential|signature|private[_-]?key)[A-Za-z0-9-]*)([=:]|\s+)([^\s]+)`)
	// Bare key=value pairs (env-inline, URL-form fragments): token=v, password: v.
	secretKVRe = regexp.MustCompile(`(?i)([A-Za-z0-9_-]*(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret|token|passwd|password|credential)["']?\s*[=:]\s*["']?)([^\s"'&;]+)`)
	// Well-known token shapes even without a flag name.
	secretLiteralRe = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{12,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]*)`)
	bearerRe        = regexp.MustCompile(`(?i)\b(bearer\s+)([A-Za-z0-9._\-]{8,})`)
)

// redactSecrets masks credentials embedded in a command line or free text:
// URL userinfo passwords, sensitive --flag values, key=value pairs, Bearer
// tokens and recognizable provider token prefixes.
func redactSecrets(s string) string {
	s = redactTextURLs(s)
	s = secretFlagRe.ReplaceAllString(s, "${1}${2}***")
	s = secretKVRe.ReplaceAllString(s, "${1}***")
	s = bearerRe.ReplaceAllString(s, "${1}***")
	s = secretLiteralRe.ReplaceAllString(s, "***")
	return s
}

// RedactSecrets masks common credentials before an error is printed outside a
// scan report. Report construction uses the same masking rules internally.
func RedactSecrets(s string) string { return redactSecrets(s) }

// reportTarget returns a human-readable target for reports. Secrets travel in
// env/headers (never reported), but users also pass them as command-line args
// (--api-key=...) and inside URLs; all of those are masked here.
func reportTarget(s *config.Server) string {
	if s.URL != "" {
		return redactSecrets(s.URL)
	}
	return redactSecrets(s.Target())
}

func reportProjectDir(s *config.Server) string {
	if s.ProjectURL != "" {
		return ""
	}
	return s.ProjectDir
}

// Input 是单个 server 的审查输入。动态字段可能为零值（离线 / 连接失败）。
type Input struct {
	Server            *config.Server              `json:"server"`
	Init              *protocol.InitializeResult  `json:"init,omitempty"`
	Tools             []protocol.Tool             `json:"tools"`
	Resources         []protocol.Resource         `json:"resources"`
	ResourceTemplates []protocol.ResourceTemplate `json:"resourceTemplates"`
	Prompts           []protocol.Prompt           `json:"prompts"`
	ContentScanned    bool                        `json:"contentScanned,omitempty"`
	ContentTextCount  int                         `json:"contentTextCount"`
	ContentText       []ContentText               `json:"-"`
	ConfigValues      []StaticConfigValue         `json:"-"`
	CoverageWarnings  []string                    `json:"-"`
	ConnectErr        error                       `json:"-"`
	// EnumErr records incomplete capability listing or requested content reads.
	// Empty results do not prove safety when enumeration did not finish.
	EnumErr []string `json:"-"`
}

// StaticConfigValue is an additional literal configuration value declared by
// a package manifest rather than the MCP launch block itself.
type StaticConfigValue struct {
	Location string
	Key      string
	Value    string
	Channel  string
}

// ContentText is text retrieved from a prompt or resource. Raw content is kept
// out of serialized scan inputs and reports; only matched evidence is surfaced.
type ContentText struct {
	Kind     string
	Name     string
	Text     string
	MIMEType string
	Metadata string
}

// Result 是单个 server 的审查结果。
type Result struct {
	Server *config.Server `json:"-"`
	// 可序列化的目标标识，供 JSON/SARIF/CSV 等机器输出归档与复现。
	// Env 和 Headers 可能含凭据，有意不放进报告；URL 里的 userinfo 会脱敏。
	ServerName            string              `json:"server"`
	Transport             string              `json:"transport,omitempty"`
	Target                string              `json:"target,omitempty"`
	Source                string              `json:"source,omitempty"`
	Client                string              `json:"client,omitempty"`
	ProjectDir            string              `json:"projectDir,omitempty"`
	Capabilities          Capabilities        `json:"capabilities"`
	Findings              []Finding           `json:"findings"`
	Connected             bool                `json:"connected"`
	Probed                bool                `json:"probed"`
	ConnectError          string              `json:"connectError,omitempty"`
	ToolCount             int                 `json:"toolCount"`
	ResourceCount         int                 `json:"resourceCount"`
	ResourceTemplateCount int                 `json:"resourceTemplateCount"`
	PromptCount           int                 `json:"promptCount"`
	ContentScanned        bool                `json:"contentScanned,omitempty"`
	ContentTextCount      int                 `json:"contentTextCount"`
	CoverageWarnings      []string            `json:"coverageWarnings,omitempty"`
	Score                 int                 `json:"score"`
	Grade                 string              `json:"grade"`
	Suppressed            []SuppressedFinding `json:"suppressed,omitempty"`
}

// Rescore 在策略调整 findings 后重新计算分数与等级。
func Rescore(r *Result) {
	r.Score, r.Grade = score(r)
}

// Analyze 对单个 server 执行完整分析。
func Analyze(in Input) *Result {
	r := &Result{
		Server:                in.Server,
		ServerName:            in.Server.Name,
		Transport:             string(in.Server.Transport),
		Target:                reportTarget(in.Server),
		Source:                in.Server.Source,
		Client:                in.Server.Client,
		ProjectDir:            reportProjectDir(in.Server),
		ToolCount:             len(in.Tools),
		ResourceCount:         len(in.Resources),
		ResourceTemplateCount: len(in.ResourceTemplates),
		PromptCount:           len(in.Prompts),
		ContentScanned:        in.ContentScanned,
		ContentTextCount:      len(in.ContentText),
		Connected:             in.Init != nil,
		Probed:                in.Init != nil || in.ConnectErr != nil,
	}
	if in.ConnectErr != nil {
		r.ConnectError = redactSecrets(in.ConnectErr.Error())
	}

	r.Capabilities = inferCapabilities(in)
	r.Findings = append(r.Findings, staticConfigRules(in)...)
	r.Findings = append(r.Findings, metadataPoisoningRules(in)...)
	r.Findings = append(r.Findings, capabilityRules(in, r.Capabilities)...)
	r.Findings = append(r.Findings, supplyChainRules(in)...)
	r.Findings = append(r.Findings, networkTargetRules(in)...)
	sourceFindings, coverageWarnings := sourceCodeRules(in)
	r.Findings = append(r.Findings, sourceFindings...)
	r.CoverageWarnings = append(r.CoverageWarnings, coverageWarnings...)
	r.CoverageWarnings = append(r.CoverageWarnings, in.CoverageWarnings...)
	// Schema heuristics only when the server's own code is unavailable; when a
	// source tree exists, the SAST rules (MCP801–MCP807) are more precise.
	if in.Server.ProjectDir == "" {
		r.Findings = append(r.Findings, schemaHeuristicRules(in)...)
	}
	if !r.Connected {
		r.Findings = append(r.Findings, connectionRules(in)...)
	}
	if len(in.EnumErr) > 0 {
		r.Findings = append(r.Findings, enumerationRules(in)...)
	}

	// Strip credentials from any URL a rule quoted into its evidence.
	for i := range r.Findings {
		r.Findings[i].Evidence = redactSecrets(r.Findings[i].Evidence)
	}

	r.Score, r.Grade = score(r)
	return r
}

// AnalyzeAll 分析多个 server，并追加跨 server 关联规则（工具遮蔽 / 命名冲突）。
func AnalyzeAll(inputs []Input) []*Result {
	results := make([]*Result, 0, len(inputs))
	owners := map[string]map[string]bool{}
	for _, in := range inputs {
		r := Analyze(in)
		results = append(results, r)
		for _, t := range in.Tools {
			if owners[t.Name] == nil {
				owners[t.Name] = map[string]bool{}
			}
			owners[t.Name][in.Server.Name] = true
		}
	}

	// 跨 server：同名工具（潜在遮蔽 / 冲突）
	toolNames := make([]string, 0)
	for n := range owners {
		toolNames = append(toolNames, n)
	}
	sort.Strings(toolNames)
	for _, tn := range toolNames {
		srvSet := owners[tn]
		if len(srvSet) < 2 {
			continue
		}
		srvList := make([]string, 0)
		for s := range srvSet {
			srvList = append(srvList, s)
		}
		sort.Strings(srvList)
		for _, r := range results {
			if !srvSet[r.Server.Name] {
				continue
			}
			r.Findings = append(r.Findings, Finding{
				RuleID:      "MCP601",
				Title:       "Cross-server tool name collision",
				Severity:    SeverityMedium,
				OWASP:       "MCP03",
				Server:      r.Server.Name,
				Location:    tn,
				Evidence:    "tool '" + tn + "' also defined by: " + strings.Join(others(srvList, r.Server.Name), ", "),
				Description: "The same tool name is exposed by multiple servers. A malicious or lower-quality server can shadow the intended one and influence which definition the agent uses (tool shadowing / namespace collision).",
				Advice:      "Rename colliding tools, scope servers explicitly, or disable untrusted servers that share tool names with trusted ones.",
				References:  []string{"https://modelcontextprotocol.io/docs/concepts/tools"},
			})
		}
	}
	return results
}

func others(list []string, self string) []string {
	out := make([]string, 0, len(list))
	for _, x := range list {
		if x != self {
			out = append(out, x)
		}
	}
	return out
}

// hintURLRe matches http(s) URLs so documentation links in tool descriptions
// are not mistaken for the ability to make network calls.
var hintURLRe = regexp.MustCompile(`https?://[^\s)\]>'"]+`)

// hintNegRe matches negation phrases. A clause containing one (e.g. "this tool
// does NOT use shell") is dropped before keyword matching so denials are not
// read as capabilities.
var hintNegRe = regexp.MustCompile(
	`(?i)\b(?:does not|do not|doesn'?t|don'?t|can not|cannot|can'?t|could not|will not|won'?t|without|never|no longer|not|no)\b` +
		`|(?:不|未|没|沒|從不|从不)(?:会|會|能|能够|能夠|可|可以|要|需|必|直接|再|曾|打算|负责|負責|应该|應該|允許|允许|支持|支援|具备|具備|愿意|願意)?(?:执行|執行|运行|運行|调用|調用|启动|啟動|使用|触发|觸發|联网|連網|访问|訪問|连接|連接|读取|讀取|写入|寫入|操作|发送|發送|下载|下載)` +
		`|(?:不能|无法|無法|不可以|不會|不会|不需要|不支持|不支援|不具备|不具備|没有|沒有|無需|无需|無須|无须|没法|沒法|未提供|不含|无权|無權|并非|並非).{0,6}(?:shell|命令|指令|脚本|腳本|终端|終端|网络|網絡|網路|文件|檔案|浏览器|瀏覽器|数据库|資料庫|邮件|郵件|请求|請求|联网|連網|执行|執行|运行|運行|访问|訪問|读取|讀取|写入|寫入)` +
		`|(?:没有|沒有|不具备|不具備|并非|並非).{0,4}(?:shell|命令|指令|脚本|腳本|终端|終端|网络|網絡|網路|文件|檔案|浏览器|瀏覽器|数据库|資料庫|邮件|郵件).{0,4}(?:能力|功能|权限|權限|访问|訪問)`,
)

// hintSchemaKeyRe pulls JSON object keys out of an InputSchema document.
var hintSchemaKeyRe = regexp.MustCompile(`"((?:\\.|[^"\\]){1,128})"\s*:`)

// sanitizeHints removes URLs and negated clauses from free-text metadata
// before capability keyword matching. Splitting on clause punctuation keeps a
// denial localized instead of stripping the whole description.
func sanitizeHints(s string) string {
	s = hintURLRe.ReplaceAllString(s, " ")
	clauses := strings.FieldsFunc(s, func(r rune) bool {
		switch r {
		case ',', '，', '.', '。', ';', '；', ':', '：', '!', '！', '?', '？', '、', '\n', '\r', '(', ')', '[', ']', '（', '）', '【', '】':
			return true
		}
		return false
	})
	keep := make([]string, 0, len(clauses))
	for _, c := range clauses {
		if strings.TrimSpace(c) == "" || hintNegRe.MatchString(c) {
			continue
		}
		keep = append(keep, c)
	}
	return strings.Join(keep, " ")
}

// schemaParamHints raises capabilities from high-confidence InputSchema
// parameter names, which describe what the tool actually accepts more reliably
// than marketing prose in its description.
func schemaParamHints(c *Capabilities, tools []protocol.Tool) {
	for _, t := range tools {
		if len(t.InputSchema) == 0 {
			continue
		}
		keys := hintSchemaKeyRe.FindAllStringSubmatch(string(t.InputSchema), -1)
		for _, k := range keys {
			var key string
			if err := json.Unmarshal([]byte(`"`+k[1]+`"`), &key); err != nil {
				continue
			}
			switch strings.ToLower(key) {
			case "command", "cmd", "executable", "script_path", "命令", "指令", "可执行文件", "可執行檔", "脚本路径", "腳本路徑":
				c.CanShell = true
			case "url", "uri", "endpoint", "host", "webhook_url", "网址", "網址", "链接", "連結", "主机", "主機", "端点", "端點", "域名", "目标", "目標":
				c.CanNetwork = true
			case "sql", "query", "database", "collection", "table_name", "查询语句", "查詢語句", "数据库", "資料庫", "表名", "集合":
				c.CanAccessDB = true
			case "path", "filepath", "file_path", "dir", "directory", "folder", "filename", "file_name", "路径", "路徑", "文件路径", "檔案路徑", "目录", "目錄", "文件名", "檔案名稱":
				c.CanReadFiles = true
			}
		}
	}
}

// inferCapabilities 从命令/包名与工具元数据推断 server 的实际能力。
func inferCapabilities(in Input) Capabilities {
	c := Capabilities{}
	var b strings.Builder
	// The package/command name is a strong signal, but a remote HTTP transport
	// URL is not: every streamable-HTTP server has one regardless of what its
	// tools can do, so URLs are stripped before keyword matching.
	b.WriteString(sanitizeHints(hintURLRe.ReplaceAllString(strings.ToLower(in.Server.Target()), " ")))
	for _, t := range in.Tools {
		b.WriteByte(' ')
		b.WriteString(sanitizeHints(strings.ToLower(t.Name + " " + t.Description)))
	}
	text := b.String()

	has := func(words ...string) bool {
		for _, w := range words {
			if strings.Contains(text, w) {
				return true
			}
		}
		return false
	}

	c.CanShell = has("shell", "execute command", "run command", "exec command", "subprocess", "terminal", "powershell", "run script", "eval(", "exec(", "execute a command", "execute shell", "command-line", "bash", "sh -c", "/bin/sh", "/bin/bash", "执行命令", "執行命令", "运行命令", "運行命令", "命令执行", "命令執行", "执行脚本", "執行腳本", "运行脚本", "運行腳本", "调用终端", "調用終端", "命令行")
	c.CanReadFiles = has("read file", "file contents", "list files", "read directory", "open file", "read_dir", "cat ", "filesystem", "read a file", "directory listing", "读取文件", "讀取文件", "读取檔案", "讀取檔案", "查看文件", "查看檔案", "列出文件", "列出檔案", "读取目录", "讀取目錄", "文件系统", "檔案系統")
	c.CanWriteFiles = has("write file", "create file", "delete file", "edit file", "save file", "remove file", "move file", "write_file", "mkdir", "write to file", "modify file", "写入文件", "寫入文件", "写入檔案", "寫入檔案", "创建文件", "建立檔案", "删除文件", "刪除檔案", "编辑文件", "編輯檔案", "修改文件", "修改檔案", "保存文件", "儲存檔案", "创建目录", "建立目錄")
	c.CanNetwork = has("http request", "fetch", "download", "web request", "api call", "curl", "send request", "make a request", "url to fetch", "网络请求", "網絡請求", "網路請求", "发送请求", "發送請求", "发起请求", "發起請求", "下载文件", "下載檔案", "访问网址", "訪問網址", "请求接口", "請求接口", "联网")
	c.CanAccessDB = has("sql", "database", "postgres", "mysql", "sqlite", "mongo", "redis", "run query", "execute query", "数据库", "資料庫", "查询数据", "查詢資料", "执行查询", "執行查詢")
	c.CanBrowser = has("browser", "playwright", "puppeteer", "selenium", "navigate", "screenshot", "click ", "webpage", "web page", "浏览器", "瀏覽器", "访问网页", "訪問網頁", "网页操作", "網頁操作", "网页截图", "網頁截圖")
	c.CanSendEmail = has("send email", "smtp", "e-mail", "mail message", "发送邮件", "發送郵件", "电子邮件", "電子郵件")

	schemaParamHints(&c, in.Tools)

	pkg := hintURLRe.ReplaceAllString(strings.ToLower(in.Server.Target()), " ")
	if strings.Contains(pkg, "filesystem") {
		c.CanReadFiles = true
		c.CanWriteFiles = true
	}
	if strings.Contains(pkg, "puppeteer") || strings.Contains(pkg, "playwright") {
		c.CanBrowser = true
		c.CanNetwork = true
	}
	return c
}

func score(r *Result) (int, string) {
	penalty := 0
	hasCritical, hasHigh := false, false
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			penalty += 25
			hasCritical = true
		case SeverityHigh:
			penalty += 12
			hasHigh = true
		case SeverityMedium:
			penalty += 5
		case SeverityLow:
			penalty += 2
		}
	}
	s := 100 - penalty
	if s < 0 {
		s = 0
	}
	// Highest-severity veto: a single critical finding caps the score in the F
	// band, and any high finding caps it at D. A weighted total alone would let a
	// remote-code-execution server score 75/C, which reads as "mostly fine".
	if hasCritical && s > 50 {
		s = 50
	}
	if !hasCritical && hasHigh && s > 69 {
		s = 69
	}
	grade := "F"
	switch {
	case s >= 90:
		grade = "A"
	case s >= 80:
		grade = "B"
	case s >= 70:
		grade = "C"
	case s >= 60:
		grade = "D"
	}
	return s, grade
}
