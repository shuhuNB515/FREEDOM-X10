package agent

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/report"
)

// AuditRepoInfo describes one selectable local codebase directory under the configured audit root.
type AuditRepoInfo struct {
	Name      string `json:"name"`
	RelPath   string `json:"rel_path"`
	UpdatedAt string `json:"updated_at"`
}

// CodeAuditRequest runs a zero-LLM deterministic CNVD / generic product white-box code audit.
type CodeAuditRequest struct {
	AuditRoot  string `json:"-"` // Server-enforced base dir (e.g. /app/audit_targets)
	RepoPath   string `json:"repo_path"`
	MaxFiles   int    `json:"max_files,omitempty"`
}

// AuditRouteEntry represents a discovered HTTP endpoint route and its nearby auth guard status.
type AuditRouteEntry struct {
	File            string `json:"file"`
	Line            int    `json:"line"`
	Method          string `json:"method"`
	Route           string `json:"route"`
	AuthGuard       string `json:"auth_guard"`        // explicit guard / anonymous / none_detected
	NeedsAuthReview bool   `json:"needs_auth_review"` // true if sensitive route with no local guard or explicit anonymous
	Snippet         string `json:"snippet"`
}

// AuditSinkFinding represents a high-risk source-code sink candidate for CNVD taint verification.
type AuditSinkFinding struct {
	ID           string `json:"id"`
	Category     string `json:"category"` // SQL_INJECTION, CMD_OR_EXPR_EXEC, DESERIALIZATION, FILE_PATH_TRAVERSAL, SSRF_OUTBOUND, SSTI_TEMPLATE, AUTH_BYPASS_CONFIG, HARDCODED_SECRET
	Title        string `json:"title"`
	SeverityHint string `json:"severity_hint"` // critical / high / medium
	CWE          string `json:"cwe"`
	File         string `json:"file"`
	Line         int    `json:"line"`
	MatchedText  string `json:"matched_text"`
	CodeSnippet  string `json:"code_snippet"`
	AuditGuide   string `json:"audit_guide"`
}

// CodeAuditResult summarizes stack, dependencies, Route×Auth matrix, and high-risk sinks.
type CodeAuditResult struct {
	RepoName       string             `json:"repo_name"`
	DurationMs     int64              `json:"duration_ms"`
	FilesScanned   int                `json:"files_scanned"`
	Languages      map[string]int     `json:"languages"`
	Frameworks     []string           `json:"frameworks"`
	Manifests      []string           `json:"manifests"`
	Routes         []AuditRouteEntry  `json:"routes"`
	UnauthRoutes   int                `json:"unauth_routes"`
	Sinks          []AuditSinkFinding `json:"sinks"`
	SinkCounts     map[string]int     `json:"sink_counts"`
}

var skipAuditDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	"dist":         true,
	"build":        true,
	"target":       true,
	".next":        true,
	"__pycache__":  true,
	".venv":        true,
	"venv":         true,
	".idea":        true,
	".vscode":      true,
}

var auditExtLang = map[string]string{
	".java":  "Java",
	".kt":    "Kotlin",
	".xml":   "XML/MyBatis",
	".php":   "PHP",
	".go":    "Go",
	".py":    "Python",
	".js":    "JavaScript",
	".ts":    "TypeScript",
	".tsx":   "TypeScript",
	".jsx":   "JavaScript",
	".jsp":   "JSP",
	".yml":   "YAML",
	".yaml":  "YAML",
	".properties": "Properties",
}

type sinkRule struct {
	category     string
	title        string
	severity     string
	cwe          string
	langs        map[string]bool // empty = all code langs
	re           *regexp.Regexp
	guide        string
}

var auditSinkRules = []sinkRule{
	{
		category: "SQL_INJECTION",
		title:    "MyBatis XML 动态拼接 ${...} SQL 注入落点",
		severity: "critical",
		cwe:      "CWE-89",
		langs:    map[string]bool{"XML/MyBatis": true, "Java": true},
		re:       regexp.MustCompile(`\$\{[a-zA-Z0-9_.\[\]]+\}`),
		guide:    "核查 ${...} 对应的参数是否来自 HTTP 请求且缺少白名单校验（尤其 orderBy/table/column/like 条件），追踪 Controller → Service → Mapper 污点链。",
	},
	{
		category: "SQL_INJECTION",
		title:    "原生 SQL 字符串拼接查询",
		severity: "high",
		cwe:      "CWE-89",
		langs:    map[string]bool{"Java": true, "PHP": true, "Go": true, "Python": true, "JavaScript": true, "TypeScript": true},
		re:       regexp.MustCompile(`(?i)(?:SELECT|UPDATE|DELETE|INSERT\s+INTO)\s+[^"'\n]{0,80}(?:\+\s*[a-zA-Z_]|%s|\$[a-zA-Z_]|f["']|format\()`),
		guide:    "确认拼接变量是否源自可控输入而非内部常量，排查是否改用参数化预编译（PreparedStatement/?）。",
	},
	{
		category: "CMD_OR_EXPR_EXEC",
		title:    "系统命令执行 / 表达式求值落点 (RCE 候选)",
		severity: "critical",
		cwe:      "CWE-78",
		langs:    map[string]bool{"Java": true, "PHP": true, "Go": true, "Python": true, "JavaScript": true, "TypeScript": true, "JSP": true},
		re:       regexp.MustCompile(`(?i)\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|parseExpression|Ognl\.getValue|shell_exec|passthru|proc_open|popen|os\.system|subprocess\.(?:Popen|run|call)|execSync|child_process\.exec)\s*\(`),
		guide:    "高优 CNVD 通用型线索：沿调用链回溯入参是否可由外部请求控制（含文件名、Host、参数、配置项），核实是否存在命令拼接或表达式注入。",
	},
	{
		category: "DESERIALIZATION",
		title:    "不安全反序列化 / 动态类型解析落点",
		severity: "critical",
		cwe:      "CWE-502",
		langs:    map[string]bool{"Java": true, "PHP": true, "Python": true},
		re:       regexp.MustCompile(`(?i)\b(?:ObjectInputStream|readObject\s*\(|XMLDecoder|new\s+Yaml\s*\(\)\.load|JSON\.parseObject\s*\(|unserialize\s*\(|pickle\.loads\s*\(|yaml\.load\s*\()`),
		guide:    "检查反序列化输入流是否源自外部 Cookie/Header/Body/缓存，核对依赖版本（如 Fastjson/SnakeYAML/CommonsCollections）与白名单过滤配置。",
	},
	{
		category: "FILE_PATH_TRAVERSAL",
		title:    "文件读取 / 下载 / 解压路径拼接落点",
		severity: "high",
		cwe:      "CWE-22",
		langs:    map[string]bool{"Java": true, "PHP": true, "Go": true, "Python": true, "JavaScript": true, "TypeScript": true, "JSP": true},
		re:       regexp.MustCompile(`(?i)\b(?:ZipInputStream|getNextEntry|move_uploaded_file|file_get_contents|FileInputStream|Paths\.get|send_file|res\.sendFile|os\.ReadFile|ioutil\.ReadFile)\s*\(`),
		guide:    "追踪文件路径/文件名是否来自请求参数或压缩包 Entry，核查是否缺失 canonical path 前缀校验或 `../` 规范化过滤。",
	},
	{
		category: "SSRF_OUTBOUND",
		title:    "服务端出站 HTTP 请求落点 (SSRF 候选)",
		severity: "high",
		cwe:      "CWE-918",
		langs:    map[string]bool{"Java": true, "PHP": true, "Go": true, "Python": true, "JavaScript": true, "TypeScript": true},
		re:       regexp.MustCompile(`(?i)\b(?:openConnection\s*\(|RestTemplate|curl_exec\s*\(|requests\.(?:get|post|request)\s*\(|urllib\.request\.urlopen|http\.(?:Get|Post|NewRequest)\s*\(|axios\.(?:get|post|request)\s*\()`),
		guide:    "核查目标 URL 是否部分或全部由用户可控（如 webhook/预览/导入/头像抓取），以及是否缺少协议白名单与内网 IP/元数据网段拦截。",
	},
	{
		category: "SSTI_TEMPLATE",
		title:    "动态模板渲染落点 (SSTI 候选)",
		severity: "high",
		cwe:      "CWE-1336",
		langs:    map[string]bool{"Java": true, "Python": true, "PHP": true},
		re:       regexp.MustCompile(`(?i)\b(?:render_template_string|Velocity\.evaluate|Template\s*\([^)]*request|freemarker\.template\.Template)`),
		guide:    "确认被渲染的模板字符串是否拼接了外部输入，检查是否可触发服务端模板表达式执行。",
	},
	{
		category: "AUTH_BYPASS_CONFIG",
		title:    "鉴权放行 / 弱校验配置线索",
		severity: "high",
		cwe:      "CWE-287",
		langs:    map[string]bool{"Java": true, "Go": true, "Python": true, "JavaScript": true, "TypeScript": true, "PHP": true, "YAML": true},
		re:       regexp.MustCompile(`(?i)(?:@Anonymous|@PermitAll|permitAll\(\)|anon["']?\s*\)|verify_signature["']?\s*:\s*False|alg["']?\s*[:=]\s*["']none["'])`),
		guide:    "核查放行规则匹配的路由范围（是否存在路径穿越、后缀绕过或将后台/敏感 API 误配为匿名可访问）。",
	},
	{
		category: "HARDCODED_SECRET",
		title:    "源码硬编码密钥 / 默认凭据线索",
		severity: "medium",
		cwe:      "CWE-798",
		langs:    map[string]bool{"Java": true, "Go": true, "Python": true, "JavaScript": true, "TypeScript": true, "PHP": true, "YAML": true, "Properties": true},
		re:       regexp.MustCompile(`(?i)(?:BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY|AKIA[0-9A-Z]{16}|LTAI[0-9A-Za-z]{16,}|(?:jwt[_.-]?secret|signing[_.-]?key|secret[_.-]?key)\s*[:=]\s*["'][A-Za-z0-9+/=_-]{8,}["'])`),
		guide:    "核查是否为生产默认密钥/默认 JWT Secret（若多实例共用硬编码 JWT Secret，可构成通用型任意用户伪造漏洞）。",
	},
}

var (
	reJavaRoute = regexp.MustCompile(`@(GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?["']([^"']+)["']`)
	reGoRoute   = regexp.MustCompile(`\.(GET|POST|PUT|DELETE|PATCH|Any|Handle|HandleFunc)\s*\(\s*["']([^"']+)["']`)
	rePyRoute   = regexp.MustCompile(`@\w+\.(route|get|post|put|delete)\s*\(\s*["']([^"']+)["']`)
	reJSRoute   = regexp.MustCompile(`\b(?:app|router)\.(get|post|put|delete|patch|all)\s*\(\s*["']([^"']+)["']`)
	rePHPRoute  = regexp.MustCompile(`Route::(get|post|put|delete|any)\s*\(\s*["']([^"']+)["']`)

	reAuthGuardPresent = regexp.MustCompile(`(?i)(@PreAuthorize|@RequiresPermissions|@RequiresRoles|@Secured|@LoginRequired|@login_required|authMiddleware|requireAuth|perm\.Authenticated|middleware\(['"]auth)`)
	reAuthAnonPresent  = regexp.MustCompile(`(?i)(@Anonymous|@PermitAll|AllowAnonymous|publicRoute)`)
)

// ListAuditRepos enumerates top-level project folders inside auditRoot safely.
func ListAuditRepos(auditRoot string) ([]AuditRepoInfo, error) {
	if strings.TrimSpace(auditRoot) == "" {
		return []AuditRepoInfo{}, nil
	}
	entries, err := os.ReadDir(auditRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return []AuditRepoInfo{}, nil
		}
		return nil, err
	}
	out := make([]AuditRepoInfo, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, AuditRepoInfo{
			Name:      e.Name(),
			RelPath:   e.Name(),
			UpdatedAt: info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func resolveSafeAuditDir(auditRoot, rel string) (string, error) {
	if strings.TrimSpace(auditRoot) == "" {
		return "", fmt.Errorf("未配置源码审计挂载目录")
	}
	cleanRel := filepath.Clean(strings.TrimSpace(rel))
	if cleanRel == "" || cleanRel == "." || strings.HasPrefix(cleanRel, "..") || filepath.IsAbs(cleanRel) {
		return "", fmt.Errorf("非法源码目录路径，仅允许选择审计根目录下的子项目")
	}
	absRoot, err := filepath.EvalSymlinks(auditRoot)
	if err != nil {
		return "", fmt.Errorf("审计目录不可读: %w", err)
	}
	candidate := filepath.Join(absRoot, cleanRel)
	absTarget, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", fmt.Errorf("目标项目目录不存在: %w", err)
	}
	if absTarget != absRoot && !strings.HasPrefix(absTarget, absRoot+string(filepath.Separator)) {
		return "", fmt.Errorf("安全拦截：禁止越出源码审计根目录")
	}
	st, err := os.Stat(absTarget)
	if err != nil || !st.IsDir() {
		return "", fmt.Errorf("目标路径不是有效目录")
	}
	return absTarget, nil
}

// RunCodeAudit performs fast deterministic static indexing (0 LLM tokens) to find
// CNVD / generic product vulnerability candidates (Route×Auth + 8-Class High-Risk Sinks).
func RunCodeAudit(req CodeAuditRequest) (*CodeAuditResult, error) {
	start := time.Now()
	targetDir, err := resolveSafeAuditDir(req.AuditRoot, req.RepoPath)
	if err != nil {
		return nil, err
	}
	maxFiles := req.MaxFiles
	if maxFiles <= 0 {
		maxFiles = 2000
	}
	if maxFiles > 5000 {
		maxFiles = 5000
	}

	res := &CodeAuditResult{
		RepoName:   filepath.Base(targetDir),
		Languages:  map[string]int{},
		Frameworks: []string{},
		Manifests:  []string{},
		Routes:     []AuditRouteEntry{},
		Sinks:      []AuditSinkFinding{},
		SinkCounts: map[string]int{},
	}
	fwSet := map[string]struct{}{}
	sinkIdx := 0

	err = filepath.WalkDir(targetDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if skipAuditDirs[d.Name()] && path != targetDir {
				return filepath.SkipDir
			}
			return nil
		}
		if res.FilesScanned >= maxFiles {
			return filepath.SkipAll
		}
		rel, _ := filepath.Rel(targetDir, path)
		base := d.Name()
		lowerBase := strings.ToLower(base)

		// Detect dependency manifests
		switch lowerBase {
		case "pom.xml", "build.gradle", "package.json", "composer.json", "go.mod", "requirements.txt", "pyproject.toml":
			res.Manifests = append(res.Manifests, rel)
			detectFrameworksFromManifest(path, lowerBase, fwSet)
		}

		ext := strings.ToLower(filepath.Ext(base))
		lang, ok := auditExtLang[ext]
		if !ok {
			return nil
		}
		// Skip obvious test files to maximize signal-to-noise
		if strings.Contains(strings.ToLower(rel), "_test.") || strings.Contains(strings.ToLower(rel), "/test/") || strings.Contains(strings.ToLower(rel), ".spec.") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 512*1024 {
			return nil
		}

		lines, err := readFileLines(path, 4000)
		if err != nil {
			return nil
		}
		res.FilesScanned++
		res.Languages[lang]++

		for idx, line := range lines {
			lineNo := idx + 1
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
				continue
			}

			// 1. Route & Auth extraction
			if method, routePath, matched := matchRouteLine(lang, line); matched && len(res.Routes) < 300 {
				guard, needsReview := inspectNearbyAuthGuard(lines, idx, routePath)
				if needsReview {
					res.UnauthRoutes++
				}
				res.Routes = append(res.Routes, AuditRouteEntry{
					File:            rel,
					Line:            lineNo,
					Method:          strings.ToUpper(method),
					Route:           routePath,
					AuthGuard:       guard,
					NeedsAuthReview: needsReview,
					Snippet:         clipCodeContext(lines, idx, 2),
				})
			}

			// 2. 8-Class High-Risk Sink extraction
			if len(res.Sinks) >= 250 {
				continue
			}
			for _, rule := range auditSinkRules {
				if len(rule.langs) > 0 && !rule.langs[lang] {
					continue
				}
				if rule.category == "SQL_INJECTION" && lang == "XML/MyBatis" && !strings.Contains(strings.ToLower(strings.Join(lines[:min(len(lines), 40)], "\n")), "mapper") {
					continue
				}
				if m := rule.re.FindString(line); m != "" {
					sinkIdx++
					snippet := report.MaskSensitivePII(clipCodeContext(lines, idx, 2))
					res.Sinks = append(res.Sinks, AuditSinkFinding{
						ID:           fmt.Sprintf("SINK-%03d", sinkIdx),
						Category:     rule.category,
						Title:        rule.title,
						SeverityHint: rule.severity,
						CWE:          rule.cwe,
						File:         rel,
						Line:         lineNo,
						MatchedText:  report.MaskSensitivePII(clipForBreaker(m, 120)),
						CodeSnippet:  snippet,
						AuditGuide:   rule.guide,
					})
					res.SinkCounts[rule.category]++
					break // one highest-priority match per line
				}
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Sort sinks by severity (critical -> high -> medium) then file
	sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2}
	sort.Slice(res.Sinks, func(i, j int) bool {
		if sevRank[res.Sinks[i].SeverityHint] != sevRank[res.Sinks[j].SeverityHint] {
			return sevRank[res.Sinks[i].SeverityHint] < sevRank[res.Sinks[j].SeverityHint]
		}
		if res.Sinks[i].File != res.Sinks[j].File {
			return res.Sinks[i].File < res.Sinks[j].File
		}
		return res.Sinks[i].Line < res.Sinks[j].Line
	})

	// Sort routes putting NeedsAuthReview first
	sort.Slice(res.Routes, func(i, j int) bool {
		if res.Routes[i].NeedsAuthReview != res.Routes[j].NeedsAuthReview {
			return res.Routes[i].NeedsAuthReview
		}
		return res.Routes[i].Route < res.Routes[j].Route
	})

	res.Frameworks = sortedKeys(fwSet, 20)
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

func readFileLines(path string, maxLines int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 256*1024)
	lines := make([]string, 0, 128)
	for sc.Scan() {
		lines = append(lines, sc.Text())
		if len(lines) >= maxLines {
			break
		}
	}
	return lines, sc.Err()
}

func clipCodeContext(lines []string, idx, radius int) string {
	start := idx - radius
	if start < 0 {
		start = 0
	}
	end := idx + radius
	if end >= len(lines) {
		end = len(lines) - 1
	}
	var b strings.Builder
	for i := start; i <= end; i++ {
		prefix := "  "
		if i == idx {
			prefix = "> "
		}
		line := lines[i]
		if len(line) > 180 {
			line = line[:180] + "..."
		}
		fmt.Fprintf(&b, "%s%d: %s\n", prefix, i+1, line)
	}
	return strings.TrimRight(b.String(), "\n")
}

func matchRouteLine(lang, line string) (method, route string, ok bool) {
	switch lang {
	case "Java", "Kotlin":
		if m := reJavaRoute.FindStringSubmatch(line); len(m) >= 3 {
			return strings.TrimSuffix(m[1], "Mapping"), m[2], true
		}
	case "Go":
		if m := reGoRoute.FindStringSubmatch(line); len(m) >= 3 {
			return m[1], m[2], true
		}
	case "Python":
		if m := rePyRoute.FindStringSubmatch(line); len(m) >= 3 {
			return m[1], m[2], true
		}
	case "JavaScript", "TypeScript":
		if m := reJSRoute.FindStringSubmatch(line); len(m) >= 3 {
			return m[1], m[2], true
		}
	case "PHP":
		if m := rePHPRoute.FindStringSubmatch(line); len(m) >= 3 {
			return m[1], m[2], true
		}
	}
	return "", "", false
}

func inspectNearbyAuthGuard(lines []string, idx int, routePath string) (string, bool) {
	start := idx - 8
	if start < 0 {
		start = 0
	}
	end := idx + 4
	if end >= len(lines) {
		end = len(lines) - 1
	}
	window := strings.Join(lines[start:end+1], "\n")
	if reAuthAnonPresent.MatchString(window) {
		return "explicit_anonymous", isSensitiveRoutePath(routePath)
	}
	if reAuthGuardPresent.MatchString(window) {
		return "explicit_guard", false
	}
	return "none_detected", isSensitiveRoutePath(routePath)
}

func isSensitiveRoutePath(routePath string) bool {
	l := strings.ToLower(routePath)
	return containsAnyToken(l, []string{
		"admin", "manage", "system", "user", "upload", "download", "export", "import",
		"file", "config", "setting", "role", "perm", "delete", "update", "exec", "sql",
		"backup", "debug", "proxy", "fetch", "url", "report", "audit", "order", "pay",
	})
}

func detectFrameworksFromManifest(path, lowerBase string, out map[string]struct{}) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return
	}
	text := strings.ToLower(string(raw))
	checks := map[string]string{
		"spring-boot": "Spring Boot",
		"mybatis":     "MyBatis",
		"shiro":       "Apache Shiro",
		"fastjson":    "Alibaba Fastjson",
		"snakeyaml":   "SnakeYAML",
		"thinkphp":    "ThinkPHP",
		"laravel":     "Laravel",
		"gin-gonic":   "Go Gin",
		"fastapi":     "FastAPI",
		"django":      "Django",
		"flask":       "Flask",
		"express":     "Express.js",
		"next":        "Next.js",
	}
	for k, label := range checks {
		if strings.Contains(text, k) {
			out[label] = struct{}{}
		}
	}
	if lowerBase == "package.json" {
		var pkg struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &pkg) == nil && pkg.Name != "" {
			if pkg.Version != "" {
				out[pkg.Name+"@"+pkg.Version] = struct{}{}
			}
		}
	}
}
