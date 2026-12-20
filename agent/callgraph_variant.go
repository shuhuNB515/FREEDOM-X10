package agent

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/report"
)

// CallGraphVariantRequest runs cross-file call-chain tracing, global auth-filter discovery,
// and variant pattern analysis inside an authorized local repository.
type CallGraphVariantRequest struct {
	AuditRoot      string `json:"-"`
	RepoPath       string `json:"repo_path"`
	VariantPreset  string `json:"variant_preset,omitempty"`  // optional preset key
	VariantPattern string `json:"variant_pattern,omitempty"` // optional custom regex / symbol name
	MaxFiles       int    `json:"max_files,omitempty"`
}

// CallHop represents one step along a cross-file caller chain.
type CallHop struct {
	Symbol    string `json:"symbol"`
	File      string `json:"file"`
	Line      int    `json:"line"`
	Route     string `json:"route,omitempty"`
	AuthGuard string `json:"auth_guard,omitempty"`
}

// CallChainTrace links a static sink backward across files toward its entry route.
type CallChainTrace struct {
	SinkID             string    `json:"sink_id"`
	Category           string    `json:"category"`
	SeverityHint       string    `json:"severity_hint"`
	CWE                string    `json:"cwe"`
	Title              string    `json:"title"`
	SinkFile           string    `json:"sink_file"`
	SinkLine           int       `json:"sink_line"`
	SinkSnippet        string    `json:"sink_snippet"`
	ReachableFromRoute bool      `json:"reachable_from_route"`
	EntryRoute         string    `json:"entry_route,omitempty"`
	EntryAuthGuard     string    `json:"entry_auth_guard,omitempty"`
	Hops               []CallHop `json:"hops"` // ordered Entry -> ... -> Sink
	AuditGuide         string    `json:"audit_guide"`
}

// GlobalAuthFile identifies security filter / interceptor / middleware config files for Skeptic verification.
type GlobalAuthFile struct {
	File        string `json:"file"`
	Role        string `json:"role"`
	SampleLines string `json:"sample_lines"`
}

// VariantMatch represents one sibling occurrence found during variant analysis.
type VariantMatch struct {
	File               string    `json:"file"`
	Line               int       `json:"line"`
	EnclosingSymbol    string    `json:"enclosing_symbol"`
	MatchedText        string    `json:"matched_text"`
	Snippet            string    `json:"snippet"`
	HasLocalSafeguard  bool      `json:"has_local_safeguard"`
	SafeguardDetail    string    `json:"safeguard_detail,omitempty"`
	ReachableFromRoute bool      `json:"reachable_from_route"`
	EntryRoute         string    `json:"entry_route,omitempty"`
	Hops               []CallHop `json:"hops,omitempty"`
}

// CallGraphVariantResult aggregates global security filters, multi-file call chains, and variant matches.
type CallGraphVariantResult struct {
	RepoName           string           `json:"repo_name"`
	DurationMs         int64            `json:"duration_ms"`
	SymbolsIndexed     int              `json:"symbols_indexed"`
	GlobalAuthFiles    []GlobalAuthFile `json:"global_auth_files"`
	CallChains         []CallChainTrace `json:"call_chains"`
	ReachableChains    int              `json:"reachable_chains"`
	VariantQuery       string           `json:"variant_query,omitempty"`
	VariantMatches     []VariantMatch   `json:"variant_matches"`
	UnprotectedVariants int             `json:"unprotected_variants"`
}

type indexedSymbol struct {
	id        string
	name      string
	file      string
	startLine int
	endLine   int
	route     string
	authGuard string
	bodyLower string
	bodyRaw   string
}

var (
	reJavaFuncDef = regexp.MustCompile(`^\s*(?:public|protected|private)\s+(?:static\s+)?(?:final\s+)?[\w<>\[\], ?]+\s+([a-zA-Z_]\w*)\s*\(`)
	reGoFuncDef   = regexp.MustCompile(`^\s*func\s+(?:\([^)]+\)\s+)?([a-zA-Z_]\w*)\s*\(`)
	rePyFuncDef   = regexp.MustCompile(`^\s*(?:async\s+)?def\s+([a-zA-Z_]\w*)\s*\(`)
	rePHPFuncDef  = regexp.MustCompile(`^\s*(?:public|protected|private)?\s*(?:static\s+)?function\s+([a-zA-Z_]\w*)\s*\(`)
	reJSFuncDef   = regexp.MustCompile(`^\s*(?:export\s+)?(?:async\s+)?function\s+([a-zA-Z_]\w*)\s*\(`)

	reLocalSafeguard = regexp.MustCompile(`(?i)(getCanonicalPath|filepath\.Clean|path\.normalize|os\.path\.realpath|PreparedStatement|whitelist|allowlist|@PreAuthorize|@RequiresPermissions|validatePath|sanitize|escapeHtml|isSafe|SafeLoader)`)
	reAuthConfigFile = regexp.MustCompile(`(?i)(security|shiro|interceptor|filter|middleware|auth|jwt|cors|guard|rbac)`)
)

// VariantPresets maps user-friendly preset IDs to deterministic code search patterns.
var VariantPresets = map[string]struct {
	Label   string
	Pattern string
}{
	"mybatis_dollar": {
		Label:   "MyBatis 动态拼接 ${...} 变体",
		Pattern: `\$\{[a-zA-Z0-9_.\[\]]+\}`,
	},
	"file_io_path": {
		Label:   "文件读取 / 下载 / 解压路径变体",
		Pattern: `(?i)\b(?:FileInputStream|Paths\.get|ZipInputStream|getNextEntry|file_get_contents|move_uploaded_file|send_file|res\.sendFile|os\.ReadFile)\s*\(`,
	},
	"exec_expr": {
		Label:   "命令执行 / 表达式求值变体",
		Pattern: `(?i)\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|parseExpression|Ognl\.getValue|shell_exec|passthru|os\.system|subprocess\.|child_process\.exec)\s*\(`,
	},
	"deser_parse": {
		Label:   "反序列化 / 动态对象解析变体",
		Pattern: `(?i)\b(?:ObjectInputStream|readObject|JSON\.parseObject|new\s+Yaml\s*\(\)\.load|unserialize|pickle\.loads|yaml\.load)\s*\(`,
	},
	"ssrf_fetch": {
		Label:   "服务端出站 HTTP 请求变体",
		Pattern: `(?i)\b(?:openConnection|RestTemplate|curl_exec|requests\.(?:get|post)|urllib\.request\.urlopen|http\.(?:Get|Post|NewRequest)|axios\.(?:get|post))\s*\(`,
	},
	"anon_route": {
		Label:   "显式匿名放行 / 白名单配置变体",
		Pattern: `(?i)(?:@Anonymous|@PermitAll|permitAll\(\)|anon["']?\s*\)|AllowAnonymous)`,
	},
}

// RunCallGraphAndVariantAudit builds a cross-file caller graph, indexes global auth/filter
// files (for Skeptic refutation), traces multi-file route-to-sink paths, and runs variant analysis.
func RunCallGraphAndVariantAudit(req CallGraphVariantRequest) (*CallGraphVariantResult, error) {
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

	// First run baseline static audit so we get exact sinks & routes
	baseAudit, err := RunCodeAudit(CodeAuditRequest{
		AuditRoot: req.AuditRoot,
		RepoPath:  req.RepoPath,
		MaxFiles:  maxFiles,
	})
	if err != nil {
		return nil, err
	}

	res := &CallGraphVariantResult{
		RepoName:        filepath.Base(targetDir),
		GlobalAuthFiles: []GlobalAuthFile{},
		CallChains:      []CallChainTrace{},
		VariantMatches:  []VariantMatch{},
	}

	// Compile optional variant regex safely
	var variantRe *regexp.Regexp
	queryText := strings.TrimSpace(req.VariantPattern)
	if queryText == "" && strings.TrimSpace(req.VariantPreset) != "" {
		if p, ok := VariantPresets[strings.TrimSpace(req.VariantPreset)]; ok {
			queryText = p.Pattern
			res.VariantQuery = p.Label + " (" + p.Pattern + ")"
		}
	} else if queryText != "" {
		res.VariantQuery = queryText
	}
	if queryText != "" {
		var cerr error
		variantRe, cerr = regexp.Compile(queryText)
		if cerr != nil {
			// Fall back to literal match if user typed a raw function name with punctuation
			variantRe = regexp.MustCompile(regexp.QuoteMeta(queryText))
		}
	}

	// Index symbols, file lines, and global auth config files
	symbols := make([]*indexedSymbol, 0, 512)
	symbolsByFile := map[string][]*indexedSymbol{}
	fileLinesCache := map[string][]string{}
	filesScanned := 0

	_ = filepath.WalkDir(targetDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if skipAuditDirs[d.Name()] && path != targetDir {
				return filepath.SkipDir
			}
			return nil
		}
		if filesScanned >= maxFiles {
			return filepath.SkipAll
		}
		rel, _ := filepath.Rel(targetDir, path)
		ext := strings.ToLower(filepath.Ext(d.Name()))
		lang, ok := auditExtLang[ext]
		if !ok {
			return nil
		}
		lrel := strings.ToLower(rel)
		if strings.Contains(lrel, "_test.") || strings.Contains(lrel, "/test/") || strings.Contains(lrel, ".spec.") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() > 512*1024 {
			return nil
		}
		lines, err := readFileLines(path, 3500)
		if err != nil {
			return nil
		}
		filesScanned++
		fileLinesCache[rel] = lines

		// Discover global auth/filter/middleware files for the Skeptic verification phase
		if reAuthConfigFile.MatchString(d.Name()) && len(res.GlobalAuthFiles) < 20 {
			role := "全局鉴权/过滤器配置"
			if strings.Contains(strings.ToLower(d.Name()), "shiro") || strings.Contains(strings.ToLower(d.Name()), "security") {
				role = "核心安全框架配置（核查全局放行白名单与认证链）"
			} else if strings.Contains(strings.ToLower(d.Name()), "interceptor") || strings.Contains(strings.ToLower(d.Name()), "filter") || strings.Contains(strings.ToLower(d.Name()), "middleware") {
				role = "请求拦截器/中间件（证伪未鉴权假设必读）"
			}
			sampleEnd := min(len(lines), 18)
			res.GlobalAuthFiles = append(res.GlobalAuthFiles, GlobalAuthFile{
				File:        rel,
				Role:        role,
				SampleLines: report.MaskSensitivePII(strings.Join(lines[:sampleEnd], "\n")),
			})
		}

		// Extract function/method definitions with approximate line spans
		fileSyms := extractSymbolsFromFile(rel, lang, lines)
		if len(fileSyms) > 0 {
			symbols = append(symbols, fileSyms...)
			symbolsByFile[rel] = fileSyms
		}
		return nil
	})

	// Attach route/auth annotations to enclosing or immediately following symbols
	for _, rt := range baseAudit.Routes {
		for _, sym := range symbolsByFile[rt.File] {
			if sym.startLine >= rt.Line && sym.startLine <= rt.Line+6 {
				sym.route = rt.Method + " " + rt.Route
				sym.authGuard = rt.AuthGuard
				break
			}
		}
	}

	// Build reverse caller map: calleeName -> list of caller symbols
	// Filter out super generic names (get/set/toString/run/init/main) to prevent noisy false edges.
	callersByName := map[string][]*indexedSymbol{}
	symNames := map[string]struct{}{}
	for _, s := range symbols {
		if len(s.name) >= 4 && !isNoisySymbolName(s.name) {
			symNames[s.name] = struct{}{}
		}
	}
	for _, caller := range symbols {
		for _, token := range extractInvokedNames(caller.bodyRaw) {
			if token == caller.name {
				continue
			}
			if _, known := symNames[token]; known {
				callersByName[token] = append(callersByName[token], caller)
			}
		}
	}

	findEnclosing := func(file string, line int) *indexedSymbol {
		list := symbolsByFile[file]
		var best *indexedSymbol
		for _, s := range list {
			if line >= s.startLine && line <= s.endLine {
				best = s
			}
		}
		return best
	}

	traceBack := func(startSym *indexedSymbol, leafFile string, leafLine int) (hops []CallHop, reachable bool, entryRoute, entryAuth string) {
		if startSym == nil {
			return []CallHop{{Symbol: filepath.Base(leafFile), File: leafFile, Line: leafLine}}, false, "", ""
		}
		// BFS up to depth 4 looking for a symbol with a Route annotation
		type qNode struct {
			sym  *indexedSymbol
			path []*indexedSymbol
		}
		queue := []qNode{{sym: startSym, path: []*indexedSymbol{startSym}}}
		visited := map[string]bool{startSym.id: true}
		bestPath := []*indexedSymbol{startSym}

		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			if cur.sym.route != "" {
				bestPath = cur.path
				reachable = true
				entryRoute = cur.sym.route
				entryAuth = cur.sym.authGuard
				break
			}
			if len(cur.path) > len(bestPath) {
				bestPath = cur.path
			}
			if len(cur.path) >= 4 {
				continue
			}
			for _, caller := range callersByName[cur.sym.name] {
				if visited[caller.id] {
					continue
				}
				visited[caller.id] = true
				nextPath := append([]*indexedSymbol(nil), cur.path...)
				nextPath = append(nextPath, caller)
				queue = append(queue, qNode{sym: caller, path: nextPath})
			}
		}

		// Reverse bestPath so order is Entry -> ... -> Sink
		hops = make([]CallHop, 0, len(bestPath))
		for i := len(bestPath) - 1; i >= 0; i-- {
			s := bestPath[i]
			line := s.startLine
			if i == 0 {
				line = leafLine
			}
			hops = append(hops, CallHop{
				Symbol:    s.name,
				File:      s.file,
				Line:      line,
				Route:     s.route,
				AuthGuard: s.authGuard,
			})
		}
		return hops, reachable, entryRoute, entryAuth
	}

	// Trace cross-file caller chains for top sinks
	for i, sink := range baseAudit.Sinks {
		if i >= 80 {
			break
		}
		enclosing := findEnclosing(sink.File, sink.Line)
		hops, reachable, entryRoute, entryAuth := traceBack(enclosing, sink.File, sink.Line)
		if reachable {
			res.ReachableChains++
		}
		res.CallChains = append(res.CallChains, CallChainTrace{
			SinkID:             sink.ID,
			Category:           sink.Category,
			SeverityHint:       sink.SeverityHint,
			CWE:                sink.CWE,
			Title:              sink.Title,
			SinkFile:           sink.File,
			SinkLine:           sink.Line,
			SinkSnippet:        sink.CodeSnippet,
			ReachableFromRoute: reachable,
			EntryRoute:         entryRoute,
			EntryAuthGuard:     entryAuth,
			Hops:               hops,
			AuditGuide:         sink.AuditGuide,
		})
	}

	// Sort call chains: route-reachable first, then critical -> high -> medium
	sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2}
	sort.Slice(res.CallChains, func(i, j int) bool {
		if res.CallChains[i].ReachableFromRoute != res.CallChains[j].ReachableFromRoute {
			return res.CallChains[i].ReachableFromRoute
		}
		if sevRank[res.CallChains[i].SeverityHint] != sevRank[res.CallChains[j].SeverityHint] {
			return sevRank[res.CallChains[i].SeverityHint] < sevRank[res.CallChains[j].SeverityHint]
		}
		return res.CallChains[i].SinkFile < res.CallChains[j].SinkFile
	})

	// Run Variant Analysis if requested
	if variantRe != nil {
		sortedFiles := make([]string, 0, len(fileLinesCache))
		for f := range fileLinesCache {
			sortedFiles = append(sortedFiles, f)
		}
		sort.Strings(sortedFiles)
		for _, rel := range sortedFiles {
			if len(res.VariantMatches) >= 120 {
				break
			}
			lines := fileLinesCache[rel]
			for idx, line := range lines {
				if len(res.VariantMatches) >= 120 {
					break
				}
				trimmed := strings.TrimSpace(line)
				if trimmed == "" || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "*") {
					continue
				}
				if m := variantRe.FindString(line); m != "" {
					lineNo := idx + 1
					enclosing := findEnclosing(rel, lineNo)
					hops, reachable, entryRoute, _ := traceBack(enclosing, rel, lineNo)

					// Inspect local safeguard strictly inside enclosing function (never bleed into neighbor functions)
					winStart := max(0, idx-10)
					winEnd := min(len(lines)-1, idx+10)
					if enclosing != nil {
						winStart = max(0, enclosing.startLine-1)
						winEnd = min(len(lines)-1, enclosing.endLine-1)
					}
					window := strings.Join(lines[winStart:winEnd+1], "\n")
					guardMatch := reLocalSafeguard.FindString(window)
					hasGuard := guardMatch != ""
					if !hasGuard {
						res.UnprotectedVariants++
					}
					symName := "(file scope)"
					if enclosing != nil {
						symName = enclosing.name
					}
					res.VariantMatches = append(res.VariantMatches, VariantMatch{
						File:               rel,
						Line:               lineNo,
						EnclosingSymbol:    symName,
						MatchedText:        report.MaskSensitivePII(clipForBreaker(m, 120)),
						Snippet:            report.MaskSensitivePII(clipCodeContext(lines, idx, 2)),
						HasLocalSafeguard:  hasGuard,
						SafeguardDetail:    guardMatch,
						ReachableFromRoute: reachable,
						EntryRoute:         entryRoute,
						Hops:               hops,
					})
				}
			}
		}
		// Sort variants: unprotected & route-reachable first
		sort.Slice(res.VariantMatches, func(i, j int) bool {
			if res.VariantMatches[i].HasLocalSafeguard != res.VariantMatches[j].HasLocalSafeguard {
				return !res.VariantMatches[i].HasLocalSafeguard
			}
			if res.VariantMatches[i].ReachableFromRoute != res.VariantMatches[j].ReachableFromRoute {
				return res.VariantMatches[i].ReachableFromRoute
			}
			return res.VariantMatches[i].File < res.VariantMatches[j].File
		})
	}

	res.SymbolsIndexed = len(symbols)
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

func extractSymbolsFromFile(rel, lang string, lines []string) []*indexedSymbol {
	var re *regexp.Regexp
	switch lang {
	case "Java", "Kotlin":
		re = reJavaFuncDef
	case "Go":
		re = reGoFuncDef
	case "Python":
		re = rePyFuncDef
	case "PHP":
		re = rePHPFuncDef
	case "JavaScript", "TypeScript":
		re = reJSFuncDef
	default:
		return nil
	}
	found := make([]*indexedSymbol, 0, 16)
	for i, line := range lines {
		if m := re.FindStringSubmatch(line); len(m) >= 2 {
			name := m[1]
			found = append(found, &indexedSymbol{
				id:        fmt.Sprintf("%s:%d:%s", rel, i+1, name),
				name:      name,
				file:      rel,
				startLine: i + 1,
			})
		}
	}
	for i, s := range found {
		end := len(lines)
		if i+1 < len(found) {
			end = found[i+1].startLine - 1
		}
		if end-s.startLine > 160 {
			end = s.startLine + 160
		}
		if end < s.startLine {
			end = s.startLine
		}
		s.endLine = end
		body := strings.Join(lines[s.startLine-1:end], "\n")
		s.bodyRaw = body
		s.bodyLower = strings.ToLower(body)
	}
	return found
}

var reCallToken = regexp.MustCompile(`\b([a-zA-Z_][a-zA-Z0-9_]{3,40})\s*\(`)

func extractInvokedNames(body string) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, 16)
	for _, m := range reCallToken.FindAllStringSubmatch(body, 200) {
		tok := m[1]
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	return out
}

func isNoisySymbolName(name string) bool {
	switch strings.ToLower(name) {
	case "main", "init", "tostring", "equals", "hashcode", "close", "open", "read", "write", "size", "length", "empty", "string", "error", "debug", "info", "warn", "print", "printf", "println", "format", "append", "split", "trim", "index", "count", "clone", "start", "stop":
		return true
	}
	return false
}
