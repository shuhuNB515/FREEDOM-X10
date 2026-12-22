package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/report"
)

type autoPilotWebRequest struct {
	TargetURL      string `json:"target_url"`
	OrgName        string `json:"org_name"`
	Platform       string `json:"platform"`
	IncludePassive *bool  `json:"include_passive"`
	IncludeSearch  *bool  `json:"include_search"`
	ExtraNote      string `json:"extra_note"`
}

type autoPilotCNVDRequest struct {
	RepoPath       string `json:"repo_path"`
	ProductName    string `json:"product_name"`
	ProductVersion string `json:"product_version"`
	ExtraNote      string `json:"extra_note"`
}

type autoPilotTaskDraft struct {
	Name            string                `json:"name"`
	Description     string                `json:"description"`
	Goal            string                `json:"goal"`
	Platform        string                `json:"platform"`
	RootDomain      string                `json:"root_domain,omitempty"`
	InterceptRules  []autoPilotScopeRule  `json:"intercept_rules"`
	TargetGate      bool                  `json:"target_gate"`
	CoverageEnabled bool                  `json:"coverage_enabled"`
}

type autoPilotScopeRule struct {
	Action  string `json:"action"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
	Enabled bool   `json:"enabled"`
}

// POST /api/workbench/autopilot/prepare-web
// Runs the full deterministic zero-LLM pre-flight (scoped passive recon -> L0-L3 host triage ->
// 30+ product fingerprints -> JS/chunk high-risk API extraction -> anonymous read-only baseline diff)
// and compiles a ready-to-launch autonomous AI task payload in one call.
func (s *Server) workbenchAutoPilotPrepareWeb(w http.ResponseWriter, r *http.Request) {
	var req autoPilotWebRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	target := strings.TrimSpace(req.TargetURL)
	if target == "" {
		writeErr(w, http.StatusBadRequest, "请输入已授权的目标域名或 URL")
		return
	}

	incPassive := req.IncludePassive == nil || *req.IncludePassive
	incSearch := req.IncludeSearch != nil && *req.IncludeSearch

	ctx, cancel := context.WithTimeout(r.Context(), 70*time.Second)
	defer cancel()

	// Pre-flight uses direct read-only TLS (avoids MITM proxy EOF on Fake-IP/TLS)
	surface, err := agent.RunSurfaceScan(ctx, agent.SurfaceScanRequest{
		TargetURL:         target,
		IncludePassive:    incPassive,
		IncludeSearch:     incSearch,
		MaxHostsToProbe:   12,
		MaxScriptsPerHost: 10,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// Automatically run read-only anonymous baseline check on top 10 prioritized APIs
	var diffRes *agent.AuthDiffMatrixResult
	if len(surface.Endpoints) > 0 {
		topURLs := make([]string, 0, 10)
		for _, ep := range surface.Endpoints {
			if len(topURLs) >= 10 {
				break
			}
			topURLs = append(topURLs, ep.URL)
		}
		diffCtx, diffCancel := context.WithTimeout(ctx, 25*time.Second)
		diffRes, _ = agent.RunAuthDiffMatrix(diffCtx, agent.AuthDiffMatrixRequest{
			RootDomain: surface.RootDomain,
			URLs:       topURLs,
			Profiles:   map[string]map[string]string{},
		})
		diffCancel()
	}

	draft := buildAutoPilotWebDraft(req, surface, diffRes)
	hitCount := 0
	if diffRes != nil {
		for _, ep := range diffRes.Endpoints {
			if len(ep.Signals) > 0 {
				hitCount++
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"summary": map[string]any{
			"root_domain":        surface.RootDomain,
			"duration_ms":        surface.DurationMs,
			"passive_subdomains": len(surface.PassiveSubdomains),
			"hosts_probed":       len(surface.Hosts),
			"fingerprints":       len(surface.Fingerprints),
			"endpoints":          len(surface.Endpoints),
			"async_chunks":       surface.AsyncChunksFetched,
			"source_maps":        len(surface.SourceMaps),
			"nuclei_tags":        surface.RecommendedNucleiTags,
			"unauth_signal_hits": hitCount,
		},
		"task_draft": draft,
	})
}

func buildAutoPilotWebDraft(req autoPilotWebRequest, surface *agent.SurfaceScanResult, diffRes *agent.AuthDiffMatrixResult) autoPilotTaskDraft {
	root := surface.RootDomain
	org := strings.TrimSpace(req.OrgName)
	if org == "" {
		org = root
	}
	reqPlat := report.NormalizeReportPlatform(req.Platform)
	resolvedPlat := report.ResolveReportPlatform(reqPlat, root, org, req.ExtraNote)

	var fpLines []string
	genericCount := 0
	for _, fp := range surface.Fingerprints {
		tag := ""
		if fp.GenericCandidate {
			tag = " [★CNVD/通用型组件候选]"
			genericCount++
		}
		ver := ""
		if fp.VersionHint != "" {
			ver = " v" + fp.VersionHint
		}
		fpLines = append(fpLines, fmt.Sprintf("- %s%s (%s)%s · 特征: %s", fp.Product, ver, fp.Category, tag, fp.Evidence))
	}

	var hostLines []string
	for _, h := range surface.Hosts {
		if h.Tier == "L0" {
			continue
		}
		hostLines = append(hostLines, fmt.Sprintf("- [%s] %s (HTTP %d, title=%q, JS=%d, API=%d) — %s", h.Tier, h.URL, h.Status, h.Title, h.ScriptsCount, h.APIsCount, h.TierReason))
	}

	var epLines []string
	for i, ep := range surface.Endpoints {
		if i >= 25 {
			break
		}
		epLines = append(epLines, fmt.Sprintf("- [评分:%d | %s] %s → %s", ep.PriorityScore, strings.Join(ep.RiskTags, ","), ep.URL, ep.AuditHint))
	}

	var hitLines []string
	if diffRes != nil {
		for _, ep := range diffRes.Endpoints {
			if len(ep.Signals) == 0 {
				continue
			}
			snippet := ""
			if len(ep.Outcomes) > 0 {
				snippet = ep.Outcomes[0].MaskedSnippet
			}
			hitLines = append(hitLines, fmt.Sprintf("- [命中 %s] %s · 匿名响应脱敏摘要: %s", strings.Join(ep.Signals, "/"), ep.URL, snippet))
		}
	}

	// Keep Goal concise, direct, and action-oriented so Goal Decomposer reliably emits set_goals
	// and Workers execute immediately instead of stalling on parameter confirmation.
	// Detailed pre-flight intelligence goes cleanly into Description (also read by Planner/Worker).
	cleanTarget := strings.TrimSpace(req.TargetURL)
	if !strings.HasPrefix(strings.ToLower(cleanTarget), "http://") && !strings.HasPrefix(strings.ToLower(cleanTarget), "https://") {
		cleanTarget = "https://" + root
	}

	var goal strings.Builder
	fmt.Fprintf(&goal, "对已授权目标 %s （主域 %s 及其自有子域）立即执行黑盒安全评估并产出可复现的高价值漏洞（报告标准：%s）。\n", cleanTarget, root, resolvedPlat.LabelZH())
	goal.WriteString("直接调用工具执行，无需等待人工确认参数：\n")
	goal.WriteString("1. 用 passive_scope_recon / subfinder+httpx 盘点活跃业务子域，用 js_surface_extract / katana / ffuf / arjun 挖掘深层接口与参数。\n")
	if len(surface.RecommendedNucleiTags) > 0 {
		fmt.Fprintf(&goal, "2. 结合前置指纹运行 nuclei 定向标签（%s）并测试未授权、越权、认证/SSO、文件读写与参数注入（WebFetch + auth_diff_probe，禁用 curl）。\n", strings.Join(surface.RecommendedNucleiTags, ","))
	} else {
		goal.WriteString("2. 重点测试未授权、越权、认证/SSO、文件读写/导出、业务参数注入/SSRF 与高危组件（nuclei/dalfox/WebFetch/auth_diff_probe，禁用 curl）。\n")
	}
	goal.WriteString("3. 严格锁面在 " + root + " 及其子域，严禁政军域与关联企业；过滤零危害噪声（身份证泄露须 >3 条有效 18 位号）。")
	if strings.TrimSpace(req.ExtraNote) != "" {
		fmt.Fprintf(&goal, "\n4. 补充重点：%s", strings.TrimSpace(req.ExtraNote))
	}

	var desc strings.Builder
	fmt.Fprintf(&desc, "FREEDOM-X10 Web 黑盒全自动评估 · 主域 %s · 报告标准 %s · 前置发现 %d 主机 / %d 组件(%d 通用候选) / %d 接口 / %d 异步Chunk / %d SourceMap / %d 匿名信号\n",
		root, resolvedPlat.LabelZH(), len(surface.Hosts), len(surface.Fingerprints), genericCount, len(surface.Endpoints), surface.AsyncChunksFetched, len(surface.SourceMaps), len(hitLines))
	if len(surface.RecommendedNucleiTags) > 0 || surface.SuggestedNucleiCmd != "" {
		fmt.Fprintf(&desc, "\n[推荐定向 Nuclei 标签与命令]\n- Tags: %s\n- Command: %s\n", strings.Join(surface.RecommendedNucleiTags, ", "), surface.SuggestedNucleiCmd)
	}
	if len(surface.SourceMaps) > 0 {
		var smLines []string
		for _, sm := range surface.SourceMaps {
			smLines = append(smLines, fmt.Sprintf("- %s (%d 源文件, %dB · 样本: %s)", sm.MapURL, sm.SourceCount, sm.Bytes, strings.Join(sm.SampleSources, ", ")))
		}
		desc.WriteString("\n[已暴露前端 SourceMap (.js.map)]\n" + strings.Join(smLines, "\n") + "\n")
	}
	if len(surface.APIBasePrefixes) > 0 {
		fmt.Fprintf(&desc, "\n[前端 API 前缀] %s\n", strings.Join(surface.APIBasePrefixes, ", "))
	}
	if len(surface.ParamHints) > 0 {
		fmt.Fprintf(&desc, "\n[高频敏感业务参数线索] %s\n", strings.Join(surface.ParamHints, ", "))
	}
	if len(hitLines) > 0 {
		desc.WriteString("\n[前置匿名差分命中]\n" + strings.Join(hitLines, "\n") + "\n")
	}
	if len(fpLines) > 0 {
		desc.WriteString("\n[已识别产品/组件指纹]\n" + strings.Join(fpLines, "\n") + "\n")
	}
	if len(hostLines) > 0 {
		desc.WriteString("\n[L3/L2 活跃业务主机]\n" + strings.Join(hostLines, "\n") + "\n")
	}
	if len(surface.PassiveSubdomains) > 0 {
		capSub := surface.PassiveSubdomains
		if len(capSub) > 50 {
			capSub = capSub[:50]
		}
		fmt.Fprintf(&desc, "\n[同域被动子域样本(%d个 · 已按业务优先级置顶)] %s\n", len(surface.PassiveSubdomains), strings.Join(capSub, ", "))
	}
	if len(epLines) > 0 {
		desc.WriteString("\n[高危语义 API 清单]\n" + strings.Join(epLines, "\n") + "\n")
	}

	ruleKind := "domain_suffix"
	if u, err := url.Parse("https://" + root); err == nil {
		h := u.Hostname()
		if isIPv4String(h) {
			ruleKind = "exact_ip"
		}
	}

	name := fmt.Sprintf("[全自动] %s (%s)", org, root)

	return autoPilotTaskDraft{
		Name:        name,
		Description: desc.String(),
		Goal:        goal.String(),
		Platform:    string(resolvedPlat),
		RootDomain:  root,
		InterceptRules: []autoPilotScopeRule{
			{
				Action:  "allow",
				Kind:    ruleKind,
				Pattern: root,
				Note:    "FREEDOM-X10 全自动授权范围锁面",
				Enabled: true,
			},
		},
		TargetGate:      true,
		CoverageEnabled: true,
	}
}

// POST /api/workbench/autopilot/prepare-cnvd
// Runs deterministic zero-LLM CNVD source-code indexing (Route×Auth + 8-class Sinks +
// Cross-File Call Chains + Global Auth Filter Discovery + Recent Git Diff)
// and compiles a dual-stage (Auditor + Skeptic) autonomous CNVD review task.
func (s *Server) workbenchAutoPilotPrepareCNVD(w http.ResponseWriter, r *http.Request) {
	var req autoPilotCNVDRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.RepoPath) == "" {
		writeErr(w, http.StatusBadRequest, "请选择待审计的本地开源或授权源码仓库")
		return
	}
	auditRoot := workbenchAuditRoot()
	res, err := agent.RunCodeAudit(agent.CodeAuditRequest{
		AuditRoot: auditRoot,
		RepoPath:  req.RepoPath,
		MaxFiles:  2500,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	// Automatically enrich with Cross-File Call Graph + Global Auth Filters + Git Diff (0 LLM tokens)
	cgRes, _ := agent.RunCallGraphAndVariantAudit(agent.CallGraphVariantRequest{
		AuditRoot: auditRoot,
		RepoPath:  req.RepoPath,
		MaxFiles:  2500,
	})
	diffCtx, diffCancel := context.WithTimeout(r.Context(), 15*time.Second)
	diffRes, _ := agent.RunGitDiffAudit(diffCtx, agent.GitDiffAuditRequest{
		AuditRoot: auditRoot,
		RepoPath:  req.RepoPath,
		LastN:     10,
	})
	diffCancel()

	draft := buildAutoPilotCNVDDraft(req, auditRoot, res, cgRes, diffRes)
	reachableChains := 0
	globalAuthCount := 0
	if cgRes != nil {
		reachableChains = cgRes.ReachableChains
		globalAuthCount = len(cgRes.GlobalAuthFiles)
	}
	diffFindings := 0
	if diffRes != nil {
		diffFindings = len(diffRes.Findings)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"summary": map[string]any{
			"repo_name":         res.RepoName,
			"duration_ms":       res.DurationMs,
			"files_scanned":     res.FilesScanned,
			"frameworks":        res.Frameworks,
			"unauth_routes":     res.UnauthRoutes,
			"total_sinks":       len(res.Sinks),
			"sink_counts":       res.SinkCounts,
			"reachable_chains":  reachableChains,
			"global_auth_files": globalAuthCount,
			"git_diff_findings": diffFindings,
		},
		"task_draft": draft,
	})
}

func buildAutoPilotCNVDDraft(req autoPilotCNVDRequest, auditRoot string, res *agent.CodeAuditResult, cgRes *agent.CallGraphVariantResult, diffRes *agent.GitDiffAuditResult) autoPilotTaskDraft {
	product := strings.TrimSpace(req.ProductName)
	if product == "" {
		product = res.RepoName
	}
	ver := strings.TrimSpace(req.ProductVersion)
	repoDir := strings.TrimRight(auditRoot, "/") + "/" + res.RepoName

	var routeLines []string
	for _, rt := range res.Routes {
		if !rt.NeedsAuthReview {
			continue
		}
		if len(routeLines) >= 15 {
			break
		}
		routeLines = append(routeLines, fmt.Sprintf("- [%s] `%s` (%s:%d · auth=%s)", rt.Method, rt.Route, rt.File, rt.Line, rt.AuthGuard))
	}

	var chainLines []string
	if cgRes != nil {
		for _, ch := range cgRes.CallChains {
			if len(chainLines) >= 12 {
				break
			}
			var hopStrs []string
			for _, hp := range ch.Hops {
				label := fmt.Sprintf("%s@%s:%d", hp.Symbol, hp.File, hp.Line)
				if hp.Route != "" {
					label = fmt.Sprintf("[%s] %s", hp.Route, label)
				}
				hopStrs = append(hopStrs, label)
			}
			reachTag := "未关联到入口路由"
			if ch.ReachableFromRoute {
				reachTag = fmt.Sprintf("★路由直达 (%s, auth=%s)", ch.EntryRoute, ch.EntryAuthGuard)
			}
			chainLines = append(chainLines, fmt.Sprintf("- [%s | %s | %s] %s\n  调用链: %s",
				strings.ToUpper(ch.SeverityHint), ch.CWE, reachTag, ch.Title, strings.Join(hopStrs, " → ")))
		}
	}

	var diffLines []string
	if diffRes != nil && diffRes.IsGitRepo {
		for i, df := range diffRes.Findings {
			if i >= 12 {
				break
			}
			diffLines = append(diffLines, fmt.Sprintf("- [%s | %s] %s @ `%s:%d` — `%s`",
				strings.ToUpper(df.SeverityHint), df.Kind, df.Title, df.File, df.Line, df.AddedLine))
		}
	}

	var authFilterLines []string
	if cgRes != nil {
		for i, gf := range cgRes.GlobalAuthFiles {
			if i >= 10 {
				break
			}
			authFilterLines = append(authFilterLines, fmt.Sprintf("- `%s` — %s", gf.File, gf.Role))
		}
	}

	var sinkLines []string
	for i, sk := range res.Sinks {
		if i >= 20 {
			break
		}
		sinkLines = append(sinkLines, fmt.Sprintf("- [%s | %s | %s] %s @ `%s:%d` — %s",
			strings.ToUpper(sk.SeverityHint), sk.CWE, sk.Category, sk.Title, sk.File, sk.Line, sk.AuditGuide))
	}

	var goal strings.Builder
	fmt.Fprintf(&goal, "对只读源码仓库 %s （产品：%s%s）执行 CNVD 通用型白盒代码审计并输出可复现的真实漏洞与修复补丁。\n",
		repoDir, product, func() string {
			if ver != "" {
				return " " + ver
			}
			return ""
		}())
	goal.WriteString("直接开始静态阅读与调用链追踪，无需等待人工确认（注意：源码位于沙箱只读挂载路径 " + repoDir + "，请使用 Bash 执行 rg/grep/nl -ba/sed/git/python3 查阅源码，勿用仅限 /workspace 的 Read 工具）：\n")
	goal.WriteString("1. 优先沿 Description 中的 Git 增量变更、跨文件路由直达调用链与 8 类高危 Sink 追踪完整数据流，并在全仓扩展检索同源变体（Variant Analysis）。\n")
	goal.WriteString("2. 证伪员强制核验（Skeptic）：报告前必读全局鉴权/过滤配置与参数校验逻辑，凡被全局拦截或白名单/预编译阻断的一律淘汰。\n")
	goal.WriteString("3. 仅记录逻辑完全闭环的真实通用型漏洞，标注精确版本号、文件:行号调用链与代码级 Patch（CNVD 标准）。")
	if strings.TrimSpace(req.ExtraNote) != "" {
		fmt.Fprintf(&goal, "\n4. 补充重点：%s", strings.TrimSpace(req.ExtraNote))
	}

	var desc strings.Builder
	fmt.Fprintf(&desc, "CNVD 通用型白盒深度审计 · 仓库：%s · 源码路径：%s · 扫描 %d 文件 · 框架：%s · 清单：%s\n",
		res.RepoName, repoDir, res.FilesScanned,
		func() string {
			if len(res.Frameworks) == 0 {
				return "通用代码库"
			}
			return strings.Join(res.Frameworks, ", ")
		}(),
		func() string {
			if len(res.Manifests) == 0 {
				return "核查根目录版本文件"
			}
			return strings.Join(res.Manifests, ", ")
		}())
	if len(diffLines) > 0 {
		fmt.Fprintf(&desc, "\n[Git Diff 增量变更 %s]\n%s\n", diffRes.DiffRange, strings.Join(diffLines, "\n"))
	}
	if len(chainLines) > 0 {
		desc.WriteString("\n[跨文件调用链 Entry->Sink]\n" + strings.Join(chainLines, "\n") + "\n")
	}
	if len(routeLines) > 0 {
		desc.WriteString("\n[疑似未鉴权敏感路由]\n" + strings.Join(routeLines, "\n") + "\n")
	}
	if len(sinkLines) > 0 {
		desc.WriteString("\n[CNVD 8类高危 Sink Top20]\n" + strings.Join(sinkLines, "\n") + "\n")
	}
	if len(authFilterLines) > 0 {
		desc.WriteString("\n[Skeptic 必读全局鉴权/过滤文件]\n" + strings.Join(authFilterLines, "\n") + "\n")
	}

	name := fmt.Sprintf("[CNVD全自动深度审计] %s%s", product, func() string {
		if ver != "" {
			return " " + ver
		}
		return ""
	}())

	return autoPilotTaskDraft{
		Name:            name,
		Description:     desc.String(),
		Goal:            goal.String(),
		Platform:        string(report.PlatformCNVD),
		InterceptRules:  []autoPilotScopeRule{},
		TargetGate:      true,
		CoverageEnabled: false,
	}
}

func isIPv4String(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	return true
}
