package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestBuildAutoPilotWebDraft(t *testing.T) {
	surface := &agent.SurfaceScanResult{
		RootDomain: "demo.edu.cn",
		Hosts: []agent.TieredHost{
			{Host: "jw.demo.edu.cn", URL: "https://jw.demo.edu.cn", Status: 200, Title: "教务管理", Tier: "L3", TierReason: "核心业务", ScriptsCount: 4, APIsCount: 12},
			{Host: "static.demo.edu.cn", URL: "https://static.demo.edu.cn", Status: 404, Tier: "L0", TierReason: "404 跳过"},
		},
		Fingerprints: []agent.ProductFingerprint{
			{Product: "RuoYi (若依管理系统)", Category: "framework", GenericCandidate: true, Evidence: "body:ruoyi"},
		},
		Endpoints: []agent.SemanticAPIEndpoint{
			{URL: "https://jw.demo.edu.cn/api/student/export?id=1", RiskTags: []string{"FILE_IO", "IDOR_OBJ"}, PriorityScore: 75, AuditHint: "导出越权优先"},
		},
	}
	draft := buildAutoPilotWebDraft(autoPilotWebRequest{
		TargetURL: "https://jw.demo.edu.cn",
		OrgName:   "测试大学",
		Platform:  "auto",
	}, surface, nil)

	if draft.Platform != "edusrc" {
		t.Fatalf("expected edusrc auto-detect, got %q", draft.Platform)
	}
	if !strings.Contains(draft.Description, "RuoYi") || !strings.Contains(draft.Description, "student/export") {
		t.Fatalf("missing preflight intelligence in description:\n%s", draft.Description)
	}
	if strings.Contains(draft.Description, "static.demo.edu.cn") {
		t.Fatalf("expected L0 static host filtered out of active host list")
	}
	if len(draft.Goal) > 1000 {
		t.Fatalf("expected concise goal for Goal Decomposer, got %d bytes", len(draft.Goal))
	}
	if len(draft.InterceptRules) != 1 || draft.InterceptRules[0].Pattern != "demo.edu.cn" {
		t.Fatalf("unexpected intercept rules: %+v", draft.InterceptRules)
	}
}

func TestBuildAutoPilotCNVDDraft(t *testing.T) {
	audit := &agent.CodeAuditResult{
		RepoName:     "ruoyi-demo",
		FilesScanned: 120,
		Frameworks:   []string{"Spring Boot", "MyBatis"},
		Manifests:    []string{"pom.xml"},
		UnauthRoutes: 1,
		Routes: []agent.AuditRouteEntry{
			{File: "AdminController.java", Line: 22, Method: "GET", Route: "/admin/export", AuthGuard: "explicit_anonymous", NeedsAuthReview: true},
		},
		Sinks: []agent.AuditSinkFinding{
			{ID: "SINK-001", Category: "SQL_INJECTION", Title: "MyBatis ${}", SeverityHint: "critical", CWE: "CWE-89", File: "UserMapper.xml", Line: 14, AuditGuide: "检查 orderBy"},
		},
	}
	cg := &agent.CallGraphVariantResult{
		ReachableChains: 1,
		GlobalAuthFiles: []agent.GlobalAuthFile{
			{File: "SecurityConfig.java", Role: "核心安全框架配置"},
		},
		CallChains: []agent.CallChainTrace{
			{
				Category:           "SQL_INJECTION",
				SeverityHint:       "critical",
				CWE:                "CWE-89",
				Title:              "MyBatis ${}",
				ReachableFromRoute: true,
				EntryRoute:         "GET /admin/export",
				EntryAuthGuard:     "explicit_anonymous",
				Hops: []agent.CallHop{
					{Symbol: "export", File: "AdminController.java", Line: 22, Route: "GET /admin/export"},
					{Symbol: "list", File: "UserMapper.xml", Line: 14},
				},
			},
		},
	}
	diff := &agent.GitDiffAuditResult{
		IsGitRepo:    true,
		DiffRange:    "HEAD~5..HEAD",
		ChangedFiles: []string{"AdminController.java"},
		Findings: []agent.GitDiffFinding{
			{Kind: "NEW_ROUTE", SeverityHint: "high", Title: "新增路由 /admin/export", File: "AdminController.java", Line: 22, AddedLine: `@GetMapping("/admin/export")`},
		},
	}
	draft := buildAutoPilotCNVDDraft(autoPilotCNVDRequest{
		RepoPath:       "ruoyi-demo",
		ProductName:    "RuoYi Demo",
		ProductVersion: "v4.7.8",
	}, "/mnt/extra/audit_targets", audit, cg, diff)

	if draft.Platform != "cnvd" {
		t.Fatalf("expected cnvd platform, got %q", draft.Platform)
	}
	combined := draft.Goal + "\n" + draft.Description
	for _, needle := range []string{"/mnt/extra/audit_targets/ruoyi-demo", "Bash", "UserMapper.xml:14", "SecurityConfig.java", "HEAD~5..HEAD", "Skeptic", "路由直达"} {
		if !strings.Contains(combined, needle) {
			t.Fatalf("missing %q in enriched CNVD draft:\n%s", needle, combined)
		}
	}
	if len(draft.Goal) > 1000 {
		t.Fatalf("expected concise CNVD goal for Goal Decomposer, got %d bytes", len(draft.Goal))
	}
}
