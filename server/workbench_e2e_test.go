package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=tester@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=tester@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
	}
}

func makeValidIDCard(prefix17 string) string {
	weights := []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	checkChars := "10X98765432"
	sum := 0
	for i := 0; i < 17; i++ {
		sum += int(prefix17[i]-'0') * weights[i]
	}
	return prefix17 + string(checkChars[sum%11])
}

func TestWorkbenchHandlersEndToEnd(t *testing.T) {
	// 1) Local mock vulnerable web app for Surface Scan + Auth Diff + AutoPilot Web
	id1 := makeValidIDCard("11010519900101101")
	id2 := makeValidIDCard("11010519900101102")
	id3 := makeValidIDCard("11010519900101103")
	id4 := makeValidIDCard("11010519900101104")

	mockApp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(`<!doctype html><html><head><title>若依教务综合管理平台</title></head>
<body><div id="ruoyi-app">RuoYi-Vue</div><script src="/static/js/app.js"></script></body></html>`))
		case "/static/js/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`
				const api1 = "/api/student/export?deptId=101";
				const api2 = "/api/student/detail?id=2001";
				const api3 = "/api/admin/config";
				const api4 = "/api/small/sample";
			`))
		case "/api/student/export":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"rows": []map[string]string{
					{"name": "张三", "idCard": id1},
					{"name": "李四", "idCard": id2},
					{"name": "王五", "idCard": id3},
					{"name": "赵六", "idCard": id4},
				},
			})
		case "/api/small/sample":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"code": 0,
				"rows": []map[string]string{
					{"name": "张三", "idCard": id1},
					{"name": "李四", "idCard": id2},
				},
			})
		case "/api/student/detail":
			auth := r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			if auth == "" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"code":401,"msg":"请先登录"}`))
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"data":{"studentId":2001,"name":"李明","gpa":"3.92","phone":"13800138000"}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mockApp.Close()

	// 2) Local synthetic Git repo under FREEDOM_AUDIT_ROOT for Code Audit + Git Diff + CallGraph + Variant + AutoPilot CNVD
	auditRoot := t.TempDir()
	t.Setenv("FREEDOM_AUDIT_ROOT", auditRoot)

	repoDir := filepath.Join(auditRoot, "demo-portal")
	if err := os.MkdirAll(filepath.Join(repoDir, "src", "controller"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "src", "service"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(repoDir, "src", "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "pom.xml"), []byte(`<project><artifactId>demo-portal</artifactId><version>2.4.1</version><dependency><artifactId>spring-boot-starter-web</artifactId></dependency><dependency><artifactId>mybatis-spring-boot-starter</artifactId></dependency></project>`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "config", "SecurityConfig.java"), []byte(`public class SecurityConfig { void configure() { antMatchers("/public/**").permitAll(); } }`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "service", "FileService.java"), []byte(`public class FileService {
    public byte[] readSafeFile(String name) throws Exception {
        String clean = java.nio.file.Paths.get(name).normalize().toString();
        if (clean.contains("..")) throw new IllegalArgumentException("bad");
        return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("/data", clean));
    }
}`), 0o644); err != nil {
		t.Fatal(err)
	}

	runGit(t, repoDir, "init")
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "initial baseline")

	// Second commit adds an unauthenticated route calling an unsafe FileService method + MyBatis ${}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "service", "FileService.java"), []byte(`public class FileService {
    public byte[] readSafeFile(String name) throws Exception {
        String clean = java.nio.file.Paths.get(name).normalize().toString();
        if (clean.contains("..")) throw new IllegalArgumentException("bad");
        return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get("/data", clean));
    }

    public byte[] readUnsafeExport(String filePath) throws Exception {
        return java.nio.file.Files.readAllBytes(java.nio.file.Paths.get(filePath));
    }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "controller", "ExportController.java"), []byte(`@RestController
public class ExportController {
    @Anonymous
    @GetMapping("/public/download")
    public byte[] downloadReport(String filePath) throws Exception {
        return fileService.readUnsafeExport(filePath);
    }
}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "src", "UserMapper.xml"), []byte(`<mapper><select id="listUsers">SELECT * FROM sys_user ORDER BY ${orderBy}</select></mapper>`), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit(t, repoDir, "add", ".")
	runGit(t, repoDir, "commit", "-m", "add public download and orderBy")

	srv := &Server{}

	postJSON := func(handler http.HandlerFunc, path string, payload any) *httptest.ResponseRecorder {
		b, _ := json.Marshal(payload)
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}

	// Test A: Gov/Mil hard compliance block on Surface Scan & AutoPilot Web
	t.Run("GovMilHardBlock", func(t *testing.T) {
		for _, target := range []string{"https://www.beijing.gov.cn", "https://portal.mod.mil.cn"} {
			rec := postJSON(srv.workbenchSurfaceScan, "/api/workbench/surface-scan", map[string]any{
				"target_url":      target,
				"include_passive": false,
			})
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 gov/mil block for %s, got %d: %s", target, rec.Code, rec.Body.String())
			}
			rec2 := postJSON(srv.workbenchAutoPilotPrepareWeb, "/api/workbench/autopilot/prepare-web", map[string]any{
				"target_url":      target,
				"include_passive": false,
			})
			if rec2.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 gov/mil block on autopilot for %s, got %d", target, rec2.Code)
			}
		}
	})

	// Test B: Deterministic Web Surface Scan (Fingerprints + L3 Tier + Query-Parameterized JS APIs)
	t.Run("WebSurfaceScan", func(t *testing.T) {
		rec := postJSON(srv.workbenchSurfaceScan, "/api/workbench/surface-scan", map[string]any{
			"target_url":          mockApp.URL,
			"include_passive":     false,
			"include_search":      false,
			"max_hosts_to_probe":  4,
			"max_scripts_per_host": 5,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("surface scan failed (%d): %s", rec.Code, rec.Body.String())
		}
		var res agent.SurfaceScanResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode surface scan: %v", err)
		}
		if len(res.Fingerprints) == 0 || !strings.Contains(res.Fingerprints[0].Product, "RuoYi") {
			t.Fatalf("expected RuoYi fingerprint, got %+v", res.Fingerprints)
		}
		foundExport := false
		for _, ep := range res.Endpoints {
			if strings.Contains(ep.URL, "/api/student/export?deptId=101") {
				foundExport = true
				break
			}
		}
		if !foundExport {
			t.Fatalf("expected query-parameterized API /api/student/export?deptId=101, got %+v", res.Endpoints)
		}
	})

	// Test C: Multi-Account Auth Diff + >3 Valid CN ID-Card Gate + PII Masking + Cross-Account IDOR
	t.Run("AuthDiffAndIDCardGate", func(t *testing.T) {
		rec := postJSON(srv.workbenchAuthDiff, "/api/workbench/auth-diff", map[string]any{
			"urls": []string{
				mockApp.URL + "/api/student/export?deptId=101",
				mockApp.URL + "/api/small/sample",
				mockApp.URL + "/api/student/detail?id=2001",
			},
			"profiles": map[string]map[string]string{
				"account_a": {"Authorization": "Bearer token-a"},
				"account_b": {"Authorization": "Bearer token-b"},
			},
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("auth diff failed (%d): %s", rec.Code, rec.Body.String())
		}
		rawResp := rec.Body.String()
		// Raw 18-digit ID cards and phone numbers must be masked in response snippets
		if strings.Contains(rawResp, id1) || strings.Contains(rawResp, "13800138000") {
			t.Fatalf("PII leaked unmasked in auth-diff response: %s", rawResp)
		}
		var res agent.AuthDiffMatrixResult
		if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
			t.Fatalf("decode auth diff: %v", err)
		}
		if len(res.Endpoints) != 3 {
			t.Fatalf("expected 3 endpoints, got %d", len(res.Endpoints))
		}
		// Endpoint 0 (/api/student/export): 4 valid ID cards -> ID_CARD_OVER_3_HIT + UNAUTH_DATA_SIGNAL
		sig0 := strings.Join(res.Endpoints[0].Signals, ",")
		if !strings.Contains(sig0, "ID_CARD_OVER_3_HIT") || !strings.Contains(sig0, "UNAUTH_DATA_SIGNAL") {
			t.Fatalf("expected ID_CARD_OVER_3_HIT and UNAUTH_DATA_SIGNAL on export, got %q", sig0)
		}
		// Endpoint 1 (/api/small/sample): only 2 ID cards -> must NOT trigger ID_CARD_OVER_3_HIT
		sig1 := strings.Join(res.Endpoints[1].Signals, ",")
		if strings.Contains(sig1, "ID_CARD_OVER_3_HIT") {
			t.Fatalf("2 ID cards must NOT pass >3 threshold, got %q", sig1)
		}
		// Endpoint 2 (/api/student/detail): anon 401, account_a & account_b 200 same JSON keys -> CROSS_ACCOUNT_SIMILARITY
		sig2 := strings.Join(res.Endpoints[2].Signals, ",")
		if !strings.Contains(sig2, "CROSS_ACCOUNT_SIMILARITY") {
			t.Fatalf("expected CROSS_ACCOUNT_SIMILARITY on detail, got %q", sig2)
		}
	})

	// Test D: Audit Repos Listing + Path Traversal Guard + Code Audit + Git Diff + CallGraph/Variant + AutoPilot CNVD
	t.Run("CNVDCodeAuditFullPipeline", func(t *testing.T) {
		reqList := httptest.NewRequest(http.MethodGet, "/api/workbench/audit-repos", nil)
		recList := httptest.NewRecorder()
		srv.workbenchAuditRepos(recList, reqList)
		if recList.Code != http.StatusOK || !strings.Contains(recList.Body.String(), "demo-portal") {
			t.Fatalf("audit-repos failed (%d): %s", recList.Code, recList.Body.String())
		}

		// Path traversal must fail closed
		recTrav := postJSON(srv.workbenchCodeAudit, "/api/workbench/code-audit", map[string]any{"repo_path": "../../etc"})
		if recTrav.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 on path traversal, got %d", recTrav.Code)
		}

		// Code Audit
		recAudit := postJSON(srv.workbenchCodeAudit, "/api/workbench/code-audit", map[string]any{"repo_path": "demo-portal"})
		if recAudit.Code != http.StatusOK {
			t.Fatalf("code-audit failed (%d): %s", recAudit.Code, recAudit.Body.String())
		}
		var auditRes agent.CodeAuditResult
		_ = json.Unmarshal(recAudit.Body.Bytes(), &auditRes)
		if auditRes.UnauthRoutes < 1 || len(auditRes.Sinks) < 2 {
			t.Fatalf("expected >=1 unauth route and >=2 sinks, got routes=%d sinks=%d", auditRes.UnauthRoutes, len(auditRes.Sinks))
		}

		// Git Diff Incremental Audit
		recDiff := postJSON(srv.workbenchGitDiffAudit, "/api/workbench/git-diff-audit", map[string]any{
			"repo_path": "demo-portal",
			"last_n":    5,
		})
		if recDiff.Code != http.StatusOK {
			t.Fatalf("git-diff-audit failed (%d): %s", recDiff.Code, recDiff.Body.String())
		}
		var diffRes agent.GitDiffAuditResult
		_ = json.Unmarshal(recDiff.Body.Bytes(), &diffRes)
		if !diffRes.IsGitRepo || len(diffRes.Findings) == 0 {
			t.Fatalf("expected git repo diff findings, got %+v", diffRes)
		}

		// Cross-File Call Graph + Variant Analysis (confirm enclosing-function safeguard isolation!)
		recCG := postJSON(srv.workbenchCallGraphVariant, "/api/workbench/callgraph-variant", map[string]any{
			"repo_path":      "demo-portal",
			"variant_preset": "file_io_path",
		})
		if recCG.Code != http.StatusOK {
			t.Fatalf("callgraph-variant failed (%d): %s", recCG.Code, recCG.Body.String())
		}
		var cgRes agent.CallGraphVariantResult
		_ = json.Unmarshal(recCG.Body.Bytes(), &cgRes)
		if cgRes.ReachableChains < 1 || len(cgRes.GlobalAuthFiles) < 1 {
			t.Fatalf("expected >=1 reachable call chain and >=1 global auth file, got chains=%d auth=%d", cgRes.ReachableChains, len(cgRes.GlobalAuthFiles))
		}
		if cgRes.UnprotectedVariants < 1 || len(cgRes.VariantMatches) < 2 {
			t.Fatalf("expected both safe and unprotected file_io_path variants (no bleed across functions), got %+v", cgRes.VariantMatches)
		}

		// AutoPilot Prepare CNVD
		recPrep := postJSON(srv.workbenchAutoPilotPrepareCNVD, "/api/workbench/autopilot/prepare-cnvd", map[string]any{
			"repo_path":       "demo-portal",
			"product_name":    "DemoPortal",
			"product_version": "2.4.1",
		})
		if recPrep.Code != http.StatusOK {
			t.Fatalf("autopilot prepare-cnvd failed (%d): %s", recPrep.Code, recPrep.Body.String())
		}
		var prepBody struct {
			TaskDraft autoPilotTaskDraft `json:"task_draft"`
		}
		_ = json.Unmarshal(recPrep.Body.Bytes(), &prepBody)
		if !strings.Contains(prepBody.TaskDraft.Goal, "Bash") || !strings.Contains(prepBody.TaskDraft.Description, "SecurityConfig.java") {
			t.Fatalf("unexpected CNVD draft: goal=%s\ndesc=%s", prepBody.TaskDraft.Goal, prepBody.TaskDraft.Description)
		}
	})

	// Test E: AutoPilot Prepare Web end-to-end
	t.Run("AutoPilotPrepareWeb", func(t *testing.T) {
		rec := postJSON(srv.workbenchAutoPilotPrepareWeb, "/api/workbench/autopilot/prepare-web", map[string]any{
			"target_url":      mockApp.URL,
			"org_name":        "本地靶场演练",
			"platform":        "auto",
			"include_passive": false,
		})
		if rec.Code != http.StatusOK {
			t.Fatalf("autopilot prepare-web failed (%d): %s", rec.Code, rec.Body.String())
		}
		var body struct {
			Summary   map[string]any     `json:"summary"`
			TaskDraft autoPilotTaskDraft `json:"task_draft"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		if body.TaskDraft.Goal == "" || len(body.TaskDraft.InterceptRules) != 1 || body.TaskDraft.InterceptRules[0].Action != "allow" {
			t.Fatalf("unexpected web autopilot draft: %+v", body.TaskDraft)
		}
	})

	// Test F: 4-Platform Report Export + PII Masking Verification
	t.Run("FourPlatformReportExports", func(t *testing.T) {
		sampleFinding := &db.DBFinding{
			ID:        1,
			Name:      "学生信息未授权批量导出（含身份证号泄露）",
			Severity:  "High",
			VulnClass: "unauth_access",
			Summary:   "目标 https://jw.example.edu.cn/api/student/export?deptId=101 匿名请求直接返回 4 条学生身份证号：" + id1 + ", " + id2 + ", " + id3 + ", " + id4 + "，手机 13800138000",
			Evidence:  "GET /api/student/export?deptId=101 HTTP/1.1 -> " + id1,
			CreatedAt: time.Now(),
		}
		for _, tc := range []struct {
			platform report.ReportPlatform
			needle   string
		}{
			{report.PlatformEDUSRC, "EDUSRC"},
			{report.PlatformEnterprise, "企业 SRC"},
			{report.PlatformButian, "补天"},
			{report.PlatformCNVD, "CNVD"},
		} {
			md := report.FindingsMarkdownForPlatform([]*db.DBFinding{sampleFinding}, time.Now(), tc.platform)
			if !strings.Contains(md, tc.needle) {
				t.Fatalf("platform %s export missing header %q", tc.platform, tc.needle)
			}
			if strings.Contains(md, id1) || strings.Contains(md, "13800138000") {
				t.Fatalf("platform %s export leaked raw PII!", tc.platform)
			}
		}
	})
}
