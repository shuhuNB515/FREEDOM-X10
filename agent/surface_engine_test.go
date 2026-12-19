package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSurfaceScanFingerprintsAndSemanticAPI(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Server", "nginx/1.24.0")
			w.Header().Set("Set-Cookie", "rememberMe=deleteMe; Path=/")
			_, _ = w.Write([]byte(`<html><head><title>若依后台管理系统</title></head><body><script src="/static/app.js"></script></body></html>`))
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`
				const api1 = "/api/v1/student/export?stuId=1001&file=report.pdf";
				const api2 = "/api/admin/system/users";
				const api3 = "/api/v1/proxy?url=https://example.com";
			`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res, err := RunSurfaceScan(context.Background(), SurfaceScanRequest{
		TargetURL:      srv.URL,
		IncludePassive: false,
	})
	if err != nil {
		t.Fatalf("RunSurfaceScan error: %v", err)
	}
	if len(res.Hosts) != 1 || res.Hosts[0].Tier != "L3" {
		t.Fatalf("expected L3 host tier, got %+v", res.Hosts)
	}
	foundRuoYi := false
	foundShiro := false
	for _, fp := range res.Fingerprints {
		if strings.Contains(fp.Product, "RuoYi") {
			foundRuoYi = true
		}
		if strings.Contains(fp.Product, "Shiro") {
			foundShiro = true
		}
	}
	if !foundRuoYi || !foundShiro {
		t.Fatalf("expected RuoYi and Shiro fingerprints, got %+v", res.Fingerprints)
	}
	if len(res.Endpoints) < 3 {
		t.Fatalf("expected >=3 extracted APIs, got %+v", res.Endpoints)
	}
	// Highest priority endpoint should carry high-risk tags (FILE_IO / IDOR_OBJ / AUTH_ADMIN)
	if res.Endpoints[0].PriorityScore < 50 {
		t.Fatalf("expected high priority score for risky API, got %+v", res.Endpoints[0])
	}
}

func TestSurfaceScanBlocksGovDomain(t *testing.T) {
	_, err := RunSurfaceScan(context.Background(), SurfaceScanRequest{
		TargetURL: "https://portal.beijing.gov.cn",
	})
	if err == nil || !strings.Contains(err.Error(), "范围硬拦截") {
		t.Fatalf("expected gov.cn block, got %v", err)
	}
}

func TestPassiveSubdomainScopeAndBusinessPriority(t *testing.T) {
	set := map[string]struct{}{}
	addScopedPassiveHost(set, "*.jwxt.demo.edu.cn", "demo.edu.cn")
	addScopedPassiveHost(set, "news.demo.edu.cn", "demo.edu.cn")
	addScopedPassiveHost(set, "sso.demo.edu.cn", "demo.edu.cn")
	addScopedPassiveHost(set, "www.demo.edu.cn", "demo.edu.cn")
	addScopedPassiveHost(set, "evil.other.com", "demo.edu.cn")
	addScopedPassiveHost(set, "sub.demo.gov.cn", "demo.edu.cn")

	if len(set) != 4 {
		t.Fatalf("expected exactly 4 scoped hosts, got %v", set)
	}
	subs := make([]string, 0, len(set))
	for h := range set {
		subs = append(subs, h)
	}
	sortSubdomainsByBusinessPriority(subs)
	// Business portals (jwxt, sso) must come ahead of news/www
	if subs[0] != "jwxt.demo.edu.cn" || subs[1] != "sso.demo.edu.cn" {
		t.Fatalf("expected business portals first, got %v", subs)
	}
	if subs[len(subs)-1] != "www.demo.edu.cn" && subs[len(subs)-1] != "news.demo.edu.cn" {
		t.Fatalf("expected brochure hosts last, got %v", subs)
	}
}
