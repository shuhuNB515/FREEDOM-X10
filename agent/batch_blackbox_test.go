package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNormalizeBatchTargets(t *testing.T) {
	got := NormalizeBatchTargets([]string{"a.example.com"}, "# comment\na.example.com\nb.example.com, c.example.com")
	if len(got) != 3 {
		t.Fatalf("got %d targets (%v), want 3", len(got), got)
	}
}

func TestRunBatchBlackBoxTriage(t *testing.T) {
	srvL3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><title>若依后台管理系统</title></head><body>ruoyi-ui <script src="/app.js"></script></body></html>`))
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`const a="/api/admin/users?userId=1"; const b="/api/file/export"; //# sourceMappingURL=app.js.map`))
		case "/app.js.map":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"version":3,"sources":["webpack:///src/api/admin.js"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srvL3.Close()

	srvL0 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("not found"))
	}))
	defer srvL0.Close()

	res, err := RunBatchBlackBoxTriage(context.Background(), BatchTriageRequest{
		Targets: []string{srvL0.URL, srvL3.URL, "https://www.example.gov.cn"},
	})
	if err != nil {
		t.Fatalf("batch triage failed: %v", err)
	}
	if res.TotalInput != 3 || res.BlockedCount != 1 || res.AliveCount != 2 || res.HighValueL3L2 != 1 {
		t.Fatalf("unexpected summary: %+v", res)
	}
	// Highest value (L3/L2 with RuoYi fingerprint + SourceMap + APIs) must be ranked first!
	top := res.Items[0]
	if top.URL != srvL3.URL {
		t.Fatalf("expected %s ranked first, got %s (tier=%s)", srvL3.URL, top.URL, top.Tier)
	}
	if top.Tier != "L3" && top.Tier != "L2" {
		t.Fatalf("expected L3/L2 tier, got %s", top.Tier)
	}
	if len(top.RecommendedNucleiTags) == 0 || top.SourceMapsCount != 1 || top.APIsCount < 2 {
		t.Fatalf("expected ruoyi nuclei tags + 1 sourcemap + >=2 apis, got %+v", top)
	}
}
