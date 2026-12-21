package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

func TestJSSurfaceExtractTool(t *testing.T) {
	pinNoiseOff(t)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><script src="/assets/app.js"></script></html>`))
		case "/assets/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`
				const api1 = "/api/v1/student/export";
				const api2 = "/admin/users/list";
				const sign = CryptoJS.AES.encrypt(x, k);
				const demoPassword = "test";
				//# sourceMappingURL=app.js.map
			`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	tool := newJSSurfaceExtractTool(safeClientBuilder{})
	in, _ := json.Marshal(map[string]any{"url": srv.URL, "root_domain": u.Host})
	res, err := tool.Call(t.Context(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("js_surface_extract failed: err=%v out=%s", err, res.Flatten())
	}
	var rep JSSurfaceReport
	if err := json.Unmarshal([]byte(res.Flatten()), &rep); err != nil {
		t.Fatalf("unmarshal report: %v\nraw=%s", err, res.Flatten())
	}
	if rep.ScriptsFetched != 1 {
		t.Fatalf("expected 1 script fetched, got %d", rep.ScriptsFetched)
	}
	joined := strings.Join(rep.APIPaths, ",")
	if !strings.Contains(joined, "/api/v1/student/export") || !strings.Contains(joined, "/admin/users/list") {
		t.Fatalf("missing expected API paths: %v", rep.APIPaths)
	}
	if len(rep.SourceMapRefs) != 1 || rep.SourceMapRefs[0] != "app.js.map" {
		t.Fatalf("expected sourcemap app.js.map, got %v", rep.SourceMapRefs)
	}
	if len(rep.CryptoOrSignHints) == 0 || len(rep.SecretOrDemoHints) == 0 {
		t.Fatalf("expected crypto & secret hints, got crypto=%v secret=%v", rep.CryptoOrSignHints, rep.SecretOrDemoHints)
	}
}

func TestPassiveScopeReconRejectsGovDomain(t *testing.T) {
	tool := newPassiveScopeReconTool(safeClientBuilder{})
	in, _ := json.Marshal(map[string]any{"root_domain": "example.gov.cn", "include_crtsh": false, "include_site_files": false})
	res, err := tool.Call(t.Context(), in, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "政府/军事域名") {
		t.Fatalf("expected gov.cn block error, got isErr=%v out=%s", res.IsError, res.Flatten())
	}
}

func TestAuthDiffProbeSignalsAndMasking(t *testing.T) {
	pinNoiseOff(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/unauth":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"rows":[{"id":"110101199901010010","id2":"110101199901010029","id3":"110101199901010037","id4":"110101199901010045"}]}`))
		case "/api/profile":
			if r.Header.Get("Cookie") == "" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"msg":"请登录"}`))
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"user":"alice","phone":"13800138000","dept":"CS"}`))
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	tool := newAuthDiffProbeTool(safeClientBuilder{})
	ctx := intercept.WithTargetScope(t.Context(), intercept.TargetScope{TaskID: "diff-test"})
	in, _ := json.Marshal(map[string]any{
		"urls":        []string{srv.URL + "/api/unauth", srv.URL + "/api/profile"},
		"root_domain": u.Host,
		"profiles": map[string]map[string]string{
			"userA": {"Cookie": "sid=A"},
			"userB": {"Cookie": "sid=B"},
		},
	})
	res, err := tool.Call(ctx, in, nil)
	if err != nil || res.IsError {
		t.Fatalf("auth_diff_probe failed: err=%v out=%s", err, res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "UNAUTH_DATA_SIGNAL") {
		t.Fatalf("expected UNAUTH_DATA_SIGNAL in %s", out)
	}
	if !strings.Contains(out, "ID_CARD_OVER_3_HIT") {
		t.Fatalf("expected ID_CARD_OVER_3_HIT in %s", out)
	}
	if !strings.Contains(out, "CROSS_ACCOUNT_SIMILARITY") {
		t.Fatalf("expected CROSS_ACCOUNT_SIMILARITY in %s", out)
	}
	if strings.Contains(out, "110101199901010010") || strings.Contains(out, "13800138000") {
		t.Fatalf("expected PII masked in auth_diff_probe output: %s", out)
	}
}
