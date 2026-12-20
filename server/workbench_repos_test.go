package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestValidatePublicGitCloneURL(t *testing.T) {
	cases := []struct {
		raw      string
		wantURL  string
		wantName string
		wantErr  bool
	}{
		{"https://github.com/owner/ruoyi-vue", "https://github.com/owner/ruoyi-vue.git", "ruoyi-vue", false},
		{"https://github.com/owner/ruoyi-vue/tree/master", "https://github.com/owner/ruoyi-vue.git", "ruoyi-vue", false},
		{"https://gitee.com/y_project/RuoYi.git", "https://gitee.com/y_project/RuoYi.git", "RuoYi", false},
		{"http://github.com/owner/repo", "", "", true},           // must be https
		{"file:///etc/passwd", "", "", true},                     // no file scheme
		{"https://127.0.0.1/owner/repo", "", "", true},           // SSRF host blocked
		{"https://evil.internal/owner/repo", "", "", true},       // untrusted host blocked
		{"https://user:pass@github.com/o/r", "", "", true},       // embedded creds blocked
		{"https://github.com/owner/../etc", "", "", true},        // traversal blocked
	}
	for _, tc := range cases {
		u, name, err := validatePublicGitCloneURL(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Fatalf("expected error for %q, got url=%q name=%q", tc.raw, u, name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("unexpected error for %q: %v", tc.raw, err)
		}
		if u != tc.wantURL || name != tc.wantName {
			t.Fatalf("for %q got (%q, %q), want (%q, %q)", tc.raw, u, name, tc.wantURL, tc.wantName)
		}
	}
}

func TestDeleteAuditRepoSafety(t *testing.T) {
	root := t.TempDir()
	t.Setenv("FREEDOM_AUDIT_ROOT", root)
	demoDir := filepath.Join(root, "demo-repo")
	if err := os.MkdirAll(demoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(demoDir, "README.md"), []byte("hi"), 0o644); err != nil {
		t.Fatal(err)
	}

	s := &Server{}
	mux := http.NewServeMux()
	mux.HandleFunc("DELETE /api/workbench/audit-repos/{name}", s.workbenchDeleteAuditRepo)

	// Path traversal rejected
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, httptest.NewRequest(http.MethodDelete, "/api/workbench/audit-repos/..%2Fetc", nil))
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on traversal delete, got %d", recBad.Code)
	}

	// Valid repo deleted cleanly
	recOK := httptest.NewRecorder()
	mux.ServeHTTP(recOK, httptest.NewRequest(http.MethodDelete, "/api/workbench/audit-repos/demo-repo", nil))
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 deleting demo-repo, got %d: %s", recOK.Code, recOK.Body.String())
	}
	if _, err := os.Stat(demoDir); !os.IsNotExist(err) {
		t.Fatalf("expected demo-repo to be removed")
	}
}
