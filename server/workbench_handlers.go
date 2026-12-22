package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/traffic"
)

func workbenchAuditRoot() string {
	if v := strings.TrimSpace(os.Getenv("FREEDOM_AUDIT_ROOT")); v != "" {
		return v
	}
	return "/mnt/extra/audit_targets"
}

func (s *Server) workbenchProxyConfig() (proxyAddr, caCert string) {
	if s.m != nil && s.m.TrafficEnabled() {
		if tr := s.m.Traffic(); tr != nil {
			return tr.ProxyAddr(), tr.CACertPath()
		}
	}
	return "", ""
}

// POST /api/workbench/surface-scan
func (s *Server) workbenchSurfaceScan(w http.ResponseWriter, r *http.Request) {
	var req agent.SurfaceScanRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	// Pre-flight surface discovery uses direct read-only TLS (avoids MITM proxy EOF on Fake-IP/TLS)
	ctx, cancel := context.WithTimeout(r.Context(), 75*time.Second)
	defer cancel()

	res, err := agent.RunSurfaceScan(ctx, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// POST /api/workbench/batch-triage
// Concurrently probes up to 30 authorized domains/URLs (0 LLM tokens) for live
// status, L3-L0 tiering, 40+ product fingerprints, Nuclei tags, JS APIs & SourceMaps.
func (s *Server) workbenchBatchTriage(w http.ResponseWriter, r *http.Request) {
	var req agent.BatchTriageRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	res, err := agent.RunBatchBlackBoxTriage(ctx, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// POST /api/workbench/import-apis
// Parses HAR 1.2 / OpenAPI 3 / Swagger 2 / DevTools cURL / Burp Raw HTTP / URLs
// (or fetches an in-scope Swagger URL) into prioritized endpoints and multi-account
// session header drafts for black-box auth differential verification.
func (s *Server) workbenchImportAPIs(w http.ResponseWriter, r *http.Request) {
	var req agent.APIImportRequest
	// Allow up to 8 MiB for browser HAR captures
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	res, err := agent.ImportBlackBoxAPIs(ctx, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// POST /api/workbench/auth-diff
func (s *Server) workbenchAuthDiff(w http.ResponseWriter, r *http.Request) {
	var req agent.AuthDiffMatrixRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	res, err := agent.RunAuthDiffMatrix(ctx, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// GET /api/workbench/traffic-apis?host=...&limit=80
// Extracts deduplicated, semantically tagged business API endpoints directly from
// the local recording proxy so browser-captured sessions feed into auth-diff in 1 click.
func (s *Server) workbenchTrafficAPIs(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, http.StatusOK, map[string]any{"enabled": false, "endpoints": []agent.SemanticAPIEndpoint{}})
		return
	}
	q := r.URL.Query()
	hostFilter := strings.ToLower(strings.TrimSpace(q.Get("host")))
	limit := atoiDefault(q.Get("limit"), 80)
	if limit <= 0 || limit > 200 {
		limit = 80
	}

	pq := traffic.PageQuery{}
	if hostFilter != "" {
		pq.Host = hostFilter
	}
	ex, _, _ := tr.Page(pq, 0, 300)

	seen := map[string]struct{}{}
	out := make([]agent.SemanticAPIEndpoint, 0, len(ex))
	for _, e := range ex {
		rawURL := strings.TrimSpace(e.URL)
		if rawURL == "" {
			continue
		}
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" {
			continue
		}
		if blocked, _ := agent.CheckSensitiveDomainBlock(u.Host); blocked {
			continue
		}
		lp := strings.ToLower(u.Path)
		// Skip static assets so only business APIs & dynamic routes appear
		if isStaticAssetPath(lp) {
			continue
		}
		if _, dup := seen[rawURL]; dup {
			continue
		}
		seen[rawURL] = struct{}{}
		ep := agent.ClassifyAPIEndpoint(rawURL, u.Host, u.RequestURI(), "traffic")
		out = append(out, ep)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].PriorityScore != out[j].PriorityScore {
			return out[i].PriorityScore > out[j].PriorityScore
		}
		return out[i].URL < out[j].URL
	})
	if len(out) > limit {
		out = out[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":   s.m.TrafficEnabled(),
		"proxy":     tr.ProxyAddr(),
		"endpoints": out,
	})
}

func isStaticAssetPath(lp string) bool {
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".eot", ".map", ".mp4", ".webp"} {
		if strings.HasSuffix(lp, ext) {
			return true
		}
	}
	return false
}

// GET /api/workbench/audit-repos
func (s *Server) workbenchAuditRepos(w http.ResponseWriter, r *http.Request) {
	root := workbenchAuditRoot()
	repos, err := agent.ListAuditRepos(root)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"audit_root": root,
		"repos":      repos,
	})
}

// POST /api/workbench/code-audit
func (s *Server) workbenchCodeAudit(w http.ResponseWriter, r *http.Request) {
	var req agent.CodeAuditRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	req.AuditRoot = workbenchAuditRoot()
	res, err := agent.RunCodeAudit(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// POST /api/workbench/git-diff-audit
func (s *Server) workbenchGitDiffAudit(w http.ResponseWriter, r *http.Request) {
	var req agent.GitDiffAuditRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	req.AuditRoot = workbenchAuditRoot()
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	res, err := agent.RunGitDiffAudit(ctx, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// POST /api/workbench/callgraph-variant
func (s *Server) workbenchCallGraphVariant(w http.ResponseWriter, r *http.Request) {
	var req agent.CallGraphVariantRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	req.AuditRoot = workbenchAuditRoot()
	res, err := agent.RunCallGraphAndVariantAudit(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}
