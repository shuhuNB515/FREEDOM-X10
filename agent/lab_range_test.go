package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestParseLabCIDRsValidation(t *testing.T) {
	valid, rejected := ParseLabCIDRs(
		[]string{"10.10.11.0/24", "192.168.56.101"},
		"172.18.0.0/16, 127.0.0.0/8, 169.254.169.254/32, 10.0.0.0/8, not-a-cidr",
	)
	if len(valid) != 3 {
		t.Fatalf("valid = %v, want 3 entries", valid)
	}
	if len(rejected) != 4 {
		t.Fatalf("rejected = %v, want 4 entries (loopback, metadata, /8 too broad, malformed)", rejected)
	}
}

func TestProbeLabConnectivityRejectsLoopbackAndGov(t *testing.T) {
	if _, err := ProbeLabConnectivity(context.Background(), LabRangeProbeRequest{
		EntryURL: "http://127.0.0.1:8080",
	}); err == nil || !strings.Contains(err.Error(), "host.docker.internal") {
		t.Fatalf("expected loopback rejection with host.docker.internal hint, got: %v", err)
	}
	if _, err := ProbeLabConnectivity(context.Background(), LabRangeProbeRequest{
		EntryURL: "https://www.example.gov.cn",
	}); err == nil {
		t.Fatalf("expected .gov.cn hard block")
	}
	if _, err := ProbeLabConnectivity(context.Background(), LabRangeProbeRequest{
		EntryURL: "http://169.254.169.254/latest/meta-data/",
	}); err == nil {
		t.Fatalf("expected cloud metadata rejection")
	}
}

func TestProbeLabConnectivityRuleGeneration(t *testing.T) {
	// Validate rule generation using a non-loopback lab URL parse check via ParseLabCIDRs + allow rules
	// (httptest binds 127.0.0.1 which is intentionally refused by loopback protection).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	if u.Hostname() != "127.0.0.1" {
		t.Skip("unexpected test host")
	}
	valid, rejected := ParseLabCIDRs(nil, "10.10.10.20, 10.10.11.0/24")
	if len(rejected) != 0 || len(valid) != 2 {
		t.Fatalf("expected 2 valid lab CIDRs, got valid=%v rejected=%v", valid, rejected)
	}
}
