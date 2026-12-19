package agent

import "testing"

func TestCheckSensitiveDomainBlock(t *testing.T) {
	blocked := []string{
		"www.gov.cn",
		"GOV.CN:443",
		"sub.example.gov.",
		"mod.mil.cn",
		"army.mil",
		"info.gov.hk:8443",
		"test.gov.tw",
		"gov.cn",
	}
	for _, h := range blocked {
		if ok, reason := CheckSensitiveDomainBlock(h); !ok || reason == "" {
			t.Fatalf("expected %q to be blocked, got ok=%v reason=%q", h, ok, reason)
		}
	}
	allowed := []string{
		"www.example.edu.cn",
		"mygov-portal.example.com",
		"governo.example.com",
		"127.0.0.1:8080",
		"[::1]:8080",
	}
	for _, h := range allowed {
		if ok, reason := CheckSensitiveDomainBlock(h); ok {
			t.Fatalf("expected %q to be allowed, got blocked: %s", h, reason)
		}
	}
}

func TestIsExactOrSubdomain(t *testing.T) {
	if !IsExactOrSubdomain("a.b.tsinghua.edu.cn:443", "tsinghua.edu.cn") {
		t.Fatal("expected true subdomain match")
	}
	if !IsExactOrSubdomain("tsinghua.edu.cn", "tsinghua.edu.cn") {
		t.Fatal("expected exact root match")
	}
	if IsExactOrSubdomain("faketsinghua.edu.cn", "tsinghua.edu.cn") {
		t.Fatal("suffix spoofing must not match")
	}
	if IsExactOrSubdomain("corp.tsinghua-partner.com", "tsinghua.edu.cn") {
		t.Fatal("affiliated enterprise domain must not match")
	}
}
