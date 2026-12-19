package agent

import (
	"fmt"
	"net"
	"strings"
)

// forbiddenSensitiveSuffixes are always blocked by WebFetch at code level as a
// hard compliance backstop, independent of database intercept rules.
var forbiddenSensitiveSuffixes = []string{
	"gov.cn",
	"mil.cn",
	"gov.hk",
	"gov.mo",
	"gov.tw",
	"gov.uk",
	"gouv.fr",
	"gob.es",
	"gov",
	"mil",
}

// normalizeHostForScope extracts the lowercase bare hostname (no port, brackets,
// or trailing dots) for strict domain-boundary comparisons.
func normalizeHostForScope(rawHost string) string {
	h := strings.TrimSpace(rawHost)
	if h == "" {
		return ""
	}
	if parsed, _, err := net.SplitHostPort(h); err == nil {
		h = parsed
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	h = strings.TrimRight(strings.ToLower(h), ".")
	return h
}

// ExtractRegistrableRoot normalizes a hostname down to its registrable root
// domain for scoped subdomain discovery (e.g. www.example.edu.cn -> example.edu.cn,
// portal.example.com -> example.com). IP addresses and localhost stay unchanged.
func ExtractRegistrableRoot(host string) string {
	h := normalizeHostForScope(host)
	if h == "" || !strings.Contains(h, ".") || net.ParseIP(h) != nil {
		return h
	}
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	twoLevelSuffix := map[string]bool{
		"edu.cn": true, "com.cn": true, "org.cn": true, "net.cn": true, "ac.cn": true, "gov.cn": true, "mil.cn": true,
		"edu.hk": true, "com.hk": true, "edu.tw": true, "com.tw": true, "edu.mo": true, "com.mo": true,
		"co.uk": true, "ac.uk": true, "co.jp": true, "ac.jp": true, "edu.au": true, "com.au": true, "edu.sg": true,
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if twoLevelSuffix[lastTwo] {
		if len(parts) >= 3 {
			return parts[len(parts)-3] + "." + lastTwo
		}
		return h
	}
	return lastTwo
}

// IsExactOrSubdomain reports whether host equals rootDomain or is a true
// subdomain of it (e.g. "a.b.example.edu.cn" matches "example.edu.cn", while
// "badexample.edu.cn" does NOT).
func IsExactOrSubdomain(rawHost, rawRoot string) bool {
	h := normalizeHostForScope(rawHost)
	r := normalizeHostForScope(rawRoot)
	if h == "" || r == "" {
		return false
	}
	return h == r || strings.HasSuffix(h, "."+r)
}

// CheckSensitiveDomainBlock unconditionally blocks government and military
// domains (such as .gov, .gov.cn, .mil, .mil.cn) to prevent out-of-scope or
// prohibited requests even if database rules are absent or misconfigured.
func CheckSensitiveDomainBlock(rawHost string) (bool, string) {
	h := normalizeHostForScope(rawHost)
	if h == "" || net.ParseIP(h) != nil {
		return false, ""
	}
	for _, sfx := range forbiddenSensitiveSuffixes {
		if h == sfx || strings.HasSuffix(h, "."+sfx) {
			return true, fmt.Sprintf("[范围硬拦截] 目标 %s 属于受保护的政府/军事域名（.%s），严禁探测或攻击，已阻止请求。", h, sfx)
		}
	}
	return false, ""
}
