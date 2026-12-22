package agent

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// LabRangeProbeRequest validates and checks reachability from the panel container
// to an operator-authorized isolated lab / cyber-range target (local Docker lab,
// VM host, or VPN range subnet) and derives sanctioned egress allowlist rules.
type LabRangeProbeRequest struct {
	EntryURL string   `json:"entry_url"`
	LabCIDRs []string `json:"lab_cidrs,omitempty"`
	RawCIDRs string   `json:"raw_cidrs,omitempty"`
}

// LabAllowRule mirrors a task-level allow rule handed to artex-egress-proxy.
type LabAllowRule struct {
	Action  string `json:"action"`
	Kind    string `json:"kind"` // exact_ip | cidr | exact_domain
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
	Enabled bool   `json:"enabled"`
}

// LabRangeProbeResult reports DNS resolution, TCP/HTTP reachability, detected
// fingerprints, and the exact sanctioned egress rules required for the sandbox worker.
type LabRangeProbeResult struct {
	NormalizedURL string               `json:"normalized_url"`
	Host          string               `json:"host"`
	Port          string               `json:"port"`
	ResolvedIPs   []string             `json:"resolved_ips"`
	ValidCIDRs    []string             `json:"valid_cidrs"`
	RejectedCIDRs []string             `json:"rejected_cidrs,omitempty"`
	TCPReachable  bool                 `json:"tcp_reachable"`
	TCPLatencyMs  int64                `json:"tcp_latency_ms"`
	HTTPStatus    int                  `json:"http_status,omitempty"`
	HTTPTitle     string               `json:"http_title,omitempty"`
	Server        string               `json:"server,omitempty"`
	Fingerprints  []ProductFingerprint `json:"fingerprints,omitempty"`
	NucleiTags    []string             `json:"nuclei_tags,omitempty"`
	AllowRules    []LabAllowRule       `json:"allow_rules"`
	Hints         []string             `json:"hints,omitempty"`
	Error         string               `json:"error,omitempty"`
}

// ParseLabCIDRs validates operator-supplied lab CIDRs, rejecting malformed CIDRs,
// loopback/link-local/cloud-metadata ranges (IsNeverAllowedIP), and overly broad masks.
func ParseLabCIDRs(cidrs []string, raw string) (valid []string, rejected []string) {
	candidates := make([]string, 0, len(cidrs)+8)
	candidates = append(candidates, cidrs...)
	if strings.TrimSpace(raw) != "" {
		repl := strings.NewReplacer(",", "\n", ";", "\n", " ", "\n", "\r\n", "\n")
		for _, tok := range strings.Split(repl.Replace(raw), "\n") {
			if t := strings.TrimSpace(tok); t != "" {
				candidates = append(candidates, t)
			}
		}
	}
	seen := map[string]struct{}{}
	for _, c := range candidates {
		s := strings.TrimSpace(c)
		if s == "" {
			continue
		}
		// Allow plain IP entries as /32 or /128
		if addr, err := netip.ParseAddr(s); err == nil {
			addr = addr.Unmap().WithZone("")
			if sandbox.IsNeverAllowedIP(addr) {
				rejected = append(rejected, s+"（禁止环回/链路本地/云元数据地址）")
				continue
			}
			bits := 32
			if addr.Is6() {
				bits = 128
			}
			s = netip.PrefixFrom(addr, bits).String()
		}
		pfx, err := netip.ParsePrefix(s)
		if err != nil {
			rejected = append(rejected, s+"（无效 CIDR 格式）")
			continue
		}
		pfx = pfx.Masked()
		addr := pfx.Addr().Unmap()
		if addr.Is4() && pfx.Bits() < 16 {
			rejected = append(rejected, s+"（IPv4 掩码过宽，靶场放行请限制在 /16～/32）")
			continue
		}
		if addr.Is6() && pfx.Bits() < 64 {
			rejected = append(rejected, s+"（IPv6 掩码过宽，靶场放行请限制在 /64～/128）")
			continue
		}
		if sandbox.IsNeverAllowedIP(addr) {
			rejected = append(rejected, s+"（命中禁止放行的环回/元数据段）")
			continue
		}
		norm := pfx.String()
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		valid = append(valid, norm)
		if len(valid) >= 16 {
			break
		}
	}
	sort.Strings(valid)
	return valid, rejected
}

// ProbeLabConnectivity checks sanctioned connectivity to an authorized lab target
// and derives the exact allow rules needed by artex-egress-proxy.
func ProbeLabConnectivity(ctx context.Context, req LabRangeProbeRequest) (*LabRangeProbeResult, error) {
	rawURL := strings.TrimSpace(req.EntryURL)
	if rawURL == "" {
		return nil, fmt.Errorf("请提供授权靶场入口地址（如 http://10.10.11.20:8080 或 http://host.docker.internal:8080）")
	}
	if !strings.HasPrefix(strings.ToLower(rawURL), "http://") && !strings.HasPrefix(strings.ToLower(rawURL), "https://") {
		rawURL = "http://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("无效的靶场 URL: %q", req.EntryURL)
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if host == "" {
		return nil, fmt.Errorf("靶场 URL 缺少主机名或 IP")
	}
	if blocked, reason := CheckSensitiveDomainBlock(host); blocked {
		return nil, fmt.Errorf("%s", reason)
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	validCIDRs, rejectedCIDRs := ParseLabCIDRs(req.LabCIDRs, req.RawCIDRs)
	res := &LabRangeProbeResult{
		NormalizedURL: u.String(),
		Host:          host,
		Port:          port,
		ResolvedIPs:   []string{},
		ValidCIDRs:    validCIDRs,
		RejectedCIDRs: rejectedCIDRs,
		AllowRules:    []LabAllowRule{},
		Hints:         []string{},
	}

	// Refuse explicit localhost/loopback/metadata input with actionable Docker host hint
	if host == "localhost" || host == "127.0.0.1" || host == "::1" {
		return nil, fmt.Errorf("容器内的 localhost/127.0.0.1 指向容器自身且被安全策略禁止；若靶场运行在宿主机，请改填 http://host.docker.internal:%s 或宿主机局域网 IP", port)
	}

	resolved := []netip.Addr{}
	if ip, pErr := netip.ParseAddr(host); pErr == nil {
		ip = ip.Unmap().WithZone("")
		if sandbox.IsNeverAllowedIP(ip) {
			return nil, fmt.Errorf("地址 %s 属于环回/链路本地/云元数据受保护网段，禁止放行", ip.String())
		}
		resolved = append(resolved, ip)
	} else {
		rCtx, rCancel := context.WithTimeout(ctx, 5*time.Second)
		addrs, lErr := net.DefaultResolver.LookupNetIP(rCtx, "ip", host)
		rCancel()
		if lErr != nil {
			res.Error = "DNS 解析失败: " + lErr.Error()
			res.Hints = append(res.Hints, "若为自定义靶场域名（如 target.htb），可在 .env 设置 ARTEX_TASK_EXTRA_HOSTS=target.htb:10.10.11.20 后重启 artex-runner，或直接使用靶机 IP 访问。")
		} else {
			for _, a := range addrs {
				a = a.Unmap().WithZone("")
				if sandbox.IsNeverAllowedIP(a) {
					continue
				}
				resolved = append(resolved, a)
			}
		}
	}

	// Build exact sanctioned allow rules for artex-egress-proxy
	ruleSeen := map[string]struct{}{}
	addRule := func(kind, pattern, note string) {
		key := kind + ":" + pattern
		if _, dup := ruleSeen[key]; dup {
			return
		}
		ruleSeen[key] = struct{}{}
		res.AllowRules = append(res.AllowRules, LabAllowRule{
			Action:  "allow",
			Kind:    kind,
			Pattern: pattern,
			Note:    note,
			Enabled: true,
		})
	}

	if _, pErr := netip.ParseAddr(host); pErr != nil {
		addRule("exact_domain", host, "授权靶场主机名放行")
	}
	for _, a := range resolved {
		res.ResolvedIPs = append(res.ResolvedIPs, a.String())
		addRule("exact_ip", a.String(), "授权靶场解析 IP 放行")
	}
	for _, c := range validCIDRs {
		addRule("cidr", c, "授权靶场隔离网段放行")
	}

	if host == "host.docker.internal" {
		res.Hints = append(res.Hints, "已识别宿主机网桥 host.docker.internal：artex-runner 默认注入 host.docker.internal:host-gateway，可直连宿主机开放端口的 Vulhub / DVWA / 本地靶场。")
	}

	// Fast TCP reachability check
	dialAddr := net.JoinHostPort(host, port)
	if len(resolved) > 0 {
		// Prefer IPv4 first if available
		chosen := resolved[0]
		for _, a := range resolved {
			if a.Is4() {
				chosen = a
				break
			}
		}
		dialAddr = net.JoinHostPort(chosen.String(), port)
	}
	t0 := time.Now()
	d := &net.Dialer{Timeout: 5 * time.Second}
	conn, dErr := d.DialContext(ctx, "tcp", dialAddr)
	if dErr != nil {
		if res.Error == "" {
			res.Error = "TCP 连通失败: " + dErr.Error()
		}
		res.Hints = append(res.Hints, "请确认靶机已启动、端口已监听（若在宿主机运行请监听 0.0.0.0 而非仅 127.0.0.1），或宿主机已连上 OpenVPN/WireGuard 靶场网络。")
		return res, nil
	}
	_ = conn.Close()
	res.TCPReachable = true
	res.TCPLatencyMs = time.Since(t0).Milliseconds()

	// Lightweight HTTP probe (read-only GET, insecure TLS allowed for self-signed lab certs)
	hClient := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // authorized isolated lab self-signed cert
		},
	}
	hReq, hErr := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if hErr == nil {
		hReq.Header.Set("User-Agent", "Mozilla/5.0 (compatible; FREEDOM-X10-LabProbe/1.0)")
		resp, doErr := hClient.Do(hReq)
		if doErr == nil {
			defer resp.Body.Close()
			res.HTTPStatus = resp.StatusCode
			res.Server = resp.Header.Get("Server")
			rawBody, _ := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
			body := string(rawBody)
			res.HTTPTitle = extractTitle(body)
			fps := FingerprintProduct(resp.Header, body)
			res.Fingerprints = fps
			tagSet := map[string]struct{}{}
			for _, fp := range fps {
				for _, t := range fp.NucleiTags {
					tagSet[t] = struct{}{}
				}
			}
			res.NucleiTags = sortedKeys(tagSet, 12)
		}
	}
	return res, nil
}
