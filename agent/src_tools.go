package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	srcMaxBodyBytes    = 1 << 20 // 1 MiB per fetched HTML/JS/JSON response
	srcHTTPTimeout     = 15 * time.Second
	srcDefaultScripts  = 12
	srcCapScripts      = 25
	srcCapDiffURLs     = 15
	srcCapDiffProfiles = 3
)

type safeClientBuilder struct {
	proxy         string
	caCert        string
	dialer        func(ctx context.Context, network, addr string) (net.Conn, error)
	checkRedirect func(req *http.Request, via []*http.Request) error
}

func (b safeClientBuilder) build() *http.Client {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if b.caCert != "" {
		if pem, err := os.ReadFile(b.caCert); err == nil {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				tlsCfg.RootCAs = pool
			}
		}
	}
	tr := &http.Transport{
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if b.dialer != nil {
		tr.DialContext = b.dialer
	}
	if b.proxy != "" {
		if pu, err := url.Parse(b.proxy); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   srcHTTPTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 6 {
				return fmt.Errorf("too many redirects")
			}
			if blocked, reason := CheckSensitiveDomainBlock(req.URL.Host); blocked {
				return fmt.Errorf("%s", reason)
			}
			if b.checkRedirect != nil {
				return b.checkRedirect(req, via)
			}
			return nil
		},
	}
}

func safeReadOnlyGET(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, rootDomain string) (status int, contentType string, retryAfter string, body string, blockClass FetchBlockClass, err error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return 0, "", "", "", BlockNone, fmt.Errorf("invalid http/https url: %q", rawURL)
	}
	if blocked, reason := CheckSensitiveDomainBlock(u.Host); blocked {
		return 0, "", "", "", BlockNone, fmt.Errorf("%s", reason)
	}
	if rootDomain != "" && !IsExactOrSubdomain(u.Host, rootDomain) {
		return 0, "", "", "", BlockNone, fmt.Errorf("[范围锁面] %s 不属于授权主域 %s 及其子域，已拒绝请求", u.Host, rootDomain)
	}

	taskID := ""
	if scope, ok := intercept.TargetScopeFromContext(ctx); ok {
		taskID = scope.TaskID
	}
	if taskID != "" {
		if paused := defaultFetchBreaker.Check(taskID, u); paused.Paused {
			return 0, "", paused.RetryAfter, "", paused.Class, fmt.Errorf("%s", paused.LastMessage)
		}
	}

	var resp *http.Response
	_, err = egress.Do(egressGovernor(), ctx, u, func() (struct{}, error) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if rerr != nil {
			return struct{}{}, rerr
		}
		req.Header.Set("Accept", "*/*")
		req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
		for k, v := range headers {
			if strings.TrimSpace(k) != "" {
				req.Header.Set(k, v)
			}
		}
		resp, rerr = client.Do(req)
		return struct{}{}, rerr
	})
	if err != nil {
		return 0, "", "", "", BlockNone, err
	}
	defer resp.Body.Close()

	limited, rerr := io.ReadAll(io.LimitReader(resp.Body, srcMaxBodyBytes))
	if rerr != nil {
		return resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Retry-After"), "", BlockNone, rerr
	}
	body = string(limited)
	status = resp.StatusCode
	contentType = resp.Header.Get("Content-Type")
	retryAfter = resp.Header.Get("Retry-After")
	blockClass = ClassifyFetchBlock(status, body)
	if taskID != "" {
		st := defaultFetchBreaker.Record(taskID, u, blockClass, retryAfter)
		if st.Paused {
			return status, contentType, retryAfter, body, blockClass, fmt.Errorf("%s", st.LastMessage)
		}
	}
	return status, contentType, retryAfter, body, blockClass, nil
}

// withWebFetchAndSRCTools adds the three deterministic read-only SRC surface
// tools (js_surface_extract, passive_scope_recon, auth_diff_probe) alongside
// WebFetch, reusing its proxy/CA/dialer/redirect/scope/breaker protections.
// WebFetch remains the last element to preserve caller ordering invariants.
func withWebFetchAndSRCTools(ctx context.Context, tools []actool.CoreTool, proxy, caCert string) []actool.CoreTool {
	scope, scoped := intercept.TargetScopeFromContext(ctx)
	dialer := intercept.PinnedDialer("WebFetch", scoped)
	checkRedirect := intercept.RedirectCheck("WebFetch")
	srcProxy := proxy
	if SandboxRequired() {
		policyFn := func(callCtx context.Context) *sandbox.EgressPolicy {
			if _, ok := SandboxRunInfoFromContext(callCtx); ok {
				return SandboxEgressPolicy(callCtx)
			}
			return SandboxEgressPolicy(ctx)
		}
		dialer = sandboxScopeDialContextDynamic("WebFetch", policyFn, SandboxProxyHop(srcProxy), dialer)
		checkRedirect = sandboxRedirectCheckDynamic(policyFn, checkRedirect)
	} else if caCert != "" {
		if taskID := recordingProxyTaskID(ctx, nil); taskID != "" {
			srcProxy = RecordingProxyTaskURLFor(srcProxy, taskID, false)
		}
	}
	builder := safeClientBuilder{
		proxy:         srcProxy,
		caCert:        caCert,
		dialer:        dialer,
		checkRedirect: checkRedirect,
	}
	_ = scope
	srcTools := []actool.CoreTool{
		newJSSurfaceExtractTool(builder),
		newPassiveScopeReconTool(builder),
		newAuthDiffProbeTool(builder),
	}
	out := make([]actool.CoreTool, 0, len(tools)+len(srcTools)+1)
	out = append(out, tools...)
	out = append(out, srcTools...)
	return withWebFetch(ctx, out, proxy, caCert)
}

var (
	reScriptSrc      = regexp.MustCompile(`(?i)<script[^>]+src=["']([^"'<>]+)["']`)
	reChunkPath      = regexp.MustCompile(`["']((?:/|\./)?(?:static/js|assets|js|chunks)/[A-Za-z0-9_.\-/]+\.js(?:\?[^"']*)?)["']`)
	reSourceMap      = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s'"]+)`)
	reAPIPath        = regexp.MustCompile(`["'](/(?:api|v[1-9]|admin|manage|mgmt|auth|sso|cas|oauth|oidc|user|users|student|teacher|staff|finance|pay|order|score|grade|course|file|files|upload|download|export|import|preview|report|audit|approve|config|system|sys|druid|actuator|swagger|v2/api-docs|v3/api-docs|graphql|rest|service|portal|gateway|open|public|internal)[A-Za-z0-9_.\-/:{}$]*(?:\?[^"'\s<>]{1,120})?|/[A-Za-z0-9_.\-/]+\.(?:do|action|asmx|wsdl|jsp|php|json)(?:\?[^"'\s<>]{1,120})?)["']`)
	reURLHost        = regexp.MustCompile(`https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::\d+)?`)
	reCryptoHint     = regexp.MustCompile(`(?i)\b(CryptoJS|JSEncrypt|sm2|sm3|sm4|AES\.encrypt|RSAEncrypt|X-Signature|X-Sign|hmacSHA256|md5\s*\()`)
	reSecretKeyHint  = regexp.MustCompile(`(?i)\b(accessKeyId|accessKeySecret|appSecret|client_secret|demoPassword|testPassword|defaultPassword|Authorization\s*[:=]\s*["']Bearer)`)
	reHighValRoute   = regexp.MustCompile(`(?i)(admin|manage|export|download|upload|preview|import|audit|approve|config|debug|swagger|actuator|druid|token|sso|oauth|password|reset|role|permission|user|student|finance|pay|score|grade)`)
	reRobotsPath     = regexp.MustCompile(`(?im)^(?:Disallow|Allow)\s*:\s*(\S+)`)
	reSitemapLoc     = regexp.MustCompile(`(?i)<loc>\s*([^<\s]+)\s*</loc>`)
	reLoginGateText  = regexp.MustCompile(`(?i)(请登录|请先登录|未登录|登录已过期|会话过期|not logged in|please log ?in|unauthorized|invalid token|token expired|authentication required)`)
)

// ExtractJSSurface deterministically parses HTML/JS payloads to recover SPA
// routes, API paths, same-domain hosts, sourcemaps, crypto/sign hooks, and
// masked secret/demo clues.
type JSSurfaceReport struct {
	TargetURL         string   `json:"target_url"`
	RootDomain        string   `json:"root_domain"`
	Status            int      `json:"status"`
	ScriptsDiscovered int      `json:"scripts_discovered"`
	ScriptsFetched    int      `json:"scripts_fetched"`
	APIPaths          []string `json:"api_paths"`
	HighValueRoutes   []string `json:"high_value_routes"`
	SameDomainHosts   []string `json:"same_domain_hosts"`
	SourceMapRefs     []string `json:"sourcemap_refs"`
	CryptoOrSignHints []string `json:"crypto_or_sign_hints"`
	SecretOrDemoHints []string `json:"secret_or_demo_hints"`
	Warnings          []string `json:"warnings,omitempty"`
}

func extractFromSource(src, rootDomain string, apiSet, highSet, hostSet, mapSet, cryptoSet, secretSet map[string]struct{}) {
	for _, m := range reAPIPath.FindAllStringSubmatch(src, 400) {
		p := strings.TrimSpace(m[1])
		if len(p) < 2 || len(p) > 160 || strings.HasPrefix(p, "//") {
			continue
		}
		apiSet[p] = struct{}{}
		if reHighValRoute.MatchString(p) {
			highSet[p] = struct{}{}
		}
	}
	for _, m := range reURLHost.FindAllStringSubmatch(src, 300) {
		h := normalizeHostForScope(m[1])
		if h == "" {
			continue
		}
		if blocked, _ := CheckSensitiveDomainBlock(h); blocked {
			continue
		}
		if rootDomain == "" || IsExactOrSubdomain(h, rootDomain) {
			hostSet[h] = struct{}{}
		}
	}
	for _, m := range reSourceMap.FindAllStringSubmatch(src, 40) {
		mapSet[strings.TrimSpace(m[1])] = struct{}{}
	}
	for _, m := range reCryptoHint.FindAllStringSubmatch(src, 40) {
		cryptoSet[m[1]] = struct{}{}
	}
	for _, m := range reSecretKeyHint.FindAllStringSubmatch(src, 40) {
		secretSet[m[1]] = struct{}{}
	}
}

func sortedKeys(m map[string]struct{}, limit int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		return out[:limit]
	}
	return out
}

func resolveRelative(base *url.URL, ref string) string {
	ref = strings.TrimSpace(ref)
	if ref == "" || strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "javascript:") {
		return ""
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ru).String()
}

func newJSSurfaceExtractTool(builder safeClientBuilder) actool.CoreTool {
	schema := obj(map[string]any{
		"url":         str("Target web page URL to inspect (HTTP/HTTPS, in-scope)."),
		"root_domain": str("Optional strict root domain lock (e.g. example.edu.cn). Defaults to the target URL host."),
		"max_scripts": intp("Maximum JS/chunk files to fetch (default 12, max 25)."),
	}, "url")
	desc := "Deterministic read-only SPA/frontend surface extractor: fetches HTML and same-domain JS/async chunks through the paced recording client, extracting API endpoints, high-value admin/export/upload routes, same-domain hosts, sourcemaps, crypto/sign hooks, and masked secret/demo clues. Respects gov/mil block and WAF circuit breaker."
	return readTool("js_surface_extract", desc, schema, func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in struct {
			URL        string `json:"url"`
			RootDomain string `json:"root_domain"`
			MaxScripts int    `json:"max_scripts"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("invalid input: " + err.Error()), nil
		}
		baseURL, err := url.Parse(strings.TrimSpace(in.URL))
		if err != nil || baseURL.Host == "" {
			return actool.Errorf("invalid url"), nil
		}
		root := normalizeHostForScope(in.RootDomain)
		if root == "" {
			root = ExtractRegistrableRoot(baseURL.Host)
		}
		maxScripts := in.MaxScripts
		if maxScripts <= 0 {
			maxScripts = srcDefaultScripts
		}
		if maxScripts > srcCapScripts {
			maxScripts = srcCapScripts
		}

		client := builder.build()
		status, _, _, html, cls, err := safeReadOnlyGET(ctx, client, baseURL.String(), nil, root)
		if err != nil {
			return actool.Errorf("js_surface_extract failed: " + err.Error()), nil
		}

		rep := JSSurfaceReport{
			TargetURL:  baseURL.String(),
			RootDomain: root,
			Status:     status,
		}
		if cls != BlockNone {
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("主页触发分类 %s", cls.LabelZH()))
		}

		apiSet := map[string]struct{}{}
		highSet := map[string]struct{}{}
		hostSet := map[string]struct{}{}
		mapSet := map[string]struct{}{}
		cryptoSet := map[string]struct{}{}
		secretSet := map[string]struct{}{}
		extractFromSource(html, root, apiSet, highSet, hostSet, mapSet, cryptoSet, secretSet)

		queue := make([]string, 0, maxScripts*2)
		seenScripts := map[string]bool{}
		enqueue := func(rawRef string) {
			resolved := resolveRelative(baseURL, rawRef)
			if resolved == "" || seenScripts[resolved] {
				return
			}
			ru, err := url.Parse(resolved)
			if err != nil || !IsExactOrSubdomain(ru.Host, root) {
				return
			}
			seenScripts[resolved] = true
			queue = append(queue, resolved)
		}

		for _, m := range reScriptSrc.FindAllStringSubmatch(html, 80) {
			enqueue(m[1])
		}
		for _, m := range reChunkPath.FindAllStringSubmatch(html, 80) {
			enqueue(m[1])
		}

		fetched := 0
		for i := 0; i < len(queue) && fetched < maxScripts; i++ {
			jsURL := queue[i]
			jsStatus, _, _, jsBody, jsCls, jerr := safeReadOnlyGET(ctx, client, jsURL, nil, root)
			if jerr != nil {
				rep.Warnings = append(rep.Warnings, fmt.Sprintf("跳过 %s: %v", jsURL, jerr))
				if strings.Contains(jerr.Error(), "自动熔断") {
					break
				}
				continue
			}
			fetched++
			if jsStatus >= 400 || jsCls.TripsBreaker() {
				continue
			}
			extractFromSource(jsBody, root, apiSet, highSet, hostSet, mapSet, cryptoSet, secretSet)
			for _, m := range reChunkPath.FindAllStringSubmatch(jsBody, 40) {
				enqueue(m[1])
			}
		}

		rep.ScriptsDiscovered = len(seenScripts)
		rep.ScriptsFetched = fetched
		rep.APIPaths = sortedKeys(apiSet, 200)
		rep.HighValueRoutes = sortedKeys(highSet, 100)
		rep.SameDomainHosts = sortedKeys(hostSet, 100)
		rep.SourceMapRefs = sortedKeys(mapSet, 40)
		rep.CryptoOrSignHints = sortedKeys(cryptoSet, 30)
		rep.SecretOrDemoHints = sortedKeys(secretSet, 30)

		b, _ := json.MarshalIndent(rep, "", "  ")
		return actool.Text(report.MaskSensitivePII(string(b))), nil
	})
}

// PassiveReconReport captures strictly scoped subdomains and passive public clues.
type PassiveReconReport struct {
	RootDomain        string   `json:"root_domain"`
	Subdomains        []string `json:"subdomains"`
	RobotsPaths       []string `json:"robots_paths"`
	SitemapURLs       []string `json:"sitemap_urls"`
	SearchFallbackDks []string `json:"search_fallback_queries"`
	Notes             []string `json:"notes,omitempty"`
}

func newPassiveScopeReconTool(builder safeClientBuilder) actool.CoreTool {
	schema := obj(map[string]any{
		"root_domain":        str("Strict authorized root domain (e.g. example.edu.cn). Government/military domains are refused."),
		"include_crtsh":      map[string]any{"type": "boolean", "description": "Query public crt.sh CT logs for %.root_domain (default true)."},
		"include_site_files": map[string]any{"type": "boolean", "description": "Read robots.txt and sitemap.xml on root_domain (default true)."},
	}, "root_domain")
	desc := "Zero-FOFA strictly scoped passive subdomain and entry-point discovery (crt.sh CT logs + robots.txt + sitemap.xml + Baidu/Bing site: query templates). Enforces exact/subdomain lock and unconditionally rejects government/military and affiliated third-party enterprise domains."
	return readTool("passive_scope_recon", desc, schema, func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in struct {
			RootDomain       string `json:"root_domain"`
			IncludeCrtsh     *bool  `json:"include_crtsh"`
			IncludeSiteFiles *bool  `json:"include_site_files"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("invalid input: " + err.Error()), nil
		}
		root := ExtractRegistrableRoot(in.RootDomain)
		if root == "" || !strings.Contains(root, ".") {
			return actool.Errorf("root_domain must be a valid domain"), nil
		}
		if blocked, reason := CheckSensitiveDomainBlock(root); blocked {
			return actool.Errorf(reason), nil
		}

		doCrt := in.IncludeCrtsh == nil || *in.IncludeCrtsh
		doSite := in.IncludeSiteFiles == nil || *in.IncludeSiteFiles

		subSet := map[string]struct{}{root: {}}
		robotSet := map[string]struct{}{}
		sitemapSet := map[string]struct{}{}
		var notes []string

		client := builder.build()

		if doCrt {
			crtURL := "https://crt.sh/?q=" + url.QueryEscape("%."+root) + "&output=json"
			req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, crtURL, nil)
			if rerr == nil {
				resp, cerr := client.Do(req)
				if cerr != nil {
					if strings.Contains(cerr.Error(), "not in task scope") {
						notes = append(notes, "crt.sh 受任务沙箱出站白名单策略隔离（合规设计），已自动转为首页链接/robots/sitemap 同域子域抽提，并可直接使用任务描述中的前置子域清单")
					} else {
						notes = append(notes, fmt.Sprintf("crt.sh 暂不可达: %v", cerr))
					}
				} else {
					rawCrt, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
					resp.Body.Close()
					var entries []struct {
						NameValue string `json:"name_value"`
					}
					if json.Unmarshal(rawCrt, &entries) == nil {
						for _, e := range entries {
							for _, line := range strings.Split(e.NameValue, "\n") {
								h := normalizeHostForScope(strings.TrimPrefix(strings.TrimSpace(line), "*."))
								if h == "" {
									continue
								}
								if blocked, _ := CheckSensitiveDomainBlock(h); blocked {
									continue
								}
								if IsExactOrSubdomain(h, root) {
									subSet[h] = struct{}{}
								}
							}
						}
					} else {
						notes = append(notes, fmt.Sprintf("crt.sh 返回非 JSON（HTTP %d）", resp.StatusCode))
					}
				}
			}
		}

		if doSite {
			// Also harvest same-domain business subdomains from homepage HTML links (in-scope)
			for _, homeURL := range []string{"https://" + root + "/", "https://www." + root + "/"} {
				if st, _, _, body, _, err := safeReadOnlyGET(ctx, client, homeURL, nil, root); err == nil && st > 0 && st < 500 && len(body) > 0 {
					for _, m := range reURLHost.FindAllStringSubmatch(body, 300) {
						h := normalizeHostForScope(m[1])
						if h == "" {
							continue
						}
						if blocked, _ := CheckSensitiveDomainBlock(h); blocked {
							continue
						}
						if IsExactOrSubdomain(h, root) {
							subSet[h] = struct{}{}
						}
					}
					break
				}
			}
			if st, _, _, body, _, err := safeReadOnlyGET(ctx, client, "https://"+root+"/robots.txt", nil, root); err == nil && st == 200 {
				for _, m := range reRobotsPath.FindAllStringSubmatch(body, 80) {
					robotSet[m[1]] = struct{}{}
				}
			}
			if st, _, _, body, _, err := safeReadOnlyGET(ctx, client, "https://"+root+"/sitemap.xml", nil, root); err == nil && st == 200 {
				for _, m := range reSitemapLoc.FindAllStringSubmatch(body, 120) {
					loc := strings.TrimSpace(m[1])
					if lu, err := url.Parse(loc); err == nil && IsExactOrSubdomain(lu.Host, root) {
						subSet[normalizeHostForScope(lu.Host)] = struct{}{}
						sitemapSet[loc] = struct{}{}
					}
				}
			}
		}

		rep := PassiveReconReport{
			RootDomain:  root,
			Subdomains:  sortedKeys(subSet, 300),
			RobotsPaths: sortedKeys(robotSet, 100),
			SitemapURLs: sortedKeys(sitemapSet, 60),
			SearchFallbackDks: []string{
				fmt.Sprintf("site:%s -www", root),
				fmt.Sprintf("site:%s (inurl:login OR inurl:sso OR inurl:admin)", root),
				fmt.Sprintf("site:%s (inurl:api OR inurl:swagger OR inurl:actuator OR inurl:druid)", root),
				fmt.Sprintf("site:%s (inurl:export OR inurl:download OR inurl:upload OR inurl:preview)", root),
				fmt.Sprintf("site:%s (inurl:test OR inurl:dev OR inurl:v1 OR inurl:old)", root),
			},
			Notes: notes,
		}
		b, _ := json.MarshalIndent(rep, "", "  ")
		return actool.Text(string(b)), nil
	})
}

type authProfileOutcome struct {
	Profile       string                  `json:"profile"`
	Status        int                     `json:"status"`
	Bytes         int                     `json:"bytes"`
	BlockClass    FetchBlockClass         `json:"block_class,omitempty"`
	JSONKeys      []string                `json:"json_keys,omitempty"`
	LooksLogin    bool                    `json:"looks_like_login_gate"`
	LooksEmpty    bool                    `json:"looks_like_empty_list"`
	IDCardGate    *report.IDCardGateResult `json:"id_card_gate,omitempty"`
	MaskedSnippet string                  `json:"masked_snippet,omitempty"`
	Error         string                  `json:"error,omitempty"`
}

type authDiffEndpointReport struct {
	URL      string               `json:"url"`
	Signals  []string             `json:"signals,omitempty"`
	Outcomes []authProfileOutcome `json:"outcomes"`
}

func analyzeBodyForDiff(status int, body string, cls FetchBlockClass) (jsonKeys []string, looksLogin, looksEmpty bool, idGate *report.IDCardGateResult) {
	trimmed := strings.TrimSpace(body)
	looksLogin = status == 401 || (status == 403 && cls == BlockApp403) || reLoginGateText.MatchString(trimmed)
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]any
		if json.Unmarshal([]byte(trimmed), &obj) == nil {
			for k := range obj {
				jsonKeys = append(jsonKeys, k)
			}
			sort.Strings(jsonKeys)
			if len(jsonKeys) > 15 {
				jsonKeys = jsonKeys[:15]
			}
			for _, k := range []string{"data", "list", "rows", "records", "items"} {
				if v, ok := obj[k]; ok {
					if arr, isArr := v.([]any); isArr && len(arr) == 0 {
						looksEmpty = true
					}
				}
			}
		}
	} else if trimmed == "[]" || trimmed == "{}" || trimmed == "" {
		looksEmpty = true
	}
	if status == 200 && len(trimmed) > 0 {
		g := report.EvaluateIDCardLeakGate(trimmed)
		if g.UniqueCount > 0 {
			idGate = &g
		}
	}
	return jsonKeys, looksLogin, looksEmpty, idGate
}

func newAuthDiffProbeTool(builder safeClientBuilder) actool.CoreTool {
	schema := obj(map[string]any{
		"urls":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Up to 15 in-scope read-only GET URLs to test across anon and auth profiles."},
		"root_domain": str("Optional strict root domain lock (e.g. example.edu.cn)."),
		"profiles":    map[string]any{"type": "object", "description": "Optional map of up to 3 named header maps, e.g. {\"userA\":{\"Cookie\":\"...\"},\"userB\":{\"Cookie\":\"...\"}}. Anonymous ('anon') is always tested."},
	}, "urls")
	desc := "Authorized read-only GET authorization differential prober: compares anon vs optional userA/userB session profiles across up to 15 endpoints, automatically filtering standard login gates/empty lists, detecting unauth data exposure, cross-account IDOR similarity, and >3 valid CN ID-card leaks (all PII auto-masked). Respects gov/mil block, rate profile, and WAF breaker."
	return readTool("auth_diff_probe", desc, schema, func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var in struct {
			URLs       []string                     `json:"urls"`
			RootDomain string                       `json:"root_domain"`
			Profiles   map[string]map[string]string `json:"profiles"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return actool.Errorf("invalid input: " + err.Error()), nil
		}
		if len(in.URLs) == 0 {
			return actool.Errorf("urls must not be empty"), nil
		}
		if len(in.URLs) > srcCapDiffURLs {
			in.URLs = in.URLs[:srcCapDiffURLs]
		}
		root := normalizeHostForScope(in.RootDomain)

		profileNames := []string{"anon"}
		if len(in.Profiles) > 0 {
			names := make([]string, 0, len(in.Profiles))
			for k := range in.Profiles {
				if k != "" && k != "anon" {
					names = append(names, k)
				}
			}
			sort.Strings(names)
			if len(names) > srcCapDiffProfiles {
				names = names[:srcCapDiffProfiles]
			}
			profileNames = append(profileNames, names...)
		}

		client := builder.build()
		reports := make([]authDiffEndpointReport, 0, len(in.URLs))

		for _, u := range in.URLs {
			ep := authDiffEndpointReport{URL: u}
			var anonOut *authProfileOutcome
			auth200s := make([]authProfileOutcome, 0)

			for _, pname := range profileNames {
				var hdrs map[string]string
				if pname != "anon" {
					hdrs = in.Profiles[pname]
				}
				st, _, _, body, cls, err := safeReadOnlyGET(ctx, client, u, hdrs, root)
				o := authProfileOutcome{
					Profile:    pname,
					Status:     st,
					Bytes:      len(body),
					BlockClass: cls,
				}
				if err != nil {
					o.Error = err.Error()
					if cls.TripsBreaker() {
						ep.Signals = append(ep.Signals, "WAF_OR_CHALLENGE_BLOCKED")
					}
					ep.Outcomes = append(ep.Outcomes, o)
					continue
				}
				keys, looksLogin, looksEmpty, idGate := analyzeBodyForDiff(st, body, cls)
				o.JSONKeys = keys
				o.LooksLogin = looksLogin
				o.LooksEmpty = looksEmpty
				o.IDCardGate = idGate
				o.MaskedSnippet = report.MaskSensitivePII(clipForBreaker(strings.TrimSpace(body), 240))
				if idGate != nil && idGate.Passed {
					ep.Signals = append(ep.Signals, fmt.Sprintf("ID_CARD_OVER_3_HIT(%s:%d)", pname, idGate.UniqueCount))
				}
				if pname == "anon" {
					cp := o
					anonOut = &cp
					if st == 200 && !looksLogin && !looksEmpty && len(keys) > 0 && !cls.TripsBreaker() {
						ep.Signals = append(ep.Signals, "UNAUTH_DATA_SIGNAL")
					}
				} else if st == 200 && !looksLogin && !looksEmpty && len(keys) > 0 && !cls.TripsBreaker() {
					auth200s = append(auth200s, o)
				}
				ep.Outcomes = append(ep.Outcomes, o)
			}

			if len(auth200s) >= 2 && (anonOut == nil || anonOut.LooksLogin || anonOut.Status != 200) {
				if strings.Join(auth200s[0].JSONKeys, ",") == strings.Join(auth200s[1].JSONKeys, ",") && auth200s[0].Bytes > 20 && auth200s[1].Bytes > 20 {
					ep.Signals = append(ep.Signals, fmt.Sprintf("CROSS_ACCOUNT_SIMILARITY(%s vs %s)", auth200s[0].Profile, auth200s[1].Profile))
				}
			}
			reports = append(reports, ep)
		}

		b, _ := json.MarshalIndent(map[string]any{"endpoints": reports}, "", "  ")
		return actool.Text(string(b)), nil
	})
}
