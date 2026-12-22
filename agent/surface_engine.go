package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/report"
)

// SurfaceScanRequest configures a zero-LLM deterministic read-only surface scan
// strictly locked to RootDomain and its own subdomains.
type SurfaceScanRequest struct {
	TargetURL          string `json:"target_url"`
	RootDomain         string `json:"root_domain"`
	IncludePassive     bool   `json:"include_passive"`
	IncludeSearch      bool   `json:"include_search"`
	MaxHostsToProbe    int    `json:"max_hosts_to_probe"`
	MaxScriptsPerHost  int    `json:"max_scripts_per_host"`
	ProxyAddr          string `json:"-"`
	ProxyCACert        string `json:"-"`
}

// ProductFingerprint identifies a detected web product/framework/component.
type ProductFingerprint struct {
	Product          string   `json:"product"`
	Category         string   `json:"category"` // oa / framework / middleware / devops / auth / cms / spa
	VersionHint      string   `json:"version_hint,omitempty"`
	Evidence         string   `json:"evidence"`
	GenericCandidate bool     `json:"generic_candidate"` // true = product-level (A-class / CNVD candidate)
	NucleiTags       []string `json:"nuclei_tags,omitempty"`
}

// TieredHost represents one probed in-scope host with L0-L3 triage and fingerprints.
type TieredHost struct {
	Host         string               `json:"host"`
	URL          string               `json:"url"`
	Status       int                  `json:"status"`
	Title        string               `json:"title,omitempty"`
	Server       string               `json:"server,omitempty"`
	ContentType  string               `json:"content_type,omitempty"`
	Tier         string               `json:"tier"` // L3 / L2 / L1 / L0
	TierReason   string               `json:"tier_reason"`
	BlockClass   FetchBlockClass      `json:"block_class,omitempty"`
	Fingerprints []ProductFingerprint `json:"fingerprints,omitempty"`
	ScriptsCount int                  `json:"scripts_count"`
	APIsCount    int                  `json:"apis_count"`
	Error        string               `json:"error,omitempty"`
}

// SemanticAPIEndpoint represents an extracted API/route tagged by risk semantics.
type SemanticAPIEndpoint struct {
	URL           string   `json:"url"`
	Host          string   `json:"host"`
	Path          string   `json:"path"`
	Source        string   `json:"source"` // js_extract / traffic / metadata
	RiskTags      []string `json:"risk_tags"`
	PriorityScore int      `json:"priority_score"`
	AuditHint     string   `json:"audit_hint"`
}

// SurfaceScanResult is the structured output of the deterministic Web engine.
type SurfaceScanResult struct {
	RootDomain            string                `json:"root_domain"`
	StartedAt             string                `json:"started_at"`
	DurationMs            int64                 `json:"duration_ms"`
	PassiveSubdomains     []string              `json:"passive_subdomains"`
	PassiveSources        map[string]int        `json:"passive_sources"`
	Hosts                 []TieredHost          `json:"hosts"`
	Fingerprints          []ProductFingerprint  `json:"fingerprints"`
	Endpoints             []SemanticAPIEndpoint `json:"endpoints"`
	HiddenRoutes          []string              `json:"hidden_routes"`
	SecretHints           []string              `json:"secret_hints"`
	AsyncChunksFetched    int                   `json:"async_chunks_fetched"`
	SourceMaps            []SourceMapExposure   `json:"source_maps,omitempty"`
	APIBasePrefixes       []string              `json:"api_base_prefixes,omitempty"`
	ParamHints            []string              `json:"param_hints,omitempty"`
	RecommendedNucleiTags []string              `json:"recommended_nuclei_tags,omitempty"`
	SuggestedNucleiCmd    string                `json:"suggested_nuclei_cmd,omitempty"`
	Warnings              []string              `json:"warnings,omitempty"`
}

// AuthDiffMatrixRequest runs structured read-only anon vs account A vs account B comparison.
type AuthDiffMatrixRequest struct {
	RootDomain  string                       `json:"root_domain"`
	URLs        []string                     `json:"urls"`
	Profiles    map[string]map[string]string `json:"profiles"`
	ProxyAddr   string                       `json:"-"`
	ProxyCACert string                       `json:"-"`
}

// AuthDiffMatrixResult wraps structured endpoint differential rows.
type AuthDiffMatrixResult struct {
	RootDomain string                   `json:"root_domain"`
	CheckedAt  string                   `json:"checked_at"`
	DurationMs int64                    `json:"duration_ms"`
	Endpoints  []authDiffEndpointReport `json:"endpoints"`
}

var (
	reHTMLTitle   = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	reVersionHint = regexp.MustCompile(`(?i)\b(?:v|ver|version)?\s*([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[a-z0-9.]+)?)\b`)
)

type fpSignature struct {
	product          string
	category         string
	genericCandidate bool
	headerNeedle     string
	cookieNeedle     string
	bodyNeedles      []string
}

var curatedProductSignatures = []fpSignature{
	{product: "RuoYi (若依管理系统)", category: "framework", genericCandidate: true, bodyNeedles: []string{"ruoyi", "若依后台管理系统", "ruoyi-ui", "/captchaImage"}},
	{product: "JeecgBoot", category: "framework", genericCandidate: true, bodyNeedles: []string{"jeecg-boot", "jeecgboot", "/sys/randomImage"}},
	{product: "Swagger / Knife4j OpenAPI", category: "framework", genericCandidate: true, bodyNeedles: []string{"swagger-ui", "knife4j", "doc.html", "openapi"}},
	{product: "Alibaba Nacos", category: "middleware", genericCandidate: true, bodyNeedles: []string{"nacos", "/nacos/v1/"}},
	{product: "Alibaba Druid Monitor", category: "middleware", genericCandidate: true, bodyNeedles: []string{"druid stat", "druid/index.html", "alibaba druid"}},
	{product: "Apache Shiro", category: "framework", genericCandidate: true, cookieNeedle: "rememberme="},
	{product: "Spring Boot / Spring MVC", category: "framework", genericCandidate: true, bodyNeedles: []string{"whitelabel error page", "spring-boot", "/actuator"}},
	{product: "ThinkPHP", category: "framework", genericCandidate: true, headerNeedle: "thinkphp", bodyNeedles: []string{"thinkphp", "think\\exception", "tp5", "tp6"}},
	{product: "FastAdmin", category: "cms", genericCandidate: true, bodyNeedles: []string{"fastadmin", "require-backend.min.js"}},
	{product: "泛微 OA (Weaver Ecology / E-Office)", category: "oa", genericCandidate: true, cookieNeedle: "ecology_jsessionid", bodyNeedles: []string{"weaver", "e-cology", "e-office", "/wui/index.html"}},
	{product: "致远 OA (Seeyon)", category: "oa", genericCandidate: true, bodyNeedles: []string{"seeyon", "/seeyon/", "a8-v5"}},
	{product: "蓝凌 OA (Landray EKP)", category: "oa", genericCandidate: true, bodyNeedles: []string{"landray", "/sys/ui/", "ekp"}},
	{product: "用友 NC / U8 / GRP", category: "oa", genericCandidate: true, bodyNeedles: []string{"yonyou", "ufida", "/uapws/", "nccloud"}},
	{product: "金蝶云星空 / EAS (Kingdee)", category: "oa", genericCandidate: true, bodyNeedles: []string{"kingdee", "k3cloud", "easportal"}},
	{product: "CAS / 统一身份认证", category: "auth", genericCandidate: true, bodyNeedles: []string{"/cas/login", "authserver/login", "统一身份认证", "ids/login"}},
	{product: "金智教育统一认证 / 信息门户 (Wisedu)", category: "auth", genericCandidate: true, bodyNeedles: []string{"wisedu", "ids/custom/", "ehallapp", "emap/"}},
	{product: "正方教务系统 (ZFSoft)", category: "oa", genericCandidate: true, bodyNeedles: []string{"zfsoft", "jwglxt", "正方软件", "zftal"}},
	{product: "强智教务系统 (QZ)", category: "oa", genericCandidate: true, bodyNeedles: []string{"jsxsd", "强智科技", "qzdatasoft"}},
	{product: "博达站群系统 (VSB / WebPlus)", category: "cms", genericCandidate: true, bodyNeedles: []string{"/system/resource/js/vsbscreen", "_sitegray/_sitegray.js", "vsb_content", "system/resource/code/"}},
	{product: "苏迪 WebPlus 站群", category: "cms", genericCandidate: true, bodyNeedles: []string{"/_upload/tpl/", "webplus", "sudytech"}},
	{product: "WebVPN / 校园 VPN 网关", category: "auth", genericCandidate: true, bodyNeedles: []string{"webvpn", "wengine-vpn", "vpn_login", "sslvpn"}},
	{product: "WordPress", category: "cms", genericCandidate: true, bodyNeedles: []string{"wp-content/", "wp-includes/", "wp-json"}},
	{product: "Discuz!", category: "cms", genericCandidate: true, bodyNeedles: []string{"discuz", "forum.php", "dz_"}},
	{product: "MinIO Object Storage", category: "middleware", genericCandidate: true, headerNeedle: "minio", bodyNeedles: []string{"minio console", "minio browser"}},
	{product: "GitLab", category: "devops", genericCandidate: true, cookieNeedle: "_gitlab_session", bodyNeedles: []string{"gitlab", "gon.gitlab_url"}},
	{product: "Jenkins", category: "devops", genericCandidate: true, headerNeedle: "x-jenkins", bodyNeedles: []string{"jenkins", "hudson"}},
	{product: "Grafana", category: "devops", genericCandidate: true, bodyNeedles: []string{"grafana", "grafanaBootData"}},
	{product: "Kibana", category: "devops", genericCandidate: true, headerNeedle: "kbn-name", bodyNeedles: []string{"kibana", "kbn-version"}},
	{product: "Harbor Registry", category: "devops", genericCandidate: true, bodyNeedles: []string{"harbor", "/api/v2.0/systeminfo"}},
	{product: "UEditor 富文本组件", category: "cms", genericCandidate: true, bodyNeedles: []string{"ueditor.config.js", "ueditor.all.min.js", "/ueditor/php/controller.php", "/ueditor/jsp/controller.jsp"}},
	{product: "GraphQL Endpoint", category: "framework", genericCandidate: true, bodyNeedles: []string{"__schema", "graphql playground", "graphiql", "/graphql"}},
	{product: "Keycloak IAM", category: "auth", genericCandidate: true, bodyNeedles: []string{"keycloak", "/realms/", "kc-login"}},
	{product: "Zabbix Monitor", category: "devops", genericCandidate: true, cookieNeedle: "zbx_session", bodyNeedles: []string{"zabbix", "zbx_sessionid"}},
	{product: "SonarQube", category: "devops", genericCandidate: true, bodyNeedles: []string{"sonarqube", "/api/system/status"}},
	{product: "JumpServer 堡垒机", category: "devops", genericCandidate: true, bodyNeedles: []string{"jumpserver", "luna/", "jms_"}},
	{product: "禅道项目管理 (ZenTao)", category: "oa", genericCandidate: true, cookieNeedle: "zentaosid", bodyNeedles: []string{"zentao", "zentaosid", "禅道"}},
	{product: "Next.js", category: "spa", genericCandidate: false, headerNeedle: "next.js", bodyNeedles: []string{"/_next/static/", "__next_data__"}},
	{product: "Nuxt / Vue SPA", category: "spa", genericCandidate: false, bodyNeedles: []string{"__nuxt", "data-v-", "element-ui", "el-button", "ant-design-vue"}},
	{product: "React / Ant Design SPA", category: "spa", genericCandidate: false, bodyNeedles: []string{"ant-pro", "react-root", "umi.js", "__webpack_require__"}},
	{product: "Apache Tomcat", category: "middleware", genericCandidate: true, headerNeedle: "tomcat", bodyNeedles: []string{"apache tomcat"}},
	{product: "Nginx", category: "middleware", genericCandidate: false, headerNeedle: "nginx"},
}

// FingerprintProduct extracts curated component/product fingerprints from HTTP headers and body.
func FingerprintProduct(headers http.Header, body string) []ProductFingerprint {
	lowerBody := strings.ToLower(body)
	var headerPairs []string
	var cookies []string
	for k, vals := range headers {
		lk := strings.ToLower(k)
		joined := strings.ToLower(strings.Join(vals, " "))
		headerPairs = append(headerPairs, lk+": "+joined)
		if lk == "set-cookie" {
			cookies = append(cookies, joined)
		}
	}
	allHeaders := strings.Join(headerPairs, "\n")
	allCookies := strings.Join(cookies, " ")

	seen := map[string]struct{}{}
	out := make([]ProductFingerprint, 0, 4)

	for _, sig := range curatedProductSignatures {
		matchedEvidence := ""
		if sig.headerNeedle != "" && strings.Contains(allHeaders, sig.headerNeedle) {
			matchedEvidence = "header:" + sig.headerNeedle
		}
		if matchedEvidence == "" && sig.cookieNeedle != "" && strings.Contains(allCookies, sig.cookieNeedle) {
			matchedEvidence = "cookie:" + sig.cookieNeedle
		}
		if matchedEvidence == "" {
			for _, needle := range sig.bodyNeedles {
				if strings.Contains(lowerBody, needle) {
					matchedEvidence = "body:" + needle
					break
				}
			}
		}
		if matchedEvidence == "" {
			continue
		}
		if _, dup := seen[sig.product]; dup {
			continue
		}
		seen[sig.product] = struct{}{}

		ver := ""
		if srv := headers.Get("Server"); srv != "" && strings.Contains(strings.ToLower(srv), strings.ToLower(strings.Split(sig.product, " ")[0])) {
			if m := reVersionHint.FindStringSubmatch(srv); len(m) >= 2 {
				ver = m[1]
			}
		}
		if ver == "" && headers.Get("X-Powered-By") != "" {
			if m := reVersionHint.FindStringSubmatch(headers.Get("X-Powered-By")); len(m) >= 2 && strings.Contains(allHeaders, sig.headerNeedle) && sig.headerNeedle != "" {
				ver = m[1]
			}
		}
		out = append(out, ProductFingerprint{
			Product:          sig.product,
			Category:         sig.category,
			VersionHint:      ver,
			Evidence:         matchedEvidence,
			GenericCandidate: sig.genericCandidate,
			NucleiTags:       NucleiTagsForProduct(sig.product),
		})
	}
	return out
}

// ClassifyAPIEndpoint tags an API path/URL by high-value vulnerability semantics and assigns priority.
func ClassifyAPIEndpoint(rawURL, host, path, source string) SemanticAPIEndpoint {
	lower := strings.ToLower(path)
	if u, err := url.Parse(rawURL); err == nil {
		if path == "" {
			path = u.RequestURI()
			lower = strings.ToLower(path)
		}
		if host == "" {
			host = u.Host
		}
	}
	tags := make([]string, 0, 4)
	hints := make([]string, 0, 3)
	score := 25

	add := func(tag string, delta int, hint string) {
		for _, existing := range tags {
			if existing == tag {
				return
			}
		}
		tags = append(tags, tag)
		score += delta
		if hint != "" {
			hints = append(hints, hint)
		}
	}

	if containsAnyToken(lower, []string{"/admin", "/manage", "/system", "/console", "/actuator", "/druid", "/nacos", "/swagger", "/api-docs", "/graphql", "/debug", "/monitor", "/config", "/ops"}) {
		add("AUTH_ADMIN", 30, "管理/运维或文档接口，优先验证匿名访问与鉴权拦截一致性")
	}
	if containsAnyToken(lower, []string{"upload", "download", "export", "import", "preview", "attach", "file", "filename", "filepath", "template", "pdf", "excel", "report", "doc", "img", "avatar"}) {
		add("FILE_IO", 26, "含文件/导出/预览语义，优先核验跨对象下载、未授权导出与路径边界")
	}
	if containsAnyToken(lower, []string{"userid", "uid", "stuid", "studentid", "teacherid", "orderid", "deptid", "orgid", "tenantid", "memberid", "recordid", "taskid", "accountid", "/detail", "/info", "/profile", "/user/", "/users/", "/student/", "/order/", "id=", "xh=", "gh="}) {
		add("IDOR_OBJ", 24, "含主体/对象标识，优先做匿名/账号A/账号B只读差分核验越权")
	}
	if containsAnyToken(lower, []string{"url=", "uri=", "callback", "webhook", "redirect", "proxy", "fetch", "target=", "dest=", "next=", "jump", "link=", "remote"}) {
		add("SSRF_URL", 25, "含外部 URL/回调参数，优先核验 SSRF 与开放重定向边界")
	}
	if containsAnyToken(lower, []string{"sort", "orderby", "order_by", "field", "column", "filter", "where", "query", "search", "sql", "expr", "eval", "spel", "script", "formula"}) {
		add("QUERY_INJ", 20, "含动态排序/检索/表达式语义，优先排查参数注入与过度数据返回")
	}
	if containsAnyToken(lower, []string{"login", "oauth", "sso", "cas", "token", "ticket", "reset", "passwd", "password", "sms", "captcha", "verify", "bind", "register", "role", "perm", "auth"}) {
		add("AUTH_FLOW", 18, "认证/授权/角色流程接口，优先检查跳步、换票、角色字段与接管风险")
	}
	if source == "traffic" {
		score += 10
	}
	if len(tags) == 0 {
		tags = append(tags, "BUSINESS_API")
		hints = append(hints, "常规业务接口，可纳入匿名/双账号差分核验")
	}
	if score > 100 {
		score = 100
	}
	return SemanticAPIEndpoint{
		URL:           rawURL,
		Host:          host,
		Path:          path,
		Source:        source,
		RiskTags:      tags,
		PriorityScore: score,
		AuditHint:     strings.Join(hints, "；"),
	}
}

func containsAnyToken(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// ClassifyAssetTier assigns L3/L2/L1/L0 triage to a probed host so static/404 noise is skipped.
func ClassifyAssetTier(status int, title string, fps []ProductFingerprint, apiCount int, blockClass FetchBlockClass) (string, string) {
	if status == 0 {
		return "L0", "不可达或连接超时，归档跳过"
	}
	if blockClass.TripsBreaker() {
		return "L1", fmt.Sprintf("命中防护/限流（%s），低速留档或人工浏览器接管", blockClass)
	}
	hasGenericProduct := false
	hasHighValueCategory := false
	for _, fp := range fps {
		if fp.GenericCandidate {
			hasGenericProduct = true
		}
		if fp.Category == "oa" || fp.Category == "auth" || fp.Category == "devops" || fp.Category == "middleware" {
			hasHighValueCategory = true
		}
	}
	lt := strings.ToLower(title)
	if hasHighValueCategory || apiCount >= 10 || containsAnyToken(lt, []string{"教务", "财务", "科研", "oa", "后台", "管理", "统一身份", "vpn", "招生", "学工", "swagger", "nacos", "druid", "gitlab", "jenkins"}) {
		return "L3", "核心业务/管理后台或高价值通用产品组件，建议重点深挖"
	}
	if status == 404 && !hasGenericProduct && apiCount == 0 {
		return "L0", "404 兜底且无组件指纹与 API，归档跳过"
	}
	if (status == 401 || status == 403) && !hasGenericProduct && apiCount == 0 {
		return "L0", fmt.Sprintf("纯 %d 拒绝壳且无指纹与接口线索，归档跳过", status)
	}
	if apiCount >= 2 || hasGenericProduct {
		return "L2", "存在业务 API 或可识别产品组件，纳入标准评估"
	}
	if status >= 200 && status < 400 {
		return "L1", "存活展示页或轻量站点，快速抽查即可"
	}
	return "L0", fmt.Sprintf("HTTP %d 且无有效业务面，归档跳过", status)
}

func extractTitle(body string) string {
	m := reHTMLTitle.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	s := strings.Join(strings.Fields(strings.TrimSpace(m[1])), " ")
	if len(s) > 120 {
		return s[:120]
	}
	return s
}

func safeReadOnlyGETWithHeaders(ctx context.Context, client *http.Client, rawURL string, headers map[string]string, rootDomain string) (int, http.Header, string, FetchBlockClass, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return 0, nil, "", BlockNone, fmt.Errorf("invalid http/https url: %q", rawURL)
	}
	if blocked, reason := CheckSensitiveDomainBlock(u.Host); blocked {
		return 0, nil, "", BlockNone, fmt.Errorf("%s", reason)
	}
	if rootDomain != "" && !IsExactOrSubdomain(u.Host, rootDomain) {
		return 0, nil, "", BlockNone, fmt.Errorf("[范围锁面] %s 不属于授权主域 %s 及其子域，已拒绝请求", u.Host, rootDomain)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, nil, "", BlockNone, err
	}
	req.Header.Set("Accept", "text/html,application/json,*/*;q=0.8")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")
	for k, v := range headers {
		if strings.TrimSpace(k) != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, "", BlockNone, err
	}
	defer resp.Body.Close()

	// Reuse safeReadOnlyGET size cap via LimitReader
	buf := make([]byte, 0, 8192)
	tmp := make([]byte, 8192)
	for len(buf) < srcMaxBodyBytes {
		n, rerr := resp.Body.Read(tmp)
		if n > 0 {
			remain := srcMaxBodyBytes - len(buf)
			if n > remain {
				n = remain
			}
			buf = append(buf, tmp[:n]...)
		}
		if rerr != nil {
			break
		}
	}
	body := string(buf)
	cls := ClassifyFetchBlock(resp.StatusCode, body)
	return resp.StatusCode, resp.Header.Clone(), body, cls, nil
}

// RunSurfaceScan executes the deterministic read-only Web surface pipeline with 0 LLM tokens.
func RunSurfaceScan(ctx context.Context, req SurfaceScanRequest) (*SurfaceScanResult, error) {
	start := time.Now()
	targetURL := strings.TrimSpace(req.TargetURL)
	root := normalizeHostForScope(req.RootDomain)

	if targetURL != "" && !strings.HasPrefix(strings.ToLower(targetURL), "http://") && !strings.HasPrefix(strings.ToLower(targetURL), "https://") {
		targetURL = "https://" + targetURL
	}
	if root == "" && targetURL != "" {
		if u, err := url.Parse(targetURL); err == nil {
			root = ExtractRegistrableRoot(u.Host)
		}
	} else if root != "" {
		root = ExtractRegistrableRoot(root)
	}
	if root == "" {
		return nil, fmt.Errorf("请提供已授权的目标主域名或 URL")
	}
	if blocked, reason := CheckSensitiveDomainBlock(root); blocked {
		return nil, fmt.Errorf("%s", reason)
	}
	if targetURL == "" {
		targetURL = "https://" + root
	}
	if u, err := url.Parse(targetURL); err == nil {
		if blocked, reason := CheckSensitiveDomainBlock(u.Host); blocked {
			return nil, fmt.Errorf("%s", reason)
		}
		if !IsExactOrSubdomain(u.Host, root) {
			return nil, fmt.Errorf("[范围锁面] 目标 URL 主机 %s 不属于授权主域 %s", u.Host, root)
		}
	}

	maxHosts := req.MaxHostsToProbe
	if maxHosts <= 0 {
		maxHosts = 8
	}
	if maxHosts > 20 {
		maxHosts = 20
	}
	maxScripts := req.MaxScriptsPerHost
	if maxScripts <= 0 {
		maxScripts = 10
	}
	if maxScripts > srcCapScripts {
		maxScripts = srcCapScripts
	}

	builder := safeClientBuilder{
		proxy:  req.ProxyAddr,
		caCert: req.ProxyCACert,
	}
	client := builder.build()

	res := &SurfaceScanResult{
		RootDomain:        root,
		StartedAt:         start.UTC().Format(time.RFC3339),
		PassiveSubdomains: []string{},
		PassiveSources:    map[string]int{},
		Hosts:             []TieredHost{},
		Fingerprints:      []ProductFingerprint{},
		Endpoints:         []SemanticAPIEndpoint{},
		HiddenRoutes:      []string{},
		SecretHints:       []string{},
	}

	// Step 1: Optional strictly-scoped passive subdomain discovery (0 FOFA)
	candidateHosts := map[string]struct{}{}
	if u, err := url.Parse(targetURL); err == nil && u.Hostname() != "" {
		candidateHosts[strings.ToLower(u.Hostname())] = struct{}{}
	}
	candidateHosts[root] = struct{}{}

	if req.IncludePassive {
		pCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
		subs := map[string]struct{}{}
		var mu sync.Mutex
		var wg sync.WaitGroup

		passiveFetchers := []struct {
			name string
			fn   func(context.Context, *http.Client, string) ([]string, error)
		}{
			{"certspotter", queryCertSpotter},
			{"hackertarget", queryHackerTarget},
			{"rapiddns", queryRapidDNS},
			{"crt.sh", queryCrtSh},
		}

		for _, pf := range passiveFetchers {
			wg.Add(1)
			go func(name string, fn func(context.Context, *http.Client, string) ([]string, error)) {
				defer wg.Done()
				sCtx, sCancel := context.WithTimeout(pCtx, 10*time.Second)
				defer sCancel()
				found, err := fn(sCtx, client, root)
				mu.Lock()
				defer mu.Unlock()
				if err == nil {
					res.PassiveSources[name] = len(found)
					for _, h := range found {
						subs[h] = struct{}{}
					}
				} else {
					res.Warnings = append(res.Warnings, name+" 被动查询未命中或不可达: "+err.Error())
				}
			}(pf.name, pf.fn)
		}

		if req.IncludeSearch {
			for _, eng := range []struct {
				name string
				u    string
			}{
				{"baidu", "https://www.baidu.com/s?wd=" + url.QueryEscape("site:"+root)},
				{"bing", "https://cn.bing.com/search?q=" + url.QueryEscape("site:"+root)},
			} {
				wg.Add(1)
				go func(name, searchURL string) {
					defer wg.Done()
					sCtx, sCancel := context.WithTimeout(pCtx, 10*time.Second)
					defer sCancel()
					eSubs, err := querySearchEngineSubdomains(sCtx, client, searchURL, root)
					mu.Lock()
					defer mu.Unlock()
					if err == nil {
						res.PassiveSources[name] = len(eSubs)
						for _, h := range eSubs {
							subs[h] = struct{}{}
						}
					}
				}(eng.name, eng.u)
			}
		}

		wg.Wait()
		cancel()

		subList := make([]string, 0, len(subs))
		for h := range subs {
			subList = append(subList, h)
			candidateHosts[h] = struct{}{}
		}
		sortSubdomainsByBusinessPriority(subList)
		res.PassiveSubdomains = subList
	}

	// Build prioritized list of hosts to probe (target URL host first, then business-priority subdomains)
	hostOrder := make([]string, 0, len(candidateHosts))
	primaryHost := root
	if u, err := url.Parse(targetURL); err == nil && u.Hostname() != "" {
		primaryHost = strings.ToLower(u.Hostname())
	}
	hostOrder = append(hostOrder, primaryHost)
	rest := make([]string, 0, len(candidateHosts))
	for h := range candidateHosts {
		if h != primaryHost {
			rest = append(rest, h)
		}
	}
	sortSubdomainsByBusinessPriority(rest)
	hostOrder = append(hostOrder, rest...)
	if len(hostOrder) > maxHosts {
		hostOrder = hostOrder[:maxHosts]
	}

	// Step 2 & 3: Dynamic queue — start with target URL host + passive subdomains,
	// AND harvest same-domain subdomains directly from HTML/JS (e.g. one./service./gs./jw. portals!)
	// so real business systems are discovered and probed even when crt.sh times out.
	allFPs := map[string]ProductFingerprint{}
	epMap := map[string]SemanticAPIEndpoint{}
	hiddenSet := map[string]struct{}{}
	secretSet := map[string]struct{}{}
	basePrefixSet := map[string]struct{}{}
	paramHintSet := map[string]struct{}{}
	sourceMapSeen := map[string]struct{}{}
	sourceMapProbes := 0
	asyncChunksTotal := 0
	const maxSourceMapProbes = 6
	const maxAsyncChunksTotal = 12
	discoveredSubs := map[string]struct{}{}
	for _, s := range res.PassiveSubdomains {
		discoveredSubs[s] = struct{}{}
	}
	probedHosts := map[string]bool{}
	queue := append([]string(nil), hostOrder...)

	for len(queue) > 0 && len(res.Hosts) < maxHosts {
		if ctx.Err() != nil {
			break
		}
		h := queue[0]
		queue = queue[1:]
		if probedHosts[h] {
			continue
		}
		probedHosts[h] = true

		probeURL := "https://" + h
		if h == primaryHost && targetURL != "" {
			probeURL = targetURL
		}

		st, hdrs, body, cls, err := safeReadOnlyGETWithHeaders(ctx, client, probeURL, nil, root)
		if err != nil && strings.HasPrefix(probeURL, "https://") && h != primaryHost {
			if st2, hdrs2, body2, cls2, err2 := safeReadOnlyGETWithHeaders(ctx, client, "http://"+h, nil, root); err2 == nil {
				probeURL = "http://" + h
				st, hdrs, body, cls, err = st2, hdrs2, body2, cls2, nil
			}
		}

		th := TieredHost{
			Host:       h,
			URL:        probeURL,
			Status:     st,
			BlockClass: cls,
		}
		if err != nil {
			th.Error = err.Error()
			th.Tier, th.TierReason = ClassifyAssetTier(0, "", nil, 0, cls)
			res.Hosts = append(res.Hosts, th)
			continue
		}

		th.Title = extractTitle(body)
		th.Server = hdrs.Get("Server")
		th.ContentType = hdrs.Get("Content-Type")
		fps := FingerprintProduct(hdrs, body)
		th.Fingerprints = fps
		for _, fp := range fps {
			allFPs[fp.Product] = fp
		}

		// Extract scripts, APIs, and same-domain subdomains on live non-blocked hosts
		baseU, _ := url.Parse(probeURL)
		hostAPIs := map[string]struct{}{}
		scriptsFetched := 0
		if baseU != nil && !cls.TripsBreaker() {
			localHidden := map[string]struct{}{}
			localSecrets := map[string]struct{}{}
			localSubs := map[string]struct{}{}
			localMaps := map[string]struct{}{}
			localCrypto := map[string]struct{}{}

			extractFromSource(body, root, hostAPIs, localHidden, localSubs, localMaps, localCrypto, localSecrets)
			for _, bp := range ExtractAPIBasePrefixes(body) {
				basePrefixSet[bp] = struct{}{}
			}
			for _, ph := range ExtractHiddenParamHints(body) {
				paramHintSet[ph] = struct{}{}
			}
			scriptURLs := extractSameDomainScripts(body, baseU, root, maxScripts)
			fetchedScripts := map[string]struct{}{}
			asyncCandidates := make([]string, 0, 8)
			for _, su := range scriptURLs {
				if ctx.Err() != nil {
					break
				}
				fetchedScripts[su] = struct{}{}
				stJS, _, jsBody, jsCls, jsErr := safeReadOnlyGETWithHeaders(ctx, client, su, nil, root)
				if jsErr != nil || stJS >= 400 || jsCls.TripsBreaker() {
					continue
				}
				scriptsFetched++
				extractFromSource(jsBody, root, hostAPIs, localHidden, localSubs, localMaps, localCrypto, localSecrets)
				for _, bp := range ExtractAPIBasePrefixes(jsBody) {
					basePrefixSet[bp] = struct{}{}
				}
				for _, ph := range ExtractHiddenParamHints(jsBody) {
					paramHintSet[ph] = struct{}{}
				}
				if scriptParsed, pErr := url.Parse(su); pErr == nil {
					if asyncChunksTotal < maxAsyncChunksTotal {
						asyncCandidates = append(asyncCandidates, ExtractWebpackViteChunks(jsBody, scriptParsed, root, 6)...)
					}
					if sourceMapProbes < maxSourceMapProbes {
						for _, mapURL := range ExtractSourceMapCandidates(jsBody, scriptParsed, root) {
							if sourceMapProbes >= maxSourceMapProbes || ctx.Err() != nil {
								break
							}
							if _, dup := sourceMapSeen[mapURL]; dup {
								continue
							}
							sourceMapSeen[mapURL] = struct{}{}
							sourceMapProbes++
							stMap, _, mapBody, mapCls, mapErr := safeReadOnlyGETWithHeaders(ctx, client, mapURL, nil, root)
							if mapErr == nil && stMap == 200 && !mapCls.TripsBreaker() {
								if sm, ok := ParseSourceMapSummary(mapURL, su, mapBody); ok {
									res.SourceMaps = append(res.SourceMaps, *sm)
								}
							}
						}
					}
				}
			}

			// Recursively inspect top-priority Webpack/Vite async lazy chunks (strictly in-scope)
			for _, chunkURL := range asyncCandidates {
				if ctx.Err() != nil || asyncChunksTotal >= maxAsyncChunksTotal {
					break
				}
				if _, already := fetchedScripts[chunkURL]; already {
					continue
				}
				fetchedScripts[chunkURL] = struct{}{}
				stC, _, chunkBody, chunkCls, chunkErr := safeReadOnlyGETWithHeaders(ctx, client, chunkURL, nil, root)
				if chunkErr != nil || stC >= 400 || chunkCls.TripsBreaker() {
					continue
				}
				asyncChunksTotal++
				scriptsFetched++
				extractFromSource(chunkBody, root, hostAPIs, localHidden, localSubs, localMaps, localCrypto, localSecrets)
				for _, bp := range ExtractAPIBasePrefixes(chunkBody) {
					basePrefixSet[bp] = struct{}{}
				}
				for _, ph := range ExtractHiddenParamHints(chunkBody) {
					paramHintSet[ph] = struct{}{}
				}
			}

			// Feed newly discovered same-domain business subdomains into the queue (prioritized!)
			newSubs := make([]string, 0, len(localSubs))
			for sub := range localSubs {
				discoveredSubs[sub] = struct{}{}
				if !probedHosts[sub] && sub != root {
					newSubs = append(newSubs, sub)
				}
			}
			if len(newSubs) > 0 {
				sort.Slice(newSubs, func(i, j int) bool {
					si, sj := businessSubdomainScore(newSubs[i]), businessSubdomainScore(newSubs[j])
					if si != sj {
						return si > sj
					}
					return newSubs[i] < newSubs[j]
				})
				queue = append(queue, newSubs...)
			}

			for r := range localHidden {
				hiddenSet[r] = struct{}{}
			}
			for s := range localSecrets {
				secretSet[s] = struct{}{}
			}
			for apiPath := range hostAPIs {
				full := apiPath
				if strings.HasPrefix(apiPath, "/") {
					full = baseU.Scheme + "://" + baseU.Host + apiPath
				}
				if _, exists := epMap[full]; !exists {
					epMap[full] = ClassifyAPIEndpoint(full, baseU.Host, apiPath, "js_extract")
				}
			}
		}

		th.ScriptsCount = scriptsFetched
		th.APIsCount = len(hostAPIs)
		th.Tier, th.TierReason = ClassifyAssetTier(st, th.Title, fps, len(hostAPIs), cls)
		res.Hosts = append(res.Hosts, th)
	}
	allSubs := make([]string, 0, len(discoveredSubs))
	for s := range discoveredSubs {
		allSubs = append(allSubs, s)
	}
	sortSubdomainsByBusinessPriority(allSubs)
	if len(allSubs) > 200 {
		allSubs = allSubs[:200]
	}
	res.PassiveSubdomains = allSubs

	for _, fp := range allFPs {
		res.Fingerprints = append(res.Fingerprints, fp)
	}
	sort.Slice(res.Fingerprints, func(i, j int) bool {
		if res.Fingerprints[i].GenericCandidate != res.Fingerprints[j].GenericCandidate {
			return res.Fingerprints[i].GenericCandidate
		}
		return res.Fingerprints[i].Product < res.Fingerprints[j].Product
	})

	for _, ep := range epMap {
		res.Endpoints = append(res.Endpoints, ep)
	}
	sort.Slice(res.Endpoints, func(i, j int) bool {
		if res.Endpoints[i].PriorityScore != res.Endpoints[j].PriorityScore {
			return res.Endpoints[i].PriorityScore > res.Endpoints[j].PriorityScore
		}
		return res.Endpoints[i].URL < res.Endpoints[j].URL
	})
	if len(res.Endpoints) > 150 {
		res.Endpoints = res.Endpoints[:150]
	}

	res.HiddenRoutes = sortedKeys(hiddenSet, 60)
	res.SecretHints = sortedKeys(secretSet, 30)
	res.AsyncChunksFetched = asyncChunksTotal
	res.APIBasePrefixes = sortedKeys(basePrefixSet, 12)
	res.ParamHints = sortedKeys(paramHintSet, 30)

	tagSet := map[string]struct{}{}
	for _, fp := range res.Fingerprints {
		for _, t := range fp.NucleiTags {
			tagSet[t] = struct{}{}
		}
	}
	res.RecommendedNucleiTags = sortedKeys(tagSet, 16)
	res.SuggestedNucleiCmd = BuildSuggestedNucleiCommand(res.RecommendedNucleiTags, targetURL)
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}

// RunAuthDiffMatrix executes read-only anon vs multi-account differential probing directly.
func RunAuthDiffMatrix(ctx context.Context, req AuthDiffMatrixRequest) (*AuthDiffMatrixResult, error) {
	start := time.Now()
	if len(req.URLs) == 0 {
		return nil, fmt.Errorf("请至少提供一个待差分核验的只读 API URL")
	}
	root := normalizeHostForScope(req.RootDomain)
	if root != "" {
		if blocked, reason := CheckSensitiveDomainBlock(root); blocked {
			return nil, fmt.Errorf("%s", reason)
		}
	}
	urls := req.URLs
	if len(urls) > 25 {
		urls = urls[:25]
	}

	profileNames := []string{"anon"}
	if len(req.Profiles) > 0 {
		names := make([]string, 0, len(req.Profiles))
		for k := range req.Profiles {
			if strings.TrimSpace(k) != "" && k != "anon" {
				names = append(names, k)
			}
		}
		sort.Strings(names)
		if len(names) > srcCapDiffProfiles {
			names = names[:srcCapDiffProfiles]
		}
		profileNames = append(profileNames, names...)
	}

	client := (safeClientBuilder{proxy: req.ProxyAddr, caCert: req.ProxyCACert}).build()
	reports := make([]authDiffEndpointReport, 0, len(urls))

	for _, u := range urls {
		if ctx.Err() != nil {
			break
		}
		ep := authDiffEndpointReport{URL: strings.TrimSpace(u)}
		var anonOut *authProfileOutcome
		auth200s := make([]authProfileOutcome, 0)

		for _, pname := range profileNames {
			var hdrs map[string]string
			if pname != "anon" {
				hdrs = req.Profiles[pname]
			}
			st, _, body, cls, err := safeReadOnlyGETWithHeaders(ctx, client, ep.URL, hdrs, root)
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

	return &AuthDiffMatrixResult{
		RootDomain: root,
		CheckedAt:  start.UTC().Format(time.RFC3339),
		DurationMs: time.Since(start).Milliseconds(),
		Endpoints:  reports,
	}, nil
}

func extractSameDomainScripts(html string, baseU *url.URL, rootDomain string, limit int) []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, limit)
	for _, m := range reScriptSrc.FindAllStringSubmatch(html, limit*3) {
		if len(m) < 2 {
			continue
		}
		resolved := resolveRelative(baseU, m[1])
		if resolved == "" {
			continue
		}
		ru, err := url.Parse(resolved)
		if err != nil || ru.Host == "" {
			continue
		}
		if blocked, _ := CheckSensitiveDomainBlock(ru.Host); blocked {
			continue
		}
		if rootDomain != "" && !IsExactOrSubdomain(ru.Host, rootDomain) {
			continue
		}
		if _, dup := seen[resolved]; dup {
			continue
		}
		seen[resolved] = struct{}{}
		out = append(out, resolved)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func queryCrtSh(ctx context.Context, client *http.Client, root string) ([]string, error) {
	crtURL := "https://crt.sh/?q=" + url.QueryEscape("%."+root) + "&output=json"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, crtURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var entries []struct {
		NameValue string `json:"name_value"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	set := map[string]struct{}{}
	for _, e := range entries {
		for _, line := range strings.Split(e.NameValue, "\n") {
			addScopedPassiveHost(set, line, root)
		}
	}
	return sortedKeys(set, 200), nil
}

// queryCertSpotter queries SSLMate CertSpotter's public CT issuances endpoint (zero API key).
func queryCertSpotter(ctx context.Context, client *http.Client, root string) ([]string, error) {
	u := "https://api.certspotter.com/v1/issuances?domain=" + url.QueryEscape(root) + "&include_subdomains=true&expand=dns_names"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var entries []struct {
		DNSNames []string `json:"dns_names"`
	}
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, fmt.Errorf("invalid json (HTTP %d)", resp.StatusCode)
	}
	set := map[string]struct{}{}
	for _, e := range entries {
		for _, name := range e.DNSNames {
			addScopedPassiveHost(set, name, root)
		}
	}
	return sortedKeys(set, 200), nil
}

// queryHackerTarget queries HackerTarget's public passive hostsearch endpoint (CSV host,ip).
func queryHackerTarget(ctx context.Context, client *http.Client, root string) ([]string, error) {
	u := "https://api.hackertarget.com/hostsearch/?q=" + url.QueryEscape(root)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	body := strings.TrimSpace(string(raw))
	if strings.HasPrefix(strings.ToLower(body), "error") || strings.Contains(strings.ToLower(body), "api count exceeded") {
		return nil, fmt.Errorf("%s", clipForBreaker(body, 80))
	}
	set := map[string]struct{}{}
	for _, line := range strings.Split(body, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), ",", 2)
		if len(parts) > 0 {
			addScopedPassiveHost(set, parts[0], root)
		}
	}
	return sortedKeys(set, 200), nil
}

// queryRapidDNS extracts strictly scoped subdomains from RapidDNS public HTML index.
func queryRapidDNS(ctx context.Context, client *http.Client, root string) ([]string, error) {
	u := "https://rapiddns.io/subdomain/" + url.PathEscape(root) + "?full=1"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	body := string(raw)
	if ClassifyFetchBlock(resp.StatusCode, body).TripsBreaker() {
		return nil, fmt.Errorf("blocked/challenge")
	}
	hostRe := regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)*\.` + regexp.QuoteMeta(root) + `)\b`)
	set := map[string]struct{}{}
	for _, m := range hostRe.FindAllStringSubmatch(body, 400) {
		addScopedPassiveHost(set, m[1], root)
	}
	return sortedKeys(set, 200), nil
}

func addScopedPassiveHost(set map[string]struct{}, rawHost, root string) {
	h := normalizeHostForScope(strings.TrimPrefix(strings.TrimSpace(rawHost), "*."))
	if h == "" {
		return
	}
	if blocked, _ := CheckSensitiveDomainBlock(h); blocked {
		return
	}
	if IsExactOrSubdomain(h, root) {
		set[h] = struct{}{}
	}
}

func sortSubdomainsByBusinessPriority(subs []string) {
	sort.Slice(subs, func(i, j int) bool {
		si, sj := businessSubdomainScore(subs[i]), businessSubdomainScore(subs[j])
		if si != sj {
			return si > sj
		}
		return subs[i] < subs[j]
	})
}

func querySearchEngineSubdomains(ctx context.Context, client *http.Client, searchURL, root string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, searchURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; FREEDOM-X10-PassiveScope/1.0)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 512*1024))
	if err != nil {
		return nil, err
	}
	body := string(raw)
	// Respect anti-bot challenges cleanly — do not retry or bypass.
	if ClassifyFetchBlock(resp.StatusCode, body).TripsBreaker() {
		return nil, fmt.Errorf("search engine returned challenge")
	}
	hostRe := regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]+)*\.` + regexp.QuoteMeta(root) + `)\b`)
	set := map[string]struct{}{}
	for _, m := range hostRe.FindAllStringSubmatch(body, 200) {
		h := normalizeHostForScope(m[1])
		if h == "" {
			continue
		}
		if blocked, _ := CheckSensitiveDomainBlock(h); blocked {
			continue
		}
		if IsExactOrSubdomain(h, root) {
			set[h] = struct{}{}
		}
	}
	return sortedKeys(set, 80), nil
}

// businessSubdomainScore prioritizes high-value business/portal/auth/api subdomains
// over brochure/news/english static subdomains during pre-flight probing.
func businessSubdomainScore(sub string) int {
	l := strings.ToLower(sub)
	firstLabel := strings.Split(l, ".")[0]
	high := []string{"one", "service", "portal", "pass", "auth", "sso", "ids", "cas", "jw", "jwxt", "ugs", "gs", "oa", "vpn", "webvpn", "ehall", "my", "api", "admin", "manage", "pay", "cw", "hr", "ky", "mail", "app", "i", "hub"}
	for _, k := range high {
		if firstLabel == k || strings.Contains(firstLabel, k) {
			return 100
		}
	}
	low := []string{"news", "english", "en", "story", "focus", "vi", "map", "press", "history", "museum", "www"}
	for _, k := range low {
		if firstLabel == k {
			return 10
		}
	}
	return 50
}
