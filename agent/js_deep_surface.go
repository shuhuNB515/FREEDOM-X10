package agent

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
)

// SourceMapExposure records a verified publicly exposed JavaScript SourceMap (.js.map)
// discovered during strictly scoped read-only black-box assessment.
type SourceMapExposure struct {
	MapURL        string   `json:"map_url"`
	ScriptURL     string   `json:"script_url"`
	SourceCount   int      `json:"source_count"`
	SampleSources []string `json:"sample_sources"`
	Bytes         int      `json:"bytes"`
}

var (
	// Matches Webpack chunk hash maps like: {0:"a1b2c3d4","chunk-2d0b":"9f8e7d6c"}
	reWebpackChunkMap = regexp.MustCompile(`\{(?:\s*(?:"[a-zA-Z0-9._-]{1,48}"|'[^']{1,48}'|\d{1,5})\s*:\s*"([a-fA-F0-9]{6,24})"\s*,?){2,}\}`)
	reWebpackPair     = regexp.MustCompile(`(?:"([a-zA-Z0-9._-]{1,48})"|'([^']{1,48})'|(\d{1,5}))\s*:\s*"([a-fA-F0-9]{6,24})"`)
	// Matches explicit chunk / Vite dynamic module references in JS bundles
	reExplicitChunkRef = regexp.MustCompile(`["']((?:\.\.?/|/)?(?:static/js|assets|js|chunks|_next/static/chunks)/[a-zA-Z0-9._/-]{2,120}\.(?:chunk\.)?m?js(?:\?[^"']{0,60})?)["']`)
	reDynamicImport    = regexp.MustCompile(`import\(\s*["'](\.\.?/[a-zA-Z0-9._/-]{2,100}\.m?js)["']\s*\)`)
	reSourceMapComment = regexp.MustCompile(`(?m)//[#@]\s*sourceMappingURL=([^\s'"<>]+)`)
	reAxiosBaseURL     = regexp.MustCompile(`(?i)(?:baseURL|VUE_APP_BASE_API|VITE_APP_BASE_API|NEXT_PUBLIC_API_URL|API_PREFIX|apiBase)\s*[:=]\s*["'](/[a-zA-Z0-9._/-]{1,64})["']`)
	reInterestingParam = regexp.MustCompile(`(?i)(?:["'\s,{?&(])(userId|user_id|uid|studentId|stuId|teacherId|xh|gh|orderId|order_id|orderNo|deptId|orgId|tenantId|roleId|role|isAdmin|is_admin|filePath|fileName|file_path|file_url|fileId|attachId|downloadUrl|redirectUrl|redirect_uri|callback|callbackUrl|webhook|targetUrl|proxyUrl|nextUrl|sortField|orderBy|order_by|groupBy|sql|templateId|exportType)(?:["'\s:=,}&)])`)
)

func isVendorScriptName(p string) bool {
	lp := strings.ToLower(p)
	for _, needle := range []string{
		"jquery", "bootstrap", "chunk-vendors", "vendors~", "vendor.", "polyfill",
		"echarts", "lodash", "moment", "element-ui", "antd", "axios", "vue.min",
		"react.production", "react-dom", "swiper", "tinymce", "ckeditor", "quill",
		"sockjs", "stomp", "pdf.worker", "monaco", "codemirror",
	} {
		if strings.Contains(lp, needle) {
			return true
		}
	}
	return false
}

// ExtractWebpackViteChunks extracts same-domain async JS chunk URLs referenced by
// Webpack/Vite manifests or dynamic import() statements inside a primary JS bundle.
func ExtractWebpackViteChunks(jsBody string, scriptURL *url.URL, rootDomain string, limit int) []string {
	if scriptURL == nil || jsBody == "" {
		return nil
	}
	if limit <= 0 {
		limit = 8
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, limit)

	addCandidate := func(rawRef string) {
		if len(out) >= limit {
			return
		}
		ref := strings.TrimSpace(rawRef)
		if ref == "" || strings.HasPrefix(ref, "data:") || strings.HasPrefix(ref, "blob:") {
			return
		}
		u, err := url.Parse(ref)
		if err != nil {
			return
		}
		resolved := scriptURL.ResolveReference(u)
		if resolved.Scheme != "http" && resolved.Scheme != "https" {
			return
		}
		if blocked, _ := CheckSensitiveDomainBlock(resolved.Host); blocked {
			return
		}
		if rootDomain != "" && !IsExactOrSubdomain(resolved.Host, rootDomain) {
			return
		}
		if resolved.String() == scriptURL.String() || isVendorScriptName(resolved.Path) {
			return
		}
		if _, dup := seen[resolved.String()]; dup {
			return
		}
		seen[resolved.String()] = struct{}{}
		out = append(out, resolved.String())
	}

	// 1) Explicit chunk path strings & Vite dynamic imports
	for _, m := range reExplicitChunkRef.FindAllStringSubmatch(jsBody, 60) {
		if len(m) >= 2 {
			addCandidate(m[1])
		}
	}
	for _, m := range reDynamicImport.FindAllStringSubmatch(jsBody, 40) {
		if len(m) >= 2 {
			addCandidate(m[1])
		}
	}

	// 2) Webpack chunk-id -> hash maps (reconstruct common <dir>/<id>.<hash>.js patterns)
	scriptDir := path.Dir(scriptURL.Path)
	if scriptDir == "." || scriptDir == "" {
		scriptDir = "/"
	}
	if !strings.HasSuffix(scriptDir, "/") {
		scriptDir += "/"
	}
	// Detect if bundle uses ".chunk.js" suffix
	suffix := ".js"
	if strings.Contains(jsBody, ".chunk.js") {
		suffix = ".chunk.js"
	}
	for _, block := range reWebpackChunkMap.FindAllString(jsBody, 4) {
		pairs := reWebpackPair.FindAllStringSubmatch(block, 30)
		for _, p := range pairs {
			if len(out) >= limit {
				break
			}
			chunkID := p[1]
			if chunkID == "" {
				chunkID = p[2]
			}
			if chunkID == "" {
				chunkID = p[3]
			}
			hash := p[4]
			if chunkID == "" || hash == "" {
				continue
			}
			// Prioritize named chunks (e.g. "chunk-admin", "views-user") over numeric vendor chunks
			candPath := scriptDir + chunkID + "." + hash + suffix
			addCandidate(candPath)
		}
	}

	sort.SliceStable(out, func(i, j int) bool {
		return chunkPriorityScore(out[i]) > chunkPriorityScore(out[j])
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func chunkPriorityScore(u string) int {
	lu := strings.ToLower(u)
	score := 10
	for _, kw := range []string{"admin", "system", "user", "auth", "login", "manage", "order", "pay", "export", "upload", "file", "api", "role", "perm", "config", "setting"} {
		if strings.Contains(lu, kw) {
			score += 30
		}
	}
	if strings.Contains(lu, "chunk-") || strings.Contains(lu, "views") {
		score += 10
	}
	return score
}

// ExtractSourceMapCandidates returns in-scope .js.map URLs declared via sourceMappingURL
// or inferred for first-party application bundles (vendor libraries skipped).
func ExtractSourceMapCandidates(jsBody string, scriptURL *url.URL, rootDomain string) []string {
	if scriptURL == nil || isVendorScriptName(scriptURL.Path) {
		return nil
	}
	seen := map[string]struct{}{}
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" || strings.HasPrefix(strings.ToLower(raw), "data:") {
			return
		}
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		res := scriptURL.ResolveReference(u)
		if res.Scheme != "http" && res.Scheme != "https" {
			return
		}
		if blocked, _ := CheckSensitiveDomainBlock(res.Host); blocked {
			return
		}
		if rootDomain != "" && !IsExactOrSubdomain(res.Host, rootDomain) {
			return
		}
		if _, dup := seen[res.String()]; dup {
			return
		}
		seen[res.String()] = struct{}{}
		out = append(out, res.String())
	}

	for _, m := range reSourceMapComment.FindAllStringSubmatch(jsBody, 2) {
		if len(m) >= 2 {
			add(m[1])
		}
	}
	// Fallback: probe <script>.map for first-party .js bundles
	cleanNoQuery := *scriptURL
	cleanNoQuery.RawQuery = ""
	cleanNoQuery.Fragment = ""
	if strings.HasSuffix(strings.ToLower(cleanNoQuery.Path), ".js") {
		add(cleanNoQuery.String() + ".map")
	}
	return out
}

// ParseSourceMapSummary validates whether body is a genuine SourceMap v3 JSON
// and returns high-value application source paths (filtering out node_modules).
func ParseSourceMapSummary(mapURL, scriptURL, body string) (*SourceMapExposure, bool) {
	trimmed := strings.TrimSpace(body)
	if !strings.HasPrefix(trimmed, "{") || !strings.Contains(trimmed, `"sources"`) {
		return nil, false
	}
	var sm struct {
		Version int      `json:"version"`
		Sources []string `json:"sources"`
	}
	if err := json.Unmarshal([]byte(trimmed), &sm); err != nil {
		return nil, false
	}
	if sm.Version != 3 || len(sm.Sources) == 0 {
		return nil, false
	}

	appSources := make([]string, 0, 12)
	fallback := make([]string, 0, 6)
	for _, s := range sm.Sources {
		ls := strings.ToLower(s)
		if strings.Contains(ls, "node_modules/") || strings.Contains(ls, "webpack/bootstrap") {
			if len(fallback) < 4 {
				fallback = append(fallback, s)
			}
			continue
		}
		appSources = append(appSources, s)
	}
	sort.Slice(appSources, func(i, j int) bool {
		return sourcePathScore(appSources[i]) > sourcePathScore(appSources[j])
	})
	samples := appSources
	if len(samples) == 0 {
		samples = fallback
	}
	if len(samples) > 12 {
		samples = samples[:12]
	}
	return &SourceMapExposure{
		MapURL:        mapURL,
		ScriptURL:     scriptURL,
		SourceCount:   len(sm.Sources),
		SampleSources: samples,
		Bytes:         len(body),
	}, true
}

func sourcePathScore(p string) int {
	lp := strings.ToLower(p)
	score := 10
	for _, kw := range []string{"/api/", "admin", "auth", "user", "system", "upload", "export", "order", "pay", "router", "permission", "request", "config"} {
		if strings.Contains(lp, kw) {
			score += 25
		}
	}
	if strings.Contains(lp, "src/") {
		score += 10
	}
	return score
}

// ExtractAPIBasePrefixes finds configured SPA API base paths (e.g. /prod-api, /jeecg-boot).
func ExtractAPIBasePrefixes(jsBody string) []string {
	set := map[string]struct{}{}
	for _, m := range reAxiosBaseURL.FindAllStringSubmatch(jsBody, 20) {
		if len(m) >= 2 {
			p := strings.TrimSpace(m[1])
			if p != "" && p != "/" && !strings.HasPrefix(p, "//") {
				set[p] = struct{}{}
			}
		}
	}
	return sortedKeys(set, 12)
}

// ExtractHiddenParamHints extracts high-value parameter identifiers seen in JS bundles
// so operators and Workers (arjun / auth_diff_probe) know exact business field names.
func ExtractHiddenParamHints(jsBody string) []string {
	set := map[string]struct{}{}
	for _, m := range reInterestingParam.FindAllStringSubmatch(jsBody, 80) {
		if len(m) >= 2 {
			set[m[1]] = struct{}{}
		}
	}
	return sortedKeys(set, 30)
}

// NucleiTagsForProduct maps a detected web product/component fingerprint to exact
// ProjectDiscovery nuclei-templates tags for targeted read-only verification.
func NucleiTagsForProduct(product string) []string {
	lp := strings.ToLower(product)
	switch {
	case strings.Contains(lp, "ruoyi"):
		return []string{"ruoyi", "springboot"}
	case strings.Contains(lp, "jeecg"):
		return []string{"jeecg", "springboot"}
	case strings.Contains(lp, "swagger") || strings.Contains(lp, "knife4j"):
		return []string{"swagger", "exposure"}
	case strings.Contains(lp, "nacos"):
		return []string{"nacos"}
	case strings.Contains(lp, "druid"):
		return []string{"druid", "exposure"}
	case strings.Contains(lp, "shiro"):
		return []string{"shiro"}
	case strings.Contains(lp, "spring boot"):
		return []string{"springboot", "actuator"}
	case strings.Contains(lp, "thinkphp"):
		return []string{"thinkphp"}
	case strings.Contains(lp, "fastadmin"):
		return []string{"fastadmin"}
	case strings.Contains(lp, "weaver") || strings.Contains(lp, "泛微"):
		return []string{"weaver", "ecology"}
	case strings.Contains(lp, "seeyon") || strings.Contains(lp, "致远"):
		return []string{"seeyon"}
	case strings.Contains(lp, "landray") || strings.Contains(lp, "蓝凌"):
		return []string{"landray"}
	case strings.Contains(lp, "yonyou") || strings.Contains(lp, "用友"):
		return []string{"yonyou"}
	case strings.Contains(lp, "kingdee") || strings.Contains(lp, "金蝶"):
		return []string{"kingdee"}
	case strings.Contains(lp, "ueditor"):
		return []string{"ueditor"}
	case strings.Contains(lp, "wordpress"):
		return []string{"wordpress", "wp-plugin"}
	case strings.Contains(lp, "discuz"):
		return []string{"discuz"}
	case strings.Contains(lp, "minio"):
		return []string{"minio"}
	case strings.Contains(lp, "gitlab"):
		return []string{"gitlab"}
	case strings.Contains(lp, "jenkins"):
		return []string{"jenkins"}
	case strings.Contains(lp, "grafana"):
		return []string{"grafana"}
	case strings.Contains(lp, "kibana"):
		return []string{"kibana"}
	case strings.Contains(lp, "harbor"):
		return []string{"harbor"}
	case strings.Contains(lp, "keycloak"):
		return []string{"keycloak"}
	case strings.Contains(lp, "zabbix"):
		return []string{"zabbix"}
	case strings.Contains(lp, "sonarqube"):
		return []string{"sonarqube"}
	case strings.Contains(lp, "jumpserver"):
		return []string{"jumpserver"}
	case strings.Contains(lp, "zentao") || strings.Contains(lp, "禅道"):
		return []string{"zentao"}
	case strings.Contains(lp, "graphql"):
		return []string{"graphql"}
	case strings.Contains(lp, "next.js"):
		return []string{"nextjs"}
	case strings.Contains(lp, "tomcat"):
		return []string{"tomcat"}
	case strings.Contains(lp, "cas") || strings.Contains(lp, "统一身份认证"):
		return []string{"cas", "sso"}
	default:
		return nil
	}
}

// BuildSuggestedNucleiCommand builds a safe, rate-limited, structured-output nuclei
// command tailored to detected product tags inside freedom-worker:v5.
func BuildSuggestedNucleiCommand(tags []string, targetURL string) string {
	t := strings.TrimSpace(targetURL)
	if t == "" {
		return ""
	}
	if len(tags) == 0 {
		return fmt.Sprintf("nuclei -u %q -t /opt/nuclei-templates -tags exposure,misconfig,panel -severity medium,high,critical -rl 15 -duc -jsonl -o /workspace/nuclei_hits.jsonl", t)
	}
	return fmt.Sprintf("nuclei -u %q -t /opt/nuclei-templates -tags %s -severity medium,high,critical -rl 15 -duc -jsonl -o /workspace/nuclei_hits.jsonl", t, strings.Join(tags, ","))
}
