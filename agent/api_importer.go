package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// APIImportRequest parses authorized black-box API definitions or captured sessions
// (HAR 1.2, OpenAPI 3.x / Swagger 2.0, DevTools cURL, Burp Raw HTTP, or URL lists)
// into prioritized endpoints and ready-to-use multi-account auth header drafts.
type APIImportRequest struct {
	Content    string `json:"content"`
	SwaggerURL string `json:"swagger_url"`
	BaseURL    string `json:"base_url"`
	RootDomain string `json:"root_domain"`
}

// ImportedEndpoint extends SemanticAPIEndpoint with HTTP method & parameter names.
type ImportedEndpoint struct {
	URL           string   `json:"url"`
	Host          string   `json:"host"`
	Path          string   `json:"path"`
	Method        string   `json:"method"`
	Source        string   `json:"source"`
	Params        []string `json:"params,omitempty"`
	ReadOnlySafe  bool     `json:"read_only_safe"`
	RiskTags      []string `json:"risk_tags"`
	PriorityScore int      `json:"priority_score"`
	AuditHint     string   `json:"audit_hint"`
}

// ImportedAuthProfile holds deduplicated auth/session headers harvested from
// HAR / cURL / Raw HTTP so the operator can fill Account A / Account B in 1 click.
type ImportedAuthProfile struct {
	Label      string            `json:"label"`
	Host       string            `json:"host"`
	Headers    map[string]string `json:"headers"`
	HeaderText string            `json:"header_text"`
}

// APIImportResult is the structured output of ImportBlackBoxAPIs.
type APIImportResult struct {
	DetectedFormat    string                `json:"detected_format"`
	RootDomain        string                `json:"root_domain"`
	Endpoints         []ImportedEndpoint    `json:"endpoints"`
	AuthProfiles      []ImportedAuthProfile `json:"auth_profiles"`
	SkippedOutOfScope int                   `json:"skipped_out_of_scope"`
	SkippedStatic     int                   `json:"skipped_static"`
	Warnings          []string              `json:"warnings,omitempty"`
}

var (
	reRawHTTPStart   = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)\s+HTTP/[0-9.]+`)
	reCurlHeaderFlag = regexp.MustCompile(`(?:-H|--header)\s+(?:'([^']*)'|"([^"]*)")`)
	reCurlCookieFlag = regexp.MustCompile(`(?:-b|--cookie)\s+(?:'([^']*)'|"([^"]*)")`)
	reCurlMethodFlag = regexp.MustCompile(`(?:-X|--request)\s+['"]?([A-Za-z]+)['"]?`)
	reCurlURLToken   = regexp.MustCompile(`['"]?(https?://[^\s'"]+)['"]?`)
	rePathParamBrace = regexp.MustCompile(`\{([a-zA-Z0-9_.-]+)\}`)
)

func isAuthHeaderKey(name string) bool {
	lk := strings.ToLower(strings.TrimSpace(name))
	switch lk {
	case "cookie", "authorization", "x-token", "token", "x-auth-token", "x-access-token",
		"x-csrf-token", "x-xsrf-token", "x-api-key", "api-key", "satoken", "admin-token", "access-token":
		return true
	}
	return strings.HasPrefix(lk, "x-") && (strings.Contains(lk, "token") || strings.Contains(lk, "auth") || strings.Contains(lk, "session"))
}

func isStaticExtPath(rawPath string) bool {
	lp := strings.ToLower(rawPath)
	for _, ext := range []string{
		".js", ".mjs", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
		".woff", ".woff2", ".ttf", ".eot", ".otf", ".map", ".mp4", ".webm", ".webp", ".avif", ".mp3",
	} {
		if strings.HasSuffix(lp, ext) {
			return true
		}
	}
	return false
}

func isReadOnlyMethod(method, rawPath string) bool {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" || m == "GET" || m == "HEAD" {
		return true
	}
	if m == "POST" {
		lp := strings.ToLower(rawPath)
		for _, rw := range []string{"/delete", "/remove", "/del", "/drop", "/clear", "/update", "/edit", "/save", "/create", "/add", "/insert", "/pay", "/transfer", "/submit"} {
			if strings.Contains(lp, rw) {
				return false
			}
		}
		for _, ro := range []string{"/list", "/query", "/search", "/page", "/info", "/detail", "/get", "/find", "/count", "/stat", "/check", "/export", "/graphql"} {
			if strings.Contains(lp, ro) {
				return true
			}
		}
	}
	return false
}

// ImportBlackBoxAPIs parses HAR / OpenAPI / Swagger / cURL / Raw HTTP / URLs
// (or fetches an in-scope Swagger JSON URL) strictly within authorized scope.
func ImportBlackBoxAPIs(ctx context.Context, req APIImportRequest) (*APIImportResult, error) {
	root := normalizeHostForScope(req.RootDomain)
	if root != "" {
		root = ExtractRegistrableRoot(root)
		if blocked, reason := CheckSensitiveDomainBlock(root); blocked {
			return nil, fmt.Errorf("%s", reason)
		}
	}

	baseOrigin := strings.TrimSpace(req.BaseURL)
	if baseOrigin != "" && !strings.HasPrefix(strings.ToLower(baseOrigin), "http://") && !strings.HasPrefix(strings.ToLower(baseOrigin), "https://") {
		baseOrigin = "https://" + baseOrigin
	}
	if baseOrigin != "" {
		if bu, err := url.Parse(baseOrigin); err == nil && bu.Host != "" {
			if blocked, reason := CheckSensitiveDomainBlock(bu.Host); blocked {
				return nil, fmt.Errorf("%s", reason)
			}
			if root == "" {
				root = ExtractRegistrableRoot(bu.Host)
			} else if !IsExactOrSubdomain(bu.Host, root) {
				return nil, fmt.Errorf("[范围锁面] Base URL 主机 %s 不属于授权主域 %s", bu.Host, root)
			}
		}
	}

	content := strings.TrimSpace(req.Content)
	if content == "" && strings.TrimSpace(req.SwaggerURL) != "" {
		swURL := strings.TrimSpace(req.SwaggerURL)
		if !strings.HasPrefix(strings.ToLower(swURL), "http://") && !strings.HasPrefix(strings.ToLower(swURL), "https://") {
			swURL = "https://" + swURL
		}
		su, err := url.Parse(swURL)
		if err != nil || su.Host == "" {
			return nil, fmt.Errorf("无效的 Swagger/OpenAPI URL")
		}
		if blocked, reason := CheckSensitiveDomainBlock(su.Host); blocked {
			return nil, fmt.Errorf("%s", reason)
		}
		if root == "" {
			root = ExtractRegistrableRoot(su.Host)
		} else if !IsExactOrSubdomain(su.Host, root) {
			return nil, fmt.Errorf("[范围锁面] Swagger URL 主机 %s 不属于授权主域 %s", su.Host, root)
		}
		if baseOrigin == "" {
			baseOrigin = su.Scheme + "://" + su.Host
		}
		client := (safeClientBuilder{}).build()
		st, _, body, _, err := safeReadOnlyGETWithHeaders(ctx, client, swURL, nil, root)
		if err != nil {
			return nil, fmt.Errorf("拉取 Swagger/OpenAPI 文档失败: %w", err)
		}
		if st >= 400 {
			return nil, fmt.Errorf("Swagger/OpenAPI 文档返回 HTTP %d", st)
		}
		content = strings.TrimSpace(body)
	}

	if content == "" {
		return nil, fmt.Errorf("请粘贴 HAR / OpenAPI / Swagger JSON、DevTools cURL、原始 HTTP 报文或输入 Swagger URL")
	}

	res := &APIImportResult{
		RootDomain:   root,
		Endpoints:    []ImportedEndpoint{},
		AuthProfiles: []ImportedAuthProfile{},
	}

	seenEP := map[string]struct{}{}
	seenProfile := map[string]struct{}{}

	addAuthProfile := func(host string, hdrs map[string]string) {
		if len(hdrs) == 0 || len(res.AuthProfiles) >= 6 {
			return
		}
		keys := make([]string, 0, len(hdrs))
		for k := range hdrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var lines []string
		for _, k := range keys {
			v := strings.TrimSpace(hdrs[k])
			if v == "" {
				continue
			}
			lines = append(lines, k+": "+v)
		}
		if len(lines) == 0 {
			return
		}
		fp := strings.ToLower(host) + "\n" + strings.Join(lines, "\n")
		if _, dup := seenProfile[fp]; dup {
			return
		}
		seenProfile[fp] = struct{}{}
		res.AuthProfiles = append(res.AuthProfiles, ImportedAuthProfile{
			Label:      fmt.Sprintf("提取会话 #%d (%s)", len(res.AuthProfiles)+1, host),
			Host:       host,
			Headers:    hdrs,
			HeaderText: strings.Join(lines, "\n"),
		})
	}

	addEndpoint := func(method, rawURL, source string, params []string) {
		rawURL = strings.TrimSpace(rawURL)
		if rawURL == "" {
			return
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return
		}
		if blocked, _ := CheckSensitiveDomainBlock(u.Host); blocked {
			res.SkippedOutOfScope++
			return
		}
		if res.RootDomain == "" {
			res.RootDomain = ExtractRegistrableRoot(u.Host)
		}
		if res.RootDomain != "" && !IsExactOrSubdomain(u.Host, res.RootDomain) {
			res.SkippedOutOfScope++
			return
		}
		if isStaticExtPath(u.Path) {
			res.SkippedStatic++
			return
		}
		m := strings.ToUpper(strings.TrimSpace(method))
		if m == "" {
			m = "GET"
		}
		dedupKey := m + " " + u.String()
		if _, dup := seenEP[dedupKey]; dup {
			return
		}
		seenEP[dedupKey] = struct{}{}

		// Collect query params automatically
		pSet := map[string]struct{}{}
		for _, p := range params {
			if tp := strings.TrimSpace(p); tp != "" {
				pSet[tp] = struct{}{}
			}
		}
		for k := range u.Query() {
			if tk := strings.TrimSpace(k); tk != "" {
				pSet[tk] = struct{}{}
			}
		}
		sem := ClassifyAPIEndpoint(u.String(), u.Host, u.RequestURI(), source)
		res.Endpoints = append(res.Endpoints, ImportedEndpoint{
			URL:           sem.URL,
			Host:          sem.Host,
			Path:          sem.Path,
			Method:        m,
			Source:        source,
			Params:        sortedKeys(pSet, 15),
			ReadOnlySafe:  isReadOnlyMethod(m, u.Path),
			RiskTags:      sem.RiskTags,
			PriorityScore: sem.PriorityScore,
			AuditHint:     sem.AuditHint,
		})
	}

	// Format detection & dispatch
	if strings.HasPrefix(content, "{") {
		var probe map[string]json.RawMessage
		if err := json.Unmarshal([]byte(content), &probe); err == nil {
			if _, ok := probe["log"]; ok {
				res.DetectedFormat = "har"
				parseHARContent(content, addEndpoint, addAuthProfile, res)
			} else if _, ok := probe["openapi"]; ok {
				res.DetectedFormat = "openapi"
				parseOpenAPISwaggerContent(content, baseOrigin, addEndpoint, res)
			} else if _, ok := probe["swagger"]; ok {
				res.DetectedFormat = "swagger"
				parseOpenAPISwaggerContent(content, baseOrigin, addEndpoint, res)
			} else if _, ok := probe["paths"]; ok {
				res.DetectedFormat = "openapi"
				parseOpenAPISwaggerContent(content, baseOrigin, addEndpoint, res)
			} else {
				return nil, fmt.Errorf("未识别的 JSON 格式：请提供 HAR 1.2 或 OpenAPI 3 / Swagger 2 JSON")
			}
		} else {
			return nil, fmt.Errorf("JSON 解析失败: %w", err)
		}
	} else if strings.HasPrefix(strings.ToLower(content), "curl ") || strings.Contains(content, "\ncurl ") {
		res.DetectedFormat = "curl"
		parseCurlCommands(content, addEndpoint, addAuthProfile)
	} else if reRawHTTPStart.MatchString(strings.Split(content, "\n")[0]) {
		res.DetectedFormat = "raw_http"
		parseRawHTTPRequest(content, baseOrigin, addEndpoint, addAuthProfile)
	} else {
		res.DetectedFormat = "urls"
		for _, line := range strings.Split(content, "\n") {
			l := strings.TrimSpace(line)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			if !strings.HasPrefix(strings.ToLower(l), "http://") && !strings.HasPrefix(strings.ToLower(l), "https://") {
				if baseOrigin != "" && strings.HasPrefix(l, "/") {
					l = strings.TrimRight(baseOrigin, "/") + l
				} else {
					continue
				}
			}
			addEndpoint("GET", l, "url_import", nil)
		}
	}

	sort.Slice(res.Endpoints, func(i, j int) bool {
		if res.Endpoints[i].PriorityScore != res.Endpoints[j].PriorityScore {
			return res.Endpoints[i].PriorityScore > res.Endpoints[j].PriorityScore
		}
		if res.Endpoints[i].ReadOnlySafe != res.Endpoints[j].ReadOnlySafe {
			return res.Endpoints[i].ReadOnlySafe
		}
		return res.Endpoints[i].URL < res.Endpoints[j].URL
	})
	if len(res.Endpoints) > 120 {
		res.Endpoints = res.Endpoints[:120]
	}
	if len(res.Endpoints) == 0 && len(res.AuthProfiles) == 0 {
		res.Warnings = append(res.Warnings, "未提取到在授权范围内的业务接口（可能被静态过滤或主域锁面过滤，请核对主域与 Base URL）")
	}
	return res, nil
}

func parseHARContent(
	raw string,
	addEP func(method, rawURL, source string, params []string),
	addAuth func(host string, hdrs map[string]string),
	res *APIImportResult,
) {
	var har struct {
		Log struct {
			Entries []struct {
				Request struct {
					Method      string `json:"method"`
					URL         string `json:"url"`
					Headers     []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"headers"`
					QueryString []struct {
						Name string `json:"name"`
					} `json:"queryString"`
					PostData *struct {
						Text   string `json:"text"`
						Params []struct {
							Name string `json:"name"`
						} `json:"params"`
					} `json:"postData"`
				} `json:"request"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal([]byte(raw), &har); err != nil {
		res.Warnings = append(res.Warnings, "HAR 解析告警: "+err.Error())
		return
	}
	for _, entry := range har.Log.Entries {
		r := entry.Request
		u, err := url.Parse(strings.TrimSpace(r.URL))
		if err != nil || u.Host == "" {
			continue
		}
		if blocked, _ := CheckSensitiveDomainBlock(u.Host); blocked {
			res.SkippedOutOfScope++
			continue
		}
		if res.RootDomain != "" && !IsExactOrSubdomain(u.Host, res.RootDomain) {
			res.SkippedOutOfScope++
			continue
		}

		// Extract auth headers even before static skip (only for in-scope hosts)
		authHdrs := map[string]string{}
		for _, h := range r.Headers {
			if isAuthHeaderKey(h.Name) && strings.TrimSpace(h.Value) != "" {
				authHdrs[h.Name] = strings.TrimSpace(h.Value)
			}
		}
		if len(authHdrs) > 0 && !isStaticExtPath(u.Path) {
			addAuth(u.Host, authHdrs)
		}

		var params []string
		for _, q := range r.QueryString {
			params = append(params, q.Name)
		}
		if r.PostData != nil {
			for _, p := range r.PostData.Params {
				params = append(params, p.Name)
			}
			if strings.HasPrefix(strings.TrimSpace(r.PostData.Text), "{") {
				var bodyObj map[string]any
				if json.Unmarshal([]byte(r.PostData.Text), &bodyObj) == nil {
					for k := range bodyObj {
						params = append(params, k)
					}
				}
			}
		}
		addEP(r.Method, r.URL, "har_import", params)
	}
}

func parseOpenAPISwaggerContent(
	raw string,
	baseOrigin string,
	addEP func(method, rawURL, source string, params []string),
	res *APIImportResult,
) {
	var doc struct {
		Host     string   `json:"host"`
		BasePath string   `json:"basePath"`
		Schemes  []string `json:"schemes"`
		Servers  []struct {
			URL string `json:"url"`
		} `json:"servers"`
		Paths map[string]map[string]struct {
			Parameters []struct {
				Name string `json:"name"`
				In   string `json:"in"`
			} `json:"parameters"`
		} `json:"paths"`
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		res.Warnings = append(res.Warnings, "OpenAPI/Swagger 解析告警: "+err.Error())
		return
	}

	prefix := strings.TrimRight(baseOrigin, "/")
	if len(doc.Servers) > 0 && strings.TrimSpace(doc.Servers[0].URL) != "" {
		su := strings.TrimRight(strings.TrimSpace(doc.Servers[0].URL), "/")
		if strings.HasPrefix(strings.ToLower(su), "http://") || strings.HasPrefix(strings.ToLower(su), "https://") {
			prefix = su
		} else if prefix != "" && strings.HasPrefix(su, "/") {
			prefix = prefix + su
		}
	} else if doc.Host != "" {
		scheme := "https"
		if len(doc.Schemes) > 0 && (doc.Schemes[0] == "http" || doc.Schemes[0] == "https") {
			scheme = doc.Schemes[0]
		}
		prefix = scheme + "://" + strings.TrimRight(doc.Host, "/") + strings.TrimRight(doc.BasePath, "/")
	} else if prefix != "" && doc.BasePath != "" && doc.BasePath != "/" {
		prefix = prefix + strings.TrimRight(doc.BasePath, "/")
	}

	if prefix == "" {
		res.Warnings = append(res.Warnings, "OpenAPI/Swagger 文档缺少服务器地址，请在上方填写 Base URL（如 https://api.example.com）后重新导入")
		return
	}

	validMethods := map[string]bool{"get": true, "post": true, "put": true, "patch": true, "delete": true, "head": true}
	for apiPath, ops := range doc.Paths {
		if !strings.HasPrefix(apiPath, "/") {
			apiPath = "/" + apiPath
		}
		for method, op := range ops {
			lm := strings.ToLower(method)
			if !validMethods[lm] {
				continue
			}
			var qParts []string
			var paramNames []string
			filledPath := rePathParamBrace.ReplaceAllStringFunc(apiPath, func(m string) string {
				name := strings.Trim(m, "{}")
				paramNames = append(paramNames, name)
				return "1"
			})
			for _, p := range op.Parameters {
				if p.Name == "" {
					continue
				}
				paramNames = append(paramNames, p.Name)
				if strings.EqualFold(p.In, "query") {
					qParts = append(qParts, url.QueryEscape(p.Name)+"=1")
				}
			}
			fullURL := prefix + filledPath
			if len(qParts) > 0 {
				fullURL += "?" + strings.Join(qParts, "&")
			}
			addEP(strings.ToUpper(lm), fullURL, "openapi_import", paramNames)
		}
	}
}

func parseCurlCommands(
	raw string,
	addEP func(method, rawURL, source string, params []string),
	addAuth func(host string, hdrs map[string]string),
) {
	// Normalize line continuations (`\` + newline)
	normalized := strings.ReplaceAll(raw, "\\\r\n", " ")
	normalized = strings.ReplaceAll(normalized, "\\\n", " ")
	// Split multiple curl invocations cleanly
	chunks := regexp.MustCompile(`(?m)^curl\s+`).Split(normalized, -1)
	for _, chunk := range chunks {
		c := strings.TrimSpace(chunk)
		if c == "" {
			continue
		}
		mURL := reCurlURLToken.FindStringSubmatch(c)
		if len(mURL) < 2 {
			continue
		}
		targetURL := mURL[1]
		u, err := url.Parse(targetURL)
		if err != nil || u.Host == "" {
			continue
		}
		method := "GET"
		if mm := reCurlMethodFlag.FindStringSubmatch(c); len(mm) >= 2 {
			method = strings.ToUpper(mm[1])
		} else if strings.Contains(c, " --data") || strings.Contains(c, " -d ") {
			method = "POST"
		}
		authHdrs := map[string]string{}
		for _, hm := range reCurlHeaderFlag.FindAllStringSubmatch(c, 40) {
			hdr := hm[1]
			if hdr == "" {
				hdr = hm[2]
			}
			parts := strings.SplitN(hdr, ":", 2)
			if len(parts) == 2 && isAuthHeaderKey(parts[0]) {
				authHdrs[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
			}
		}
		for _, cm := range reCurlCookieFlag.FindAllStringSubmatch(c, 4) {
			val := cm[1]
			if val == "" {
				val = cm[2]
			}
			if strings.TrimSpace(val) != "" {
				authHdrs["Cookie"] = strings.TrimSpace(val)
			}
		}
		if len(authHdrs) > 0 {
			addAuth(u.Host, authHdrs)
		}
		addEP(method, targetURL, "curl_import", nil)
	}
}

func parseRawHTTPRequest(
	raw string,
	baseOrigin string,
	addEP func(method, rawURL, source string, params []string),
	addAuth func(host string, hdrs map[string]string),
) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	if len(lines) == 0 {
		return
	}
	m := reRawHTTPStart.FindStringSubmatch(strings.TrimSpace(lines[0]))
	if len(m) < 3 {
		return
	}
	method, reqTarget := m[1], m[2]
	host := ""
	authHdrs := map[string]string{}
	bodyStart := -1
	for i := 1; i < len(lines); i++ {
		ln := strings.TrimSpace(lines[i])
		if ln == "" {
			bodyStart = i + 1
			break
		}
		parts := strings.SplitN(ln, ":", 2)
		if len(parts) != 2 {
			continue
		}
		k := strings.TrimSpace(parts[0])
		v := strings.TrimSpace(parts[1])
		if strings.EqualFold(k, "Host") {
			host = v
		}
		if isAuthHeaderKey(k) && v != "" {
			authHdrs[k] = v
		}
	}
	fullURL := reqTarget
	if !strings.HasPrefix(strings.ToLower(fullURL), "http://") && !strings.HasPrefix(strings.ToLower(fullURL), "https://") {
		if baseOrigin != "" {
			fullURL = strings.TrimRight(baseOrigin, "/") + reqTarget
		} else if host != "" {
			fullURL = "https://" + host + reqTarget
		}
	}
	var params []string
	if bodyStart > 0 && bodyStart < len(lines) {
		body := strings.TrimSpace(strings.Join(lines[bodyStart:], "\n"))
		if strings.HasPrefix(body, "{") {
			var obj map[string]any
			if json.Unmarshal([]byte(body), &obj) == nil {
				for k := range obj {
					params = append(params, k)
				}
			}
		} else if strings.Contains(body, "=") {
			if vals, err := url.ParseQuery(body); err == nil {
				for k := range vals {
					params = append(params, k)
				}
			}
		}
	}
	if u, err := url.Parse(fullURL); err == nil && u.Host != "" && len(authHdrs) > 0 {
		addAuth(u.Host, authHdrs)
	}
	addEP(method, fullURL, "raw_http_import", params)
}
