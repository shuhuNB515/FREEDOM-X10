package report

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// EDUSRCFormFields maps a finding 1:1 onto the real EDUSRC web submission form:
// 分类 / 等级 / 漏洞单位 / 开发方（选填项） / 资产所在网段 / 是否需要账号认证 / 漏洞URL / 内容.
type EDUSRCFormFields struct {
	Category        string
	Severity        string
	UnitName        string
	Vendor          string
	NetworkSegment  string
	RequiresAuth    string
	VulnURLs        []string
	ContentMarkdown string
}

var (
	reFullHTTPURL      = regexp.MustCompile(`https?://[^\s<>"'` + "`" + `)\]}，。；、）]+`)
	reRelURLPath       = regexp.MustCompile(`(?m)(?:^|[\s(（:：])(/[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._~:/?#\[\]@!$&'*+,;=%-]+)+)`)
	reEduHostInText    = regexp.MustCompile(`(?i)\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.edu(?:\.cn)?)\b`)
	reUniversityNameZH = regexp.MustCompile(`([\p{Han}]{2,16}(?:大学|学院|职业技术学院|职业学院|高等专科学校|中学|附属医院))`)

	// Internal AI/tool debug jargon patterns that must never leak into human SRC submissions
	reFactRef          = regexp.MustCompile(`(?i)\bfact#\d+\b(?:\s*(?:evidence|的|显示|确认|中)?)?[:：]?`)
	reAuthDiffCall     = regexp.MustCompile(`(?i)auth_diff_probe\([^)]*\)`)
	reTrafficExchange  = regexp.MustCompile(`(?i)\(\s*(?:auth_diff_probe\s+)?traffic\s+exchange\s+[0-9-]+\s*\)`)
	reProofBasisLine   = regexp.MustCompile(`(?im)^Proof\s+basis:.*(?:\r?\n)?`)
	reInternalSignals  = regexp.MustCompile(`\b(?:UNAUTH_DATA_SIGNAL|CROSS_ACCOUNT_SIMILAR|ID_CARD_GATE_PASS|valid_id18=\d+|sample_masked=\[[^\]]*\])\b`)
	reWebFetchPrefix   = regexp.MustCompile(`(?i)\bWebFetch\s*[:：]\s*`)
	reBracketDebugTags = regexp.MustCompile(`【(?:枚举|差集|命中|HTTP 证据|HTTP证据|探针|基线)】\s*`)
	reMultiBlankLines  = regexp.MustCompile(`\n{3,}`)
	reEngReqPrefix     = regexp.MustCompile(`(?im)^Request\s*:`)
	reEngRespPrefix    = regexp.MustCompile(`(?im)^Response\s*:`)
	reEngTargetPrefix  = regexp.MustCompile(`(?im)^\*\*Target\*\*:\s*`)
	reEngSevPrefix     = regexp.MustCompile(`(?im)^\*\*Severity\*\*:\s*`)
)

// IsMostlyEnglishProse detects legacy English-only report text (ignoring URLs)
// so domestic Chinese SRC exports automatically prefer Chinese summary/evidence.
func IsMostlyEnglishProse(text string) bool {
	stripped := reFullHTTPURL.ReplaceAllString(text, "")
	var hanCount, asciiLetters int
	for _, r := range stripped {
		switch {
		case r >= 0x4E00 && r <= 0x9FFF:
			hanCount++
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			asciiLetters++
		}
	}
	total := hanCount + asciiLetters
	if total < 40 {
		return false
	}
	return asciiLetters*100/total >= 75 && hanCount < 25
}

// SelectChineseProof prefers cleaned reportText when it is written in Chinese,
// and falls back to cleaned evidenceText when reportText is empty or legacy English.
func SelectChineseProof(reportText, evidenceText string) string {
	cr := CleanTextForHumanReport(reportText)
	ce := CleanTextForHumanReport(evidenceText)
	if cr != "" && !IsMostlyEnglishProse(cr) {
		return cr
	}
	if ce != "" {
		return ce
	}
	return cr
}

// CleanTextForHumanReport removes internal agent/tooling debug strings (such as
// fact#125, auth_diff_probe(...), UNAUTH_DATA_SIGNAL, WebFetch:, Proof basis:)
// and applies mandatory PII masking so human SRC reviewers read clean Chinese prose.
func CleanTextForHumanReport(raw string) string {
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = reProofBasisLine.ReplaceAllString(s, "")
	s = reTrafficExchange.ReplaceAllString(s, "")
	s = reAuthDiffCall.ReplaceAllString(s, "未登录匿名请求验证")
	s = reFactRef.ReplaceAllString(s, "")
	s = reInternalSignals.ReplaceAllString(s, "")
	s = reWebFetchPrefix.ReplaceAllString(s, "")
	s = reBracketDebugTags.ReplaceAllString(s, "")
	s = reEngReqPrefix.ReplaceAllString(s, "请求报文：")
	s = reEngRespPrefix.ReplaceAllString(s, "响应结果：")
	s = reEngTargetPrefix.ReplaceAllString(s, "**目标地址**：")
	s = reEngSevPrefix.ReplaceAllString(s, "**危害等级**：")
	s = strings.ReplaceAll(s, "并标记 ", "")
	s = strings.ReplaceAll(s, "匿名 200 ", "未登录访问返回状态码 200 ")
	s = strings.ReplaceAll(s, "body (decoded) contains verbatim:", "解码后的响应正文包含原文：")
	s = strings.ReplaceAll(s, "PoC（", "复现验证（")

	var kept []string
	for _, line := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(line)
		// Drop pure tool-metadata orphan lines
		if trimmed == "evidence:" || trimmed == "..." {
			continue
		}
		kept = append(kept, strings.TrimRight(line, " \t"))
	}
	out := strings.TrimSpace(strings.Join(kept, "\n"))
	out = reMultiBlankLines.ReplaceAllString(out, "\n\n")
	return MaskSensitivePII(out)
}

// MapEDUSRCCategory maps vulnclass/title/summary to standard EDUSRC dropdown labels.
func MapEDUSRCCategory(vulnClass, title, summary string) string {
	hay := strings.ToLower(vulnClass + " " + title + " " + summary)
	switch {
	case containsAny(hay, "sensitive_data", "pii", "身份证", "泄露", "信息泄露", "名单", "listfile"):
		return "敏感信息泄露"
	case containsAny(hay, "sql_injection", "sqli", "sql注入", "sql 注入"):
		return "SQL注入"
	case containsAny(hay, "rce", "command_injection", "命令执行", "远程代码执行", "代码执行"):
		return "命令执行"
	case containsAny(hay, "upload", "文件上传", "webshell"):
		return "任意文件上传"
	case containsAny(hay, "lfi", "path_traversal", "arbitrary_file_read", "任意文件读取", "目录遍历", "路径穿越"):
		return "任意文件读取"
	case containsAny(hay, "xss", "跨站"):
		return "XSS跨站脚本"
	case containsAny(hay, "ssrf", "服务端请求伪造"):
		return "SSRF"
	case containsAny(hay, "idor", "越权", "broken_access"):
		return "越权访问"
	case containsAny(hay, "unauth", "未授权"):
		return "未授权访问"
	case containsAny(hay, "weak_pass", "弱口令", "默认口令"):
		return "弱口令"
	case containsAny(hay, "logic", "逻辑", "支付", "篡改", "绕过", "接管"):
		return "逻辑漏洞"
	case containsAny(hay, "redirect", "重定向", "跳转"):
		return "URL跳转"
	default:
		return "其他漏洞"
	}
}

// DetectEDUSRCVendor infers the optional "开发方（选填项）" from known campus software/components.
func DetectEDUSRCVendor(texts ...string) string {
	hay := strings.ToLower(strings.Join(texts, " "))
	vendors := []struct {
		needles []string
		label   string
	}{
		{[]string{"ueditor"}, "百度 UEditor"},
		{[]string{"dedecms", "织梦"}, "织梦内容管理系统 (DedeCMS)"},
		{[]string{"zfsoft", "jwglxt", "正方"}, "正方软件"},
		{[]string{"wisedu", "金智", "ehall"}, "金智教育"},
		{[]string{"qzdatasoft", "jsxsd", "强智"}, "强智科技"},
		{[]string{"vsbscreen", "博达"}, "博达软件"},
		{[]string{"sudytech", "webplus", "苏迪"}, "苏迪科技"},
		{[]string{"ruoyi", "若依"}, "若依 (RuoYi)"},
		{[]string{"jeecg"}, "JeecgBoot"},
		{[]string{"weaver", "泛微", "e-cology"}, "泛微软件"},
		{[]string{"seeyon", "致远"}, "致远互联"},
		{[]string{"landray", "蓝凌"}, "蓝凌软件"},
		{[]string{"yonyou", "用友"}, "用友网络"},
		{[]string{"kingdee", "金蝶"}, "金蝶软件"},
		{[]string{"thinkphp"}, "ThinkPHP"},
	}
	for _, v := range vendors {
		for _, n := range v.needles {
			if strings.Contains(hay, n) {
				return v.label
			}
		}
	}
	return ""
}

// ExtractEDUSRCUnitName extracts the school name if present in task description or title.
func ExtractEDUSRCUnitName(texts ...string) string {
	for _, t := range texts {
		if m := reUniversityNameZH.FindStringSubmatch(t); len(m) >= 2 {
			name := strings.TrimSpace(m[1])
			// Strip leading non-unit verbs if accidentally matched
			for _, prefix := range []string{"针对", "关于", "测试", "授权", "评估", "目标"} {
				name = strings.TrimPrefix(name, prefix)
			}
			if len([]rune(name)) >= 4 {
				return name
			}
		}
	}
	return ""
}

// ExtractRFC1738URLs extracts unique, clean RFC 1738 HTTP(S) URLs (one per line,
// no trailing punctuation or markdown formatting) for the EDUSRC "漏洞URL" box.
func ExtractRFC1738URLs(f *db.DBFinding) []string {
	joined := strings.Join([]string{f.Name, f.Summary, f.Evidence, f.Report, f.TaskDescription}, "\n")
	seen := map[string]struct{}{}
	out := make([]string, 0, 8)

	addURL := func(raw string) {
		uStr := strings.TrimSpace(raw)
		uStr = strings.TrimRight(uStr, ".,;:!?)]}>\"'`，。；：、）】》")
		if uStr == "" {
			return
		}
		u, err := url.Parse(uStr)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return
		}
		// Skip documentation/reference URLs that aren't the target
		lh := strings.ToLower(u.Hostname())
		if lh == "github.com" || lh == "owasp.org" || lh == "cwe.mitre.org" || lh == "nvd.nist.gov" {
			return
		}
		norm := u.String()
		if _, dup := seen[norm]; dup {
			return
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}

	// 1) Explicit full URLs from bound traffic first (most authoritative)
	for _, tb := range f.TrafficBindings {
		if tb.Snapshot.URL != "" {
			addURL(tb.Snapshot.URL)
		}
	}
	// 2) Explicit full URLs in finding text
	for _, m := range reFullHTTPURL.FindAllString(joined, 40) {
		addURL(m)
	}
	// 3) Reconstruct relative paths against primary host if found in text
	primaryOrigin := ""
	if len(out) > 0 {
		if u, err := url.Parse(out[0]); err == nil {
			primaryOrigin = u.Scheme + "://" + u.Host
		}
	} else if m := reEduHostInText.FindStringSubmatch(joined); len(m) >= 2 {
		primaryOrigin = "https://" + strings.ToLower(m[1])
	}
	if primaryOrigin != "" {
		for _, m := range reRelURLPath.FindAllStringSubmatch(f.Summary+"\n"+f.Evidence, 20) {
			if len(m) < 2 {
				continue
			}
			p := strings.TrimRight(m[1], ".,;:!?)]}>\"'`，。；：、）】》")
			// Ignore obvious non-URL fragments or truncated patterns like 0/100/200
			if strings.Contains(p, "0/100/") || len(p) < 4 {
				continue
			}
			addURL(primaryOrigin + p)
		}
	}
	if len(out) > 12 {
		out = out[:12]
	}
	return out
}

// BuildEDUSRCFormFields builds the complete 1:1 EDUSRC submission payload and
// human-readable Markdown detail body with zero internal AI tool jargon.
func BuildEDUSRCFormFields(f *db.DBFinding) EDUSRCFormFields {
	title := findingTitle(f)
	combined := title + "\n" + f.Summary + "\n" + f.Evidence + "\n" + f.Report
	low := strings.ToLower(combined)

	cat := MapEDUSRCCategory(f.VulnClass, title, f.Summary)
	recSev, _ := CalibrateDomesticSRCSeverity(f.VulnClass, title, f.Summary+"\n"+f.Report, f.Severity)
	effectiveSev := f.Severity
	if recSev != "" && recSev != "info" {
		effectiveSev = recSev
	}
	sevZH := severityZH(effectiveSev)

	unit := ExtractEDUSRCUnitName(f.TaskDescription, title, f.Summary)
	vendor := DetectEDUSRCVendor(title, f.Summary, f.Evidence, f.Report)

	netSeg := "互联网"
	if containsAny(low, "仅校园网", "校园内网", "webvpn 后", "需连接校园网") {
		netSeg = "校园网"
	}

	reqAuth := "否"
	if !containsAny(low, "未授权", "匿名", "无需登录", "免登录", "unauth", "anon") &&
		containsAny(low, "登录后", "普通用户", "账号 a", "账号a", "学生账号", "教师账号", "cookie", "越权") {
		reqAuth = "是"
	}

	urls := ExtractRFC1738URLs(f)
	cleanSummary := CleanTextForHumanReport(f.Summary)
	cleanProof := SelectChineseProof(f.Report, f.Evidence)

	var md strings.Builder
	md.WriteString("### 一、漏洞描述\n\n")
	if cleanSummary != "" && !IsMostlyEnglishProse(cleanSummary) {
		md.WriteString(cleanSummary + "\n\n")
	} else {
		fmt.Fprintf(&md, "目标系统存在%s漏洞（%s），%s即可触发并造成实质安全影响。\n\n", cat, title, func() string {
			if reqAuth == "否" {
				return "无需登录账号"
			}
			return "使用普通权限账号登录后"
		}())
	}

	md.WriteString("### 二、复现步骤\n\n")
	if len(urls) > 0 {
		if reqAuth == "否" {
			md.WriteString("1. 无需登录，直接通过浏览器或抓包工具访问以下受影响链接：\n")
		} else {
			md.WriteString("1. 使用授权测试账号登录后，访问以下受影响接口或页面：\n")
		}
		for _, u := range urls {
			fmt.Fprintf(&md, "   - %s\n", u)
		}
		md.WriteString("2. 观察接口返回内容或下载到的文件内容，即可直接复现该漏洞。\n\n")
	} else {
		md.WriteString("1. 按下列抓包或复现证据请求目标接口，即可直接复现。\n\n")
	}

	md.WriteString("### 三、漏洞证明（已脱敏）\n\n")
	if cleanProof != "" {
		md.WriteString(cleanProof + "\n\n")
	}
	if trafficMD := findingTrafficMarkdownZH(f, true); strings.TrimSpace(trafficMD) != "" {
		md.WriteString(trafficMD + "\n")
	}
	md.WriteString("> **[请在提交前于此处补充浏览器访问/文件内容的关键脱敏截图]**\n\n")

	md.WriteString("### 四、修复建议\n\n")
	switch cat {
	case "敏感信息泄露", "未授权访问":
		md.WriteString("1. 在服务端对受影响接口/文件管理控制器补齐强制身份认证与权限校验，禁用匿名目录列举及敏感文件直接下载。\n")
		md.WriteString("2. 立即下线或脱敏清理已暴露的历史敏感文件（身份证号、手机号等个人信息须脱敏处理）。\n")
		md.WriteString("3. 排查同域名下其他子站或历史目录是否存在同类未授权接口与敏感附件暴露。\n")
	case "越权访问":
		md.WriteString("1. 在服务端每次读取或导出业务数据时，强制校验当前登录会话主体与目标对象归属关系，禁止仅凭前端传入 ID 直接返回他人数据。\n")
		md.WriteString("2. 对接口返回字段做最小化与敏感信息脱敏处理。\n")
	case "XSS跨站脚本":
		md.WriteString("1. 对所有外部输入参数在输出到 HTML 正文及属性（含单/双引号）位置时进行严格上下文 HTML 实体编码，而非仅依赖黑名单关键字过滤。\n")
		md.WriteString("2. 升级受影响 CMS/组件至官方安全版本，并配置 HttpOnly 与 CSP 响应头降低利用风险。\n")
	case "SQL注入":
		md.WriteString("1. 将存在拼接的 SQL 语句全部改为参数化预编译查询（PreparedStatement / ORM 绑定参数）。\n")
		md.WriteString("2. 对排序字段、表名等动态参数实施严格白名单校验，最小化数据库账号权限。\n")
	default:
		md.WriteString("1. 在服务端补齐严格的身份认证、权限校验与输入参数白名单校验。\n")
		md.WriteString("2. 升级受影响组件至官方最新安全版本，并排查同站点同类接口。\n")
	}

	return EDUSRCFormFields{
		Category:        cat,
		Severity:        sevZH,
		UnitName:        unit,
		Vendor:          vendor,
		NetworkSegment:  netSeg,
		RequiresAuth:    reqAuth,
		VulnURLs:        urls,
		ContentMarkdown: MaskSensitivePII(strings.TrimSpace(md.String())),
	}
}
