package report

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// ButianFormFields maps a finding 1:1 onto the real Butian (补天漏洞响应平台)
// submission form:
// 厂商名称 / 域名或ip(标准主域名) / 漏洞类别 / 漏洞标题(单位名称+漏洞类型) /
// 漏洞URL / 漏洞类型(事件型+子类) / 漏洞权重提示 / 漏洞等级 /
// 简要描述(严禁含URL) / 详细细节(含两类必传截图提示+PoC) / 修复方案 / 所属行业建议.
type ButianFormFields struct {
	VendorName      string
	RootDomainOrIP  string
	VulnCategory    string // Web漏洞 | IoT漏洞
	Title           string // 单位名称+存在XXX漏洞
	VulnURLs        []string
	EventType       string // 事件型 | 通用型
	VulnSubType     string
	WeightHint      string // 权重≥1 | 权重=0（请以爱站实际查询为准）
	Severity        string // 低危 | 中危 | 高危 | 严重
	BriefSummary    string // 严格不含 URL 与具体路径
	DetailBody      string // 详细复现过程、影响范围、必传截图提示与脱敏 PoC
	Remediation     string
	IndustryHint    string
}

func extractRootDomainFromHost(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if p, _, err := net.SplitHostPort(h); err == nil {
		h = p
	}
	h = strings.TrimPrefix(strings.TrimSuffix(h, "]"), "[")
	if h == "" || net.ParseIP(h) != nil {
		return h
	}
	parts := strings.Split(h, ".")
	if len(parts) <= 2 {
		return h
	}
	twoLevel := map[string]bool{
		"edu.cn": true, "com.cn": true, "org.cn": true, "net.cn": true, "ac.cn": true,
		"edu.hk": true, "com.hk": true, "co.uk": true, "ac.uk": true, "co.jp": true,
	}
	lastTwo := parts[len(parts)-2] + "." + parts[len(parts)-1]
	if twoLevel[lastTwo] && len(parts) >= 3 {
		return parts[len(parts)-3] + "." + lastTwo
	}
	return lastTwo
}

func stripURLsForButianBrief(s string) string {
	cleaned := reFullHTTPURL.ReplaceAllString(s, "目标系统")
	cleaned = reRelURLPath.ReplaceAllString(cleaned, " 相关接口")
	cleaned = strings.Join(strings.Fields(cleaned), " ")
	return strings.TrimSpace(cleaned)
}

func inferButianIndustry(texts ...string) string {
	hay := strings.ToLower(strings.Join(texts, " "))
	switch {
	case containsAny(hay, ".edu.cn", ".edu", "大学", "学院", "高校", "教务", "中学"):
		return "教育/科研"
	case containsAny(hay, "医院", "医疗", "医药", "健康", "卫健"):
		return "医疗卫生"
	case containsAny(hay, "银行", "证券", "保险", "金融", "支付", "基金"):
		return "金融行业"
	case containsAny(hay, "电商", "商城", "零售", "物流", "快递"):
		return "互联网/电子商务"
	case containsAny(hay, "能源", "电力", "燃气", "水务", "石油"):
		return "能源/制造"
	default:
		return "请结合厂商 ICP 备案 / 企查查选择所属行业与地区"
	}
}

// BuildButianFormFields builds the complete 1:1 Butian submission payload with
// zero internal AI debug jargon, strict URL-free brief summary, and official title convention.
func BuildButianFormFields(f *db.DBFinding) ButianFormFields {
	rawTitle := findingTitle(f)
	combined := rawTitle + "\n" + f.Summary + "\n" + f.Evidence + "\n" + f.Report + "\n" + f.TaskDescription
	low := strings.ToLower(combined)

	subType := MapEDUSRCCategory(f.VulnClass, rawTitle, f.Summary)
	recSev, _ := CalibrateDomesticSRCSeverity(f.VulnClass, rawTitle, f.Summary+"\n"+f.Report, f.Severity)
	effectiveSev := f.Severity
	if recSev != "" && recSev != "info" {
		effectiveSev = recSev
	}
	sevZH := severityZH(effectiveSev)

	urls := ExtractRFC1738URLs(f)
	rootDomain := ""
	if len(urls) > 0 {
		if u, err := url.Parse(urls[0]); err == nil {
			rootDomain = extractRootDomainFromHost(u.Host)
		}
	}

	vendorName := ExtractEDUSRCUnitName(f.TaskDescription, rawTitle, f.Summary)
	titlePrefix := vendorName
	if titlePrefix == "" {
		if rootDomain != "" {
			titlePrefix = rootDomain + " 所属单位"
		} else {
			titlePrefix = "某单位"
		}
	}
	// Official Butian title convention: 单位名称 + 存在 + 漏洞类型 + 漏洞
	cleanSub := strings.TrimSuffix(subType, "漏洞")
	butianTitle := fmt.Sprintf("%s存在%s漏洞", titlePrefix, cleanSub)

	eventType := "事件型"
	if containsAny(low, "通用型", "通杀组件") {
		eventType = "通用型"
	}

	weightHint := "请先用爱站查询主域名权重（百度/移动≥1、谷歌≥3 或高校域名选权重≥1，否则选权重=0）"
	if strings.HasSuffix(rootDomain, ".edu.cn") || strings.HasSuffix(rootDomain, ".edu") {
		weightHint = "权重≥1（高校域名符合补天规则③）"
	}

	// Butian explicitly forbids URLs inside "简要描述"
	cleanSummary := CleanTextForHumanReport(f.Summary)
	briefNoURL := stripURLsForButianBrief(cleanSummary)
	if briefNoURL == "" || len([]rune(briefNoURL)) < 12 {
		briefNoURL = fmt.Sprintf("目标单位的业务系统存在%s安全风险，攻击者可在满足前置条件时获取未授权敏感信息或执行越权操作，可能对业务数据安全与正常运行造成实际影响。", subType)
	}
	if len([]rune(briefNoURL)) > 220 {
		briefNoURL = string([]rune(briefNoURL)[:220]) + "…"
	}

	cleanProof := CleanTextForHumanReport(f.Report)
	if cleanProof == "" {
		cleanProof = CleanTextForHumanReport(f.Evidence)
	}

	var detail strings.Builder
	detail.WriteString("一、漏洞复现过程与影响范围\n\n")
	if len(urls) > 0 {
		detail.WriteString("1. 受影响漏洞链接：\n")
		for _, u := range urls {
			fmt.Fprintf(&detail, "   - %s\n", u)
		}
	}
	if cleanSummary != "" {
		fmt.Fprintf(&detail, "\n2. 复现说明与影响：\n%s\n", cleanSummary)
	}
	detail.WriteString("\n二、漏洞证明与 PoC（已自动脱敏）\n\n")
	if cleanProof != "" {
		detail.WriteString(cleanProof + "\n\n")
	}
	if trafficMD := findingTrafficMarkdown(f, true); strings.TrimSpace(trafficMD) != "" {
		detail.WriteString(trafficMD + "\n")
	}
	detail.WriteString("三、必传截图检查（补天要求本地上传，请勿直接复制粘贴）\n")
	detail.WriteString("1. [请本地上传] 漏洞完整复现过程与脱敏结果截图\n")
	detail.WriteString("2. [请本地上传] 厂商归属证明截图（ICP 备案 / 页脚版权 / 企查查 / 爱站权重截图）\n")

	var rem strings.Builder
	switch subType {
	case "敏感信息泄露", "未授权访问":
		rem.WriteString("1. 在服务端对受影响接口或文件管理入口增加强制身份认证与权限校验，关闭非必要的匿名列举及直接下载功能。\n")
		rem.WriteString("2. 清理或脱敏处理已暴露的历史敏感文件与用户个人信息。\n")
		rem.WriteString("3. 排查同主域下其他业务系统是否存在同类未授权访问隐患。")
	case "越权访问":
		rem.WriteString("1. 在服务端查询、修改及导出接口强制校验当前登录账号与目标数据的归属权限，禁止仅依赖前端传入 ID 直接返回他人数据。\n")
		rem.WriteString("2. 对接口返回字段做最小化处理并脱敏展示敏感信息。")
	case "SQL注入":
		rem.WriteString("1. 将存在字符串拼接的 SQL 查询统一改为参数化预编译查询（PreparedStatement / ORM 绑定参数）。\n")
		rem.WriteString("2. 对排序字段、表名等动态参数实施白名单校验并遵循数据库最小权限原则。")
	case "XSS跨站脚本":
		rem.WriteString("1. 对所有外部输入参数在输出到 HTML 正文及属性位置时执行严格上下文 HTML 实体编码，勿仅依赖黑名单过滤。\n")
		rem.WriteString("2. 升级受影响组件至官方安全版本并配置 HttpOnly 与 CSP 响应头。")
	default:
		rem.WriteString("1. 在服务端补齐严格的访问控制、权限校验与输入参数白名单验证。\n")
		rem.WriteString("2. 升级受影响组件至官方安全版本并排查同类接口。")
	}

	return ButianFormFields{
		VendorName:     vendorName,
		RootDomainOrIP: rootDomain,
		VulnCategory:   "Web漏洞",
		Title:          butianTitle,
		VulnURLs:       urls,
		EventType:      eventType,
		VulnSubType:    subType,
		WeightHint:     weightHint,
		Severity:       sevZH,
		BriefSummary:   MaskSensitivePII(briefNoURL),
		DetailBody:     MaskSensitivePII(strings.TrimSpace(detail.String())),
		Remediation:    rem.String(),
		IndustryHint:   inferButianIndustry(f.TaskDescription, rawTitle, f.Summary, rootDomain),
	}
}
