package report

import (
	"fmt"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// ReportPlatform selects the Chinese SRC deliverable template style.
type ReportPlatform string

const (
	PlatformAuto       ReportPlatform = "auto"
	PlatformEDUSRC     ReportPlatform = "edusrc"
	PlatformEnterprise ReportPlatform = "enterprise"
	PlatformButian     ReportPlatform = "butian"
	PlatformCNVD       ReportPlatform = "cnvd"
)

// NormalizeReportPlatform parses an API/UI platform string safely.
func NormalizeReportPlatform(raw string) ReportPlatform {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "edusrc", "edu":
		return PlatformEDUSRC
	case "enterprise", "corp", "src":
		return PlatformEnterprise
	case "butian", "bt":
		return PlatformButian
	case "cnvd", "generic", "component":
		return PlatformCNVD
	default:
		return PlatformAuto
	}
}

// DetectReportPlatform infers the matching SRC reporting template from target
// domains, task description, or report text when platform is "auto".
func DetectReportPlatform(hints ...string) ReportPlatform {
	joined := strings.ToLower(strings.Join(hints, " "))
	if strings.Contains(joined, "cnvd") ||
		strings.Contains(joined, "通用型") ||
		strings.Contains(joined, "源码审计") {
		return PlatformCNVD
	}
	if strings.Contains(joined, "edusrc") ||
		strings.Contains(joined, ".edu.cn") ||
		strings.Contains(joined, ".edu") ||
		strings.Contains(joined, "大学") ||
		strings.Contains(joined, "学院") ||
		strings.Contains(joined, "高校") {
		return PlatformEDUSRC
	}
	if strings.Contains(joined, "补天") || strings.Contains(joined, "butian") {
		return PlatformButian
	}
	return PlatformEnterprise
}

// ResolveReportPlatform returns explicit platform if chosen, else auto-detects.
func ResolveReportPlatform(requested ReportPlatform, hints ...string) ReportPlatform {
	if requested != "" && requested != PlatformAuto {
		return requested
	}
	return DetectReportPlatform(hints...)
}

// PlatformLabelZH returns the human-readable Chinese name of a report platform.
func (p ReportPlatform) LabelZH() string {
	switch p {
	case PlatformEDUSRC:
		return "EDUSRC（教育漏洞报告平台标准）"
	case PlatformButian:
		return "补天（漏洞响应平台标准）"
	case PlatformCNVD:
		return "CNVD（通用型 / 事件型组件标准）"
	default:
		return "企业 SRC / 商业众测标准"
	}
}

// FindingsMarkdownForPlatform renders a batch of findings formatted for the
// chosen (or auto-detected) Chinese SRC platform with mandatory PII masking and
// SRC value-gate checks.
func FindingsMarkdownForPlatform(fs []*db.DBFinding, generatedAt time.Time, platform ReportPlatform) string {
	hints := make([]string, 0, len(fs)*2)
	for _, f := range fs {
		hints = append(hints, f.TaskDescription, f.Name, f.Summary)
	}
	resolved := ResolveReportPlatform(platform, hints...)
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	fmt.Fprintf(&b, "# 漏洞汇总报告 — %s\n\n", resolved.LabelZH())
	fmt.Fprintf(&b, "- **报告模板**：%s\n", resolved.LabelZH())
	fmt.Fprintf(&b, "- **生成时间**：%s\n", reportTime(generatedAt))
	fmt.Fprintf(&b, "- **漏洞总数**：%d\n\n", len(items))

	var counts findingCounts
	for _, f := range items {
		counts.add(f.Severity, qualityFromDBFinding(f))
	}
	counts.writeSummaryZH(&b)

	if len(items) == 0 {
		b.WriteString("_暂无符合条件的有效漏洞。_\n")
		return MaskSensitivePII(b.String())
	}

	for i, f := range items {
		if i > 0 {
			b.WriteString("\n---\n\n")
		}
		fmt.Fprintf(&b, "## %d. ", i+1)
		writePlatformFindingBody(&b, f, resolved, generatedAt, false)
	}
	return MaskSensitivePII(b.String())
}

// SingleFindingMarkdownForPlatform renders one standalone finding report in the
// chosen (or auto-detected) platform template with automatic PII redaction.
func SingleFindingMarkdownForPlatform(f *db.DBFinding, generatedAt time.Time, platform ReportPlatform) string {
	resolved := ResolveReportPlatform(platform, f.TaskDescription, f.Name, f.Summary, f.Evidence, f.Report)
	var b strings.Builder
	b.WriteString("# ")
	writePlatformFindingBody(&b, f, resolved, generatedAt, true)
	return MaskSensitivePII(b.String())
}

func severityZH(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	default:
		return nz(s, "待定")
	}
}

func writePlatformFindingBody(b *strings.Builder, f *db.DBFinding, p ReportPlatform, generatedAt time.Time, standalone bool) {
	title := findingTitle(f)
	sev := severityZH(f.Severity)
	sampleText := f.Summary + "\n" + f.Evidence + "\n" + f.Report
	hasEv := len(f.TrafficBindings) > 0 || strings.TrimSpace(f.Evidence) != ""
	gateWarn := valueGateWarning(f.VulnClass, title, sampleText, hasEv)
	sevWarn := severityCalibrationWarning(f.VulnClass, title, f.Summary+"\n"+f.Report, f.Severity)
	allWarns := gateWarn + sevWarn

	switch p {
	case PlatformEDUSRC:
		edu := BuildEDUSRCFormFields(f)
		fmt.Fprintf(b, "【%s】%s（EDUSRC 报告）\n\n", edu.Severity, title)
		b.WriteString("| EDUSRC 表单项 | 建议填写值 |\n| --- | --- |\n")
		fmt.Fprintf(b, "| 分类 | %s |\n", edu.Category)
		fmt.Fprintf(b, "| 等级 | %s |\n", edu.Severity)
		fmt.Fprintf(b, "| 漏洞单位 | %s |\n", nz(edu.UnitName, "请在 EDUSRC 表单搜索选择所属高校"))
		fmt.Fprintf(b, "| 开发方（选填项） | %s |\n", nz(edu.Vendor, "选填（无则留空）"))
		fmt.Fprintf(b, "| 资产所在网段 | %s |\n", edu.NetworkSegment)
		fmt.Fprintf(b, "| 是否需要账号认证 | %s |\n\n", edu.RequiresAuth)
		if allWarns != "" {
			b.WriteString(allWarns)
		}
		if len(edu.VulnURLs) > 0 {
			b.WriteString("#### 漏洞URL（RFC 1738，一行一个，无空行）\n\n```text\n")
			b.WriteString(strings.Join(edu.VulnURLs, "\n") + "\n```\n\n")
		}
		b.WriteString(edu.ContentMarkdown + "\n")

	case PlatformButian:
		bt := BuildButianFormFields(f)
		fmt.Fprintf(b, "【%s】%s（补天标准报告）\n\n", bt.Severity, bt.Title)
		b.WriteString("| 补天表单项 | 建议填写值 |\n| --- | --- |\n")
		fmt.Fprintf(b, "| 厂商名称 | %s |\n", nz(bt.VendorName, "请填写准确企业/单位全称"))
		fmt.Fprintf(b, "| 域名或ip | %s |\n", nz(bt.RootDomainOrIP, "请填写标准主域名或 IP"))
		fmt.Fprintf(b, "| 漏洞类别 | %s |\n", bt.VulnCategory)
		fmt.Fprintf(b, "| 漏洞标题 | %s |\n", bt.Title)
		fmt.Fprintf(b, "| 漏洞类型 | %s / %s |\n", bt.EventType, bt.VulnSubType)
		fmt.Fprintf(b, "| 漏洞权重 | %s |\n", bt.WeightHint)
		fmt.Fprintf(b, "| 漏洞等级 | %s |\n", bt.Severity)
		fmt.Fprintf(b, "| 所属行业建议 | %s |\n\n", bt.IndustryHint)
		if allWarns != "" {
			b.WriteString(allWarns)
		}
		if len(bt.VulnURLs) > 0 {
			b.WriteString("### 漏洞URL\n\n```text\n" + strings.Join(bt.VulnURLs, "\n") + "\n```\n\n")
		}
		b.WriteString("### 简要描述（不含漏洞URL）\n\n" + bt.BriefSummary + "\n\n")
		b.WriteString("### 详细细节\n\n" + bt.DetailBody + "\n\n")
		b.WriteString("### 修复方案\n\n" + bt.Remediation + "\n")

	case PlatformCNVD:
		fmt.Fprintf(b, "【%s】%s（CNVD 通用型/组件标准报告）\n\n", sev, title)
		b.WriteString("- **报告标准**：CNVD 国家信息安全漏洞共享平台（通用型 / 事件型）\n")
		fmt.Fprintf(b, "- **漏洞类型**：%s · **建议危害等级**：%s\n", nz(f.VulnClass, "组件 / 通用型安全漏洞"), sev)
		fmt.Fprintf(b, "- **受影响产品 / 所属任务**：%s（请核对精确产品名称、版本号、受影响版本区间与开源仓库/厂商信息）\n", nz(f.TaskDescription, "请填写受影响软件产品及版本号"))
		b.WriteString("- **漏洞属性**：通用型软件/组件漏洞（请在正文补充源码根因位置或组件指纹特征；若仅限单部署配置缺陷，请改标事件型）\n")
		fmt.Fprintf(b, "- **发现时间**：%s · **绑定抓包数**：%d\n\n", reportTime(f.CreatedAt), len(f.TrafficBindings))
		if allWarns != "" {
			b.WriteString(allWarns)
		}
		b.WriteString("### 一、漏洞原理与组件根因\n\n")
		fmt.Fprintf(b, "%s\n\n", nz(CleanTextForHumanReport(f.Summary), "_待补充漏洞成因、受影响接口及触发前提_"))
		b.WriteString("### 二、最小无害复现步骤与验证证据（已自动脱敏）\n\n")
		if proof := SelectChineseProof(f.Report, f.Evidence); proof != "" {
			b.WriteString(proof + "\n\n")
		}
		b.WriteString(findingTrafficMarkdownZH(f, standalone))
		b.WriteString("### 三、修复建议与合规声明\n\n")
		b.WriteString("- **修复建议**：在受影响接口/组件入口补齐鉴权拦截、参数白名单校验、规范化路径检查或升级高危组件版本。\n")
		b.WriteString("- **测试声明**：本报告仅基于授权环境最小无害验证，不包含批量导出或破坏性操作。\n")

	default: // PlatformEnterprise
		fmt.Fprintf(b, "【%s】%s（企业 SRC 报告）\n\n", sev, title)
		b.WriteString("- **报告标准**：企业 SRC / 商业众测标准\n")
		fmt.Fprintf(b, "- **漏洞类型**：%s · **建议定级**：%s\n", MapEDUSRCCategory(f.VulnClass, title, f.Summary), sev)
		fmt.Fprintf(b, "- **业务线 / 授权资产**：%s\n", nz(f.TaskDescription, "未填写"))
		fmt.Fprintf(b, "- **发现时间**：%s · **导出时间**：%s · **绑定抓包数**：%d\n\n", reportTime(f.CreatedAt), reportTime(generatedAt), len(f.TrafficBindings))
		if allWarns != "" {
			b.WriteString(allWarns)
		}
		b.WriteString("### 一、漏洞简述与业务影响\n\n")
		fmt.Fprintf(b, "%s\n\n", nz(CleanTextForHumanReport(f.Summary), "_待补充业务场景与实际安全影响_"))
		b.WriteString("### 二、复现步骤与脱敏证据\n\n")
		if proof := SelectChineseProof(f.Report, f.Evidence); proof != "" {
			b.WriteString(proof + "\n\n")
		}
		b.WriteString(findingTrafficMarkdownZH(f, standalone))
		b.WriteString("### 三、修复建议与测试合规声明\n\n")
		b.WriteString("- 请在服务端强制实施权限与归属校验，对外输出敏感数据时执行脱敏处理；测试严格限定在授权资产范围内。\n")
	}
}
