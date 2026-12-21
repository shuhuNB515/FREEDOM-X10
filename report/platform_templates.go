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
	counts.writeSummary(&b)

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
		fmt.Fprintf(b, "【%s】%s（EDUSRC 报告）\n\n", sev, title)
		b.WriteString("- **报告标准**：EDUSRC 单校锁面标准（含危害性四问 + 身份证 > 3 门槛）\n")
		fmt.Fprintf(b, "- **漏洞类型**：%s\n", nz(f.VulnClass, "待归类"))
		fmt.Fprintf(b, "- **所属任务 / 归属资产**：%s（请核对域名/ICP/统一认证归属证明）\n", nz(f.TaskDescription, "未填写"))
		fmt.Fprintf(b, "- **A/B 分类**：B类业务单点 / A类疑似组件通杀（单校任务不出圈，默认标注待跨校核验）\n")
		fmt.Fprintf(b, "- **发现时间**：%s · **绑定抓包数**：%d\n\n", reportTime(f.CreatedAt), len(f.TrafficBindings))
		if allWarns != "" {
			b.WriteString(allWarns)
		}
		b.WriteString("### 一、漏洞概述与实质危害（危害性四问）\n\n")
		fmt.Fprintf(b, "%s\n\n", nz(f.Summary, "_待补充业务背景与实质影响_"))
		b.WriteString("### 二、复现证据与双对照报文（已自动脱敏）\n\n")
		if strings.TrimSpace(f.Evidence) != "" {
			b.WriteString(fencedBlock(f.Evidence) + "\n")
		}
		b.WriteString(findingTrafficMarkdown(f, standalone))
		if body := strings.TrimSpace(f.Report); body != "" {
			b.WriteString("### 三、详细分析与修复建议\n\n" + body + "\n\n")
		}
		b.WriteString("### 四、未主张的影响与测试清理确认\n\n")
		b.WriteString("- **未主张的影响**：仅主张以上已绑定证据证实的范围；未验证写删/持久化/跨系统影响。\n")
		b.WriteString("- **测试清理**：只读最小样本验证（若含测试写入，请补充清理时间与对象）。\n")

	case PlatformButian:
		fmt.Fprintf(b, "【%s】%s（补天标准报告）\n\n", sev, title)
		b.WriteString("- **报告标准**：补天漏洞响应平台（事件型 / 通用型）\n")
		fmt.Fprintf(b, "- **漏洞类别**：%s · **危害等级**：%s\n", nz(f.VulnClass, "Web 安全漏洞"), sev)
		fmt.Fprintf(b, "- **厂商 / 单位及系统**：%s\n", nz(f.TaskDescription, "请填写准确厂商/单位全称"))
		b.WriteString("- **漏洞属性**：事件型（若为通用产品缺陷，请补全产品名、版本号与受影响案例特征）\n")
		fmt.Fprintf(b, "- **发现时间**：%s · **绑定抓包数**：%d\n\n", reportTime(f.CreatedAt), len(f.TrafficBindings))
		if allWarns != "" {
			b.WriteString(allWarns)
		}
		b.WriteString("### 1. 漏洞简要描述与危害说明\n\n")
		fmt.Fprintf(b, "%s\n\n", nz(f.Summary, "_待补充漏洞成因与实际危害_"))
		b.WriteString("### 2. 复现过程与最小脱敏证明\n\n")
		if strings.TrimSpace(f.Evidence) != "" {
			b.WriteString(fencedBlock(f.Evidence) + "\n")
		}
		b.WriteString(findingTrafficMarkdown(f, standalone))
		if body := strings.TrimSpace(f.Report); body != "" {
			b.WriteString("### 3. 详细报告\n\n" + body + "\n\n")
		}
		b.WriteString("### 4. 修复方案\n\n")
		b.WriteString("- 请在服务端补齐严格鉴权、对象归属校验、参数白名单或升级受影响组件版本。\n")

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
		b.WriteString("### 一、漏洞原理与源码/组件根因\n\n")
		fmt.Fprintf(b, "%s\n\n", nz(f.Summary, "_待补充漏洞成因、受影响函数/路由及触发前提_"))
		b.WriteString("### 二、最小无害复现步骤与验证证据（已自动脱敏）\n\n")
		if strings.TrimSpace(f.Evidence) != "" {
			b.WriteString(fencedBlock(f.Evidence) + "\n")
		}
		b.WriteString(findingTrafficMarkdown(f, standalone))
		if body := strings.TrimSpace(f.Report); body != "" {
			b.WriteString("### 三、深度技术分析与代码级修复建议\n\n" + body + "\n\n")
		}
		b.WriteString("### 四、修复建议与合规边界声明\n\n")
		b.WriteString("- **代码/补丁建议**：在受影响组件入口补齐鉴权拦截、参数化查询、规范化路径白名单或升级高危第三方依赖，并同步发布安全公告。\n")
		b.WriteString("- **未主张范围**：本报告仅基于授权环境或本地开源源码复现验证，不包含未授权在线扫描或破坏性利用证据。\n")

	default: // PlatformEnterprise
		fmt.Fprintf(b, "【%s】%s（企业 SRC 报告）\n\n", sev, title)
		b.WriteString("- **报告标准**：企业 SRC / 商业众测标准\n")
		fmt.Fprintf(b, "- **漏洞类型**：%s · **建议定级**：%s\n", nz(f.VulnClass, "待归类"), sev)
		fmt.Fprintf(b, "- **业务线 / 授权资产**：%s\n", nz(f.TaskDescription, "未填写"))
		fmt.Fprintf(b, "- **发现时间**：%s · **导出时间**：%s · **绑定抓包数**：%d\n\n", reportTime(f.CreatedAt), reportTime(generatedAt), len(f.TrafficBindings))
		if allWarns != "" {
			b.WriteString(allWarns)
		}
		b.WriteString("### 1. 业务影响与 CIA 评估\n\n")
		fmt.Fprintf(b, "%s\n\n", nz(f.Summary, "_待补充业务场景与机密性/完整性影响_"))
		b.WriteString("### 2. 复现步骤与抓包证据（已自动脱敏）\n\n")
		if strings.TrimSpace(f.Evidence) != "" {
			b.WriteString(fencedBlock(f.Evidence) + "\n")
		}
		b.WriteString(findingTrafficMarkdown(f, standalone))
		if body := strings.TrimSpace(f.Report); body != "" {
			b.WriteString("### 3. 深度技术分析与修复建议\n\n" + body + "\n\n")
		}
		b.WriteString("### 4. 未主张边界与测试合规声明\n\n")
		b.WriteString("- 测试严格限定在授权资产清单内，未进行批量数据导出或破坏性操作；未验证影响不予主张。\n")
	}
}
