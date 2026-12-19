package report

import (
	"regexp"
	"strconv"
	"strings"
)

// FindingValueVerdict classifies whether a candidate finding meets real SRC
// harm/impact value standards instead of wasting reviewer time on low-value noise.
type FindingValueVerdict struct {
	Decision string `json:"decision"` // "submit" | "downgrade_to_lead" | "reject_noise"
	Reason   string `json:"reason"`
}

// FindingValueInput carries the minimal metadata needed by the SRC value gate.
type FindingValueInput struct {
	VulnClass              string
	Title                  string
	HasConcreteEvidence    bool // bound traffic / reproducible baseline+abnormal proof
	IsIdentityLeakOnly     bool
	SampleText             string
	HasSecondaryImpactPath bool // e.g. Swagger led to real unauth sensitive data read
}

var lowValueNoiseMarkers = []string{
	"cors_only",
	"missing_security_headers",
	"missing_header",
	"csp_missing",
	"hsts_missing",
	"x_frame_options",
	"server_banner",
	"version_disclosure",
	"banner_disclosure",
	"phpinfo_only",
	"swagger_ui_only",
	"self_xss",
	"empty_unauth_list",
	"csrf_no_sensitive_action",
	"unverified_secret",
	"theoretical_only",
	"pure_401_shell",
	"pure_403_shell",
}

// EvaluateFindingValueGate filters out zero/negligible-impact noise, requires
// concrete evidence, and enforces the EDUSRC >3 distinct valid CN ID card gate
// for personal identity-info leaks.
func EvaluateFindingValueGate(in FindingValueInput) FindingValueVerdict {
	cls := strings.ToLower(strings.TrimSpace(in.VulnClass))
	title := strings.ToLower(strings.TrimSpace(in.Title))

	if !in.HasSecondaryImpactPath {
		for _, mk := range lowValueNoiseMarkers {
			if cls == mk || strings.Contains(cls, mk) {
				return FindingValueVerdict{
					Decision: "reject_noise",
					Reason:   "命中无/极低危害噪声类型（" + mk + "），未证明实质业务影响，不予作为正式漏洞提交。",
				}
			}
		}
		if strings.Contains(title, "self-xss") || strings.Contains(title, "缺失响应头") || strings.Contains(title, "纯版本号") {
			return FindingValueVerdict{
				Decision: "reject_noise",
				Reason:   "标题特征属于无/极低危害项，未证明实质业务影响，不予作为正式漏洞提交。",
			}
		}
	}

	if !in.HasConcreteEvidence {
		return FindingValueVerdict{
			Decision: "downgrade_to_lead",
			Reason:   "缺乏可复现的双对照证据或已绑定抓包，降级为线索，禁止 report_finding。",
		}
	}

	if in.IsIdentityLeakOnly || strings.Contains(cls, "identity_leak") || strings.Contains(cls, "pii_leak") || strings.Contains(title, "身份信息泄露") {
		g := EvaluateIDCardLeakGate(in.SampleText)
		if !g.Passed {
			return FindingValueVerdict{
				Decision: "downgrade_to_lead",
				Reason:   g.Reason,
			}
		}
		return FindingValueVerdict{
			Decision: "submit",
			Reason:   g.Reason,
		}
	}

	return FindingValueVerdict{
		Decision: "submit",
		Reason:   "具备实质影响与可复现证据，通过 SRC 价值门禁。",
	}
}

// valueGateWarning emits a visible review warning in exported reports whenever
// a finding is flagged as low-value noise or fails the evidence / >3 ID-card gate.
// Findings that pass return "" so clean deliverables remain unchanged.
func valueGateWarning(vulnClass, title, sampleText string, hasEvidence bool) string {
	v := EvaluateFindingValueGate(FindingValueInput{
		VulnClass:           vulnClass,
		Title:               title,
		HasConcreteEvidence: hasEvidence,
		SampleText:          sampleText,
	})
	if v.Decision == "submit" {
		return ""
	}
	return "> **⚠️ EDUSRC 价值门禁提示（" + v.Decision + "）**：" + v.Reason + "\n\n"
}

var (
	reChineseCount = regexp.MustCompile(`(\d{1,6})\s*(?:条|个|位|份|名)`)
)

// CalibrateDomesticSRCSeverity evaluates a finding's reported severity against
// realistic Chinese EDUSRC / Butian / Enterprise SRC triage standards so
// inflated CVSS ratings (e.g. medium reflected XSS, high 100-row static PII,
// standalone open redirect) are flagged clearly before submission.
func CalibrateDomesticSRCSeverity(vulnClass, title, summary, rawSeverity string) (recommended string, warning string) {
	cls := strings.ToLower(strings.TrimSpace(vulnClass))
	sev := strings.ToLower(strings.TrimSpace(rawSeverity))
	hay := strings.ToLower(title + " " + summary)

	// 1. Standalone Open Redirect without OAuth/SSO token theft chain
	if strings.Contains(cls, "open_redirect") || strings.Contains(hay, "开放重定向") || strings.Contains(hay, "任意url跳转") || strings.Contains(hay, "open redirect") {
		if !containsAny(hay, "oauth", "sso", "ticket", "token", "cas", "会话", "接管") {
			return "info", "单独的开放重定向（未串联 SSO/OAuth 窃取票据）在国内 EDUSRC / 企业 SRC 通常仅作线索或直接忽略，不建议单独提交。"
		}
	}

	// 2. Standalone Reflected XSS without verified high-privilege session takeover
	if strings.Contains(cls, "reflected_xss") || (strings.Contains(hay, "反射型 xss") || strings.Contains(hay, "反射型xss") || strings.Contains(hay, "reflected xss")) {
		if !containsAny(hay, "管理员接管", "后台接管", "窃取管理员", "session hijack", "account takeover") {
			if sev == "medium" || sev == "high" || sev == "critical" {
				return "low", "未实证窃取核心管理员会话/登录态的普通反射型 XSS，在国内 EDUSRC / 补天 / 企业 SRC 审核口径下通常定级为【低危（Low）】，建议下调定级。"
			}
		}
	}

	// 3. Static/unauth PII or file-listing exposure rated High/Critical with <1000 records and no deeper impact chain
	isPIIOrExposure := containsAny(cls, "sensitive_data", "pii", "identity_leak", "info_disclosure", "data_exposure") ||
		containsAny(hay, "身份证", "资助名单", "listfile", "xls", "excel", "未公开文件", "敏感信息泄露")
	hasHighImpactRoot := containsAny(cls, "rce", "command_injection", "sql_injection", "sqli", "deserial", "auth_bypass", "account_takeover") ||
		containsAny(hay, "命令执行", "代码执行", "sql注入", "sql 注入", "后台接管", "管理员接管", "任意用户接管", "全库", "拖库", "数千", "上万", "rce", "getshell")
	if isPIIOrExposure && !hasHighImpactRoot && (sev == "high" || sev == "critical") {
		maxCount := 0
		for _, m := range reChineseCount.FindAllStringSubmatch(title+" "+summary, 10) {
			if n, err := strconv.Atoi(m[1]); err == nil && n > maxCount {
				maxCount = n
			}
		}
		if maxCount == 0 || maxCount < 1000 {
			return "medium", "国内 EDUSRC / SRC 口径下，百条级未公开文件或学生/员工身份证泄露通常定级为【中危（Medium）】（高危一般需数千～全库级核心业务数据、SQL 注入、RCE 或管理员接管），建议将提交等级校准为中危。"
		}
	}

	return sev, ""
}

func containsAny(hay string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}

func severityCalibrationWarning(vulnClass, title, summary, rawSeverity string) string {
	_, warn := CalibrateDomesticSRCSeverity(vulnClass, title, summary, rawSeverity)
	if warn == "" {
		return ""
	}
	return "> **📊 国内 SRC 定级校准提示**：" + warn + "\n\n"
}
