package report

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MinIDCardLeakCount enforces the EDUSRC validity gate: personal identity-info
// leakage requires strictly MORE THAN 3 (>3, i.e., >= 4) distinct valid Chinese
// resident ID card numbers.
const MinIDCardLeakCount = 4

var (
	reCNIDCard = regexp.MustCompile(`[1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx]`)
	reCNMobile = regexp.MustCompile(`1[3-9]\d{9}`)
	reEmail    = regexp.MustCompile(`([A-Za-z0-9._%+\-]+)@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})`)

	idWeights = [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	idChecks  = [11]byte{'1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'}
)

func isASCIIAlnum(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func hasBoundedMatch(src string, start, end int, pred func(byte) bool) bool {
	if start > 0 && pred(src[start-1]) {
		return false
	}
	if end < len(src) && pred(src[end]) {
		return false
	}
	return true
}

func replaceBoundedMatches(re *regexp.Regexp, src string, pred func(byte) bool, fn func(string) string) string {
	idxs := re.FindAllStringIndex(src, -1)
	if len(idxs) == 0 {
		return src
	}
	var b strings.Builder
	b.Grow(len(src))
	last := 0
	for _, idx := range idxs {
		s, e := idx[0], idx[1]
		if !hasBoundedMatch(src, s, e, pred) {
			continue
		}
		b.WriteString(src[last:s])
		b.WriteString(fn(src[s:e]))
		last = e
	}
	b.WriteString(src[last:])
	return b.String()
}

// ValidCNIDCard verifies an 18-digit mainland China ID card number using date
// sanity and the GB 11643-1999 check digit.
func ValidCNIDCard(id string) bool {
	if len(id) != 18 {
		return false
	}
	id = strings.ToUpper(id)
	sum := 0
	for i := range 17 {
		c := id[i]
		if c < '0' || c > '9' {
			return false
		}
		sum += int(c-'0') * idWeights[i]
	}
	y, err1 := strconv.Atoi(id[6:10])
	m, err2 := strconv.Atoi(id[10:12])
	d, err3 := strconv.Atoi(id[12:14])
	if err1 != nil || err2 != nil || err3 != nil {
		return false
	}
	tm := time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
	if tm.Year() != y || int(tm.Month()) != m || tm.Day() != d {
		return false
	}
	if y < 1900 || y > time.Now().Year()+1 {
		return false
	}
	return id[17] == idChecks[sum%11]
}

// MaskIDCard masks the middle 8 digits of a valid 18-digit ID card number.
func MaskIDCard(id string) string {
	if len(id) != 18 {
		return id
	}
	return id[:6] + "********" + strings.ToUpper(id[14:])
}

// MaskMobile masks the middle 4 digits of an 11-digit Chinese mobile number.
func MaskMobile(phone string) string {
	if len(phone) != 11 {
		return phone
	}
	return phone[:3] + "****" + phone[7:]
}

// MaskEmail masks the local part of an email address while preserving domain.
func MaskEmail(addr string) string {
	at := strings.IndexByte(addr, '@')
	if at <= 0 {
		return addr
	}
	local, domain := addr[:at], addr[at:]
	if len(local) <= 1 {
		return "*" + domain
	}
	return local[:1] + "***" + domain
}

// MaskSensitivePII masks valid 18-digit CN ID cards, CN mobile numbers, and
// email addresses inside text before placing samples in deliverable reports.
func MaskSensitivePII(text string) string {
	out := replaceBoundedMatches(reCNIDCard, text, isASCIIAlnum, func(s string) string {
		if ValidCNIDCard(s) {
			return MaskIDCard(s)
		}
		return s
	})
	out = replaceBoundedMatches(reCNMobile, out, isASCIIDigit, MaskMobile)
	out = reEmail.ReplaceAllStringFunc(out, MaskEmail)
	return out
}

// IDCardGateResult reports whether a suspected identity-info leak meets the
// EDUSRC minimum threshold (> 3 distinct valid resident ID card numbers).
type IDCardGateResult struct {
	UniqueCount   int      `json:"unique_count"`
	MinRequired   int      `json:"min_required"`
	Passed        bool     `json:"passed"`
	MaskedSamples []string `json:"masked_samples"`
	Reason        string   `json:"reason"`
}

// EvaluateIDCardLeakGate extracts distinct valid CN ID card numbers from text,
// checks whether count >= MinIDCardLeakCount (> 3), and keeps at most 4 masked
// samples to honor data minimization.
func EvaluateIDCardLeakGate(text string) IDCardGateResult {
	seen := make(map[string]struct{})
	samples := make([]string, 0, MinIDCardLeakCount)
	for _, idx := range reCNIDCard.FindAllStringIndex(text, -1) {
		if !hasBoundedMatch(text, idx[0], idx[1], isASCIIAlnum) {
			continue
		}
		cand := strings.ToUpper(text[idx[0]:idx[1]])
		if !ValidCNIDCard(cand) {
			continue
		}
		if _, dup := seen[cand]; dup {
			continue
		}
		seen[cand] = struct{}{}
		if len(samples) < MinIDCardLeakCount {
			samples = append(samples, MaskIDCard(cand))
		}
	}
	n := len(seen)
	res := IDCardGateResult{
		UniqueCount:   n,
		MinRequired:   MinIDCardLeakCount,
		Passed:        n >= MinIDCardLeakCount,
		MaskedSamples: samples,
	}
	switch {
	case n == 0:
		res.Reason = "未检测到有效 18 位身份证号；仅姓名/学号/手机号/邮箱等不满足身份信息泄露门槛，仅记线索。"
	case n < MinIDCardLeakCount:
		res.Reason = fmt.Sprintf("仅检测到 %d 个不同有效身份证号（未超过 3 个，需 ≥ %d 个），不单独作为身份信息泄露报洞，仅记线索。", n, MinIDCardLeakCount)
	default:
		res.Reason = fmt.Sprintf("检测到 %d 个不同有效身份证号（满足 > 3 个门槛）；仅展示前 %d 条脱敏样本，严禁继续批量导出。", n, len(samples))
	}
	return res
}

// EDUSRCFindingInput captures the fields required by the V2 EDUSRC single-finding
// report template.
type EDUSRCFindingInput struct {
	Severity         string
	SchoolName       string
	SystemName       string
	VulnType         string
	ImpactOneLiner   string
	Category         string // "A类疑似通杀（待跨校核验）" | "B类业务单点"
	RootCauseGroup   string
	TargetAsset      string
	OwnershipProof   string
	Precondition     string
	Overview         string
	Steps            []string
	BaselineExchange string
	AbnormalExchange string
	SampleText       string
	WhoCanExploit    string
	ConcreteImpact   string
	ScopeEstimate    string
	UnclaimedImpact  string
	ImmediateFix     string
	RootFix          string
	CleanupStatus    string
}

// FormatEDUSRCFindingMarkdown renders a masked, review-ready EDUSRC V2 Markdown
// report enforcing the four-question Impact Gate and unclaimed-impact section.
func FormatEDUSRCFindingMarkdown(in EDUSRCFindingInput) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 【%s】%s - %s 存在 %s（%s）\n\n",
		nonEmpty(in.Severity, "待定"),
		nonEmpty(in.SchoolName, "{校名}"),
		nonEmpty(in.SystemName, "{业务系统}"),
		nonEmpty(in.VulnType, "{漏洞类型}"),
		nonEmpty(in.ImpactOneLiner, "{核心影响一句话}"),
	)
	fmt.Fprintf(&b, "- **分类**：%s\n", nonEmpty(in.Category, "B类业务单点"))
	fmt.Fprintf(&b, "- **归因合并**：%s\n", nonEmpty(in.RootCauseGroup, "独立根因"))
	fmt.Fprintf(&b, "- **目标资产与归属证明**：%s；归属依据：%s\n", nonEmpty(in.TargetAsset, "{URL}"), nonEmpty(in.OwnershipProof, "{待补}"))
	fmt.Fprintf(&b, "- **前置条件与测试账号**：%s\n\n", nonEmpty(in.Precondition, "匿名"))

	b.WriteString("## 一、漏洞概述与业务背景\n\n")
	b.WriteString(MaskSensitivePII(nonEmpty(in.Overview, "{待补}")) + "\n\n")

	b.WriteString("## 二、复现步骤\n\n")
	if len(in.Steps) == 0 {
		b.WriteString("1. {待补}\n\n")
	} else {
		for i, s := range in.Steps {
			fmt.Fprintf(&b, "%d. %s\n", i+1, MaskSensitivePII(s))
		}
		b.WriteString("\n")
	}

	b.WriteString("## 三、原始请求与响应对照（已脱敏）\n\n")
	b.WriteString("### 3.1 正常基线 / 预期行为\n\n")
	b.WriteString(fencedBlock(MaskSensitivePII(nonEmpty(in.BaselineExchange, "{待补}"))) + "\n")
	b.WriteString("### 3.2 异常复现请求与响应\n\n")
	b.WriteString(fencedBlock(MaskSensitivePII(nonEmpty(in.AbnormalExchange, "{待补}"))) + "\n")

	b.WriteString("## 四、危害性四问自检与最小脱敏样本\n\n")
	fmt.Fprintf(&b, "- **谁能打**：%s\n", nonEmpty(in.WhoCanExploit, "{待补}"))
	fmt.Fprintf(&b, "- **实质拿到了什么**：%s\n", MaskSensitivePII(nonEmpty(in.ConcreteImpact, "{待补}")))
	fmt.Fprintf(&b, "- **影响范围估算与依据**：%s\n", nonEmpty(in.ScopeEstimate, "{待补}"))
	if strings.TrimSpace(in.SampleText) != "" {
		b.WriteString("\n" + fencedBlock(MaskSensitivePII(in.SampleText)) + "\n")
	} else {
		b.WriteString("\n")
	}

	b.WriteString("## 五、未主张的影响（必填）\n\n")
	fmt.Fprintf(&b, "- 未验证 / 未主张：%s\n\n", nonEmpty(in.UnclaimedImpact, "{请显式列出未验证影响}"))

	b.WriteString("## 六、修复建议\n\n")
	fmt.Fprintf(&b, "- **即时止血**：%s\n", nonEmpty(in.ImmediateFix, "{待补}"))
	fmt.Fprintf(&b, "- **根本修复**：%s\n\n", nonEmpty(in.RootFix, "{待补}"))

	b.WriteString("## 七、测试清理确认\n\n")
	fmt.Fprintf(&b, "- 是否产生写入/脏数据/外发：%s\n", nonEmpty(in.CleanupStatus, "否（零写入）"))
	return b.String()
}

func nonEmpty(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}
