package report

import (
	"fmt"
	"strings"
	"testing"
)

// makeTestCNID generates a syntactically valid 18-digit GB 11643-1999 ID for
// unit testing without embedding real personal data.
func makeTestCNID(prefix17 string) string {
	sum := 0
	for i := range 17 {
		sum += int(prefix17[i]-'0') * idWeights[i]
	}
	return prefix17 + string(idChecks[sum%11])
}

func TestMaskSensitivePII(t *testing.T) {
	id := makeTestCNID("11010119990101123")
	in := fmt.Sprintf(`{"idCard":"%s","phone":"13800138000","mail":"alice@example.edu.cn"}`, id)
	out := MaskSensitivePII(in)
	if strings.Contains(out, id) {
		t.Fatalf("expected ID card masked, got %s", out)
	}
	if !strings.Contains(out, id[:6]+"********"+id[14:]) {
		t.Fatalf("unexpected ID mask format: %s", out)
	}
	if strings.Contains(out, "13800138000") || !strings.Contains(out, "138****8000") {
		t.Fatalf("expected mobile masked, got %s", out)
	}
	if strings.Contains(out, "alice@example.edu.cn") || !strings.Contains(out, "a***@example.edu.cn") {
		t.Fatalf("expected email masked, got %s", out)
	}
}

func TestEvaluateIDCardLeakGate(t *testing.T) {
	id1 := makeTestCNID("11010119990101001")
	id2 := makeTestCNID("11010119990101002")
	id3 := makeTestCNID("11010119990101003")
	id4 := makeTestCNID("11010119990101004")
	id5 := makeTestCNID("11010119990101005")

	// No ID cards (names/phones only) -> must fail.
	r0 := EvaluateIDCardLeakGate("张三 13800138000 alice@example.edu.cn")
	if r0.Passed || r0.UniqueCount != 0 {
		t.Fatalf("expected fail with 0 IDs, got %+v", r0)
	}

	// Duplicate IDs counting to only 3 unique -> must fail.
	r3 := EvaluateIDCardLeakGate(strings.Join([]string{id1, id1, id2, id3}, " "))
	if r3.Passed || r3.UniqueCount != 3 {
		t.Fatalf("expected fail with 3 unique IDs, got %+v", r3)
	}

	// Invalid check digit must be ignored.
	bad := id4[:17] + "0"
	if bad == id4 {
		bad = id4[:17] + "1"
	}
	rBad := EvaluateIDCardLeakGate(strings.Join([]string{id1, id2, id3, bad}, " "))
	if rBad.Passed || rBad.UniqueCount != 3 {
		t.Fatalf("expected invalid check digit ignored, got %+v", rBad)
	}

	// 5 valid IDs -> passes and caps masked samples at 4.
	r5 := EvaluateIDCardLeakGate(strings.Join([]string{id1, id2, id3, id4, id5}, ","))
	if !r5.Passed || r5.UniqueCount != 5 || len(r5.MaskedSamples) != 4 {
		t.Fatalf("expected pass with 5 unique and 4 masked samples, got %+v", r5)
	}
	for _, s := range r5.MaskedSamples {
		if !strings.Contains(s, "********") {
			t.Fatalf("expected masked sample, got %q", s)
		}
	}
}

func TestFormatEDUSRCFindingMarkdownMasksData(t *testing.T) {
	id := makeTestCNID("11010120000101009")
	md := FormatEDUSRCFindingMarkdown(EDUSRCFindingInput{
		Severity:         "高危",
		SchoolName:       "测试大学",
		SystemName:       "教务系统",
		VulnType:         "未授权访问",
		ImpactOneLiner:   "可读取学生档案",
		AbnormalExchange: "id=" + id,
		UnclaimedImpact:  "未验证写删操作",
	})
	if strings.Contains(md, id) {
		t.Fatalf("report leaked unmasked ID card: %s", md)
	}
	for _, sec := range []string{"危害性四问自检", "未主张的影响", "测试清理确认", "零写入"} {
		if !strings.Contains(md, sec) {
			t.Fatalf("missing section %q in report", sec)
		}
	}
}
