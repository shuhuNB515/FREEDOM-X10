package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestBuildButianFormFieldsMatchesOfficialRules(t *testing.T) {
	id := makeTestCNID("53010220010506001")
	f := &db.DBFinding{
		ID:        9,
		Name:      "UEditor 未授权枚举导致学生名单泄露（173 条有效身份证号）",
		VulnClass: "sensitive_data_exposure",
		Severity:  "high",
		Summary:   "访问 https://www.example.edu.cn/include/ueditor/php/controller.php?action=listfile 无需登录即可下载含 173 条身份证号文件 " + id,
		Evidence:  "auth_diff_probe(anon) fact#99 WebFetch: https://www.example.edu.cn/ueditor/php/upload/file/demo.xls 返回 200",
		TaskDescription: "某示范职业技术学院 example.edu.cn",
		CreatedAt:       time.Now(),
	}

	bt := BuildButianFormFields(f)
	if bt.RootDomainOrIP != "example.edu.cn" {
		t.Fatalf("RootDomainOrIP = %q, want example.edu.cn", bt.RootDomainOrIP)
	}
	if bt.VulnCategory != "Web漏洞" || bt.EventType != "事件型" || bt.Severity != "中危" {
		t.Fatalf("unexpected category/event/sev: %+v", bt)
	}
	if bt.Title != "某示范职业技术学院存在敏感信息泄露漏洞" {
		t.Fatalf("Title = %q, want 某示范职业技术学院存在敏感信息泄露漏洞", bt.Title)
	}
	// Official Butian rule: BriefSummary MUST NOT contain URLs or raw ID cards
	if strings.Contains(bt.BriefSummary, "http://") || strings.Contains(bt.BriefSummary, "https://") || strings.Contains(bt.BriefSummary, "/include/") {
		t.Fatalf("BriefSummary must not contain URLs/paths per Butian rule: %s", bt.BriefSummary)
	}
	if strings.Contains(bt.BriefSummary, id) || strings.Contains(bt.DetailBody, id) {
		t.Fatalf("unmasked ID card leaked into Butian output")
	}
	if strings.Contains(bt.DetailBody, "fact#99") || strings.Contains(bt.DetailBody, "auth_diff_probe") {
		t.Fatalf("internal jargon leaked into Butian detail:\n%s", bt.DetailBody)
	}
	if !strings.Contains(bt.DetailBody, "厂商归属证明截图") {
		t.Fatalf("expected Butian mandatory vendor proof screenshot reminder")
	}
}
