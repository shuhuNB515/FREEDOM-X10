package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestBuildEDUSRCFormFieldsCleansJargonAndMatchesRealForm(t *testing.T) {
	id := makeTestCNID("53010220010506001")
	f := &db.DBFinding{
		ID:        4,
		Name:      "UEditor 文件管理器未授权枚举导致学生资助名单泄露（173 条有效身份证号）",
		VulnClass: "sensitive_data_exposure",
		Severity:  "high",
		Summary:   "www.example.edu.cn 的 UEditor 控制器 /include/ueditor/php/controller.php?action=listfile 匿名可访问，直接下载到含 173 条有效身份证号的学生名单，示例 " + id,
		Evidence: "Proof basis: executed-live HTTP reflection.\n" +
			"【枚举】auth_diff_probe(anon, root_domain=example.edu.cn) 返回 200 UNAUTH_DATA_SIGNAL\n" +
			"WebFetch: https://www.example.edu.cn/ueditor/php/upload/file/20200604/1591268916983233.xls 返回 200 OK\n" +
			"fact#125 evidence: valid_id18=126 sample_masked=['530102********001X']",
		TaskDescription: "某测试职业技术学院 example.edu.cn",
		CreatedAt:       time.Now(),
	}

	fields := BuildEDUSRCFormFields(f)
	if fields.Category != "敏感信息泄露" {
		t.Fatalf("Category = %q, want 敏感信息泄露", fields.Category)
	}
	if fields.Severity != "中危" {
		t.Fatalf("Severity = %q, want 中危 (auto-calibrated for 173 rows)", fields.Severity)
	}
	if fields.UnitName != "某测试职业技术学院" {
		t.Fatalf("UnitName = %q, want 某测试职业技术学院", fields.UnitName)
	}
	if fields.Vendor != "百度 UEditor" {
		t.Fatalf("Vendor = %q, want 百度 UEditor", fields.Vendor)
	}
	if fields.NetworkSegment != "互联网" || fields.RequiresAuth != "否" {
		t.Fatalf("net=%q auth=%q, want 互联网/否", fields.NetworkSegment, fields.RequiresAuth)
	}
	if len(fields.VulnURLs) == 0 || !strings.HasPrefix(fields.VulnURLs[0], "https://www.example.edu.cn/") {
		t.Fatalf("expected RFC 1738 URLs, got %v", fields.VulnURLs)
	}
	for _, banned := range []string{"fact#125", "auth_diff_probe", "UNAUTH_DATA_SIGNAL", "WebFetch", "Proof basis", "valid_id18=", id} {
		if strings.Contains(fields.ContentMarkdown, banned) {
			t.Fatalf("ContentMarkdown leaked internal jargon or raw ID %q:\n%s", banned, fields.ContentMarkdown)
		}
	}
}

func TestSelectChineseProofSkipsLegacyEnglishReport(t *testing.T) {
	f := &db.DBFinding{
		ID:        5,
		Name:      "未授权文件枚举导致敏感信息泄露",
		VulnClass: "sensitive_data_exposure",
		Severity:  "medium",
		Summary:   "目标系统未登录即可枚举历史附件并下载含学生身份信息的表格。",
		Evidence:  "匿名访问 https://www.example.edu.cn/ueditor/php/upload/file/demo.xls 返回状态码 200，共检出 173 条有效记录。",
		Report:    "# Unauthenticated Enumeration\n\n## Overview\n\nOn https://www.example.edu.cn the controller is reachable anonymously and returns full inventory with high impact and sensitive records.\n\n## Impact\n\nHigh severity disclosure of unmasked records.",
		CreatedAt: time.Now(),
	}
	edu := BuildEDUSRCFormFields(f)
	if strings.Contains(edu.ContentMarkdown, "## Overview") || strings.Contains(edu.ContentMarkdown, "reachable anonymously") {
		t.Fatalf("expected legacy English report to be skipped in favor of Chinese evidence:\n%s", edu.ContentMarkdown)
	}
	if !strings.Contains(edu.ContentMarkdown, "返回状态码 200") {
		t.Fatalf("expected Chinese evidence in EDUSRC content:\n%s", edu.ContentMarkdown)
	}
}
