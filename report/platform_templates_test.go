package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestDetectAndRenderPlatformTemplates(t *testing.T) {
	if got := DetectReportPlatform("某大学教务系统 example.edu.cn"); got != PlatformEDUSRC {
		t.Fatalf("expected edusrc, got %q", got)
	}
	if got := DetectReportPlatform("补天专属 SRC 目标"); got != PlatformButian {
		t.Fatalf("expected butian, got %q", got)
	}
	if got := DetectReportPlatform("shop.corp-example.com 订单系统"); got != PlatformEnterprise {
		t.Fatalf("expected enterprise, got %q", got)
	}

	id := makeTestCNID("11010120000101055")
	f := &db.DBFinding{
		ID:              10,
		Name:            "越权查询接口",
		VulnClass:       "idor",
		Severity:        "High",
		Summary:         "可跨账号读取数据 " + id,
		Evidence:        "GET /api/info -> 200",
		TaskDescription: "测试大学 example.edu.cn",
		CreatedAt:       time.Now(),
	}

	eduMD := SingleFindingMarkdownForPlatform(f, time.Now(), PlatformAuto)
	if !strings.Contains(eduMD, "EDUSRC 报告") || strings.Contains(eduMD, id) {
		t.Fatalf("unexpected EDUSRC markdown:\n%s", eduMD)
	}
	btMD := SingleFindingMarkdownForPlatform(f, time.Now(), PlatformButian)
	if !strings.Contains(btMD, "补天标准报告") || strings.Contains(btMD, id) {
		t.Fatalf("unexpected Butian markdown:\n%s", btMD)
	}
	if got := DetectReportPlatform("RuoYi 源码审计 CNVD 通用型漏洞"); got != PlatformCNVD {
		t.Fatalf("expected cnvd, got %q", got)
	}
	entMD := SingleFindingMarkdownForPlatform(f, time.Now(), PlatformEnterprise)
	if !strings.Contains(entMD, "企业 SRC 报告") || strings.Contains(entMD, id) {
		t.Fatalf("unexpected Enterprise markdown:\n%s", entMD)
	}
	cnvdMD := SingleFindingMarkdownForPlatform(f, time.Now(), PlatformCNVD)
	if !strings.Contains(cnvdMD, "CNVD 通用型/组件标准报告") || strings.Contains(cnvdMD, id) {
		t.Fatalf("unexpected CNVD markdown:\n%s", cnvdMD)
	}
}

func TestCalibrateDomesticSRCSeverity(t *testing.T) {
	// 1. Inflated High on 173-ID-card listfile xls -> Medium calibration warning
	rec, warn := CalibrateDomesticSRCSeverity("sensitive_data_exposure", "UEditor listfile 未授权枚举与未公开学生资助名单 xls 泄露（173 条有效 18 位身份证号）", "173 条身份证号", "high")
	if rec != "medium" || warn == "" {
		t.Fatalf("expected medium calibration for 173-row PII high finding, got rec=%q warn=%q", rec, warn)
	}

	// 2. Inflated Medium on standalone reflected XSS -> Low calibration warning
	rec, warn = CalibrateDomesticSRCSeverity("reflected_xss", "DedeCMS showphoto.php 反射型 XSS", "鼠标悬停触发", "medium")
	if rec != "low" || warn == "" {
		t.Fatalf("expected low calibration for standalone reflected XSS, got rec=%q warn=%q", rec, warn)
	}

	// 3. Standalone open redirect -> Info/lead warning
	rec, warn = CalibrateDomesticSRCSeverity("open_redirect", "download.php 开放重定向", "任意 URL 302 跳转", "low")
	if rec != "info" || warn == "" {
		t.Fatalf("expected info calibration for standalone open redirect, got rec=%q warn=%q", rec, warn)
	}

	// 4. Genuine High SQLi / Critical RCE -> zero false warning
	if rec, warn := CalibrateDomesticSRCSeverity("sql_injection", "教务查询接口 SQL 注入", "布尔盲注可读取库名", "high"); rec != "high" || warn != "" {
		t.Fatalf("unexpected warning on real SQLi: rec=%q warn=%q", rec, warn)
	}
	if rec, warn := CalibrateDomesticSRCSeverity("rce", "后台模板注入命令执行", "id 命令回显", "critical"); rec != "critical" || warn != "" {
		t.Fatalf("unexpected warning on real RCE: rec=%q warn=%q", rec, warn)
	}

	// 5. Verify calibration callout renders in EDUSRC export when inflated
	f := &db.DBFinding{
		ID:              4,
		Name:            "UEditor 未公开学生资助名单泄露（173 条有效身份证号）",
		VulnClass:       "sensitive_data_exposure",
		Severity:        "high",
		Summary:         "匿名 listfile 枚举导致 173 条有效身份证号泄露",
		Evidence:        "GET /include/ueditor/php/controller.php?action=listfile -> 200",
		TaskDescription: "某大学 example.edu.cn",
		CreatedAt:       time.Now(),
	}
	md := SingleFindingMarkdownForPlatform(f, time.Now(), PlatformEDUSRC)
	if !strings.Contains(md, "国内 SRC 定级校准提示") {
		t.Fatalf("expected severity calibration hint in exported EDUSRC markdown:\n%s", md)
	}
}
