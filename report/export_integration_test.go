package report

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestExportAppliesPIIMaskingAndValueGate(t *testing.T) {
	id1 := makeTestCNID("11010120000202001")
	id2 := makeTestCNID("11010120000202002")
	f := &db.DBFinding{
		ID:        1,
		Name:      "身份信息泄露测试",
		VulnClass: "pii_leak",
		Severity:  "Medium",
		Summary:   "返回 " + id1 + " " + id2,
		Evidence:  "sample=" + id1,
		CreatedAt: time.Now(),
	}
	md := SingleFindingMarkdown(f, time.Now())
	if strings.Contains(md, id1) || strings.Contains(md, id2) {
		t.Fatalf("SingleFindingMarkdown leaked unmasked ID card: %s", md)
	}
	if !strings.Contains(md, "EDUSRC 价值门禁提示") || !strings.Contains(md, "未超过 3 个") {
		t.Fatalf("expected value gate warning for 2 IDs, got:\n%s", md)
	}
	csvBytes := FindingsCSV([]*db.DBFinding{f})
	if strings.Contains(string(csvBytes), id1) {
		t.Fatalf("FindingsCSV leaked unmasked ID card: %s", string(csvBytes))
	}
}
