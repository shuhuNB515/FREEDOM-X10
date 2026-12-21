package report

import "testing"

func TestEvaluateFindingValueGate(t *testing.T) {
	id1 := makeTestCNID("11010119990101011")
	id2 := makeTestCNID("11010119990101012")
	id3 := makeTestCNID("11010119990101013")
	id4 := makeTestCNID("11010119990101014")

	if v := EvaluateFindingValueGate(FindingValueInput{VulnClass: "swagger_ui_only", HasConcreteEvidence: true}); v.Decision != "reject_noise" {
		t.Fatalf("expected reject_noise for swagger_ui_only, got %+v", v)
	}
	if v := EvaluateFindingValueGate(FindingValueInput{VulnClass: "swagger_ui_only", HasConcreteEvidence: true, HasSecondaryImpactPath: true}); v.Decision != "submit" {
		t.Fatalf("expected submit when secondary impact proven, got %+v", v)
	}
	if v := EvaluateFindingValueGate(FindingValueInput{VulnClass: "sqli", HasConcreteEvidence: false}); v.Decision != "downgrade_to_lead" {
		t.Fatalf("expected downgrade_to_lead without evidence, got %+v", v)
	}
	if v := EvaluateFindingValueGate(FindingValueInput{VulnClass: "pii_leak", HasConcreteEvidence: true, SampleText: id1 + " " + id2 + " " + id3}); v.Decision != "downgrade_to_lead" {
		t.Fatalf("expected downgrade_to_lead for 3 IDs, got %+v", v)
	}
	if v := EvaluateFindingValueGate(FindingValueInput{VulnClass: "pii_leak", HasConcreteEvidence: true, SampleText: id1 + "," + id2 + "," + id3 + "," + id4}); v.Decision != "submit" {
		t.Fatalf("expected submit for 4 distinct valid IDs, got %+v", v)
	}
	if v := EvaluateFindingValueGate(FindingValueInput{VulnClass: "idor_write", HasConcreteEvidence: true}); v.Decision != "submit" {
		t.Fatalf("expected submit for idor_write with evidence, got %+v", v)
	}
}
