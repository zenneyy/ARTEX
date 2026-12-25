package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEvaluateProofConsistency_IDORSensitivityAndEnumerabilityGates(t *testing.T) {
	pp := &db.ProgramProfile{
		Platform:                  "bugcrowd",
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		AllowedSeverities:         []string{"critical", "high", "medium"},
		StrictTaxonomy:            true,
	}

	// Case 1: Non-sensitive metadata only (user_name/user_orgs/user_team/user_is_student) claimed as View Sensitive Information / P3.
	metaOnly := findingAuditCandidate{
		VulnClass:      "IDOR",
		Name:           "IDOR exposes user profile metadata",
		Severity:       "medium",
		TaxonomyEntry:  "Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > View Sensitive Information(Iterable Object Identifiers) [variant]",
		Summary:        "Unauthenticated lookup reveals user profile fields across sequential user_id=1 and user_id=2.",
		Evidence:       `GET /GLOBE/GLOBElookup?mode=GetAllUserInfo&q=113087630 HTTP/1.1 -> 200 OK {"user_id":113087630,"user_name":"Alice","user_orgs":[{"name":"School"}],"user_is_student":false}`,
		ProgramProfile: pp,
	}
	rep1 := evaluateFindingCandidate(metaOnly, nil)
	if rep1.Verdict != "needs_verification" {
		t.Fatalf("expected non-sensitive metadata IDOR claimed at Medium without PII/baseline to return needs_verification, got %q (%v)", rep1.Verdict, rep1.Reasons)
	}

	// Case 2: Single opaque ID claiming Iterable Object Identifiers without multi-ID or listing source.
	singleIDIterable := findingAuditCandidate{
		VulnClass:      "IDOR",
		Name:           "Draft IDOR",
		Severity:       "medium",
		TaxonomyEntry:  "Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > View Sensitive Information(Iterable Object Identifiers) [variant]",
		Summary:        "Accessed sensitive draft email via direct draft_id.",
		Evidence:       `GET /api/drafts?draft_id=44 HTTP/1.1 -> 200 OK {"email":"victim@example.com","body":"private draft"}`,
		ProgramProfile: pp,
	}
	rep2 := evaluateFindingCandidate(singleIDIterable, nil)
	if rep2.Verdict != "needs_verification" {
		t.Fatalf("expected single-ID Iterable IDOR claim without enumeration proof to return needs_verification, got %q (%v)", rep2.Verdict, rep2.Reasons)
	}

	// Case 3: Genuine cross-account PII IDOR with two distinct IDs and baseline proof passes.
	realIDOR := findingAuditCandidate{
		VulnClass:      "IDOR",
		Name:           "Cross-Account Profile & Email IDOR",
		Severity:       "medium",
		TaxonomyEntry:  "Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > View Sensitive Information(Iterable Object Identifiers) [variant]",
		Summary:        "Account A reads Account B private email across sequential user_id=2 and user_id=3 while baseline without auth returns user_id=0.",
		Evidence:       `GET /api/profile?user_id=2 -> 200 OK {"email":"bob@example.com"}; GET /api/profile?user_id=3 -> 200 OK {"email":"carol@example.com"}`,
		ProgramProfile: pp,
	}
	rep3 := evaluateFindingCandidate(realIDOR, nil)
	if rep3.Verdict != "pass" {
		t.Fatalf("expected genuine multi-ID PII IDOR to pass audit, got %q (%v)", rep3.Verdict, rep3.Reasons)
	}
}
