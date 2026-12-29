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

	// Case 4: Calendar/ISO date paths (/2026/09/10 or 2026-09-10) must NOT count as multiple object IDs.
	datePathSingleID := findingAuditCandidate{
		VulnClass:      "IDOR",
		Name:           "Single-ID Draft IDOR with date path",
		Severity:       "medium",
		TaxonomyEntry:  "Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > View Sensitive Information(Iterable Object Identifiers) [variant]",
		Summary:        "Accessed draft email on 2026-09-10.",
		Evidence:       `GET /archive/2026/09/10/draft?draft_id=44 HTTP/1.1 -> 200 OK {"email":"victim@example.com"}`,
		ProgramProfile: pp,
	}
	rep4 := evaluateFindingCandidate(datePathSingleID, nil)
	if rep4.Verdict != "needs_verification" {
		t.Fatalf("expected date path /2026/09/10 not to satisfy multi-ID Iterable check, got %q (%v)", rep4.Verdict, rep4.Reasons)
	}

	// Case 5: Date path alongside two genuine distinct object IDs still passes.
	datePathMultiID := findingAuditCandidate{
		VulnClass:      "IDOR",
		Name:           "Multi-ID Draft IDOR with date prefix",
		Severity:       "medium",
		TaxonomyEntry:  "Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > View Sensitive Information(Iterable Object Identifiers) [variant]",
		Summary:        "Account A reads Account B drafts on 2026-09-10.",
		Evidence:       `GET /archive/2026/09/10/draft?draft_id=44 -> 200 OK {"email":"a@example.com"}; GET /archive/2026/09/10/draft?draft_id=45 -> 200 OK {"email":"b@example.com"}`,
		ProgramProfile: pp,
	}
	rep5 := evaluateFindingCandidate(datePathMultiID, nil)
	if rep5.Verdict != "pass" {
		t.Fatalf("expected date path + 2 real IDs to pass audit, got %q (%v)", rep5.Verdict, rep5.Reasons)
	}
}
