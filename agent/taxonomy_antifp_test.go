package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEvaluateFindingCandidate_CVSSMathQuarantineAndDedup(t *testing.T) {
	bcProf := &db.ProgramProfile{
		Platform:                  "bugcrowd",
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		AllowedSeverities:         []string{db.SeverityCritical, db.SeverityHigh, db.SeverityMedium},
		ExcludedVulnClasses:       []string{"csrf", "request_smuggling"},
		StrictTaxonomy:            true,
	}

	// 1. Pure mathematical CVSS 3.1 C:N/I:N/A:N (score 0.0) overrides subjective "medium" and quarantines
	// without any hardcoded endpoint or keyword list.
	zeroRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "unauth_access",
		Name:           "Anonymous read on public endpoint",
		Severity:       "medium",
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		Summary:        "Endpoint returns non-confidential data with no write or service impact",
		Evidence:       "curl -X POST https://target.example/api/query HTTP/2 200 OK baseline vs proof",
		RootCauseKey:   "public-route-zero-cia",
		AssetIDs:       []int64{55},
		ProgramProfile: bcProf,
	}, nil)
	if zeroRep.Verdict != "quarantine" || !zeroRep.Quarantined {
		t.Fatalf("expected quarantine for CVSS 0.0 (C:N/I:N/A:N), got %+v", zeroRep)
	}
	if zeroRep.CVSS == nil || zeroRep.CVSS.Score != 0.0 {
		t.Fatalf("expected parsed CVSS 0.0 result, got %+v", zeroRep.CVSS)
	}

	// 2. Low (P4) is non-destructively quarantined under P1-P3 profile (skipping Reporter, keeping audit trail).
	lowRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "open_redirect",
		Name:           "GET-Based Open Redirect",
		Severity:       "low",
		CVSSVector:     "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
		Summary:        "Redirects to evil.example",
		Evidence:       "curl -i https://target.example/go?next=https://evil.example HTTP/1.1 302 baseline",
		AssetIDs:       []int64{10},
		ProgramProfile: bcProf,
	}, nil)
	if lowRep.Verdict != "quarantine" || !lowRep.Quarantined {
		t.Fatalf("expected P4/low quarantined under P1-P3 profile, got %+v", lowRep)
	}

	// 3. Excluded vuln class (csrf) is still hard-rejected.
	csrfRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "csrf",
		Name:           "CSRF on profile update",
		Severity:       "medium",
		Summary:        "Cross-site request forgery",
		Evidence:       "curl -X POST https://target.example/profile HTTP/1.1 200 baseline",
		AssetIDs:       []int64{10},
		ProgramProfile: bcProf,
	}, nil)
	if csrfRep.Verdict != "reject_false_positive" {
		t.Fatalf("expected excluded csrf rejected, got %+v", csrfRep)
	}

	// 4. Same RootCauseKey on overlapping asset flagged as duplicate even with different name/summary.
	existing := []*db.DBFinding{
		{
			ID:           3,
			VulnClass:    "unauth_access",
			Name:         "/api/v1/export access control bypass",
			Summary:      "Missing tenant check on export",
			RootCauseKey: "shared-tenant-middleware",
			AssetIDs:     []int64{55},
			Status:       db.FindingPending,
		},
	}
	dupRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "idor",
		Name:           "Different endpoint same middleware bypass",
		Severity:       "high",
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		Summary:        "Reads private admin email records via same middleware bypass",
		Evidence:       `curl -i https://target.example/admin HTTP/2 200 OK {"email":"victim@example.com","token":"abc"}`,
		RootCauseKey:   "shared-tenant-middleware",
		AssetIDs:       []int64{55},
		ProgramProfile: bcProf,
	}, existing)
	if dupRep.Verdict != "duplicate" {
		t.Fatalf("expected duplicate on matching RootCauseKey, got %+v", dupRep)
	}

	// 5. Genuine 0-day / cross-account IDOR with real C:H impact passes cleanly with exact CVSS score (6.5).
	realRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "idor",
		Name:           "Cross-Account IDOR in /broker/api/profile",
		Severity:       "medium",
		CVSSVector:     "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
		Summary:        "Account A reads Account B private email and address",
		Evidence:       `curl -H "Cookie: sess=user_a" https://target.example/broker/api/users/2 HTTP/2 200 OK {"email":"user_b@example.at","user_id":2}`,
		RootCauseKey:   "broker-api-user-idor",
		AssetIDs:       []int64{12},
		ProgramProfile: bcProf,
	}, existing)
	if realRep.Verdict != "pass" || realRep.Quarantined {
		t.Fatalf("expected genuine IDOR to pass, got %+v", realRep)
	}
	if realRep.CVSS == nil || realRep.CVSS.Score != 6.5 {
		t.Fatalf("expected CVSS 6.5 for authenticated C:H IDOR, got %+v", realRep.CVSS)
	}
}

func TestRenderReporterTaxonomyBlock_RespectsSelectedCategories(t *testing.T) {
	ywh := &db.ProgramProfile{
		Platform:                  "yeswehack",
		Handle:                    "demo-ywh",
		AllowedTaxonomyCategories: []string{"A"},
		StrictTaxonomy:            true,
	}
	block := RenderReporterTaxonomyBlock(ywh)
	if !strings.Contains(block, "IDOR (Insecure Direct Object Reference) — CWE-639") {
		t.Fatalf("expected Category A entry in YesWeHack block, got:\n%s", block)
	}
	if strings.Contains(block, "SQL Injection — CWE-89") {
		t.Fatalf("Category E entry must NOT appear when only Category A is selected")
	}
	if !strings.Contains(block, "GraphQL Mutation") || !strings.Contains(block, "CVSS:3.1") {
		t.Fatalf("expected YesWeHack Vulnerable Part dropdown and CVSS 3.1 guidance in block")
	}

	inti := &db.ProgramProfile{
		Platform:                  "intigriti",
		Handle:                    "demo-intigriti",
		AllowedTaxonomyCategories: []string{"Broken Authentication"},
		StrictTaxonomy:            true,
	}
	intiBlock := RenderReporterTaxonomyBlock(inti)
	if !strings.Contains(intiBlock, "CAPEC-115 Authentication Bypass (Broken Authentication)") {
		t.Fatalf("expected Broken Authentication entry in Intigriti block, got:\n%s", intiBlock)
	}
	if strings.Contains(intiBlock, "CWE-79 Stored Cross-Site Scripting (Cross site scripting)") {
		t.Fatalf("unselected Cross site scripting entry must NOT appear in Intigriti block")
	}
	if !strings.Contains(intiBlock, "Exceptional (9.5 - 10.0)") || !strings.Contains(intiBlock, "Critical (9.0 - 9.4)") || !strings.Contains(intiBlock, "CVSS:3.1") {
		t.Fatalf("expected Intigriti CVSS 3.1 and Severity Selector bands in block, got:\n%s", intiBlock)
	}
}
