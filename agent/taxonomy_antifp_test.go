package agent

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestEvaluateFindingCandidate_BlocksPublicSearchAndDedupsRootCause(t *testing.T) {
	bcProf := &db.ProgramProfile{
		Platform:                  "bugcrowd",
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		MinReportSeverity:         "medium",
		ExcludedVulnClasses:       []string{"csrf", "request_smuggling"},
		StrictTaxonomy:            true,
	}

	// 1. Reproduces City of Vienna /suggestions/_search/template false-positive (public city autocomplete, no PII).
	fpRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "unauth_access",
		Name:           "search.wien.gv.at /suggestions/_search/template 匿名读取 suggestions 索引文档",
		Severity:       "medium",
		Summary:        "伪造 Origin 头读取 139 条公开城市目录型自动补全数据，未见 PII，无写入能力",
		Evidence:       "curl -X POST https://search.wien.gv.at/suggestions/_search/template HTTP/2 200 OK baseline vs proof",
		RootCauseKey:   "search-wien-origin-gate",
		AssetIDs:       []int64{55},
		ProgramProfile: bcProf,
	}, nil)
	if fpRep.Verdict != "reject_false_positive" {
		t.Fatalf("expected reject_false_positive for public autocomplete with no PII, got %+v", fpRep)
	}

	// 2. Low (P4) rejected by Bugcrowd P1-P3 profile.
	lowRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "open_redirect",
		Name:           "GET-Based Open Redirect",
		Severity:       "low",
		Summary:        "Redirects to evil.example",
		Evidence:       "curl -i https://target.example/go?next=https://evil.example HTTP/1.1 302 baseline",
		AssetIDs:       []int64{10},
		ProgramProfile: bcProf,
	}, nil)
	if lowRep.Verdict != "reject_false_positive" {
		t.Fatalf("expected P4/low rejected under P1-P3 profile, got %+v", lowRep)
	}

	// 3. Excluded vuln class (csrf) rejected.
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
			Name:         "/site/_search/template Origin bypass",
			Summary:      "Origin header bypass on /site",
			RootCauseKey: "search-wien-origin-gate",
			AssetIDs:     []int64{55},
			Status:       db.FindingPending,
		},
	}
	dupRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "idor",
		Name:           "Different endpoint same origin gate",
		Severity:       "high",
		Summary:        "Reads private admin email records via same gateway bypass",
		Evidence:       `curl -i https://target.example/admin HTTP/2 200 OK {"email":"victim@example.com","token":"abc"}`,
		RootCauseKey:   "search-wien-origin-gate",
		AssetIDs:       []int64{55},
		ProgramProfile: bcProf,
	}, existing)
	if dupRep.Verdict != "duplicate" {
		t.Fatalf("expected duplicate on matching RootCauseKey, got %+v", dupRep)
	}

	// 5. Genuine P2/high IDOR reading another user's private PII passes cleanly.
	realRep := evaluateFindingCandidate(findingAuditCandidate{
		TaskID:         1,
		VulnClass:      "idor",
		Name:           "Cross-Account IDOR in /broker/api/profile",
		Severity:       "high",
		Summary:        "Account A reads Account B private email and address",
		Evidence:       `curl -H "Cookie: sess=user_a" https://mein.wien.gv.at/broker/api/users/2 HTTP/2 200 OK {"email":"user_b@example.at","user_id":2}`,
		RootCauseKey:   "broker-api-user-idor",
		AssetIDs:       []int64{12},
		ProgramProfile: bcProf,
	}, existing)
	if realRep.Verdict != "pass" {
		t.Fatalf("expected genuine IDOR to pass, got %+v", realRep)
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
