package db

import (
	"math"
	"strings"
	"testing"
)

func TestParseAndScoreCVSS31_OfficialVectors(t *testing.T) {
	cases := []struct {
		name             string
		vector           string
		platform         string
		wantScore        float64
		wantRating       string
		wantInternal     string
		wantPlatContains string
	}{
		{
			name:             "Zero CIA impact (Intigriti None)",
			vector:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			platform:         "intigriti",
			wantScore:        0.0,
			wantRating:       "None",
			wantInternal:     "info",
			wantPlatContains: "None (0.0)",
		},
		{
			name:             "Zero CIA impact (Bugcrowd P5)",
			vector:           "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
			platform:         "bugcrowd",
			wantScore:        0.0,
			wantRating:       "None",
			wantInternal:     "info",
			wantPlatContains: "P5 (Informational)",
		},
		{
			name:             "Unauth RCE Scope Unchanged (9.8 Intigriti Exceptional)",
			vector:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			platform:         "intigriti",
			wantScore:        9.8,
			wantRating:       "Critical",
			wantInternal:     SeverityCritical,
			wantPlatContains: "Exceptional (9.5 - 10.0)",
		},
		{
			name:             "Unauth RCE Scope Changed (10.0)",
			vector:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
			platform:         "yeswehack",
			wantScore:        10.0,
			wantRating:       "Critical",
			wantInternal:     SeverityCritical,
			wantPlatContains: "Critical (9.0 - 10.0)",
		},
		{
			name:             "Intigriti Critical band 9.0-9.4 (9.1)",
			vector:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
			platform:         "intigriti",
			wantScore:        9.1,
			wantRating:       "Critical",
			wantInternal:     SeverityCritical,
			wantPlatContains: "Critical (9.0 - 9.4)",
		},
		{
			name:             "SSRF Cloud Metadata Scope Changed (8.6 Bugcrowd P2)",
			vector:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
			platform:         "bugcrowd",
			wantScore:        8.6,
			wantRating:       "High",
			wantInternal:     SeverityHigh,
			wantPlatContains: "P2 (Severe)",
		},
		{
			name:             "Authenticated IDOR (6.5 Medium)",
			vector:           "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
			platform:         "bugcrowd",
			wantScore:        6.5,
			wantRating:       "Medium",
			wantInternal:     SeverityMedium,
			wantPlatContains: "P3 (Moderate)",
		},
		{
			name:             "Reflected XSS Scope Changed (6.1 Medium)",
			vector:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
			platform:         "yeswehack",
			wantScore:        6.1,
			wantRating:       "Medium",
			wantInternal:     SeverityMedium,
			wantPlatContains: "Medium (4.0 - 6.9)",
		},
		{
			name:             "Local High-Priv Low Impact (1.8 Low)",
			vector:           "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N",
			platform:         "intigriti",
			wantScore:        1.8,
			wantRating:       "Low",
			wantInternal:     SeverityLow,
			wantPlatContains: "Low (0.1 - 3.9)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := ParseAndScoreCVSS31(tc.vector, tc.platform)
			if err != nil {
				t.Fatalf("ParseAndScoreCVSS31(%q) failed: %v", tc.vector, err)
			}
			if math.Abs(res.Score-tc.wantScore) > 0.001 {
				t.Fatalf("score=%.1f, want %.1f (res=%+v)", res.Score, tc.wantScore, res)
			}
			if res.Rating != tc.wantRating {
				t.Fatalf("rating=%q, want %q", res.Rating, tc.wantRating)
			}
			if res.InternalSeverity != tc.wantInternal {
				t.Fatalf("internal=%q, want %q", res.InternalSeverity, tc.wantInternal)
			}
			if !strings.Contains(res.PlatformRating, tc.wantPlatContains) {
				t.Fatalf("platform_rating=%q, want substring %q", res.PlatformRating, tc.wantPlatContains)
			}
		})
	}

	if _, err := ParseAndScoreCVSS31("CVSS:3.1/AV:X/AC:L", "intigriti"); err == nil {
		t.Fatal("expected invalid CVSS vector to error")
	}
}

func TestValidateReportAgainstTaxonomy_RejectsZeroCVSSScore(t *testing.T) {
	intiProf := &ProgramProfile{
		Platform:                  "intigriti",
		AllowedSeverities:         []string{SeverityCritical, SeverityHigh, SeverityMedium},
		AllowedTaxonomyCategories: []string{"Broken Authentication"},
		StrictTaxonomy:            true,
	}
	if err := intiProf.Normalize(); err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	zeroReport := strings.Join([]string{
		"# CAPEC-115 Authentication Bypass (Broken Authentication)",
		"- CVSS 3.1: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
	}, "\n")
	issues := ValidateReportAgainstTaxonomy(intiProf, zeroReport)
	if len(issues) == 0 {
		t.Fatal("expected CVSS 0.0 report to fail validation when Informative is not selected")
	}
	if !strings.Contains(issues[0], "0.0") {
		t.Fatalf("expected 0.0 score explanation, got: %v", issues)
	}
}

func TestIntigritiExceptionalVsCriticalBandEnforcement(t *testing.T) {
	intiProf := &ProgramProfile{
		Platform:          "intigriti",
		AllowedSeverities: []string{"exceptional", "high"},
	}
	if err := intiProf.Normalize(); err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	if len(intiProf.AllowedSeverities) != 2 || intiProf.AllowedSeverities[0] != "exceptional" {
		t.Fatalf("expected exceptional preserved in AllowedSeverities, got %v", intiProf.AllowedSeverities)
	}
	resExceptional, err := ParseAndScoreCVSS31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "intigriti") // 9.8
	if err != nil {
		t.Fatal(err)
	}
	if ok, reason := intiProf.IsCVSSAllowed(resExceptional); !ok {
		t.Fatalf("expected 9.8 Exceptional allowed, got rejected: %s", reason)
	}
	resCritical, err := ParseAndScoreCVSS31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "intigriti") // 9.1
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := intiProf.IsCVSSAllowed(resCritical); ok {
		t.Fatalf("expected 9.1 Critical (9.0-9.4) rejected when only Exceptional+High are enabled")
	}
}
