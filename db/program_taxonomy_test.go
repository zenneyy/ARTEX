package db

import (
	"strings"
	"testing"
)

func TestPlatformTaxonomiesCompleteness(t *testing.T) {
	all := PlatformTaxonomies()
	if len(all) != 3 {
		t.Fatalf("expected 3 built-in taxonomies, got %d", len(all))
	}

	ywh, ok := GetPlatformTaxonomy("yeswehack")
	if !ok {
		t.Fatal("missing yeswehack taxonomy")
	}
	wantYWH := []int{12, 13, 20, 32, 28}
	if len(ywh.Categories) != len(wantYWH) {
		t.Fatalf("yeswehack categories=%d, want %d", len(ywh.Categories), len(wantYWH))
	}
	for i, w := range wantYWH {
		if got := len(ywh.Categories[i].Entries); got != w {
			t.Fatalf("yeswehack category %s count=%d, want %d", ywh.Categories[i].ID, got, w)
		}
	}
	if len(ywh.VulnerableParts) != 13 {
		t.Fatalf("yeswehack vulnerable_parts=%d, want 13", len(ywh.VulnerableParts))
	}
	if len(ywh.CVSS31Metrics) != 8 {
		t.Fatalf("yeswehack cvss31_metrics=%d, want 8", len(ywh.CVSS31Metrics))
	}

	bc, ok := GetPlatformTaxonomy("bugcrowd")
	if !ok {
		t.Fatal("missing bugcrowd taxonomy")
	}
	wantBC := []int{31, 31, 46, 78, 166}
	if len(bc.Categories) != len(wantBC) {
		t.Fatalf("bugcrowd categories=%d, want %d", len(bc.Categories), len(wantBC))
	}
	for i, w := range wantBC {
		if got := len(bc.Categories[i].Entries); got != w {
			t.Fatalf("bugcrowd %s count=%d, want %d", bc.Categories[i].ID, got, w)
		}
	}

	inti, ok := GetPlatformTaxonomy("intigriti")
	if !ok {
		t.Fatal("missing intigriti taxonomy")
	}
	if len(inti.Categories) != 14 {
		t.Fatalf("intigriti categories=%d, want 14", len(inti.Categories))
	}
	totalInti := 0
	for _, c := range inti.Categories {
		totalInti += len(c.Entries)
	}
	if totalInti < 200 {
		t.Fatalf("intigriti total entries=%d, expected >=200", totalInti)
	}
}

func TestProgramProfileSeverityAndTaxonomyValidation(t *testing.T) {
	// Bugcrowd P1-P3 only profile
	bcProf := &ProgramProfile{
		Platform:                  "bugcrowd",
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		MinReportSeverity:         "P3",
		ExcludedVulnClasses:       []string{"csrf", "reflected_xss"},
		StrictTaxonomy:            true,
	}
	if err := bcProf.Normalize(); err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	if bcProf.MinReportSeverity != SeverityMedium {
		t.Fatalf("MinReportSeverity=%q, want medium", bcProf.MinReportSeverity)
	}
	if ok, _ := bcProf.IsSeverityAllowed("medium"); !ok {
		t.Fatal("expected medium (P3) allowed")
	}
	if ok, _ := bcProf.IsSeverityAllowed("low"); ok {
		t.Fatal("expected low (P4) rejected when P1-P3 only")
	}
	if excl, _ := bcProf.IsVulnClassExcluded("reflected_xss", "Reflected XSS", ""); !excl {
		t.Fatal("expected reflected_xss excluded")
	}

	// YesWeHack selected categories A only: must reject E. Input Issues entry and enforce Vulnerable Part + CVSS 3.1
	ywhProf := &ProgramProfile{
		Platform:                  "yeswehack",
		AllowedTaxonomyCategories: []string{"A"},
		StrictTaxonomy:            true,
	}
	if err := ywhProf.Normalize(); err != nil {
		t.Fatalf("Normalize ywh failed: %v", err)
	}
	// Report referencing SQL Injection (Category E, not selected) without Vulnerable Part / CVSS 3.1
	badReport := "# SQL Injection — CWE-89\nTarget: https://example.com/search"
	issues := ValidateReportAgainstTaxonomy(ywhProf, badReport)
	if len(issues) != 3 {
		t.Fatalf("expected 3 YesWeHack validation issues (taxonomy, vulnerable part, CVSS), got %d: %v", len(issues), issues)
	}
	// Report matching Category A (IDOR — CWE-639) + Vulnerable Part + CVSS 3.1 vector
	goodReport := strings.Join([]string{
		"# IDOR (Insecure Direct Object Reference) — CWE-639",
		"- Vulnerable Part: GET Parameter",
		"- CVSS 3.1: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
	}, "\n")
	if got := ValidateReportAgainstTaxonomy(ywhProf, goodReport); len(got) != 0 {
		t.Fatalf("expected compliant YesWeHack report, got issues: %v", got)
	}
}
