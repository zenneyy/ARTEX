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
	if len(inti.CVSS31Metrics) != 8 {
		t.Fatalf("intigriti cvss31_metrics=%d, want 8", len(inti.CVSS31Metrics))
	}
	if len(inti.SeverityBands) != 6 {
		t.Fatalf("intigriti severity_bands=%d, want 6", len(inti.SeverityBands))
	}
	if inti.SeverityBands[4].Label != "Critical" || inti.SeverityBands[4].Range != "9.0 - 9.4" {
		t.Fatalf("unexpected intigriti critical band: %+v", inti.SeverityBands[4])
	}
	if inti.SeverityBands[5].Label != "Exceptional" || inti.SeverityBands[5].Range != "9.5 - 10.0" {
		t.Fatalf("unexpected intigriti exceptional band: %+v", inti.SeverityBands[5])
	}
	if got, ok := NormalizeProgramSeverity("exceptional"); !ok || got != SeverityCritical {
		t.Fatalf("NormalizeProgramSeverity(exceptional)=(%q,%v), want (%q,true)", got, ok, SeverityCritical)
	}
	if got, ok := NormalizeProgramSeverity("none"); !ok || got != "info" {
		t.Fatalf("NormalizeProgramSeverity(none)=(%q,%v), want (info,true)", got, ok)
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

	// Intigriti selected category "Broken Authentication": must enforce taxonomy + CVSS 3.1 (without YesWeHack Vulnerable Part requirement)
	intiProf := &ProgramProfile{
		Platform:                  "intigriti",
		AllowedTaxonomyCategories: []string{"Broken Authentication"},
		StrictTaxonomy:            true,
	}
	if err := intiProf.Normalize(); err != nil {
		t.Fatalf("Normalize intigriti failed: %v", err)
	}
	badIntiReport := "# CWE-79 Stored Cross-Site Scripting (Cross site scripting)\nTarget: https://example.com"
	intiIssues := ValidateReportAgainstTaxonomy(intiProf, badIntiReport)
	if len(intiIssues) != 2 {
		t.Fatalf("expected 2 Intigriti validation issues (taxonomy, CVSS 3.1), got %d: %v", len(intiIssues), intiIssues)
	}
	goodIntiReport := strings.Join([]string{
		"# CAPEC-115 Authentication Bypass (Broken Authentication)",
		"- Severity: Exceptional (9.5 - 10.0)",
		"- CVSS 3.1: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	}, "\n")
	if got := ValidateReportAgainstTaxonomy(intiProf, goodIntiReport); len(got) != 0 {
		t.Fatalf("expected compliant Intigriti report, got issues: %v", got)
	}
}

func TestPlatformScoringModesLookupAndResolution(t *testing.T) {
	bcTax, ok := GetPlatformTaxonomy("bugcrowd")
	if !ok || bcTax.ScoringMode != ScoringModeTaxonomyPriority {
		t.Fatalf("bugcrowd ScoringMode=%q, want %q", bcTax.ScoringMode, ScoringModeTaxonomyPriority)
	}
	ywhTax, ok := GetPlatformTaxonomy("yeswehack")
	if !ok || ywhTax.ScoringMode != ScoringModeCVSS31 {
		t.Fatalf("yeswehack ScoringMode=%q, want %q", ywhTax.ScoringMode, ScoringModeCVSS31)
	}
	intiTax, ok := GetPlatformTaxonomy("intigriti")
	if !ok || intiTax.ScoringMode != ScoringModeCVSS31 {
		t.Fatalf("intigriti ScoringMode=%q, want %q", intiTax.ScoringMode, ScoringModeCVSS31)
	}

	bcProf := &ProgramProfile{
		Platform:                  "bugcrowd",
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		StrictTaxonomy:            true,
	}
	if err := bcProf.Normalize(); err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}
	matches := LookupTaxonomyEntries(bcProf, "IDOR", 20)
	if len(matches) == 0 {
		t.Fatal("expected Bugcrowd IDOR lookup matches")
	}
	var sawAllowedIterable, sawDisallowedNonIterable bool
	for _, m := range matches {
		low := strings.ToLower(m.Name)
		if strings.Contains(low, "iterable") && !strings.Contains(low, "non-iterable") && m.Allowed && m.Tag == "[ALLOWED]" {
			sawAllowedIterable = true
		}
		if (strings.Contains(low, "non-iterable") || strings.Contains(low, "complex") || strings.Contains(low, "guid")) && !m.Allowed && m.Tag == "[DISALLOWED]" {
			sawDisallowedNonIterable = true
		}
	}
	if !sawAllowedIterable || !sawDisallowedNonIterable {
		t.Fatalf("expected both [ALLOWED] Iterable and [DISALLOWED] Non-Iterable/Complex IDOR matches, got %+v", matches)
	}

	// Resolve a P4 entry dynamically -> InSelectedScope must be false, CanonicalSeverity must be low.
	var p4Entry string
	for _, cat := range bcTax.Categories {
		if cat.ID == "P4" && len(cat.Entries) > 0 {
			for _, e := range cat.Entries {
				if strings.Contains(strings.ToLower(e.Name), "idor") {
					p4Entry = e.Name
					break
				}
			}
			if p4Entry == "" {
				p4Entry = cat.Entries[0].Name
			}
		}
	}
	res, ok := ResolveTaxonomyEntry(bcProf, p4Entry)
	if !ok {
		t.Fatalf("expected ResolveTaxonomyEntry to resolve %q", p4Entry)
	}
	if res.InSelectedScope {
		t.Fatalf("expected P4 entry %q to be out of P1-P3 selected scope", p4Entry)
	}
	if res.CanonicalSeverity != SeverityLow {
		t.Fatalf("expected P4 canonical severity low, got %q", res.CanonicalSeverity)
	}
}

func TestValidateReportAgainstTaxonomy_BlocksDisclaimerBypassAndUnselectedEntry(t *testing.T) {
	bcProf := &ProgramProfile{
		Platform:                  "bugcrowd",
		AllowedTaxonomyCategories: []string{"P1", "P2", "P3"},
		StrictTaxonomy:            true,
	}
	if err := bcProf.Normalize(); err != nil {
		t.Fatalf("Normalize failed: %v", err)
	}

	// 1. Report quoting an allowed P2 entry inside a "not applicable / does not satisfy" disclaimer MUST fail.
	disclaimed := strings.Join([]string{
		"> **不建议提交：超出选定 VRT 范围**",
		"| VRT 匹配 | 最接近已勾选：Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > Modify Sensitive Information(Iterable Object Identifiers)（P2）——对象标识符不可枚举，未满足 Iterable 限定 |",
	}, "\n")
	if issues := ValidateReportAgainstTaxonomy(bcProf, disclaimed); len(issues) == 0 {
		t.Fatalf("expected disclaimed taxonomy reference to fail validation")
	}

	// 2. Clean report referencing an allowed P2 entry MUST pass.
	cleanBC := strings.Join([]string{
		"# Cross-Account Profile Modification",
		"| Bugcrowd VRT | Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > Modify Sensitive Information(Iterable Object Identifiers) |",
	}, "\n")
	if issues := ValidateReportAgainstTaxonomy(bcProf, cleanBC); len(issues) != 0 {
		t.Fatalf("expected clean Bugcrowd P2 report to pass, got %v", issues)
	}

	// 3. YesWeHack report mentioning "CVSS 3.1" text without a valid parseable CVSS:3.1/... vector MUST fail.
	ywhProf := &ProgramProfile{
		Platform:                  "yeswehack",
		AllowedTaxonomyCategories: []string{"A"},
		StrictTaxonomy:            true,
	}
	_ = ywhProf.Normalize()
	fakeCVSS := strings.Join([]string{
		"# IDOR (Insecure Direct Object Reference) — CWE-639",
		"- Vulnerable Part: GET Parameter",
		"- CVSS 3.1: Medium (approx 5.3)",
	}, "\n")
	if issues := ValidateReportAgainstTaxonomy(ywhProf, fakeCVSS); len(issues) == 0 {
		t.Fatalf("expected YesWeHack report without parseable CVSS:3.1 vector to fail")
	}
}
