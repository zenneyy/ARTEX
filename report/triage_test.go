package report

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestCleanFindingBodyRemovesScorecardMarkersAndRawEvidence(t *testing.T) {
	f := &db.DBFinding{
		ID:         77,
		Name:       "Unauthenticated User Profile IDOR",
		VulnClass:  "IDOR",
		Severity:   "medium",
		Summary:    "raw fallback summary should not repeat when f.Report is populated",
		Evidence:   "RAW_EVIDENCE_MARKER_DO_NOT_LEAK\npovverify:77:abcdef01:confirmed",
		ReportLang: db.ReportLangEN,
		Report: `## Triage Scorecard & Classification

| Field | Value |
| --- | --- |
| Severity | P3 |

## Executive Summary

The endpoint exposes arbitrary profiles without authentication.

## Target Scope & Preconditions

- **Target URL:** https://example.com/api/profile

## Proof of Concept

` + "```bash\ncurl -s https://example.com/api/profile?id=2\n```" + `

## Step-by-Step Reproduction

1. Request id=2 anonymously.

## Evidence & Annotated Traffic Artifacts

- Signed Verification Marker: povverify:77:abcdef0123:confirmed
![Response Screenshot](artifact:7)

## Verified Security Impact

Exposes user profile attributes across accounts.

## Root Cause Analysis

Missing authorization check, plus any sibling endpoints merged under root_cause_key=idor_profile.

## Remediation Guidance

Enforce session ownership checks on the lookup handler.

## Verification, Retests & Scope Notes

- Triage status: pending`,
	}

	out := SingleFindingMarkdownWithOptions(f, time.Now(), RenderOptions{
		Lang:           db.ReportLangEN,
		ProgramProfile: &db.ProgramProfile{Platform: "bugcrowd", ReportLanguage: db.ReportLangEN},
		ArtifactNames:  map[int64]string{7: "profile_leak.png"},
	})

	if !strings.HasPrefix(out, "## Executive Summary") {
		t.Fatalf("expected clean report to start directly at ## Executive Summary, got:\n%s", out)
	}
	for _, forbidden := range []string{
		"Triage Scorecard",
		"Signed Verification Marker",
		"povverify:",
		"artifact:7",
		"root_cause_key",
		"Verification, Retests",
		"RAW_EVIDENCE_MARKER_DO_NOT_LEAK",
	} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("clean report leaked forbidden string %q:\n%s", forbidden, out)
		}
	}
	if !strings.Contains(out, "![Response Screenshot](profile_leak.png)") {
		t.Fatalf("expected artifact:7 to resolve to profile_leak.png, got:\n%s", out)
	}
	if !strings.Contains(out, "sharing the same root cause") {
		t.Fatalf("expected normalized root-cause wording, got:\n%s", out)
	}
}

func TestBilingualExportsENAndZH(t *testing.T) {
	now := time.Now().UTC()
	ppEN := &db.ProgramProfile{Platform: "bugcrowd", ReportLanguage: db.ReportLangEN}
	f := &db.DBFinding{
		ID:             88,
		VulnClass:      "IDOR",
		Name:           "Cross-Account Draft Read",
		Severity:       "medium",
		Status:         "confirmed",
		TargetEndpoint: "https://api.example.com/v1/drafts/44",
		HTTPMethod:     "GET",
		Parameter:      "draft_id",
		ReportLang:     db.ReportLangEN,
		Report:         "## Executive Summary\n\nAllows reading arbitrary drafts.\n\n## Step-by-Step Reproduction\n\n1. Request draft 44.\n\n## Remediation Guidance\n\nCheck ownership.",
		CreatedAt:      now,
	}

	mdEN := Markdown(Input{
		Title:          "Example Bounty Program",
		Goal:           "Assess API authorization boundaries",
		GeneratedAt:    now,
		AssetCounts:    map[string]int{"endpoint": 5},
		DBFindings:     []*db.DBFinding{f},
		ProgramProfile: ppEN,
		Lang:           db.ReportLangEN,
	})
	if !strings.Contains(mdEN, "# Security Assessment Report") || !strings.Contains(mdEN, "Confirmed Findings") {
		t.Fatalf("expected English Markdown task report headers, got:\n%s", mdEN)
	}

	htmlEN := string(BuildTaskHTML(TaskDocxInput{
		Title:          "Example Bounty Program",
		GeneratedAt:    now,
		Findings:       []*db.DBFinding{f},
		ProgramProfile: ppEN,
		Lang:           db.ReportLangEN,
	}))
	if !strings.Contains(htmlEN, `<html lang="en">`) || !strings.Contains(htmlEN, "Total Findings") {
		t.Fatalf("expected English HTML report chrome")
	}

	var buf bytes.Buffer
	docx := BuildTaskDocx(TaskDocxInput{
		Title:          "Example Program",
		GeneratedAt:    now,
		Findings:       []*db.DBFinding{f},
		ProgramProfile: ppEN,
		Lang:           db.ReportLangEN,
	})
	if err := docx.Encode(&buf); err != nil {
		t.Fatalf("DOCX encode failed: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("DOCX zip invalid: %v", err)
	}
	for _, zf := range zr.File {
		if zf.Name == "word/document.xml" {
			rc, _ := zf.Open()
			var xb bytes.Buffer
			_, _ = xb.ReadFrom(rc)
			rc.Close()
			xmlStr := xb.String()
			if strings.Contains(xmlStr, "POJUN") {
				t.Fatalf("DOCX methodology still mentions legacy POJUN brand")
			}
			if !strings.Contains(xmlStr, "1. Assessment Overview") || !strings.Contains(xmlStr, "ARTEX autonomous testing platform") {
				t.Fatalf("expected English DOCX sections and ARTEX methodology")
			}
		}
	}
}
