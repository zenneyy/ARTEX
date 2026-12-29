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

func TestDocxPreservesArtifactImagesAndStripSectionsFenceSafe(t *testing.T) {
	// 1x1 PNG
	pngBytes := []byte{
		0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d,
		0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
		0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53, 0xde, 0x00, 0x00, 0x00,
		0x0c, 0x49, 0x44, 0x41, 0x54, 0x08, 0xd7, 0x63, 0xf8, 0xcf, 0xc0, 0x00,
		0x00, 0x03, 0x01, 0x01, 0x00, 0x18, 0xdd, 0x8d, 0xb0, 0x00, 0x00, 0x00,
		0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
	}

	f := &db.DBFinding{
		ID:         91,
		Name:       "Embedded Artifact & Fence Test",
		VulnClass:  "IDOR",
		Severity:   "high",
		ReportLang: db.ReportLangEN,
		Report: "## Triage Scorecard\n\nScorecard line\n\n```\n## Inside Fence Should Not Break\n```\n\n##\nNext Heading After Bare H2\n\n## Executive Summary\n\n" +
			"```markdown\n## Triage Scorecard\nKeep this fenced example\n```\n\n" +
			"![Proof Capture](artifact:7)\n![Missing Capture](artifact:99)\n",
	}

	calledID := int64(0)
	var buf bytes.Buffer
	doc := BuildFindingDocx(FindingDocxInput{
		Finding:       f,
		GeneratedAt:   time.Now().UTC(),
		ArtifactNames: map[int64]string{7: "proof.png", 99: "missing.png"},
		Lang:          db.ReportLangEN,
		ArtifactImage: func(id int64) ([]byte, string, bool) {
			if id == 7 {
				calledID = id
				return pngBytes, "Auth Bypass Proof", true
			}
			return nil, "", false
		},
	})
	if err := doc.Encode(&buf); err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	if calledID != 7 {
		t.Fatalf("expected ArtifactImage(7) to be called even when ArtifactNames is set, got %d", calledID)
	}

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, zf := range zr.File {
		rc, _ := zf.Open()
		var b bytes.Buffer
		_, _ = b.ReadFrom(rc)
		rc.Close()
		files[zf.Name] = b.String()
	}
	if _, ok := files["word/media/image1.png"]; !ok {
		t.Fatal("expected embedded screenshot word/media/image1.png in DOCX")
	}
	docXML := files["word/document.xml"]
	for _, want := range []string{
		"Figure 1: Auth Bypass Proof",
		"Next Heading After Bare H2",
		"Keep this fenced example",
		"(Evidence image: Missing Capture — attachment missing or non-embeddable)",
	} {
		if !strings.Contains(docXML, want) {
			t.Fatalf("document.xml missing %q", want)
		}
	}
	if strings.Contains(docXML, "Scorecard line") {
		t.Fatal("Scorecard section was not stripped")
	}

	// Verify ImpactHeading sanitizes f.Summary when f.Report is empty.
	fFallback := &db.DBFinding{
		ID:         92,
		Name:       "Fallback Sanitize",
		VulnClass:  "SQLi",
		Severity:   "high",
		Summary:    "[Taxonomy: CWE-89]\nReal impact prose.\n- Marker: povverify:92:deadbeef01:confirmed",
		ReportLang: db.ReportLangEN,
	}
	cleanFallback := RenderCleanFindingBody(fFallback, nil, db.ReportLangEN)
	if strings.Contains(cleanFallback, "[Taxonomy:") || strings.Contains(cleanFallback, "povverify:") {
		t.Fatalf("ImpactHeading leaked unsanitized summary markers:\n%s", cleanFallback)
	}
}
