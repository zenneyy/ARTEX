package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func TestFindingFromDBIncludesStructuredTriageMetadata(t *testing.T) {
	now := time.Now().UTC()
	tid := int64(12)
	f := &db.DBFinding{
		ID:                   901,
		TaskID:               &tid,
		VulnClass:            "IDOR",
		Name:                 "Unauthenticated Profile Read via GLOBElookup",
		Severity:             "medium",
		Status:               "confirmed",
		Summary:              "Cross-account profile read via q parameter.",
		Evidence:             "GET /GLOBE/GLOBElookup?q=113087630",
		Report:               "## Executive Summary\n\nClean EN body.\n\n## Step-by-Step Reproduction\n\n1. Run curl.\n\n## Remediation Guidance\n\nAdd auth.",
		CVSSVector:           "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		CVSSScore:            5.3,
		CWEID:                "CWE-639",
		TaxonomyEntry:        "Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > View Sensitive Information(Iterable Object Identifiers) [variant]",
		TargetEndpoint:       "https://vis.globe.gov/GLOBE/GLOBElookup",
		HTTPMethod:           "GET",
		Parameter:            "q",
		VulnerablePart:       "API Endpoint",
		Preconditions:        "None (unauthenticated)",
		VerificationStrategy: "replay_diff",
		AuditVerdict:         "pass",
		TriageReason:         "Calibrated to P3/C:L across multiple user_id records.",
		ReportLang:           db.ReportLangEN,
		CreatedAt:            now,
	}

	dto := findingFromDB(f, map[int64]*db.Asset{})
	raw, err := json.Marshal(dto)
	if err != nil {
		t.Fatalf("json.Marshal(FindingDTO) failed: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal failed: %v", err)
	}
	wantFields := map[string]string{
		"cvss_vector":     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
		"cwe_id":          "CWE-639",
		"vulnerable_part": "API Endpoint",
		"target_endpoint": "https://vis.globe.gov/GLOBE/GLOBElookup",
		"http_method":     "GET",
		"parameter":       "q",
		"preconditions":   "None (unauthenticated)",
		"audit_verdict":   "pass",
		"report_lang":     "en",
	}
	for k, want := range wantFields {
		if got, _ := decoded[k].(string); got != want {
			t.Fatalf("FindingDTO.%s = %q, want %q", k, got, want)
		}
	}
	if score, _ := decoded["cvss_score"].(float64); score != 5.3 {
		t.Fatalf("FindingDTO.cvss_score = %v, want 5.3", decoded["cvss_score"])
	}
}

func TestWriteFindingsEvidenceZipWithOptionsCleanEN(t *testing.T) {
	now := time.Now().UTC()
	f := &db.DBFinding{
		ID:         33,
		VulnClass:  "IDOR",
		Name:       "Cross-Account Profile IDOR",
		Severity:   "medium",
		Evidence:   "RAW_SHOULD_NOT_APPEND",
		ReportLang: db.ReportLangEN,
		Report: `## Triage Scorecard & Classification
| Field | Value |
|---|---|

## Executive Summary

Allows cross-account reads.

## Target Scope & Preconditions

- **Target URL:** https://api.example.com/v1/users/{id}

## Proof of Concept

` + "```bash\ncurl -s https://api.example.com/v1/users/2\n```" + `

## Step-by-Step Reproduction

1. Request /v1/users/2 then /v1/users/3.

## Evidence & Annotated Traffic Artifacts

![capture](artifact:99)

## Verified Security Impact

Discloses account records across tenants.

## Root Cause Analysis

Missing authorization check, plus any sibling endpoints merged under root_cause_key=idor_users.

## Remediation Guidance

Enforce object ownership validation.`,
		CreatedAt: now,
	}

	var buf bytes.Buffer
	err := writeFindingsEvidenceZipWithOptions(&buf, []*db.DBFinding{f}, t.TempDir(), now, report.RenderOptions{
		Lang:           db.ReportLangEN,
		ProgramProfile: &db.ProgramProfile{Platform: "bugcrowd", ReportLanguage: db.ReportLangEN},
		ArtifactNames:  map[int64]string{99: "cross_account_response.png"},
	})
	if err != nil {
		t.Fatalf("writeFindingsEvidenceZipWithOptions failed: %v", err)
	}

	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("zip.NewReader failed: %v", err)
	}
	if len(zr.File) == 0 {
		t.Fatalf("expected at least 1 markdown file in zip")
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		t.Fatalf("open zip entry failed: %v", err)
	}
	defer rc.Close()
	var entry bytes.Buffer
	_, _ = entry.ReadFrom(rc)
	md := entry.String()
	if !strings.HasPrefix(md, "## Executive Summary") {
		t.Fatalf("expected zip markdown to start at ## Executive Summary, got:\n%s", md)
	}
	for _, bad := range []string{"Triage Scorecard", "RAW_SHOULD_NOT_APPEND", "artifact:99", "root_cause_key"} {
		if strings.Contains(md, bad) {
			t.Fatalf("zip entry leaked %q:\n%s", bad, md)
		}
	}
	if !strings.Contains(md, "![capture](cross_account_response.png)") {
		t.Fatalf("expected artifact:99 -> cross_account_response.png in zip entry")
	}
}

func TestRegenerateFindingReportRouteBadID(t *testing.T) {
	s := &Server{}
	req := httptest.NewRequest(http.MethodPost, "/api/findings/abc/report/regenerate", strings.NewReader(`{"lang":"en"}`))
	req.SetPathValue("id", "abc")
	rec := httptest.NewRecorder()
	s.regenerateFindingReport(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-numeric finding id, got %d", rec.Code)
	}
}

func TestTaskTestWindowForLang(t *testing.T) {
	openTask := &Task{FirstRunAt: 1700000000}
	if got := taskTestWindowForLang(openTask, db.ReportLangEN); !strings.Contains(got, "onward") || strings.Contains(got, "起") {
		t.Fatalf("EN open window unexpected: %q", got)
	}
	if got := taskTestWindowForLang(openTask, db.ReportLangZH); !strings.Contains(got, "起") {
		t.Fatalf("ZH open window unexpected: %q", got)
	}
	closedTask := &Task{FirstRunAt: 1700000000, CompletedAt: 1700003600}
	if got := taskTestWindowForLang(closedTask, db.ReportLangEN); !strings.Contains(got, " ~ ") {
		t.Fatalf("closed window unexpected: %q", got)
	}
}
