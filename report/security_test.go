package report

import (
	"os"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestPhase4_BountySubmission_NoUnprovenSSRFBoilerplate(t *testing.T) {
	pkg, err := GenerateBountySubmission(BountySubmissionRequest{
		Title:     "SQL Injection in search",
		VulnClass: "SQL_INJECTION",
		OutDir:    t.TempDir(),
	})
	if err != nil {
		t.Fatalf("GenerateBountySubmission err: %v", err)
	}
	raw, err := os.ReadFile(pkg.MarkdownReportPath)
	if err != nil {
		t.Fatalf("read md: %v", err)
	}
	md := string(raw)
	if strings.Contains(md, "CWE-918") || strings.Contains(md, "IMDSv2") {
		t.Fatalf("non-SSRF report included hardcoded CWE-918 / EC2 IMDSv2 boilerplate:\n%s", md)
	}
}

func TestPhase5_FindingsCSV_NeutralizesFormulaInjection(t *testing.T) {
	csvBytes := FindingsCSV([]*db.DBFinding{
		{
			ID:              1,
			Name:            "=CMD|'/C calc'!A0",
			VulnClass:       "+SUM(1,1)",
			Severity:        "high",
			Status:          "confirmed",
			TaskDescription: "@HYPERLINK(\"http://evil\",\"click\")",
			Summary:         "-2+3",
			CreatedAt:       time.Unix(1700000000, 0).UTC(),
		},
	})
	out := string(csvBytes)
	for _, needle := range []string{"'=CMD", "'+SUM", "'@HYPERLINK", "'-2+3"} {
		if !strings.Contains(out, needle) {
			t.Fatalf("expected formula-neutralized token %q in CSV:\n%s", needle, out)
		}
	}
}

func TestFindingFilename_UTF8SafeTruncation(t *testing.T) {
	longCJK := strings.Repeat("漏洞", 50)
	got := FindingFilename(&db.DBFinding{
		ID:       42,
		Severity: "critical",
		Name:     longCJK,
	})
	if !strings.HasSuffix(got, ".md") {
		t.Fatalf("expected .md suffix, got %q", got)
	}
	stem := strings.TrimSuffix(got, ".md")
	if len(stem) > 120 {
		t.Fatalf("expected stem <= 120 bytes, got %d bytes: %q", len(stem), stem)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("expected valid UTF-8 filename, got %q", got)
	}
}
