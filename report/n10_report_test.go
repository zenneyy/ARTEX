package report

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestN10_SeverityNormalizationAndBountyClassTemplates(t *testing.T) {
	now := time.Now().UTC()
	items := []*db.DBFinding{
		{Name: "low", Severity: "LOW", CreatedAt: now},
		{Name: "crit", Severity: "CRITICAL ", CreatedAt: now},
		{Name: "med", Severity: "Medium", CreatedAt: now},
		{Name: "high", Severity: "high", CreatedAt: now},
	}
	sortFindingsForExport(items)

	got := []string{items[0].Name, items[1].Name, items[2].Name, items[3].Name}
	want := []string{"crit", "high", "med", "low"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("sorted severity order[%d] = %q, want %q (all=%v)", i, got[i], want[i], got)
		}
	}

	pkg, err := GenerateBountySubmission(BountySubmissionRequest{
		Title:          "SQL Injection in Login",
		VulnClass:      "SQL_INJECTION",
		TargetEndpoint: "https://example.com/login",
		OutDir:         t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(pkg.MarkdownReportPath)
	if err != nil {
		t.Fatal(err)
	}
	md := string(raw)
	if !strings.Contains(md, "parameterized queries") {
		t.Fatalf("expected SQLi remediation guidance, got:\n%s", md)
	}
	if strings.Contains(md, "internal resources") || strings.Contains(md, "cloud IAM") {
		t.Fatalf("unexpected generic SSRF boilerplate in SQLi report:\n%s", md)
	}
}
