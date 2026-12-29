package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateBountySubmission(t *testing.T) {
	tempDir, err := os.MkdirTemp("", "bounty_test_*")
	if err != nil {
		t.Fatalf("Failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	req := BountySubmissionRequest{
		Title:            "AWS IMDSv1 Credential Exfiltration via PDF Export SSRF",
		VulnClass:        "Server-Side Request Forgery (SSRF)",
		TargetEndpoint:   "https://api.target.com/v1/export/pdf?template_url=",
		CWEID:            "CWE-918",
		CVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
		CVSSScore:        8.6,
		Severity:         "HIGH",
		TechnicalSummary: "The PDF export service fetches arbitrary external URLs without validating destination addresses. By supplying an encoded representation of the AWS metadata endpoint (http://2852039166/), the attacker can query the metadata service and harvest EC2 IAM role credentials.",
		ReproductionSteps: []string{
			"Send HTTP POST to /v1/export/pdf with template_url=http://2852039166/latest/meta-data/iam/security-credentials/",
			"Observe role name 'app-worker-role' in response.",
			"Send request to retrieve temporary security credentials.",
		},
		CurlCommand:    "curl -X POST 'https://api.target.com/v1/export/pdf' -d 'template_url=http://2852039166/latest/meta-data/iam/security-credentials/'",
		PoVPayload:     "http://2852039166/latest/meta-data/iam/security-credentials/app-worker-role",
		ExtractedProof: `{"AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "SecretAccessKey": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`,
		BusinessImpact: "Full AWS account compromise: attacker can assume the worker role and read S3 customer buckets and production databases.",
		Remediation:    "Enforce IMDSv2 (HttpTokens=required) on all EC2 instances and enforce network-level egress blocks on 169.254.169.254.",
		OutDir:         tempDir,
	}

	pkg, err := GenerateBountySubmission(req)
	if err != nil {
		t.Fatalf("GenerateBountySubmission failed: %v", err)
	}

	if pkg.Severity != "HIGH" {
		t.Errorf("Expected severity HIGH, got %s", pkg.Severity)
	}
	if pkg.CVSSScore != 8.6 {
		t.Errorf("Expected CVSS 8.6, got %f", pkg.CVSSScore)
	}
	if pkg.ChecksumSHA256 == "" {
		t.Errorf("Expected valid SHA256 checksum, got empty string")
	}

	// Verify Markdown content
	mdBytes, err := os.ReadFile(pkg.MarkdownReportPath)
	if err != nil {
		t.Fatalf("Failed to read generated markdown report: %v", err)
	}
	mdStr := string(mdBytes)

	expectedSnippets := []string{
		"AWS IMDSv1 Credential Exfiltration",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
		"CWE-918",
		"curl -X POST",
		"AKIAIOSFODNN7EXAMPLE",
		"Full AWS account compromise",
		"HttpTokens=required",
	}

	for _, snippet := range expectedSnippets {
		if !strings.Contains(mdStr, snippet) {
			t.Errorf("Markdown report missing expected snippet: %q", snippet)
		}
	}

	// Verify JSON manifest
	jsonBytes, err := os.ReadFile(pkg.JSONManifestPath)
	if err != nil {
		t.Fatalf("Failed to read generated JSON manifest: %v", err)
	}
	var manifest map[string]interface{}
	if err := json.Unmarshal(jsonBytes, &manifest); err != nil {
		t.Fatalf("JSON manifest is invalid JSON: %v", err)
	}

	meta, ok := manifest["submission_metadata"].(map[string]interface{})
	if !ok || meta["generator"] != "ARTEX-BountyHunter/2.0" {
		t.Errorf("Manifest missing valid submission_metadata")
	}
}

func TestSanitizeFilename(t *testing.T) {
	cases := []struct {
		input    string
		expected string
	}{
		{"Normal Title", "normal_title"},
		{"Critical: SQLi & RCE on /api/v1!", "critical_sqli__rce_on_apiv1"},
		{"", "report"},
	}

	for _, c := range cases {
		out := sanitizeFilename(c.input)
		if out != c.expected {
			t.Errorf("sanitizeFilename(%q) = %q, expected %q", c.input, out, c.expected)
		}
	}
}

func TestBountySubmission_DefaultOutDirZHTemplatesBackticksAndSeverities(t *testing.T) {
	// Default OutDir must not be "."
	pkgDefault, err := GenerateBountySubmission(BountySubmissionRequest{
		Title:     "ZH Info Check",
		VulnClass: "SSRF",
		Severity:  "info",
		Lang:      "zh",
	})
	if err != nil {
		t.Fatalf("GenerateBountySubmission default OutDir failed: %v", err)
	}
	t.Cleanup(func() {
		_ = os.Remove(pkgDefault.MarkdownReportPath)
		_ = os.Remove(pkgDefault.JSONManifestPath)
	})
	if filepath.Dir(pkgDefault.MarkdownReportPath) == "." {
		t.Fatalf("default OutDir must not be '.', got %q", pkgDefault.MarkdownReportPath)
	}
	if pkgDefault.Severity != "INFO" {
		t.Fatalf("expected normalized severity INFO, got %q", pkgDefault.Severity)
	}

	tmpDir := t.TempDir()
	pkg, err := GenerateBountySubmission(BountySubmissionRequest{
		Title:                "Pre-Auth Chain",
		VulnClass:            "RCE",
		TargetEndpoint:       "https://api.example.com/eval`test`",
		Severity:             "exceptional",
		Lang:                 "zh",
		CurlCommand:          "curl -d '```payload```' https://api.example.com/eval",
		PoVPayload:           "```python\nprint(1)\n```",
		ExtractedProof:       "{\"out\":\"```ok```\"}",
		DualCriteriaVerified: true,
		OutDir:               tmpDir,
	})
	if err != nil {
		t.Fatalf("GenerateBountySubmission ZH exceptional failed: %v", err)
	}
	raw, err := os.ReadFile(pkg.MarkdownReportPath)
	if err != nil {
		t.Fatal(err)
	}
	md := string(raw)
	for _, want := range []string{
		"## 漏洞元数据",
		"超危(exceptional)",
		"双重准则验证通过",
		"````bash",
		"````text",
		"````json",
		"`` https://api.example.com/eval`test` ``",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("ZH bounty report missing %q:\n%s", want, md)
		}
	}
}
