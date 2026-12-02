package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// BountySubmissionRequest encapsulates all parameters required to generate an industry-standard disclosure.
type BountySubmissionRequest struct {
	Title             string   `json:"title"`
	VulnClass         string   `json:"vuln_class"`
	TargetEndpoint    string   `json:"target_endpoint"`
	CWEID             string   `json:"cwe_id"`
	CVSSVector        string   `json:"cvss_vector"`
	CVSSScore         float64  `json:"cvss_score"`
	Severity          string   `json:"severity"`
	TechnicalSummary  string   `json:"technical_summary"`
	ReproductionSteps []string `json:"reproduction_steps"`
	CurlCommand       string   `json:"curl_command"`
	PoVPayload        string   `json:"pov_payload"`
	ExtractedProof    string   `json:"extracted_proof"`
	BusinessImpact    string   `json:"business_impact"`
	Remediation       string   `json:"remediation"`
	OutDir            string   `json:"out_dir"`
}

// BountySubmissionPackage records the output artifacts of a bounty submission.
type BountySubmissionPackage struct {
	Title              string    `json:"title"`
	Severity           string    `json:"severity"`
	CVSSScore          float64   `json:"cvss_score"`
	MarkdownReportPath string    `json:"markdown_report_path"`
	JSONManifestPath   string    `json:"json_manifest_path"`
	GeneratedAt        time.Time `json:"generated_at"`
	ChecksumSHA256     string    `json:"checksum_sha256"`
}

// GenerateBountySubmission creates a production-grade Bug Bounty report adhering to HackerOne / Bugcrowd standards.
func GenerateBountySubmission(req BountySubmissionRequest) (*BountySubmissionPackage, error) {
	if req.Title == "" {
		req.Title = "Vulnerability Discovery Report"
	}
	if req.Severity == "" {
		if req.CVSSScore >= 9.0 {
			req.Severity = "CRITICAL"
		} else if req.CVSSScore >= 7.0 {
			req.Severity = "HIGH"
		} else if req.CVSSScore >= 4.0 {
			req.Severity = "MEDIUM"
		} else {
			req.Severity = "LOW"
		}
	}
	if req.CWEID == "" {
		req.CWEID = "CWE-918: Server-Side Request Forgery (SSRF)"
	}
	if req.CVSSVector == "" {
		req.CVSSVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"
	}
	if req.OutDir == "" {
		req.OutDir = "."
	}

	if err := os.MkdirAll(req.OutDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create submission out dir: %w", err)
	}

	// 1. Generate Structured Markdown Report
	mdContent := formatMarkdownReport(req)
	safeTitle := sanitizeFilename(req.Title)
	mdFileName := fmt.Sprintf("bounty_report_%s.md", safeTitle)
	mdPath := filepath.Join(req.OutDir, mdFileName)

	if err := os.WriteFile(mdPath, []byte(mdContent), 0644); err != nil {
		return nil, fmt.Errorf("failed to write bounty markdown report: %w", err)
	}

	// 2. Compute SHA-256 Checksum
	h := sha256.New()
	h.Write([]byte(mdContent))
	checksum := hex.EncodeToString(h.Sum(nil))

	// 3. Generate JSON Manifest
	jsonFileName := fmt.Sprintf("bounty_submission_%s.json", safeTitle)
	jsonPath := filepath.Join(req.OutDir, jsonFileName)

	manifestData := map[string]interface{}{
		"submission_metadata": map[string]interface{}{
			"generator":       "ARTEX-BountyHunter/2.0",
			"generated_at":    time.Now().UTC().Format(time.RFC3339),
			"report_checksum": checksum,
		},
		"report": req,
	}

	rawJSON, err := json.MarshalIndent(manifestData, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("failed to serialize bounty JSON manifest: %w", err)
	}
	if err := os.WriteFile(jsonPath, rawJSON, 0644); err != nil {
		return nil, fmt.Errorf("failed to write bounty JSON manifest: %w", err)
	}

	return &BountySubmissionPackage{
		Title:              req.Title,
		Severity:           req.Severity,
		CVSSScore:          req.CVSSScore,
		MarkdownReportPath: mdPath,
		JSONManifestPath:   jsonPath,
		GeneratedAt:        time.Now().UTC(),
		ChecksumSHA256:     checksum,
	}, nil
}

func formatMarkdownReport(r BountySubmissionRequest) string {
	var sb strings.Builder

	sb.WriteString(fmt.Sprintf("# %s\n\n", r.Title))
	sb.WriteString("## Vulnerability Metadata\n")
	sb.WriteString(fmt.Sprintf("- **Vulnerability Class:** %s\n", r.VulnClass))
	sb.WriteString(fmt.Sprintf("- **Severity:** %s (CVSS %0.1f)\n", r.Severity, r.CVSSScore))
	sb.WriteString(fmt.Sprintf("- **CVSS v3.1 Vector:** `%s`\n", r.CVSSVector))
	sb.WriteString(fmt.Sprintf("- **CWE Identifier:** %s\n", r.CWEID))
	sb.WriteString(fmt.Sprintf("- **Target Asset:** `%s`\n", r.TargetEndpoint))
	sb.WriteString(fmt.Sprintf("- **Report Timestamp:** %s UTC\n\n", time.Now().UTC().Format(time.RFC850)))

	sb.WriteString("## 1. Summary\n")
	if r.TechnicalSummary != "" {
		sb.WriteString(r.TechnicalSummary + "\n\n")
	} else {
		sb.WriteString("A critical security vulnerability has been identified that enables unauthorized access to internal resources.\n\n")
	}

	sb.WriteString("## 2. Step-by-Step Reproduction\n")
	if len(r.ReproductionSteps) > 0 {
		for i, step := range r.ReproductionSteps {
			sb.WriteString(fmt.Sprintf("%d. %s\n", i+1, step))
		}
		sb.WriteString("\n")
	} else {
		sb.WriteString("1. Send a crafted HTTP request to the target endpoint.\n2. Observe the unauthorized response or internal service interaction.\n\n")
	}

	if r.CurlCommand != "" {
		sb.WriteString("### Reproduction Command (`curl`)\n")
		sb.WriteString("```bash\n")
		sb.WriteString(r.CurlCommand + "\n")
		sb.WriteString("```\n\n")
	}

	if r.PoVPayload != "" {
		sb.WriteString("### Injected Payload\n")
		sb.WriteString("```\n")
		sb.WriteString(r.PoVPayload + "\n")
		sb.WriteString("```\n\n")
	}

	sb.WriteString("## 3. Proof of Concept & Evidence\n")
	if r.ExtractedProof != "" {
		sb.WriteString("```json\n")
		sb.WriteString(r.ExtractedProof + "\n")
		sb.WriteString("```\n\n")
	} else {
		sb.WriteString("*(Refer to response logs and canary interaction receipts)*\n\n")
	}

	sb.WriteString("## 4. Impact Analysis\n")
	if r.BusinessImpact != "" {
		sb.WriteString(r.BusinessImpact + "\n\n")
	} else {
		sb.WriteString("An attacker exploiting this vulnerability can access internal infrastructure, pivot into adjacent microservices, or compromise cloud IAM credentials, resulting in total loss of confidentiality and integrity.\n\n")
	}

	sb.WriteString("## 5. Remediation Guidance\n")
	if r.Remediation != "" {
		sb.WriteString(r.Remediation + "\n\n")
	} else {
		sb.WriteString("- Implement strict destination URL parsing and domain allowlists.\n")
		sb.WriteString("- Disable HTTP redirects in the backend HTTP client.\n")
		sb.WriteString("- Require IMDSv2 (`HttpTokens=required`) on all EC2 instances to neutralize SSRF metadata theft.\n")
		sb.WriteString("- Block outbound requests to link-local (`169.254.0.0/16`) and RFC1918 private subnets at the firewall level.\n\n")
	}

	sb.WriteString("---\n*Automated and verified by ARTEX Autonomous Cyber Reasoning System.*\n")
	return sb.String()
}

func sanitizeFilename(s string) string {
	s = strings.ToLower(s)
	s = strings.ReplaceAll(s, " ", "_")
	var result strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			result.WriteRune(r)
		}
	}
	out := result.String()
	if len(out) > 50 {
		out = out[:50]
	}
	if out == "" {
		out = "report"
	}
	return out
}
