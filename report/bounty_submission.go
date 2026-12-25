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

	"github.com/Autumn-27/artex/db"
)

// BountySubmissionRequest encapsulates all parameters required to generate an industry-standard disclosure.
type BountySubmissionRequest struct {
	Title                string   `json:"title"`
	VulnClass            string   `json:"vuln_class"`
	TargetEndpoint       string   `json:"target_endpoint"`
	CWEID                string   `json:"cwe_id"`
	CVSSVector           string   `json:"cvss_vector"`
	CVSSScore            float64  `json:"cvss_score"`
	Severity             string   `json:"severity"`
	Lang                 string   `json:"lang,omitempty"`
	Preconditions        string   `json:"preconditions,omitempty"`
	TechnicalSummary     string   `json:"technical_summary"`
	ReproductionSteps    []string `json:"reproduction_steps"`
	CurlCommand          string   `json:"curl_command"`
	PoVPayload           string   `json:"pov_payload"`
	ExtractedProof       string   `json:"extracted_proof"`
	BusinessImpact       string   `json:"business_impact"`
	RootCause            string   `json:"root_cause,omitempty"`
	Remediation          string   `json:"remediation"`
	ExploitChain         []string `json:"exploit_chain,omitempty"`
	DualCriteriaVerified bool     `json:"dual_criteria_verified,omitempty"`
	OutDir               string   `json:"out_dir"`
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
		req.CWEID = "N/A (unclassified)"
	}
	if req.CVSSVector == "" {
		req.CVSSVector = "N/A (not computed)"
	}
	if req.OutDir == "" {
		req.OutDir = "."
	}

	if err := os.MkdirAll(req.OutDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create submission out dir: %w", err)
	}

	mdContent := formatMarkdownReport(req)
	safeTitle := sanitizeFilename(req.Title)
	mdFileName := fmt.Sprintf("bounty_report_%s.md", safeTitle)
	mdPath := filepath.Join(req.OutDir, mdFileName)

	if err := os.WriteFile(mdPath, []byte(mdContent), 0644); err != nil {
		return nil, fmt.Errorf("failed to write bounty markdown report: %w", err)
	}

	h := sha256.New()
	h.Write([]byte(mdContent))
	checksum := hex.EncodeToString(h.Sum(nil))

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
	lang := db.ReportLangEN
	if norm, ok := db.NormalizeReportLanguage(r.Lang); ok && norm != "" {
		lang = norm
	}
	lp := getLangPack(lang)

	var sb strings.Builder
	fmt.Fprintf(&sb, "# %s\n\n", r.Title)
	if lang == db.ReportLangEN {
		sb.WriteString("## Vulnerability Metadata\n")
		sb.WriteString(fmt.Sprintf("- **Vulnerability Class:** %s\n", r.VulnClass))
		sb.WriteString(fmt.Sprintf("- **Severity:** %s (CVSS %0.1f)\n", r.Severity, r.CVSSScore))
		sb.WriteString(fmt.Sprintf("- **CVSS v3.1 Vector:** `%s`\n", r.CVSSVector))
		sb.WriteString(fmt.Sprintf("- **CWE Identifier:** %s\n", r.CWEID))
		sb.WriteString(fmt.Sprintf("- **Target Asset:** `%s`\n", r.TargetEndpoint))
		sb.WriteString(fmt.Sprintf("- **Report Timestamp:** %s\n\n", time.Now().UTC().Format(time.RFC850)))
	} else {
		sb.WriteString("## 漏洞元数据\n")
		sb.WriteString(fmt.Sprintf("- **漏洞类别:** %s\n", r.VulnClass))
		sb.WriteString(fmt.Sprintf("- **严重等级:** %s (CVSS %0.1f)\n", r.Severity, r.CVSSScore))
		sb.WriteString(fmt.Sprintf("- **CVSS v3.1 向量:** `%s`\n", r.CVSSVector))
		sb.WriteString(fmt.Sprintf("- **CWE 编号:** %s\n", r.CWEID))
		sb.WriteString(fmt.Sprintf("- **目标端点:** `%s`\n", r.TargetEndpoint))
		sb.WriteString(fmt.Sprintf("- **报告时间:** %s\n\n", time.Now().UTC().Format(time.RFC850)))
	}

	sb.WriteString(lp.ExecSummaryHeading + "\n\n")
	if r.TechnicalSummary != "" {
		sb.WriteString(r.TechnicalSummary + "\n\n")
	} else {
		sb.WriteString(classDefaultSummary(r.VulnClass, r.TargetEndpoint) + "\n\n")
	}

	sb.WriteString(lp.TargetScopeHeading + "\n\n")
	fmt.Fprintf(&sb, "- **%s:** `%s`\n", lp.TargetLabel, nz(r.TargetEndpoint, "N/A"))
	fmt.Fprintf(&sb, "- **%s:** %s\n\n", lp.PreconditionsLabel, nz(r.Preconditions, lp.None))

	if len(r.ExploitChain) > 0 || r.CurlCommand != "" || r.PoVPayload != "" {
		sb.WriteString(lp.PoCHeading + "\n\n")
		for i, hop := range r.ExploitChain {
			sb.WriteString(fmt.Sprintf("%d. %s\n", i+1, hop))
		}
		if len(r.ExploitChain) > 0 {
			sb.WriteString("\n")
		}
		if r.CurlCommand != "" {
			sb.WriteString("```bash\n" + r.CurlCommand + "\n```\n\n")
		}
		if r.PoVPayload != "" {
			sb.WriteString("```text\n" + r.PoVPayload + "\n```\n\n")
		}
	}

	sb.WriteString(lp.ReproHeading + "\n\n")
	if len(r.ReproductionSteps) > 0 {
		for i, step := range r.ReproductionSteps {
			sb.WriteString(fmt.Sprintf("%d. %s\n", i+1, step))
		}
		sb.WriteString("\n")
	} else {
		sb.WriteString(classDefaultReproduction(r.VulnClass) + "\n\n")
	}

	sb.WriteString(lp.EvidenceHeading + "\n\n")
	if r.ExtractedProof != "" {
		sb.WriteString("```json\n" + r.ExtractedProof + "\n```\n\n")
	} else if lang == db.ReportLangEN {
		sb.WriteString("*(Refer to attached request/response captures.)*\n\n")
	} else {
		sb.WriteString("*（完整请求与响应报文见附带证据片段。）*\n\n")
	}

	sb.WriteString(lp.ImpactHeading + "\n\n")
	if r.BusinessImpact != "" {
		sb.WriteString(r.BusinessImpact + "\n\n")
	} else {
		sb.WriteString(classDefaultImpactFallback(r.VulnClass, lang) + "\n\n")
	}

	sb.WriteString(lp.RootCauseHeading + "\n\n")
	if strings.TrimSpace(r.RootCause) != "" {
		sb.WriteString(strings.TrimSpace(r.RootCause) + "\n\n")
	} else if lang == db.ReportLangEN {
		sb.WriteString("The endpoint lacked strict server-side validation and authorization enforcement for untrusted input across this handler and any affected sibling endpoints sharing the same root cause.\n\n")
	} else {
		sb.WriteString("受影响接口在处理用户输入或对象引用时缺少严格的服务端校验与权限校验；排查时需一并覆盖存在相同根因的其他受影响端点。\n\n")
	}

	sb.WriteString(lp.RemediationHeading + "\n\n")
	if r.Remediation != "" {
		sb.WriteString(r.Remediation + "\n\n")
	} else {
		sb.WriteString(classDefaultRemediationFallback(r.VulnClass, lang) + "\n\n")
	}
	return sb.String()
}

func classDefaultSummary(vulnClass, target string) string {
	vc := strings.ToLower(vulnClass)
	ep := target
	if ep == "" {
		ep = "the affected endpoint/component"
	}
	switch {
	case strings.Contains(vc, "sql"):
		return fmt.Sprintf("An SQL Injection vulnerability was identified at `%s`, allowing untrusted input to alter backend database queries.", ep)
	case strings.Contains(vc, "xss"):
		return fmt.Sprintf("A Cross-Site Scripting (XSS) vulnerability was identified at `%s`, allowing execution of attacker-controlled JavaScript in victim browsers.", ep)
	case strings.Contains(vc, "rce"), strings.Contains(vc, "command"), strings.Contains(vc, "ssti"):
		return fmt.Sprintf("A Remote Code/Command Execution vulnerability (%s) was identified at `%s`, allowing arbitrary execution on the application host.", vulnClass, ep)
	case strings.Contains(vc, "idor"), strings.Contains(vc, "bola"), strings.Contains(vc, "auth"), strings.Contains(vc, "jwt"):
		return fmt.Sprintf("An Authorization / Authentication Bypass vulnerability (%s) was identified at `%s`, allowing unauthorized access or privilege escalation.", vulnClass, ep)
	case strings.Contains(vc, "traversal"), strings.Contains(vc, "lfi"):
		return fmt.Sprintf("A Path Traversal / Arbitrary File Read vulnerability was identified at `%s`, allowing access to files outside the intended web root.", ep)
	case strings.Contains(vc, "memory"), strings.Contains(vc, "overflow"), strings.Contains(vc, "uaf"), strings.Contains(vc, "heap"), strings.Contains(vc, "stack"):
		return fmt.Sprintf("A Memory Corruption vulnerability (%s) was identified in `%s`, enabling crash or control-flow hijacking via crafted binary input.", vulnClass, ep)
	case strings.Contains(vc, "ssrf"):
		return fmt.Sprintf("A Server-Side Request Forgery (SSRF) vulnerability was identified at `%s`, enabling unauthorized access to internal resources.", ep)
	default:
		return fmt.Sprintf("A verified security vulnerability (%s) was identified at `%s`.", vulnClass, ep)
	}
}

func classDefaultReproduction(vulnClass string) string {
	vc := strings.ToLower(vulnClass)
	switch {
	case strings.Contains(vc, "sql"):
		return "1. Submit the SQL injection payload in the vulnerable parameter.\n2. Observe database error leakage, boolean differential, or deterministic blind delay."
	case strings.Contains(vc, "xss"):
		return "1. Navigate to or submit the payload into the reflected/DOM sink parameter.\n2. Observe unescaped script execution in the rendered browser context."
	case strings.Contains(vc, "rce"), strings.Contains(vc, "command"), strings.Contains(vc, "ssti"):
		return "1. Deliver the command/template injection payload to the target input.\n2. Observe controlled expression evaluation or out-of-band execution proof."
	case strings.Contains(vc, "idor"), strings.Contains(vc, "bola"), strings.Contains(vc, "auth"):
		return "1. Replay the owner-scoped request using a lower-privilege or forged session token.\n2. Observe unauthorized 2xx access to protected state or data."
	case strings.Contains(vc, "memory"), strings.Contains(vc, "overflow"), strings.Contains(vc, "uaf"):
		return "1. Supply the malformed binary input to the target harness/executable.\n2. Observe deterministic sanitizer fault or controlled crash."
	default:
		return "1. Send a crafted request or input to the target endpoint/component.\n2. Observe the verified security policy violation."
	}
}

func classDefaultImpact(vulnClass string) string {
	vc := strings.ToLower(vulnClass)
	switch {
	case strings.Contains(vc, "sql"):
		return "An attacker exploiting this flaw can extract sensitive database records, tamper with stored integrity, or escalate privileges depending on DB permissions."
	case strings.Contains(vc, "xss"):
		return "An attacker can execute arbitrary JavaScript in victims' sessions to hijack tokens, perform unauthorized actions, or exfiltrate sensitive views."
	case strings.Contains(vc, "rce"), strings.Contains(vc, "command"), strings.Contains(vc, "ssti"):
		return "An attacker can achieve arbitrary code execution on the server host, compromising confidentiality, integrity, and downstream secrets."
	case strings.Contains(vc, "idor"), strings.Contains(vc, "bola"), strings.Contains(vc, "auth"):
		return "An unauthorized principal can read or mutate resources belonging to other tenants/accounts or access administrative functionality."
	case strings.Contains(vc, "memory"), strings.Contains(vc, "overflow"), strings.Contains(vc, "uaf"):
		return "Malformed inputs trigger deterministic memory corruption, enabling denial of service or arbitrary native code execution."
	case strings.Contains(vc, "ssrf"):
		return "An attacker exploiting this vulnerability can access internal infrastructure, pivot into adjacent microservices, or compromise cloud metadata endpoints."
	default:
		return "Successful exploitation violates target confidentiality, integrity, or access-control boundaries."
	}
}

func classDefaultRemediation(vulnClass string) string {
	vc := strings.ToLower(vulnClass)
	base := "\n- Add automated regression tests verifying the vulnerability condition cannot be triggered."
	switch {
	case strings.Contains(vc, "sql"):
		return "- Use parameterized queries / prepared statements for all dynamic SQL parameters.\n- Enforce strict schema typing and least-privilege DB roles." + base
	case strings.Contains(vc, "xss"):
		return "- Apply context-aware output encoding and avoid unsafe DOM sinks (`innerHTML`, `eval`).\n- Deploy strict Content-Security-Policy (CSP) headers." + base
	case strings.Contains(vc, "rce"), strings.Contains(vc, "command"), strings.Contains(vc, "ssti"):
		return "- Avoid invoking shells or evaluating untrusted templates; pass arguments as structured arrays.\n- Run workloads with sandboxed OS/container isolation." + base
	case strings.Contains(vc, "idor"), strings.Contains(vc, "bola"), strings.Contains(vc, "auth"):
		return "- Enforce server-side object ownership and role authorization checks on every protected handler.\n- Use cryptographically verified session tokens with strict algorithm/audience binding." + base
	case strings.Contains(vc, "memory"), strings.Contains(vc, "overflow"), strings.Contains(vc, "uaf"):
		return "- Enforce explicit bounds checks on allocations/copies and nullify freed pointers.\n- Compile critical binaries with ASan/UBSan/CFI in CI fuzzing." + base
	default:
		return "- Validate and sanitize all untrusted inputs and enforce least-privilege access controls." + base
	}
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
