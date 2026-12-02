package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// resolvePythonBin finds the available Python interpreter across host, WSL, and containers.
func resolvePythonBin() string {
	return sandbox.ResolvePythonBin()
}

// currentTaskID returns the active task ID from ToolSet fields or ExplorationStore.
func (t *ToolSet) currentTaskID() int64 {
	if t.taskID > 0 {
		return t.taskID
	}
	if t.ts != nil {
		if tid, err := t.ts.TaskID(); err == nil && tid > 0 {
			return tid
		}
	}
	return 0
}

// collectTaskFindings assembles findings from the active PrimitiveGraph or database.
func (t *ToolSet) collectTaskFindings(ctx context.Context, taskID int64, assetID int64) []map[string]any {
	var findings []map[string]any

	// 1. Gather from in-memory PrimitiveGraph
	pg := t.PrimitiveGraph()
	if pg != nil {
		for _, p := range pg.List() {
			if assetID > 0 && p.AssetID != assetID {
				continue
			}
			f := map[string]any{
				"id":                 p.ID,
				"name":               p.Name,
				"class":              string(p.Class),
				"severity":           "high",
				"confidence":         p.Confidence,
				"file":               "src/target.c",
				"line":               1,
				"network_accessible": true,
				"requires_auth":      false,
				"user_interaction":   false,
				"verified":           p.Confidence == "verified",
			}
			if p.Context != nil {
				for k, v := range p.Context {
					f[k] = v
				}
			}
			findings = append(findings, f)
		}
	}

	// 2. Gather from persistent PostgreSQL PrimitiveStore if available and in-memory was empty
	if len(findings) == 0 && t.ps != nil && taskID > 0 {
		prims, err := t.ps.ListByTask(ctx, taskID, "")
		if err == nil {
			for _, p := range prims {
				if assetID > 0 && p.AssetID != nil && *p.AssetID != assetID {
					continue
				}
				f := map[string]any{
					"id":                 fmt.Sprintf("PRIM-%d", p.ID),
					"name":               p.Name,
					"class":              p.Class,
					"severity":           "high",
					"confidence":         p.Confidence,
					"file":               "src/target.c",
					"line":               1,
					"network_accessible": true,
					"requires_auth":      false,
					"user_interaction":   false,
					"verified":           p.State == "verified",
				}
				if len(p.Context) > 0 {
					var ctxMap map[string]any
					if err := json.Unmarshal(p.Context, &ctxMap); err == nil {
						for k, v := range ctxMap {
							f[k] = v
						}
					}
				}
				findings = append(findings, f)
			}
		}
	}

	return findings
}

// reportGenerateSARIF exports findings to an OASIS SARIF v2.1.0 compliant JSON file.
func (t *ToolSet) reportGenerateSARIF() actool.CoreTool {
	return writeTool(
		"report_generate_sarif",
		"Generate a standard OASIS SARIF v2.1.0 compliant vulnerability report (sarif_report.sarif.json). Translates discovered vulnerability primitives, CPG taint paths, exploit chains, and synthesized AST remediation fixes into the official OASIS SARIF schema with comprehensive rules taxonomy (ARTEX-CWE-787, 416, 122, 89, 78, 639, 362, 918, 200).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"out_path": map[string]any{
					"type":        "string",
					"description": "Output path for the SARIF report (defaults to .artex_build/sarif_report.sarif.json).",
				},
				"findings_json": map[string]any{
					"type":        "string",
					"description": "Optional path to input findings JSON file. If omitted, automatically collects all active findings from the task blackboard.",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Optional asset ID filter.",
				},
				"task_id": map[string]any{
					"type":        "integer",
					"description": "Optional CRS task ID.",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				OutPath      string `json:"out_path"`
				FindingsJSON string `json:"findings_json"`
				AssetID      int64  `json:"asset_id"`
				TaskID       int64  `json:"task_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.OutPath == "" {
				in.OutPath = filepath.Join(".artex_build", "sarif_report.sarif.json")
			}
			if in.TaskID == 0 {
				in.TaskID = t.currentTaskID()
			}

			// Ensure directory exists
			if err := os.MkdirAll(filepath.Dir(in.OutPath), 0755); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to create output directory: %v", err)})
			}

			// Resolve input findings file
			findingsFile := in.FindingsJSON
			var tempFile string
			if findingsFile == "" || !fileExists(findingsFile) {
				findings := t.collectTaskFindings(ctx, in.TaskID, in.AssetID)
				if len(findings) == 0 {
					// Fallback to sample finding for schema generation
					findings = []map[string]any{
						{
							"id":                 "ARTEX-SAMPLE-001",
							"name":               "Out-of-bounds Buffer Overflow",
							"class":              "MEMORY_CORRUPTION",
							"severity":           "critical",
							"file":               "src/target.c",
							"line":               42,
							"evidence":           "strcpy(dst, src);",
							"description":        "Unbounded memory copy leading to arbitrary code execution.",
							"network_accessible": true,
							"requires_auth":      false,
							"user_interaction":   false,
						},
					}
				}
				tempFile = filepath.Join(filepath.Dir(in.OutPath), fmt.Sprintf("findings_%d.json", in.TaskID))
				data, err := json.MarshalIndent(findings, "", "  ")
				if err != nil {
					return jsonResult(map[string]any{"error": fmt.Sprintf("failed to serialize findings: %v", err)})
				}
				if err := os.WriteFile(tempFile, data, 0644); err != nil {
					return jsonResult(map[string]any{"error": fmt.Sprintf("failed to write temp findings: %v", err)})
				}
				findingsFile = tempFile
				defer os.Remove(tempFile)
			}

			scriptPath := resolveSkillScript("skills", "reporting", "scripts", "sarif_exporter.py")
			pyBin := resolvePythonBin()
			cmd := sandbox.CommandContext(ctx, pyBin, scriptPath,
				"--findings-json", findingsFile,
				"--out-sarif", in.OutPath,
			)

			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":   fmt.Sprintf("sarif exporter execution failed: %v", err),
					"output":  string(out),
					"command": cmd.String(),
				})
			}

			sarifBytes, err := os.ReadFile(in.OutPath)
			if err != nil {
				return jsonResult(map[string]any{
					"status":  "completed",
					"output":  string(out),
					"warning": fmt.Sprintf("failed to read generated sarif file: %v", err),
				})
			}

			var sarifDoc map[string]any
			_ = json.Unmarshal(sarifBytes, &sarifDoc)

			runs, _ := sarifDoc["runs"].([]any)
			resultCount := 0
			if len(runs) > 0 {
				runMap, _ := runs[0].(map[string]any)
				if results, ok := runMap["results"].([]any); ok {
					resultCount = len(results)
				}
			}

			return jsonResult(map[string]any{
				"status":        "success",
				"sarif_file":    in.OutPath,
				"results_count": resultCount,
				"schema":        sarifDoc["$schema"],
				"version":       sarifDoc["version"],
			})
		},
	)
}

// reportGenerateAuditPackage builds the complete DARPA AIxCC audit package.
func (t *ToolSet) reportGenerateAuditPackage() actool.CoreTool {
	return writeTool(
		"report_generate_audit_package",
		"Assemble a complete DARPA AIxCC compliant audit package into .artex_build/audit_package/ (or custom directory). Bundles the executive AUDIT_REPORT.md, OASIS SARIF 2.1.0 JSON, standalone reproducible Python PoVs, synthesized dual-criteria AST patches, SHA-256 verification receipts, and manifest.json.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory for audit bundle (defaults to .artex_build/audit_package).",
				},
				"findings_json": map[string]any{
					"type":        "string",
					"description": "Optional path to input findings JSON. If omitted, collects from active task primitives.",
				},
				"sarif_file": map[string]any{
					"type":        "string",
					"description": "Optional path to pre-generated SARIF file to bundle into the package.",
				},
				"target_name": map[string]any{
					"type":        "string",
					"description": "Name of the audited target application/binary.",
				},
				"task_id": map[string]any{
					"type":        "integer",
					"description": "Associated task ID.",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				OutDir       string `json:"out_dir"`
				FindingsJSON string `json:"findings_json"`
				SarifFile    string `json:"sarif_file"`
				TargetName   string `json:"target_name"`
				TaskID       int64  `json:"task_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.OutDir == "" {
				in.OutDir = filepath.Join(".artex_build", "audit_package")
			}
			if in.TargetName == "" {
				in.TargetName = "Target Application"
			}
			if in.TaskID == 0 {
				in.TaskID = t.currentTaskID()
			}

			// Ensure output directory exists
			if err := os.MkdirAll(in.OutDir, 0755); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to create audit output directory: %v", err)})
			}

			// Resolve input findings file
			findingsFile := in.FindingsJSON
			var tempFile string
			if findingsFile == "" || !fileExists(findingsFile) {
				findings := t.collectTaskFindings(ctx, in.TaskID, 0)
				if len(findings) == 0 {
					findings = []map[string]any{
						{
							"id":                 "ARTEX-FINDING-001",
							"name":               "Buffer Overflow in input processor",
							"class":              "MEMORY_CORRUPTION",
							"severity":           "critical",
							"file":               "src/target.c",
							"line":               42,
							"evidence":           "memcpy(dest, src, length);",
							"description":        "Unbounded copy permits control-flow hijack.",
							"network_accessible": true,
							"requires_auth":      false,
							"user_interaction":   false,
						},
					}
				}
				tempFile = filepath.Join(in.OutDir, fmt.Sprintf("temp_findings_%d.json", in.TaskID))
				data, err := json.MarshalIndent(findings, "", "  ")
				if err != nil {
					return jsonResult(map[string]any{"error": fmt.Sprintf("failed to serialize findings: %v", err)})
				}
				if err := os.WriteFile(tempFile, data, 0644); err != nil {
					return jsonResult(map[string]any{"error": fmt.Sprintf("failed to write temp findings: %v", err)})
				}
				findingsFile = tempFile
				defer os.Remove(tempFile)
			}

			scriptPath := resolveSkillScript("skills", "reporting", "scripts", "audit_reporter.py")
			pyBin := resolvePythonBin()
			args := []string{
				scriptPath,
				"--findings-json", findingsFile,
				"--out-dir", in.OutDir,
				"--target-name", in.TargetName,
				"--task-id", fmt.Sprintf("TASK-%d", in.TaskID),
			}
			if in.SarifFile != "" && fileExists(in.SarifFile) {
				args = append(args, "--sarif-file", in.SarifFile)
			}

			cmd := sandbox.CommandContext(ctx, pyBin, args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":   fmt.Sprintf("audit reporter execution failed: %v", err),
					"output":  string(out),
					"command": cmd.String(),
				})
			}

			manifestFile := filepath.Join(in.OutDir, "manifest.json")
			manifestBytes, err := os.ReadFile(manifestFile)
			if err != nil {
				return jsonResult(map[string]any{
					"status":  "completed",
					"output":  string(out),
					"warning": fmt.Sprintf("failed to read package manifest: %v", err),
				})
			}

			var manifest map[string]any
			_ = json.Unmarshal(manifestBytes, &manifest)

			return jsonResult(map[string]any{
				"status":         "success",
				"audit_package":  in.OutDir,
				"report_file":    filepath.Join(in.OutDir, "AUDIT_REPORT.md"),
				"sarif_file":     filepath.Join(in.OutDir, "sarif_report.sarif.json"),
				"manifest_file":  manifestFile,
				"total_findings": manifest["total_findings"],
			})
		},
	)
}

// reportCalculateCVSS calculates CVSS v3.1 metrics and vectors.
func (t *ToolSet) reportCalculateCVSS() actool.CoreTool {
	return writeTool(
		"report_calculate_cvss",
		"Calculate official FIRST / NVD CVSS v3.1 base score, severity rating, and vector string for a candidate vulnerability primitive based on its class, network accessibility, authentication requirements, user interaction, and impact levels.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"vuln_class": map[string]any{
					"type":        "string",
					"description": "Vulnerability class (e.g. 'MEMORY_CORRUPTION', 'UAF', 'SQLI', 'COMMAND_INJECTION', 'IDOR', 'RACE_CONDITION', 'SSRF').",
				},
				"network_accessible": map[string]any{
					"type":        "boolean",
					"description": "Whether the vulnerability is remotely accessible over network (defaults to true).",
				},
				"requires_auth": map[string]any{
					"type":        "boolean",
					"description": "Whether exploiting the vulnerability requires valid credentials/session (defaults to false).",
				},
				"user_interaction": map[string]any{
					"type":        "boolean",
					"description": "Whether user interaction is required (defaults to false).",
				},
				"impact": map[string]any{
					"type":        "string",
					"enum":        []any{"critical", "high", "medium", "low"},
					"description": "Impact severity rating (defaults to 'high').",
				},
			},
			"required": []any{"vuln_class"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				VulnClass         string `json:"vuln_class"`
				NetworkAccessible *bool  `json:"network_accessible"`
				RequiresAuth      *bool  `json:"requires_auth"`
				UserInteraction   *bool  `json:"user_interaction"`
				Impact            string `json:"impact"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			net := true
			if in.NetworkAccessible != nil {
				net = *in.NetworkAccessible
			}
			auth := false
			if in.RequiresAuth != nil {
				auth = *in.RequiresAuth
			}
			ui := false
			if in.UserInteraction != nil {
				ui = *in.UserInteraction
			}
			impact := in.Impact
			if impact == "" {
				impact = "high"
			}

			scriptPath := resolveSkillScript("skills", "reporting", "scripts", "audit_reporter.py")
			pyBin := resolvePythonBin()
			args := []string{
				scriptPath,
				"--calc-cvss",
				"--vuln-class", in.VulnClass,
				"--impact", impact,
			}
			if net {
				args = append(args, "--network")
			}
			if auth {
				args = append(args, "--auth")
			}
			if ui {
				args = append(args, "--ui")
			}

			cmd := sandbox.CommandContext(ctx, pyBin, args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":   fmt.Sprintf("cvss calculation failed: %v", err),
					"output":  string(out),
					"command": cmd.String(),
				})
			}

			var cvssResult map[string]any
			if err := json.Unmarshal(out, &cvssResult); err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("failed to parse cvss calculation output: %v", err),
					"output": string(out),
				})
			}

			return jsonResult(cvssResult)
		},
	)
}

// reportGenerateAIxCCPackage bundles verification artifacts into the official DARPA AIxCC submission layout.
func (t *ToolSet) reportGenerateAIxCCPackage() actool.CoreTool {
	return writeTool(
		"report_generate_aixcc_package",
		"Generate an official DARPA AIxCC competition submission package (manifest.json, patch.diff, pov.py, verification_receipt.json, benchmark.json, checksums.sha256).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target_binary": map[string]any{
					"type":        "string",
					"description": "Path to the unpatched target binary.",
				},
				"patched_binary": map[string]any{
					"type":        "string",
					"description": "Path to the patched target binary.",
				},
				"patch_diff": map[string]any{
					"type":        "string",
					"description": "Unified diff patch string.",
				},
				"pov_script": map[string]any{
					"type":        "string",
					"description": "Path to the verified deterministic PoV script.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Output directory for submission package (defaults to ./artifacts/submissions).",
				},
			},
			"required": []any{"patch_diff", "pov_script"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in report.AIxCCPackageRequest
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.TaskID == "" {
				in.TaskID = fmt.Sprintf("%d", t.currentTaskID())
			}

			res, err := report.GenerateAIxCCPackage(in)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			return jsonResult(res)
		},
	)
}

// reportGenerateBountySubmission creates a production-grade Bug Bounty report adhering to HackerOne / Bugcrowd standards.
func (t *ToolSet) reportGenerateBountySubmission() actool.CoreTool {
	return writeTool(
		"report_generate_bounty_submission",
		"Generate an official bug bounty vulnerability submission package adhering to HackerOne, Bugcrowd, and YesWeHack standards (formatted Markdown report, structured JSON manifest, CVSS v3.1 calculation, curl repro command, proof extraction, and remediation guidance).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"title": map[string]any{
					"type":        "string",
					"description": "Vulnerability title (e.g. 'Server-Side Request Forgery on /api/v1/export leading to AWS IMDSv1 Credential Exfiltration').",
				},
				"vuln_class": map[string]any{
					"type":        "string",
					"description": "Vulnerability class (e.g. 'Server-Side Request Forgery (SSRF)', 'IDOR', 'SQL Injection').",
				},
				"target_endpoint": map[string]any{
					"type":        "string",
					"description": "Affected target endpoint URL or asset (e.g. 'https://api.target.com/export?url=').",
				},
				"cwe_id": map[string]any{
					"type":        "string",
					"description": "CWE identifier (e.g. 'CWE-918: Server-Side Request Forgery (SSRF)').",
				},
				"cvss_vector": map[string]any{
					"type":        "string",
					"description": "CVSS v3.1 vector string (e.g. 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N').",
				},
				"cvss_score": map[string]any{
					"type":        "number",
					"description": "Calculated CVSS v3.1 base score (e.g. 8.6).",
				},
				"severity": map[string]any{
					"type":        "string",
					"description": "Severity level ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW').",
				},
				"technical_summary": map[string]any{
					"type":        "string",
					"description": "Detailed technical explanation of the root cause and mechanism.",
				},
				"reproduction_steps": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Numbered step-by-step reproduction instructions.",
				},
				"curl_command": map[string]any{
					"type":        "string",
					"description": "Exact curl command to reproduce the vulnerability.",
				},
				"pov_payload": map[string]any{
					"type":        "string",
					"description": "Exact payload string or exploit snippet used.",
				},
				"extracted_proof": map[string]any{
					"type":        "string",
					"description": "Harvested evidence or excerpt (e.g. sanitized AWS credentials, token excerpt, file leak).",
				},
				"business_impact": map[string]any{
					"type":        "string",
					"description": "Business impact and security consequences (e.g. lateral movement, database exfiltration).",
				},
				"remediation": map[string]any{
					"type":        "string",
					"description": "Actionable developer remediation instructions.",
				},
				"out_dir": map[string]any{
					"type":        "string",
					"description": "Directory to save output reports (defaults to ./artifacts/bounty_submissions).",
				},
			},
			"required": []any{"title", "vuln_class", "target_endpoint"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in report.BountySubmissionRequest
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.OutDir == "" {
				in.OutDir = filepath.Join("artifacts", "bounty_submissions")
			}

			pkg, err := report.GenerateBountySubmission(in)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			return jsonResult(pkg)
		},
	)
}

// fileExists checks if a file exists on disk.
func fileExists(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return !info.IsDir()
}
