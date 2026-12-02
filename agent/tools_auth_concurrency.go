package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// resolveSkillScript locates a script path either from current directory, parent directory, or /app container path.
func resolveSkillScript(parts ...string) string {
	p := filepath.Join(parts...)
	if _, err := os.Stat(p); err == nil {
		return p
	}
	parentP := filepath.Join(append([]string{".."}, parts...)...)
	if _, err := os.Stat(parentP); err == nil {
		return parentP
	}
	appP := filepath.Join(append([]string{"/app"}, parts...)...)
	if _, err := os.Stat(appP); err == nil {
		return appP
	}
	if envPath := os.Getenv("ARTEX_SKILLS_PATH"); envPath != "" {
		if len(parts) > 1 && parts[0] == "skills" {
			customP := filepath.Join(append([]string{envPath}, parts[1:]...)...)
			if _, err := os.Stat(customP); err == nil {
				return customP
			}
		}
	}
	return p
}

// webTestAuthMatrix executes the combinatorial multi-role authorization matrix engine.
func (t *ToolSet) webTestAuthMatrix() actool.CoreTool {
	return writeTool(
		"web_test_auth_matrix",
		"Evaluate multi-role access control matrices across target API endpoints to discover Broken Object-Level Authorization (IDOR/BOLA), Broken Function-Level Authorization (BFLA), and missing authentication. Replays requests across owner and attacker principals, calculates differential response similarity, detects sensitive data reflections, and registers verified authorization bypasses as Primitives.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"endpoints_json": map[string]any{
					"type":        "string",
					"description": "Path to JSON file containing target endpoints (accepts explicit endpoints array or Phase 11 crawl_manifest.json).",
				},
				"roles_config": map[string]any{
					"type":        "string",
					"description": "Path to JSON configuration file (or raw JSON string) defining security roles, authentication headers, and resource mappings.",
				},
				"proxy": map[string]any{
					"type":        "string",
					"description": "Optional upstream HTTP proxy (e.g. 'http://127.0.0.1:8080') to record audit traffic in Burp Suite Pro.",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Output path for auth_matrix_report.json (defaults to .artex_build/auth_matrix_report.json).",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID for registering discovered primitives.",
				},
			},
			"required": []any{"endpoints_json", "roles_config"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				EndpointsJSON string `json:"endpoints_json"`
				RolesConfig   string `json:"roles_config"`
				Proxy         string `json:"proxy"`
				OutJSON       string `json:"out_json"`
				AssetID       int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.OutJSON == "" {
				in.OutJSON = filepath.Join(".artex_build", "auth_matrix_report.json")
			}

			// If roles_config is raw JSON string, write to temporary file
			rolesPath := in.RolesConfig
			if len(in.RolesConfig) > 0 && (in.RolesConfig[0] == '{' || in.RolesConfig[0] == '[') {
				tmpRoles := filepath.Join(".artex_build", fmt.Sprintf("roles_%d.json", in.AssetID))
				_ = os.MkdirAll(".artex_build", 0755)
				if err := os.WriteFile(tmpRoles, []byte(in.RolesConfig), 0644); err == nil {
					rolesPath = tmpRoles
					defer os.Remove(tmpRoles)
				}
			}

			scriptPath := resolveSkillScript("skills", "web-hunter", "scripts", "auth_matrix.py")
			args := []string{
				scriptPath,
				"--endpoints-json", in.EndpointsJSON,
				"--roles-config", rolesPath,
				"--out-json", in.OutJSON,
			}
			if in.Proxy != "" {
				args = append(args, "--proxy", in.Proxy)
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":   fmt.Sprintf("auth matrix execution failed: %v", err),
					"output":  string(out),
					"command": cmd.String(),
				})
			}

			reportBytes, err := os.ReadFile(in.OutJSON)
			if err != nil {
				return jsonResult(map[string]any{
					"status":  "completed",
					"output":  string(out),
					"warning": fmt.Sprintf("failed to read report file: %v", err),
				})
			}

			var report struct {
				Summary struct {
					TotalEndpointsEvaluated   int `json:"total_endpoints_evaluated"`
					TotalRolesTested          int `json:"total_roles_tested"`
					TotalVulnerabilitiesFound int `json:"total_vulnerabilities_found"`
					CriticalBFLACount         int `json:"critical_bfla_count"`
					HighIDORCount             int `json:"high_idor_count"`
					MediumCount               int `json:"medium_count"`
				} `json:"summary"`
				Findings []struct {
					Vulnerability    string `json:"vulnerability"`
					Severity         string `json:"severity"`
					Endpoint         string `json:"endpoint"`
					ResolvedURL      string `json:"resolved_url"`
					Method           string `json:"method"`
					OwnerRole        string `json:"owner_role"`
					AttackerRole     string `json:"attacker_role"`
					StatusCode       int    `json:"status_code"`
					Description      string `json:"description"`
					CurlReproduction string `json:"curl_reproduction"`
				} `json:"findings"`
				Matrix []any `json:"matrix"`
			}
			_ = json.Unmarshal(reportBytes, &report)

			// Dual-write confirmed vulnerabilities into PrimitiveGraph
			pg := t.PrimitiveGraph()
			var registeredPrimitives []Primitive
			if pg != nil {
				for _, f := range report.Findings {
					pClass := ClassAuthBypass
					prim := pg.Register(Primitive{
						Class:      pClass,
						Name:       fmt.Sprintf("%s: %s %s", f.Vulnerability, f.Method, f.Endpoint),
						Confidence: "verified",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields: []Capability{
							{
								Type:  "ACCESS",
								Key:   "AUTHORIZATION_BYPASS",
								Value: fmt.Sprintf("%s %s (Attacker: %s)", f.Method, f.ResolvedURL, f.AttackerRole),
							},
						},
						Context: map[string]any{
							"vulnerability":     f.Vulnerability,
							"severity":          f.Severity,
							"endpoint":          f.Endpoint,
							"resolved_url":      f.ResolvedURL,
							"method":            f.Method,
							"owner_role":        f.OwnerRole,
							"attacker_role":     f.AttackerRole,
							"status_code":       f.StatusCode,
							"description":       f.Description,
							"curl_reproduction": f.CurlReproduction,
						},
					})
					registeredPrimitives = append(registeredPrimitives, prim)
				}
			}

			return jsonResult(map[string]any{
				"status":                "success",
				"summary":               report.Summary,
				"findings_count":        len(report.Findings),
				"findings":              report.Findings,
				"report_file":           in.OutJSON,
				"registered_primitives": registeredPrimitives,
			})
		},
	)
}

// webTestRaceCondition executes microsecond-synchronized concurrency testing.
func (t *ToolSet) webTestRaceCondition() actool.CoreTool {
	return writeTool(
		"web_test_race_condition",
		"Execute microsecond-synchronized race condition and concurrency testing on an HTTP endpoint using Last-Byte Synchronization. Pre-buffers headers and data across N concurrent sockets and releases the final byte simultaneously to compress arrival window to <1ms. Automatically detects limit overruns (double spend, multi-coupon redemption, one-time token reuse) and registers verified findings as Primitives.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url": map[string]any{
					"type":        "string",
					"description": "Target endpoint URL to audit for concurrency flaws.",
				},
				"method": map[string]any{
					"type":        "string",
					"description": "HTTP method (defaults to 'POST').",
				},
				"headers": map[string]any{
					"type":        "object",
					"description": "HTTP request headers (key-value map or JSON string).",
				},
				"body": map[string]any{
					"type":        "string",
					"description": "HTTP request body payload.",
				},
				"concurrency": map[string]any{
					"type":        "integer",
					"description": "Number of synchronized parallel requests to dispatch (defaults to 10).",
				},
				"expected_success": map[string]any{
					"type":        "integer",
					"description": "Legitimate maximum success count (e.g. 1 for one-time operations).",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Output path for race_condition_report.json (defaults to .artex_build/race_condition_report.json).",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID for registering discovered primitives.",
				},
			},
			"required": []any{"url"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URL             string         `json:"url"`
				Method          string         `json:"method"`
				Headers         map[string]any `json:"headers"`
				Body            string         `json:"body"`
				Concurrency     int            `json:"concurrency"`
				ExpectedSuccess int            `json:"expected_success"`
				OutJSON         string         `json:"out_json"`
				AssetID         int64          `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Method == "" {
				in.Method = "POST"
			}
			if in.Concurrency <= 0 {
				in.Concurrency = 10
			}
			if in.ExpectedSuccess <= 0 {
				in.ExpectedSuccess = 1
			}
			if in.OutJSON == "" {
				in.OutJSON = filepath.Join(".artex_build", "race_condition_report.json")
			}

			headersJSON, _ := json.Marshal(in.Headers)

			scriptPath := resolveSkillScript("skills", "web-hunter", "scripts", "race_engine.py")
			args := []string{
				scriptPath,
				"--url", in.URL,
				"--method", in.Method,
				"--headers", string(headersJSON),
				"--body", in.Body,
				"--concurrency", strconv.Itoa(in.Concurrency),
				"--expected-success", strconv.Itoa(in.ExpectedSuccess),
				"--out-json", in.OutJSON,
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":   fmt.Sprintf("race engine execution failed: %v", err),
					"output":  string(out),
					"command": cmd.String(),
				})
			}

			reportBytes, err := os.ReadFile(in.OutJSON)
			if err != nil {
				return jsonResult(map[string]any{
					"status":  "completed",
					"output":  string(out),
					"warning": fmt.Sprintf("failed to read race report file: %v", err),
				})
			}

			var report struct {
				Target struct {
					URL             string `json:"url"`
					Method          string `json:"method"`
					Concurrency     int    `json:"concurrency"`
					ExpectedSuccess int    `json:"expected_success"`
				} `json:"target"`
				Summary struct {
					IsVulnerable         bool           `json:"is_vulnerable"`
					VulnerabilityType    string         `json:"vulnerability_type"`
					Severity             string         `json:"severity"`
					Description          string         `json:"description"`
					SuccessCount         int            `json:"success_count"`
					StatusDistribution   map[string]int `json:"status_distribution"`
					ArrivalSpreadMS      float64        `json:"arrival_spread_ms"`
					UniqueResponseBodies int            `json:"unique_response_bodies"`
				} `json:"summary"`
			}
			_ = json.Unmarshal(reportBytes, &report)

			// Dual-write confirmed race conditions into PrimitiveGraph
			pg := t.PrimitiveGraph()
			var registeredPrimitives []Primitive
			if pg != nil && report.Summary.IsVulnerable {
				prim := pg.Register(Primitive{
					Class:      ClassAuthBypass,
					Name:       fmt.Sprintf("%s: %s %s", report.Summary.VulnerabilityType, in.Method, in.URL),
					Confidence: "verified",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields: []Capability{
						{
							Type:  "RACE_CONDITION",
							Key:   "LIMIT_OVERRUN",
							Value: fmt.Sprintf("Successes: %d / Expected: %d (Spread: %.3fms)", report.Summary.SuccessCount, in.ExpectedSuccess, report.Summary.ArrivalSpreadMS),
						},
					},
					Context: map[string]any{
						"vulnerability":       report.Summary.VulnerabilityType,
						"severity":            report.Summary.Severity,
						"description":         report.Summary.Description,
						"url":                 in.URL,
						"method":              in.Method,
						"success_count":       report.Summary.SuccessCount,
						"expected_success":    in.ExpectedSuccess,
						"concurrency":         in.Concurrency,
						"arrival_spread_ms":   report.Summary.ArrivalSpreadMS,
						"status_distribution": report.Summary.StatusDistribution,
					},
				})
				registeredPrimitives = append(registeredPrimitives, prim)
			}

			return jsonResult(map[string]any{
				"status":                "success",
				"target":                report.Target,
				"summary":               report.Summary,
				"report_file":           in.OutJSON,
				"registered_primitives": registeredPrimitives,
			})
		},
	)
}

// webAuditEndpointAccess performs fast differential privilege auditing on a single endpoint.
func (t *ToolSet) webAuditEndpointAccess() actool.CoreTool {
	return writeTool(
		"web_audit_endpoint_access",
		"Fast single-endpoint differential privilege validator. Compares access behavior between an owner's authenticated session and an attacker/unauthenticated session on a specific URL to instantly detect IDOR or authorization bypass.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url": map[string]any{
					"type":        "string",
					"description": "Full target endpoint URL.",
				},
				"method": map[string]any{
					"type":        "string",
					"description": "HTTP method (defaults to 'GET').",
				},
				"owner_headers": map[string]any{
					"type":        "object",
					"description": "Headers representing the legitimate owner (e.g. {'Authorization': 'Bearer owner_tok'}).",
				},
				"attacker_headers": map[string]any{
					"type":        "object",
					"description": "Headers representing the attacker/peer (e.g. {'Authorization': 'Bearer attacker_tok'} or empty for unauthenticated).",
				},
				"body": map[string]any{
					"type":        "string",
					"description": "Optional HTTP request body.",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID for registering discovered primitives.",
				},
			},
			"required": []any{"url", "owner_headers"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URL             string         `json:"url"`
				Method          string         `json:"method"`
				OwnerHeaders    map[string]any `json:"owner_headers"`
				AttackerHeaders map[string]any `json:"attacker_headers"`
				Body            string         `json:"body"`
				AssetID         int64          `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Method == "" {
				in.Method = "GET"
			}

			// Construct temporary single-endpoint and roles files
			tmpDir := filepath.Join(".artex_build", "tmp_audit")
			_ = os.MkdirAll(tmpDir, 0755)
			defer os.RemoveAll(tmpDir)

			epFile := filepath.Join(tmpDir, "ep.json")
			rolesFile := filepath.Join(tmpDir, "roles.json")
			reportFile := filepath.Join(tmpDir, "report.json")

			endpoints := []map[string]any{
				{"method": in.Method, "url": in.URL, "body": in.Body},
			}
			roles := map[string]any{
				"roles": map[string]any{
					"owner":    map[string]any{"headers": in.OwnerHeaders},
					"attacker": map[string]any{"headers": in.AttackerHeaders},
				},
			}

			epBytes, _ := json.Marshal(endpoints)
			rolesBytes, _ := json.Marshal(roles)
			_ = os.WriteFile(epFile, epBytes, 0644)
			_ = os.WriteFile(rolesFile, rolesBytes, 0644)

			scriptPath := resolveSkillScript("skills", "web-hunter", "scripts", "auth_matrix.py")
			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), scriptPath,
				"--endpoints-json", epFile,
				"--roles-config", rolesFile,
				"--out-json", reportFile,
			)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("audit execution failed: %v", err),
					"output": string(out),
				})
			}

			reportBytes, _ := os.ReadFile(reportFile)
			var parsed map[string]any
			_ = json.Unmarshal(reportBytes, &parsed)

			return jsonResult(parsed)
		},
	)
}
