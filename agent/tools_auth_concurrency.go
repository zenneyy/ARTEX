package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

type endpointMethodSpec struct {
	url    string
	method string
}

// extractEndpointMethodsFromFile parses (url, method) specs from crawl_manifest.json or endpoint list files before auth matrix execution.
func extractEndpointMethodsFromFile(path string) ([]endpointMethodSpec, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, fmt.Errorf("endpoints_json path is required")
	}
	raw, err := os.ReadFile(trimmed)
	if err != nil {
		return nil, err
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("invalid JSON in %s: %w", trimmed, err)
	}
	seen := make(map[string]struct{})
	var specs []endpointMethodSpec
	addSpec := func(u, m string) {
		u = strings.TrimSpace(u)
		if u == "" {
			return
		}
		m = strings.ToUpper(strings.TrimSpace(m))
		if m == "" {
			m = "GET"
		}
		key := m + " " + u
		if _, ok := seen[key]; !ok {
			seen[key] = struct{}{}
			specs = append(specs, endpointMethodSpec{url: u, method: m})
		}
	}
	collectList := func(items []any) {
		for _, item := range items {
			switch typed := item.(type) {
			case string:
				addSpec(typed, "GET")
			case map[string]any:
				u, _ := typed["url"].(string)
				if u == "" {
					u, _ = typed["route"].(string)
				}
				if u == "" {
					u, _ = typed["href"].(string)
				}
				if u == "" {
					u, _ = typed["path"].(string)
				}
				if u != "" {
					m, _ := typed["method"].(string)
					addSpec(u, m)
				}
			}
		}
	}
	switch v := doc.(type) {
	case []any:
		collectList(v)
	case map[string]any:
		if target, ok := v["target"].(string); ok {
			addSpec(target, "GET")
		}
		for _, key := range []string{"endpoints", "discovered_endpoints", "discovered_routes", "api_endpoints", "urls"} {
			if list, ok := v[key].([]any); ok {
				collectList(list)
			}
		}
	}
	if len(specs) == 0 {
		return nil, fmt.Errorf("no testable endpoint URLs found in %s", trimmed)
	}
	return specs, nil
}

// extractEndpointURLsFromFile parses URL targets from crawl_manifest.json or endpoint list files before auth matrix execution.
func extractEndpointURLsFromFile(path string) ([]string, error) {
	specs, err := extractEndpointMethodsFromFile(path)
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{}, len(specs))
	out := make([]string, 0, len(specs))
	for _, s := range specs {
		if _, ok := seen[s.url]; !ok {
			seen[s.url] = struct{}{}
			out = append(out, s.url)
		}
	}
	return out, nil
}

// resolveSkillScript locates an absolute script path via configured skillDir (config.SkillDir()),
// ARTEX_SKILLS_PATH, relative CWD/parent paths, or /app container path so non-Docker installs never break.
func resolveSkillScript(parts ...string) string {
	var candidates []string
	if len(parts) > 1 && parts[0] == "skills" {
		if cfgDir := strings.TrimSpace(config.SkillDir()); cfgDir != "" {
			candidates = append(candidates, filepath.Join(append([]string{cfgDir}, parts[1:]...)...))
		}
		if envPath := strings.TrimSpace(os.Getenv("ARTEX_SKILLS_PATH")); envPath != "" {
			candidates = append(candidates, filepath.Join(append([]string{envPath}, parts[1:]...)...))
		}
	}
	candidates = append(candidates,
		filepath.Join(parts...),
		filepath.Join(append([]string{".."}, parts...)...),
		filepath.Join(append([]string{"/app"}, parts...)...),
	)
	for _, cand := range candidates {
		if _, err := os.Stat(cand); err == nil {
			if abs, aerr := filepath.Abs(cand); aerr == nil {
				return abs
			}
			return cand
		}
	}
	if abs, err := filepath.Abs(candidates[0]); err == nil {
		return abs
	}
	return candidates[0]
}

// allowPrivateLab reports whether the active task's BountyScopeGovernor explicitly opted into private lab/localhost targets.
func (t *ToolSet) allowPrivateLab() bool {
	if tid := t.currentTaskID(); tid > 0 {
		gov := getOrInitTaskBountyGovernor(tid)
		return gov != nil && gov.Policy().AllowPrivateLab
	}
	return false
}

// strictDNSEnabled reports whether StrictDNS fail-closed resolution is active for the task.
func (t *ToolSet) strictDNSEnabled() bool {
	if tid := t.currentTaskID(); tid > 0 {
		gov := getOrInitTaskBountyGovernor(tid)
		return gov != nil && gov.StrictDNSEnabled()
	}
	return true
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
			endpointSpecs, err := extractEndpointMethodsFromFile(in.EndpointsJSON)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to inspect endpoints_json for scope authorization: %v", err)})
			}
			for idx, es := range endpointSpecs {
				preCtx := ctx
				if idx > 0 {
					preCtx = WithProgramSlotHeld(ctx)
				}
				rel, pErr := t.preflightProgramHTTP(preCtx, es.method, es.url)
				if pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				}
				if idx == 0 {
					defer rel()
				} else {
					rel()
				}
			}

			if in.OutJSON == "" {
				in.OutJSON = t.defaultWorkPath(".artex_build", "auth_matrix_report.json")
			}

			// If roles_config is raw JSON string, write to unique per-call temporary file
			rolesPath := in.RolesConfig
			if len(in.RolesConfig) > 0 && (in.RolesConfig[0] == '{' || in.RolesConfig[0] == '[') {
				if tf, terr := os.CreateTemp("", "artex_roles_*.json"); terr == nil {
					_, werr := tf.WriteString(in.RolesConfig)
					_ = tf.Close()
					if werr == nil {
						rolesPath = tf.Name()
						defer os.Remove(rolesPath)
					}
				}
			}

			scriptPath := resolveSkillScript("skills", "web-hunter", "scripts", "auth_matrix.py")
			args := []string{
				scriptPath,
				"--endpoints-json", in.EndpointsJSON,
				"--roles-config", rolesPath,
				"--out-json", in.OutJSON,
			}
			proxy := in.Proxy
			if proxy == "" {
				proxy = resolveSessionProxyURL(nil)
			}
			if proxy != "" {
				args = append(args, "--proxy", proxy)
			}
			if t.allowPrivateLab() {
				args = append(args, "--allow-private-lab")
			}
			if t.strictDNSEnabled() {
				args = append(args, "--strict-dns")
			}

			out, err := t.runTaskPythonToolWithBudget(ctx, filepath.Dir(in.OutJSON), args, nil, 120*time.Second, max(len(endpointSpecs)*4, 8))
			if err != nil {
				return jsonResult(map[string]any{
					"error":   fmt.Sprintf("auth matrix execution failed: %v", err),
					"output":  string(out),
					"command": strings.Join(append([]string{resolvePythonBin()}, args...), " "),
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

			// Dual-write confirmed vulnerabilities into PrimitiveGraph via t.persistPrimitive
			var registeredPrimitives []Primitive
			for _, f := range report.Findings {
				pClass := ClassAuthBypass
				prim := t.persistPrimitive(in.AssetID, Primitive{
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
				}, true)
				registeredPrimitives = append(registeredPrimitives, prim)
			}
			if t.taskID > 0 {
				tb := GetTaskBlackboard(t.taskID)
				var firstURL string
				if len(endpointSpecs) > 0 {
					firstURL = endpointSpecs[0].url
				}
				host := extractHostFromRawURL(firstURL)
				if len(report.Findings) > 0 {
					tb.RecordBreakthrough(host, "", firstURL, "web_test_auth_matrix", "auth_matrix_differential", "", "", "", "", "")
				} else if report.Summary.TotalEndpointsEvaluated > 0 {
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:            host,
						EndpointPattern: firstURL,
						ToolName:        "web_test_auth_matrix",
						Class:           FailNone,
						Success:         true,
						Technique:       "auth_matrix_clean",
					})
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
					"description": "Output path for race_condition_report.json (defaults to task runDir .artex_build/race_condition_report.json).",
				},
				"verify_url": map[string]any{
					"type":        "string",
					"description": "Optional verification URL polled before and after the race burst to confirm state delta.",
				},
				"proxy": map[string]any{
					"type":        "string",
					"description": "Optional upstream HTTP proxy (e.g. http://127.0.0.1:8080) to tunnel race probes.",
				},
				"insecure": map[string]any{
					"type":        "boolean",
					"description": "Allow self-signed TLS certificates during race execution.",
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
				VerifyURL       string         `json:"verify_url"`
				Proxy           string         `json:"proxy"`
				Insecure        bool           `json:"insecure"`
				AssetID         int64          `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if t.ResolvePostExPosture() == PostExBlockedDryRun {
				return jsonResult(map[string]any{"error": "dry-run 模式禁止执行并发竞态验证"})
			}
			if in.Method == "" {
				in.Method = "POST"
			}
			relSlot, pErr := t.preflightProgramHTTP(ctx, in.Method, in.URL)
			if pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			defer relSlot()
			if strings.TrimSpace(in.VerifyURL) != "" {
				relV, vErr := t.preflightProgramHTTP(WithProgramSlotHeld(ctx), "GET", strings.TrimSpace(in.VerifyURL))
				if vErr != nil {
					return jsonResult(map[string]any{"error": fmt.Sprintf("verify_url blocked: %v", vErr)})
				}
				relV()
			}
			explicitProgramRace := (t.programProfile != nil && t.programProfile.AllowRace) ||
				t.EffectiveExploitationMode() == db.ExploitationModeMaximumDestructive
			capProf := EffectiveCapabilityProfile(t.taskID)
			if capProf.StealthMaxConcurrent > 0 && capProf.StealthSuppressBrute && capProf.StealthMaxConcurrent <= 1 && !explicitProgramRace {
				return jsonResult(map[string]any{
					"status": "stealth_suppressed",
					"error":  "Stealth Mode (strict) 抑制高频并发竞态脉冲（仅允许低噪序列验证；如需并发压测请开启 Program Profile allow_race 或切至 balanced/off）。",
				})
			}
			if t.programProfile != nil {
				if !explicitProgramRace {
					return jsonResult(map[string]any{"error": "Program Profile 未开启 allow_race（或 maximum_destructive），拒绝执行并发竞态验证"})
				}
			} else {
				posture := t.ResolvePostExPosture()
				if t.EffectiveExploitationMode() != db.ExploitationModeMaximumDestructive && posture != PostExFullAuthorized {
					return jsonResult(map[string]any{"error": "当前受限众测策略未开启 maximum_destructive 或完整授权测试模式，拒绝执行高并发竞态验证"})
				}
			}
			if in.Concurrency <= 0 {
				switch {
				case capProf.IsUnlimited:
					in.Concurrency = 20
				case capProf.Level > 0 && capProf.Level <= 4:
					in.Concurrency = 4
				case capProf.Level > 0 && capProf.Level <= 12:
					in.Concurrency = 8
				default:
					in.Concurrency = 10
				}
			}
			if !capProf.IsUnlimited {
				maxCap := 64
				if capProf.Level > 0 && capProf.Level <= 4 {
					maxCap = 8
				} else if capProf.Level > 0 && capProf.Level <= 12 {
					maxCap = 16
				} else if capProf.EgressRotationsBurst > 0 && capProf.EgressRotationsBurst < maxCap {
					maxCap = max(capProf.EgressRotationsBurst, 10)
				}
				if in.Concurrency > maxCap {
					in.Concurrency = maxCap
				}
			}
			if capProf.StealthMaxConcurrent > 0 {
				effRaceConc := capProf.StealthMaxConcurrent
				if explicitProgramRace && effRaceConc < 2 {
					effRaceConc = 2
					if t.programProfile != nil && t.programProfile.MaxConcurrent >= 2 && t.programProfile.MaxConcurrent <= 3 {
						effRaceConc = t.programProfile.MaxConcurrent
					}
				}
				if in.Concurrency > effRaceConc {
					in.Concurrency = effRaceConc
				}
			}
			if t.programMaxConcurrent > 0 && in.Concurrency > t.programMaxConcurrent {
				in.Concurrency = t.programMaxConcurrent
			}
			if in.ExpectedSuccess <= 0 {
				in.ExpectedSuccess = 1
			}
			if in.OutJSON == "" {
				in.OutJSON = t.defaultWorkPath(".artex_build", "race_condition_report.json")
			}

			headersJSON, _ := json.Marshal(in.Headers)
			hdrArg := "{}"
			if len(in.Headers) > 0 {
				if tf, terr := os.CreateTemp("", "artex_race_hdrs_*.json"); terr == nil {
					_, werr := tf.Write(headersJSON)
					_ = tf.Chmod(0600)
					_ = tf.Close()
					if werr == nil {
						hdrArg = tf.Name()
						defer os.Remove(hdrArg)
					}
				}
			}

			scriptPath := resolveSkillScript("skills", "web-hunter", "scripts", "race_engine.py")
			args := []string{
				scriptPath,
				"--url", in.URL,
				"--method", in.Method,
				"--headers", hdrArg,
				"--body", in.Body,
				"--concurrency", strconv.Itoa(in.Concurrency),
				"--expected-success", strconv.Itoa(in.ExpectedSuccess),
				"--out-json", in.OutJSON,
			}
			if strings.TrimSpace(in.VerifyURL) != "" {
				args = append(args, "--verify-url", strings.TrimSpace(in.VerifyURL))
			}
			proxy := strings.TrimSpace(in.Proxy)
			if proxy == "" {
				proxy = resolveSessionProxyURL(nil)
			}
			if proxy != "" {
				args = append(args, "--proxy", proxy)
			}
			if in.Insecure {
				args = append(args, "--insecure")
			}
			if t.allowPrivateLab() {
				args = append(args, "--allow-private-lab")
			}
			if t.strictDNSEnabled() {
				args = append(args, "--strict-dns")
			}

			out, err := t.runTaskPythonToolWithBudget(ctx, filepath.Dir(in.OutJSON), args, nil, 120*time.Second, max(in.Concurrency, 4))
			if err != nil {
				return jsonResult(map[string]any{
					"error":   fmt.Sprintf("race engine execution failed: %v", err),
					"output":  string(out),
					"command": strings.Join(append([]string{resolvePythonBin()}, args...), " "),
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

			// Dual-write confirmed race conditions into PrimitiveGraph via t.persistPrimitive
			var registeredPrimitives []Primitive
			if report.Summary.IsVulnerable {
				prim := t.persistPrimitive(in.AssetID, Primitive{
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
				}, true)
				registeredPrimitives = append(registeredPrimitives, prim)
			}
			if t.taskID > 0 {
				tb := GetTaskBlackboard(t.taskID)
				host := extractHostFromRawURL(in.URL)
				if report.Summary.IsVulnerable {
					tb.RecordBreakthrough(host, "", in.URL, "web_test_race_condition", "last_byte_race_sync", "", "", "", "", "")
				} else {
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:            host,
						EndpointPattern: in.URL,
						ToolName:        "web_test_race_condition",
						Class:           FailNone,
						Success:         false,
						Technique:       "last_byte_race_sync",
					})
				}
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
			relSlot, pErr := t.preflightProgramHTTP(ctx, in.Method, in.URL)
			if pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			}
			defer relSlot()

			// Construct unique per-call temporary single-endpoint and roles files (concurrency-safe)
			tmpDir, mkErr := os.MkdirTemp("", "artex_auth_audit_*")
			if mkErr != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to create temp dir: %v", mkErr)})
			}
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
			_ = os.WriteFile(epFile, epBytes, 0600)
			_ = os.WriteFile(rolesFile, rolesBytes, 0600)

			scriptPath := resolveSkillScript("skills", "web-hunter", "scripts", "auth_matrix.py")
			args := []string{
				scriptPath,
				"--endpoints-json", epFile,
				"--roles-config", rolesFile,
				"--out-json", reportFile,
			}
			if proxy := resolveSessionProxyURL(nil); proxy != "" {
				args = append(args, "--proxy", proxy)
			}
			if t.allowPrivateLab() {
				args = append(args, "--allow-private-lab")
			}
			if t.strictDNSEnabled() {
				args = append(args, "--strict-dns")
			}
			out, err := t.runTaskPythonToolWithBudget(ctx, filepath.Dir(reportFile), args, nil, 120*time.Second, 4)
			if err != nil {
				if t.taskID > 0 {
					fc := ClassifyFailure(0, nil, err.Error()+" "+string(out))
					if fc.Class != FailNone {
						GetTaskBlackboard(t.taskID).RecordFailure(fc)
					}
				}
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("audit execution failed: %v", err),
					"output": string(out),
				})
			}

			reportBytes, _ := os.ReadFile(reportFile)
			var parsed map[string]any
			_ = json.Unmarshal(reportBytes, &parsed)
			if findingsRaw, ok := parsed["findings"].([]any); ok && len(findingsRaw) > 0 {
				var regPrims []Primitive
				for _, rf := range findingsRaw {
					fm, _ := rf.(map[string]any)
					if fm == nil {
						continue
					}
					vuln, _ := fm["vulnerability"].(string)
					ep, _ := fm["endpoint"].(string)
					if ep == "" {
						ep = in.URL
					}
					meth, _ := fm["method"].(string)
					if meth == "" {
						meth = in.Method
					}
					prim := t.persistPrimitive(in.AssetID, Primitive{
						Class:      ClassAuthBypass,
						Name:       fmt.Sprintf("%s: %s %s", vuln, meth, ep),
						Confidence: "verified",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields: []Capability{
							{Type: "ACCESS", Key: "AUTHORIZATION_BYPASS", Value: fmt.Sprintf("%s %s", meth, ep)},
						},
						Context: map[string]any{
							"url":     in.URL,
							"method":  meth,
							"finding": fm,
						},
					}, true)
					regPrims = append(regPrims, prim)
				}
				if parsed == nil {
					parsed = map[string]any{}
				}
				parsed["registered_primitives"] = regPrims
				if t.taskID > 0 {
					host := extractHostFromRawURL(in.URL)
					tb := GetTaskBlackboard(t.taskID)
					tb.RecordBreakthrough(host, "", in.URL, "web_audit_endpoint_access", "endpoint_access_differential", "", "", "", "", "")
				}
			}

			return jsonResult(parsed)
		},
	)
}
