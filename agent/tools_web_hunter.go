package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// resolveWebHunterScript locates a script path either from current directory, parent directory, or /app container path.
func resolveWebHunterScript(parts ...string) string {
	return resolveSkillScript(parts...)
}

// webCrawlSPA executes the Playwright headless SPA crawler to extract routes, forms, and tokens.
func (t *ToolSet) webCrawlSPA() actool.CoreTool {
	return writeTool(
		"web_crawl_spa",
		"Execute autonomous Single-Page Application (SPA) crawl using headless Playwright Chromium. Discovers dynamic client-side routes, shadow DOM elements, and interactive forms, dumps localStorage/sessionStorage and JWT tokens, and routes traffic through an upstream HTTP proxy (Burp Suite). Automatically registers extracted authentication tokens as candidate Primitives.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url": map[string]any{
					"type":        "string",
					"description": "Target entrypoint URL to crawl (e.g. 'https://app.target.com/' or 'http://localhost:3000').",
				},
				"depth": map[string]any{
					"type":        "integer",
					"description": "Maximum click and navigation depth (defaults to 3).",
				},
				"max_pages": map[string]any{
					"type":        "integer",
					"description": "Maximum number of pages/routes to visit (defaults to 25).",
				},
				"proxy": map[string]any{
					"type":        "string",
					"description": "Upstream HTTP proxy (defaults to 'http://127.0.0.1:8080').",
				},
				"storage_state": map[string]any{
					"type":        "string",
					"description": "Optional path to Playwright storageState JSON file with pre-authenticated sessions.",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Path to write crawl_manifest.json (defaults to .artex_build/crawl_manifest.json).",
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
				URL          string `json:"url"`
				Depth        int    `json:"depth"`
				MaxPages     int    `json:"max_pages"`
				Proxy        string `json:"proxy"`
				StorageState string `json:"storage_state"`
				OutJSON      string `json:"out_json"`
				AssetID      int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Depth <= 0 {
				in.Depth = 3
			}
			if in.MaxPages <= 0 {
				in.MaxPages = 25
			}
			if in.Proxy == "" {
				in.Proxy = "http://127.0.0.1:8080"
			}
			if in.OutJSON == "" {
				in.OutJSON = filepath.Join(".artex_build", "crawl_manifest.json")
			}

			scriptPath := resolveWebHunterScript("skills", "web-hunter", "scripts", "spa_crawler.py")
			args := []string{
				scriptPath,
				"--url", in.URL,
				"--depth", strconv.Itoa(in.Depth),
				"--max-pages", strconv.Itoa(in.MaxPages),
				"--proxy", in.Proxy,
				"--out-json", in.OutJSON,
			}
			storageState := strings.TrimSpace(in.StorageState)
			if storageState == "" {
				storageState = GetTaskPlaywrightProfile(t.taskID)
			}
			if storageState == "" {
				storageState = strings.TrimSpace(os.Getenv("ARTEX_AUTH_STORAGE_STATE"))
			}
			if storageState != "" {
				args = append(args, "--storage-state", resolveAuthStorageState(storageState))
			}

			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":   fmt.Sprintf("spa crawler failed: %v", err),
					"output":  string(out),
					"command": cmd.String(),
				})
			}

			manifestData, err := os.ReadFile(in.OutJSON)
			if err != nil {
				return jsonResult(map[string]any{
					"status":  "completed",
					"output":  string(out),
					"warning": fmt.Sprintf("failed to read manifest file: %v", err),
				})
			}

			var manifest struct {
				Target         string `json:"target"`
				Summary        map[string]any `json:"summary"`
				DiscoveredRoutes []any `json:"discovered_routes"`
				DiscoveredEndpoints []any `json:"discovered_endpoints"`
				Forms          []any `json:"forms"`
				AuthArtifacts  struct {
					Cookies       []map[string]any `json:"cookies"`
					LocalStorage  map[string]any   `json:"local_storage"`
					SessionStorage map[string]any  `json:"session_storage"`
					JWTTokens     []string         `json:"jwt_tokens"`
				} `json:"auth_artifacts"`
			}
			_ = json.Unmarshal(manifestData, &manifest)

			// Register discovered auth tokens into PrimitiveGraph
			pg := t.PrimitiveGraph()
			var registeredPrimitives []Primitive
			if pg != nil {
				for idx, tok := range manifest.AuthArtifacts.JWTTokens {
					prim := pg.Register(Primitive{
						Class:      ClassAuthBypass,
						Name:       fmt.Sprintf("Discovered JWT Token #%d", idx+1),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields: []Capability{
							{
								Type:  "TOKEN",
								Key:   "JWT_BEARER",
								Value: tok,
							},
						},
						Context: map[string]any{
							"token_snippet": tok[:min(len(tok), 32)] + "...",
							"origin_url":    in.URL,
						},
					})
					registeredPrimitives = append(registeredPrimitives, prim)
				}
			}

			return jsonResult(map[string]any{
				"status":                "success",
				"target":                manifest.Target,
				"summary":               manifest.Summary,
				"discovered_routes_cnt": len(manifest.DiscoveredRoutes),
				"discovered_endpoints":  manifest.DiscoveredEndpoints,
				"forms_count":           len(manifest.Forms),
				"jwt_tokens_count":      len(manifest.AuthArtifacts.JWTTokens),
				"manifest_file":         in.OutJSON,
				"registered_primitives": registeredPrimitives,
			})
		},
	)
}

// webBurpProxyHistory queries HTTP transactions recorded in Burp Suite Pro.
func (t *ToolSet) webBurpProxyHistory() actool.CoreTool {
	return readTool(
		"web_burp_proxy_history",
		"Query and filter HTTP transactions captured in PortSwigger Burp Suite Pro proxy history. Supports URL regex matching, HTTP method, and response status filtering.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url_pattern": map[string]any{
					"type":        "string",
					"description": "Regex or substring to filter requested URLs.",
				},
				"method": map[string]any{
					"type":        "string",
					"description": "Filter by HTTP method (e.g. 'GET', 'POST').",
				},
				"status_code": map[string]any{
					"type":        "integer",
					"description": "Filter by HTTP response status code (e.g. 200, 302, 500).",
				},
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum number of transactions to return (default: 50).",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URLPattern string `json:"url_pattern"`
				Method     string `json:"method"`
				StatusCode int    `json:"status_code"`
				Limit      int    `json:"limit"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			argsMap := map[string]any{
				"url_pattern": in.URLPattern,
				"method":      in.Method,
				"status_code": in.StatusCode,
				"limit":       in.Limit,
			}
			argsJSON, _ := json.Marshal(argsMap)

			scriptPath := resolveWebHunterScript("skills", "web-hunter", "scripts", "burp_mcp_server.py")
			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), scriptPath, "--call", "burp_get_proxy_history", "--args", string(argsJSON))
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("burp history query failed: %v", err), "output": string(out)})
			}

			var res any
			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			return jsonResult(res)
		},
	)
}

// webBurpSendRepeater replays an HTTP request through Burp Suite's engine with proxy tracking.
func (t *ToolSet) webBurpSendRepeater() actool.CoreTool {
	return writeTool(
		"web_burp_send_repeater",
		"Replay an HTTP request through Burp Suite Pro's repeater/proxy network stack with automated cookie jar tracking and SSL/TLS negotiation.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"raw_request": map[string]any{
					"type":        "string",
					"description": "Raw RFC 7230 HTTP request string (method, path, headers, and body).",
				},
				"target_host": map[string]any{
					"type":        "string",
					"description": "Target hostname or IP address.",
				},
				"target_port": map[string]any{
					"type":        "integer",
					"description": "Target port (defaults to 443 if HTTPS, 80 if HTTP).",
				},
				"use_https": map[string]any{
					"type":        "boolean",
					"description": "Whether to use TLS/HTTPS (default: false).",
				},
			},
			"required": []any{"raw_request", "target_host"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				RawRequest string `json:"raw_request"`
				TargetHost string `json:"target_host"`
				TargetPort int    `json:"target_port"`
				UseHTTPS   bool   `json:"use_https"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			argsMap := map[string]any{
				"raw_request": in.RawRequest,
				"target_host": in.TargetHost,
				"target_port": in.TargetPort,
				"use_https":   in.UseHTTPS,
			}
			argsJSON, _ := json.Marshal(argsMap)

			scriptPath := resolveWebHunterScript("skills", "web-hunter", "scripts", "burp_mcp_server.py")
			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), scriptPath, "--call", "burp_send_repeater", "--args", string(argsJSON))
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("repeater request failed: %v", err), "output": string(out)})
			}

			var res any
			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			return jsonResult(res)
		},
	)
}

// webBurpActiveScan dispatches an active vulnerability audit to Burp Scanner.
func (t *ToolSet) webBurpActiveScan() actool.CoreTool {
	return writeTool(
		"web_burp_active_scan",
		"Launch an active security audit task using Burp Suite Pro's Scanner on a specific URL and parameter insertion points.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target_url": map[string]any{
					"type":        "string",
					"description": "Target endpoint URL to audit with Burp Scanner.",
				},
				"insertion_points": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "string",
					},
					"description": "Specific query or body parameter insertion points to audit.",
				},
			},
			"required": []any{"target_url"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TargetURL       string   `json:"target_url"`
				InsertionPoints []string `json:"insertion_points"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			argsMap := map[string]any{
				"target_url":       in.TargetURL,
				"insertion_points": in.InsertionPoints,
			}
			argsJSON, _ := json.Marshal(argsMap)

			scriptPath := resolveWebHunterScript("skills", "web-hunter", "scripts", "burp_mcp_server.py")
			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), scriptPath, "--call", "burp_active_scan", "--args", string(argsJSON))
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("active scan dispatch failed: %v", err), "output": string(out)})
			}

			var res any
			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			return jsonResult(res)
		},
	)
}

// webBurpPollCollaborator queries Burp Collaborator for out-of-band (OAST) interactions.
func (t *ToolSet) webBurpPollCollaborator() actool.CoreTool {
	return readTool(
		"web_burp_poll_collaborator",
		"Poll Burp Collaborator out-of-band server to check for asynchronous DNS, HTTP, or SMTP callbacks triggered by injected blind payloads. Registers confirmed out-of-band interactions as Primitives in the exploit graph.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"payload_id": map[string]any{
					"type":        "string",
					"description": "Collaborator payload subdomain or tracking secret.",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID for registering discovered primitives.",
				},
			},
			"required": []any{"payload_id"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				PayloadID string `json:"payload_id"`
				AssetID   int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			argsMap := map[string]any{
				"payload_id": in.PayloadID,
			}
			argsJSON, _ := json.Marshal(argsMap)

			scriptPath := resolveWebHunterScript("skills", "web-hunter", "scripts", "burp_mcp_server.py")
			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), scriptPath, "--call", "burp_poll_collaborator", "--args", string(argsJSON))
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("collaborator poll failed: %v", err), "output": string(out)})
			}

			var res struct {
				Status       string `json:"status"`
				PayloadID    string `json:"payload_id"`
				Interactions []struct {
					Type      string `json:"type"`
					ClientIP  string `json:"client_ip"`
					Timestamp string `json:"timestamp"`
					Data      string `json:"data"`
				} `json:"interactions"`
			}
			_ = json.Unmarshal(out, &res)

			pg := t.PrimitiveGraph()
			var registeredPrimitives []Primitive
			if pg != nil && len(res.Interactions) > 0 {
				prim := pg.Register(Primitive{
					Class:      ClassSSRFPivot,
					Name:       fmt.Sprintf("Confirmed OAST Callback: %s", in.PayloadID),
					Confidence: "verified",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields: []Capability{
						{
							Type:  "ACCESS",
							Key:   "OUT_OF_BAND_CALLBACK",
							Value: fmt.Sprintf("Payload: %s, Protocol: %s", in.PayloadID, res.Interactions[0].Type),
						},
					},
					Context: map[string]any{
						"payload_id":   in.PayloadID,
						"interactions": res.Interactions,
					},
				})
				registeredPrimitives = append(registeredPrimitives, prim)
			}

			return jsonResult(map[string]any{
				"status":                res.Status,
				"payload_id":            res.PayloadID,
				"interactions_count":    len(res.Interactions),
				"interactions":          res.Interactions,
				"registered_primitives": registeredPrimitives,
			})
		},
	)
}

// webBurpGetIssues harvests security findings from Burp Scanner.
func (t *ToolSet) webBurpGetIssues() actool.CoreTool {
	return readTool(
		"web_burp_get_issues",
		"Retrieve security vulnerabilities (SQLi, XSS, SSRF, IDOR, CORS misconfigurations) detected by Burp Suite Scanner. Automatically registers findings into the ARTEX PrimitiveGraph.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url_prefix": map[string]any{
					"type":        "string",
					"description": "Filter issues by target URL prefix.",
				},
				"severity": map[string]any{
					"type":        "string",
					"description": "Filter by severity (e.g. 'High', 'Medium', 'Low').",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID for registering discovered primitives.",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URLPrefix string `json:"url_prefix"`
				Severity  string `json:"severity"`
				AssetID   int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			argsMap := map[string]any{
				"url_prefix": in.URLPrefix,
				"severity":   in.Severity,
			}
			argsJSON, _ := json.Marshal(argsMap)

			scriptPath := resolveWebHunterScript("skills", "web-hunter", "scripts", "burp_mcp_server.py")
			cmd := sandbox.CommandContext(ctx, resolvePythonBin(), scriptPath, "--call", "burp_get_scan_issues", "--args", string(argsJSON))
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("get scan issues failed: %v", err), "output": string(out)})
			}

			var res struct {
				Status      string `json:"status"`
				TotalIssues int    `json:"total_issues"`
				Issues      []struct {
					Name        string `json:"name"`
					URL         string `json:"url"`
					Path        string `json:"path"`
					Severity    string `json:"severity"`
					Confidence  string `json:"confidence"`
					Description string `json:"description"`
				} `json:"issues"`
			}
			_ = json.Unmarshal(out, &res)

			pg := t.PrimitiveGraph()
			var registeredPrimitives []Primitive
			if pg != nil {
				for _, iss := range res.Issues {
					pClass := ClassInfoLeak
					lowerName := strings.ToLower(iss.Name)
					if strings.Contains(lowerName, "sql") || strings.Contains(lowerName, "command") || strings.Contains(lowerName, "code") {
						pClass = ClassCodeExecution
					} else if strings.Contains(lowerName, "ssrf") {
						pClass = ClassSSRFPivot
					} else if strings.Contains(lowerName, "xss") || strings.Contains(lowerName, "csrf") || strings.Contains(lowerName, "idor") {
						pClass = ClassAuthBypass
					} else if strings.Contains(lowerName, "file") || strings.Contains(lowerName, "traversal") {
						pClass = ClassArbitraryRead
					}

					prim := pg.Register(Primitive{
						Class:      pClass,
						Name:       fmt.Sprintf("Burp Scanner: %s", iss.Name),
						Confidence: strings.ToLower(iss.Confidence),
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields: []Capability{
							{
								Type:  "VULNERABILITY",
								Key:   iss.Name,
								Value: iss.URL,
							},
						},
						Context: map[string]any{
							"severity":    iss.Severity,
							"description": iss.Description,
							"url":         iss.URL,
						},
					})
					registeredPrimitives = append(registeredPrimitives, prim)
				}
			}

			return jsonResult(map[string]any{
				"status":                res.Status,
				"total_issues":          len(res.Issues),
				"issues":                res.Issues,
				"registered_primitives": registeredPrimitives,
			})
		},
	)
}

// webCrawlStateGraph executes the directed state-space graph crawler for modern SPAs (Phase 22).
func (t *ToolSet) webCrawlStateGraph() actool.CoreTool {
	return writeTool(
		"web_crawl_state_graph",
		"Execute industrial-grade directed state-space graph crawler for modern SPAs (React, Next.js, Vue). Models application as G=(V,E) where vertices are normalized structural DOM hashes and edges are interactive user actions. Hardened against session-destroying logout loops (Trap 1) and DOM hash volatility (Trap 2). Intercepts all runtime XHR/Fetch/WebSocket requests to map UI states directly to underlying API endpoints.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url": map[string]any{
					"type":        "string",
					"description": "Target base URL to explore state transitions (e.g. 'https://app.target.com/' or 'http://localhost:3000').",
				},
				"cookies": map[string]any{
					"type":        "string",
					"description": "Optional JSON string or path to cookie file containing authenticated session cookies.",
				},
				"max_states": map[string]any{
					"type":        "integer",
					"description": "Maximum number of unique DOM states to discover (defaults to 25, ceiling 50).",
				},
				"max_depth": map[string]any{
					"type":        "integer",
					"description": "Maximum transition depth from initial view (defaults to 3).",
				},
				"headless": map[string]any{
					"type":        "boolean",
					"description": "Run Playwright in headless mode (defaults to true).",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Output path for state_graph.json (defaults to .artex_build/state_graph.json).",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID for registering discovered endpoints in the knowledge graph.",
				},
			},
			"required": []any{"url"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URL       string `json:"url"`
				Cookies   string `json:"cookies"`
				MaxStates int    `json:"max_states"`
				MaxDepth  int    `json:"max_depth"`
				Headless  *bool  `json:"headless"`
				OutJSON   string `json:"out_json"`
				AssetID   int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.MaxStates <= 0 {
				in.MaxStates = 25
			}
			if in.MaxDepth <= 0 {
				in.MaxDepth = 3
			}
			headless := true
			if in.Headless != nil {
				headless = *in.Headless
			}
			if in.OutJSON == "" {
				in.OutJSON = filepath.Join(".artex_build", "state_graph.json")
			}

			if err := os.MkdirAll(filepath.Dir(in.OutJSON), 0755); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to create output dir: %v", err)})
			}

			scriptPath := resolveSkillScript("skills", "web-hunter", "scripts", "state_graph_crawler.py")
			pythonBin := resolvePythonBin()

			args := []string{
				scriptPath,
				"--url", in.URL,
				"--max-states", strconv.Itoa(in.MaxStates),
				"--max-depth", strconv.Itoa(in.MaxDepth),
				"--output", in.OutJSON,
			}
			cookies := strings.TrimSpace(in.Cookies)
			if cookies == "" {
				if boundState := GetTaskPlaywrightProfile(t.taskID); boundState != "" {
					cookies = resolveAuthStorageState(boundState)
				} else if envState := strings.TrimSpace(os.Getenv("ARTEX_AUTH_STORAGE_STATE")); envState != "" {
					cookies = resolveAuthStorageState(envState)
				}
			}
			if cookies != "" {
				args = append(args, "--cookies", cookies)
			}
			if headless {
				args = append(args, "--headless")
			}

			cmd := sandbox.CommandContext(ctx, pythonBin, args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("state graph crawler execution failed: %v", err),
					"output": string(out),
				})
			}

			rawBytes, err := os.ReadFile(in.OutJSON)
			if err != nil {
				return jsonResult(map[string]any{
					"error": fmt.Sprintf("failed to read output file %s: %v", in.OutJSON, err),
				})
			}

			var graphData struct {
				Target                  string           `json:"target"`
				TotalStates             int              `json:"total_states"`
				TotalTransitions        int              `json:"total_transitions"`
				TotalAPIEndpoints       int              `json:"total_api_endpoints"`
				States                  []map[string]any `json:"states"`
				Edges                   []map[string]any `json:"edges"`
				APIEndpoints            []map[string]any `json:"api_endpoints"`
				DestructiveEdgesBlocked []map[string]any `json:"destructive_edges_blocked"`
			}
			if err := json.Unmarshal(rawBytes, &graphData); err != nil {
				return jsonResult(map[string]any{
					"error": fmt.Sprintf("failed to parse graph JSON: %v", err),
				})
			}

			// Register discovered API endpoints as Primitives
			var registeredPrimitives []Primitive
			pg := t.PrimitiveGraph()
			if pg != nil {
				for _, api := range graphData.APIEndpoints {
					method, _ := api["method"].(string)
					apiURL, _ := api["url"].(string)
					stateID, _ := api["state_id"].(string)

					prim := pg.Register(Primitive{
						Class:      ClassInfoLeak,
						Name:       fmt.Sprintf("Discovered API: %s %s", method, apiURL),
						Confidence: "high",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields: []Capability{
							{
								Type:  "API_ENDPOINT",
								Key:   method,
								Value: apiURL,
							},
						},
						Context: map[string]any{
							"state_id":      stateID,
							"method":        method,
							"url":           apiURL,
							"resource_type": api["resource_type"],
						},
					})
					registeredPrimitives = append(registeredPrimitives, prim)
				}
			}

			return jsonResult(map[string]any{
				"status":                     "success",
				"target":                     graphData.Target,
				"total_states":               graphData.TotalStates,
				"total_transitions":          graphData.TotalTransitions,
				"total_api_endpoints":        graphData.TotalAPIEndpoints,
				"destructive_edges_blocked":  len(graphData.DestructiveEdgesBlocked),
				"output_path":                in.OutJSON,
				"registered_api_primitives":  len(registeredPrimitives),
			})
		},
	)
}

// webPivotCloudSSRF executes autonomous multi-cloud metadata SSRF probing with IP bypasses (Phase 22).
func (t *ToolSet) webPivotCloudSSRF() actool.CoreTool {
	return writeTool(
		"web_pivot_cloud_ssrf",
		"Autonomous multi-cloud metadata SSRF exploitation and filter bypass suite targeting AWS (IMDSv1 & IMDSv2 token handshake), GCP, Azure, Kubernetes, and local file inclusion. Hardened with SSRF vector bifurcation: Vector A (URL-only GET probes with 10+ IP encoding bypasses like decimal 2852039166, hex 0xa9fea9fe, octal 0251.0376.0251.0376, nip.io DNS rebinding), Vector B (header-capable IMDSv2 token acquisition and GCP Metadata-Flavor headers), and Vector C (blind SSRF OOB canary injection). Automatically harvests AWS credentials, GCP tokens, and Azure JWTs and registers them as AccessKey/SessionToken primitives.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url": map[string]any{
					"type":        "string",
					"description": "Target endpoint URL with vulnerable sink or parameter (e.g. 'https://api.target.com/export?url=').",
				},
				"param": map[string]any{
					"type":        "string",
					"description": "Parameter name to inject (defaults to 'url').",
				},
				"method": map[string]any{
					"type":        "string",
					"description": "HTTP method to dispatch candidate requests ('GET' or 'POST', defaults to 'GET').",
				},
				"oob_domain": map[string]any{
					"type":        "string",
					"description": "Custom OOB listener domain for blind SSRF canary callbacks (optional).",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Path to write cloud_ssrf_report.json (defaults to .artex_build/cloud_ssrf_report.json).",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID for registering discovered cloud credentials.",
				},
			},
			"required": []any{"url"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URL       string `json:"url"`
				Param     string `json:"param"`
				Method    string `json:"method"`
				OOBDomain string `json:"oob_domain"`
				OutJSON   string `json:"out_json"`
				AssetID   int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			if in.Param == "" {
				in.Param = "url"
			}
			if in.Method == "" {
				in.Method = "GET"
			}
			if in.OutJSON == "" {
				in.OutJSON = filepath.Join(".artex_build", "cloud_ssrf_report.json")
			}

			if err := os.MkdirAll(filepath.Dir(in.OutJSON), 0755); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to create output dir: %v", err)})
			}

			scriptPath := resolveSkillScript("skills", "web-hunter", "scripts", "cloud_ssrf_pivot.py")
			pythonBin := resolvePythonBin()

			args := []string{
				scriptPath,
				"--url", in.URL,
				"--param", in.Param,
				"--method", strings.ToUpper(in.Method),
				"--output", in.OutJSON,
			}
			if in.OOBDomain != "" {
				args = append(args, "--oob-domain", in.OOBDomain)
			}

			cmd := sandbox.CommandContext(ctx, pythonBin, args...)
			out, err := cmd.CombinedOutput()
			if err != nil {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("cloud ssrf pivot execution failed: %v", err),
					"output": string(out),
				})
			}

			rawBytes, err := os.ReadFile(in.OutJSON)
			if err != nil {
				return jsonResult(map[string]any{
					"error": fmt.Sprintf("failed to read output file %s: %v", in.OutJSON, err),
				})
			}

			var reportData struct {
				Target                   string           `json:"target"`
				Param                    string           `json:"param"`
				Method                   string           `json:"method"`
				TotalExploitableFindings int              `json:"total_exploitable_findings"`
				Findings                 []map[string]any `json:"findings"`
				BlindOOBCanary           map[string]any   `json:"blind_oob_canary"`
			}
			if err := json.Unmarshal(rawBytes, &reportData); err != nil {
				return jsonResult(map[string]any{
					"error": fmt.Sprintf("failed to parse SSRF JSON report: %v", err),
				})
			}

			// Register discovered cloud credentials and SSRF pivots as Primitives
			var registeredPrimitives []Primitive
			pg := t.PrimitiveGraph()
			if pg != nil {
				for _, finding := range reportData.Findings {
					provider, _ := finding["cloud_provider"].(string)
					vector, _ := finding["vector"].(string)
					probeURL, _ := finding["probe_url"].(string)
					proof, _ := finding["proof"].(map[string]any)

					pClass := ClassSSRFPivot
					var caps []Capability

					if keyID, ok := proof["aws_access_key_id"].(string); ok && keyID != "" {
						pClass = ClassInfoLeak
						caps = append(caps, Capability{
							Type:  "AWS_ACCESS_KEY_ID",
							Key:   keyID,
							Value: fmt.Sprintf("%v", proof["aws_secret_access_key"]),
						})
					} else if token, ok := proof["gcp_oauth_token"].(string); ok && token != "" {
						pClass = ClassInfoLeak
						caps = append(caps, Capability{
							Type:  "GCP_OAUTH_TOKEN",
							Key:   "Bearer",
							Value: token,
						})
					} else if token, ok := proof["azure_bearer_token"].(string); ok && token != "" {
						pClass = ClassInfoLeak
						caps = append(caps, Capability{
							Type:  "AZURE_JWT_TOKEN",
							Key:   "Bearer",
							Value: token,
						})
					}

					prim := pg.Register(Primitive{
						Class:      pClass,
						Name:       fmt.Sprintf("Cloud SSRF Exfiltration: %s via %s", provider, vector),
						Confidence: "confirmed",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     caps,
						Context: map[string]any{
							"cloud_provider": provider,
							"vector":         vector,
							"probe_url":      probeURL,
							"proof":          proof,
						},
					})
					registeredPrimitives = append(registeredPrimitives, prim)
				}
			}

			return jsonResult(map[string]any{
				"status":                     "success",
				"target":                     reportData.Target,
				"total_exploitable_findings": reportData.TotalExploitableFindings,
				"findings":                   reportData.Findings,
				"blind_oob_canary":           reportData.BlindOOBCanary,
				"output_path":                in.OutJSON,
				"registered_primitives":      len(registeredPrimitives),
			})
		},
	)
}
