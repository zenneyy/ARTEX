package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/opsec"
	actool "github.com/Autumn-27/norma/tool"
)

var (
	burpCircuitOpenUntil atomic.Int64 // global unix nanos until next Burp probe retries (taskID==0)
	burpTaskCircuitMu    sync.RWMutex
	burpTaskCircuitUntil = map[int64]int64{} // per-task unix nanos until next Burp probe retries
)

func isBurpCircuitOpen() bool {
	until := burpCircuitOpenUntil.Load()
	return until > 0 && time.Now().UnixNano() < until
}

func isBurpCircuitOpenForTask(taskID int64) bool {
	if taskID <= 0 {
		return isBurpCircuitOpen()
	}
	burpTaskCircuitMu.RLock()
	until := burpTaskCircuitUntil[taskID]
	burpTaskCircuitMu.RUnlock()
	return until > 0 && time.Now().UnixNano() < until
}

func (t *ToolSet) isBurpCircuitOpen() bool {
	if t != nil && t.taskID > 0 {
		return isBurpCircuitOpenForTask(t.taskID)
	}
	return isBurpCircuitOpen()
}

func resetBurpCircuitForTask(taskID int64) {
	if taskID <= 0 {
		burpCircuitOpenUntil.Store(0)
		return
	}
	burpTaskCircuitMu.Lock()
	delete(burpTaskCircuitUntil, taskID)
	burpTaskCircuitMu.Unlock()
}

func tripBurpCircuit(t *ToolSet, mcpTool string, reason string) {
	until := time.Now().Add(30 * time.Second).UnixNano()
	if t != nil && t.taskID > 0 {
		now := time.Now().UnixNano()
		burpTaskCircuitMu.Lock()
		for k, v := range burpTaskCircuitUntil {
			if v <= now {
				delete(burpTaskCircuitUntil, k)
			}
		}
		burpTaskCircuitUntil[t.taskID] = until
		burpTaskCircuitMu.Unlock()
		tb := GetTaskBlackboard(t.taskID)
		tb.RecordFailure(FailureClassification{
			Class:     FailToolUnavailable,
			Pivots:    []string{"use_native_http_or_oast", "use_intruder_python"},
			Directive: fmt.Sprintf("Burp MCP (%s) unavailable; failing over transparently to ARTEX native engine (%s).", mcpTool, reason),
		})
		tb.RecordAttemptOutcome(AttemptOutcome{
			Host:        "burp-mcp",
			ToolName:    mcpTool,
			Class:       FailToolUnavailable,
			Success:     false,
			ErrorSample: reason,
		})
		return
	}
	burpCircuitOpenUntil.Store(until)
}

// resolveWebHunterScript locates a script path either from current directory, parent directory, or /app container path.
func resolveWebHunterScript(parts ...string) string {
	return resolveSkillScript(parts...)
}

// defaultBurpProxyURL returns the configured Burp Suite Pro HTTP proxy URL.
func defaultBurpProxyURL() string {
	return DefaultBurpProxyURL()
}

func isLocalBurpTool(mcpTool string) bool {
	switch mcpTool {
	case "burp_decode_encode", "burp_compare", "burp_analyze_tokens", "burp_list_bchecks", "burp_manage_bcheck":
		return true
	default:
		return false
	}
}

func runBurpMCPToolWithEnv(ctx context.Context, mcpTool string, argsMap map[string]any, extraEnv []string) ([]byte, error) {
	cfg := ResolveBurpConfig()
	payload := make(map[string]any, len(argsMap)+2)
	for k, v := range argsMap {
		payload[k] = v
	}
	if cfg.APIKey != "" {
		payload["_burp_api_key"] = cfg.APIKey
	}
	mergedEnv := make([]string, 0, len(extraEnv)+4)
	mergedEnv = append(mergedEnv, extraEnv...)
	if cfg.Host != "" {
		mergedEnv = append(mergedEnv, "BURP_HOST="+cfg.Host)
	}
	if cfg.RestURL != "" {
		mergedEnv = append(mergedEnv, "BURP_REST_URL="+cfg.RestURL)
	}
	if cfg.ProxyURL != "" {
		mergedEnv = append(mergedEnv, "BURP_PROXY_URL="+cfg.ProxyURL)
	}
	if cfg.MCPURL != "" {
		mergedEnv = append(mergedEnv, "BURP_MCP_URL="+cfg.MCPURL)
	}
	argsJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	scriptPath := resolveWebHunterScript("skills", "web-hunter", "scripts", "burp_mcp_server.py")
	return runPythonToolWithEnv(ctx, "", []string{scriptPath, "--call", mcpTool, "--args-stdin"}, mergedEnv, argsJSON)
}

func runBurpMCPTool(ctx context.Context, mcpTool string, argsMap map[string]any) ([]byte, error) {
	return runBurpMCPToolWithEnv(ctx, mcpTool, argsMap, nil)
}

func isBurpConnectivityFailure(errMsg string, probeDoc map[string]any) bool {
	if probeDoc != nil {
		if ce, ok := probeDoc["connectivity_error"].(bool); ok {
			return ce
		}
		if stStr, _ := probeDoc["status"].(string); strings.EqualFold(stStr, "offline") ||
			strings.EqualFold(stStr, "unreachable") {
			return true
		}
	}
	low := strings.ToLower(errMsg)
	for _, tok := range []string{
		"connection refused", "connection reset", "timed out", "timeout",
		"eof", "unreachable", "offline", "proxy_only", "burp_rest_error",
		"mcp_error", "broken pipe", "network is unreachable", "failed to connect",
	} {
		if strings.Contains(low, tok) {
			return true
		}
	}
	return false
}

func (t *ToolSet) callBurpMCPWithCircuit(ctx context.Context, mcpTool string, argsMap map[string]any, allowProbeWhenOpen bool) ([]byte, error) {
	if t.isBurpCircuitOpen() && !allowProbeWhenOpen && !isLocalBurpTool(mcpTool) {
		return nil, fmt.Errorf("burp circuit open")
	}
	var extraEnv []string
	if t != nil {
		extraEnv = t.pythonExecEnv()
	}
	out, err := runBurpMCPToolWithEnv(ctx, mcpTool, argsMap, extraEnv)
	if err != nil {
		if isBurpConnectivityFailure(err.Error()+" "+string(out), nil) {
			tripBurpCircuit(t, mcpTool, err.Error()+" "+string(out))
		}
		return out, err
	}
	if len(out) > 0 {
		var probeDoc map[string]any
		if json.Unmarshal(out, &probeDoc) == nil && probeDoc != nil {
			stStr, _ := probeDoc["status"].(string)
			errStr, _ := probeDoc["error"].(string)
			if strings.EqualFold(stStr, "diagnostic") {
				reason := strings.TrimSpace(errStr)
				if reason == "" {
					reason, _ = probeDoc["message"].(string)
				}
				if reason == "" {
					reason = "status=" + stStr
				}
				return out, fmt.Errorf("burp MCP %s returned %s: %s", mcpTool, stStr, reason)
			}
			if strings.EqualFold(stStr, "error") || strings.EqualFold(stStr, "offline") || strings.EqualFold(stStr, "unreachable") || strings.TrimSpace(errStr) != "" {
				reason := strings.TrimSpace(errStr)
				if reason == "" {
					reason, _ = probeDoc["message"].(string)
				}
				if reason == "" {
					reason = "status=" + stStr
				}
				if isBurpConnectivityFailure(reason, probeDoc) {
					tripBurpCircuit(t, mcpTool, reason)
				}
				return out, fmt.Errorf("burp MCP %s returned %s: %s", mcpTool, stStr, reason)
			}
			if mcpTool == "burp_status" && stStr != "" &&
				!strings.EqualFold(stStr, "ok") && !strings.EqualFold(stStr, "connected") &&
				!strings.EqualFold(stStr, "healthy") && !strings.EqualFold(stStr, "running") &&
				!strings.EqualFold(stStr, "ready") {
				return out, nil
			}
		}
	}
	var tid int64
	if t != nil {
		tid = t.taskID
	}
	resetBurpCircuitForTask(tid)
	return out, nil
}

func callBurpMCPQuickForTask(ctx context.Context, taskID int64, mcpTool string, argsMap map[string]any) ([]byte, error) {
	ts := &ToolSet{taskID: taskID}
	hydrateQuickBurpToolSet(ctx, ts)
	return ts.callBurpMCPWithCircuit(ctx, mcpTool, argsMap, mcpTool == "burp_status")
}

func callBurpMCPQuickWithCircuit(ctx context.Context, mcpTool string, argsMap map[string]any) ([]byte, error) {
	return callBurpMCPQuickForTask(ctx, 0, mcpTool, argsMap)
}

// extractRawHTTPRequestPath parses the request-target path from the first line of a raw HTTP request.
func extractRawHTTPRequestPath(rawReq string) string {
	firstLine, _, _ := strings.Cut(strings.ReplaceAll(rawReq, "\r\n", "\n"), "\n")
	parts := strings.Fields(strings.TrimSpace(firstLine))
	if len(parts) >= 2 {
		return parts[1]
	}
	return "/"
}

// authorizeRawHTTPTargetHeld validates and holds a ProgramProfile slot until caller invokes the returned release func.
func (t *ToolSet) authorizeRawHTTPTargetHeld(ctx context.Context, host string, port int, useHTTPS bool, rawReq string) (bool, func(), string) {
	firstLine, _, _ := strings.Cut(strings.ReplaceAll(rawReq, "\r\n", "\n"), "\n")
	parts := strings.Fields(strings.TrimSpace(firstLine))
	method := "GET"
	if len(parts) >= 1 && parts[0] != "" {
		method = strings.ToUpper(parts[0])
	}
	reqPath := extractRawHTTPRequestPath(rawReq)
	targetURL := buildTargetURLFromHost(host, port, useHTTPS, reqPath)
	rel, err := t.preflightProgramHTTP(ctx, method, targetURL)
	if err != nil {
		return false, func() {}, err.Error()
	}
	if vErr := verifyProxiedTargetIPs(ctx, t.taskID, targetURL); vErr != nil {
		rel()
		return false, func() {}, vErr.Error()
	}
	return true, rel, ""
}

// authorizeRawHTTPTarget validates host/port/scheme + raw HTTP request-line path against scope, intercept rules, SSRF rules, ProgramProfile, and rate limit.
func (t *ToolSet) authorizeRawHTTPTarget(ctx context.Context, host string, port int, useHTTPS bool, rawReq string) (bool, string) {
	ok, rel, reason := t.authorizeRawHTTPTargetHeld(ctx, host, port, useHTTPS, rawReq)
	if rel != nil {
		rel()
	}
	return ok, reason
}

// authorizeWebTargetsHeldWithMethod validates every non-empty URL in targets via preflightProgramHTTP
// with the given HTTP method (so mutating/active scanners enforce dryRun) and holds 1 ProgramProfile slot.
func (t *ToolSet) authorizeWebTargetsHeldWithMethod(ctx context.Context, method string, targets []string) (bool, func(), string) {
	var holdRel func()
	if strings.TrimSpace(method) == "" {
		method = http.MethodGet
	}
	for _, raw := range targets {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		preCtx := ctx
		if holdRel != nil {
			preCtx = WithProgramSlotHeld(ctx)
		}
		rel, err := t.preflightProgramHTTP(preCtx, method, trimmed)
		if err != nil {
			if holdRel != nil {
				holdRel()
			}
			return false, func() {}, err.Error()
		}
		if holdRel == nil {
			holdRel = rel
		} else {
			rel()
		}
		if vErr := verifyProxiedTargetIPs(ctx, t.taskID, trimmed); vErr != nil {
			if holdRel != nil {
				holdRel()
			}
			return false, func() {}, vErr.Error()
		}
	}
	if holdRel == nil {
		holdRel = func() {}
	}
	return true, holdRel, ""
}

// authorizeWebTargetsHeld validates every non-empty URL in targets and holds 1 ProgramProfile slot for the tool call duration.
func (t *ToolSet) authorizeWebTargetsHeld(ctx context.Context, targets []string) (bool, func(), string) {
	return t.authorizeWebTargetsHeldWithMethod(ctx, http.MethodGet, targets)
}

// authorizeWebTargets validates every non-empty URL in targets via preflightProgramHTTP and SSRF IP verification.
func (t *ToolSet) authorizeWebTargets(ctx context.Context, targets []string) (bool, string) {
	ok, rel, reason := t.authorizeWebTargetsHeld(ctx, targets)
	if rel != nil {
		rel()
	}
	return ok, reason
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
					"description": "Maximum number of pages/routes to visit (defaults to task CapabilityProfile crawler_max_pages, 1000 at Level 20).",
				},
				"proxy": map[string]any{
					"type":        "string",
					"description": "Upstream HTTP proxy (defaults to 'http://127.0.0.1:8080').",
				},
				"storage_state": map[string]any{
					"type":        "string",
					"description": "Optional path to Playwright storageState JSON file with pre-authenticated sessions.",
				},
				"login_url": map[string]any{
					"type":        "string",
					"description": "Optional interactive login/SSO entry URL before crawling.",
				},
				"username": map[string]any{
					"type":        "string",
					"description": "Optional username/email for form-based login before crawling.",
				},
				"password": map[string]any{
					"type":        "string",
					"description": "Optional password for form-based login before crawling.",
				},
				"totp_secret": map[string]any{
					"type":        "string",
					"description": "Optional Base32 TOTP secret for 2FA step during login.",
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
				LoginURL     string `json:"login_url"`
				Username     string `json:"username"`
				Password     string `json:"password"`
				TOTPSecret   string `json:"totp_secret"`
				OutJSON      string `json:"out_json"`
				AssetID      int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if rel, pErr := t.preflightProgramHTTP(ctx, "GET", in.URL); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			} else {
				// Release the Go concurrency slot before launching Playwright so multi-minute browser crawls do not starve sibling HTTP tools.
				rel()
			}
			if vErr := verifyProxiedTargetIPs(ctx, t.taskID, in.URL); vErr != nil {
				return jsonResult(map[string]any{"error": vErr.Error()})
			}

			capProf := EffectiveCapabilityProfile(t.taskID)
			if in.Depth <= 0 {
				if capProf.IsKnobUnlimited(capProf.CrawlerMaxDepth) {
					in.Depth = 0
				} else if capProf.CrawlerMaxDepth > 0 {
					in.Depth = capProf.CrawlerMaxDepth
				} else {
					in.Depth = 3
				}
			}
			if in.MaxPages <= 0 {
				if capProf.IsKnobUnlimited(capProf.CrawlerMaxPages) {
					in.MaxPages = 0
				} else if capProf.CrawlerMaxPages > 0 {
					in.MaxPages = capProf.CrawlerMaxPages
				} else {
					in.MaxPages = 100
				}
			}
			if in.Proxy == "" {
				in.Proxy = defaultBurpProxyURL()
			}
			if in.OutJSON == "" {
				in.OutJSON = t.defaultWorkPath(".artex_build", "crawl_manifest.json")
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
			if strings.TrimSpace(in.LoginURL) != "" {
				if rel, pErr := t.preflightProgramHTTP(WithProgramSlotHeld(ctx), "GET", in.LoginURL); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				} else {
					rel()
				}
				args = append(args, "--login-url", strings.TrimSpace(in.LoginURL))
			}
			if in.Username != "" {
				args = append(args, "--username", in.Username)
			}
			if in.Password != "" {
				args = append(args, "--password", in.Password)
			}
			if in.TOTPSecret != "" {
				args = append(args, "--totp-secret", in.TOTPSecret)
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

			execPageBudget := in.MaxPages
			if execPageBudget <= 0 {
				execPageBudget = 15000
			}
			out, err := runPythonToolWithTimeout(ctx, filepath.Dir(in.OutJSON), args, t.pythonExecEnvForHost(extractHostFromRawURL(in.URL)), nil, 120*time.Second, execPageBudget)
			if err != nil {
				return jsonResult(map[string]any{
					"error":   fmt.Sprintf("spa crawler failed: %v", err),
					"output":  string(out),
					"command": strings.Join(append([]string{resolvePythonBin()}, args...), " "),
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
				Target              string         `json:"target"`
				Summary             map[string]any `json:"summary"`
				DiscoveredRoutes    []any          `json:"discovered_routes"`
				DiscoveredEndpoints []any          `json:"discovered_endpoints"`
				Forms               []any          `json:"forms"`
				AuthArtifacts       struct {
					Cookies        []map[string]any `json:"cookies"`
					LocalStorage   map[string]any   `json:"local_storage"`
					SessionStorage map[string]any   `json:"session_storage"`
					JWTTokens      []string         `json:"jwt_tokens"`
				} `json:"auth_artifacts"`
			}
			_ = json.Unmarshal(manifestData, &manifest)

			// Register discovered auth tokens into durable PrimitiveGraph
			var registeredPrimitives []Primitive
			for idx, tok := range manifest.AuthArtifacts.JWTTokens {
				prim := t.persistPrimitive(in.AssetID, Primitive{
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
						"source_tool":   "web_crawl_spa",
					},
				}, false)
				registeredPrimitives = append(registeredPrimitives, prim)
				if rt := t.CRSRuntime(); rt != nil {
					rt.RecordAuthArtifact(CRSAuthArtifact{
						Kind:      "jwt",
						Header:    "Authorization",
						Value:     "Bearer " + tok,
						OriginURL: in.URL,
					})
				}
			}
			queuedEndpoints, forwardedFuzz := 0, 0
			for _, dep := range manifest.DiscoveredEndpoints {
				switch v := dep.(type) {
				case string:
					_, q, fwd := t.ingestDiscoveredEndpoint(ctx, v, "GET", "web_crawl_spa", nil, false, in.URL)
					if q {
						queuedEndpoints++
					}
					forwardedFuzz += fwd
				case map[string]any:
					u, _ := v["url"].(string)
					if u == "" {
						u, _ = v["path"].(string)
					}
					m, _ := v["method"].(string)
					_, q, fwd := t.ingestDiscoveredEndpoint(ctx, u, m, "web_crawl_spa", nil, false, in.URL)
					if q {
						queuedEndpoints++
					}
					forwardedFuzz += fwd
				}
			}
			for _, route := range manifest.DiscoveredRoutes {
				var routeStr string
				switch rv := route.(type) {
				case string:
					routeStr = rv
				case map[string]any:
					routeStr, _ = rv["url"].(string)
					if routeStr == "" {
						routeStr, _ = rv["path"].(string)
					}
				}
				if routeStr != "" {
					_, q, fwd := t.ingestDiscoveredEndpoint(ctx, routeStr, "GET", "web_crawl_spa_route", nil, false, in.URL)
					if q {
						queuedEndpoints++
					}
					forwardedFuzz += fwd
					lowRoute := strings.ToLower(routeStr)
					if (strings.HasSuffix(lowRoute, ".apk") || strings.HasSuffix(lowRoute, ".aab")) && t.CRSRuntime() != nil {
						if ok, _ := t.checkTaskScope(routeStr); ok {
							t.CRSRuntime().QueueMobileTarget(CRSMobileTarget{URL: routeStr, Source: "web_crawl_spa"})
						}
					}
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
				"queued_crs_endpoints":  queuedEndpoints,
				"forwarded_to_fuzzers":  forwardedFuzz,
				"manifest_file":         in.OutJSON,
				"registered_primitives": registeredPrimitives,
				"next_actions": []map[string]any{
					{"tool": "target_version_recon", "targets": []string{in.URL}, "reason": "Extract framework/CMS plugins, JS bundles, OpenAPI specs, and match CVEs/Tier1 patches."},
					{"tool": "api_fuzz_start_daemon", "reason": "Fuzz newly discovered SPA endpoints & routes."},
				},
			})
		},
	)
}

// webBurpStatus probes live Burp Suite Pro connectivity (Proxy, REST API, Official Burp MCP Server).
func (t *ToolSet) webBurpStatus() actool.CoreTool {
	return readTool(
		"web_burp_status",
		"Check live connectivity and capabilities of PortSwigger Burp Suite Pro across HTTP Proxy (:8080), REST API (:1337), Official Burp MCP Server (:9876), and tracked active scans.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"refresh_mcp_tools": map[string]any{
					"type":        "boolean",
					"description": "Perform an MCP handshake to list tools exposed by Official Burp MCP Server (default: true).",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				RefreshMCPTools *bool `json:"refresh_mcp_tools"`
			}
			_ = json.Unmarshal(input, &in)
			refresh := true
			if in.RefreshMCPTools != nil {
				refresh = *in.RefreshMCPTools
			}
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_status", map[string]any{"refresh_mcp_tools": refresh}, true)
			if err != nil {
				return jsonResult(map[string]any{
					"error":          fmt.Sprintf("burp status probe failed: %v", err),
					"output":         string(out),
					"failure_class":  string(FailToolUnavailable),
					"failover_tools": []string{"traffic_search", "http_request", "api_fuzz_start_daemon", "validate_finding"},
				})
			}
			var res any
			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			return jsonResult(res)
		},
	)
}

// webBurpProxyHistory queries HTTP transactions recorded in Burp Suite Pro.
func (t *ToolSet) webBurpProxyHistory() actool.CoreTool {
	return readTool(
		"web_burp_proxy_history",
		"Query and filter HTTP transactions captured in PortSwigger Burp Suite Pro proxy history (via Official Burp MCP Server or REST API). Supports URL regex, method, status filtering, and optional ingestion into ARTEX assets.",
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
				"in_scope_only": map[string]any{
					"type":        "boolean",
					"description": "Filter strictly to in-scope proxy entries when supported.",
				},
				"offset": map[string]any{
					"type":        "integer",
					"description": "Pagination offset for proxy history queries.",
				},
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum number of transactions to return (default: 50).",
				},
				"ingest_assets": map[string]any{
					"type":        "boolean",
					"description": "If true, automatically upsert discovered URLs into ARTEX asset graph.",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URLPattern   string `json:"url_pattern"`
				Method       string `json:"method"`
				StatusCode   int    `json:"status_code"`
				InScopeOnly  bool   `json:"in_scope_only"`
				Offset       int    `json:"offset"`
				Limit        int    `json:"limit"`
				IngestAssets bool   `json:"ingest_assets"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			out, err := t.callBurpMCPWithCircuit(ctx, "burp_get_proxy_history", map[string]any{
				"url_pattern":   in.URLPattern,
				"method":        in.Method,
				"status_code":   in.StatusCode,
				"in_scope_only": in.InScopeOnly,
				"offset":        in.Offset,
				"limit":         in.Limit,
			}, false)
			if err != nil {
				return jsonResult(map[string]any{
					"error":          fmt.Sprintf("burp history query failed: %v", err),
					"output":         string(out),
					"failure_class":  string(FailToolUnavailable),
					"failover_tools": []string{"traffic_search", "traffic_get", "web_crawl_state_graph"},
				})
			}

			var parsed struct {
				Status       string `json:"status"`
				Source       string `json:"source"`
				Count        int    `json:"count"`
				Message      string `json:"message"`
				Transactions []struct {
					URL        string `json:"url"`
					Method     string `json:"method"`
					StatusCode int    `json:"status_code"`
				} `json:"transactions"`
			}
			if uErr := json.Unmarshal(out, &parsed); uErr == nil && parsed.Transactions != nil {
				queuedCRS := 0
				ingested := 0
				for _, tx := range parsed.Transactions {
					if tx.URL == "" {
						continue
					}
					_, added, _ := t.ingestDiscoveredEndpoint(ctx, tx.URL, tx.Method, "burp_proxy_history", nil, false, "")
					if added {
						queuedCRS++
					}
					if in.IngestAssets && t.as != nil {
						sc := tx.StatusCode
						var scPtr *int
						if sc > 0 {
							scPtr = &sc
						}
						if id, uerr := t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
							URL:        tx.URL,
							StatusCode: scPtr,
							TaskID:     t.taskID,
						}); uerr == nil && id > 0 {
							ingested++
						}
					}
				}
				var rawMap map[string]any
				if json.Unmarshal(out, &rawMap) == nil {
					rawMap["assets_ingested"] = ingested
					rawMap["queued_crs_endpoints"] = queuedCRS
					return jsonResult(rawMap)
				}
			}

			var res any
			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			return jsonResult(res)
		},
	)
}

// webBurpWebsocketHistory queries WebSocket traffic captured by Burp Proxy via Official Burp MCP Server.
func (t *ToolSet) webBurpWebsocketHistory() actool.CoreTool {
	return readTool(
		"web_burp_websocket_history",
		"Query WebSocket messages recorded in Burp Suite Pro proxy history via Official Burp MCP Server.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"pattern": map[string]any{"type": "string", "description": "Optional regex filter on WebSocket payload or URL."},
				"offset":  map[string]any{"type": "integer", "description": "Pagination offset (default: 0)."},
				"limit":   map[string]any{"type": "integer", "description": "Maximum messages to return (default: 30)."},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Pattern string `json:"pattern"`
				Offset  int    `json:"offset"`
				Limit   int    `json:"limit"`
			}
			_ = json.Unmarshal(input, &in)
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_get_websocket_history", map[string]any{
				"pattern": in.Pattern,
				"offset":  in.Offset,
				"limit":   in.Limit,
			}, false)
			if err != nil {
				return jsonResult(map[string]any{
					"error":          fmt.Sprintf("websocket history failed: %v", err),
					"output":         string(out),
					"failure_class":  string(FailToolUnavailable),
					"failover_tools": []string{"http_request", "traffic_search", "web_burp_audit_graphql_ws"},
				})
			}
			var wsMap map[string]any
			if json.Unmarshal(out, &wsMap) == nil {
				queuedWS := 0
				if msgs, ok := wsMap["messages"].([]any); ok {
					for _, rawMsg := range msgs {
						if mm, ok := rawMsg.(map[string]any); ok {
							for _, k := range []string{"url", "ws_url", "target_url"} {
								if u, _ := mm[k].(string); u != "" {
									if _, added, _ := t.ingestDiscoveredEndpoint(ctx, normalizeWebSocketURLForScope(u), "WS", "burp_ws_history", nil, false, ""); added {
										queuedWS++
									}
									break
								}
							}
						}
					}
				}
				if queuedWS > 0 {
					wsMap["queued_crs_endpoints"] = queuedWS
				}
				return jsonResult(wsMap)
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
		"Replay an HTTP/1.1 or HTTP/2 request through Burp Suite Pro's repeater/proxy network stack and optionally open a persistent Repeater tab in Burp GUI.",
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
				"http_version": map[string]any{
					"type":        "string",
					"description": "HTTP protocol version: '1' (default) or '2' via Official Burp MCP.",
				},
				"create_tab": map[string]any{
					"type":        "boolean",
					"description": "Also create a named Repeater tab inside the live Burp Suite GUI.",
				},
				"tab_name": map[string]any{
					"type":        "string",
					"description": "Tab title when create_tab is true.",
				},
				"stream_wait_sec": map[string]any{
					"type":        "number",
					"description": "Bounded capture window in seconds for streaming/SSE responses (default 2.5).",
				},
				"raw_bytes_b64": map[string]any{
					"type":        "string",
					"description": "Optional base64-encoded raw wire bytes (preserving exact non-ASCII or malformed framing) to replay when testing low-level parsers.",
				},
				"insecure": map[string]any{
					"type":        "boolean",
					"description": "Allow self-signed/untrusted TLS certificates on native failover (default: false).",
				},
				"prereq_request": map[string]any{
					"type":        "object",
					"description": "Optional Step-A macro request object ({raw_request, target_host, target_port, use_https}) executed immediately before main request to extract fresh tokens/nonces.",
				},
				"extract_vars": map[string]any{
					"type":        "object",
					"description": "Optional map of var_name -> {regex|cookie|json_field} extracted from prereq_request and substituted into {{var_name}} placeholders in raw_request.",
				},
			},
			"required": []any{"raw_request", "target_host"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				RawRequest    string         `json:"raw_request"`
				TargetHost    string         `json:"target_host"`
				TargetPort    int            `json:"target_port"`
				UseHTTPS      bool           `json:"use_https"`
				HTTPVersion   string         `json:"http_version"`
				CreateTab     bool           `json:"create_tab"`
				TabName       string         `json:"tab_name"`
				StreamWaitSec float64        `json:"stream_wait_sec"`
				RawBytesB64   string         `json:"raw_bytes_b64"`
				Insecure      bool           `json:"insecure"`
				PrereqRequest map[string]any `json:"prereq_request"`
				ExtractVars   map[string]any `json:"extract_vars"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if sErr := t.checkProgramScannerAllowed("burp"); sErr != nil {
				return jsonResult(map[string]any{"error": "ProgramProfile scanner policy: " + sErr.Error()})
			}
			if allowed, relMain, reason := t.authorizeRawHTTPTargetHeld(ctx, in.TargetHost, in.TargetPort, in.UseHTTPS, in.RawRequest); !allowed {
				return jsonResult(map[string]any{"error": reason})
			} else {
				defer relMain()
			}
			if len(in.PrereqRequest) > 0 {
				pHost, _ := in.PrereqRequest["target_host"].(string)
				pRaw, _ := in.PrereqRequest["raw_request"].(string)
				pPort := 0
				if pf, ok := in.PrereqRequest["target_port"].(float64); ok {
					pPort = int(pf)
				}
				pHTTPS, _ := in.PrereqRequest["use_https"].(bool)
				if allowed, reason := t.authorizeRawHTTPTarget(WithProgramSlotHeld(ctx), pHost, pPort, pHTTPS, pRaw); !allowed {
					return jsonResult(map[string]any{"error": "prereq_request scope rejected: " + reason})
				}
			}

			reqArgs := map[string]any{
				"raw_request":  in.RawRequest,
				"target_host":  in.TargetHost,
				"target_port":  in.TargetPort,
				"use_https":    in.UseHTTPS,
				"http_version": in.HTTPVersion,
				"create_tab":   in.CreateTab,
				"tab_name":     in.TabName,
			}
			if in.StreamWaitSec > 0 {
				reqArgs["stream_wait_sec"] = in.StreamWaitSec
			}
			if strings.TrimSpace(in.RawBytesB64) != "" {
				reqArgs["raw_bytes_b64"] = strings.TrimSpace(in.RawBytesB64)
			}
			if len(in.PrereqRequest) > 0 {
				reqArgs["prereq_request"] = in.PrereqRequest
			}
			if len(in.ExtractVars) > 0 {
				reqArgs["extract_vars"] = in.ExtractVars
			}

			out, err := t.callBurpMCPWithCircuit(ctx, "burp_send_repeater", reqArgs, false)
			if err != nil {
				failCtx := withRepeaterInsecureTLS(ctx, in.Insecure)
				effRaw := in.RawRequest
				var extracted map[string]string
				if len(in.PrereqRequest) > 0 && len(in.ExtractVars) > 0 {
					effRaw, extracted = t.applyNativeRepeaterMacroChain(failCtx, effRaw, in.PrereqRequest, in.ExtractVars)
				}
				resFail, fErr := t.executeNativeRepeaterFailoverWithWire(failCtx, effRaw, in.RawBytesB64, in.TargetHost, in.TargetPort, in.UseHTTPS, in.HTTPVersion)
				if len(extracted) > 0 && fErr == nil {
					var m map[string]any
					if json.Unmarshal([]byte(resFail.Flatten()), &m) == nil {
						m["macro_extracted"] = extracted
						return jsonResult(m)
					}
				}
				return resFail, fErr
			}

			var res any
			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			return jsonResult(res)
		},
	)
}

// webBurpSendIntruder dispatches a request template to Burp Suite Pro Intruder.
func (t *ToolSet) webBurpSendIntruder() actool.CoreTool {
	return writeTool(
		"web_burp_send_intruder",
		"Send a parameterized raw HTTP request template to a Burp Suite Pro Intruder tab via Official Burp MCP Server.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"raw_request": map[string]any{"type": "string", "description": "Raw HTTP request string."},
				"target_host": map[string]any{"type": "string", "description": "Target hostname or IP."},
				"target_port": map[string]any{"type": "integer", "description": "Target port."},
				"use_https":   map[string]any{"type": "boolean", "description": "Use TLS/HTTPS."},
				"tab_name":    map[string]any{"type": "string", "description": "Optional Intruder tab title."},
			},
			"required": []any{"raw_request", "target_host"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				RawRequest string `json:"raw_request"`
				TargetHost string `json:"target_host"`
				TargetPort int    `json:"target_port"`
				UseHTTPS   bool   `json:"use_https"`
				TabName    string `json:"tab_name"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if sErr := t.checkProgramScannerAllowed("burp"); sErr != nil {
				return jsonResult(map[string]any{"error": "ProgramProfile scanner policy: " + sErr.Error()})
			}
			if allowed, reason := t.authorizeRawHTTPTarget(ctx, in.TargetHost, in.TargetPort, in.UseHTTPS, in.RawRequest); !allowed {
				return jsonResult(map[string]any{"error": reason})
			}
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_send_intruder", map[string]any{
				"raw_request": in.RawRequest,
				"target_host": in.TargetHost,
				"target_port": in.TargetPort,
				"use_https":   in.UseHTTPS,
				"tab_name":    in.TabName,
			}, false)
			if err != nil {
				return t.executeNativeIntruderFailover(ctx, map[string]any{
					"raw_request":  in.RawRequest,
					"target_host":  in.TargetHost,
					"target_port":  in.TargetPort,
					"use_https":    in.UseHTTPS,
					"payload_sets": []string{"sqli_probe", "xss_probe"},
					"proxy_url":    "",
				})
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
		"Launch an active crawl + vulnerability audit task in Burp Suite Pro's Scanner with configurable preset (fast, balanced, deep, critical), scope rules, and optional authenticated logins.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target_url": map[string]any{
					"type":        "string",
					"description": "Primary target endpoint URL to audit with Burp Scanner.",
				},
				"urls": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Optional list of additional URLs to audit in the same scan task.",
				},
				"scan_config": map[string]any{
					"type":        "string",
					"description": "Scan configuration preset: fast, balanced (default), deep, lightweight, critical, all_safe, passive, or exact Burp NamedConfiguration string.",
				},
				"scope_include": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Explicit URL/prefix rules included in scan scope.",
				},
				"scope_exclude": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "URL/prefix rules excluded from scan (e.g. logout/delete).",
				},
				"insertion_points": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Specific query or body parameter insertion points to audit.",
				},
				"application_logins": map[string]any{
					"type":        "array",
					"description": "Optional [{label, username, password}] login credentials for Burp Scanner.",
				},
				"scan_configuration_json": map[string]any{
					"type":        "object",
					"description": "Optional custom Burp Scanner CustomConfiguration JSON object.",
				},
				"resource_pool": map[string]any{
					"type":        "string",
					"description": "Optional Burp Resource Pool name to throttle scanner concurrency.",
				},
			},
			"required": []any{"target_url"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TargetURL             string           `json:"target_url"`
				URLs                  []string         `json:"urls"`
				ScanConfig            string           `json:"scan_config"`
				ScopeInclude          []string         `json:"scope_include"`
				ScopeExclude          []string         `json:"scope_exclude"`
				InsertionPoints       []string         `json:"insertion_points"`
				ApplicationLogins     []map[string]any `json:"application_logins"`
				ScanConfigurationJSON any              `json:"scan_configuration_json"`
				ResourcePool          string           `json:"resource_pool"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if err := t.checkProgramScannerAllowed("burp"); err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			if t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun) {
				return jsonResult(map[string]any{"error": "【Dry-Run 模式拦截】dry-run 模式禁止执行主动漏洞扫描 web_burp_active_scan"})
			}
			allTargets := make([]string, 0, 1+len(in.URLs)+len(in.ScopeInclude))
			allTargets = append(allTargets, in.TargetURL)
			allTargets = append(allTargets, in.URLs...)
			allTargets = append(allTargets, in.ScopeInclude...)
			if allowed, relScan, reason := t.authorizeWebTargetsHeldWithMethod(ctx, http.MethodPost, allTargets); !allowed {
				return jsonResult(map[string]any{"error": reason})
			} else {
				defer relScan()
			}

			// Forward live TaskSessionAuth cookies/headers into Burp Match-and-Replace before scanning.
			if t.taskID > 0 {
				hdrs, cookies := GetTaskSessionAuthSnapshot(t.taskID, "user_a")
				if len(hdrs) > 0 || len(cookies) > 0 {
					ckList := make([]map[string]any, 0, len(cookies))
					for _, c := range cookies {
						if c != nil && c.Name != "" {
							ckList = append(ckList, map[string]any{"name": c.Name, "value": c.Value, "domain": c.Domain, "path": c.Path})
						}
					}
					_, _ = t.callBurpMCPWithCircuit(ctx, "burp_project_options", map[string]any{
						"action":  "push_session_auth",
						"headers": hdrs,
						"cookies": ckList,
					}, false)
				}
			}

			out, err := t.callBurpMCPWithCircuit(ctx, "burp_active_scan", map[string]any{
				"target_url":              in.TargetURL,
				"urls":                    in.URLs,
				"scan_config":             in.ScanConfig,
				"scope_include":           in.ScopeInclude,
				"scope_exclude":           in.ScopeExclude,
				"insertion_points":        in.InsertionPoints,
				"application_logins":      in.ApplicationLogins,
				"scan_configuration_json": in.ScanConfigurationJSON,
				"resource_pool":           in.ResourcePool,
			}, false)
			if err != nil {
				return t.executeNativeActiveScanFailoverWithPoints(ctx, in.TargetURL, in.URLs, in.InsertionPoints)
			}

			var res map[string]any
			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			if tid, _ := res["task_id"].(string); strings.TrimSpace(tid) != "" {
				if rt := t.CRSRuntime(); rt != nil {
					rt.TrackBurpScan(tid)
				}
			}
			return jsonResult(res)
		},
	)
}

// webBurpScanStatus polls Burp Suite Pro scan task progress and metrics.
func (t *ToolSet) webBurpScanStatus() actool.CoreTool {
	return readTool(
		"web_burp_scan_status",
		"Poll live scan progress, request metrics, and issue counts for active or completed Burp Scanner tasks.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{
					"type":        "string",
					"description": "Burp scan task_id (omit to inspect all tracked scans).",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(input, &in)
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_scan_status", map[string]any{"task_id": in.TaskID}, false)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("burp scan status failed: %v", err), "engine": "artex_native_failover", "note": "Burp Suite Pro MCP unavailable; use api_fuzz_status or fuzz_status for native scans"})
			}
			var res any
			if err := json.Unmarshal(out, &res); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			return jsonResult(res)
		},
	)
}

// webBurpGenerateCollaborator requests a new Burp Collaborator OAST canary payload if available.
func (t *ToolSet) webBurpGenerateCollaborator() actool.CoreTool {
	return readTool(
		"web_burp_generate_collaborator",
		"Generate or register a Burp Collaborator out-of-band (OAST) canary identifier when Collaborator REST API is enabled.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"custom_label": map[string]any{"type": "string", "description": "Label to tag the generated OAST payload."},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				CustomLabel string `json:"custom_label"`
			}
			_ = json.Unmarshal(input, &in)
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_generate_collaborator", map[string]any{"custom_label": in.CustomLabel}, false)
			var collabRes map[string]any
			if err == nil && len(out) > 0 {
				if jerr := json.Unmarshal(out, &collabRes); jerr != nil {
					collabRes = nil
				}
			}
			isDiag := collabRes != nil && strings.EqualFold(fmt.Sprint(collabRes["status"]), "diagnostic")
			if err != nil || isDiag {
				if om := getOAST(); om != nil {
					tok, merr := om.Mint(t.taskID, in.CustomLabel, time.Hour)
					if merr == nil {
						return jsonResult(map[string]any{
							"status":        "ok",
							"engine":        "artex_native_oast_failover",
							"payload_id":    tok.Token,
							"payload":       tok.CallbackHost,
							"callback_url":  tok.CallbackURL,
							"callback_host": tok.CallbackHost,
							"callback_dns":  tok.CallbackDNS,
							"callback_ldap": tok.CallbackLDAP,
							"callback_rmi":  tok.CallbackRMI,
							"callback_smtp": tok.CallbackSMTP,
							"callback_smb":  tok.CallbackSMB,
						})
					}
				}
				return jsonResult(map[string]any{"error": fmt.Sprintf("collaborator generate failed and native OAST unavailable: %v", err), "output": string(out)})
			}
			if collabRes == nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			if pid, _ := collabRes["payload_id"].(string); strings.TrimSpace(pid) != "" {
				if rt := t.CRSRuntime(); rt != nil {
					rt.TrackBurpCollaborator(pid)
				}
			}
			return jsonResult(collabRes)
		},
	)
}

// webBurpSyncScope pushes ARTEX authorized in-scope / out-of-scope domain rules (including wildcards) to Burp Suite Pro.
func (t *ToolSet) webBurpSyncScope() actool.CoreTool {
	return writeTool(
		"web_burp_sync_scope",
		"Synchronize authorized target scope domains (including *.domain.com wildcards) from ARTEX task scope into Burp Suite Pro Target Scope.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"in_scope_domains": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Allowed domains/wildcards (if omitted during an active task, auto-loaded from ARTEX task_scope).",
				},
				"out_of_scope_domains": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"description": "Explicitly excluded domains.",
				},
				"apply": map[string]any{
					"type":        "boolean",
					"description": "Push live via Official Burp MCP set_project_options when available (default: true).",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				InScopeDomains    []string `json:"in_scope_domains"`
				OutOfScopeDomains []string `json:"out_of_scope_domains"`
				Apply             *bool    `json:"apply"`
			}
			_ = json.Unmarshal(input, &in)
			if len(in.InScopeDomains) == 0 && t.as != nil && t.taskID > 0 {
				if scopes, err := t.as.ListTaskScopeWithSources(t.taskID); err == nil {
					for _, s := range scopes {
						if (s.Kind == "root_domain" || s.Kind == "subdomain") && s.Domain != "" {
							in.InScopeDomains = append(in.InScopeDomains, "*."+s.Domain, s.Domain)
						}
					}
				}
			}
			if len(in.InScopeDomains) == 0 {
				return jsonResult(map[string]any{"error": "in_scope_domains is required (or configure task_scope domains first)"})
			}
			apply := true
			if in.Apply != nil {
				apply = *in.Apply
			}
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_sync_scope", map[string]any{
				"in_scope_domains":     in.InScopeDomains,
				"out_of_scope_domains": in.OutOfScopeDomains,
				"apply":                apply,
			}, false)
			if err != nil {
				return jsonResult(map[string]any{"status": "local_scope_active", "engine": "artex_native_failover", "in_scope_domains": in.InScopeDomains, "note": "Burp MCP unavailable; ARTEX task_scope / BountyScopePolicy remains enforced natively."})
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

			out, err := t.callBurpMCPWithCircuit(ctx, "burp_poll_collaborator", map[string]any{
				"payload_id": in.PayloadID,
			}, false)
			if om := getOAST(); err != nil && om != nil {
				if hits, perr := om.Poll(t.taskID, strings.TrimSpace(in.PayloadID), 0, 50); perr == nil {
					type collabInt struct {
						Type      string `json:"type"`
						ClientIP  string `json:"client_ip"`
						Timestamp string `json:"timestamp"`
						Data      string `json:"data"`
					}
					cInts := make([]collabInt, 0, len(hits))
					for _, h := range hits {
						cInts = append(cInts, collabInt{
							Type:      h.Proto,
							ClientIP:  h.Peer,
							Timestamp: h.Received.UTC().Format(time.RFC3339),
							Data:      h.Path + " " + h.Body,
						})
					}
					synth, _ := json.Marshal(map[string]any{
						"status":       "ok",
						"payload_id":   in.PayloadID,
						"interactions": cInts,
					})
					out = synth
					err = nil
				}
			}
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

			var registeredPrimitives []Primitive
			if len(res.Interactions) > 0 {
				prim := t.persistPrimitive(in.AssetID, Primitive{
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
				}, true)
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
		"Retrieve security vulnerabilities (SQLi, XSS, SSRF, IDOR, CORS misconfigurations) detected by Burp Suite Scanner across active scan tasks and Official Burp MCP Server. Automatically registers findings into the ARTEX PrimitiveGraph.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"task_id": map[string]any{
					"type":        "string",
					"description": "Specific Burp scan task_id (optional; queries all tracked scan tasks + MCP issues when omitted).",
				},
				"url_prefix": map[string]any{
					"type":        "string",
					"description": "Filter issues by target URL prefix.",
				},
				"severity": map[string]any{
					"type":        "string",
					"description": "Filter by severity (e.g. 'High', 'Medium', 'Low').",
				},
				"confidence": map[string]any{
					"type":        "string",
					"description": "Filter by confidence ('Certain', 'Firm', 'Tentative').",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID for registering discovered primitives.",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TaskID     string `json:"task_id"`
				URLPrefix  string `json:"url_prefix"`
				Severity   string `json:"severity"`
				Confidence string `json:"confidence"`
				AssetID    int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			out, err := t.callBurpMCPWithCircuit(ctx, "burp_get_scan_issues", map[string]any{
				"task_id":          in.TaskID,
				"url_prefix":       in.URLPrefix,
				"severity":         in.Severity,
				"confidence":       in.Confidence,
				"include_evidence": true,
			}, false)
			if err != nil {
				return jsonResult(map[string]any{
					"error":          fmt.Sprintf("get scan issues failed: %v", err),
					"output":         string(out),
					"failure_class":  string(FailToolUnavailable),
					"failover_tools": []string{"list_findings", "api_fuzz_status", "validate_finding"},
				})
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
					Remediation string `json:"remediation"`
					Source      string `json:"source"`
					Evidence    []any  `json:"evidence"`
				} `json:"issues"`
			}
			_ = json.Unmarshal(out, &res)

			var registeredPrimitives []Primitive
			for _, iss := range res.Issues {
				pClass, yields, requires := classifyBurpIssueForGraph(iss.Name, iss.URL)
				prim := t.persistPrimitive(in.AssetID, Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("Burp Scanner: %s", iss.Name),
					Confidence: strings.ToLower(iss.Confidence),
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields:     yields,
					Requires:   requires,
					Context: map[string]any{
						"severity":    iss.Severity,
						"description": iss.Description,
						"remediation": iss.Remediation,
						"url":         iss.URL,
						"source":      iss.Source,
						"evidence":    iss.Evidence,
					},
				}, strings.EqualFold(iss.Confidence, "certain") || strings.EqualFold(iss.Confidence, "verified"))
				registeredPrimitives = append(registeredPrimitives, prim)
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
					"description": "Maximum number of unique DOM states to discover (defaults to task CapabilityProfile crawler_max_pages, up to 2000).",
				},
				"max_depth": map[string]any{
					"type":        "integer",
					"description": "Maximum transition depth from initial view (defaults to 3).",
				},
				"headless": map[string]any{
					"type":        "boolean",
					"description": "Run Playwright in headless mode (defaults to true).",
				},
				"proxy": map[string]any{
					"type":        "string",
					"description": "Optional HTTP/SOCKS proxy URL.",
				},
				"login_url": map[string]any{
					"type":        "string",
					"description": "Optional login page URL for authenticated crawling.",
				},
				"username": map[string]any{
					"type":        "string",
					"description": "Optional login username.",
				},
				"password": map[string]any{
					"type":        "string",
					"description": "Optional login password.",
				},
				"totp_secret": map[string]any{
					"type":        "string",
					"description": "Optional Base32 TOTP secret.",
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
				URL        string `json:"url"`
				Cookies    string `json:"cookies"`
				MaxStates  int    `json:"max_states"`
				MaxDepth   int    `json:"max_depth"`
				Headless   *bool  `json:"headless"`
				Proxy      string `json:"proxy"`
				LoginURL   string `json:"login_url"`
				Username   string `json:"username"`
				Password   string `json:"password"`
				TOTPSecret string `json:"totp_secret"`
				OutJSON    string `json:"out_json"`
				AssetID    int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if rel, pErr := t.preflightProgramHTTP(ctx, "GET", in.URL); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			} else {
				// Release the Go concurrency slot before launching Playwright so multi-minute browser crawls do not starve sibling HTTP tools.
				rel()
			}
			if vErr := verifyProxiedTargetIPs(ctx, t.taskID, in.URL); vErr != nil {
				return jsonResult(map[string]any{"error": vErr.Error()})
			}

			capProf := EffectiveCapabilityProfile(t.taskID)
			if in.MaxStates <= 0 {
				if capProf.IsKnobUnlimited(capProf.CrawlerMaxPages) {
					in.MaxStates = 0
				} else if capProf.CrawlerMaxPages > 0 {
					in.MaxStates = capProf.CrawlerMaxPages
				} else {
					in.MaxStates = 100
				}
			}
			if in.MaxDepth <= 0 {
				if capProf.IsKnobUnlimited(capProf.CrawlerMaxDepth) {
					in.MaxDepth = 0
				} else if capProf.CrawlerMaxDepth > 0 {
					in.MaxDepth = capProf.CrawlerMaxDepth
				} else {
					in.MaxDepth = 3
				}
			}
			headless := true
			if in.Headless != nil {
				headless = *in.Headless
			}
			if in.OutJSON == "" {
				in.OutJSON = t.defaultWorkPath(".artex_build", "state_graph.json")
			}

			if err := os.MkdirAll(filepath.Dir(in.OutJSON), 0755); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to create output dir: %v", err)})
			}

			scriptPath := resolveSkillScript("skills", "web-hunter", "scripts", "state_graph_crawler.py")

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
			authHeaders := map[string]string{}
			var crsCookies []map[string]any
			var storageLS []map[string]string
			seenCookieKeys := map[string]bool{}
			seenLSKeys := map[string]bool{}
			appendCookiePair := func(name, val string) {
				name = strings.TrimSpace(name)
				if name == "" || seenCookieKeys[name] {
					return
				}
				seenCookieKeys[name] = true
				crsCookies = append(crsCookies, map[string]any{
					"name":  name,
					"value": strings.TrimSpace(val),
					"url":   in.URL,
				})
			}
			appendLocalStorage := func(name, val string) {
				name = strings.TrimSpace(name)
				val = strings.TrimSpace(val)
				if name == "" || val == "" || seenLSKeys[name] {
					return
				}
				seenLSKeys[name] = true
				storageLS = append(storageLS, map[string]string{"name": name, "value": val})
			}
			if t.taskID > 0 {
				snapHdrs, snapCookies := GetTaskSessionAuthSnapshot(t.taskID, "user_a")
				for hk, hv := range snapHdrs {
					if strings.TrimSpace(hk) != "" && strings.TrimSpace(hv) != "" {
						authHeaders[strings.TrimSpace(hk)] = strings.TrimSpace(hv)
					}
				}
				for _, c := range snapCookies {
					if c != nil {
						appendCookiePair(c.Name, c.Value)
					}
				}
			}
			if rt := t.CRSRuntime(); rt != nil {
				for _, art := range rt.PeekAuthArtifacts() {
					val := strings.TrimSpace(art.Value)
					if val == "" {
						continue
					}
					kind := strings.ToLower(strings.TrimSpace(art.Kind))
					hdrName := strings.TrimSpace(art.Header)
					switch kind {
					case "cookie":
						for _, part := range strings.Split(val, ";") {
							k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
							if ok {
								appendCookiePair(k, v)
							}
						}
					case "jwt", "bearer", "oauth":
						if hdrName == "" {
							hdrName = "Authorization"
						}
						hdrVal := val
						rawTok := val
						if strings.EqualFold(hdrName, "Authorization") && !strings.HasPrefix(strings.ToLower(val), "bearer ") {
							hdrVal = "Bearer " + val
						} else if strings.HasPrefix(strings.ToLower(val), "bearer ") {
							rawTok = strings.TrimSpace(val[len("bearer "):])
						}
						authHeaders[hdrName] = hdrVal
						if kind == "jwt" {
							appendLocalStorage("jwt", rawTok)
							appendLocalStorage("token", rawTok)
							appendLocalStorage("access_token", rawTok)
						} else {
							appendLocalStorage("access_token", rawTok)
							appendLocalStorage("token", rawTok)
							appendLocalStorage("auth_token", rawTok)
						}
					case "api_key":
						if hdrName == "" {
							hdrName = "X-API-Key"
						}
						authHeaders[hdrName] = val
						appendLocalStorage("api_key", val)
						appendLocalStorage(strings.ToLower(strings.ReplaceAll(hdrName, "-", "_")), val)
					case "session_token", "header":
						if hdrName == "" {
							hdrName = "Authorization"
						}
						authHeaders[hdrName] = val
						appendLocalStorage("session_token", val)
						appendLocalStorage(strings.ToLower(strings.ReplaceAll(hdrName, "-", "_")), val)
					}
				}
			}
			if cookies == "" && (len(crsCookies) > 0 || len(storageLS) > 0) {
				if len(storageLS) > 0 {
					targetOrigin := in.URL
					if pu, uErr := url.Parse(in.URL); uErr == nil && pu.Scheme != "" && pu.Host != "" {
						targetOrigin = pu.Scheme + "://" + pu.Host
					}
					stateObj := map[string]any{
						"cookies": crsCookies,
						"origins": []map[string]any{
							{
								"origin":       targetOrigin,
								"localStorage": storageLS,
							},
						},
					}
					if rawS, serr := json.Marshal(stateObj); serr == nil {
						cookies = string(rawS)
					}
				} else if rawC, cerr := json.Marshal(crsCookies); cerr == nil {
					cookies = string(rawC)
				}
			}
			if cookies != "" {
				args = append(args, "--cookies", cookies)
			}
			if headless {
				args = append(args, "--headless")
			} else {
				args = append(args, "--no-headless")
			}
			proxy := strings.TrimSpace(in.Proxy)
			if proxy == "" {
				proxy = resolveSessionProxyURL(nil)
			}
			if proxy != "" {
				args = append(args, "--proxy", proxy)
			}
			if strings.TrimSpace(in.LoginURL) != "" {
				if rel, pErr := t.preflightProgramHTTP(WithProgramSlotHeld(ctx), "GET", in.LoginURL); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				} else {
					rel()
				}
				args = append(args, "--login-url", strings.TrimSpace(in.LoginURL))
			}
			if in.Username != "" {
				args = append(args, "--username", in.Username)
			}
			if in.Password != "" {
				args = append(args, "--password", in.Password)
			}
			if strings.TrimSpace(in.TOTPSecret) != "" {
				args = append(args, "--totp-secret", strings.TrimSpace(in.TOTPSecret))
			}

			mode := t.EffectiveExploitationMode()
			extraEnv := t.pythonExecEnvForHost(extractHostFromRawURL(in.URL))
			extraEnv = append(extraEnv, "ARTEX_PROGRAM_EXPLOITATION_MODE="+mode)
			if len(authHeaders) > 0 {
				if hdrRaw, herr := json.Marshal(authHeaders); herr == nil {
					extraEnv = append(extraEnv,
						"ARTEX_EXTRA_HEADERS="+string(hdrRaw),
						"ARTEX_STATE_GRAPH_AUTH_HEADERS="+string(hdrRaw),
					)
				}
			}
			if proxy != "" {
				extraEnv = append(extraEnv, "HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy)
			}
			execStatesBudget := in.MaxStates * 3
			if execStatesBudget <= 0 {
				if capProf.IsUnlimited {
					execStatesBudget = 15000
				} else {
					execStatesBudget = 150
				}
			}
			out, err := runPythonToolWithTimeout(ctx, filepath.Dir(in.OutJSON), args, extraEnv, nil, 120*time.Second, execStatesBudget)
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

			// Register discovered API endpoints as durable Primitives & ingest into CRS surface
			var registeredPrimitives []Primitive
			queuedEndpoints, forwardedFuzz := 0, 0
			for _, api := range graphData.APIEndpoints {
				method, _ := api["method"].(string)
				apiURL, _ := api["url"].(string)
				stateID, _ := api["state_id"].(string)
				_, q, fwd := t.ingestDiscoveredEndpoint(ctx, apiURL, method, "web_crawl_state_graph", nil, false, in.URL)
				if q {
					queuedEndpoints++
				}
				forwardedFuzz += fwd
				lowAPI := strings.ToLower(apiURL)
				if (strings.HasSuffix(lowAPI, ".apk") || strings.HasSuffix(lowAPI, ".aab")) && t.CRSRuntime() != nil {
					if ok, _ := t.checkTaskScope(apiURL); ok {
						t.CRSRuntime().QueueMobileTarget(CRSMobileTarget{URL: apiURL, Source: "web_crawl_state_graph"})
					}
				}

				prim := t.persistPrimitive(in.AssetID, Primitive{
					Class:      ClassInfoLeak,
					Name:       fmt.Sprintf("Discovered API: %s %s", method, apiURL),
					Confidence: "observed",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields: []Capability{
						{
							Type:  "HTTP_ENDPOINT",
							Key:   apiURL,
							Value: method,
						},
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
						"source_tool":   "web_crawl_state_graph",
					},
				}, false)
				registeredPrimitives = append(registeredPrimitives, prim)
			}

			return jsonResult(map[string]any{
				"status":                    "success",
				"target":                    graphData.Target,
				"exploitation_mode":         mode,
				"destructive_edges_allowed": mode == db.ExploitationModeMaximumDestructive,
				"total_states":              graphData.TotalStates,
				"total_transitions":         graphData.TotalTransitions,
				"total_api_endpoints":       graphData.TotalAPIEndpoints,
				"destructive_edges_blocked": len(graphData.DestructiveEdgesBlocked),
				"output_path":               in.OutJSON,
				"queued_crs_endpoints":      queuedEndpoints,
				"forwarded_to_fuzzers":      forwardedFuzz,
				"registered_api_primitives": len(registeredPrimitives),
				"next_actions": []map[string]any{
					{"tool": "target_version_recon", "targets": []string{in.URL}, "reason": "Inspect stack/plugin/API versions and resolve upstream security diffs."},
					{"tool": "api_fuzz_start_daemon", "reason": "Fuzz newly discovered state-graph API transitions."},
					{"tool": "web_test_auth_matrix", "reason": "Test state-graph endpoints across user roles for BOLA/BFLA."},
				},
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
				"proxy": map[string]any{
					"type":        "string",
					"description": "Optional upstream HTTP proxy URL (passed via HTTP_PROXY/HTTPS_PROXY).",
				},
				"insecure": map[string]any{
					"type":        "boolean",
					"description": "Allow self-signed TLS certificates (sets ARTEX_INSECURE_TLS=1).",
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
				Proxy     string `json:"proxy"`
				Insecure  bool   `json:"insecure"`
				OutJSON   string `json:"out_json"`
				AssetID   int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if in.Param == "" {
				in.Param = "url"
			}
			in.Method = strings.ToUpper(strings.TrimSpace(in.Method))
			if in.Method == "" {
				in.Method = "GET"
			}
			if in.Method != http.MethodGet && in.Method != http.MethodPost {
				return jsonResult(map[string]any{"error": fmt.Sprintf("unsupported cloud_ssrf_pivot method %q (expected GET or POST)", in.Method)})
			}
			if rel, pErr := t.preflightProgramHTTP(ctx, in.Method, in.URL); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			} else {
				defer rel()
			}
			if vErr := verifyProxiedTargetIPs(ctx, t.taskID, in.URL); vErr != nil {
				return jsonResult(map[string]any{"error": vErr.Error()})
			}
			var oastToken string
			if om := getOAST(); in.OOBDomain == "" && om != nil {
				if mintRes, mErr := om.Mint(t.taskID, "web_pivot_cloud_ssrf", 0); mErr == nil {
					if mintRes.CallbackHost != "" {
						in.OOBDomain = mintRes.CallbackHost
					} else if mintRes.CallbackURL != "" {
						if u, uErr := url.Parse(mintRes.CallbackURL); uErr == nil && u.Host != "" {
							in.OOBDomain = u.Host
						}
					}
					oastToken = mintRes.Token
				}
			}
			if in.OutJSON == "" {
				in.OutJSON = t.defaultWorkPath(".artex_build", "cloud_ssrf_report.json")
			}

			if err := os.MkdirAll(filepath.Dir(in.OutJSON), 0755); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to create output dir: %v", err)})
			}

			scriptPath := resolveSkillScript("skills", "web-hunter", "scripts", "cloud_ssrf_pivot.py")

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

			extraEnv := t.pythonExecEnvForHost(extractHostFromRawURL(in.URL))
			proxy := strings.TrimSpace(in.Proxy)
			if proxy == "" {
				proxy = strings.TrimSpace(t.egressProxy)
			}
			if proxy == "" {
				proxy = resolveSessionProxyURL(nil)
			}
			if proxy != "" {
				extraEnv = append(extraEnv, "HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy)
			}
			if in.Insecure {
				extraEnv = append(extraEnv, "ARTEX_INSECURE_TLS=1")
			}

			out, err := runPythonToolWithTimeout(ctx, filepath.Dir(in.OutJSON), args, extraEnv, nil, 120*time.Second, 40)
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

					rt := t.CRSRuntime()
					if keyID, ok := proof["aws_access_key_id"].(string); ok && keyID != "" {
						pClass = ClassInfoLeak
						caps = append(caps, Capability{
							Type:  "SECRET",
							Key:   "AWS_ACCESS_KEY_ID",
							Value: fmt.Sprintf("%s:%v", keyID, proof["aws_secret_access_key"]),
						})
						if rt != nil {
							rt.RecordAuthArtifact(CRSAuthArtifact{
								Kind:          "api_key",
								PrincipalTier: "cloud_aws",
								Header:        "X-AWS-AccessKeyId",
								Value:         keyID,
								OriginURL:     probeURL,
							})
							if sk, _ := proof["aws_secret_access_key"].(string); sk != "" {
								rt.RecordAuthArtifact(CRSAuthArtifact{
									Kind:          "api_key",
									PrincipalTier: "cloud_aws",
									Header:        "X-AWS-SecretAccessKey",
									Value:         sk,
									OriginURL:     probeURL,
								})
							}
							if st, _ := proof["aws_session_token"].(string); st != "" {
								rt.RecordAuthArtifact(CRSAuthArtifact{
									Kind:          "session_token",
									PrincipalTier: "cloud_aws",
									Header:        "X-AWS-SessionToken",
									Value:         st,
									OriginURL:     probeURL,
								})
							}
						}
					} else if token, ok := proof["gcp_oauth_token"].(string); ok && token != "" {
						pClass = ClassInfoLeak
						caps = append(caps, Capability{
							Type:  "SECRET",
							Key:   "GCP_OAUTH_TOKEN",
							Value: token,
						})
						if rt != nil {
							rt.RecordAuthArtifact(CRSAuthArtifact{
								Kind:          "oauth",
								PrincipalTier: "cloud_gcp",
								Header:        "Authorization",
								Value:         "Bearer " + token,
								OriginURL:     probeURL,
							})
						}
					} else if token, ok := proof["azure_bearer_token"].(string); ok && token != "" {
						pClass = ClassInfoLeak
						caps = append(caps, Capability{
							Type:  "SECRET",
							Key:   "AZURE_ACCESS_TOKEN",
							Value: token,
						})
						if rt != nil {
							rt.RecordAuthArtifact(CRSAuthArtifact{
								Kind:          "oauth",
								PrincipalTier: "cloud_azure",
								Header:        "Authorization",
								Value:         "Bearer " + token,
								OriginURL:     probeURL,
							})
						}
					}
					if saTok, ok := proof["k8s_sa_token"].(string); ok && saTok != "" {
						pClass = ClassInfoLeak
						caps = append(caps, Capability{Type: "SECRET", Key: "K8S_SA_TOKEN", Value: saTok})
						if rt != nil {
							rt.RecordAuthArtifact(CRSAuthArtifact{
								Kind:          "bearer",
								PrincipalTier: "cloud_k8s",
								Header:        "Authorization",
								Value:         "Bearer " + saTok,
								OriginURL:     probeURL,
							})
						}
					}

					prim := t.persistPrimitive(in.AssetID, Primitive{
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
					}, true)
					registeredPrimitives = append(registeredPrimitives, prim)
				}
			}

			var oobHits []any
			if om := getOAST(); oastToken != "" && om != nil {
				if hits, hErr := om.Poll(t.taskID, oastToken, 0, 20); hErr == nil && len(hits) > 0 {
					for _, h := range hits {
						oobHits = append(oobHits, map[string]any{
							"proto":    h.Proto,
							"peer":     h.Peer,
							"path":     h.Path,
							"received": h.Received.UTC().Format(time.RFC3339),
						})
					}
					if pg != nil {
						prim := t.persistPrimitive(in.AssetID, Primitive{
							Class:      ClassSSRFPivot,
							Name:       fmt.Sprintf("Confirmed OOB SSRF on %s [%s]", in.URL, in.Param),
							Confidence: "confirmed",
							SourceNode: t.ownerNode,
							AssetID:    in.AssetID,
							Yields:     []Capability{{Type: "INTERNAL_ACCESS", Key: "OOB_SSRF", Value: in.OOBDomain}},
							Context: map[string]any{
								"url":         in.URL,
								"param":       in.Param,
								"method":      in.Method,
								"oast_token":  oastToken,
								"oob_hits":    oobHits,
								"source_tool": "web_pivot_cloud_ssrf",
							},
						}, true)
						registeredPrimitives = append(registeredPrimitives, prim)
					}
				}
			}

			var ssrfNextActions []map[string]any
			if len(registeredPrimitives) > 0 || len(oobHits) > 0 {
				if rt := t.CRSRuntime(); rt != nil && len(rt.PeekAuthArtifacts()) > 0 {
					ssrfNextActions = append(ssrfNextActions,
						map[string]any{"tool": "cloud_audit_surface", "reason": "Harvested cloud/IMDS credentials are loaded into CRSRuntime; enumerate IAM roles & buckets."},
						map[string]any{"tool": "k8s_surface_audit", "reason": "Check Kubernetes control-plane & service-account permissions if K8s tokens were captured."},
					)
				}
				ssrfNextActions = append(ssrfNextActions,
					map[string]any{"tool": "post_exploit_handoff", "domain": "cloud_k8s", "target_url": in.URL, "reason": "Evaluate scoped post-exploitation pivots from SSRF findings."},
					map[string]any{"tool": "forge_verify_chain_pov", "reason": "Synthesize deterministic multi-hop SSRF->Cloud chain PoV."},
				)
			}
			ssrfRes := map[string]any{
				"status":                     "success",
				"target":                     reportData.Target,
				"exploitation_mode":          t.EffectiveExploitationMode(),
				"total_exploitable_findings": reportData.TotalExploitableFindings,
				"findings":                   reportData.Findings,
				"blind_oob_canary":           reportData.BlindOOBCanary,
				"oast_token":                 oastToken,
				"oob_hits":                   oobHits,
				"output_path":                in.OutJSON,
				"registered_primitives":      len(registeredPrimitives),
			}
			if len(ssrfNextActions) > 0 {
				ssrfRes["next_actions"] = ssrfNextActions
			}
			return jsonResult(ssrfRes)
		},
	)
}

// invokeBurpMCPJSON invokes a burp_mcp_server.py tool and returns decoded JSON output with automatic failover metadata.
func (t *ToolSet) invokeBurpMCPJSON(ctx context.Context, mcpTool string, argsMap map[string]any, errPrefix string) (actool.Result, error) {
	if t.isBurpCircuitOpen() && mcpTool != "burp_status" && !isLocalBurpTool(mcpTool) {
		if res, ok := t.tryUnifiedBurpFailover(ctx, mcpTool, argsMap); ok {
			return res, nil
		}
	}
	out, err := t.callBurpMCPWithCircuit(ctx, mcpTool, argsMap, mcpTool == "burp_status")
	if err != nil {
		if res, ok := t.tryUnifiedBurpFailover(ctx, mcpTool, argsMap); ok {
			return res, nil
		}
		return jsonResult(map[string]any{
			"error":          fmt.Sprintf("%s: %v", errPrefix, err),
			"output":         string(out),
			"failure_class":  string(FailToolUnavailable),
			"failover_tools": []string{"http_request", "fuzz_param", "api_fuzz_start_daemon", "web_test_auth_matrix", "validate_finding"},
		})
	}
	var res any
	if err := json.Unmarshal(out, &res); err != nil {
		return jsonResult(map[string]any{"status": "raw", "output": string(out)})
	}
	return jsonResult(res)
}

type repeaterInsecureTLSKey struct{}

func withRepeaterInsecureTLS(ctx context.Context, insecure bool) context.Context {
	if !insecure || ctx == nil {
		return ctx
	}
	return context.WithValue(ctx, repeaterInsecureTLSKey{}, true)
}

func isRepeaterInsecureTLS(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, _ := ctx.Value(repeaterInsecureTLSKey{}).(bool)
	return v
}

func extractStringSliceArg(argsMap map[string]any, key string) []string {
	if argsMap == nil {
		return nil
	}
	switch v := argsMap[key].(type) {
	case []string:
		return append([]string(nil), v...)
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func (t *ToolSet) tryUnifiedBurpFailover(ctx context.Context, mcpTool string, argsMap map[string]any) (actool.Result, bool) {
	switch mcpTool {
	case "burp_send_repeater":
		host, port, useHTTPS, rawReq, ok := extractLiveReqSpec(argsMap)
		if ok {
			rawBytesB64, _ := argsMap["raw_bytes_b64"].(string)
			httpVersion, _ := argsMap["http_version"].(string)
			insecure, _ := argsMap["insecure"].(bool)
			failCtx := withRepeaterInsecureTLS(ctx, insecure)
			effRaw := rawReq
			var extracted map[string]string
			if prereq, okP := argsMap["prereq_request"].(map[string]any); okP && len(prereq) > 0 {
				if evars, okE := argsMap["extract_vars"].(map[string]any); okE && len(evars) > 0 {
					effRaw, extracted = t.applyNativeRepeaterMacroChain(failCtx, effRaw, prereq, evars)
				}
			}
			res, fErr := t.executeNativeRepeaterFailoverWithWire(failCtx, effRaw, rawBytesB64, host, port, useHTTPS, httpVersion)
			if len(extracted) > 0 && fErr == nil {
				var m map[string]any
				if json.Unmarshal([]byte(res.Flatten()), &m) == nil {
					m["macro_extracted"] = extracted
					res, _ = jsonResult(m)
				}
			}
			return res, true
		}
	case "burp_intruder_run", "burp_send_intruder":
		cloned := make(map[string]any, len(argsMap)+1)
		for k, v := range argsMap {
			cloned[k] = v
		}
		cloned["proxy_url"] = ""
		res, _ := t.executeNativeIntruderFailover(ctx, cloned)
		return res, true
	case "burp_active_scan":
		targetURL, _ := argsMap["target_url"].(string)
		extraURLs := extractStringSliceArg(argsMap, "urls")
		insertionPoints := extractStringSliceArg(argsMap, "insertion_points")
		if targetURL != "" || len(extraURLs) > 0 || t.CRSRuntime() != nil {
			res, _ := t.executeNativeActiveScanFailoverWithPoints(ctx, targetURL, extraURLs, insertionPoints)
			return res, true
		}
	case "burp_generate_collaborator":
		if om := getOAST(); om != nil {
			lbl, _ := argsMap["custom_label"].(string)
			if tok, err := om.Mint(t.taskID, lbl, time.Hour); err == nil {
				res, _ := jsonResult(map[string]any{
					"status":        "ok",
					"engine":        "artex_native_oast_failover",
					"payload_id":    tok.Token,
					"payload":       tok.CallbackHost,
					"callback_url":  tok.CallbackURL,
					"callback_host": tok.CallbackHost,
					"callback_dns":  tok.CallbackDNS,
					"callback_ldap": tok.CallbackLDAP,
					"callback_rmi":  tok.CallbackRMI,
					"callback_smtp": tok.CallbackSMTP,
					"callback_smb":  tok.CallbackSMB,
				})
				return res, true
			}
		}
	case "burp_poll_collaborator":
		if om := getOAST(); om != nil {
			pid, _ := argsMap["payload_id"].(string)
			if hits, err := om.Poll(t.taskID, strings.TrimSpace(pid), 0, 50); err == nil {
				res, _ := jsonResult(map[string]any{
					"status":       "ok",
					"engine":       "artex_native_oast_failover",
					"payload_id":   pid,
					"interactions": hits,
				})
				return res, true
			}
		}
	case "burp_audit_jwt":
		if out, err := t.runAPIProtocolSuiteDirect(ctx, "jwt", argsMap); err == nil {
			var res any
			if json.Unmarshal(out, &res) == nil {
				r, _ := jsonResult(res)
				return r, true
			}
		}
	case "burp_audit_graphql_ws":
		mode, _ := argsMap["mode"].(string)
		if mode == "" {
			mode = "graphql"
		}
		if mode == "ws" || mode == "cswsh" {
			mode = "websocket"
		}
		if out, err := t.runAPIProtocolSuiteDirect(ctx, mode, argsMap); err == nil {
			var res any
			if json.Unmarshal(out, &res) == nil {
				r, _ := jsonResult(res)
				return r, true
			}
		}
	case "burp_get_sitemap":
		urlPrefix := ""
		if p, _ := argsMap["url_prefix"].(string); strings.TrimSpace(p) != "" {
			urlPrefix = strings.TrimSpace(p)
		}
		limit := 200
		switch lv := argsMap["limit"].(type) {
		case float64:
			if int(lv) > 0 {
				limit = int(lv)
			}
		case int:
			if lv > 0 {
				limit = lv
			}
		}
		var endpoints []string
		seenEP := map[string]bool{}
		addSitemapEntry := func(entry string) {
			entry = strings.TrimSpace(entry)
			if entry == "" || (limit > 0 && len(endpoints) >= limit) {
				return
			}
			epURL := entry
			if sp := strings.IndexByte(entry, ' '); sp > 0 {
				epURL = strings.TrimSpace(entry[sp+1:])
			}
			if urlPrefix != "" && !strings.HasPrefix(epURL, urlPrefix) {
				return
			}
			if seenEP[entry] {
				return
			}
			seenEP[entry] = true
			endpoints = append(endpoints, entry)
		}
		if rt := t.CRSRuntime(); rt != nil {
			for _, ep := range rt.SnapshotEndpoints() {
				addSitemapEntry(ep.Method + " " + ep.URL)
				if len(endpoints) >= limit {
					break
				}
			}
		}
		if t.as != nil && t.taskID > 0 && len(endpoints) < limit {
			if rows, _, err := t.as.ListUntestedAssetsWithSources(t.taskID, "endpoint", limit, 0); err == nil {
				for _, row := range rows {
					addSitemapEntry(row.Label)
					if len(endpoints) >= limit {
						break
					}
				}
			}
		}
		if len(endpoints) > 0 {
			res, _ := jsonResult(map[string]any{
				"status":    "ok",
				"engine":    "artex_native_asset_failover",
				"endpoints": endpoints,
			})
			return res, true
		}
	case "burp_verify_issue":
		if host, port, useHTTPS, rawReq, ok := extractLiveReqSpec(argsMap); ok {
			rawBytesB64, _ := argsMap["raw_bytes_b64"].(string)
			httpVersion, _ := argsMap["http_version"].(string)
			insecure, _ := argsMap["insecure"].(bool)
			res, _ := t.executeNativeRepeaterFailoverWithWire(withRepeaterInsecureTLS(ctx, insecure), rawReq, rawBytesB64, host, port, useHTTPS, httpVersion)
			return res, true
		}
		if targetURL, _ := argsMap["url"].(string); strings.TrimSpace(targetURL) != "" {
			res, _ := t.executeNativeActiveScanFailoverWithPoints(ctx, targetURL, nil, extractStringSliceArg(argsMap, "insertion_points"))
			return res, true
		}
	}
	return actool.Result{}, false
}

func (t *ToolSet) executeNativeRepeaterFailover(ctx context.Context, rawReq, host string, port int, useHTTPS bool) (actool.Result, error) {
	return t.executeNativeRepeaterFailoverWithWire(ctx, rawReq, "", host, port, useHTTPS, "")
}

func (t *ToolSet) executeNativeRepeaterFailoverWithWire(ctx context.Context, rawReq, rawBytesB64, host string, port int, useHTTPS bool, httpVersion string) (actool.Result, error) {
	insecureTLS := isRepeaterInsecureTLS(ctx) ||
		strings.TrimSpace(os.Getenv("ARTEX_INSECURE_TLS")) == "1" ||
		strings.TrimSpace(os.Getenv("BURP_INSECURE_TLS")) == "1"
	if strings.TrimSpace(rawBytesB64) != "" {
		rawBytes, decErr := base64.StdEncoding.DecodeString(strings.TrimSpace(rawBytesB64))
		if decErr != nil {
			return jsonResult(map[string]any{"error": fmt.Sprintf("invalid raw_bytes_b64: %v", decErr), "engine": "artex_native_raw_wire_failover"})
		}
		targetPort := port
		if targetPort <= 0 {
			if useHTTPS {
				targetPort = 443
			} else {
				targetPort = 80
			}
		}
		fullURL := buildTargetURLFromHost(host, targetPort, useHTTPS, "/")
		if err := verifyProxiedTargetIPs(ctx, t.taskID, fullURL); err != nil {
			return jsonResult(map[string]any{"error": err.Error(), "engine": "artex_native_raw_wire_failover"})
		}
		dialer, _, _, err := newScopeControlledDialer(t.taskID, 12*time.Second, "")
		if err != nil || dialer == nil {
			return jsonResult(map[string]any{"error": fmt.Sprintf("RoE dialer failed: %v", err), "engine": "artex_native_raw_wire_failover"})
		}
		addr := net.JoinHostPort(strings.TrimSpace(host), strconv.Itoa(targetPort))
		t0 := time.Now()
		conn, derr := dialer.DialContext(ctx, "tcp", addr)
		if derr != nil {
			return jsonResult(map[string]any{"error": derr.Error(), "elapsed_ms": time.Since(t0).Milliseconds(), "engine": "artex_native_raw_wire_failover"})
		}
		defer conn.Close()
		if useHTTPS {
			tlsCfg := &tls.Config{ServerName: strings.TrimSpace(host), InsecureSkipVerify: insecureTLS, MinVersion: tls.VersionTLS12}
			if t != nil && t.egressCA != "" {
				if pem, rErr := os.ReadFile(t.egressCA); rErr == nil {
					pool, _ := x509.SystemCertPool()
					if pool == nil {
						pool = x509.NewCertPool()
					}
					if pool.AppendCertsFromPEM(pem) {
						tlsCfg.RootCAs = pool
					}
				}
			}
			tlsConn := tls.Client(conn, tlsCfg)
			if herr := tlsConn.HandshakeContext(ctx); herr != nil {
				return jsonResult(map[string]any{"error": herr.Error(), "elapsed_ms": time.Since(t0).Milliseconds(), "engine": "artex_native_raw_wire_failover"})
			}
			conn = tlsConn
		}
		_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
		if _, werr := conn.Write(rawBytes); werr != nil {
			return jsonResult(map[string]any{"error": werr.Error(), "elapsed_ms": time.Since(t0).Milliseconds(), "engine": "artex_native_raw_wire_failover"})
		}
		respRaw, _ := io.ReadAll(io.LimitReader(conn, 128*1024))
		elapsedMs := time.Since(t0).Milliseconds()
		statusCode := 0
		if idx := strings.Index(string(respRaw), "\n"); idx > 0 {
			flds := strings.Fields(strings.TrimSpace(string(respRaw[:idx])))
			if len(flds) >= 2 {
				statusCode, _ = strconv.Atoi(flds[1])
			}
		}
		return jsonResult(map[string]any{
			"engine":            "artex_native_raw_wire_failover",
			"status":            "ok",
			"status_code":       statusCode,
			"raw_response":      string(respRaw),
			"raw_response_size": len(respRaw),
			"elapsed_ms":        elapsedMs,
		})
	}
	norm := strings.ReplaceAll(rawReq, "\r\n", "\n")
	head, body, _ := strings.Cut(norm, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 || strings.TrimSpace(lines[0]) == "" {
		return jsonResult(map[string]any{"error": "malformed raw_request", "engine": "artex_native_failover"})
	}
	parts := strings.Fields(strings.TrimSpace(lines[0]))
	method := "GET"
	reqPath := "/"
	if len(parts) >= 1 {
		method = strings.ToUpper(parts[0])
	}
	if len(parts) >= 2 {
		reqPath = parts[1]
	}
	fullURL := buildTargetURLFromHost(host, port, useHTTPS, reqPath)
	if err := verifyProxiedTargetIPs(ctx, t.taskID, fullURL); err != nil {
		return jsonResult(map[string]any{"error": err.Error(), "engine": "artex_native_failover"})
	}
	if err := WaitTargetGuard(ctx, t.taskID, fullURL); err != nil {
		return jsonResult(map[string]any{"error": err.Error(), "engine": "artex_native_failover"})
	}
	client, err := t.buildHTTPClient(nil, false, insecureTLS, 15*time.Second)
	if err != nil {
		return jsonResult(map[string]any{"error": err.Error(), "engine": "artex_native_failover"})
	}
	if tr := opsec.UnwrapTransport(client.Transport); tr != nil {
		hv := strings.ToLower(strings.TrimSpace(httpVersion))
		if hv == "1" || hv == "1.1" || hv == "http/1.1" || hv == "http1" {
			tr.ForceAttemptHTTP2 = false
			tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		} else if hv == "2" || hv == "http/2" || hv == "http2" || hv == "h2" {
			tr.ForceAttemptHTTP2 = true
		}
	}
	var bodyReader io.Reader
	if body != "" && method != "GET" && method != "HEAD" {
		bodyReader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return jsonResult(map[string]any{"error": err.Error(), "engine": "artex_native_failover"})
	}
	for _, line := range lines[1:] {
		if k, v, ok := strings.Cut(line, ":"); ok {
			kl := strings.ToLower(strings.TrimSpace(k))
			val := strings.TrimSpace(v)
			if kl == "content-length" {
				continue
			}
			if kl == "host" {
				if val != "" {
					req.Host = val
				}
				continue
			}
			req.Header.Add(strings.TrimSpace(k), val)
		}
	}
	t0 := time.Now()
	resp, derr := client.Do(req)
	elapsedMs := time.Since(t0).Milliseconds()
	var tb *TaskBlackboard
	var hostIntel HostIntelligenceSummary
	if t != nil && t.taskID > 0 {
		tb = GetTaskBlackboard(t.taskID)
		hostIntel = tb.QueryHostIntelligence(host, fullURL)
	}
	if derr != nil {
		if tb != nil {
			tb.RecordAttemptOutcome(AttemptOutcome{
				Host:            strings.ToLower(strings.TrimSpace(host)),
				WAFVendor:       hostIntel.KnownWAF,
				EndpointPattern: fullURL,
				ToolName:        "web_burp_send_repeater",
				Class:           FailNetworkTimeout,
				Success:         false,
				ErrorSample:     derr.Error(),
			})
		}
		return jsonResult(map[string]any{"error": derr.Error(), "elapsed_ms": elapsedMs, "engine": "artex_native_failover"})
	}
	defer resp.Body.Close()
	rb, _, _ := readBoundedHTTPBody(resp, 128*1024, time.Second)
	hdrFlat := make(map[string]string, len(resp.Header))
	for hk, hvals := range resp.Header {
		if len(hvals) > 0 {
			hdrFlat[hk] = hvals[0]
		}
	}
	fc := ClassifyFailureCatchAll(resp.StatusCode, hdrFlat, string(rb), resp.StatusCode >= 400)
	if fc.Class == FailHumanChallenge {
		_ = t.maybeTriggerHumanClearance(ctx, fullURL, resp.StatusCode, fc, true)
	}
	if resp.StatusCode == 403 || resp.StatusCode == 406 || resp.StatusCode == 429 || resp.StatusCode == 503 || fc.Class == FailRateLimited || fc.Class == FailWAFBlock || fc.Class == FailFingerprintBlock {
		RecordTargetGuardSignal(t.taskID, host, resp.StatusCode, fc.Class, fc.RetryAfterSec, string(rb))
	} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		RecordTargetGuardSuccess(t.taskID, host)
	}
	if tb != nil {
		cls := fc.Class
		if cls == FailNone {
			if resp.StatusCode == http.StatusTooManyRequests {
				cls = FailRateLimited
			} else if resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotAcceptable {
				cls = FailWAFBlock
			}
		}
		tb.RecordAttemptOutcome(AttemptOutcome{
			Host:            strings.ToLower(strings.TrimSpace(host)),
			WAFVendor:       hostIntel.KnownWAF,
			EndpointPattern: fullURL,
			ToolName:        "web_burp_send_repeater",
			Class:           cls,
			Success:         resp.StatusCode < 400 && cls == FailNone,
			ErrorSample:     fmt.Sprintf("HTTP %d", resp.StatusCode),
		})
	}
	hdrMap := map[string]string{}
	for hk, hv := range resp.Header {
		hdrMap[hk] = strings.Join(hv, ", ")
	}
	return jsonResult(map[string]any{
		"status":      "ok",
		"engine":      "artex_native_failover",
		"url":         fullURL,
		"status_code": resp.StatusCode,
		"headers":     hdrMap,
		"body":        string(rb),
		"body_length": len(rb),
		"elapsed_ms":  elapsedMs,
	})
}

// injectPythonScopePolicy overwrites allow_private_lab and strict_dns strictly from
// the task's validated Go BountyScopeGovernor so Python protocol/intruder engines enforce identical parity.
func (t *ToolSet) injectPythonScopePolicy(argsMap map[string]any) {
	if argsMap == nil {
		return
	}
	allowLab := false
	strictDNS := false
	if t != nil {
		if tid := t.currentTaskID(); tid > 0 {
			if gov := getOrInitTaskBountyGovernor(tid); gov != nil {
				allowLab = gov.Policy().AllowPrivateLab
				strictDNS = gov.StrictDNSEnabled()
			}
		}
	}
	argsMap["allow_private_lab"] = allowLab
	argsMap["strict_dns"] = strictDNS
}

func (t *ToolSet) executeNativeIntruderFailover(ctx context.Context, argsMap map[string]any) (actool.Result, error) {
	t.injectPythonScopePolicy(argsMap)
	targetURL, _ := argsMap["url"].(string)
	if targetURL == "" {
		targetURL, _ = argsMap["target_url"].(string)
	}
	targetHost := extractHostFromRawURL(targetURL)
	if targetHost == "" {
		targetHost, _ = argsMap["target_host"].(string)
		targetHost = strings.TrimSpace(targetHost)
	}
	var tb *TaskBlackboard
	var hostIntel HostIntelligenceSummary
	if t != nil && t.taskID > 0 {
		tb = GetTaskBlackboard(t.taskID)
		if targetHost != "" {
			hostIntel = tb.QueryHostIntelligence(targetHost, targetURL)
			if _, hasWAF := argsMap["waf_vendor"]; !hasWAF && hostIntel.KnownWAF != "" {
				argsMap["waf_vendor"] = hostIntel.KnownWAF
			}
		}
	}
	scriptPath := resolveWebHunterScript("skills", "web-hunter", "scripts", "intruder_engine.py")
	capProf := EffectiveCapabilityProfile(t.currentTaskID())
	reqBudget := capProf.IntruderMaxRequests
	unlimitedReq := capProf.IsKnobUnlimited(reqBudget)
	if rawMax, ok := argsMap["max_requests"]; ok {
		switch v := rawMax.(type) {
		case float64:
			if int(v) > 0 && (unlimitedReq || reqBudget <= 0 || int(v) < reqBudget) {
				reqBudget = int(v)
				unlimitedReq = false
			}
		case int:
			if v > 0 && (unlimitedReq || reqBudget <= 0 || v < reqBudget) {
				reqBudget = v
				unlimitedReq = false
			}
		}
	}
	if unlimitedReq {
		reqBudget = 0
		delete(argsMap, "max_requests")
	} else {
		if reqBudget <= 0 {
			reqBudget = 250
		}
		argsMap["max_requests"] = reqBudget
	}
	execReqBudget := reqBudget
	if execReqBudget == 0 {
		execReqBudget = 15000
	}
	cfgBytes, _ := json.Marshal(argsMap)
	out, err := runPythonToolWithTimeout(ctx, "", []string{scriptPath}, t.pythonExecEnvForHost(targetHost), cfgBytes, 120*time.Second, execReqBudget)
	if err != nil {
		if tb != nil && targetHost != "" {
			fc := ClassifyFailure(0, nil, err.Error()+" "+string(out))
			if fc.Class != FailNone {
				tb.RecordFailure(fc)
				tb.RecordAttemptOutcome(AttemptOutcome{
					Host:            targetHost,
					WAFVendor:       hostIntel.KnownWAF,
					EndpointPattern: targetURL,
					ToolName:        "web_burp_intruder",
					Class:           fc.Class,
					Success:         false,
					ErrorSample:     err.Error(),
				})
			}
		}
		return jsonResult(map[string]any{"error": fmt.Sprintf("native intruder failover failed: %v", err), "output": string(out)})
	}
	var res map[string]any
	if err := json.Unmarshal(out, &res); err != nil {
		return jsonResult(map[string]any{"status": "raw", "engine": "artex_native_intruder_failover", "output": string(out)})
	}
	if tb != nil && targetHost != "" {
		blockedCnt := 0
		if bc, ok := res["blocked_count"].(float64); ok {
			blockedCnt = int(bc)
		}
		rateCnt := 0
		if rc, ok := res["rate_limited_count"].(float64); ok {
			rateCnt = int(rc)
		}
		if errStr, _ := res["error"].(string); strings.TrimSpace(errStr) != "" {
			fc := ClassifyFailure(0, nil, errStr)
			if fc.Class == FailNone && blockedCnt > 0 {
				fc.Class = FailWAFBlock
			}
			if fc.Class == FailNone && rateCnt > 0 {
				fc.Class = FailRateLimited
			}
			if fc.Class != FailNone {
				tb.RecordFailure(fc)
				tb.RecordAttemptOutcome(AttemptOutcome{
					Host:            targetHost,
					WAFVendor:       hostIntel.KnownWAF,
					EndpointPattern: targetURL,
					ToolName:        "web_burp_intruder",
					Class:           fc.Class,
					Success:         false,
					Technique:       "native_intruder",
					ErrorSample:     errStr,
				})
			}
		} else if blockedCnt > 0 || rateCnt > 0 {
			cls := FailWAFBlock
			sigCode := 403
			if rateCnt > blockedCnt {
				cls = FailRateLimited
				sigCode = 429
			}
			RecordTargetGuardSignal(t.taskID, targetHost, sigCode, cls, 0, "")
			tb.RecordFailure(FailureClassification{Class: cls, WAFVendor: hostIntel.KnownWAF})
			tb.RecordAttemptOutcome(AttemptOutcome{
				Host:            targetHost,
				WAFVendor:       hostIntel.KnownWAF,
				EndpointPattern: targetURL,
				ToolName:        "web_burp_intruder",
				Class:           cls,
				Success:         false,
				Technique:       "native_intruder",
			})
		} else {
			RecordTargetGuardSuccess(t.taskID, targetHost)
			if hostIntel.ConsecutiveBlocks > 0 || hostIntel.KnownWAF != "" {
				tb.RecordBreakthrough(targetHost, hostIntel.KnownWAF, targetURL, "web_burp_intruder", "native_intruder", "", "", "", "", "")
			}
		}
	}
	res["engine"] = "artex_native_intruder_failover"
	return jsonResult(res)
}

func (t *ToolSet) executeNativeActiveScanFailover(ctx context.Context, primaryURL string, extraURLs []string) (actool.Result, error) {
	return t.executeNativeActiveScanFailoverWithPoints(ctx, primaryURL, extraURLs, nil)
}

func (t *ToolSet) executeNativeActiveScanFailoverWithPoints(ctx context.Context, primaryURL string, extraURLs, insertionPoints []string) (actool.Result, error) {
	insecureTLS := isRepeaterInsecureTLS(ctx) ||
		strings.TrimSpace(os.Getenv("ARTEX_INSECURE_TLS")) == "1" ||
		strings.TrimSpace(os.Getenv("BURP_INSECURE_TLS")) == "1"
	client, err := t.buildValidatorHTTPClient(nil, false, insecureTLS, 12*time.Second)
	if err != nil {
		return jsonResult(map[string]any{"error": err.Error(), "engine": "artex_native_failover"})
	}
	type scanParamSpec struct {
		name    string
		paramIn string
	}
	type nativeScanTarget struct {
		url          string
		method       string
		params       []string
		bodyFields   []string
		contentTypes []string
		headers      map[string]string
	}
	targetMap := map[string]*nativeScanTarget{}
	targetOrder := make([]string, 0, 16)
	var baseParsed *url.URL
	if strings.TrimSpace(primaryURL) != "" {
		if pu, pErr := url.Parse(strings.TrimSpace(primaryURL)); pErr == nil && pu.Scheme != "" && pu.Host != "" {
			baseParsed = pu
		}
	}
	resolveURL := func(raw string) string {
		s := strings.TrimSpace(raw)
		if s == "" {
			return ""
		}
		if strings.Contains(s, "://") {
			return s
		}
		if baseParsed != nil {
			if ref, rErr := url.Parse(s); rErr == nil {
				return baseParsed.ResolveReference(ref).String()
			}
		}
		return s
	}
	appendUnique := func(dst []string, items ...string) []string {
		seen := make(map[string]bool, len(dst))
		for _, v := range dst {
			seen[v] = true
		}
		for _, item := range items {
			it := strings.TrimSpace(item)
			if it != "" && !seen[it] {
				seen[it] = true
				dst = append(dst, it)
			}
		}
		return dst
	}
	addTarget := func(rawURL, method string, params, bodyFields, contentTypes []string, hdrs map[string]string) {
		resolved := resolveURL(rawURL)
		if resolved == "" {
			return
		}
		m := strings.ToUpper(strings.TrimSpace(method))
		if m == "" {
			m = http.MethodGet
		}
		key := m + " " + resolved
		tgt, ok := targetMap[key]
		if !ok {
			tgt = &nativeScanTarget{
				url:     resolved,
				method:  m,
				headers: map[string]string{},
			}
			targetMap[key] = tgt
			targetOrder = append(targetOrder, key)
		}
		tgt.params = appendUnique(tgt.params, params...)
		tgt.bodyFields = appendUnique(tgt.bodyFields, bodyFields...)
		tgt.contentTypes = appendUnique(tgt.contentTypes, contentTypes...)
		for hk, hv := range hdrs {
			if strings.TrimSpace(hk) != "" && strings.TrimSpace(hv) != "" {
				tgt.headers[strings.TrimSpace(hk)] = strings.TrimSpace(hv)
			}
		}
	}

	if strings.TrimSpace(primaryURL) != "" {
		addTarget(primaryURL, http.MethodGet, insertionPoints, nil, nil, nil)
	}
	for _, u := range extraURLs {
		if strings.TrimSpace(u) != "" {
			addTarget(u, http.MethodGet, insertionPoints, nil, nil, nil)
		}
	}

	sharedAuthHeaders := map[string]string{}
	if t != nil && t.taskID > 0 {
		snapHdrs, snapCookies := GetTaskSessionAuthSnapshot(t.taskID, "user_a")
		for hk, hv := range snapHdrs {
			if strings.TrimSpace(hk) != "" && strings.TrimSpace(hv) != "" {
				sharedAuthHeaders[strings.TrimSpace(hk)] = strings.TrimSpace(hv)
			}
		}
		if len(snapCookies) > 0 {
			var parts []string
			for _, c := range snapCookies {
				if c != nil && strings.TrimSpace(c.Name) != "" {
					parts = append(parts, strings.TrimSpace(c.Name)+"="+strings.TrimSpace(c.Value))
				}
			}
			if len(parts) > 0 && headerCI(sharedAuthHeaders, "Cookie") == "" {
				sharedAuthHeaders["Cookie"] = strings.Join(parts, "; ")
			}
		}
	}

	drainedCRSEndpoints := 0
	drainedCRSSeeds := 0
	if rt := t.CRSRuntime(); rt != nil {
		for _, art := range rt.PeekAuthArtifacts() {
			val := strings.TrimSpace(art.Value)
			if val == "" {
				continue
			}
			kind := strings.ToLower(strings.TrimSpace(art.Kind))
			hdrName := strings.TrimSpace(art.Header)
			switch kind {
			case "cookie":
				if existing := sharedAuthHeaders["Cookie"]; existing == "" {
					sharedAuthHeaders["Cookie"] = val
				} else if !strings.Contains(existing, val) {
					sharedAuthHeaders["Cookie"] = existing + "; " + val
				}
			case "jwt", "bearer", "oauth":
				if hdrName == "" {
					hdrName = "Authorization"
				}
				if headerCI(sharedAuthHeaders, hdrName) == "" {
					if strings.EqualFold(hdrName, "Authorization") && !strings.HasPrefix(strings.ToLower(val), "bearer ") {
						sharedAuthHeaders[hdrName] = "Bearer " + val
					} else {
						sharedAuthHeaders[hdrName] = val
					}
				}
			case "api_key", "session_token", "header":
				if hdrName == "" {
					hdrName = "X-API-Key"
				}
				if headerCI(sharedAuthHeaders, hdrName) == "" {
					sharedAuthHeaders[hdrName] = val
				}
			}
		}
		for _, ep := range rt.DrainEndpoints(0) {
			drainedCRSEndpoints++
			epHdrs := map[string]string{}
			if len(ep.Cookies) > 0 {
				epHdrs["Cookie"] = strings.Join(ep.Cookies, "; ")
			}
			addTarget(ep.URL, ep.Method, append(append([]string(nil), ep.Params...), insertionPoints...), ep.BodyFields, ep.ContentTypes, epHdrs)
		}
		for _, hs := range rt.DrainHTTPSeeds(0) {
			if strings.TrimSpace(hs.Path) == "" {
				continue
			}
			drainedCRSSeeds++
			var pList, bList []string
			if strings.TrimSpace(hs.Param) != "" {
				m := strings.ToUpper(strings.TrimSpace(hs.Method))
				if m == http.MethodPost || m == http.MethodPut || m == http.MethodPatch {
					bList = []string{hs.Param}
				} else {
					pList = []string{hs.Param}
				}
			}
			addTarget(hs.Path, hs.Method, pList, bList, nil, nil)
		}
	}

	capProf := EffectiveCapabilityProfile(t.taskID)
	findings := []map[string]any{}
	var tb *TaskBlackboard
	if t != nil && t.taskID > 0 {
		tb = GetTaskBlackboard(t.taskID)
	}
	auditedTargets := 0
	paramsProbed := 0
	corsTestedURLs := map[string]bool{}

	for _, key := range targetOrder {
		if ctx.Err() != nil {
			break
		}
		tgt := targetMap[key]
		if tgt == nil || strings.TrimSpace(tgt.url) == "" {
			continue
		}
		relSlot, pErr := t.preflightProgramHTTP(ctx, tgt.method, tgt.url)
		if pErr != nil {
			continue
		}
		relSlot()
		if vErr := verifyProxiedTargetIPs(ctx, t.taskID, tgt.url); vErr != nil {
			continue
		}
		auditedTargets++
		uHost := extractHostFromRawURL(tgt.url)
		var hostIntel HostIntelligenceSummary
		if tb != nil && uHost != "" {
			hostIntel = tb.QueryHostIntelligence(uHost, tgt.url)
		}

		baseHdrs := make(map[string]string, len(sharedAuthHeaders)+len(tgt.headers))
		for hk, hv := range sharedAuthHeaders {
			baseHdrs[hk] = hv
		}
		for hk, hv := range tgt.headers {
			baseHdrs[hk] = hv
		}
		var baseSpec validators.TargetSpec
		baseSpec.Method = tgt.method
		if len(baseHdrs) > 0 {
			baseSpec.Headers = baseHdrs
		}
		baseSpec.WAFVendor = hostIntel.KnownWAF
		baseSpec.TaskID = t.taskID
		ApplyCapabilityToTargetSpec(&baseSpec, capProf)

		var probeParams []scanParamSpec
		seenProbe := map[string]bool{}
		addProbeParam := func(name, paramIn string) {
			name = strings.TrimSpace(name)
			if name == "" {
				return
			}
			pk := paramIn + ":" + name
			if seenProbe[pk] {
				return
			}
			seenProbe[pk] = true
			probeParams = append(probeParams, scanParamSpec{name: name, paramIn: paramIn})
		}
		if pu, uErr := url.Parse(tgt.url); uErr == nil {
			for qk := range pu.Query() {
				addProbeParam(qk, "query")
			}
		}
		for _, p := range tgt.params {
			addProbeParam(p, "query")
		}
		bodyParamIn := "form"
		for _, ct := range tgt.contentTypes {
			if strings.Contains(strings.ToLower(ct), "json") {
				bodyParamIn = "json"
				break
			}
		}
		if len(tgt.contentTypes) == 0 && (tgt.method == http.MethodPost || tgt.method == http.MethodPut || tgt.method == http.MethodPatch) {
			bodyParamIn = "json"
		}
		for _, bf := range tgt.bodyFields {
			addProbeParam(bf, bodyParamIn)
		}

		var results []*validators.Result
		if !corsTestedURLs[tgt.url] {
			corsTestedURLs[tgt.url] = true
			corsSpec := baseSpec
			corsSpec.Method = http.MethodGet
			results = append(results, validators.RunCORS(ctx, client, tgt.url, "", validators.NewToken(), corsSpec))
		}

		if len(probeParams) > 0 {
			for _, pp := range probeParams {
				if ctx.Err() != nil {
					break
				}
				paramsProbed++
				pSpec := baseSpec
				pSpec.ParamIn = pp.paramIn
				if (pp.paramIn == "json" || pp.paramIn == "form") && (pSpec.Method == "" || pSpec.Method == http.MethodGet) {
					pSpec.Method = http.MethodPost
				}
				results = append(results,
					validators.RunXSS(ctx, client, tgt.url, pp.name, validators.NewToken(), validators.XSSOptions{Spec: &pSpec}),
					validators.RunSQLi(ctx, client, tgt.url, pp.name, validators.NewToken(), pSpec),
				)
			}
		} else {
			paramsProbed += 2
			results = append(results,
				validators.RunXSS(ctx, client, tgt.url, "q", validators.NewToken(), validators.XSSOptions{Spec: &baseSpec}),
				validators.RunSQLi(ctx, client, tgt.url, "id", validators.NewToken(), baseSpec),
			)
		}

		for _, r := range results {
			if r != nil && tb != nil {
				cls := FailNone
				if r.RateLimited {
					cls = FailRateLimited
				} else if r.WAFBlocked {
					cls = FailWAFBlock
				}
				tb.RecordAttemptOutcome(AttemptOutcome{
					Host:            uHost,
					WAFVendor:       hostIntel.KnownWAF,
					EndpointPattern: tgt.url,
					ToolName:        "web_burp_active_scan_" + r.Class,
					Class:           cls,
					Success:         r.Verdict == validators.VerdictPass,
					ErrorSample:     r.Note,
				})
			}
			if r != nil && r.Verdict == validators.VerdictPass {
				marker := MintValidationMarkerWithNonce(t.taskID, "burpverify", r.Token)
				findings = append(findings, map[string]any{
					"url":    tgt.url,
					"method": tgt.method,
					"class":  r.Class,
					"marker": marker,
					"note":   r.Note,
				})
			}
		}
	}
	return jsonResult(map[string]any{
		"status":                "completed_via_native_failover",
		"engine":                "artex_native_failover",
		"audited":               auditedTargets,
		"drained_crs_endpoints": drainedCRSEndpoints,
		"drained_crs_seeds":     drainedCRSSeeds,
		"params_probed":         paramsProbed,
		"findings":              findings,
		"note":                  "Burp Suite Pro MCP unavailable; executed targeted ARTEX native validator baseline automatically across explicit and CRSRuntime-drained endpoints.",
	})
}

func extractLiveReqSpec(spec map[string]any) (host string, port int, useHTTPS bool, rawReq string, ok bool) {
	if spec == nil {
		return "", 0, false, "", false
	}
	host, _ = spec["target_host"].(string)
	host = strings.TrimSpace(host)
	if host == "" {
		return "", 0, false, "", false
	}
	switch p := spec["target_port"].(type) {
	case float64:
		port = int(p)
	case int:
		port = p
	}
	useHTTPS, _ = spec["use_https"].(bool)
	rawReq, _ = spec["raw_request"].(string)
	return host, port, useHTTPS, rawReq, true
}

func classifyBurpIssueForGraph(issName, issURL string) (PrimitiveClass, []Capability, []Requirement) {
	lowerName := strings.ToLower(issName)
	pClass := ClassInfoLeak
	yields := []Capability{{Type: "VULNERABILITY", Key: issName, Value: issURL}}
	var requires []Requirement
	isAuthScoped := strings.Contains(lowerName, "authenticated") ||
		strings.Contains(lowerName, "post-auth") ||
		strings.Contains(lowerName, "admin only") ||
		strings.Contains(lowerName, "privileged")
	isInternalPivot := strings.Contains(lowerName, "internal") ||
		strings.Contains(lowerName, "vpc") ||
		strings.Contains(lowerName, "metadata") ||
		strings.Contains(lowerName, "second-order")

	switch {
	case strings.Contains(lowerName, "sql") || strings.Contains(lowerName, "command") || strings.Contains(lowerName, "code") || strings.Contains(lowerName, "ssti") || strings.Contains(lowerName, "template"):
		pClass = ClassCodeExecution
		yields = append(yields,
			Capability{Type: "RCE", Key: "SERVER_EXECUTION", Value: issURL},
			Capability{Type: "EXECUTION", Key: "REMOTE_CODE_EXECUTION", Value: issURL},
		)
		if isInternalPivot {
			requires = append(requires, Requirement{Type: "INTERNAL_ACCESS", Key: "INTERNAL_NETWORK"})
		} else if isAuthScoped {
			requires = append(requires, Requirement{Type: "TOKEN", Key: "ADMIN_SESSION"})
		}
	case strings.Contains(lowerName, "ssrf"):
		pClass = ClassSSRFPivot
		yields = append(yields,
			Capability{Type: "INTERNAL_ACCESS", Key: "VPC_HTTP_PIVOT", Value: issURL},
			Capability{Type: "INTERNAL_ACCESS", Key: "INTERNAL_NETWORK", Value: issURL},
		)
		if isAuthScoped {
			requires = append(requires, Requirement{Type: "TOKEN", Key: "ADMIN_SESSION"})
		}
	case strings.Contains(lowerName, "cors") || strings.Contains(lowerName, "cross-origin"):
		pClass = ClassAuthBypass
		yields = append(yields,
			Capability{Type: "CROSS_ORIGIN", Key: "CREDENTIALED_READ", Value: issURL},
			Capability{Type: "AUTH_ACCESS", Key: "SESSION_PIVOT", Value: issURL},
			Capability{Type: "TOKEN", Key: "OAUTH_OR_CROSS_ORIGIN_TOKEN", Value: issURL},
		)
	case strings.Contains(lowerName, "xss") || strings.Contains(lowerName, "cross-site scripting"):
		pClass = ClassXSS
		yields = append(yields,
			Capability{Type: "SESSION", Key: "VICTIM_DOM_ACCESS", Value: issURL},
			Capability{Type: "CLIENT_EXECUTION", Key: "DOM_SCRIPT_EXECUTION", Value: issURL},
			Capability{Type: "TOKEN", Key: "SESSION_HIJACK", Value: issURL},
		)
		if isAuthScoped {
			requires = append(requires, Requirement{Type: "TOKEN", Key: "ADMIN_SESSION"})
		}
	case strings.Contains(lowerName, "csrf"):
		pClass = ClassAuthBypass
		yields = append(yields,
			Capability{Type: "ADMIN_SESSION", Key: "PRIVILEGED_API_ACCESS", Value: issURL},
			Capability{Type: "TOKEN", Key: "ADMIN_SESSION", Value: issURL},
		)
		requires = append(requires, Requirement{Type: "AUTH_ACCESS", Key: "SESSION_PIVOT"})
	case strings.Contains(lowerName, "idor") || strings.Contains(lowerName, "bola") || strings.Contains(lowerName, "jwt") || strings.Contains(lowerName, "auth"):
		pClass = ClassAuthBypass
		yields = append(yields,
			Capability{Type: "ADMIN_SESSION", Key: "PRIVILEGED_API_ACCESS", Value: issURL},
			Capability{Type: "TOKEN", Key: "ADMIN_SESSION", Value: issURL},
		)
		if strings.Contains(lowerName, "jwt") && !strings.Contains(lowerName, "none") && !strings.Contains(lowerName, "weak") {
			requires = append(requires, Requirement{Type: "SECRET", Key: "LEAKED_CREDENTIAL"})
		} else if isInternalPivot {
			requires = append(requires, Requirement{Type: "INTERNAL_ACCESS", Key: "INTERNAL_NETWORK"})
		}
	case strings.Contains(lowerName, "file") || strings.Contains(lowerName, "traversal") || strings.Contains(lowerName, "xxe"):
		pClass = ClassArbitraryRead
		yields = append(yields,
			Capability{Type: "FILE_READ", Key: "ARBITRARY_FILE_DISCLOSURE", Value: issURL},
			Capability{Type: "FILE_READ", Key: "SENSITIVE_FILE", Value: issURL},
		)
		if isInternalPivot {
			requires = append(requires, Requirement{Type: "INTERNAL_ACCESS", Key: "INTERNAL_NETWORK"})
		} else if isAuthScoped {
			requires = append(requires, Requirement{Type: "TOKEN", Key: "ADMIN_SESSION"})
		}
	case strings.Contains(lowerName, "secret") || strings.Contains(lowerName, "token") || strings.Contains(lowerName, "disclosure") || strings.Contains(lowerName, "source") || strings.Contains(lowerName, "introspection"):
		pClass = ClassInfoLeak
		yields = append(yields,
			Capability{Type: "SECRET", Key: "SIGNING_OR_API_KEY", Value: issURL},
			Capability{Type: "SECRET", Key: "LEAKED_CREDENTIAL", Value: issURL},
		)
	case strings.Contains(lowerName, "cache"):
		pClass = ClassCachePoisoning
		yields = append(yields,
			Capability{Type: "DELIVERY", Key: "CACHE_POISONING", Value: issURL},
			Capability{Type: "CACHE_POISON", Key: "POISONED_SHARED_RESPONSE", Value: issURL},
		)
		requires = append(requires, Requirement{Type: "CLIENT_EXECUTION", Key: "DOM_SCRIPT_EXECUTION"})
	case strings.Contains(lowerName, "smuggl") || strings.Contains(lowerName, "desync") || strings.Contains(lowerName, "crlf"):
		pClass = ClassSmugglingDesync
		yields = append(yields,
			Capability{Type: "DELIVERY", Key: "REQUEST_SMUGGLING_DESYNC", Value: issURL},
			Capability{Type: "HTTP_DESYNC", Key: "REQUEST_SMUGGLE", Value: issURL},
		)
	case strings.Contains(lowerName, "race") || strings.Contains(lowerName, "toctou"):
		pClass = ClassRaceCondition
		yields = append(yields,
			Capability{Type: "RACE_CONDITION", Key: "LIMIT_OVERRUN", Value: issURL},
			Capability{Type: "RACE_WINDOW", Key: "TOCTOU_CONCURRENCY", Value: issURL},
		)
		if isAuthScoped {
			requires = append(requires, Requirement{Type: "AUTH_ACCESS", Key: "PRIVILEGED_SESSION"})
		}
	case strings.Contains(lowerName, "redirect"):
		pClass = ClassAuthBypass
		yields = append(yields,
			Capability{Type: "DELIVERY", Key: "OPEN_REDIRECT_PIVOT", Value: issURL},
			Capability{Type: "AUTH_ACCESS", Key: "SESSION_PIVOT", Value: issURL},
		)
	}
	return pClass, yields, requires
}

// webBurpDecodeEncode provides smart multi-layer decoding, encoding, and Base64-JSON path/claim mutation.
func (t *ToolSet) webBurpDecodeEncode() actool.CoreTool {
	return readTool(
		"web_burp_decode_encode",
		"Burp Decoder equivalent: recursively unwrap layered URL/Base64/JWT/Hex/Gzip/JSON tokens (including embedded Base64-JSON URL path segments) or mutate JSON claims and re-encode cleanly.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action": map[string]any{
					"type":        "string",
					"description": "unwrap (default), encode, or mutate_base64_json.",
				},
				"data": map[string]any{
					"type":        "string",
					"description": "Input string, JWT, encoded blob, or URL path containing an embedded eyJ... Base64-JSON segment.",
				},
				"encoding": map[string]any{
					"type":        "string",
					"description": "Encoding for action=encode: url, double_url, base64, base64url, hex, html.",
				},
				"mutations": map[string]any{
					"type":        "object",
					"description": "JSON field or dot-path overrides for action=mutate_base64_json (e.g. {'role':'admin','ctx.id':42}).",
				},
			},
			"required": []any{"data"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var argsMap map[string]any
			if err := json.Unmarshal(input, &argsMap); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			return t.invokeBurpMCPJSON(ctx, "burp_decode_encode", argsMap, "burp decode/encode failed")
		},
	)
}

// webBurpIntruderRun executes multi-mode Intruder fuzzing through Burp Proxy with response clustering.
func (t *ToolSet) webBurpIntruderRun() actool.CoreTool {
	return writeTool(
		"web_burp_intruder_run",
		"Execute an automated multi-mode Intruder attack (sniper, battering_ram, pitchfork, cluster_bomb) against §marker§ templates via Burp Proxy (:8080) with baseline clustering and anomaly ranking.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"raw_request":      map[string]any{"type": "string", "description": "Raw HTTP request template containing §baseline§ payload markers."},
				"target_host":      map[string]any{"type": "string"},
				"target_port":      map[string]any{"type": "integer"},
				"use_https":        map[string]any{"type": "boolean"},
				"attack_mode":      map[string]any{"type": "string", "description": "sniper (default), battering_ram, pitchfork, or cluster_bomb."},
				"payload_sets":     map[string]any{"type": "array", "description": "Array of payload arrays or curated preset names (sqli_probe, xss_probe, ssti_probe, path_traversal, cors_origins, ssrf_canaries, header_smuggle_cache, idor_adjacent, idor_integers, auth_verbs, graphql_probes)."},
				"transform":        map[string]any{"type": "string", "description": "Optional transform: none, url_encode, double_url_encode, base64, base64url, hex."},
				"oob_domain":       map[string]any{"type": "string", "description": "Collaborator or OAST domain for ssrf_canaries / {oob} substitution."},
				"grep_regex":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"workers":          map[string]any{"type": "integer"},
				"delay_ms":         map[string]any{"type": "integer"},
				"max_requests":     map[string]any{"type": "integer"},
				"follow_redirects": map[string]any{"type": "boolean"},
			},
			"required": []any{"raw_request", "target_host", "payload_sets"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				RawRequest  string `json:"raw_request"`
				TargetHost  string `json:"target_host"`
				TargetPort  int    `json:"target_port"`
				UseHTTPS    bool   `json:"use_https"`
				AttackMode  string `json:"attack_mode"`
				PayloadSets []any  `json:"payload_sets"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if sErr := t.checkProgramScannerAllowed("burp"); sErr != nil {
				return jsonResult(map[string]any{"error": "ProgramProfile scanner policy: " + sErr.Error()})
			}
			if allowed, relInt, reason := t.authorizeRawHTTPTargetHeld(ctx, in.TargetHost, in.TargetPort, in.UseHTTPS, in.RawRequest); !allowed {
				return jsonResult(map[string]any{"error": reason})
			} else {
				defer relInt()
			}
			var argsMap map[string]any
			_ = json.Unmarshal(input, &argsMap)
			if argsMap == nil {
				argsMap = map[string]any{}
			}
			t.injectPythonScopePolicy(argsMap)
			return t.invokeBurpMCPJSON(ctx, "burp_intruder_run", argsMap, "burp intruder run failed")
		},
	)
}

// webBurpOrganizer manages Burp Organizer inspection and ARTEX manual investigation queues.
func (t *ToolSet) webBurpOrganizer() actool.CoreTool {
	return writeTool(
		"web_burp_organizer",
		"Read Burp Suite Pro Organizer entries via Official MCP or queue high-value manual findings/hypotheses (optionally pushing a Repeater tab to Burp GUI).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":        map[string]any{"type": "string", "description": "list (default), add, or clear."},
				"title":         map[string]any{"type": "string"},
				"url":           map[string]any{"type": "string"},
				"method":        map[string]any{"type": "string"},
				"severity_hint": map[string]any{"type": "string"},
				"notes":         map[string]any{"type": "string"},
				"raw_request":   map[string]any{"type": "string"},
				"push_to_burp":  map[string]any{"type": "boolean"},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Action     string `json:"action"`
				URL        string `json:"url"`
				PushToBurp bool   `json:"push_to_burp"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if in.PushToBurp && strings.TrimSpace(in.URL) != "" {
				if rel, pErr := t.preflightProgramHTTP(ctx, "GET", in.URL); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				} else {
					defer rel()
				}
			}
			var argsMap map[string]any
			_ = json.Unmarshal(input, &argsMap)
			return t.invokeBurpMCPJSON(ctx, "burp_organizer", argsMap, "burp organizer failed")
		},
	)
}

// webBurpProxyIntercept inspects or controls Burp Proxy Intercept state and Match & Replace rules.
func (t *ToolSet) webBurpProxyIntercept() actool.CoreTool {
	return writeTool(
		"web_burp_proxy_intercept",
		"Query/toggle Burp Proxy Intercept state or generate/apply Proxy Match & Replace rules via Official Burp MCP Server.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":  map[string]any{"type": "string", "description": "status (default), set, or match_replace_add."},
				"enabled": map[string]any{"type": "boolean"},
				"rule":    map[string]any{"type": "object", "description": "Match & Replace rule object for action=match_replace_add."},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var argsMap map[string]any
			if err := json.Unmarshal(input, &argsMap); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			return t.invokeBurpMCPJSON(ctx, "burp_proxy_intercept", argsMap, "burp proxy intercept failed")
		},
	)
}

// webBurpCompare performs Burp Comparer-style differential structural and timing comparisons across two responses or live requests.
func (t *ToolSet) webBurpCompare() actool.CoreTool {
	return writeTool(
		"web_burp_compare",
		"Burp Comparer differential analyzer: compare two captured HTTP responses OR replay two authorized live HTTP requests via Burp and inspect status, length, timing, header, JSON-key, and line diffs.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"response_a": map[string]any{"type": "object"},
				"response_b": map[string]any{"type": "object"},
				"request_a":  map[string]any{"type": "object"},
				"request_b":  map[string]any{"type": "object"},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				RequestA map[string]any `json:"request_a"`
				RequestB map[string]any `json:"request_b"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			for _, spec := range []map[string]any{in.RequestA, in.RequestB} {
				if host, port, useHTTPS, rawReq, ok := extractLiveReqSpec(spec); ok {
					if allowed, reason := t.authorizeRawHTTPTarget(ctx, host, port, useHTTPS, rawReq); !allowed {
						return jsonResult(map[string]any{"error": reason})
					}
				}
			}
			var argsMap map[string]any
			_ = json.Unmarshal(input, &argsMap)
			return t.invokeBurpMCPJSON(ctx, "burp_compare", argsMap, "burp compare failed")
		},
	)
}

// webBurpAnalyzeTokens performs Burp Sequencer-style randomness and entropy evaluation on supplied or live sampled tokens.
func (t *ToolSet) webBurpAnalyzeTokens() actool.CoreTool {
	return writeTool(
		"web_burp_analyze_tokens",
		"Burp Sequencer entropy analyzer: evaluate Shannon entropy, effective bits, collisions, and sequential numeric predictability on supplied tokens or live sampled responses.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"tokens":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"request_spec":  map[string]any{"type": "object"},
				"sample_count":  map[string]any{"type": "integer"},
				"extract_regex": map[string]any{"type": "string"},
				"cookie_name":   map[string]any{"type": "string"},
				"json_field":    map[string]any{"type": "string"},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				RequestSpec map[string]any `json:"request_spec"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if host, port, useHTTPS, rawReq, ok := extractLiveReqSpec(in.RequestSpec); ok {
				if allowed, reason := t.authorizeRawHTTPTarget(ctx, host, port, useHTTPS, rawReq); !allowed {
					return jsonResult(map[string]any{"error": reason})
				}
			}
			var argsMap map[string]any
			_ = json.Unmarshal(input, &argsMap)
			return t.invokeBurpMCPJSON(ctx, "burp_analyze_tokens", argsMap, "burp token analysis failed")
		},
	)
}

// webBurpListBChecks enumerates curated PortSwigger BCheck v2 custom scanner checks bundled with ARTEX.
func (t *ToolSet) webBurpListBChecks() actool.CoreTool {
	return readTool(
		"web_burp_list_bchecks",
		"List ARTEX's bundled PortSwigger BCheck v2 rules (Base64-JSON path probe, CORS bypass, cache poisoning, OAST SSRF headers, GraphQL introspection) ready for Burp Suite Pro import.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"tag":            map[string]any{"type": "string"},
				"include_source": map[string]any{"type": "boolean"},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var argsMap map[string]any
			if len(input) > 0 {
				if err := json.Unmarshal(input, &argsMap); err != nil {
					return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
				}
			}
			return t.invokeBurpMCPJSON(ctx, "burp_list_bchecks", argsMap, "burp list bchecks failed")
		},
	)
}

// CallBurpRepeaterScoped runs web_burp_send_repeater with full task RoE/asset scope enforcement
// (used cleanly by server-level Retester agents without bypassing ToolSet guardrails).
func (t *ToolSet) CallBurpRepeaterScoped(ctx context.Context, input json.RawMessage) (actool.Result, error) {
	return t.webBurpSendRepeater().Call(ctx, input, nil)
}

// CallBurpStatusQuick runs a live Burp status + Organizer + BChecks probe for CRS UI APIs.
func CallBurpStatusQuick(ctx context.Context) (map[string]any, error) {
	return CallBurpStatusQuickForTask(ctx, 0)
}

// CallBurpStatusQuickForTask runs a live Burp status + Organizer + BChecks probe preserving task RoE/lab env.
func CallBurpStatusQuickForTask(ctx context.Context, taskID int64) (map[string]any, error) {
	out, err := callBurpMCPQuickForTask(ctx, taskID, "burp_status", map[string]any{"refresh_mcp_tools": true})
	if err != nil {
		return nil, fmt.Errorf("burp_status failed: %w (%s)", err, string(out))
	}
	var st map[string]any
	if err := json.Unmarshal(out, &st); err != nil {
		return nil, err
	}
	if orgOut, oErr := callBurpMCPQuickForTask(ctx, taskID, "burp_organizer", map[string]any{"action": "list"}); oErr == nil {
		var orgMap map[string]any
		if json.Unmarshal(orgOut, &orgMap) == nil {
			st["organizer_queue_count"] = orgMap["artex_queue_count"]
		}
	}
	if bcOut, bErr := callBurpMCPQuickForTask(ctx, taskID, "burp_list_bchecks", map[string]any{"include_source": false}); bErr == nil {
		var bcMap map[string]any
		if json.Unmarshal(bcOut, &bcMap) == nil {
			st["bchecks_count"] = bcMap["count"]
		}
	}
	return st, nil
}

// CallBurpSyncScopeQuick pushes explicit allow/deny domain rules into Burp Target Scope.
func CallBurpSyncScopeQuick(ctx context.Context, inScope, outScope []string) (map[string]any, error) {
	return CallBurpSyncScopeQuickForTask(ctx, 0, inScope, outScope)
}

// CallBurpSyncScopeQuickForTask pushes explicit allow/deny domain rules + task CIDRs/ports into Burp Target Scope with task context.
func CallBurpSyncScopeQuickForTask(ctx context.Context, taskID int64, inScope, outScope []string) (map[string]any, error) {
	meta := resolveBurpScopeMeta(ctx, taskID)
	argsMap := map[string]any{
		"in_scope_domains":     inScope,
		"out_of_scope_domains": outScope,
		"apply":                true,
	}
	if len(meta.CIDRs) > 0 {
		argsMap["scope_cidrs"] = meta.CIDRs
	}
	if len(meta.Ports) > 0 {
		argsMap["scope_ports"] = meta.Ports
	}
	if meta.ProgramHandle != "" {
		argsMap["program_handle"] = meta.ProgramHandle
	}
	out, err := callBurpMCPQuickForTask(ctx, taskID, "burp_sync_scope", argsMap)
	if err != nil {
		return nil, fmt.Errorf("burp_sync_scope failed: %w (%s)", err, string(out))
	}
	var res map[string]any
	if err := json.Unmarshal(out, &res); err != nil {
		return nil, err
	}
	return res, nil
}

func splitRawHTTPTranscript(raw string) (head string, body []byte, contentType string) {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	h, b, _ := strings.Cut(norm, "\n\n")
	for _, line := range strings.Split(h, "\n") {
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "content-type") {
			contentType = strings.TrimSpace(v)
			break
		}
	}
	return h, []byte(b), contentType
}

func (t *ToolSet) archiveProofTranscripts(resMap map[string]any) []map[string]any {
	rec, ok := t.findingRecorder.(SyntheticTrafficRecorder)
	if !ok || rec == nil {
		return nil
	}
	trMap, ok := resMap["proof_transcript"].(map[string]any)
	if !ok {
		return nil
	}
	rawURL, _ := trMap["url"].(string)
	method, _ := trMap["method"].(string)
	baseReq, _ := trMap["baseline_request"].(string)
	baseResp, _ := trMap["baseline_response"].(string)
	proofReq, _ := trMap["proof_request"].(string)
	proofResp, _ := trMap["proof_response"].(string)
	baseStatus, _ := trMap["baseline_status"].(float64)
	proofStatus, _ := trMap["proof_status"].(float64)

	var refs []map[string]any
	savePair := func(role, note, reqRaw, respRaw string, st int) {
		if strings.TrimSpace(reqRaw) == "" || strings.TrimSpace(respRaw) == "" || rawURL == "" {
			return
		}
		reqH, reqB, _ := splitRawHTTPTranscript(reqRaw)
		respH, respB, ct := splitRawHTTPTranscript(respRaw)
		if tid, err := rec.RecordSyntheticExchange(method, rawURL, reqH, reqB, st, respH, respB, ct); err == nil && tid != "" {
			refs = append(refs, map[string]any{
				"traffic_id": tid,
				"role":       role,
				"note":       note,
			})
		}
	}
	savePair("baseline", "Burp baseline control exchange prior to proof replay", baseReq, baseResp, int(baseStatus))
	savePair("proof", "Burp Repeater verified exploitation proof exchange", proofReq, proofResp, int(proofStatus))
	return refs
}

// isPassiveBurpVerifyIssueType returns true only for read-only/passive verification
// categories permitted under dry_run mode (never active injection/mutation replays).
func isPassiveBurpVerifyIssueType(issueType string) bool {
	switch strings.ToLower(strings.TrimSpace(issueType)) {
	case "cors", "header", "headers", "info", "disclosure", "tls", "ssl", "generic":
		return true
	default:
		return false
	}
}

// webBurpVerifyIssue runs deterministic baseline-vs-proof verification to eliminate false positives,
// promotes/downgrades Primitive confidence, and persists verified proofs to ARTEX's traffic archive.
func (t *ToolSet) webBurpVerifyIssue() actool.CoreTool {
	return writeTool(
		"web_burp_verify_issue",
		"Manual Validation Gate: verify a candidate Burp/Web finding (cors, cache_poisoning, sqli, xss, ssti, ssrf, idor, open_redirect, generic) via Repeater baseline vs proof replay, promote/downgrade Primitive confidence, and archive verified HTTP transcripts as traffic_refs for report_finding.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"issue_type":       map[string]any{"type": "string", "description": "cors, cache_poisoning, sqli, xss, ssti, ssrf, idor, open_redirect, or generic."},
				"url":              map[string]any{"type": "string"},
				"raw_request":      map[string]any{"type": "string"},
				"proof_request":    map[string]any{"type": "string"},
				"target_host":      map[string]any{"type": "string"},
				"target_port":      map[string]any{"type": "integer"},
				"use_https":        map[string]any{"type": "boolean"},
				"param":            map[string]any{"type": "string"},
				"method":           map[string]any{"type": "string"},
				"headers":          map[string]any{"type": "object"},
				"attacker_headers": map[string]any{"type": "object"},
				"collaborator_id":  map[string]any{"type": "string"},
				"primitive_id":     map[string]any{"type": "string", "description": "Optional Primitive ID in PrimitiveGraph to promote ('verified') or downgrade."},
				"create_tab":       map[string]any{"type": "boolean"},
				"tab_name":         map[string]any{"type": "string"},
				"insecure":         map[string]any{"type": "boolean", "description": "Allow self-signed/untrusted TLS certificates on native failover (default: false)."},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				IssueType   string `json:"issue_type"`
				URL         string `json:"url"`
				Method      string `json:"method"`
				RawRequest  string `json:"raw_request"`
				TargetHost  string `json:"target_host"`
				TargetPort  int    `json:"target_port"`
				UseHTTPS    bool   `json:"use_https"`
				Insecure    bool   `json:"insecure"`
				PrimitiveID string `json:"primitive_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if strings.TrimSpace(in.URL) == "" && (strings.TrimSpace(in.RawRequest) == "" || strings.TrimSpace(in.TargetHost) == "") {
				return jsonResult(map[string]any{"error": "Either url or (raw_request + target_host) is required"})
			}
			if sErr := t.checkProgramScannerAllowed("burp"); sErr != nil {
				return jsonResult(map[string]any{"error": "ProgramProfile scanner policy: " + sErr.Error()})
			}
			if strings.TrimSpace(in.RawRequest) != "" && strings.TrimSpace(in.TargetHost) != "" {
				allowed, relRaw, reason := t.authorizeRawHTTPTargetHeld(ctx, in.TargetHost, in.TargetPort, in.UseHTTPS, in.RawRequest)
				if !allowed {
					return jsonResult(map[string]any{"error": reason})
				}
				defer relRaw()
			} else if strings.TrimSpace(in.URL) != "" {
				method := strings.ToUpper(strings.TrimSpace(in.Method))
				if method == "" {
					method = http.MethodGet
				}
				rel, err := t.preflightProgramHTTP(ctx, method, in.URL)
				if err != nil {
					return jsonResult(map[string]any{"error": err.Error()})
				}
				defer rel()
				if vErr := verifyProxiedTargetIPs(ctx, t.taskID, in.URL); vErr != nil {
					return jsonResult(map[string]any{"error": vErr.Error()})
				}
			}
			if (t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)) && !isPassiveBurpVerifyIssueType(in.IssueType) {
				return jsonResult(map[string]any{"error": "【Dry-Run 模式拦截】dry-run 模式禁止执行主动漏洞验证 replay (仅允许 cors/header/info/disclosure/tls/ssl/generic)"})
			}
			var argsMap map[string]any
			_ = json.Unmarshal(input, &argsMap)
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_verify_issue", argsMap, false)
			if err != nil {
				if strings.TrimSpace(in.RawRequest) != "" && strings.TrimSpace(in.TargetHost) != "" {
					rawBytesB64, _ := argsMap["raw_bytes_b64"].(string)
					httpVersion, _ := argsMap["http_version"].(string)
					if failRes, ferr := t.executeNativeRepeaterFailoverWithWire(withRepeaterInsecureTLS(ctx, in.Insecure), in.RawRequest, rawBytesB64, in.TargetHost, in.TargetPort, in.UseHTTPS, httpVersion); ferr == nil {
						return failRes, nil
					}
				}
				return jsonResult(map[string]any{
					"error":          fmt.Sprintf("burp verify issue failed: %v", err),
					"output":         string(out),
					"failure_class":  string(FailToolUnavailable),
					"failover_tools": []string{"validate_finding", "http_request", "web_test_auth_matrix"},
				})
			}
			var resMap map[string]any
			if err := json.Unmarshal(out, &resMap); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			verdict, _ := resMap["verdict"].(string)
			issueType := strings.TrimSpace(in.IssueType)
			if issueType == "" {
				if it, ok := resMap["issue_type"].(string); ok {
					issueType = strings.TrimSpace(it)
				}
			}
			pg := t.PrimitiveGraph()
			if pg != nil && strings.TrimSpace(in.PrimitiveID) != "" {
				switch verdict {
				case "verified":
					pg.UpdateConfidence(in.PrimitiveID, "verified")
					pg.UpdateState(in.PrimitiveID, "active")
					resMap["primitive_updated"] = "verified"
				case "false_positive":
					pg.UpdateConfidence(in.PrimitiveID, "mitigated")
					pg.UpdateState(in.PrimitiveID, "mitigated")
					resMap["primitive_updated"] = "mitigated"
				}
			} else if verdict == "verified" && pg != nil {
				pClass, _, _ := classifyBurpIssueForGraph(issueType, in.URL)
				prim := t.persistPrimitive(0, Primitive{
					Class:      pClass,
					Name:       fmt.Sprintf("Verified Burp Issue: %s (%s)", issueType, in.URL),
					Confidence: "verified",
					State:      "active",
					Yields:     []Capability{{Type: "VERIFIED_WEB_EXPLOIT", Key: strings.ToUpper(issueType), Value: in.URL}},
					Context:    map[string]any{"url": in.URL, "issue_type": issueType, "source": "web_burp_verify_issue"},
				}, true)
				resMap["registered_primitive_id"] = prim.ID
			}
			if verdict == "verified" {
				if refs := t.archiveProofTranscripts(resMap); len(refs) > 0 {
					resMap["traffic_refs"] = refs
				}
				if rt := t.CRSRuntime(); rt != nil {
					rt.EmitEvent("crs_primitive_verified", issueType+":"+in.URL, fmt.Sprintf("Burp issue verified: %s (%s)", issueType, in.URL))
				}
				marker := MintValidationMarker(t.taskID, "burpverify")
				resMap["validation_marker"] = marker
				resMap["evidence_note"] = "在 report_finding 的 evidence 中原样保留验证标记 " + marker + " 以自动触发同模式变体验证与 Playbook 沉淀"
			}
			return jsonResult(resMap)
		},
	)
}

// webBurpExtractPrincipals harvests authenticated sessions and resource IDs from Burp Proxy History for auth matrix testing.
func (t *ToolSet) webBurpExtractPrincipals() actool.CoreTool {
	return readTool(
		"web_burp_extract_principals",
		"Harvest distinct authenticated principals (JWT Bearer, Cookies, API keys) and candidate object IDs from Burp Proxy History to feed web_test_auth_matrix directly.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url_prefix":     map[string]any{"type": "string"},
				"limit":          map[string]any{"type": "integer"},
				"out_roles_json": map[string]any{"type": "string"},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var argsMap map[string]any
			if len(input) > 0 {
				if err := json.Unmarshal(input, &argsMap); err != nil {
					return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
				}
			}
			urlPrefix, _ := argsMap["url_prefix"].(string)
			res, rerr := t.invokeBurpMCPJSON(ctx, "burp_extract_principals", argsMap, "burp extract principals failed")
			if rerr == nil && !res.IsError {
				var pMap map[string]any
				if json.Unmarshal([]byte(res.Flatten()), &pMap) == nil {
					if rt := t.CRSRuntime(); rt != nil {
						recordPrincipal := func(roleName string, roleObj map[string]any) {
							if roleObj == nil {
								return
							}
							if roleName == "" {
								roleName, _ = roleObj["label"].(string)
							}
							hdrs, _ := roleObj["headers"].(map[string]any)
							for hk, hv := range hdrs {
								vStr, _ := hv.(string)
								if vStr == "" {
									continue
								}
								kind := "header"
								if strings.EqualFold(hk, "cookie") {
									kind = "cookie"
								} else if strings.Contains(strings.ToLower(vStr), "bearer ") {
									kind = "jwt"
								}
								rt.RecordAuthArtifact(CRSAuthArtifact{
									Kind:          kind,
									PrincipalTier: roleName,
									Header:        hk,
									Value:         vStr,
									OriginURL:     urlPrefix,
								})
							}
						}
						switch principals := pMap["principals"].(type) {
						case map[string]any:
							for roleName, rawRole := range principals {
								roleObj, _ := rawRole.(map[string]any)
								recordPrincipal(roleName, roleObj)
							}
						case []any:
							for _, rawRole := range principals {
								roleObj, _ := rawRole.(map[string]any)
								recordPrincipal("", roleObj)
							}
						}
					}
				}
			}
			return res, rerr
		},
	)
}

// webBurpAuditJWT analyzes JWT structure/secrets offline and optionally tests bypass variants live within RoE scope.
func (t *ToolSet) webBurpAuditJWT() actool.CoreTool {
	return writeTool(
		"web_burp_audit_jwt",
		"Deep JWT/JOSE security audit: weak HMAC secret check, alg=none / kid / jku forgery generation, claim inspection, and optional live replay verification against an authorized endpoint.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"token":           map[string]any{"type": "string"},
				"replay_url":      map[string]any{"type": "string"},
				"method":          map[string]any{"type": "string"},
				"headers":         map[string]any{"type": "object"},
				"auth_header":     map[string]any{"type": "string"},
				"auth_prefix":     map[string]any{"type": "string"},
				"cookie_name":     map[string]any{"type": "string"},
				"claim_overrides": map[string]any{"type": "object"},
				"extra_secrets":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"oob_domain":      map[string]any{"type": "string"},
				"asset_id":        map[string]any{"type": "integer"},
			},
			"required": []any{"token"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ReplayURL string `json:"replay_url"`
				AssetID   int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if strings.TrimSpace(in.ReplayURL) != "" {
				if rel, pErr := t.preflightProgramHTTP(ctx, "GET", in.ReplayURL); pErr != nil {
					return jsonResult(map[string]any{"error": pErr.Error()})
				} else {
					defer rel()
				}
				if vErr := verifyProxiedTargetIPs(ctx, t.taskID, in.ReplayURL); vErr != nil {
					return jsonResult(map[string]any{"error": vErr.Error()})
				}
			}
			var argsMap map[string]any
			_ = json.Unmarshal(input, &argsMap)
			if argsMap == nil {
				argsMap = map[string]any{}
			}
			t.injectPythonScopePolicy(argsMap)
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_audit_jwt", argsMap, false)
			if err != nil {
				out, err = t.runAPIProtocolSuiteDirect(ctx, "jwt", argsMap)
			}
			if err != nil {
				return jsonResult(map[string]any{
					"error":          fmt.Sprintf("audit jwt failed: %v", err),
					"output":         string(out),
					"failure_class":  string(FailToolUnavailable),
					"failover_tools": []string{"http_request", "validate_finding", "web_test_auth_matrix"},
				})
			}
			var resMap map[string]any
			if err := json.Unmarshal(out, &resMap); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			confirmed, _ := resMap["confirmed_vulnerabilities"].([]any)
			if cracked, ok := resMap["cracked_hmac_secret"].(string); ok && cracked != "" {
				t.persistPrimitive(in.AssetID, Primitive{
					Class:      ClassInfoLeak,
					Name:       "JWT Weak HMAC Signing Secret",
					Confidence: "verified",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields:     []Capability{{Type: "SECRET", Key: "SIGNING_OR_API_KEY", Value: "jwt_hmac_secret"}},
				}, true)
			}
			if len(confirmed) > 0 {
				t.persistPrimitive(in.AssetID, Primitive{
					Class:      ClassAuthBypass,
					Name:       "JWT Authentication / Signature Verification Bypass",
					Confidence: "verified",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields:     []Capability{{Type: "ADMIN_SESSION", Key: "PRIVILEGED_API_ACCESS", Value: in.ReplayURL}},
				}, true)
				resMap["validation_marker"] = MintValidationMarker(t.taskID, "burpverify")
			}
			return jsonResult(resMap)
		},
	)
}

func normalizeWebSocketURLForScope(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(trimmed), "wss://") {
		return "https://" + trimmed[6:]
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "ws://") {
		return "http://" + trimmed[5:]
	}
	return trimmed
}

// webBurpAuditGraphQLWS tests GraphQL endpoints (introspection/suggestions/alias batching) or WebSocket CSWSH.
func (t *ToolSet) webBurpAuditGraphQLWS() actool.CoreTool {
	return writeTool(
		"web_burp_audit_graphql_ws",
		"Audit GraphQL APIs (introspection, field suggestions, alias batching) OR WebSocket endpoints for Cross-Site WebSocket Hijacking (CSWSH Origin bypass) within authorized scope.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"mode":          map[string]any{"type": "string", "description": "graphql (default) or websocket."},
				"url":           map[string]any{"type": "string"},
				"headers":       map[string]any{"type": "object"},
				"evil_origin":   map[string]any{"type": "string"},
				"probe_message": map[string]any{"type": "string"},
				"asset_id":      map[string]any{"type": "integer"},
			},
			"required": []any{"url"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Mode    string `json:"mode"`
				URL     string `json:"url"`
				AssetID int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			scopeURL := normalizeWebSocketURLForScope(in.URL)
			if rel, pErr := t.preflightProgramHTTP(ctx, "GET", scopeURL); pErr != nil {
				return jsonResult(map[string]any{"error": pErr.Error()})
			} else {
				defer rel()
			}
			if vErr := verifyProxiedTargetIPs(ctx, t.taskID, scopeURL); vErr != nil {
				return jsonResult(map[string]any{"error": vErr.Error()})
			}
			var argsMap map[string]any
			_ = json.Unmarshal(input, &argsMap)
			if argsMap == nil {
				argsMap = map[string]any{}
			}
			t.injectPythonScopePolicy(argsMap)
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_audit_graphql_ws", argsMap, false)
			if err != nil {
				mode := "graphql"
				if m, _ := argsMap["mode"].(string); m != "" {
					mode = m
				}
				out, err = t.runAPIProtocolSuiteDirect(ctx, mode, argsMap)
			}
			if err != nil {
				return jsonResult(map[string]any{
					"error":          fmt.Sprintf("audit graphql/ws failed: %v", err),
					"output":         string(out),
					"failure_class":  string(FailToolUnavailable),
					"failover_tools": []string{"http_request", "api_fuzz_start_daemon", "fuzz_grammar"},
				})
			}
			var resMap map[string]any
			if err := json.Unmarshal(out, &resMap); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			if findings, ok := resMap["findings"].([]any); ok {
				for _, rawF := range findings {
					fMap, _ := rawF.(map[string]any)
					ftype, _ := fMap["type"].(string)
					if ftype == "cross_site_websocket_hijacking_cswsh" {
						t.persistPrimitive(in.AssetID, Primitive{
							Class:      ClassAuthBypass,
							Name:       "Cross-Site WebSocket Hijacking (CSWSH)",
							Confidence: "verified",
							SourceNode: t.ownerNode,
							AssetID:    in.AssetID,
							Yields:     []Capability{{Type: "SESSION", Key: "WEBSOCKET_HIJACK", Value: in.URL}},
						}, true)
						resMap["validation_marker"] = MintValidationMarker(t.taskID, "burpverify")
					} else if ftype == "graphql_introspection_enabled" {
						t.persistPrimitive(in.AssetID, Primitive{
							Class:      ClassInfoLeak,
							Name:       "GraphQL Schema Introspection Enabled",
							Confidence: "verified",
							SourceNode: t.ownerNode,
							AssetID:    in.AssetID,
							Yields:     []Capability{{Type: "SECRET", Key: "SIGNING_OR_API_KEY", Value: in.URL}},
						}, true)
					}
				}
			}
			return jsonResult(resMap)
		},
	)
}

// webBurpCoverageSync compares OpenAPI/known assets against Burp Sitemap/History and ingests new in-scope HTTP URLs.
func (t *ToolSet) webBurpCoverageSync() actool.CoreTool {
	return writeTool(
		"web_burp_coverage_sync",
		"Compute API/web coverage delta across OpenAPI paths, ARTEX assets, and Burp Proxy History + Sitemap, surfacing untested shadow endpoints and optionally upserting valid in-scope URLs into ARTEX AssetStore.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url_prefix":    map[string]any{"type": "string"},
				"openapi_paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"known_urls":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"history_limit": map[string]any{"type": "integer"},
				"ingest_assets": map[string]any{"type": "boolean"},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URLPrefix    string   `json:"url_prefix"`
				OpenAPIPaths []string `json:"openapi_paths"`
				KnownURLs    []string `json:"known_urls"`
				HistoryLimit int      `json:"history_limit"`
				IngestAssets bool     `json:"ingest_assets"`
			}
			if len(input) > 0 {
				if err := json.Unmarshal(input, &in); err != nil {
					return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
				}
			}
			known := append([]string{}, in.KnownURLs...)
			if t.as != nil {
				if svcs, err := t.as.QueryDSLInScope("", "http_service", t.taskID, 200, 0); err == nil {
					for _, s := range svcs {
						if s != nil && s.URL != "" && (in.URLPrefix == "" || strings.HasPrefix(s.URL, in.URLPrefix)) {
							known = append(known, s.URL)
						}
					}
				}
			}
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_coverage_diff", map[string]any{
				"url_prefix":    in.URLPrefix,
				"openapi_paths": in.OpenAPIPaths,
				"known_urls":    known,
				"history_limit": in.HistoryLimit,
			}, false)
			if err != nil {
				return jsonResult(map[string]any{
					"status":         "local_coverage_active",
					"error":          fmt.Sprintf("burp coverage sync failed: %v", err),
					"known_urls":     len(known),
					"failure_class":  string(FailToolUnavailable),
					"failover_tools": []string{"traffic_search", "web_crawl_state_graph", "api_fuzz_status"},
				})
			}
			var resMap map[string]any
			if err := json.Unmarshal(out, &resMap); err != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			type covEndpoint struct {
				method string
				url    string
			}
			var covEps []covEndpoint
			seenCov := map[string]bool{}
			if epList, ok := resMap["observed_endpoints"].([]any); ok {
				for _, item := range epList {
					if em, ok := item.(map[string]any); ok {
						uStr, _ := em["url"].(string)
						mStr, _ := em["method"].(string)
						if mStr == "" {
							mStr = "GET"
						}
						if uStr != "" && !seenCov[mStr+" "+uStr] {
							seenCov[mStr+" "+uStr] = true
							covEps = append(covEps, covEndpoint{method: strings.ToUpper(mStr), url: uStr})
						}
					}
				}
			}
			if obsList, ok := resMap["observed_urls"].([]any); ok {
				for _, item := range obsList {
					if uStr, _ := item.(string); uStr != "" && !seenCov["GET "+uStr] {
						seenCov["GET "+uStr] = true
						covEps = append(covEps, covEndpoint{method: "GET", url: uStr})
					}
				}
			}
			if len(covEps) > 0 {
				ingested, queuedCRS, forwardedFuzz := 0, 0, 0
				for _, ep := range covEps {
					if allowed, _ := t.checkTaskScope(ep.url); !allowed {
						continue
					}
					if rt := t.CRSRuntime(); rt != nil {
						if rt.QueueEndpoint(CRSSeedEndpoint{Method: ep.method, URL: ep.url, Source: "burp_coverage_sync"}) {
							queuedCRS++
						}
					}
					if mgr := t.APIFuzzMgr(); mgr != nil {
						for _, sess := range mgr.ListSessions() {
							if sess.IsRunning {
								if mgr.InjectSeed(sess.SessionID, map[string]any{"method": ep.method, "url": ep.url, "source": "burp_coverage_sync"}) == nil {
									forwardedFuzz++
								}
							}
						}
					}
					if in.IngestAssets && t.as != nil {
						epMethod := strings.TrimSpace(ep.method)
						if epMethod == "" {
							epMethod = "GET"
						}
						if id, uerr := t.as.UpsertEndpoint(db.UpsertEndpointReq{
							URL:    ep.url,
							Method: epMethod,
							TaskID: t.taskID,
						}); uerr == nil && id > 0 {
							ingested++
						}
						_, _ = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
							URL:    ep.url,
							TaskID: t.taskID,
						})
					}
				}
				if in.IngestAssets {
					resMap["assets_ingested"] = ingested
				}
				resMap["queued_crs_endpoints"] = queuedCRS
				resMap["forwarded_to_fuzzers"] = forwardedFuzz
			}
			return jsonResult(resMap)
		},
	)
}

func (t *ToolSet) runAPIProtocolSuiteDirect(ctx context.Context, mode string, cfgMap map[string]any) ([]byte, error) {
	scriptPath := resolveWebHunterScript("skills", "web-hunter", "scripts", "api_protocol_suite.py")
	cfgBytes, _ := json.Marshal(cfgMap)
	return t.runTaskPythonTool(ctx, "", []string{scriptPath, "--mode", mode, "--config-json", "-"}, cfgBytes)
}

// webAuditJWT executes standalone JWT/JOSE cracking and forgery replay directly via api_protocol_suite.py without Burp MCP.
func (t *ToolSet) webAuditJWT() actool.CoreTool {
	return writeTool(
		"web_audit_jwt",
		"Standalone direct JWT/JOSE security audit (no Burp dependency): weak HMAC secret check, alg=none / kid / jku forgery synthesis, and scoped live replay verification.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"token":           map[string]any{"type": "string"},
				"replay_url":      map[string]any{"type": "string"},
				"method":          map[string]any{"type": "string"},
				"headers":         map[string]any{"type": "object"},
				"auth_header":     map[string]any{"type": "string"},
				"auth_prefix":     map[string]any{"type": "string"},
				"cookie_name":     map[string]any{"type": "string"},
				"claim_overrides": map[string]any{"type": "object"},
				"extra_secrets":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				"asset_id":        map[string]any{"type": "integer"},
			},
			"required": []any{"token"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ReplayURL string `json:"replay_url"`
				AssetID   int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("invalid input: %v", err), nil
			}
			if strings.TrimSpace(in.ReplayURL) != "" {
				if rel, pErr := t.preflightProgramHTTP(ctx, "GET", in.ReplayURL); pErr != nil {
					return toolError(pErr.Error()), nil
				} else {
					defer rel()
				}
				if vErr := verifyProxiedTargetIPs(ctx, t.taskID, in.ReplayURL); vErr != nil {
					return toolError(vErr.Error()), nil
				}
			}
			var argsMap map[string]any
			_ = json.Unmarshal(input, &argsMap)
			if argsMap == nil {
				argsMap = map[string]any{}
			}
			t.injectPythonScopePolicy(argsMap)
			out, err := t.runAPIProtocolSuiteDirect(ctx, "jwt", argsMap)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error(), "output": string(out)})
			}
			var resMap map[string]any
			if jErr := json.Unmarshal(out, &resMap); jErr != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			if cracked, ok := resMap["cracked_hmac_secret"].(string); ok && cracked != "" {
				t.persistPrimitive(in.AssetID, Primitive{
					Class: ClassInfoLeak, Name: "JWT Weak HMAC Signing Secret", Confidence: "verified",
					SourceNode: t.ownerNode, AssetID: in.AssetID,
					Yields: []Capability{{Type: "SECRET", Key: "SIGNING_OR_API_KEY", Value: "jwt_hmac_secret"}},
				}, true)
			}
			if confirmed, _ := resMap["confirmed_vulnerabilities"].([]any); len(confirmed) > 0 {
				t.persistPrimitive(in.AssetID, Primitive{
					Class: ClassAuthBypass, Name: "JWT Authentication / Signature Verification Bypass", Confidence: "verified",
					SourceNode: t.ownerNode, AssetID: in.AssetID,
					Yields: []Capability{{Type: "ADMIN_SESSION", Key: "PRIVILEGED_API_ACCESS", Value: in.ReplayURL}},
				}, true)
				resMap["validation_marker"] = MintValidationMarker(t.taskID, "burpverify")
			}
			return jsonResult(resMap)
		},
	)
}

// webAuditProtocol executes standalone GraphQL, WebSocket CSWSH, and SOAP protocol auditing directly without Burp MCP.
func (t *ToolSet) webAuditProtocol() actool.CoreTool {
	return writeTool(
		"web_audit_protocol",
		"Standalone direct multi-protocol auditor (no Burp dependency): audits GraphQL (introspection, alias batching, field suggestions), WebSocket CSWSH Origin bypass, or SOAP (SOAPAction spoofing & XML XXE).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"mode":          map[string]any{"type": "string", "description": "graphql | websocket | soap"},
				"url":           map[string]any{"type": "string"},
				"headers":       map[string]any{"type": "object"},
				"evil_origin":   map[string]any{"type": "string"},
				"soap_action":   map[string]any{"type": "string"},
				"operation":     map[string]any{"type": "string"},
				"probe_message": map[string]any{"type": "string"},
				"asset_id":      map[string]any{"type": "integer"},
			},
			"required": []any{"mode", "url"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Mode    string `json:"mode"`
				URL     string `json:"url"`
				AssetID int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("invalid input: %v", err), nil
			}
			mode := strings.ToLower(strings.TrimSpace(in.Mode))
			if mode != "graphql" && mode != "websocket" && mode != "soap" {
				return toolErrorf("unsupported protocol mode %q (expected graphql|websocket|soap)", in.Mode), nil
			}
			scopeURL := normalizeWebSocketURLForScope(in.URL)
			if rel, pErr := t.preflightProgramHTTP(ctx, "POST", scopeURL); pErr != nil {
				return toolError(pErr.Error()), nil
			} else {
				defer rel()
			}
			if vErr := verifyProxiedTargetIPs(ctx, t.taskID, scopeURL); vErr != nil {
				return toolError(vErr.Error()), nil
			}
			var argsMap map[string]any
			_ = json.Unmarshal(input, &argsMap)
			if argsMap == nil {
				argsMap = map[string]any{}
			}
			t.injectPythonScopePolicy(argsMap)
			out, err := t.runAPIProtocolSuiteDirect(ctx, mode, argsMap)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error(), "output": string(out)})
			}
			var resMap map[string]any
			if jErr := json.Unmarshal(out, &resMap); jErr != nil {
				return jsonResult(map[string]any{"status": "raw", "output": string(out)})
			}
			if findings, ok := resMap["findings"].([]any); ok {
				for _, rawF := range findings {
					fMap, _ := rawF.(map[string]any)
					ftype, _ := fMap["type"].(string)
					switch ftype {
					case "cross_site_websocket_hijacking_cswsh", "soap_action_authorization_bypass":
						t.persistPrimitive(in.AssetID, Primitive{
							Class: ClassAuthBypass, Name: "Protocol Auth Bypass (" + ftype + ")", Confidence: "verified",
							SourceNode: t.ownerNode, AssetID: in.AssetID,
							Yields: []Capability{{Type: "SESSION", Key: "PROTOCOL_BYPASS", Value: in.URL}},
						}, true)
						resMap["validation_marker"] = MintValidationMarker(t.taskID, "burpverify")
					case "soap_xxe_file_disclosure":
						t.persistPrimitive(in.AssetID, Primitive{
							Class: ClassArbitraryRead, Name: "SOAP XML XXE Disclosure", Confidence: "verified",
							SourceNode: t.ownerNode, AssetID: in.AssetID,
							Yields: []Capability{{Type: "FILE_READ", Key: "PASSWD_READ", Value: in.URL}},
						}, true)
					case "graphql_introspection_enabled":
						t.persistPrimitive(in.AssetID, Primitive{
							Class: ClassInfoLeak, Name: "GraphQL Schema Introspection Enabled", Confidence: "verified",
							SourceNode: t.ownerNode, AssetID: in.AssetID,
							Yields: []Capability{{Type: "SECRET", Key: "SIGNING_OR_API_KEY", Value: in.URL}},
						}, true)
					}
				}
			}
			return jsonResult(resMap)
		},
	)
}

func (t *ToolSet) webBurpGetSitemap() actool.CoreTool {
	return readTool(
		"web_burp_get_sitemap",
		"Retrieve hierarchical target sitemap from Burp Suite Pro REST API / Official MCP and automatically queue discovered endpoints into CRSRuntime and AssetStore.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url_prefix": map[string]any{"type": "string"},
				"limit":      map[string]any{"type": "integer"},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URLPrefix string `json:"url_prefix"`
				Limit     int    `json:"limit"`
			}
			_ = json.Unmarshal(input, &in)
			if in.Limit <= 0 {
				in.Limit = 200
			}
			resTool, rErr := t.invokeBurpMCPJSON(ctx, "burp_get_sitemap", map[string]any{
				"url_prefix": in.URLPrefix,
				"limit":      in.Limit,
			}, "burp get sitemap")
			if rErr != nil {
				return resTool, rErr
			}
			var parsed map[string]any
			if jErr := json.Unmarshal([]byte(resTool.Flatten()), &parsed); jErr != nil {
				return resTool, nil
			}
			ingested := 0
			ingestOne := func(uStr, method string) {
				uStr = strings.TrimSpace(uStr)
				if uStr == "" {
					return
				}
				if method == "" {
					method = "GET"
				}
				if qOK, aOK, _ := t.ingestDiscoveredEndpoint(ctx, uStr, method, "burp_sitemap", nil, false, ""); qOK || aOK {
					ingested++
				}
			}
			ingestSitemapEntry := func(entry any) {
				if m, ok2 := entry.(map[string]any); ok2 {
					origin := ""
					if rawOrig, exists := m["origin"]; exists && rawOrig != nil {
						origin = strings.TrimRight(strings.TrimSpace(fmt.Sprint(rawOrig)), "/")
					}
					if eps, ok3 := m["endpoints"].([]any); ok3 {
						for _, ep := range eps {
							epStr := strings.TrimSpace(fmt.Sprint(ep))
							if epStr == "" || epStr == "<nil>" {
								continue
							}
							method := "GET"
							pathPart := epStr
							if sp := strings.IndexByte(epStr, ' '); sp > 0 {
								method = strings.ToUpper(strings.TrimSpace(epStr[:sp]))
								pathPart = strings.TrimSpace(epStr[sp+1:])
							}
							full := pathPart
							if !strings.HasPrefix(full, "http://") && !strings.HasPrefix(full, "https://") && origin != "" {
								if !strings.HasPrefix(full, "/") {
									full = "/" + full
								}
								full = origin + full
							}
							ingestOne(full, method)
						}
					} else if uStr, _ := m["url"].(string); uStr != "" {
						method, _ := m["method"].(string)
						ingestOne(uStr, method)
					}
				} else if uStr, ok2 := entry.(string); ok2 {
					ingestOne(uStr, "GET")
				}
			}
			// 1. Hierarchical sitemap format: [{"origin": "https://...", "endpoints": ["GET /path", ...]}] OR {"items": [...]}
			if rawSitemap, ok := parsed["sitemap"].([]any); ok {
				for _, entry := range rawSitemap {
					ingestSitemapEntry(entry)
				}
			} else if objSitemap, ok := parsed["sitemap"].(map[string]any); ok {
				if items, ok2 := objSitemap["items"].([]any); ok2 {
					for _, entry := range items {
						ingestSitemapEntry(entry)
					}
				}
				if eps, ok2 := objSitemap["endpoints"].([]any); ok2 {
					ingestSitemapEntry(objSitemap)
					_ = eps
				}
			}
			// 2. Flat items/urls fallback formats
			if rawItems, ok := parsed["items"].([]any); ok {
				for _, item := range rawItems {
					if m, ok2 := item.(map[string]any); ok2 {
						uStr, _ := m["url"].(string)
						method, _ := m["method"].(string)
						ingestOne(uStr, method)
					}
				}
			}
			if rawURLs, ok := parsed["urls"].([]any); ok {
				for _, item := range rawURLs {
					if uStr, ok2 := item.(string); ok2 {
						ingestOne(uStr, "GET")
					}
				}
			}
			parsed["ingested_endpoints"] = ingested
			return jsonResult(parsed)
		},
	)
}

func (t *ToolSet) applyNativeRepeaterMacroChain(ctx context.Context, rawRequest string, prereq map[string]any, extractVars map[string]any) (string, map[string]string) {
	extracted := map[string]string{}
	pHost, _ := prereq["target_host"].(string)
	pRaw, _ := prereq["raw_request"].(string)
	pPort := 0
	if pf, ok := prereq["target_port"].(float64); ok {
		pPort = int(pf)
	}
	pHTTPS, _ := prereq["use_https"].(bool)
	pHTTPVer, _ := prereq["http_version"].(string)
	if strings.TrimSpace(pHost) == "" || strings.TrimSpace(pRaw) == "" {
		return rawRequest, extracted
	}
	preToolRes, err := t.executeNativeRepeaterFailoverWithWire(ctx, pRaw, "", pHost, pPort, pHTTPS, pHTTPVer)
	if err != nil {
		return rawRequest, extracted
	}
	var preDoc struct {
		Body     string            `json:"body"`
		Headers  map[string]string `json:"headers"`
		Response *struct {
			Body    string            `json:"body"`
			Headers map[string]string `json:"headers"`
		} `json:"response"`
	}
	if json.Unmarshal([]byte(preToolRes.Flatten()), &preDoc) != nil {
		return rawRequest, extracted
	}
	respBody := preDoc.Body
	respHeaders := preDoc.Headers
	if preDoc.Response != nil {
		if preDoc.Response.Body != "" {
			respBody = preDoc.Response.Body
		}
		if len(preDoc.Response.Headers) > 0 {
			respHeaders = preDoc.Response.Headers
		}
	}
	outRaw := rawRequest
	for varName, ruleAny := range extractVars {
		rule, ok := ruleAny.(map[string]any)
		if !ok {
			continue
		}
		val := ""
		if rx, _ := rule["regex"].(string); rx != "" {
			if re, rerr := regexp.Compile(rx); rerr == nil {
				if m := re.FindStringSubmatch(respBody); len(m) > 1 {
					val = m[1]
				} else if len(m) == 1 {
					val = m[0]
				}
			}
		} else if ck, _ := rule["cookie"].(string); ck != "" {
			for hk, hv := range respHeaders {
				if strings.EqualFold(hk, "Set-Cookie") {
					if re, rerr := regexp.Compile(`(?:^|,\s*)` + regexp.QuoteMeta(ck) + `=([^;\s]+)`); rerr == nil {
						if m := re.FindStringSubmatch(hv); len(m) > 1 {
							val = m[1]
							break
						}
					}
				}
			}
		} else if jf, _ := rule["json_field"].(string); jf != "" {
			var parsed any
			if json.Unmarshal([]byte(respBody), &parsed) == nil {
				cur := parsed
				for _, part := range strings.Split(jf, ".") {
					if mp, ok2 := cur.(map[string]any); ok2 {
						cur = mp[part]
					} else {
						cur = nil
						break
					}
				}
				if cur != nil {
					val = fmt.Sprint(cur)
				}
			}
		}
		if val != "" {
			extracted[varName] = val
			outRaw = strings.ReplaceAll(outRaw, "{{"+varName+"}}", val)
		}
	}
	return outRaw, extracted
}

// webBurpSendWebSocket sends a crafted WebSocket message via Official Burp MCP (with scoped native RFC 6455 failover).
func (t *ToolSet) webBurpSendWebSocket() actool.CoreTool {
	return writeTool(
		"web_burp_send_websocket",
		"【Burp Suite Pro WebSocket 重放器】向目标 ws:// 或 wss:// 端点发送自定义 WebSocket 文本帧并捕获响应帧；优先走 Official Burp MCP WebSocket 通道，不可用时无缝降级至 ARTEX 作用域受控 RFC 6455 原生握手与掩码帧收发。",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"url":         map[string]any{"type": "string", "description": "WebSocket 目标 URL（ws:// 或 wss://）。"},
				"message":     map[string]any{"type": "string", "description": "要发送的 WebSocket 文本消息内容（例如 JSON/STOMP/GraphQL 帧）。"},
				"origin":      map[string]any{"type": "string", "description": "可选：自定义 Origin 头（用于 CSWSH/来源校验测试）。"},
				"headers":     map[string]any{"type": "object", "description": "可选：附加握手请求头（如 Cookie、Authorization）。"},
				"timeout_sec": map[string]any{"type": "number", "description": "可选：超时秒数（默认 6，上限 20）。"},
				"insecure":    map[string]any{"type": "boolean", "description": "可选：跳过 TLS 证书校验（仅授权实验环境）。"},
			},
			"required": []string{"url", "message"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URL        string            `json:"url"`
				Message    string            `json:"message"`
				Origin     string            `json:"origin"`
				Headers    map[string]string `json:"headers"`
				TimeoutSec float64           `json:"timeout_sec"`
				Insecure   bool              `json:"insecure"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if sErr := t.checkProgramScannerAllowed("burp"); sErr != nil {
				return jsonResult(map[string]any{"error": "ProgramProfile scanner policy: " + sErr.Error()})
			}
			parsed, uErr := url.Parse(strings.TrimSpace(in.URL))
			if uErr != nil || (parsed.Scheme != "ws" && parsed.Scheme != "wss") || parsed.Host == "" {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid WebSocket URL %q (expected ws:// or wss://)", in.URL)})
			}
			for hk, hv := range in.Headers {
				if strings.ContainsAny(hk, "\r\n\x00:") || strings.ContainsAny(hv, "\r\n\x00") {
					return actool.Errorf(fmt.Sprintf("invalid WebSocket header %q: CRLF/NUL characters are forbidden", hk)), nil
				}
			}
			if strings.ContainsAny(in.Origin, "\r\n\x00") {
				return actool.Errorf("invalid WebSocket Origin: CRLF/NUL characters are forbidden"), nil
			}
			httpEquiv := "http://" + parsed.Host + parsed.RequestURI()
			if parsed.Scheme == "wss" {
				httpEquiv = "https://" + parsed.Host + parsed.RequestURI()
			}
			rel, pErr := t.preflightProgramHTTP(ctx, http.MethodPost, httpEquiv)
			if pErr != nil {
				return jsonResult(map[string]any{"error": "scope/program guard rejected WebSocket target: " + pErr.Error()})
			}
			defer rel()
			if vErr := verifyProxiedTargetIPs(ctx, t.taskID, httpEquiv); vErr != nil {
				return jsonResult(map[string]any{"error": "RoE/SSRF guard rejected WebSocket target: " + vErr.Error()})
			}
			args := map[string]any{
				"url":         strings.TrimSpace(in.URL),
				"message":     in.Message,
				"origin":      strings.TrimSpace(in.Origin),
				"headers":     in.Headers,
				"timeout_sec": in.TimeoutSec,
				"insecure":    in.Insecure,
			}
			out, err := t.callBurpMCPWithCircuit(ctx, "burp_send_websocket", args, false)
			if err == nil && len(out) > 0 {
				var res any
				if json.Unmarshal(out, &res) == nil {
					return jsonResult(res)
				}
			}
			// Scoped native Go RFC 6455 failover via APIFuzzMgr.executeWebSocketProbe
			hdrs := make(map[string]string, len(in.Headers)+1)
			for k, v := range in.Headers {
				hdrs[k] = v
			}
			if strings.TrimSpace(in.Origin) != "" {
				hdrs["Origin"] = strings.TrimSpace(in.Origin)
			}
			wsCtx := ctx
			var wsCancel context.CancelFunc
			if in.TimeoutSec > 0 && in.TimeoutSec <= 60 {
				wsCtx, wsCancel = context.WithTimeout(ctx, time.Duration(in.TimeoutSec*float64(time.Second)))
			}
			if wsCancel != nil {
				defer wsCancel()
			}
			wsRes := t.APIFuzzMgr().executeWebSocketProbe(wsCtx, &managedAPIFuzzSession{
				taskID:      t.taskID,
				proxyURL:    t.egressProxy,
				insecureTLS: in.Insecure,
			}, apiBrainProbe{
				ProbeID:    "burp_ws_failover",
				Method:     "GET",
				Headers:    hdrs,
				Body:       in.Message,
				OracleHint: "ws_repeater",
			}, strings.TrimSpace(in.URL), in.Message, func(reason string) map[string]any {
				return map[string]any{"status": "error", "engine": "artex_native_ws_failover", "error": reason}
			})
			wsRes["engine"] = "artex_native_ws_failover"
			return jsonResult(wsRes)
		},
	)
}

func (t *ToolSet) webBurpManageBCheck() actool.CoreTool {
	return writeTool(
		"web_burp_manage_bcheck",
		"Create, validate, list, or delete PortSwigger BCheck v2 custom vulnerability rules for Burp Scanner.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":   map[string]any{"type": "string", "description": "create, validate, list, or delete"},
				"filename": map[string]any{"type": "string"},
				"source":   map[string]any{"type": "string"},
			},
			"required": []any{"action"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var argsMap map[string]any
			if err := json.Unmarshal(input, &argsMap); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			return t.invokeBurpMCPJSON(ctx, "burp_manage_bcheck", argsMap, "burp manage bcheck failed")
		},
	)
}

func (t *ToolSet) webBurpTaskControl() actool.CoreTool {
	return writeTool(
		"web_burp_task_control",
		"Pause, resume, or cancel active Burp Scanner tasks (:1337) or toggle global Burp Task Execution Engine state (:9876).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":  map[string]any{"type": "string", "description": "pause, resume, cancel, task_engine_get, or task_engine_set"},
				"task_id": map[string]any{"type": "string"},
				"enabled": map[string]any{"type": "boolean"},
			},
			"required": []any{"action"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var argsMap map[string]any
			if err := json.Unmarshal(input, &argsMap); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			return t.invokeBurpMCPJSON(ctx, "burp_scan_control", argsMap, "burp task control failed")
		},
	)
}

func (t *ToolSet) webBurpProjectOptions() actool.CoreTool {
	return writeTool(
		"web_burp_project_options",
		"Inspect or update live Burp Suite Pro project options, Cookie Jar, and Match-and-Replace session auth rules.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"action":       map[string]any{"type": "string", "description": "get, set, push_session_auth, or push_scope_config"},
				"options_json": map[string]any{"type": "object"},
				"headers":      map[string]any{"type": "object"},
				"cookies":      map[string]any{"type": "array"},
				"scope_json":   map[string]any{"type": "object"},
			},
			"required": []any{"action"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var argsMap map[string]any
			if err := json.Unmarshal(input, &argsMap); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			return t.invokeBurpMCPJSON(ctx, "burp_project_options", argsMap, "burp project options failed")
		},
	)
}

func (t *ToolSet) webBurpMCPRaw() actool.CoreTool {
	return writeTool(
		"web_burp_mcp_raw",
		"Invoke any live Official PortSwigger Burp MCP Montoya tool (:9876) dynamically with RoE scope & SSRF verification.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"mcp_tool":  map[string]any{"type": "string"},
				"arguments": map[string]any{"type": "object"},
			},
			"required": []any{"mcp_tool"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				MCPTool   string         `json:"mcp_tool"`
				Arguments map[string]any `json:"arguments"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}
			if sErr := t.checkProgramScannerAllowed("burp"); sErr != nil {
				return jsonResult(map[string]any{"error": "【Program Profile 拦截】" + sErr.Error()})
			}
			var targets []string
			var collectBurpTargets func(v any, keyHint string, depth int)
			collectBurpTargets = func(v any, keyHint string, depth int) {
				if depth > 6 || v == nil {
					return
				}
				switch x := v.(type) {
				case string:
					s := strings.TrimSpace(x)
					if s == "" {
						return
					}
					lk := strings.ToLower(keyHint)
					if strings.Contains(s, "://") {
						targets = append(targets, s)
					} else if lk == "host" || lk == "hostname" || lk == "targethostname" || lk == "target_host" || lk == "url" || lk == "target_url" || lk == "uri" || lk == "target" {
						if strings.HasPrefix(s, "/") {
							return
						}
						targets = append(targets, "http://"+s)
					}
				case []any:
					for _, item := range x {
						collectBurpTargets(item, keyHint, depth+1)
					}
				case map[string]any:
					for k, item := range x {
						collectBurpTargets(item, k, depth+1)
					}
				}
			}
			collectBurpTargets(in.Arguments, "", 0)
			if len(targets) > 0 {
				if ok, reason := t.authorizeWebTargets(ctx, targets); !ok {
					return jsonResult(map[string]any{"error": reason})
				}
			}
			return t.invokeBurpMCPJSON(ctx, "burp_mcp_passthrough", map[string]any{
				"mcp_tool":  in.MCPTool,
				"arguments": in.Arguments,
			}, "burp mcp raw passthrough failed")
		},
	)
}
