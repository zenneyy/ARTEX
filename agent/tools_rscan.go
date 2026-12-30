package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/payload"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// Constant primitive class alias for DOM XSS reporting (ClassXSS lives in primitive.go).
const (
	ClassDOMXSS = ClassXSS
)

// resolveRscanBinary locates the rscan binary in bin/, container mount paths, or system PATH.
func resolveRscanBinary() (string, error) {
	// 0. Explicit environment variable overrides
	if envBin := os.Getenv("RSCAN_BIN"); envBin != "" {
		if fi, err := os.Stat(envBin); err == nil && !fi.IsDir() {
			if runtime.GOOS != "windows" && fi.Mode()&0111 == 0 {
				_ = os.Chmod(envBin, fi.Mode()|0755)
			}
			return envBin, nil
		}
	}
	if envBin := os.Getenv("ARTEX_BIN"); envBin != "" {
		for _, name := range []string{"rscan", "rscan.exe"} {
			p := filepath.Join(envBin, name)
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				if runtime.GOOS != "windows" && fi.Mode()&0111 == 0 {
					_ = os.Chmod(p, fi.Mode()|0755)
				}
				return p, nil
			}
		}
	}

	binName := "rscan"
	if runtime.GOOS == "windows" {
		binName = "rscan.exe"
	}

	candidates := []string{
		// Relative to current working directory
		filepath.Join("bin", binName),
		filepath.Join(".", "bin", binName),
		filepath.Join("..", "bin", binName),
		filepath.Join("bin", "rscan"),
		filepath.Join("bin", "rscan.exe"),

		// Standard Linux/Docker deployment paths
		"/app/bin/rscan",
		"/app/bin/rscan.exe",
		"/app/rscan",
		"/usr/local/bin/rscan",
		"/usr/bin/rscan",
		"/opt/artex/bin/rscan",
		"/opt/rscan/bin/rscan",
		"/opt/rscan/rscan",
	}

	// Executable-relative companion resolution (e.g. running from /app/artex)
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "bin", binName),
			filepath.Join(exeDir, binName),
			filepath.Join(exeDir, "bin", "rscan"),
			filepath.Join(exeDir, "rscan"),
		)
	}

	// ARTEX_HOME resolution
	if home := os.Getenv("ARTEX_HOME"); home != "" {
		candidates = append(candidates,
			filepath.Join(home, "bin", binName),
			filepath.Join(home, "bin", "rscan"),
			filepath.Join(home, binName),
		)
	}

	for _, cand := range candidates {
		if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
			if runtime.GOOS != "windows" && fi.Mode()&0111 == 0 {
				_ = os.Chmod(cand, fi.Mode()|0755)
			}
			if abs, err := filepath.Abs(cand); err == nil {
				return abs, nil
			}
			return cand, nil
		}
	}

	if p, err := exec.LookPath(binName); err == nil {
		return p, nil
	}
	if runtime.GOOS != "windows" {
		if p, err := exec.LookPath("rscan"); err == nil {
			return p, nil
		}
	} else {
		if p, err := exec.LookPath("rscan.exe"); err == nil {
			return p, nil
		}
	}

	return "", fmt.Errorf("rscan binary (%s) not found in bin/, /app/bin/, /usr/local/bin, or system PATH", binName)
}

// resolveChromiumBinary locates Chrome/Chromium in container images (including Playwright caches) or host paths.
func resolveChromiumBinary() string {
	for _, envKey := range []string{"CHROME_PATH", "CHROME_BIN", "PUPPETEER_EXECUTABLE_PATH"} {
		if p := os.Getenv(envKey); p != "" {
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				return p
			}
		}
	}

	// Standard Linux / Ubuntu Docker container browser locations
	for _, p := range []string{
		"/usr/bin/chromium",
		"/usr/bin/chromium-browser",
		"/usr/bin/google-chrome",
		"/usr/bin/google-chrome-stable",
	} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}

	// Playwright-installed Chromium inside container caches (matches Dockerfile PLAYWRIGHT_BROWSERS_PATH)
	pwRoots := []string{
		os.Getenv("PLAYWRIGHT_BROWSERS_PATH"),
		"/root/.cache/ms-playwright",
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		pwRoots = append(pwRoots, filepath.Join(home, ".cache", "ms-playwright"))
	}
	for _, root := range pwRoots {
		if root == "" {
			continue
		}
		for _, pat := range []string{
			filepath.Join(root, "chromium-*", "chrome-linux*", "chrome"),
			filepath.Join(root, "chromium-*", "chrome-win*", "chrome.exe"),
			filepath.Join(root, "chromium_headless_shell-*", "chrome-linux*", "headless_shell"),
		} {
			if matches, err := filepath.Glob(pat); err == nil {
				for _, m := range matches {
					if fi, err := os.Stat(m); err == nil && !fi.IsDir() {
						return m
					}
				}
			}
		}
	}
	return ""
}

// resolveAuthStorageState locates a Playwright storageState JSON file by explicit path
// or profile name across .artex_build/auth_states and workspace playwright_sessions/.
func resolveAuthStorageState(nameOrPath string) string {
	val := strings.TrimSpace(nameOrPath)
	if val == "" {
		return ""
	}
	if fi, err := os.Stat(val); err == nil && !fi.IsDir() {
		return val
	}
	clean := strings.TrimSuffix(filepath.Base(val), ".json")
	candidates := []string{
		filepath.Join(".artex_build", "auth_states", clean+".json"),
		filepath.Join("data", "playwright_sessions", clean+".json"),
		filepath.Join("playwright_sessions", clean+".json"),
		filepath.Join("/app/data/playwright_sessions", clean+".json"),
		filepath.Join("/app/.artex_build/auth_states", clean+".json"),
	}
	for _, c := range candidates {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c
		}
	}
	return val
}

// extractAuthFromStorageState converts a Playwright storageState JSON into a Cookie header string.
func extractAuthFromStorageState(statePath string) string {
	raw, err := os.ReadFile(statePath)
	if err != nil {
		return ""
	}
	var parsed struct {
		Cookies []struct {
			Name  string `json:"name"`
			Value string `json:"value"`
		} `json:"cookies"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return ""
	}
	pairs := make([]string, 0, len(parsed.Cookies))
	for _, c := range parsed.Cookies {
		if c.Name != "" {
			pairs = append(pairs, c.Name+"="+c.Value)
		}
	}
	return strings.Join(pairs, "; ")
}

// RscanReportFinding represents an individual vulnerability finding in the rscan report JSON.
type RscanReportFinding struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	URL         string   `json:"url"`
	Method      string   `json:"method"`
	Location    string   `json:"location"`
	Param       string   `json:"param"`
	Payload     string   `json:"payload"`
	Context     string   `json:"context"`
	Evidence    string   `json:"evidence"`
	KeptChars   string   `json:"kept_chars"`
	Filtered    string   `json:"filtered_chars"`
	Reflections int      `json:"reflections"`
	Suggested   []string `json:"suggested_payloads"`
	ProbeURL    string   `json:"probe_url"`
	TriggerURL  string   `json:"trigger_url"`
	FinalURL    string   `json:"final_url"`
	BypassedWAF bool     `json:"bypassed_waf"`
	DOMSink     string   `json:"dom_sink"`
	DOMSource   string   `json:"dom_source"`
	CURL        string   `json:"curl"`
	Remediation string   `json:"remediation"`
}

// RscanReportSummary summarizes overall scan execution telemetry.
type RscanReportSummary struct {
	Requests        int64          `json:"requests"`
	Pages           int            `json:"pages"`
	Endpoints       int            `json:"endpoints"`
	InjectionPoints int            `json:"injection_points"`
	ReflectedPoints int64          `json:"reflected_points"`
	ProtectedPoints int64          `json:"protected_points"`
	PayloadsSent    int64          `json:"payloads_sent"`
	BrowserChecks   int64          `json:"browser_checks"`
	BlockedRequests int64          `json:"blocked_requests"`
	BySeverity      map[string]int `json:"by_severity"`
	ByKind          map[string]int `json:"by_kind"`
	ByConfidence    map[string]int `json:"by_confidence"`
}

// RscanReport models the full output produced by rscan --out-json.
type RscanReport struct {
	Tool         string                `json:"tool"`
	Version      string                `json:"version"`
	Duration     string                `json:"duration"`
	Targets      []string              `json:"targets"`
	Technologies map[string]string     `json:"technologies"`
	Summary      RscanReportSummary    `json:"summary"`
	Findings     []*RscanReportFinding `json:"findings"`
	Endpoints    []string              `json:"endpoints"`
}

// webRscan executes the standalone rscan engine for harmless XSS recon, reflection AST parsing, and DOM taint auditing.
func (t *ToolSet) webRscan() actool.CoreTool {
	return writeTool(
		"web_rscan",
		"Execute autonomous, stealthy XSS reconnaissance and dynamic DOM taint auditing using the embedded rscan engine. Injects harmless canary probes to classify HTML5/JS syntax contexts and character survival matrices without triggering WAF blocks. Automatically registers discovered endpoints as assets and injectable points as exploitation primitives into the global blackboard.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target": map[string]any{
					"type":        "string",
					"description": "Target entrypoint URL or hostname (e.g. 'https://app.target.com/' or 'https://api.target.com/search?q=test').",
				},
				"wildcard": map[string]any{
					"type":        "boolean",
					"description": "Whether to scan the domain as a wildcard across subdomains (e.g. '*.target.com').",
				},
				"confirm": map[string]any{
					"type":        "boolean",
					"description": "Whether to verify execution in a headless browser with attack payloads (defaults to false for zero-noise recon).",
				},
				"no_browser": map[string]any{
					"type":        "boolean",
					"description": "Run purely via HTTP reflection analysis without launching headless Chrome (faster, lower memory).",
				},
				"no_passive": map[string]any{
					"type":        "boolean",
					"description": "Skip querying passive web archives (Wayback, Common Crawl, OTX, URLScan).",
				},
				"depth": map[string]any{
					"type":        "integer",
					"description": "Maximum crawl depth (defaults to 3, or scales from CapabilityProfile; 0 = unlimited).",
				},
				"max_pages": map[string]any{
					"type":        "integer",
					"description": "Maximum pages to crawl (defaults to 100, or scales from CapabilityProfile; 0 = unlimited).",
				},
				"rate": map[string]any{
					"type":        "number",
					"description": "Maximum HTTP request rate in req/sec (defaults to 20.0).",
				},
				"concurrency": map[string]any{
					"type":        "integer",
					"description": "Concurrent worker threads (defaults to 10).",
				},
				"out_json": map[string]any{
					"type":        "string",
					"description": "Path to write JSON scan report (defaults to .artex_build/rscan_report.json).",
				},
				"browser_path": map[string]any{
					"type":        "string",
					"description": "Optional custom path to Chrome/Chromium binary (useful in Ubuntu container images).",
				},
				"cookie": map[string]any{
					"type":        "string",
					"description": "Optional Cookie request header for authenticated scanning (e.g. 'session=abc; csrf=123').",
				},
				"storage_state": map[string]any{
					"type":        "string",
					"description": "Optional Playwright auth profile name or storageState.json path saved via the Browser Login Dashboard.",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Parent asset ID to link newly discovered endpoints and primitives.",
				},
			},
			"required": []any{"target"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Target       string   `json:"target"`
				Wildcard     bool     `json:"wildcard"`
				Confirm      bool     `json:"confirm"`
				NoBrowser    bool     `json:"no_browser"`
				NoPassive    bool     `json:"no_passive"`
				Depth        *int     `json:"depth"`
				MaxPages     *int     `json:"max_pages"`
				Rate         *float64 `json:"rate"`
				Concurrency  int      `json:"concurrency"`
				OutJSON      string   `json:"out_json"`
				BrowserPath  string   `json:"browser_path"`
				Cookie       string   `json:"cookie"`
				StorageState string   `json:"storage_state"`
				AssetID      int64    `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			in.Target = strings.TrimSpace(in.Target)
			if in.Target == "" {
				return jsonResult(map[string]any{"error": "target cannot be empty"})
			}

			if err := t.checkProgramScannerAllowed("rscan"); err != nil {
				return jsonResult(map[string]any{"error": err.Error(), "scope_check": "denied"})
			}
			// 1. Strict RoE Scope Check via BountyScopeGovernor
			if allowed, reason := t.checkTaskScope(in.Target); !allowed {
				return jsonResult(map[string]any{
					"error":       fmt.Sprintf("target prohibited by RoE scope governor: %s", reason),
					"target":      in.Target,
					"scope_check": "denied",
				})
			}
			rel, pErr := t.preflightProgramHTTP(ctx, "GET", in.Target)
			if pErr != nil {
				return jsonResult(map[string]any{
					"error":       pErr.Error(),
					"target":      in.Target,
					"scope_check": "denied",
				})
			}
			defer rel()

			// 2. Locate rscan executable
			binPath, err := resolveRscanBinary()
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}

			// 3. Setup confined output file path
			if in.OutJSON == "" {
				in.OutJSON = t.defaultWorkPath(".artex_build", "rscan_report.json")
			}
			var pathErr error
			if in.OutJSON, pathErr = t.resolveConfinedBinToolPath(ctx, in.OutJSON, "", true); pathErr != nil {
				return jsonResult(map[string]any{"error": pathErr.Error()})
			}
			if err := os.MkdirAll(filepath.Dir(in.OutJSON), 0o755); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("failed to create output directory: %v", err)})
			}

			// 4. Construct CLI flags
			targetArg := in.Target
			if in.Wildcard && !strings.HasPrefix(targetArg, "*.") {
				targetArg = "*." + strings.TrimPrefix(strings.TrimPrefix(targetArg, "http://"), "https://")
			}

			args := []string{
				targetArg,
				"--json", in.OutJSON,
				"--no-live",
				"--quiet",
			}

			rHost := extractHostFromRawURL(in.Target)
			if rHost == "" {
				rHost = strings.TrimSpace(in.Target)
			}
			var hostIntel HostIntelligenceSummary
			appliedBypasses := 0
			if t.taskID > 0 {
				hostIntel = GetTaskBlackboard(t.taskID).QueryHostIntelligence(rHost, in.Target)
				seenHdr := map[string]bool{}
				for _, wb := range hostIntel.WinningBypasses {
					if ht := strings.TrimSpace(wb.HeaderTrick); ht != "" && strings.Contains(ht, ":") && !strings.ContainsAny(ht, "\r\n\x00") {
						if !seenHdr[ht] {
							seenHdr[ht] = true
							args = append(args, "-H", ht)
							appliedBypasses++
						}
					}
					if ct := strings.TrimSpace(wb.ContentType); ct != "" && !strings.ContainsAny(ct, "\r\n\x00") {
						h := "Content-Type: " + ct
						if !seenHdr[h] {
							seenHdr[h] = true
							args = append(args, "-H", h)
							appliedBypasses++
						}
					}
				}
			}

			if in.NoBrowser {
				args = append(args, "--no-browser")
			}
			if in.NoPassive {
				args = append(args, "--no-passive")
			}
			browserPath := in.BrowserPath
			if browserPath == "" {
				browserPath = resolveChromiumBinary()
			}
			if browserPath != "" {
				args = append(args, "--browser-path", browserPath)
			}
			if in.Confirm {
				args = append(args, "--confirm")
			}
			cookieHeader := strings.TrimSpace(in.Cookie)
			storageState := strings.TrimSpace(in.StorageState)
			if storageState == "" {
				storageState = GetTaskPlaywrightProfile(t.taskID)
			}
			if storageState == "" {
				storageState = strings.TrimSpace(os.Getenv("ARTEX_AUTH_STORAGE_STATE"))
			}
			if cookieHeader == "" && storageState != "" {
				resolvedState := resolveAuthStorageState(storageState)
				cookieHeader = extractAuthFromStorageState(resolvedState)
			}
			capProf := EffectiveCapabilityProfile(t.taskID)
			effProf := t.programProfile
			if effProf == nil && t.taskID > 0 {
				effProf = GetTaskProgramProfile(t.taskID)
			}
			depth := 3
			if in.Depth != nil {
				if *in.Depth <= 0 {
					depth = 0
				} else {
					depth = *in.Depth
				}
			} else if capProf.IsKnobUnlimited(capProf.CrawlerMaxDepth) || capProf.IsUnlimited {
				depth = 0
			} else if capProf.CrawlerMaxDepth > 0 {
				depth = capProf.CrawlerMaxDepth
			}
			args = append(args, "--depth", strconv.Itoa(depth))

			maxPages := 100
			if in.MaxPages != nil {
				if *in.MaxPages <= 0 {
					maxPages = 0
				} else {
					maxPages = *in.MaxPages
				}
			} else if capProf.IsKnobUnlimited(capProf.CrawlerMaxPages) || capProf.IsUnlimited {
				maxPages = 0
			} else if capProf.CrawlerMaxPages > 0 {
				maxPages = capProf.CrawlerMaxPages
			}
			args = append(args, "--max-pages", strconv.Itoa(maxPages))

			conc := in.Concurrency
			if conc <= 0 {
				conc = 10
			}
			if capProf.StealthMaxConcurrent > 0 && conc > capProf.StealthMaxConcurrent {
				conc = capProf.StealthMaxConcurrent
			}
			if effProf != nil && effProf.MaxConcurrent > 0 && conc > effProf.MaxConcurrent {
				conc = effProf.MaxConcurrent
			}
			args = append(args, "--concurrency", strconv.Itoa(conc))

			rate := 20.0
			if in.Rate != nil {
				if *in.Rate <= 0 {
					rate = 0
				} else {
					rate = *in.Rate
				}
			} else if capProf.IsUnlimited {
				rate = 0
			}
			if capProf.StealthMaxRPS > 0 && (rate == 0 || rate > capProf.StealthMaxRPS) {
				rate = capProf.StealthMaxRPS
			}
			if effProf != nil && effProf.RPS > 0 && (rate == 0 || rate > effProf.RPS) {
				rate = effProf.RPS
			}
			args = append(args, "--rate", fmt.Sprintf("%.1f", rate))

			execProg := binPath
			execArgs := args
			execEnv := t.pythonExecEnvForHost(extractHostFromRawURL(in.Target))
			if cookieHeader != "" {
				config.RegisterSecret(cookieHeader)
				cookieFile, cfErr := os.CreateTemp(filepath.Dir(in.OutJSON), ".rscan_cookie_*")
				if cfErr != nil {
					return jsonResult(map[string]any{"error": fmt.Sprintf("failed to stage cookie file: %v", cfErr)})
				}
				cookiePath := cookieFile.Name()
				_, _ = cookieFile.WriteString(cookieHeader)
				_ = cookieFile.Close()
				_ = os.Chmod(cookiePath, 0o600)
				defer os.Remove(cookiePath)

				execEnv = append(execEnv, "RSCAN_COOKIE_FILE="+cookiePath)
				if runtime.GOOS != "windows" || sandbox.ActiveRunner().IsRemote() {
					execProg = "/bin/sh"
					execArgs = append([]string{"-c", `c=$(cat "$1"); shift; b=$1; shift; exec "$b" "$@" --cookie "$c"`, "_", cookiePath, binPath}, args...)
				} else {
					execProg = "powershell"
					execArgs = append([]string{"-NoProfile", "-Command", `$c = ([System.IO.File]::ReadAllText($env:RSCAN_COOKIE_FILE)).Trim(); $b = $args[0]; $rest = @(); if ($args.Length -gt 1) { $rest = $args[1..($args.Length-1)] }; & $b @rest --cookie $c`, binPath}, args...)
				}
			}

			// 5. Execute rscan engine inside active runner
			outBytes, cmdErr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
				Program:    execProg,
				Args:       execArgs,
				Env:        execEnv,
				WorkingDir: filepath.Dir(in.OutJSON),
			})
			// If rscan finishes with findings or partial warnings, outJSON is still written
			if cmdErr != nil && len(outBytes) > 0 && !strings.Contains(cmdErr.Error(), "exit status") {
				return jsonResult(map[string]any{
					"error":  fmt.Sprintf("rscan execution failed: %v", cmdErr),
					"output": string(outBytes),
				})
			}

			// 6. Read and parse output JSON
			reportData, err := os.ReadFile(in.OutJSON)
			if err != nil {
				return jsonResult(map[string]any{
					"status": "executed_no_report",
					"target": in.Target,
					"output": string(outBytes),
					"error":  fmt.Sprintf("failed to read report file %s: %v", in.OutJSON, err),
				})
			}

			var report RscanReport
			if err := json.Unmarshal(reportData, &report); err != nil {
				return jsonResult(map[string]any{
					"status": "invalid_json_report",
					"target": in.Target,
					"error":  fmt.Sprintf("failed to parse rscan report JSON: %v", err),
				})
			}

			// 7. Auto-Ingest Discovered Endpoints into ARTEX Asset Graph
			if t.taskID > 0 && report.Summary.BlockedRequests > 0 {
				rHost := extractHostFromRawURL(in.Target)
				if rHost == "" {
					rHost = strings.TrimSpace(in.Target)
				}
				RecordTargetGuardSignal(t.taskID, rHost, 403, FailWAFBlock, 0, fmt.Sprintf("web_rscan blocked_requests=%d", report.Summary.BlockedRequests))
				GetTaskBlackboard(t.taskID).RecordAttemptOutcome(AttemptOutcome{
					Host:            rHost,
					EndpointPattern: in.Target,
					ToolName:        "web_rscan",
					Class:           FailWAFBlock,
					Success:         false,
					ErrorSample:     fmt.Sprintf("rscan reported %d blocked requests", report.Summary.BlockedRequests),
				})
			}
			registeredAssets := 0
			if len(report.Findings) > 0 && t.as != nil {
				assetItems := make([]map[string]any, 0, len(report.Findings))
				seenEndpoints := make(map[string]bool)

				for _, f := range report.Findings {
					key := f.Method + " " + f.URL
					if seenEndpoints[key] {
						continue
					}
					seenEndpoints[key] = true

					assetItems = append(assetItems, map[string]any{
						"type":   "endpoint",
						"url":    f.URL,
						"method": f.Method,
						"params": []map[string]any{
							{"name": f.Param, "location": f.Location},
						},
					})
				}

				if len(assetItems) > 0 {
					insertPayload, _ := json.Marshal(map[string]any{"assets": assetItems})
					_, _ = t.insertAssets().Call(ctx, insertPayload, nil)
					registeredAssets = len(assetItems)
				}
			}
			forwardedFuzz := 0
			for _, f := range report.Findings {
				var pNames []string
				if f.Param != "" {
					pNames = []string{f.Param}
				}
				_, _, fwd := t.ingestDiscoveredEndpoint(ctx, f.URL, f.Method, "web_rscan", pNames, false, in.Target)
				forwardedFuzz += fwd
			}
			for _, epURL := range report.Endpoints {
				if strings.TrimSpace(epURL) == "" {
					continue
				}
				_, added, fwd := t.ingestDiscoveredEndpoint(ctx, epURL, "GET", "web_rscan_endpoint", nil, false, in.Target)
				if added {
					registeredAssets++
				}
				forwardedFuzz += fwd
			}

			// 8. Auto-Register Injectable Points as Exploitation Primitives & queue Suggested payloads
			rt := t.CRSRuntime()
			queuedSuggested := 0
			seenSuggested := map[string]bool{}
			queueSuggestedPayload := func(f *RscanReportFinding, pStr, srcTag string) {
				pStr = strings.TrimSpace(pStr)
				if rt == nil || pStr == "" {
					return
				}
				m := normalizeReconHTTPMethod(f.Method)
				key := m + "|" + f.URL + "|" + f.Param + "|" + pStr
				if seenSuggested[key] {
					return
				}
				seenSuggested[key] = true
				if rt.QueueHTTPSeed(CRSSeedPayload{
					Kind:      "http",
					SinkClass: "XSS",
					Method:    m,
					Path:      f.URL,
					Param:     f.Param,
					Pattern:   pStr,
					Source:    srcTag,
				}) {
					queuedSuggested++
				}
				if rt.APIFuzzMgr != nil {
					for _, sess := range rt.APIFuzzMgr.ListSessions() {
						if !sess.IsRunning {
							continue
						}
						paramName := f.Param
						if paramName == "" {
							paramName = "q"
						}
						seedDoc := map[string]any{
							"method": m,
							"path":   f.URL,
						}
						if m == http.MethodGet {
							seedDoc["query"] = map[string]any{paramName: pStr}
						} else {
							seedDoc["body"] = map[string]any{paramName: pStr}
						}
						_ = rt.APIFuzzMgr.InjectSeed(sess.SessionID, seedDoc)
					}
				}
			}
			registeredPrimitives := 0
			for _, f := range report.Findings {
				for _, sug := range f.Suggested {
					queueSuggestedPayload(f, sug, "web_rscan_suggested")
					for _, wb := range hostIntel.WinningBypasses {
						if wb.Encoding == "" {
							continue
						}
						if enc := payload.TransformWebPayload(sug, wb.Encoding); enc != "" && enc != sug {
							queueSuggestedPayload(f, enc, "web_rscan_suggested_bypass")
						}
					}
				}
				if len(f.Suggested) == 0 && strings.TrimSpace(f.Payload) != "" {
					queueSuggestedPayload(f, f.Payload, "web_rscan_payload")
				}
				primClass := ClassXSS
				if f.Kind == "dom" {
					primClass = ClassDOMXSS
				}

				confidence := "observed"
				if f.Confidence == "confirmed" {
					confidence = "verified"
				} else if f.Confidence == "injectable" || f.Confidence == "probable" {
					confidence = "observed"
				} else {
					confidence = "inferred"
				}

				prim := t.persistPrimitive(in.AssetID, Primitive{
					Class:      PrimitiveClass(primClass),
					Name:       fmt.Sprintf("XSS Vector (%s) on %s [%s]", f.Kind, f.URL, f.Param),
					Confidence: confidence,
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields: []Capability{
						{Type: "XSS_EXECUTION", Key: f.Param, Value: f.Payload},
						{Type: "REFLECTED_CONTEXT", Key: string(f.Context), Value: f.KeptChars},
						{Type: "HTTP_ENDPOINT", Key: f.URL},
					},
					Context: map[string]any{
						"kind":               f.Kind,
						"context":            f.Context,
						"param":              f.Param,
						"location":           f.Location,
						"kept_chars":         f.KeptChars,
						"filtered_chars":     f.Filtered,
						"suggested_payloads": f.Suggested,
						"probe_url":          f.ProbeURL,
						"dom_sink":           f.DOMSink,
						"dom_source":         f.DOMSource,
						"curl":               f.CURL,
						"remediation":        f.Remediation,
						"source_tool":        "web_rscan",
					},
				}, confidence == "verified")
				if prim.ID != "" {
					registeredPrimitives++
				}
			}

			return jsonResult(map[string]any{
				"status":                    "success",
				"target":                    in.Target,
				"tool":                      report.Tool,
				"version":                   report.Version,
				"duration":                  report.Duration,
				"summary":                   report.Summary,
				"findings_count":            len(report.Findings),
				"findings":                  report.Findings,
				"registered_assets":         registeredAssets,
				"registered_primitives":     registeredPrimitives,
				"queued_suggested_payloads": queuedSuggested,
				"applied_winning_bypasses":  appliedBypasses,
				"report_path":               in.OutJSON,
			})
		},
	)
}
