package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/payload"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// DetectExtensionBrowsers probes available local/container browser engines
// (Chromium, Microsoft Edge, Mozilla Firefox + GeckoDriver, Chrome, or custom ARTEX_*_BIN)
// via ext_dynamic_driver.py --mode detect. Shared by ext_browser_matrix and HTTP API.
func DetectExtensionBrowsers(ctx context.Context) (map[string]any, error) {
	scriptPath := resolveSkillScript("skills", "browser-extension-audit", "scripts", "ext_dynamic_driver.py")
	pyBin := sandbox.RunnerPythonBin()
	out, err := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
		Program: pyBin,
		Args:    []string{scriptPath, "--mode", "detect"},
		Env:     []string{"PYTHONDONTWRITEBYTECODE=1"},
	})
	if err != nil && len(out) == 0 {
		return nil, fmt.Errorf("ext_browser_matrix failed: %w", err)
	}
	var res map[string]any
	if jerr := json.Unmarshal(out, &res); jerr != nil {
		return map[string]any{"status": "error", "raw_output": string(out), "error": jerr.Error()}, nil
	}
	return res, nil
}

// extBrowserMatrix reports live multi-browser extension testing capabilities dynamically.
func (t *ToolSet) extBrowserMatrix() actool.CoreTool {
	return readTool(
		"ext_browser_matrix",
		"Dynamically detect installed browser extension testing engines (Playwright unbranded Chromium --headless=new + CDP, Microsoft Edge, Firefox + GeckoDriver temporary XPI, Chrome, or custom ARTEX_*_BIN) with zero hardcoded assumptions.",
		obj(map[string]any{}),
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			scriptPath := resolveSkillScript("skills", "browser-extension-audit", "scripts", "ext_dynamic_driver.py")
			out, err := t.runTaskPythonTool(ctx, t.runDir, []string{scriptPath, "--mode", "detect"}, nil)
			if err != nil && len(out) == 0 {
				return jsonResult(map[string]any{"status": "error", "error": err.Error()})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			return jsonResult(res)
		},
	)
}

// extAcquireAndAudit unpacks a local .crx/.xpi/.zip/folder or acquires from a store/direct URL,
// executes Manifest + Tree-Sitter cross-context tainting, updates Dual Graph (AssetStore +
// PrimitiveGraph + CRSRuntime queues), and feeds Patch Intelligence SBOM.
func (t *ToolSet) extAcquireAndAudit() actool.CoreTool {
	return writeTool(
		"ext_acquire_and_audit",
		"Acquire & unpack a browser extension (.crx CRX2/CRX3, .xpi, .zip, unpacked dir, Chrome Web Store, Edge Add-ons, Firefox AMO, or direct HTTPS URL), parse Manifest V2/V3 permissions & entry surfaces, run Tree-Sitter JS source-to-sink tainting, seed Dual Graph (endpoints, native hosts, typed primitives) and Patch Intelligence SBOM.",
		obj(map[string]any{
			"source":     str("Local path to .crx, .xpi, .zip, or unpacked extension directory"),
			"source_url": str("Chrome Web Store, Edge Add-ons, Firefox AMO, or direct HTTPS .crx/.xpi/.zip URL"),
			"out_dir":    str("Optional unpacked output directory (defaults to <runDir>/extensions)"),
			"asset_id":   intp("Optional linked asset ID"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Source    string `json:"source"`
				SourceURL string `json:"source_url"`
				OutDir    string `json:"out_dir"`
				AssetID   int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("invalid arguments: %v", err), nil
			}
			src := strings.TrimSpace(in.Source)
			srcURL := strings.TrimSpace(in.SourceURL)
			if src == "" && srcURL == "" {
				return toolError("either source (local path) or source_url (store/direct URL) is required"), nil
			}
			if src != "" && !filepath.IsAbs(src) && t.runDir != "" {
				cand := filepath.Join(t.runDir, src)
				if _, err := os.Stat(cand); err == nil {
					src = cand
				}
			}
			if srcURL != "" {
				// Allow well-known extension store hosts (exact hostname over https) even when task scope focuses on the backend domain,
				// while still enforcing SSRF/IP guards in Python.
				isPublicStore := false
				if u, uErr := url.Parse(srcURL); uErr == nil && strings.EqualFold(u.Scheme, "https") {
					host := strings.ToLower(u.Hostname())
					p := strings.ToLower(u.Path)
					isPublicStore = host == "chromewebstore.google.com" ||
						host == "addons.mozilla.org" ||
						(host == "chrome.google.com" && (p == "/webstore" || strings.HasPrefix(p, "/webstore/"))) ||
						(host == "microsoftedge.microsoft.com" && (p == "/addons" || strings.HasPrefix(p, "/addons/")))
				}
				if !isPublicStore {
					if ok, reason := t.checkTaskScope(srcURL); !ok {
						return toolErrorf("【范围安全拦截】extension source_url rejected by scope policy: %s", reason), nil
					}
				}
			}

			outDir := strings.TrimSpace(in.OutDir)
			if outDir == "" && t.runDir != "" {
				outDir = filepath.Join(t.runDir, "extensions")
			}

			scriptPath := resolveSkillScript("skills", "browser-extension-audit", "scripts", "ext_static_and_unpack.py")
			args := []string{scriptPath}
			if src != "" {
				args = append(args, "--source", src)
			}
			if srcURL != "" {
				args = append(args, "--source-url", srcURL)
			}
			if outDir != "" {
				args = append(args, "--out-dir", outDir)
			}
			pol := TaskScopedBountyPolicy(t.taskID)
			if pol.AllowPrivateLab || strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1" {
				args = append(args, "--allow-internal-targets")
			}
			if srcURL != "" && t.taskID > 0 {
				_ = WaitTargetGuard(ctx, t.taskID, srcURL)
			}

			out, err := t.runTaskPythonTool(ctx, t.runDir, args, nil)
			if err != nil && len(out) == 0 {
				return jsonResult(map[string]any{"status": "error", "error": fmt.Sprintf("ext_acquire_and_audit failed: %v", err)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			if st, _ := res["status"].(string); st != "ok" {
				return jsonResult(res)
			}

			rt := t.CRSRuntime()
			manifest, _ := res["manifest"].(map[string]any)
			extName, _ := manifest["name"].(string)
			extVersion, _ := manifest["version"].(string)
			extRoot, _ := manifest["extension_root"].(string)
			extIDHint, _ := manifest["extension_id_hint"].(string)
			manDigest, _ := manifest["manifest_digest"].(string)

			// 1. Register unpacked extension in CRSRuntime queue (also makes Computer Use auto-loadable).
			if rt != nil && (extRoot != "" || srcURL != "") {
				mv := 0
				if f, ok := manifest["manifest_version"].(float64); ok {
					mv = int(f)
				}
				rt.QueueExtensionTarget(CRSExtensionTarget{
					Path:        extRoot,
					URL:         srcURL,
					Name:        extName,
					Version:     extVersion,
					ManifestVer: mv,
					ExtensionID: extIDHint,
					Source:      "ext_acquire_and_audit",
				})
			}

			// 2. Dual Graph: Upsert extension app asset + queue in-scope backend endpoints + Native Messaging hosts.
			var appAssetID int64 = in.AssetID
			if t.as != nil && extName != "" {
				bundleID := extIDHint
				if bundleID == "" {
					bundleID = strings.ToLower(strings.ReplaceAll(extName, " ", "_"))
				}
				if aid, uErr := t.as.UpsertApp(db.UpsertAppReq{
					Name:        extName,
					BundleID:    bundleID,
					Category:    "browser_extension",
					Description: strings.TrimSpace(fmt.Sprintf("MV%v version=%s root=%s", manifest["manifest_version"], extVersion, extRoot)),
					Extra: map[string]any{
						"manifest_version":  manifest["manifest_version"],
						"version":           extVersion,
						"extension_id_hint": extIDHint,
						"manifest_digest":   manDigest,
						"unpacked_dir":      extRoot,
					},
					TaskID: t.taskID,
				}); uErr == nil && aid > 0 {
					appAssetID = aid
				}
			}

			queuedEP := 0
			if eps, ok := res["backend_endpoints"].([]any); ok && rt != nil {
				for _, re := range eps {
					u, _ := re.(string)
					if u == "" {
						continue
					}
					if ok, _ := t.checkTaskScope(u); ok {
						rt.QueueEndpoint(CRSSeedEndpoint{URL: u, Method: "GET", Source: "ext_acquire_and_audit:" + extName})
						queuedEP++
					}
				}
			}

			// 3. Patch Intelligence: Feed extension version + bundled npm/JS libraries into Tech SBOM.
			sbomCount := 0
			if store := getPatchWatchStore(t); store != nil && t.taskID > 0 {
				if extName != "" && extVersion != "" {
					_ = store.UpsertTechSBOM(ctx, db.AssetTechSBOM{
						TaskID:      t.taskID,
						AssetID:     appAssetID,
						Domain:      extName,
						Ecosystem:   "browser_extension",
						Product:     extName,
						Version:     extVersion,
						SourceProbe: "ext_acquire_and_audit",
						PatchStatus: "unknown",
						Evidence:    map[string]any{"manifest_digest": manDigest, "extension_id_hint": extIDHint},
					})
					sbomCount++
				}
				if libs, ok := res["bundled_libraries"].([]any); ok {
					for _, rawLib := range libs {
						lm, _ := rawLib.(map[string]any)
						if lm == nil {
							continue
						}
						prod, _ := lm["product"].(string)
						ver, _ := lm["version"].(string)
						eco, _ := lm["ecosystem"].(string)
						if eco == "" {
							eco = "npm"
						}
						if prod != "" {
							_ = store.UpsertTechSBOM(ctx, db.AssetTechSBOM{
								TaskID:      t.taskID,
								AssetID:     appAssetID,
								Domain:      extName,
								Ecosystem:   eco,
								Product:     prod,
								Version:     ver,
								SourceProbe: "ext_bundled_lib",
								PatchStatus: "unknown",
							})
							sbomCount++
						}
					}
				}
			}

			// 4. Dual Graph Primitives: Record high-signal extension cross-context chains for worker_extension / worker_chaining.
			primsRecorded := 0
			if chains, ok := res["cross_context_chains"].([]any); ok {
				for idx, rawCh := range chains {
					if idx >= 15 {
						break
					}
					cm, _ := rawCh.(map[string]any)
					if cm == nil {
						continue
					}
					sink, _ := cm["sink"].(string)
					role, _ := cm["surface_role"].(string)
					fileRel, _ := cm["file"].(string)
					pClass := ClassXSS
					capKey := "EXT_CROSS_CONTEXT_SINK"
					if strings.Contains(sink, "native_messaging") || strings.Contains(sink, "code_eval") || strings.Contains(sink, "script_injection") || strings.Contains(sink, "debugger") {
						pClass = ClassCodeExecution
						capKey = "EXT_PRIVILEGED_EXEC_SINK"
					} else if strings.Contains(sink, "cookie") || strings.Contains(sink, "fetch") {
						pClass = ClassAuthBypass
						capKey = "EXT_PRIVILEGED_DATA_SINK"
					}
					t.persistPrimitive(appAssetID, Primitive{
						Class:      pClass,
						Name:       fmt.Sprintf("Extension [%s] %s sink in %s (%s)", extName, sink, fileRel, role),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						AssetID:    appAssetID,
						Yields:     []Capability{{Type: "BROWSER_EXTENSION", Key: capKey, Value: fileRel}},
						Context:    cm,
					}, true)
					primsRecorded++
				}
			}
			if hosts, ok := res["native_messaging_hosts"].([]any); ok {
				for _, rh := range hosts {
					hName, _ := rh.(string)
					if hName == "" {
						continue
					}
					t.persistPrimitive(appAssetID, Primitive{
						Class:      ClassCodeExecution,
						Name:       fmt.Sprintf("Extension Native Messaging Host: %s", hName),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						AssetID:    appAssetID,
						Yields:     []Capability{{Type: "BROWSER_EXTENSION", Key: "EXT_NATIVE_MESSAGING", Value: hName}},
						Context:    map[string]any{"native_host": hName, "extension": extName},
					}, true)
					primsRecorded++
				}
			}

			res["queued_in_scope_endpoints"] = queuedEP
			res["sbom_entries_upserted"] = sbomCount
			res["primitives_recorded"] = primsRecorded
			res["next_actions"] = []map[string]any{
				{"tool": "ext_dynamic_probe", "ext_dir": extRoot, "mode": "probe_surfaces", "engines": []string{"all_available"}, "reason": "Verify live popup/WAR/ServiceWorker surfaces across Chromium, Edge & Firefox."},
				{"tool": "ext_dynamic_probe", "ext_dir": extRoot, "mode": "run_attacker_harness", "reason": "Author targeted attacker HTML/JS/IPC probe for each cross_context_chains flow."},
			}
			return jsonResult(res)
		},
	)
}

// extDynamicProbe runs live multi-browser extension probing / attacker harnesses via ext_dynamic_driver.py,
// recording CSP/origin failures and breakthroughs back into TaskBlackboard (Closed-Loop).
func (t *ToolSet) extDynamicProbe() actool.CoreTool {
	return writeTool(
		"ext_dynamic_probe",
		"Load an unpacked browser extension into live Chromium (--headless=new + CDP), Microsoft Edge, and/or Mozilla Firefox (Selenium + GeckoDriver temporary XPI) to probe surfaces, inspect MV3 Service Workers & storage, run custom cross-origin attacker HTML/JS/IPC harnesses, or compare cross-browser behavior. Integrates with TaskBlackboard closed-loop failure classification and Computer Use HITL clearance.",
		obj(map[string]any{
			"ext_dir":          str("Unpacked extension directory containing manifest.json (from ext_acquire_and_audit)"),
			"mode":             str("probe_surfaces | run_attacker_harness | inspect_storage | inspect_background_sw | compare_browsers (default probe_surfaces)"),
			"engines":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Engines to run: chromium, msedge, firefox, chrome, custom, or all_available"},
			"target_url":       str("Optional authorized in-scope webpage to visit before running the attacker harness"),
			"attacker_html":    str("Optional custom HTML page served on the controlled attacker origin (supports {{EXT_ID}} and {{BEACON_URL}})"),
			"attacker_script":  str("Optional custom JS snippet executed inside the controlled attacker origin (set window.__artex_ext_hit on proof)"),
			"ipc_messages":     map[string]any{"type": "array", "description": "Optional JSON message payloads dispatched to window.postMessage and runtime.sendMessage(extId, msg)", "items": map[string]any{}},
			"route_through_burp": boolp("Route browser traffic through configured Burp/ARTEX proxy (default true)"),
			"timeout_sec":      intp("Per-engine launch/probe timeout in seconds (default 15)"),
		}, "ext_dir"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ExtDir           string   `json:"ext_dir"`
				Mode             string   `json:"mode"`
				Engines          []string `json:"engines"`
				TargetURL        string   `json:"target_url"`
				AttackerHTML     string   `json:"attacker_html"`
				AttackerScript   string   `json:"attacker_script"`
				IPCMessages      []any    `json:"ipc_messages"`
				RouteThroughBurp *bool    `json:"route_through_burp"`
				TimeoutSec       int      `json:"timeout_sec"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("invalid arguments: %v", err), nil
			}
			extDir := strings.TrimSpace(in.ExtDir)
			if extDir == "" {
				return toolError("ext_dir is required"), nil
			}
			if !filepath.IsAbs(extDir) && t.runDir != "" {
				cand := filepath.Join(t.runDir, extDir)
				if _, err := os.Stat(cand); err == nil {
					extDir = cand
				}
			}
			mode := strings.TrimSpace(in.Mode)
			if mode == "" {
				mode = "probe_surfaces"
			}
			if t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun {
				if mode == "run_attacker_harness" || mode == "compare_browsers" {
					return toolError("【Dry-Run 拦截】dry-run 模式仅允许 probe_surfaces / inspect_storage / inspect_background_sw 只读探测"), nil
				}
			}
			targetURL := strings.TrimSpace(in.TargetURL)
			if targetURL != "" {
				if ok, reason := t.checkTaskScope(targetURL); !ok {
					return toolErrorf("【范围安全拦截】target_url rejected by scope policy: %s", reason), nil
				}
				if t.taskID > 0 {
					if err := WaitTargetGuard(ctx, t.taskID, targetURL); err != nil {
						return toolErrorf("目标防护等待中断: %v", err), nil
					}
				}
			}
			_ = EffectiveCapabilityProfile(t.taskID)

			ipcRaw, _ := json.Marshal(in.IPCMessages)
			scriptPath := resolveSkillScript("skills", "browser-extension-audit", "scripts", "ext_dynamic_driver.py")
			args := []string{
				scriptPath,
				"--mode", mode,
				"--ext-dir", extDir,
				"--ipc-messages-json", string(ipcRaw),
			}
			if len(in.Engines) > 0 {
				args = append(args, "--engines", strings.Join(in.Engines, ","))
			}
			if targetURL != "" {
				args = append(args, "--target-url", targetURL)
			}
			if in.AttackerHTML != "" {
				args = append(args, "--attacker-html", in.AttackerHTML)
			}
			if in.AttackerScript != "" {
				args = append(args, "--attacker-script", in.AttackerScript)
			}
			if in.TimeoutSec > 0 {
				args = append(args, "--timeout-sec", fmt.Sprintf("%d", in.TimeoutSec))
			}
			if proxyURL := resolveSessionProxyURL(in.RouteThroughBurp); proxyURL != "" {
				args = append(args, "--proxy", proxyURL)
			}
			pol := TaskScopedBountyPolicy(t.taskID)
			if pol.AllowPrivateLab || strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1" {
				args = append(args, "--allow-internal-targets")
			}

			out, err := t.runTaskPythonTool(ctx, t.runDir, args, nil)
			if err != nil && len(out) == 0 {
				return jsonResult(map[string]any{"status": "error", "error": fmt.Sprintf("ext_dynamic_probe failed: %v", err)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}

			// Mark target as dynamically audited once live runtime probing executed so OODA queue drains
			// while keeping unpacked ext_dir available in CRSRuntime for Computer Use --load-extension.
			if rt := t.CRSRuntime(); rt != nil {
				if st, _ := res["status"].(string); st == "ok" {
					rt.MarkExtensionTargetAudited(extDir, filepath.Base(extDir))
				}
			}

			// Closed-Loop Feedback: classify CSP blocks, human challenges, or verified hits into TaskBlackboard.
			if t.taskID > 0 {
				tb := GetTaskBlackboard(t.taskID)
				hostKey := "ext:" + filepath.Base(extDir)
				if results, ok := res["results"].([]any); ok {
					for _, rr := range results {
						rm, _ := rr.(map[string]any)
						if rm == nil {
							continue
						}
						eng, _ := rm["engine"].(string)
						cspBlocked, _ := rm["csp_blocked"].(bool)
						harness, _ := rm["harness"].(map[string]any)
						evalState, _ := harness["eval_state"].(map[string]any)
						beacons, _ := harness["beacon_hits"].([]any)
						hasProof := (evalState != nil && evalState["hit"] != nil) || len(beacons) > 0

						if hasProof {
							tb.RecordBreakthrough(hostKey, "extension_runtime", "/"+mode, "ext_dynamic_probe", eng+"_"+mode, "", "", "", "", "")
							res["proof_detected"] = true
						} else if cspBlocked {
							fc := ClassifyFailure(200, map[string]string{"content-security-policy": "blocked inline"}, "content-security-policy: blocked inline")
							tb.RecordFailure(fc)
							tb.RecordAttemptOutcome(AttemptOutcome{
								Host:            hostKey,
								EndpointPattern: "/" + mode,
								ToolName:        "ext_dynamic_probe",
								Class:           fc.Class,
								Success:         false,
								Technique:       eng + "_" + mode,
								Directive:       fc.Directive,
								ErrorSample:     "Extension CSP blocked inline/eval execution on " + eng,
							})
						} else if evalState != nil {
							bodyText, _ := evalState["body_text"].(string)
							if fc := ClassifyFailure(200, nil, bodyText); fc.Class == FailHumanChallenge && targetURL != "" {
								if clr := t.maybeTriggerHumanClearance(ctx, targetURL, 200, fc, false); clr != nil {
									res["human_clearance"] = clr
								}
							}
						} else if errMsg, _ := rm["error"].(string); strings.TrimSpace(errMsg) != "" {
							tb.RecordAttemptOutcome(AttemptOutcome{
								Host:            hostKey,
								EndpointPattern: "/" + mode,
								ToolName:        "ext_dynamic_probe",
								Class:           FailToolUnavailable,
								Success:         false,
								Technique:       eng + "_" + mode,
								ErrorSample:     errMsg,
							})
						}
					}
				}
			}
			return jsonResult(res)
		},
	)
}

// extCraftIPCFuzz executes closed-loop differential IPC & DOM payload mutation against a live
// extension listener, fusing payload.MutateForConstraints + TaskBlackboard failure memory.
func (t *ToolSet) extCraftIPCFuzz() actool.CoreTool {
	return writeTool(
		"ext_craft_ipc_fuzz",
		"Run closed-loop adaptive IPC / postMessage / WAR parameter fuzzing against a live browser extension across Chromium, Edge, or Firefox. Combines caller-supplied message templates (derived from static AST listeners) with constraint-aware adaptive payload mutations and TaskBlackboard negative-memory suppression (zero hardcoded extension catalogs).",
		obj(map[string]any{
			"ext_dir":        str("Unpacked extension directory containing manifest.json"),
			"engines":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Target engines (default chromium)"},
			"message_field":  str("Target JSON key inside message template where payloads are injected (e.g. html, url, cmd, payload)"),
			"base_message":   map[string]any{"type": "object", "description": "JSON message envelope discovered from AST (e.g. {\"type\":\"RENDER\",\"html\":\"\"})"},
			"vuln_class":     str("Target sink class for adaptive mutation: xss | redirect | cmdi | ssrf | sqli | custom (default xss)"),
			"custom_payloads": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional agent-authored payloads to test & mutate"},
			"blocked_tokens": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Known blocked tokens/patterns to avoid"},
			"target_url":     str("Optional in-scope page where content script runs"),
		}, "ext_dir"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ExtDir         string         `json:"ext_dir"`
				Engines        []string       `json:"engines"`
				MessageField   string         `json:"message_field"`
				BaseMessage    map[string]any `json:"base_message"`
				VulnClass      string         `json:"vuln_class"`
				CustomPayloads []string       `json:"custom_payloads"`
				BlockedTokens  []string       `json:"blocked_tokens"`
				TargetURL      string         `json:"target_url"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("invalid arguments: %v", err), nil
			}
			if t.dryRun || t.EffectiveExploitationMode() == db.ExploitationModeDryRun {
				return toolError("【Dry-Run 拦截】dry-run 模式禁止执行动态 IPC 变异测试"), nil
			}
			extDir := strings.TrimSpace(in.ExtDir)
			if extDir == "" {
				return toolError("ext_dir is required"), nil
			}
			if !filepath.IsAbs(extDir) && t.runDir != "" {
				cand := filepath.Join(t.runDir, extDir)
				if _, err := os.Stat(cand); err == nil {
					extDir = cand
				}
			}
			cls := strings.TrimSpace(in.VulnClass)
			if cls == "" {
				cls = "xss"
			}
			field := strings.TrimSpace(in.MessageField)
			if field == "" {
				field = "payload"
			}

			// Pull suppressed tokens from TaskBlackboard for closed-loop adaptation.
			blocked := append([]string(nil), in.BlockedTokens...)
			if t.taskID > 0 {
				intel := GetTaskBlackboard(t.taskID).QueryHostIntelligence("ext:"+filepath.Base(extDir), "/ipc_fuzz")
				for _, sv := range intel.SuppressedVectors {
					if strings.HasPrefix(sv, "blocked_token:") {
						blocked = append(blocked, strings.TrimPrefix(sv, "blocked_token:"))
					}
				}
			}

			spec := payload.AdaptiveSpec{
				VulnClass:     cls,
				Nonce:         shortProbeNonce(),
				BlockedTokens: blocked,
			}
			var testPayloads []string
			seen := map[string]bool{}
			addP := func(p string) {
				p = strings.TrimSpace(p)
				if p == "" || seen[p] || len(testPayloads) >= 12 {
					return
				}
				seen[p] = true
				testPayloads = append(testPayloads, p)
			}
			for _, cp := range in.CustomPayloads {
				addP(cp)
			}
			for _, m := range payload.MutateForConstraints(in.CustomPayloads, spec) {
				if m.ConstraintsMet {
					addP(m.Payload)
				}
			}
			for _, c := range payload.SynthesizeAdaptivePayloads(spec) {
				if c.ConstraintsMet {
					addP(c.Payload)
				}
			}

			var ipcMsgs []any
			for _, p := range testPayloads {
				env := map[string]any{}
				for k, v := range in.BaseMessage {
					env[k] = v
				}
				env[field] = p
				ipcMsgs = append(ipcMsgs, env)
			}

			probePayload, _ := json.Marshal(map[string]any{
				"ext_dir":      extDir,
				"mode":         "run_attacker_harness",
				"engines":      in.Engines,
				"target_url":   in.TargetURL,
				"ipc_messages": ipcMsgs,
			})
			res, err := t.extDynamicProbe().Call(ctx, probePayload, nil)
			if err != nil {
				return res, err
			}
			var parsed map[string]any
			if json.Unmarshal([]byte(res.Flatten()), &parsed) == nil {
				parsed["fuzzed_field"] = field
				parsed["dispatched_count"] = len(ipcMsgs)
				parsed["blocked_tokens_applied"] = blocked
				if t.taskID > 0 {
					if proof, _ := parsed["proof_detected"].(bool); !proof {
						tb := GetTaskBlackboard(t.taskID)
						tb.RecordAttemptOutcome(AttemptOutcome{
							Host:            "ext:" + filepath.Base(extDir),
							EndpointPattern: "/ipc_fuzz",
							ToolName:        "ext_craft_ipc_fuzz",
							Class:           FailProtocolOrAppReject,
							Success:         false,
							Technique:       cls + ":" + field,
							ErrorSample:     fmt.Sprintf("dispatched %d IPC mutations on field %q without observed sink execution", len(ipcMsgs), field),
						})
					}
				}
				return jsonResult(parsed)
			}
			return res, nil
		},
	)
}
