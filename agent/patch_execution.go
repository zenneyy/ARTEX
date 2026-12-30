package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/payload"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func decodeSavedPatchDraft(m map[string]any, baseURL string) (ExploitDraft, bool) {
	if len(m) == 0 {
		return ExploitDraft{}, false
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return ExploitDraft{}, false
	}
	var d ExploitDraft
	if json.Unmarshal(raw, &d) != nil || strings.TrimSpace(d.DraftID) == "" {
		return ExploitDraft{}, false
	}
	if strings.TrimSpace(d.TargetRoute) == "" {
		d.TargetRoute = baseURL
	}
	return d, true
}

func splitQuotedArgs(cmd string) []string {
	var args []string
	var cur strings.Builder
	var quote rune
	inTok := false
	escaped := false
	for _, r := range strings.TrimSpace(cmd) {
		switch {
		case escaped:
			cur.WriteRune(r)
			escaped = false
			inTok = true
		case r == '\\' && quote != '\'':
			escaped = true
			inTok = true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				cur.WriteRune(r)
			}
			inTok = true
		case r == '\'' || r == '"':
			quote = r
			inTok = true
		case r == ' ' || r == '\t' || r == '\n' || r == '\r':
			if inTok {
				args = append(args, cur.String())
				cur.Reset()
				inTok = false
			}
		default:
			cur.WriteRune(r)
			inTok = true
		}
	}
	if inTok || cur.Len() > 0 {
		args = append(args, cur.String())
	}
	return args
}

// isSafeStandaloneInspectCmd strictly permits read-only diagnostic subcommands for adb/kubectl/aws under non_destructive mode.
func isSafeStandaloneInspectCmd(fields []string) bool {
	if len(fields) < 2 {
		return false
	}
	bin := strings.ToLower(fields[0])
	sub := strings.ToLower(fields[1])
	arg2 := ""
	if len(fields) >= 3 {
		arg2 = strings.ToLower(fields[2])
	}
	arg3 := ""
	if len(fields) >= 4 {
		arg3 = strings.ToLower(fields[3])
	}
	switch bin {
	case "adb":
		if sub != "shell" {
			return false
		}
		if arg2 == "dumpsys" || arg2 == "getprop" {
			return true
		}
		if arg2 == "pm" && arg3 == "list" {
			return true
		}
		if arg2 == "content" && arg3 == "query" {
			return true
		}
		return false
	case "kubectl":
		if sub == "get" || sub == "describe" || sub == "version" {
			return true
		}
		return sub == "auth" && arg2 == "can-i"
	case "aws":
		if sub == "sts" && arg2 == "get-caller-identity" {
			return true
		}
		if sub == "s3" && arg2 == "ls" {
			return true
		}
		if (sub == "iam" || sub == "eks" || sub == "ec2") && (strings.HasPrefix(arg2, "get-") || strings.HasPrefix(arg2, "list-") || strings.HasPrefix(arg2, "describe-")) {
			return true
		}
		return false
	default:
		return false
	}
}

func patchNextActionsForFailure(cls FailureClass, probeURL string) []map[string]any {
	switch cls {
	case FailWAFBlock, FailFingerprintBlock, FailRateLimited:
		return []map[string]any{
			{"tool": "web_burp_send_repeater", "reason": "WAF/rate barrier hit in patch_execute_loop; inspect raw request/response & bypass interactively.", "target": probeURL},
			{"tool": "web_crawl_state_graph", "reason": "Pivot through browser session / alternate endpoint route.", "target": probeURL},
		}
	case FailCSPOrSinkBlocked:
		return []map[string]any{
			{"tool": "web_rscan", "reason": "Strict CSP/sink blocked basic script probe; run browser DOM/CSP gadget validation.", "target": probeURL},
			{"tool": "web_crawl_state_graph", "reason": "Inspect DOM state transitions and client-side sinks.", "target": probeURL},
		}
	case FailContentTypeReject, FailSchemaReject:
		return []map[string]any{
			{"tool": "api_fuzz_start_daemon", "reason": "Server rejected body schema/Content-Type; hand off to grammar-aware APIFuzzBrain.", "target": probeURL},
			{"tool": "cpg_extract_semantic_slice", "reason": "Check exact controller deserialization/validation rules.", "target": probeURL},
		}
	case FailAuthStale, FailRedirectAuthGate:
		return []map[string]any{
			{"tool": "session_login", "reason": "Session/auth gate rejected request; refresh credentials cleanly."},
			{"tool": "web_test_auth_matrix", "reason": "Re-test multi-principal access controls with fresh auth jars.", "target": probeURL},
		}
	case FailOASTBlocked:
		return []map[string]any{
			{"tool": "cpg_extract_semantic_slice", "reason": "OAST channel unavailable/blocked; verify local sink reachability via CPG or timing oracle.", "target": probeURL},
			{"tool": "forge_verify_chain_pov", "reason": "Compose stateful in-band verification steps.", "target": probeURL},
		}
	default:
		return nil
	}
}

// patchExecuteLoop performs Stage 3 Closed-Loop Draft A / Draft B execution routed by tri-state version status.
func (t *ToolSet) patchExecuteLoop() actool.CoreTool {
	return writeTool(
		"patch_execute_loop",
		"【Stage 3 闭环验证与双草案路由执行器】按目标版本状态自动分流（unpatched→Draft A；patched/unknown→Draft B 回归与不完整修复绕过），按 CapabilityProfile(1-20)/StealthMode/ProgramProfile 自动迭代 Attempt→Observe(3xx/Error)→Adapt→Re-Execute，落库验证标记并派发变体意图。",
		obj(map[string]any{
			"target_url":    str("授权目标 URL（须符合任务范围与 ProgramProfile）"),
			"patch_status":  str("目标版本判定：unpatched | patched | unknown（默认 unknown）"),
			"drafts":        map[string]any{"type": "array", "items": map[string]any{"type": "object"}, "description": "来自 patch_draft_exploits 的草案列表（为空时可传 diff_event_id 自动加载）"},
			"diff_event_id": intp("可选：patch_diff_events.id，自动读取 Draft A / Draft B"),
			"insecure":      boolp("是否跳过目标 TLS 校验（默认 true）"),
		}, "target_url"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TargetURL   string         `json:"target_url"`
				PatchStatus string         `json:"patch_status"`
				Drafts      []ExploitDraft `json:"drafts"`
				DiffEventID int64          `json:"diff_event_id"`
				Insecure    *bool          `json:"insecure"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			tgt := strings.TrimSpace(in.TargetURL)
			if tgt == "" {
				return toolError("target_url 必填"), nil
			}
			rel, pErr := t.preflightProgramHTTP(ctx, http.MethodGet, tgt)
			if pErr != nil {
				if t.taskID > 0 {
					GetTaskBlackboard(t.taskID).RecordFailure(FailureClassification{Class: FailScopeBlock, Directive: pErr.Error()})
				}
				return toolError("【范围/ProgramProfile 拦截】" + pErr.Error()), nil
			}
			rel()

			store := getPatchWatchStore(t)
			drafts := in.Drafts
			if len(drafts) == 0 && in.DiffEventID > 0 && store != nil {
				if flist, err := store.ListSemanticFindings(ctx, in.DiffEventID); err == nil {
					for _, f := range flist {
						loaded := false
						if da, ok := decodeSavedPatchDraft(f.DraftA, tgt); ok {
							drafts = append(drafts, da)
							loaded = true
						}
						if dbDraft, ok := decodeSavedPatchDraft(f.DraftB, tgt); ok {
							drafts = append(drafts, dbDraft)
							loaded = true
						}
						if !loaded {
							drafts = append(drafts, buildDraftsFromFinding(f, tgt)...)
						}
					}
				}
			}
			if len(drafts) == 0 {
				return toolError("无可执行草案（请传入 drafts 或有效 diff_event_id）"), nil
			}

			state := PatchState(strings.ToLower(strings.TrimSpace(in.PatchStatus)))
			if state != PatchStateUnpatched && state != PatchStatePatched {
				state = PatchStateUnknown
			}

			// Route drafts deterministically: unpatched runs Draft A then Draft B; patched/unknown prioritize Draft B + behavioral checks
			var ordered []ExploitDraft
			for _, d := range drafts {
				if state == PatchStateUnpatched && d.DraftKind == "A_unpatched" {
					ordered = append(ordered, d)
				} else if state != PatchStateUnpatched && d.DraftKind == "B_regression" {
					ordered = append(ordered, d)
				}
			}
			for _, d := range drafts {
				already := false
				for _, o := range ordered {
					if o.DraftID == d.DraftID {
						already = true
						break
					}
				}
				if !already {
					if state == PatchStateUnpatched || state == PatchStateUnknown || d.FindingKind == "weakened_check" {
						ordered = append(ordered, d)
					}
				}
			}

			insecure := true
			if in.Insecure != nil {
				insecure = *in.Insecure
			}
			mode := t.EffectiveExploitationMode()
			capProf := EffectiveCapabilityProfile(t.taskID)
			client, err := t.buildValidatorHTTPClient(nil, false, insecure, t.scaledExecTimeout(ctx, 18*time.Second))
			if err != nil {
				return toolErrorf("创建受控客户端失败: %v", err), nil
			}
			if store != nil && in.DiffEventID > 0 {
				_ = store.UpdateDiffExecutionState(ctx, in.DiffEventID, "executed", "running")
			}

			var executed []map[string]any
			var nextActions []map[string]any
			seenNextTool := map[string]bool{}
			verifiedMarker := ""
			for _, d := range ordered {
				method := strings.ToUpper(strings.TrimSpace(d.Method))
				if method == "" {
					method = http.MethodGet
				}
				probeURL := strings.TrimSpace(d.TargetRoute)
				isDomainNonHTTP := d.Domain == "android_apk" || d.Domain == "k8s" || d.Domain == "cloud_iac" || d.Domain == "browser_extension"
				isHTTPTarget := strings.HasPrefix(probeURL, "http://") || strings.HasPrefix(probeURL, "https://")
				if !isHTTPTarget && strings.HasPrefix(probeURL, "/") && !isDomainNonHTTP {
					isHTTPTarget = true
				} else if !isHTTPTarget && strings.HasPrefix(probeURL, "/") && isDomainNonHTTP {
					if _, stErr := os.Stat(probeURL); stErr != nil && !filepath.IsAbs(probeURL) {
						isHTTPTarget = true
					}
				}
				if isDomainNonHTTP && (!isHTTPTarget || d.Domain == "browser_extension") {
					tools := recommendedToolsForDomain(d.Domain, d.FindingKind, d.VulnClass)
					for _, rn := range tools {
						if !seenNextTool[rn] {
							seenNextTool[rn] = true
							nextActions = append(nextActions, map[string]any{
								"tool":           rn,
								"draft_id":       d.DraftID,
								"domain":         d.Domain,
								"standalone_cmd": d.StandaloneCmd,
								"reason":         d.Hypothesis,
							})
						}
					}
					if d.Domain == "browser_extension" {
						extItem, extMarker := t.executeExtensionDraftInPatchLoop(ctx, d, tgt, mode, &verifiedMarker)
						if extItem != nil {
							executed = append(executed, extItem)
							if extMarker != "" && verifiedMarker == "" {
								verifiedMarker = extMarker
							}
							continue
						}
					}
					if strings.TrimSpace(d.StandaloneCmd) != "" {
						probeHost := extractHostFromRawURL(tgt)
						var tbDomain *TaskBlackboard
						if t.taskID > 0 {
							tbDomain = GetTaskBlackboard(t.taskID)
						}
						stOut, stStatus, stAdapts := executeStandaloneCmdClosedLoop(ctx, t, mode, probeHost, d.StandaloneCmd, tbDomain)
						item := map[string]any{
							"draft_id":          d.DraftID,
							"domain":            d.Domain,
							"status":            "delegated_domain_tool",
							"target_route":      probeURL,
							"standalone_cmd":    d.StandaloneCmd,
							"standalone_output": stOut,
							"standalone_status": stStatus,
							"recommended_tools": tools,
						}
						if stStatus == "executed" {
							item["status"] = "executed_domain_standalone"
						}
						if len(stAdapts) > 0 {
							item["standalone_adaptations"] = stAdapts
						}
						executed = append(executed, item)
						continue
					}
					executed = append(executed, map[string]any{
						"draft_id":          d.DraftID,
						"domain":            d.Domain,
						"status":            "delegated_domain_tool",
						"target_route":      probeURL,
						"standalone_cmd":    d.StandaloneCmd,
						"recommended_tools": tools,
					})
					continue
				}
				if !strings.HasPrefix(probeURL, "http://") && !strings.HasPrefix(probeURL, "https://") {
					if strings.TrimSpace(tgt) == "" {
						executed = append(executed, map[string]any{"draft_id": d.DraftID, "status": "skipped_no_http_target", "target_route": probeURL})
						continue
					}
					probeURL = strings.TrimRight(tgt, "/") + "/" + strings.TrimLeft(probeURL, "/")
				}
				if (t.dryRun || mode == db.ExploitationModeDryRun) && !isSafeHTTPMethod(method) {
					executed = append(executed, map[string]any{
						"draft_id":          d.DraftID,
						"status":            "skipped_dry_run",
						"method":            method,
						"target_url":        probeURL,
						"exploitation_mode": mode,
					})
					continue
				}
				if mode == db.ExploitationModeNonDestructive && !isSafeHTTPMethod(method) && reDestructivePath.MatchString(probeURL) {
					executed = append(executed, map[string]any{
						"draft_id":          d.DraftID,
						"status":            "skipped_non_destructive",
						"method":            method,
						"target_url":        probeURL,
						"exploitation_mode": mode,
						"reason":            "blocked mutating request to destructive route under non_destructive mode",
					})
					continue
				}
				relSlot, sErr := t.preflightProgramHTTP(ctx, method, probeURL)
				if sErr != nil {
					executed = append(executed, map[string]any{"draft_id": d.DraftID, "status": "scope_blocked", "error": sErr.Error()})
					continue
				}
				// Release immediately so buildValidatorHTTPClient paces each individual probe request cleanly without starving workers.
				relSlot()

				spec := validators.TargetSpec{
					Method:         method,
					ParamIn:        d.ParamIn,
					CustomPayloads: d.Payloads,
				}
				ApplyCapabilityToTargetSpec(&spec, capProf)
				probeHost := extractHostFromRawURL(probeURL)
				var tb *TaskBlackboard
				if t.taskID > 0 {
					tb = GetTaskBlackboard(t.taskID)
					intel := tb.QueryHostIntelligence(probeHost, probeURL)
					for _, wb := range intel.WinningBypasses {
						if wb.Technique != "" {
							spec.WarmPayloads = append(spec.WarmPayloads, wb.Technique)
						}
					}
					spec.WAFVendor = intel.KnownWAF
				}

				prereqBaseline, prereqStages := t.executeDraftPrereqSteps(ctx, client, mode, probeURL, d.PrereqSteps, &spec)

				runDraftAt := func(targetU string, activeSpec validators.TargetSpec, tok string) *validators.Result {
					switch strings.ToLower(strings.TrimSpace(d.VulnClass)) {
					case "rce":
						return validators.RunRCE(ctx, client, targetU, d.Param, tok, activeSpec)
					case "sqli":
						return validators.RunSQLi(ctx, client, targetU, d.Param, tok, activeSpec)
					case "xss":
						return validators.RunXSS(ctx, client, targetU, d.Param, tok, validators.XSSOptions{
							Browser:  true,
							ProxyURL: t.egressProxy,
							Spec:     &activeSpec,
						})
					case "ssti":
						return validators.RunSSTI(ctx, client, targetU, d.Param, tok, activeSpec)
					case "traversal":
						return validators.RunTraversal(ctx, client, targetU, d.Param, tok, activeSpec)
					case "ssrf":
						oob, cleanup := t.buildValidatorOOB("pw-ssrf-"+tok, tok, 6)
						if cleanup != nil {
							defer cleanup()
						}
						oob.Spec = &activeSpec
						return validators.RunSSRF(ctx, client, targetU, d.Param, tok, oob)
					case "deserialization":
						oob, cleanup := t.buildValidatorOOB("pw-deser-"+tok, tok, 6)
						if cleanup != nil {
							defer cleanup()
						}
						oob.Spec = &activeSpec
						return validators.RunDeserialization(ctx, client, targetU, d.Param, tok, oob, activeSpec)
					case "xxe":
						oob, cleanup := t.buildValidatorOOB("pw-xxe-"+tok, tok, 6)
						if cleanup != nil {
							defer cleanup()
						}
						oob.Spec = &activeSpec
						return validators.RunXXE(ctx, client, targetU, d.Param, tok, oob, activeSpec)
					case "crlf":
						return validators.RunHTTPDesyncCRLF(ctx, client, targetU, d.Param, tok, activeSpec)
					case "open_redirect":
						return validators.RunOpenRedirect(ctx, client, targetU, d.Param, tok, activeSpec)
					case "cors":
						return validators.RunCORS(ctx, client, targetU, d.Param, tok, activeSpec)
					case "prototype_pollution":
						return validators.RunPrototypePollution(ctx, client, targetU, d.Param, tok, activeSpec)
					default:
						return validators.RunAuthBypass(ctx, client, targetU, d.Param, tok, activeSpec)
					}
				}

				var adaptedStages []string
				adaptedStages = append(adaptedStages, prereqStages...)
				runDraftOnce := func(tok string) *validators.Result {
					baseRes := runDraftAt(probeURL, spec, tok)
					if baseRes != nil && baseRes.Verdict == validators.VerdictPass {
						return baseRes
					}
					if len(d.HeaderMutations) > 0 {
						hdrSpec := cloneTargetSpecWithHeaders(spec, d.HeaderMutations)
						if hRes := runDraftAt(probeURL, hdrSpec, tok); hRes != nil && hRes.Verdict == validators.VerdictPass {
							adaptedStages = append(adaptedStages, "header_mutations")
							return hRes
						}
					}
					for idx, pm := range d.PathMutations {
						if idx >= 8 || ctx.Err() != nil {
							break
						}
						mutURL := resolvePathMutationURL(probeURL, pm)
						if mutURL == "" || mutURL == probeURL {
							continue
						}
						relMut, mErr := t.preflightProgramHTTP(ctx, method, mutURL)
						if mErr != nil {
							continue
						}
						relMut()
						if mRes := runDraftAt(mutURL, spec, tok); mRes != nil && mRes.Verdict == validators.VerdictPass {
							probeURL = mutURL
							adaptedStages = append(adaptedStages, "path_mutation:"+pm)
							return mRes
						}
						if len(d.HeaderMutations) > 0 {
							hdrSpec := cloneTargetSpecWithHeaders(spec, d.HeaderMutations)
							if mhRes := runDraftAt(mutURL, hdrSpec, tok); mhRes != nil && mhRes.Verdict == validators.VerdictPass {
								probeURL = mutURL
								adaptedStages = append(adaptedStages, "path_header_mutation:"+pm)
								return mhRes
							}
						}
					}
					if strings.TrimSpace(d.SuccessCriteria) != "" {
						if scRes, scMutURL, scStage := t.evaluateDraftSuccessCriteria(ctx, client, method, probeURL, d, spec, prereqBaseline, tok); scRes != nil && scRes.Verdict == validators.VerdictPass {
							if scMutURL != "" {
								probeURL = scMutURL
							}
							if scStage != "" {
								adaptedStages = append(adaptedStages, scStage)
							}
							return scRes
						}
					}
					return baseRes
				}

				unlimitedOuter := capProf.IsKnobUnlimited(capProf.PatchOuterWaves)
				maxOuterWaves := capProf.PatchOuterWaves
				if !unlimitedOuter && maxOuterWaves <= 0 {
					maxOuterWaves = 2
					if capProf.ValidatorWAFWaves >= 6 {
						maxOuterWaves = 4
					} else if capProf.ValidatorWAFWaves >= 3 {
						maxOuterWaves = 3
					}
				}
				stallCutoff := capProf.Protection.UnlimitedStallCutoff
				if stallCutoff <= 0 {
					stallCutoff = 4
				}
				var res *validators.Result
				var lastFailClass FailureClass
				var lastAdaptiveFailClass FailureClass
				zeroProgressStreak := 0
				prevFailSig := ""
				for wave := 0; unlimitedOuter || wave < maxOuterWaves; wave++ {
					if ctx.Err() != nil || IsHostAuthLocked(t.taskID, probeHost) {
						break
					}
					tok := validators.NewToken()
					res = runDraftOnce(tok)
					if res == nil || res.Verdict == validators.VerdictPass {
						lastFailClass = FailNone
						if res != nil && res.Verdict == validators.VerdictPass && probeHost != "" {
							RecordTargetGuardSuccess(t.taskID, probeHost)
						}
						break
					}
					var detailBuf strings.Builder
					if res.Note != "" {
						detailBuf.WriteString(res.Note)
					}
					for _, pr := range res.Probes {
						if !pr.Hit && strings.TrimSpace(pr.Detail) != "" {
							detailBuf.WriteString(" | " + pr.Detail)
						}
					}
					fcStatus := 0
					var fcHeaders map[string]string
					if res.RateLimited {
						fcStatus = http.StatusTooManyRequests
					} else if res.WAFBlocked {
						fcStatus = http.StatusForbidden
					}
					if res.BlockingLayer == "strict_csp" {
						detailBuf.WriteString(" | content-security-policy: strict_csp")
					}
					// When the validator result has no explicit WAF/rate/CSP telemetry, probe the endpoint
					// directly without following redirects so HTTP 401/415/302/400 status & body contract
					// failures still drive closed-loop adaptation (auth refresh, content-type pivot, etc.).
					if fcStatus == 0 && res.BlockingLayer == "" && client != nil {
						var reqBody io.Reader
						if method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch {
							if strings.TrimSpace(spec.BaseBody) != "" {
								reqBody = strings.NewReader(spec.BaseBody)
							} else if strings.EqualFold(spec.ParamIn, "json") || strings.EqualFold(spec.PreferredContentType, "application/json") {
								reqBody = strings.NewReader(`{}`)
							}
						}
						if diagReq, derr := http.NewRequestWithContext(ctx, method, probeURL, reqBody); derr == nil {
							for hk, hv := range spec.Headers {
								if strings.EqualFold(hk, "Host") {
									diagReq.Host = hv
								} else {
									diagReq.Header.Set(hk, hv)
								}
							}
							if ct := strings.TrimSpace(spec.PreferredContentType); ct != "" {
								diagReq.Header.Set("Content-Type", ct)
							} else if reqBody != nil && diagReq.Header.Get("Content-Type") == "" {
								diagReq.Header.Set("Content-Type", "application/json")
							}
							noRedirCli := *client
							noRedirCli.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
							if diagResp, derr := noRedirCli.Do(diagReq); derr == nil {
								fcStatus = diagResp.StatusCode
								fcHeaders = map[string]string{
									"Location":         diagResp.Header.Get("Location"),
									"Content-Type":     diagResp.Header.Get("Content-Type"),
									"Retry-After":      diagResp.Header.Get("Retry-After"),
									"WWW-Authenticate": diagResp.Header.Get("WWW-Authenticate"),
								}
								if b, rerr := io.ReadAll(io.LimitReader(diagResp.Body, 4096)); rerr == nil && len(b) > 0 {
									if detailBuf.Len() > 0 {
										detailBuf.WriteString(" | ")
									}
									detailBuf.Write(b)
								}
								_ = diagResp.Body.Close()
							}
						}
					}
					fc := ClassifyFailureCatchAll(fcStatus, fcHeaders, detailBuf.String(), res.WAFBlocked || res.RateLimited || detailBuf.Len() > 0 || fcStatus >= 300)
					if res.RateLimited {
						fc.Class = FailRateLimited
						if sec := int(res.RetryAfterMs / 1000); sec > fc.RetryAfterSec {
							fc.RetryAfterSec = sec
						}
					} else if res.BlockingLayer == "strict_csp" {
						fc.Class = FailCSPOrSinkBlocked
					} else if res.WAFBlocked && (fc.Class == FailNone || fc.Class == FailUnclassifiedBarrier) {
						fc.Class = FailWAFBlock
					}
					lastFailClass = fc.Class
					if fc.Class != FailNone {
						lastAdaptiveFailClass = fc.Class
					}
					if probeHost != "" && (fcStatus == 403 || fcStatus == 406 || fcStatus == 429 || fcStatus == 503 || fc.Class == FailRateLimited || fc.Class == FailWAFBlock || fc.Class == FailFingerprintBlock) {
						RecordTargetGuardSignal(t.taskID, probeHost, fcStatus, fc.Class, fc.RetryAfterSec, detailBuf.String())
					}
					failSig := fmt.Sprintf("%s:%d:%s:%d:%s", fc.Class, fcStatus, fc.WAFVendor, len(detailBuf.String()), res.BlockingLayer)
					if failSig == prevFailSig {
						zeroProgressStreak++
					} else {
						prevFailSig = failSig
						zeroProgressStreak = 0
					}
					if tb != nil && fc.Class != FailNone {
						tb.RecordFailure(fc)
					}
					// Stage 4 Closed-Loop Adaptation before re-execution
					doneOuter := false
					var blockedToks []string
					var survBuf strings.Builder
					if spec.SurvivingChars != "" {
						survBuf.WriteString(spec.SurvivingChars)
					}
					for _, st := range res.SurvivingTokens {
						if !strings.Contains(survBuf.String(), st) {
							survBuf.WriteString(st)
						}
					}
					if tb != nil {
						intel := tb.QueryHostIntelligence(probeHost, probeURL)
						for _, sv := range intel.SuppressedVectors {
							if strings.HasPrefix(sv, "blocked_token:") {
								blockedToks = append(blockedToks, strings.TrimPrefix(sv, "blocked_token:"))
							} else if strings.HasPrefix(sv, "surviving_chars:") {
								sc := strings.TrimPrefix(sv, "surviving_chars:")
								if !strings.Contains(survBuf.String(), sc) {
									survBuf.WriteString(sc)
								}
							}
						}
						for _, wb := range intel.WinningBypasses {
							if wb.Encoding != "" && !strings.Contains(survBuf.String(), wb.Encoding) {
								if survBuf.Len() > 0 {
									survBuf.WriteByte(' ')
								}
								survBuf.WriteString(wb.Encoding)
							}
						}
					}
					survChars := survBuf.String()
					if survChars != "" {
						spec.SurvivingChars = survChars
					}
					switch fc.Class {
					case FailHumanChallenge:
						if clr := t.maybeTriggerHumanClearance(ctx, probeURL, fcStatus, fc, true); clr != nil && clr.Resolved {
							if rt := t.CRSRuntime(); rt != nil {
								if spec.Headers == nil {
									spec.Headers = make(map[string]string)
								}
								for _, art := range rt.PeekAuthArtifacts() {
									if strings.TrimSpace(art.Value) == "" {
										continue
									}
									hdrName := strings.TrimSpace(art.Header)
									if hdrName == "" && art.Kind == "cookie" {
										hdrName = "Cookie"
									}
									if hdrName != "" {
										spec.Headers[hdrName] = art.Value
									}
								}
							}
							adaptedStages = append(adaptedStages, "human_browser_clearance")
						} else {
							doneOuter = true
						}
					case FailRedirectAuthGate, FailAuthStale:
						checkpointAuthMu.RLock()
						h := checkpointAuthRefreshHook
						checkpointAuthMu.RUnlock()
						if h != nil && t.taskID > 0 {
							_ = h(ctx, t.taskID)
						}
						if rt := t.CRSRuntime(); rt != nil {
							if spec.Headers == nil {
								spec.Headers = make(map[string]string)
							}
							for _, art := range rt.PeekAuthArtifacts() {
								if strings.TrimSpace(art.Value) == "" {
									continue
								}
								hdrName := strings.TrimSpace(art.Header)
								if hdrName == "" && art.Kind == "cookie" {
									hdrName = "Cookie"
								}
								if hdrName != "" && spec.Headers[hdrName] == "" {
									spec.Headers[hdrName] = art.Value
								}
							}
						}
						adaptedStages = append(adaptedStages, "auth_refresh_in_loop")
					case FailRedirectMethodDrop:
						if spec.Method == http.MethodPost {
							spec.ParamIn = "query"
						}
						adaptedStages = append(adaptedStages, "redirect_param_pivot")
					case FailContentTypeReject, FailSchemaReject:
						if spec.Headers == nil {
							spec.Headers = make(map[string]string)
						}
						switch strings.ToLower(strings.TrimSpace(spec.ParamIn)) {
						case "json":
							spec.ParamIn = "form"
							spec.Headers["Content-Type"] = "application/x-www-form-urlencoded"
						case "form":
							spec.ParamIn = "query"
							delete(spec.Headers, "Content-Type")
						default:
							spec.ParamIn = "json"
							spec.Headers["Content-Type"] = "application/json"
						}
						adaptedStages = append(adaptedStages, "content_type_schema_pivot")
					case FailSQLOrTemplateSyntax:
						for _, ac := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
							VulnClass:      d.VulnClass,
							WAFVendor:      spec.WAFVendor,
							Nonce:          validators.NewToken(),
							BaseValue:      "1",
							TargetHost:     probeHost,
							BlockedTokens:  blockedToks,
							SurvivingChars: survChars,
						}) {
							if ac.ConstraintsMet {
								spec.WarmPayloads = append(spec.WarmPayloads, ac.Payload)
							}
						}
						adaptedStages = append(adaptedStages, "syntax_dialect_mutation")
					case FailCSPOrSinkBlocked, FailOASTBlocked:
						if spec.Headers == nil {
							spec.Headers = make(map[string]string)
						}
						if spec.Headers["Accept"] == "" {
							spec.Headers["Accept"] = "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8"
						}
						for _, ac := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
							VulnClass:      d.VulnClass,
							WAFVendor:      spec.WAFVendor,
							Nonce:          validators.NewToken(),
							BaseValue:      "1",
							TargetHost:     probeHost,
							BlockedTokens:  blockedToks,
							SurvivingChars: survChars,
						}) {
							if ac.ConstraintsMet {
								spec.WarmPayloads = append(spec.WarmPayloads, ac.Payload)
							}
						}
						adaptedStages = append(adaptedStages, "oracle_channel_pivot")
					case FailWAFBlock, FailRateLimited, FailFingerprintBlock:
						_ = WaitTargetGuard(ctx, t.taskID, probeURL)
						if t.taskID > 0 {
							_ = triggerEgressRotate(t.taskID, probeHost, string(fc.Class))
							_ = opsec.RotateTargetProfile(t.taskID, probeHost)
						}
						if oracleNote, adapted := adaptSpecWithDifferentialOracleWithCap(ctx, client, probeURL, d.Param, d.VulnClass, spec.WAFVendor, mode, t.taskID, capProf, &spec, tb); adapted {
							adaptedStages = append(adaptedStages, "diff_oracle_"+oracleNote)
						} else {
							for _, ac := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
								VulnClass:      d.VulnClass,
								WAFVendor:      spec.WAFVendor,
								Nonce:          validators.NewToken(),
								BaseValue:      "1",
								TargetHost:     probeHost,
								BlockedTokens:  blockedToks,
								SurvivingChars: survChars,
							}) {
								if ac.ConstraintsMet {
									spec.WarmPayloads = append(spec.WarmPayloads, ac.Payload)
								}
							}
							adaptedStages = append(adaptedStages, "egress_opsec_waf_mutation")
						}
						if tb != nil && (len(adaptedStages) > 0 || len(spec.WarmPayloads) > 0) {
							tb.RecordAttemptOutcome(AttemptOutcome{
								Host:            probeHost,
								WAFVendor:       spec.WAFVendor,
								EndpointPattern: probeURL,
								ToolName:        "patch_execute_loop",
								Class:           fc.Class,
								Success:         false,
								Technique:       strings.Join(adaptedStages, "->"),
								Directive:       fc.Directive,
							})
						}
					default:
						// No specific Stage 4 failure signal left to adapt on -> exit loop early cleanly.
						doneOuter = true
					}
					if doneOuter || (unlimitedOuter && zeroProgressStreak >= stallCutoff) {
						break
					}
				}

				verdictStr := "fail"
				marker := ""
				if res != nil {
					verdictStr = string(res.Verdict)
					if res.Verdict == validators.VerdictPass {
						marker = MintValidationMarkerWithNonce(t.taskID, "validate", res.Token)
						if verifiedMarker == "" {
							verifiedMarker = marker
						}
						if tb != nil && len(adaptedStages) > 0 {
							ctHeader := spec.Headers["Content-Type"]
							var hdrTrick string
							for hk, hv := range spec.Headers {
								if !strings.EqualFold(hk, "Content-Type") {
									hdrTrick = hk + ": " + hv
									break
								}
							}
							creditClass := lastAdaptiveFailClass
							if creditClass == FailNone || creditClass == "" {
								creditClass = FailWAFBlock
							}
							tb.RecordAttemptOutcome(AttemptOutcome{
								Host:            probeHost,
								WAFVendor:       spec.WAFVendor,
								EndpointPattern: probeURL,
								ToolName:        "patch_execute_loop",
								Class:           creditClass,
								Success:         true,
								Technique:       strings.Join(adaptedStages, " -> "),
								ContentType:     ctHeader,
								HeaderTrick:     hdrTrick,
							})
							tb.ClearInnerExhaustion(probeHost)
						}
						var assetIDs []int64
						var primaryAssetID int64
						if t.as != nil && strings.TrimSpace(probeURL) != "" {
							if aid, aerr := t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
								URL:    probeURL,
								TaskID: t.taskID,
							}); aerr == nil && aid > 0 {
								primaryAssetID = aid
								assetIDs = []int64{aid}
							}
						}
						t.persistPrimitive(primaryAssetID, Primitive{
							Class:      normalizePrimitiveClass(d.VulnClass),
							Name:       fmt.Sprintf("Patch Execute Verified (%s): %s", d.DraftKind, d.SymbolName),
							Confidence: "verified",
							SourceNode: t.ownerNode,
							AssetID:    primaryAssetID,
							Yields:     []Capability{{Type: "VALIDATED_VULN", Key: strings.ToUpper(d.VulnClass), Value: marker}},
							Context:    map[string]any{"draft_id": d.DraftID, "url": probeURL, "marker": marker, "adaptations": adaptedStages},
						}, true)
						var findingNodeID int64
						if t.ts != nil && t.taskID > 0 {
							sev := "high"
							if rec, ferr := t.ts.RecordFinding(ctx, db.RecordFindingInput{
								TaskID:        t.taskID,
								ExplorationID: t.ts.ID(),
								IntentID:      t.ownerNode,
								VulnClass:     d.VulnClass,
								Name:          fmt.Sprintf("Patch Watch Verified (%s): %s", d.DraftKind, d.SymbolName),
								Severity:      sev,
								Summary:       d.Hypothesis,
								Evidence:      fmt.Sprintf("Verified %s on %s [%s] marker=%s", d.VulnClass, probeURL, d.Param, marker),
								AssetIDs:      assetIDs,
								RootCauseKey:  "patch_watch:" + d.DraftID,
								Endpoint:      probeURL,
								HTTPMethod:    method,
								Parameter:     d.Param,
								Worker:        t.worker,
							}); ferr == nil && rec != nil {
								findingNodeID = rec.NodeID
							}
						}
						_, _ = DispatchVariantIntents(t, d.VulnClass, "high", marker, findingNodeID, t.ownerNode, assetIDs)
					} else {
						if lastFailClass != FailNone {
							for _, na := range patchNextActionsForFailure(lastFailClass, probeURL) {
								tName, _ := na["tool"].(string)
								if tName != "" && !seenNextTool[tName] {
									seenNextTool[tName] = true
									nextActions = append(nextActions, na)
								}
							}
						}
						if tb != nil && (res.WAFBlocked || res.RateLimited) {
							cls := FailWAFBlock
							if res.RateLimited {
								cls = FailRateLimited
							}
							tb.RecordInnerExhaustion(probeHost, string(cls))
							tb.RecordFailure(FailureClassification{
								Class:     cls,
								Directive: fmt.Sprintf("patch_execute_loop draft %s blocked after %d waves; pivot orthogonally.", d.DraftID, len(adaptedStages)+1),
							})
						}
					}
				}
				standaloneOut := ""
				standaloneStatus := ""
				var standaloneAdaptations []string
				if strings.TrimSpace(d.StandaloneCmd) != "" {
					standaloneOut, standaloneStatus, standaloneAdaptations = executeStandaloneCmdClosedLoop(
						ctx, t, mode, probeHost, d.StandaloneCmd, tb,
					)
				}
				execItem := map[string]any{
					"draft_id":          d.DraftID,
					"draft_kind":        d.DraftKind,
					"target_url":        probeURL,
					"vuln_class":        d.VulnClass,
					"verdict":           verdictStr,
					"marker":            marker,
					"exploitation_mode": mode,
					"adapted_stages":    adaptedStages,
					"standalone_output": standaloneOut,
				}
				if len(standaloneAdaptations) > 0 {
					execItem["standalone_adaptations"] = standaloneAdaptations
				}
				if standaloneStatus != "" {
					execItem["standalone_status"] = standaloneStatus
				}
				if lastFailClass != FailNone {
					execItem["failure_class"] = string(lastFailClass)
				}
				executed = append(executed, execItem)
			}

			if store != nil {
				if in.DiffEventID > 0 {
					execState := "completed_unconfirmed"
					if verifiedMarker != "" {
						execState = "completed_confirmed"
					}
					_ = store.UpdateDiffExecutionState(ctx, in.DiffEventID, "executed", execState)
				}
				_ = store.UpsertTargetStatus(ctx, db.PatchTargetStatus{
					TaskID:         t.taskID,
					DiffEventID:    in.DiffEventID,
					TargetURL:      tgt,
					PatchStatus:    string(state),
					RouteDecision:  fmt.Sprintf("executed_%d_drafts", len(executed)),
					Evidence:       map[string]any{"exploitation_mode": mode, "executions": executed, "next_actions": nextActions},
					VerifiedMarker: verifiedMarker,
				})
			}

			resPayload := map[string]any{
				"status":            "completed",
				"patch_status":      string(state),
				"exploitation_mode": mode,
				"executions":        executed,
				"verified_marker":   verifiedMarker,
			}
			if len(nextActions) > 0 {
				resPayload["next_actions"] = nextActions
			}
			return jsonResult(resPayload)
		},
	)
}

// adaptSpecWithDifferentialOracle runs a differential token/transport probe grid against
// a WAF-blocked URL and feeds surviving encodings, headers, and alternate transports into TargetSpec.
func adaptSpecWithDifferentialOracle(ctx context.Context, client *http.Client, probeURL, param, vulnClass, wafVendor, mode string, spec *validators.TargetSpec, tb *TaskBlackboard) (string, bool) {
	return adaptSpecWithDifferentialOracleWithCap(ctx, client, probeURL, param, vulnClass, wafVendor, mode, 0, EffectiveCapabilityProfile(0), spec, tb)
}

func adaptSpecWithDifferentialOracleWithCap(ctx context.Context, client *http.Client, probeURL, param, vulnClass, wafVendor, mode string, taskID int64, capProf db.CapabilityProfile, spec *validators.TargetSpec, tb *TaskBlackboard) (string, bool) {
	if client == nil || spec == nil || strings.TrimSpace(probeURL) == "" {
		return "", false
	}
	if param == "" {
		param = "q"
	}
	nonce := validators.NewToken()
	if len(nonce) > 6 {
		nonce = nonce[:6]
	}
	probes := payload.BuildDifferentialProbeSet("web", vulnClass, "1", nonce)
	probeLimit := capProf.PatchOracleProbes
	if !capProf.IsKnobUnlimited(probeLimit) {
		if probeLimit <= 0 {
			probeLimit = 6
		}
		if len(probes) > probeLimit {
			probes = probes[:probeLimit]
		}
	}
	var results []payload.ProbeResult
	for _, dp := range probes {
		if ctx.Err() != nil {
			break
		}
		m := strings.ToUpper(strings.TrimSpace(dp.Method))
		if m == "" {
			m = http.MethodGet
		}
		if mode == db.ExploitationModeDryRun && m != http.MethodGet && m != http.MethodHead && m != http.MethodOptions {
			continue
		}
		reqURL := probeURL
		var reqBody io.Reader
		if dp.ParamIn == "form" {
			vals := url.Values{}
			vals.Set(param, dp.Payload)
			reqBody = strings.NewReader(vals.Encode())
		} else if dp.ParamIn == "json" {
			jb, _ := json.Marshal(map[string]any{param: dp.Payload})
			reqBody = strings.NewReader(string(jb))
		} else if u, perr := url.Parse(probeURL); perr == nil && u != nil {
			q := u.Query()
			q.Set(param, dp.Payload)
			u.RawQuery = q.Encode()
			reqURL = u.String()
		}
		req, rErr := http.NewRequestWithContext(ctx, m, reqURL, reqBody)
		if rErr != nil {
			continue
		}
		for hk, hv := range spec.Headers {
			if hk != "" {
				req.Header.Set(hk, hv)
			}
		}
		for hk, hv := range dp.Headers {
			req.Header.Set(hk, hv)
		}
		if dp.ContentType != "" {
			req.Header.Set("Content-Type", dp.ContentType)
		}
		resp, doErr := client.Do(req)
		if doErr != nil || resp == nil {
			continue
		}
		rawB, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()
		bodyS := string(rawB)
		clsRes := ClassifyFailure(resp.StatusCode, nil, bodyS)
		if taskID > 0 {
			if resp.StatusCode == 403 || resp.StatusCode == 406 || resp.StatusCode == 429 || resp.StatusCode == 503 || clsRes.Class == FailRateLimited || clsRes.Class == FailWAFBlock || clsRes.Class == FailFingerprintBlock {
				RecordTargetGuardSignal(taskID, probeURL, resp.StatusCode, clsRes.Class, clsRes.RetryAfterSec, bodyS)
			} else if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				RecordTargetGuardSuccess(taskID, probeURL)
			}
		}
		results = append(results, payload.ProbeResult{
			Probe:        dp,
			StatusCode:   resp.StatusCode,
			BodyLen:      len(bodyS),
			ReflectedRaw: strings.Contains(bodyS, nonce),
			BlockedByWAF: clsRes.Class == FailWAFBlock || clsRes.Class == FailFingerprintBlock || payload.IsLikelyWAFBlock(resp.StatusCode, bodyS),
			WAFVendor:    clsRes.WAFVendor,
			BodySnippet:  bodyS,
		})
	}
	if len(results) == 0 {
		return "", false
	}
	var baseline payload.ProbeResult
	for _, r := range results {
		if r.Probe.Layer == "baseline" || r.Probe.ID == "base" {
			baseline = r
			break
		}
	}
	rep := payload.AnalyzeBypassResponses("web", vulnClass, baseline, results, spec.ObservedCSP)
	if rep.WinningContentType != "" {
		spec.PreferredContentType = rep.WinningContentType
	}
	if strings.Contains(rep.WinningHeaderTrick, "X-HTTP-Method-Override:") {
		_, ov, _ := strings.Cut(rep.WinningHeaderTrick, ":")
		spec.PreferredMethodOverride = strings.TrimSpace(ov)
	}
	for _, rc := range rep.RecommendedPayloads {
		if rc.Payload != "" {
			spec.WarmPayloads = append(spec.WarmPayloads, rc.Payload)
		}
	}
	if tb != nil && rep.BypassDiscovered {
		tb.RecordBreakthrough(extractHostFromRawURL(probeURL), wafVendor, probeURL, "patch_execute_loop", rep.WinningTechnique, rep.WinningEncoding, rep.WinningContentType, rep.WinningHeaderTrick, "", "")
	}
	if len(rep.RecommendedPayloads) == 0 && !rep.BypassDiscovered {
		return "", false
	}
	note := rep.WinningTechnique
	if note == "" {
		note = "surviving_tokens"
	}
	return note, true
}

// executeStandaloneCmdClosedLoop executes allowed aws/kubectl/adb verification commands with
// Attempt -> Observe Error -> Adapt -> Re-Execute bounded recovery across Cloud/K8s/Android.
func executeStandaloneCmdClosedLoop(ctx context.Context, t *ToolSet, mode, probeHost, cmdLine string, tb *TaskBlackboard) (string, string, []string) {
	if t.dryRun || mode == db.ExploitationModeDryRun || t.ResolvePostExPosture() == PostExBlockedDryRun {
		return "", "skipped_dry_run", nil
	}
	var partsOut []string
	var adaptations []string
	status := ""
	for _, seg := range strings.Split(cmdLine, "&&") {
		fields := splitQuotedArgs(seg)
		if len(fields) == 0 {
			continue
		}
		bin := strings.ToLower(fields[0])
		if bin != "adb" && bin != "kubectl" && bin != "aws" {
			continue
		}
		if mode == db.ExploitationModeNonDestructive && !isSafeStandaloneInspectCmd(fields) {
			partsOut = append(partsOut, fmt.Sprintf("[skipped_non_destructive] mutating standalone command %q requires maximum_destructive mode", strings.TrimSpace(seg)))
			status = "partially_skipped_non_destructive"
			continue
		}
		runner := sandbox.ActiveRunner()
		binPath := fields[0]
		if !runner.IsRemote() {
			lp, lerr := exec.LookPath(fields[0])
			if lerr != nil || lp == "" {
				continue
			}
			binPath = lp
		}
		var extraEnv []string
		if bin == "adb" {
			extraEnv = AndroidLabExecEnv(CurrentAndroidLabConfig())
		}
		sRes, sErr := runner.Exec(ctx, sandbox.ExecRequest{
			Program:    binPath,
			Args:       fields[1:],
			WorkingDir: t.runDir,
			Env:        extraEnv,
			Timeout:    t.scaledExecTimeout(ctx, 20*time.Second),
		})
		outText := ""
		if sRes != nil {
			outText = sRes.Output
		}
		failed := sErr != nil || (sRes != nil && sRes.ExitCode != 0)
		if failed {
			nextAdaptation := func(curOut string, tried map[string]bool) ([]string, string) {
				low := strings.ToLower(curOut)
				type cand struct {
					args []string
					note string
				}
				var ladder []cand
				switch bin {
				case "aws":
					if strings.Contains(low, "expiredtoken") || strings.Contains(low, "accessdenied") || strings.Contains(low, "could not connect") {
						ladder = append(ladder, cand{[]string{"sts", "get-caller-identity", "--output", "json"}, "aws_sts_identity_fallback"})
					}
					ladder = append(ladder,
						cand{[]string{"sts", "get-caller-identity", "--output", "json"}, "aws_sts_identity_fallback"},
						cand{[]string{"iam", "get-user", "--output", "json"}, "aws_iam_get_user_fallback"},
						cand{[]string{"s3", "ls"}, "aws_s3_ls_fallback"},
					)
				case "kubectl":
					if strings.Contains(low, "forbidden") || strings.Contains(low, "unauthorized") || strings.Contains(low, "x509") {
						ladder = append(ladder, cand{[]string{"auth", "can-i", "--list"}, "kubectl_can_i_fallback"})
					}
					ladder = append(ladder,
						cand{[]string{"auth", "can-i", "--list"}, "kubectl_can_i_fallback"},
						cand{[]string{"version", "--output=json"}, "kubectl_version_fallback"},
						cand{[]string{"get", "namespaces", "-o", "json"}, "kubectl_namespaces_fallback"},
					)
				case "adb":
					pkg := ""
					for _, f := range fields {
						if strings.Contains(f, ".") && !strings.Contains(f, "/") && !strings.HasPrefix(f, "content://") {
							pkg = f
							break
						}
					}
					if pkg != "" && (strings.Contains(low, "securityexception") || strings.Contains(low, "permission denial")) {
						ladder = append(ladder, cand{[]string{"shell", "dumpsys", "package", pkg}, "adb_dumpsys_surface_fallback"})
					}
					if pkg != "" {
						ladder = append(ladder, cand{[]string{"shell", "dumpsys", "package", pkg}, "adb_dumpsys_surface_fallback"})
					}
					ladder = append(ladder,
						cand{[]string{"shell", "pm", "list", "packages"}, "adb_pm_list_fallback"},
						cand{[]string{"get-state"}, "adb_get_state_fallback"},
					)
				}
				for _, c := range ladder {
					if !tried[c.note] {
						return c.args, c.note
					}
				}
				return nil, ""
			}

			triedAdapts := map[string]bool{}
			capProf := EffectiveCapabilityProfile(t.taskID)
			unlimitedCLI := capProf.IsKnobUnlimited(capProf.CLIEvasiveRetries)
			maxCLIRetries := capProf.CLIEvasiveRetries
			if !unlimitedCLI && maxCLIRetries <= 0 {
				maxCLIRetries = 1
			}
			for cliAttempt := 0; unlimitedCLI || cliAttempt < maxCLIRetries; cliAttempt++ {
				if ctx.Err() != nil {
					break
				}
				adaptedArgs, adaptNote := nextAdaptation(outText, triedAdapts)
				if len(adaptedArgs) == 0 || adaptNote == "" {
					break
				}
				triedAdapts[adaptNote] = true
				adaptations = append(adaptations, adaptNote)
				fcFail := ClassifyFailureCatchAll(0, nil, outText, true)
				RecordTargetGuardSignal(t.taskID, probeHost, 0, fcFail.Class, fcFail.RetryAfterSec, outText)
				if tb != nil {
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:      probeHost,
						ToolName:  "patch_execute_loop_" + bin,
						Class:     fcFail.Class,
						Success:   false,
						Technique: strings.Join(fields, " "),
					})
				}
				if sRes2, sErr2 := runner.Exec(ctx, sandbox.ExecRequest{
					Program:    binPath,
					Args:       adaptedArgs,
					WorkingDir: t.runDir,
					Env:        extraEnv,
					Timeout:    t.scaledExecTimeout(ctx, 20*time.Second),
				}); sRes2 != nil && (sErr2 == nil || sRes2.Output != "") {
					outText += "\n[adapted:" + adaptNote + "]\n" + sRes2.Output
					if sErr2 == nil && sRes2.ExitCode == 0 {
						RecordTargetGuardSuccess(t.taskID, probeHost)
						if tb != nil {
							tb.RecordAttemptOutcome(AttemptOutcome{
								Host:      probeHost,
								ToolName:  "patch_execute_loop_" + bin,
								Success:   true,
								Technique: adaptNote,
							})
						}
						break
					}
				}
			}
		}
		if outText != "" {
			partsOut = append(partsOut, outText)
		}
	}
	joined := strings.Join(partsOut, "\n---\n")
	if status == "" && joined != "" {
		status = "executed"
	}
	return joined, status, adaptations
}

func cloneTargetSpecWithHeaders(base validators.TargetSpec, extra map[string]string) validators.TargetSpec {
	out := base
	merged := make(map[string]string, len(base.Headers)+len(extra))
	for k, v := range base.Headers {
		merged[k] = v
	}
	for k, v := range extra {
		if strings.TrimSpace(k) != "" {
			merged[k] = v
		}
	}
	out.Headers = merged
	return out
}

func resolvePathMutationURL(baseURL, mutPath string) string {
	pm := strings.TrimSpace(mutPath)
	if pm == "" {
		return ""
	}
	if strings.HasPrefix(pm, "http://") || strings.HasPrefix(pm, "https://") {
		return pm
	}
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	if !strings.HasPrefix(pm, "/") {
		pm = "/" + pm
	}
	u.RawPath = ""
	u.Path = pm
	return u.String()
}

func (t *ToolSet) executeDraftPrereqSteps(ctx context.Context, client *http.Client, mode, baseURL string, steps []map[string]any, spec *validators.TargetSpec) (string, []string) {
	if client == nil || len(steps) == 0 {
		return "", nil
	}
	var baselineBody string
	var stages []string
	for idx, st := range steps {
		if idx >= 5 || ctx.Err() != nil {
			break
		}
		m := strings.ToUpper(strings.TrimSpace(stringVal(st["method"])))
		if m == "" {
			m = http.MethodGet
		}
		if (t.dryRun || mode == db.ExploitationModeDryRun) && !isSafeHTTPMethod(m) {
			continue
		}
		stepURL := strings.TrimSpace(stringVal(st["url"]))
		if stepURL == "" {
			stepURL = baseURL
		} else if !strings.HasPrefix(stepURL, "http://") && !strings.HasPrefix(stepURL, "https://") {
			stepURL = resolvePathMutationURL(baseURL, stepURL)
		}
		if stepURL == "" {
			continue
		}
		rel, pErr := t.preflightProgramHTTP(ctx, m, stepURL)
		if pErr != nil {
			continue
		}
		rel()
		var bodyRdr io.Reader
		if bodyStr := strings.TrimSpace(stringVal(st["body"])); bodyStr != "" {
			bodyRdr = strings.NewReader(bodyStr)
		}
		req, rErr := http.NewRequestWithContext(ctx, m, stepURL, bodyRdr)
		if rErr != nil {
			continue
		}
		if hdrs, ok := st["headers"].(map[string]any); ok {
			for hk, hv := range hdrs {
				if hs, okS := hv.(string); okS && strings.TrimSpace(hk) != "" {
					req.Header.Set(hk, hs)
				}
			}
		}
		resp, dErr := client.Do(req)
		if dErr != nil || resp == nil {
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if baselineBody == "" && strings.EqualFold(stepURL, baseURL) && strings.EqualFold(m, http.MethodGet) {
			baselineBody = string(b)
		}
		if cookies := resp.Cookies(); len(cookies) > 0 && spec != nil {
			if spec.Headers == nil {
				spec.Headers = make(map[string]string)
			}
			var ckParts []string
			if cur := strings.TrimSpace(spec.Headers["Cookie"]); cur != "" {
				ckParts = append(ckParts, cur)
			}
			for _, c := range cookies {
				if c.Name != "" {
					ckParts = append(ckParts, c.Name+"="+c.Value)
				}
			}
			if len(ckParts) > 0 {
				spec.Headers["Cookie"] = strings.Join(ckParts, "; ")
			}
		}
		if csrf := strings.TrimSpace(resp.Header.Get("X-CSRF-Token")); csrf != "" && spec != nil {
			if spec.Headers == nil {
				spec.Headers = make(map[string]string)
			}
			spec.Headers["X-CSRF-Token"] = csrf
		}
		stages = append(stages, fmt.Sprintf("prereq_step_%d", idx+1))
	}
	return baselineBody, stages
}

func (t *ToolSet) evaluateDraftSuccessCriteria(ctx context.Context, client *http.Client, method, probeURL string, d ExploitDraft, spec validators.TargetSpec, baselineBody, tok string) (*validators.Result, string, string) {
	criteria := strings.TrimSpace(d.SuccessCriteria)
	if client == nil || criteria == "" || len(d.Payloads) == 0 {
		return nil, "", ""
	}
	// Establish clean baseline on probeURL if not already captured from prereq step.
	if baselineBody == "" {
		if rel, pErr := t.preflightProgramHTTP(ctx, http.MethodGet, probeURL); pErr == nil {
			rel()
			if breq, rerr := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil); rerr == nil {
				for hk, hv := range spec.Headers {
					breq.Header.Set(hk, hv)
				}
				if bresp, derr := client.Do(breq); derr == nil && bresp != nil {
					bb, _ := io.ReadAll(io.LimitReader(bresp.Body, 8192))
					_ = bresp.Body.Close()
					baselineBody = string(bb)
				}
			}
		}
	}
	// Avoid trivial false positives when the criteria string is already present in the clean baseline.
	if strings.Contains(baselineBody, criteria) {
		return nil, "", ""
	}

	targetCandidates := []struct {
		url     string
		headers map[string]string
		stage   string
	}{
		{url: probeURL, headers: nil, stage: "success_criteria"},
	}
	if len(d.HeaderMutations) > 0 {
		targetCandidates = append(targetCandidates, struct {
			url     string
			headers map[string]string
			stage   string
		}{url: probeURL, headers: d.HeaderMutations, stage: "success_criteria_header_mutation"})
	}
	for idx, pm := range d.PathMutations {
		if idx >= 4 {
			break
		}
		if mu := resolvePathMutationURL(probeURL, pm); mu != "" && mu != probeURL {
			targetCandidates = append(targetCandidates, struct {
				url     string
				headers map[string]string
				stage   string
			}{url: mu, headers: d.HeaderMutations, stage: "success_criteria_path_mutation:" + pm})
		}
	}

	param := strings.TrimSpace(d.Param)
	if param == "" {
		param = "q"
	}
	paramIn := strings.ToLower(strings.TrimSpace(d.ParamIn))

	for _, cand := range targetCandidates {
		if rel, pErr := t.preflightProgramHTTP(ctx, method, cand.url); pErr != nil {
			continue
		} else {
			rel()
		}
		for pIdx, rawPayload := range d.Payloads {
			if pIdx >= 6 || ctx.Err() != nil {
				break
			}
			if strings.Contains(rawPayload, "__OAST_") {
				continue
			}
			reqURL := cand.url
			var bodyRdr io.Reader
			ct := ""
			switch paramIn {
			case "json":
				if strings.HasPrefix(strings.TrimSpace(rawPayload), "{") {
					bodyRdr = strings.NewReader(rawPayload)
				} else {
					jb, _ := json.Marshal(map[string]any{param: rawPayload})
					bodyRdr = bytes.NewReader(jb)
				}
				ct = "application/json"
			case "form":
				vals := url.Values{}
				vals.Set(param, rawPayload)
				bodyRdr = strings.NewReader(vals.Encode())
				ct = "application/x-www-form-urlencoded"
			case "body":
				bodyRdr = strings.NewReader(rawPayload)
			default:
				if u, uerr := url.Parse(cand.url); uerr == nil {
					q := u.Query()
					q.Set(param, rawPayload)
					u.RawQuery = q.Encode()
					reqURL = u.String()
				}
			}
			req, rerr := http.NewRequestWithContext(ctx, method, reqURL, bodyRdr)
			if rerr != nil {
				continue
			}
			for hk, hv := range spec.Headers {
				req.Header.Set(hk, hv)
			}
			for hk, hv := range cand.headers {
				req.Header.Set(hk, hv)
			}
			if ct != "" && req.Header.Get("Content-Type") == "" {
				req.Header.Set("Content-Type", ct)
			}
			resp, derr := client.Do(req)
			if derr != nil || resp == nil {
				continue
			}
			rb, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
			_ = resp.Body.Close()
			bodyStr := string(rb)
			if strings.Contains(bodyStr, criteria) {
				return &validators.Result{
					Class:   d.VulnClass,
					Verdict: validators.VerdictPass,
					Token:   tok,
					Probes: []validators.ProbeResult{
						{
							Name:     "draft_success_criteria",
							Injected: rawPayload,
							Hit:      true,
							Detail:   fmt.Sprintf("HTTP %d differential response matched Draft success_criteria %q", resp.StatusCode, criteria),
						},
					},
					Note: fmt.Sprintf("Verified Draft %s via success_criteria %q", d.DraftID, criteria),
				}, cand.url, cand.stage
			}
		}
	}
	return nil, "", ""
}

func (t *ToolSet) executeExtensionDraftInPatchLoop(ctx context.Context, d ExploitDraft, baseTarget, mode string, verifiedMarker *string) (map[string]any, string) {
	candidates := []string{strings.TrimSpace(d.TargetRoute), strings.TrimSpace(d.FilePath), strings.TrimSpace(baseTarget)}
	var sourcePath, sourceURL string
	workRoot := t.taskWorkRoot()
	if workRoot == "" {
		workRoot = t.runDir
	}
	for _, cand := range candidates {
		if cand == "" || strings.EqualFold(cand, "manifest.json") {
			continue
		}
		low := strings.ToLower(cand)
		if strings.HasPrefix(low, "https://") || strings.HasPrefix(low, "http://") {
			sourceURL = cand
			break
		}
		if workRoot != "" {
			if resolved, rErr := resolveConfinedTaskPath(ctx, workRoot, cand, false); rErr == nil {
				if _, sErr := os.Stat(resolved); sErr == nil {
					sourcePath = resolved
					break
				}
			}
		}
		if filepath.IsAbs(cand) {
			if _, sErr := os.Stat(cand); sErr == nil {
				sourcePath = cand
				break
			}
		}
	}
	if sourcePath == "" && sourceURL == "" {
		return nil, ""
	}
	reqObj := map[string]any{}
	if sourcePath != "" {
		reqObj["source"] = sourcePath
	} else {
		reqObj["source_url"] = sourceURL
	}
	rawArgs, _ := json.Marshal(reqObj)
	res, err := t.extAcquireAndAudit().Call(ctx, rawArgs, nil)
	if err != nil {
		return map[string]any{
			"draft_id":          d.DraftID,
			"domain":            d.Domain,
			"status":            "extension_audit_error",
			"target_route":      d.TargetRoute,
			"exploitation_mode": mode,
			"error":             err.Error(),
		}, ""
	}
	flat := res.Flatten()
	var parsed map[string]any
	_ = json.Unmarshal([]byte(flat), &parsed)
	marker := ""
	if statusStr, _ := parsed["status"].(string); statusStr == "ok" {
		if findings, ok := parsed["findings"].([]any); ok && len(findings) > 0 {
			marker = MintValidationMarkerWithNonce(t.taskID, "validate", d.DraftID)
			if verifiedMarker != nil && *verifiedMarker == "" {
				*verifiedMarker = marker
			}
		}
	}
	out := map[string]any{
		"draft_id":          d.DraftID,
		"domain":            d.Domain,
		"status":            "executed_extension_audit",
		"target_route":      d.TargetRoute,
		"exploitation_mode": mode,
		"tool":              "ext_acquire_and_audit",
		"audit_result":      parsed,
	}
	if marker != "" {
		out["marker"] = marker
	}
	if res.IsError {
		out["status"] = "extension_audit_blocked"
	}
	return out, marker
}
