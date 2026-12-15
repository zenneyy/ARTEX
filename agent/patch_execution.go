package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os/exec"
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
			capProf := EffectiveCapabilityProfile(t.taskID)
			client, err := t.buildValidatorHTTPClient(nil, false, insecure, t.scaledExecTimeout(ctx, 18*time.Second))
			if err != nil {
				return toolErrorf("创建受控客户端失败: %v", err), nil
			}
			if store != nil && in.DiffEventID > 0 {
				_ = store.UpdateDiffExecutionState(ctx, in.DiffEventID, "executed", "running")
			}

			var executed []map[string]any
			verifiedMarker := ""
			for _, d := range ordered {
				method := strings.ToUpper(strings.TrimSpace(d.Method))
				if method == "" {
					method = http.MethodGet
				}
				if t.dryRun && !isSafeHTTPMethod(method) {
					executed = append(executed, map[string]any{
						"draft_id": d.DraftID,
						"status":   "skipped_dry_run",
						"method":   method,
					})
					continue
				}
				probeURL := d.TargetRoute
				if !strings.HasPrefix(probeURL, "http://") && !strings.HasPrefix(probeURL, "https://") {
					probeURL = strings.TrimRight(tgt, "/") + "/" + strings.TrimLeft(probeURL, "/")
				}
				relSlot, sErr := t.preflightProgramHTTP(ctx, method, probeURL)
				if sErr != nil {
					executed = append(executed, map[string]any{"draft_id": d.DraftID, "status": "scope_blocked", "error": sErr.Error()})
					continue
				}
				// Release immediately so buildValidatorHTTPClient paces each individual probe request cleanly without starving workers.
				relSlot()

				spec := validators.TargetSpec{
					Method:           method,
					ParamIn:          d.ParamIn,
					CustomPayloads:   d.Payloads,
					AdaptiveWAFWaves: capProf.ValidatorWAFWaves,
					AdaptiveCSPWaves: capProf.ValidatorCSPWaves,
					DOMCandidates:    capProf.ValidatorDOMCandidates,
					RateRetryLimit:   capProf.ValidatorRateRetries,
					BackoffMaxMs:     capProf.ValidatorBackoffMaxMs,
					StealthMode:      capProf.StealthMode,
				}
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

				runDraftOnce := func(tok string) *validators.Result {
					switch strings.ToLower(strings.TrimSpace(d.VulnClass)) {
					case "rce":
						return validators.RunRCE(ctx, client, probeURL, d.Param, tok, spec)
					case "sqli":
						return validators.RunSQLi(ctx, client, probeURL, d.Param, tok, spec)
					case "xss":
						return validators.RunXSS(ctx, client, probeURL, d.Param, tok, validators.XSSOptions{
							Browser:  true,
							ProxyURL: t.egressProxy,
							Spec:     &spec,
						})
					case "ssti":
						return validators.RunSSTI(ctx, client, probeURL, d.Param, tok, spec)
					case "traversal":
						return validators.RunTraversal(ctx, client, probeURL, d.Param, tok, spec)
					case "ssrf":
						oob, cleanup := t.buildValidatorOOB("pw-ssrf-"+tok, tok, 6)
						if cleanup != nil {
							defer cleanup()
						}
						oob.Spec = &spec
						return validators.RunSSRF(ctx, client, probeURL, d.Param, tok, oob)
					case "deserialization":
						oob, cleanup := t.buildValidatorOOB("pw-deser-"+tok, tok, 6)
						if cleanup != nil {
							defer cleanup()
						}
						oob.Spec = &spec
						return validators.RunDeserialization(ctx, client, probeURL, d.Param, tok, oob, spec)
					case "xxe":
						oob, cleanup := t.buildValidatorOOB("pw-xxe-"+tok, tok, 6)
						if cleanup != nil {
							defer cleanup()
						}
						oob.Spec = &spec
						return validators.RunXXE(ctx, client, probeURL, d.Param, tok, oob, spec)
					case "crlf":
						return validators.RunHTTPDesyncCRLF(ctx, client, probeURL, d.Param, tok, spec)
					case "open_redirect":
						return validators.RunOpenRedirect(ctx, client, probeURL, d.Param, tok, spec)
					case "cors":
						return validators.RunCORS(ctx, client, probeURL, d.Param, tok, spec)
					case "prototype_pollution":
						return validators.RunPrototypePollution(ctx, client, probeURL, d.Param, tok, spec)
					default:
						return validators.RunAuthBypass(ctx, client, probeURL, d.Param, tok, spec)
					}
				}

				maxOuterWaves := 2
				if capProf.ValidatorWAFWaves >= 6 {
					maxOuterWaves = 4
				} else if capProf.ValidatorWAFWaves >= 3 {
					maxOuterWaves = 3
				}
				var res *validators.Result
				var adaptedStages []string
				for wave := 0; wave < maxOuterWaves; wave++ {
					if ctx.Err() != nil {
						break
					}
					tok := validators.NewToken()
					res = runDraftOnce(tok)
					if res == nil || res.Verdict == validators.VerdictPass {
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
					var fcHdrs map[string]string
					if probeURL != "" {
						probeReq, rErr := http.NewRequestWithContext(ctx, method, probeURL, nil)
						if rErr == nil {
							for hk, hv := range spec.Headers {
								if strings.TrimSpace(hk) != "" {
									probeReq.Header.Set(hk, hv)
								}
							}
							noRedirCli := *client
							noRedirCli.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
							if pResp, pDErr := noRedirCli.Do(probeReq); pDErr == nil && pResp != nil {
								fcStatus = pResp.StatusCode
								fcHdrs = make(map[string]string, len(pResp.Header))
								for hk, hvals := range pResp.Header {
									if len(hvals) > 0 {
										fcHdrs[hk] = hvals[0]
									}
								}
								_ = pResp.Body.Close()
							}
						}
					}
					fc := ClassifyFailureCatchAll(fcStatus, fcHdrs, detailBuf.String(), res.WAFBlocked || res.RateLimited || detailBuf.Len() > 0 || fcStatus >= 300)
					if res.RateLimited {
						fc.Class = FailRateLimited
					} else if res.WAFBlocked && fc.Class == FailNone {
						fc.Class = FailWAFBlock
					}
					if tb != nil && fc.Class != FailNone {
						tb.RecordFailure(fc)
					}
					// Stage 4 Closed-Loop Adaptation before re-execution
					switch fc.Class {
					case FailRedirectAuthGate:
						checkpointAuthMu.RLock()
						h := checkpointAuthRefreshHook
						checkpointAuthMu.RUnlock()
						if h != nil && t.taskID > 0 {
							_ = h(ctx, t.taskID)
						}
						adaptedStages = append(adaptedStages, "auth_refresh")
					case FailRedirectMethodDrop:
						if spec.Method == http.MethodPost {
							spec.ParamIn = "query"
						}
						adaptedStages = append(adaptedStages, "redirect_param_pivot")
					case FailSQLOrTemplateSyntax:
						for _, ac := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
							VulnClass: d.VulnClass,
							WAFVendor: spec.WAFVendor,
							Nonce:     validators.NewToken(),
							BaseValue: "1",
						}) {
							spec.WarmPayloads = append(spec.WarmPayloads, ac.Payload)
						}
						adaptedStages = append(adaptedStages, "syntax_dialect_mutation")
					case FailWAFBlock, FailRateLimited, FailFingerprintBlock:
						if t.taskID > 0 {
							_ = triggerEgressRotate(t.taskID, probeHost, string(fc.Class))
							_ = opsec.RotateTargetProfile(t.taskID, probeHost)
						}
						for _, ac := range payload.SynthesizeAdaptivePayloads(payload.AdaptiveSpec{
							VulnClass: d.VulnClass,
							WAFVendor: spec.WAFVendor,
							Nonce:     validators.NewToken(),
							BaseValue: "1",
						}) {
							spec.WarmPayloads = append(spec.WarmPayloads, ac.Payload)
						}
						adaptedStages = append(adaptedStages, "egress_opsec_waf_mutation")
					default:
						// No specific Stage 4 failure signal left to adapt on -> exit loop early cleanly.
						wave = maxOuterWaves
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
							tb.RecordAttemptOutcome(AttemptOutcome{
								Host:            probeHost,
								WAFVendor:       spec.WAFVendor,
								EndpointPattern: probeURL,
								ToolName:        "patch_execute_loop",
								Class:           FailWAFBlock,
								Success:         true,
								Technique:       strings.Join(adaptedStages, " -> "),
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
					} else if tb != nil && (res.WAFBlocked || res.RateLimited) {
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
				standaloneOut := ""
				if strings.TrimSpace(d.StandaloneCmd) != "" && t.ResolvePostExPosture() != PostExBlockedDryRun {
					var partsOut []string
					for _, seg := range strings.Split(d.StandaloneCmd, "&&") {
						fields := splitQuotedArgs(seg)
						if len(fields) == 0 {
							continue
						}
						bin := strings.ToLower(fields[0])
						if bin != "adb" && bin != "kubectl" && bin != "aws" {
							continue
						}
						if binPath, lerr := exec.LookPath(fields[0]); lerr == nil && binPath != "" {
							if sRes, sErr := sandbox.ActiveRunner().Exec(ctx, sandbox.ExecRequest{
								Program:    binPath,
								Args:       fields[1:],
								WorkingDir: t.runDir,
								Timeout:    t.scaledExecTimeout(ctx, 20*time.Second),
							}); sRes != nil && (sErr == nil || sRes.Output != "") {
								partsOut = append(partsOut, sRes.Output)
							}
						}
					}
					standaloneOut = strings.Join(partsOut, "\n---\n")
				}
				executed = append(executed, map[string]any{
					"draft_id":          d.DraftID,
					"draft_kind":        d.DraftKind,
					"target_url":        probeURL,
					"vuln_class":        d.VulnClass,
					"verdict":           verdictStr,
					"marker":            marker,
					"standalone_output": standaloneOut,
				})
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
					Evidence:       map[string]any{"executions": executed},
					VerifiedMarker: verifiedMarker,
				})
			}

			return jsonResult(map[string]any{
				"status":          "completed",
				"patch_status":    string(state),
				"executions":      executed,
				"verified_marker": verifiedMarker,
			})
		},
	)
}
