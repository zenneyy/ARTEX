package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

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
						drafts = append(drafts, buildDraftsFromFinding(f, tgt)...)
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
			client, err := t.buildHTTPClient(nil, false, insecure, t.scaledExecTimeout(ctx, 18*time.Second))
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
				if t.taskID > 0 {
					tb := GetTaskBlackboard(t.taskID)
					intel := tb.QueryHostIntelligence(extractHostFromRawURL(probeURL), probeURL)
					for _, wb := range intel.WinningBypasses {
						if wb.Technique != "" {
							spec.WarmPayloads = append(spec.WarmPayloads, wb.Technique)
						}
					}
					spec.WAFVendor = intel.KnownWAF
				}
				tok := validators.NewToken()
				var res *validators.Result
				switch strings.ToLower(strings.TrimSpace(d.VulnClass)) {
				case "rce":
					res = validators.RunRCE(ctx, client, probeURL, d.Param, tok, spec)
				case "sqli":
					res = validators.RunSQLi(ctx, client, probeURL, d.Param, tok, spec)
				case "xss":
					res = validators.RunXSS(ctx, client, probeURL, d.Param, tok, validators.XSSOptions{
						Browser:  true,
						ProxyURL: t.egressProxy,
						Spec:     &spec,
					})
				case "ssti":
					res = validators.RunSSTI(ctx, client, probeURL, d.Param, tok, spec)
				case "traversal":
					res = validators.RunTraversal(ctx, client, probeURL, d.Param, tok, spec)
				case "prototype_pollution":
					res = validators.RunPrototypePollution(ctx, client, probeURL, d.Param, tok, spec)
				case "auth":
					res = validators.RunAuthBypass(ctx, client, probeURL, d.Param, tok, spec)
				default:
					res = validators.RunAuthBypass(ctx, client, probeURL, d.Param, tok, spec)
				}
				relSlot()

				verdictStr := "fail"
				marker := ""
				if res != nil {
					verdictStr = string(res.Verdict)
					if res.Verdict == validators.VerdictPass {
						marker = MintValidationMarkerWithNonce(t.taskID, "validate", res.Token)
						if verifiedMarker == "" {
							verifiedMarker = marker
						}
						t.persistPrimitive(0, Primitive{
							Class:      normalizePrimitiveClass(d.VulnClass),
							Name:       fmt.Sprintf("Patch Execute Verified (%s): %s", d.DraftKind, d.SymbolName),
							Confidence: "verified",
							SourceNode: t.ownerNode,
							Yields:     []Capability{{Type: "VALIDATED_VULN", Key: strings.ToUpper(d.VulnClass), Value: marker}},
							Context:    map[string]any{"draft_id": d.DraftID, "url": probeURL, "marker": marker},
						}, true)
					} else if t.taskID > 0 && (res.WAFBlocked || res.RateLimited) {
						cls := FailWAFBlock
						if res.RateLimited {
							cls = FailRateLimited
						}
						GetTaskBlackboard(t.taskID).RecordFailure(FailureClassification{
							Class:     cls,
							Directive: fmt.Sprintf("patch_execute_loop draft %s blocked; adapt headers/encoding/egress.", d.DraftID),
						})
					}
				}
				executed = append(executed, map[string]any{
					"draft_id":     d.DraftID,
					"draft_kind":   d.DraftKind,
					"target_url":   probeURL,
					"vuln_class":   d.VulnClass,
					"verdict":      verdictStr,
					"marker":       marker,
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
