package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// PostExPosture classifies authorized post-exploitation scope depth.
type PostExPosture string

const (
	PostExBountySafeProof PostExPosture = "bounty_safe_proof"
	PostExFullAuthorized  PostExPosture = "full_authorized_pentest"
	PostExBlockedDryRun   PostExPosture = "dry_run_blocked"
)

// ResolvePostExPosture deterministically enforces Bug Bounty / ProgramProfile / DryRun isolation
// vs Full Authorized Pentest / Private Lab escalation.
func (t *ToolSet) ResolvePostExPosture() PostExPosture {
	if t == nil {
		return PostExBountySafeProof
	}
	if t.dryRun || (t.programProfile != nil && t.programProfile.DryRun) {
		return PostExBlockedDryRun
	}
	if t.EffectiveExploitationMode() == db.ExploitationModeMaximumDestructive {
		return PostExFullAuthorized
	}
	if t.programProfile != nil && t.programProfile.ExploitationMode == db.ExploitationModeNonDestructive {
		return PostExBountySafeProof
	}
	if t.isLabAuthorized() {
		return PostExFullAuthorized
	}
	if t.programProfile == nil {
		pol, _ := GetTaskBountySnapshot(t.taskID)
		explicitBountyScope := (pol.ProgramName != "" && pol.ProgramName != "DefaultProgram") ||
			len(pol.OutOfScopeDomains) > 0 ||
			len(pol.OutOfScopePatterns) > 0 ||
			(len(pol.InScopeDomains) > 0 && !(len(pol.InScopeDomains) == 1 && pol.InScopeDomains[0] == "*"))
		if explicitBountyScope && !pol.AllowPrivateLab {
			return PostExBountySafeProof
		}
		return PostExFullAuthorized
	}
	return PostExBountySafeProof
}

// postExploitHandoff routes verified Stage 3/4 findings into scope-gated post-exploitation:
//   - Bounty/ProgramProfile mode: read-only minimal Proof-of-Impact & safe token capture (zero lateral pivot/writes).
//   - Authorized Pentest/Lab mode: session credential elevation, UpdateTaskSessionAuth, Cloud/K8s/AD pivot chaining.
func (t *ToolSet) postExploitHandoff() actool.CoreTool {
	return writeTool(
		"post_exploit_handoff",
		"【Stage 4 授权边界感知后渗透联动器】按任务授权姿态自动分流：众测 ProgramProfile/Bounty 模式下仅执行最小只读影响证明（id/GetCallerIdentity/can-i --list），严禁横向写操作与全量外传；完整授权内网/PrivateLab 模式下同步凭据到 UpdateTaskSessionAuth/CRSRuntime 并派发 AD/Cloud/K8s/API 下一跳利用链。",
		obj(map[string]any{
			"verified_marker": str("来自 validate_finding / poc_scaffold / patch_execute_loop 的已核验标记"),
			"domain":          str("域：web | api | cloud_k8s | android_apk | host"),
			"target_url":      str("关联授权目标 URL"),
			"extracted_auth":  map[string]any{"type": "object", "description": "可选：提取到的认证头（如 Authorization/Cookie）"},
			"principal_tier":  str("可选：凭据权限层级（admin/user/cloud_aws/cloud_k8s）"),
			"auto_dispatch":   boolp("可选：在 PostExFullAuthorized 模式下自动向探索图派发去重后的下一跳专业意图（默认 true）"),
		}, "domain", "target_url"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				VerifiedMarker string            `json:"verified_marker"`
				Domain         string            `json:"domain"`
				TargetURL      string            `json:"target_url"`
				ExtractedAuth  map[string]string `json:"extracted_auth"`
				PrincipalTier  string            `json:"principal_tier"`
				AutoDispatch   *bool             `json:"auto_dispatch"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			targetURL := strings.TrimSpace(in.TargetURL)
			if targetURL == "" {
				return toolError("target_url is required"), nil
			}
			if ok, reason := t.authorizeWebTarget(ctx, targetURL); !ok {
				return toolError("【范围安全拦截】" + reason), nil
			}
			posture := t.ResolvePostExPosture()
			if posture == PostExBlockedDryRun {
				return jsonResult(map[string]any{
					"status":        "blocked_by_dry_run",
					"posture":       string(posture),
					"allowed_proof": "readonly_marker_only",
					"actions":       []string{},
					"message":       "Dry-run mode forbids post-exploitation writes, token minting, or lateral escalation.",
				})
			}

			verifiedMarker := strings.TrimSpace(in.VerifiedMarker)
			needsMarker := posture == PostExFullAuthorized || len(in.ExtractedAuth) > 0 || verifiedMarker != ""
			if needsMarker {
				if verifiedMarker == "" || ValidateVerifiedMarker(t.taskID, verifiedMarker, nil) == "" {
					return jsonResult(map[string]any{
						"status":  "rejected_unverified_marker",
						"error":   "verified_marker is required and failed HMAC/ledger verification for this task",
						"posture": string(posture),
					})
				}
			}

			var actions []string
			if len(in.ExtractedAuth) > 0 {
				tier := strings.TrimSpace(in.PrincipalTier)
				if tier == "" {
					tier = "default"
				}
				if rt := t.CRSRuntime(); rt != nil {
					for k, v := range in.ExtractedAuth {
						if strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
							continue
						}
						rt.RecordAuthArtifact(CRSAuthArtifact{
							Kind:          "captured_header",
							PrincipalTier: tier,
							Header:        k,
							Value:         v,
							OriginURL:     targetURL,
						})
					}
				}
				UpdateTaskSessionAuth(t.taskID, tier, in.ExtractedAuth, nil)
				actions = append(actions, "synced_auth_to_crs_and_session_jars")
			}

			if posture == PostExBountySafeProof {
				actions = append(actions, "bounty_safe_readonly_poi_only")
				return jsonResult(map[string]any{
					"status":           "completed_bounty_safe_poi",
					"posture":          string(posture),
					"lateral_allowed":  false,
					"mutation_allowed": false,
					"actions":          actions,
					"recommended_next": "仅执行单次只读最小影响验证并附上 HMAC 证据调用 report_finding；禁止持久化或横向渗透。",
				})
			}

			// Full Authorized Pentest / PrivateLab Mode
			domainKey := strings.ToLower(strings.TrimSpace(in.Domain))
			var nextHopHints []string
			var nextSpecialist SpecialistRole
			var nextDim string
			switch domainKey {
			case "web", "api":
				nextHopHints = []string{"web_test_auth_matrix", "api_fuzz_start_daemon", "blackboard_promote_chain"}
				nextSpecialist = RoleChaining
				nextDim = dimAuthz
			case "cloud_k8s":
				nextHopHints = []string{"cloud_audit_surface", "k8s_surface_audit", "blackboard_promote_chain"}
				nextSpecialist = RoleExploitArchitect
				nextDim = dimCloud
			case "android_apk":
				nextHopHints = []string{"api_fuzz_inject_seed", "web_test_auth_matrix", "api_fuzz_start_daemon"}
				nextSpecialist = RoleChaining
				nextDim = dimMobile
			default:
				nextHopHints = []string{"infra_middleware_audit", "c2_tasks", "blackboard_promote_chain"}
				nextSpecialist = RoleExploitArchitect
				nextDim = dimLateral
			}
			regPrim := t.persistPrimitive(0, Primitive{
				Class:      ClassLateralMovement,
				Name:       fmt.Sprintf("Post-Exploit Authorized Handoff (%s)", in.Domain),
				Confidence: "verified",
				SourceNode: t.ownerNode,
				Yields:     []Capability{{Type: "LATERAL", Key: "AUTHORIZED_POSTEX", Value: targetURL}},
				Context:    map[string]any{"marker": verifiedMarker, "domain": in.Domain, "url": targetURL, "next": nextHopHints},
			}, true)

			autoDispatch := true
			if in.AutoDispatch != nil {
				autoDispatch = *in.AutoDispatch
			}
			var dispatchedIntentID int64
			var intentCreated bool
			if autoDispatch && t.ts != nil {
				tierLabel := strings.TrimSpace(in.PrincipalTier)
				if tierLabel == "" {
					tierLabel = "authenticated"
				}
				summary := fmt.Sprintf("后渗透下一跳推进 [%s/%s] (%s): 围绕已验证标记 %s 复用 %s 凭据并执行 %s (primitive %s)",
					domainKey, tierLabel, targetURL, verifiedMarker, tierLabel, strings.Join(nextHopHints, " / "), regPrim.ID)
				if iid, created, derr := t.dispatchBlackboardIntentWithItem(intentItem{
					Summary:         summary,
					Dimension:       nextDim,
					Specialist:      string(nextSpecialist),
					Priority:        9,
					GoalPrimitiveID: regPrim.ID,
					Hypothesis:      fmt.Sprintf("Authorized post-exploitation handoff on %s (%s) escalates verified access to next-hop %s targets.", targetURL, domainKey, tierLabel),
					SuccessCriteria: fmt.Sprintf("Complete %s escalation and record L3/L4 proof or chain promotion for %s.", strings.Join(nextHopHints, ", "), regPrim.ID),
				}, 0, t.ownerNode); derr == nil && iid > 0 {
					dispatchedIntentID = iid
					intentCreated = created
					actions = append(actions, "dispatched_next_hop_intent")
					if t.taskID > 0 && regPrim.ID != "" {
						GetTaskBlackboard(t.taskID).MarkChainPromoted(regPrim.ID, iid)
					}
				}
			}

			out := map[string]any{
				"status":           "completed_full_authorized_postex",
				"posture":          string(posture),
				"lateral_allowed":  true,
				"mutation_allowed": true,
				"actions":          actions,
				"recommended_next": nextHopHints,
				"auto_dispatch":    autoDispatch,
				"primitive_id":     regPrim.ID,
			}
			if dispatchedIntentID > 0 {
				out["dispatched_intent_id"] = dispatchedIntentID
				out["intent_created"] = intentCreated
			}
			return jsonResult(out)
		},
	)
}
