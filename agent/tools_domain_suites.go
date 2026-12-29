package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) domainSuiteDryRun() (string, bool) {
	mode := t.EffectiveExploitationMode()
	dryRun := t.dryRun || mode == db.ExploitationModeDryRun
	if t.programProfile != nil && t.programProfile.DryRun {
		dryRun = true
	}
	if mode == db.ExploitationModeMaximumDestructive && (t.programProfile == nil || !t.programProfile.DryRun) {
		dryRun = false
	}
	return mode, dryRun
}

func (t *ToolSet) resolveDomainSuiteHeaders(headers, altHeaders map[string]string) (map[string]string, map[string]string) {
	prim := make(map[string]string, len(headers))
	for k, v := range headers {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			prim[k] = v
		}
	}
	alt := make(map[string]string, len(altHeaders))
	for k, v := range altHeaders {
		if strings.TrimSpace(k) != "" && strings.TrimSpace(v) != "" {
			alt[k] = v
		}
	}
	if len(alt) == 0 && t != nil {
		if rt := t.CRSRuntime(); rt != nil {
			for _, art := range rt.PeekAuthArtifacts() {
				hdr := strings.TrimSpace(art.Header)
				val := strings.TrimSpace(art.Value)
				if hdr == "" || val == "" || strings.ContainsAny(hdr+val, "\r\n\x00") {
					continue
				}
				if pv, exists := prim[hdr]; exists && pv == val {
					continue
				}
				tier := strings.ToLower(strings.TrimSpace(art.PrincipalTier))
				if strings.Contains(tier, "b") || strings.Contains(tier, "alt") || strings.Contains(tier, "user2") || strings.Contains(tier, "secondary") || len(prim) > 0 {
					alt[hdr] = val
					break
				}
			}
		}
	}
	return prim, alt
}

func hasHTTPWAFContext(statusCode int, fc FailureClassification, sample string) bool {
	if statusCode == http.StatusTooManyRequests || statusCode == http.StatusNotAcceptable {
		return true
	}
	switch fc.Class {
	case FailWAFBlock, FailRateLimited, FailFingerprintBlock, FailAuthStale:
		return true
	}
	if statusCode == http.StatusForbidden {
		low := strings.ToLower(sample)
		for _, tok := range []string{"cloudflare", "akamai", "imperva", "incapsula", "modsecurity", "waf", "access denied by", "blocked by", "attention required", "rate limit", "too many requests"} {
			if strings.Contains(low, tok) {
				return true
			}
		}
		return false
	}
	return fc.Class != FailNone && fc.Class != FailProtocolOrAppReject
}

func (t *ToolSet) processDomainSuiteGuardFeedback(ctx context.Context, toolName, targetURL string, res map[string]any) {
	if t == nil || t.taskID <= 0 || strings.TrimSpace(targetURL) == "" || res == nil {
		return
	}
	host := extractHostFromRawURL(targetURL)
	tb := GetTaskBlackboard(t.taskID)
	statusCode := 0
	if st, ok := res["status_code"].(float64); ok {
		statusCode = int(st)
	} else if st, ok := res["http_status"].(float64); ok {
		statusCode = int(st)
	}
	errText, _ := res["error"].(string)
	bodyText, _ := res["body_snippet"].(string)
	sample := strings.TrimSpace(errText + " " + bodyText)
	if statusCode >= 400 || sample != "" {
		fc := ClassifyFailureCatchAll(statusCode, nil, sample, statusCode >= 400)
		if fc.Class == FailHumanChallenge {
			if clr := t.maybeTriggerHumanClearance(ctx, targetURL, statusCode, fc, false); clr != nil {
				res["human_clearance"] = clr
			}
			return
		}
		if hasHTTPWAFContext(statusCode, fc, sample) {
			RecordTargetGuardSignal(t.taskID, targetURL, statusCode, fc.Class, fc.RetryAfterSec, sample)
			tb.RecordFailure(fc)
			tb.RecordAttemptOutcome(AttemptOutcome{
				Host:            host,
				EndpointPattern: targetURL,
				ToolName:        toolName,
				Class:           fc.Class,
				Success:         false,
				Directive:       fc.Directive,
				ErrorSample:     sample,
			})
			return
		}
	}
	if statusCode >= 200 && statusCode < 300 {
		RecordTargetGuardSuccess(t.taskID, targetURL)
	}
}

// infraMiddlewareAudit analyzes Java/enterprise middleware exposure (Actuator, Nacos, Shiro, Redis, AMQP)
// and Active Directory BloodHound/NetExec attack-path exports within authorized task scope.
func (t *ToolSet) infraMiddlewareAudit() actool.CoreTool {
	return readTool(
		"infra_middleware_audit",
		"【中间件配置与内网/AD 路径只读审计】对授权 Web URL 与主机执行 Spring Actuator/Nacos/Shiro/Swagger/Redis/AMQP 未授权配置暴露检测，并可解析 BloodHound/NetExec 导出图计算最短域提权路径，结果自动写入 CRSRuntime 与 PrimitiveGraph。",
		obj(map[string]any{
			"url":              str("可选：目标 Web/中间件基础 URL（须在任务授权 scope 内）"),
			"host":             str("可选：目标主机 IP 或域名（用于 Redis/AMQP/AD 只读检查，须在任务 scope 内）"),
			"check_redis":      boolp("可选：检查目标 host:6379 未授权 PING 及 :5672 AMQP Banner"),
			"check_amqp":       boolp("可选：检查目标 host:5672 AMQP 服务未授权暴露"),
			"probe_amqp":       boolp("可选：check_amqp 别名，启用 AMQP Banner 探针"),
			"oob_domain":       str("可选：用于 Log4j2 JNDI OAST 探针的无害回调域名"),
			"live_ad_probes":   boolp("可选：对授权域控 host 执行只读 LDAP RootDSE/SMBv2 签名/Kerberos 端口检查"),
			"bloodhound_graph": map[string]any{"type": "object", "description": "可选：BloodHound nodes/edges JSON 图数据"},
			"netexec_output":   str("可选：NetExec/CrackMapExec 输出文本"),
			"asset_id":         intp("可选：关联资产 ID"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URL             string         `json:"url"`
				Host            string         `json:"host"`
				CheckRedis      bool           `json:"check_redis"`
				CheckAMQP       bool           `json:"check_amqp"`
				ProbeAMQP       bool           `json:"probe_amqp"`
				OOBDomain       string         `json:"oob_domain"`
				LiveADProbes    bool           `json:"live_ad_probes"`
				BloodhoundGraph map[string]any `json:"bloodhound_graph"`
				NetexecOutput   string         `json:"netexec_output"`
				AssetID         int64          `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			var targets []string
			if strings.TrimSpace(in.URL) != "" {
				targets = append(targets, strings.TrimSpace(in.URL))
			}
			if strings.TrimSpace(in.Host) != "" {
				targets = append(targets, "http://"+strings.TrimSpace(in.Host))
			}
			if len(targets) > 0 {
				ok, rel, reason := t.authorizeWebTargetsHeld(ctx, targets)
				if !ok {
					return toolError("【范围安全拦截】" + reason), nil
				}
				defer rel()
				if t.taskID > 0 {
					if err := WaitTargetGuard(ctx, t.taskID, targets[0]); err != nil {
						return jsonResult(map[string]any{"error": err.Error()})
					}
				}
			}

			mode, dryRun := t.domainSuiteDryRun()
			pyTimeout := RuntimeConfigSnapshot().EffectivePythonExecTimeout()
			checkAMQP := in.CheckAMQP || in.ProbeAMQP || in.CheckRedis

			outMap := map[string]any{
				"status":            "completed",
				"exploitation_mode": mode,
				"dry_run":           dryRun,
			}
			if strings.TrimSpace(in.URL) != "" || strings.TrimSpace(in.Host) != "" {
				mwScript := resolveSkillScript("skills", "java-middleware-hunting", "scripts", "middleware_probe.py")
				cfgBytes, _ := json.Marshal(map[string]any{
					"url":               in.URL,
					"host":              in.Host,
					"check_redis":       in.CheckRedis,
					"check_amqp":        checkAMQP,
					"probe_amqp":        checkAMQP,
					"oob_domain":        in.OOBDomain,
					"dry_run":           dryRun,
					"exploitation_mode": mode,
				})
				raw, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, []string{mwScript}, cfgBytes, pyTimeout, 0)
				if err != nil {
					outMap["middleware_error"] = err.Error()
					if len(raw) > 0 {
						outMap["middleware_raw"] = truncateUTF8Bytes(string(raw), 1000)
					}
				} else {
					var mwRes map[string]any
					if jerr := json.Unmarshal(raw, &mwRes); jerr != nil {
						outMap["middleware_error"] = fmt.Sprintf("invalid middleware_probe JSON: %v", jerr)
						if len(raw) > 0 {
							outMap["middleware_raw"] = truncateUTF8Bytes(string(raw), 1000)
						}
					} else {
						outMap["middleware"] = mwRes
						if strings.TrimSpace(in.URL) != "" {
							t.processDomainSuiteGuardFeedback(ctx, "infra_middleware_audit", in.URL, mwRes)
						}
						if exps, ok := mwRes["http_exposures"].([]any); ok {
							for _, re := range exps {
								em, _ := re.(map[string]any)
								chk, _ := em["check"].(string)
								u, _ := em["url"].(string)
								t.persistPrimitive(in.AssetID, Primitive{
									Class:      ClassInfoLeak,
									Name:       fmt.Sprintf("Middleware Exposure: %s", chk),
									Confidence: "observed",
									SourceNode: t.ownerNode,
									AssetID:    in.AssetID,
									Yields:     []Capability{{Type: "SECRET", Key: "CONFIG_EXPOSURE", Value: u}},
									Context:    em,
								}, false)
							}
						}
						if rc, ok := mwRes["redis_check"].(map[string]any); ok {
							if pong, _ := rc["unauth_pong"].(bool); pong {
								t.persistPrimitive(in.AssetID, Primitive{
									Class:      ClassCodeExecution,
									Name:       fmt.Sprintf("Unauthenticated Redis (:6379) on %s", in.Host),
									Confidence: "observed",
									SourceNode: t.ownerNode,
									AssetID:    in.AssetID,
									Yields:     []Capability{{Type: "SERVICE_ACCESS", Key: "REDIS_UNAUTH", Value: in.Host}},
									Context:    rc,
								}, false)
							}
						}
						if ac, ok := mwRes["amqp_check"].(map[string]any); ok {
							if reach, _ := ac["reachable"].(bool); reach {
								if banner, _ := ac["banner"].(string); strings.TrimSpace(banner) != "" {
									t.persistPrimitive(in.AssetID, Primitive{
										Class:      ClassInfoLeak,
										Name:       fmt.Sprintf("Exposed AMQP Service (:5672) on %s", in.Host),
										Confidence: "observed",
										SourceNode: t.ownerNode,
										AssetID:    in.AssetID,
										Yields:     []Capability{{Type: "SERVICE_ACCESS", Key: "AMQP_EXPOSED", Value: in.Host}},
										Context:    ac,
									}, false)
								}
							}
						}
					}
				}
			}

			if len(in.BloodhoundGraph) > 0 || strings.TrimSpace(in.NetexecOutput) != "" || (in.LiveADProbes && strings.TrimSpace(in.Host) != "") {
				adScript := resolveSkillScript("skills", "active-directory-attack", "scripts", "ad_ingest_pivot.py")
				cfgBytes, _ := json.Marshal(map[string]any{
					"bloodhound_graph":  in.BloodhoundGraph,
					"netexec_output":    in.NetexecOutput,
					"host":              in.Host,
					"live_ad_probes":    in.LiveADProbes,
					"dry_run":           dryRun,
					"exploitation_mode": mode,
				})
				raw, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, []string{adScript}, cfgBytes, pyTimeout, 0)
				if err != nil {
					outMap["active_directory_error"] = err.Error()
					if len(raw) > 0 {
						outMap["active_directory_raw"] = truncateUTF8Bytes(string(raw), 1000)
					}
				} else {
					var adRes map[string]any
					if jerr := json.Unmarshal(raw, &adRes); jerr != nil {
						outMap["active_directory_error"] = fmt.Sprintf("invalid ad_ingest_pivot JSON: %v", jerr)
						if len(raw) > 0 {
							outMap["active_directory_raw"] = truncateUTF8Bytes(string(raw), 1000)
						}
					} else {
						outMap["active_directory"] = adRes
						if bh, ok := adRes["bloodhound"].(map[string]any); ok {
							if sp, ok := bh["shortest_paths"].([]any); ok && len(sp) > 0 {
								t.persistPrimitive(in.AssetID, Primitive{
									Class:      ClassPrivEsc,
									Name:       fmt.Sprintf("AD Graph Escalation Paths (%d discovered)", len(sp)),
									Confidence: "observed",
									SourceNode: t.ownerNode,
									AssetID:    in.AssetID,
									Yields:     []Capability{{Type: "AD_PATH", Key: "PRIVILEGE_ESCALATION", Value: fmt.Sprintf("%d paths", len(sp))}},
								}, false)
								t.persistPrimitive(in.AssetID, Primitive{
									Class:      ClassLateralMovement,
									Name:       fmt.Sprintf("AD Cross-Host Lateral Paths (%d discovered)", len(sp)),
									Confidence: "observed",
									SourceNode: t.ownerNode,
									AssetID:    in.AssetID,
									Yields:     []Capability{{Type: "LATERAL", Key: "AD_LATERAL_PATH", Value: fmt.Sprintf("%d paths", len(sp))}},
								}, false)
							}
						}
					}
				}
			}
			if t.taskID > 0 {
				tb := GetTaskBlackboard(t.taskID)
				host := extractHostFromRawURL(in.URL)
				if host == "" {
					host = strings.TrimSpace(in.Host)
				}
				_, hasMWErr := outMap["middleware_error"]
				_, hasADErr := outMap["active_directory_error"]
				tb.RecordAttemptOutcome(AttemptOutcome{
					Host:            host,
					EndpointPattern: in.URL,
					ToolName:        "infra_middleware_audit",
					Class:           FailNone,
					Success:         !hasMWErr && !hasADErr,
					Technique:       "middleware_ad_audit",
				})
			}
			return jsonResult(outMap)
		},
	)
}

// businessInvariantFuzz runs skills/business-fraud-testing/scripts/business_invariant_fuzzer.py
// within preflightProgramHTTP scope & ProgramProfile DryRun/AllowRace gates.
func (t *ToolSet) businessInvariantFuzz() actool.CoreTool {
	return writeTool(
		"business_invariant_fuzz",
		"【业务逻辑与支付不变量校验器】在任务授权作用域及 ProgramProfile（DryRun/AllowRace/RPS）策略保护下，校验数值边界（负数/零/小数截断）、工作流跳步（step_skip_url）与幂等保护不变量，并写入 PrimitiveGraph。",
		obj(map[string]any{
			"url":               str("目标业务接口 URL"),
			"method":            str("HTTP 方法：POST|PUT|PATCH（默认 POST）"),
			"headers":           map[string]any{"type": "object", "description": "可选：请求头"},
			"alt_headers":       map[string]any{"type": "object", "description": "可选：第二身份请求头（用于跨账号资源重放校验）"},
			"body":              map[string]any{"type": "object", "description": "基准 JSON 请求体"},
			"numeric_fields":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "待测试的金额/数量/折扣字段名列表"},
			"step_skip_url":     str("可选：终态确认接口 URL（校验是否允许跳过前置步骤直接完成）"),
			"verify_url":        str("可选：事后订单/余额核验接口 URL"),
			"idempotency_probe": boolp("可选：在 AllowRace 允许时探测重复提交幂等约束"),
			"asset_id":          intp("可选：关联资产 ID"),
		}, "url"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URL              string            `json:"url"`
				Method           string            `json:"method"`
				Headers          map[string]string `json:"headers"`
				AltHeaders       map[string]string `json:"alt_headers"`
				Body             map[string]any    `json:"body"`
				NumericFields    []string          `json:"numeric_fields"`
				StepSkipURL      string            `json:"step_skip_url"`
				VerifyURL        string            `json:"verify_url"`
				IdempotencyProbe bool              `json:"idempotency_probe"`
				AssetID          int64             `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			mode, dryRun := t.domainSuiteDryRun()
			allowRace := true
			if t.programProfile != nil {
				allowRace = t.programProfile.AllowRace
			}
			reqMethod := strings.ToUpper(strings.TrimSpace(in.Method))
			if reqMethod == "" {
				reqMethod = http.MethodPost
			}
			if dryRun && !isSafeHTTPMethod(reqMethod) {
				return toolError("【Dry-Run 模式拦截】dry-run 模式禁止状态变更方法: " + reqMethod), nil
			}
			var holdRel func()
			if strings.TrimSpace(in.URL) != "" {
				rel, pErr := t.preflightProgramHTTP(ctx, reqMethod, strings.TrimSpace(in.URL))
				if pErr != nil {
					return toolError("【范围安全拦截】" + pErr.Error()), nil
				}
				holdRel = rel
				defer func() {
					if holdRel != nil {
						holdRel()
					}
				}()
			}
			if strings.TrimSpace(in.StepSkipURL) != "" {
				preCtx := ctx
				if holdRel != nil {
					preCtx = WithProgramSlotHeld(ctx)
				}
				rel, pErr := t.preflightProgramHTTP(preCtx, reqMethod, strings.TrimSpace(in.StepSkipURL))
				if pErr != nil {
					return toolError("【范围安全拦截】" + pErr.Error()), nil
				}
				if holdRel == nil {
					holdRel = rel
					defer func() {
						if holdRel != nil {
							holdRel()
						}
					}()
				} else if rel != nil {
					rel()
				}
			}
			if strings.TrimSpace(in.VerifyURL) != "" {
				preCtx := ctx
				if holdRel != nil {
					preCtx = WithProgramSlotHeld(ctx)
				}
				rel, pErr := t.preflightProgramHTTP(preCtx, http.MethodGet, strings.TrimSpace(in.VerifyURL))
				if pErr != nil {
					return toolError("【范围安全拦截】" + pErr.Error()), nil
				}
				if holdRel == nil {
					holdRel = rel
					defer func() {
						if holdRel != nil {
							holdRel()
						}
					}()
				} else if rel != nil {
					rel()
				}
			}
			if t.taskID > 0 && strings.TrimSpace(in.URL) != "" {
				if err := WaitTargetGuard(ctx, t.taskID, in.URL); err != nil {
					return jsonResult(map[string]any{"error": err.Error()})
				}
			}
			primHeaders, altHeaders := t.resolveDomainSuiteHeaders(in.Headers, in.AltHeaders)
			scriptPath := resolveSkillScript("skills", "business-fraud-testing", "scripts", "business_invariant_fuzzer.py")
			cfgBytes, _ := json.Marshal(map[string]any{
				"url":               in.URL,
				"method":            reqMethod,
				"headers":           primHeaders,
				"alt_headers":       altHeaders,
				"body":              in.Body,
				"numeric_fields":    in.NumericFields,
				"step_skip_url":     in.StepSkipURL,
				"verify_url":        in.VerifyURL,
				"idempotency_probe": in.IdempotencyProbe,
				"dry_run":           dryRun,
				"allow_race":        allowRace,
				"exploitation_mode": mode,
			})
			out, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, []string{scriptPath}, cfgBytes, RuntimeConfigSnapshot().EffectivePythonExecTimeout(), len(in.NumericFields)*4+4)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("business_invariant_fuzz failed: %v", err), "output": truncateUTF8Bytes(string(out), 2000)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": truncateUTF8Bytes(string(out), 2000)})
			}
			t.processDomainSuiteGuardFeedback(ctx, "business_invariant_fuzz", in.URL, res)
			if anoms, ok := res["anomalies"].([]any); ok {
				for _, ra := range anoms {
					am, _ := ra.(map[string]any)
					atype, _ := am["type"].(string)
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      ClassBusinessLogic,
						Name:       fmt.Sprintf("Business Logic Invariant Violation: %s", atype),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     []Capability{{Type: "BUSINESS_LOGIC", Key: strings.ToUpper(atype), Value: in.URL}},
						Context:    am,
					}, false)
				}
				if t.taskID > 0 && len(anoms) > 0 {
					tb := GetTaskBlackboard(t.taskID)
					host := extractHostFromRawURL(in.URL)
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:            host,
						EndpointPattern: in.URL,
						ToolName:        "business_invariant_fuzz",
						Class:           FailNone,
						Success:         true,
						Technique:       "business_invariant",
					})
					tb.RecordBreakthrough(host, "", in.URL, "business_invariant_fuzz", "business_invariant", "", "", "", "", "")
				}
			}
			return jsonResult(res)
		},
	)
}

// llmAppAudit executes skills/ai-llm-app-attack/scripts/llm_app_auditor.py against an authorized LLM app endpoint.
func (t *ToolSet) llmAppAudit() actool.CoreTool {
	return writeTool(
		"llm_app_audit",
		"【AI/LLM 应用边界与输出过滤审计】在任务授权作用域内对大模型应用接口执行分隔符边界测试、下游 Markdown/HTML XSS 渲染净化检测及多格式请求适配验证。",
		obj(map[string]any{
			"url":          str("目标 AI/LLM 对话或 API 接口 URL"),
			"prompt_field": str("请求 JSON 中承载用户输入的字段名（默认 message）"),
			"headers":      map[string]any{"type": "object", "description": "可选：请求头"},
			"body":         map[string]any{"type": "object", "description": "可选：附加 JSON 字段"},
			"canary":       str("可选：验证边界用的无害 Canary 标记"),
			"oob_url":      str("可选：用于工具调用 SSRF 边界校验的 OAST 回调 URL"),
			"vectordb_url": str("可选：待检查未授权暴露的 VectorDB (Chroma/Qdrant/Weaviate) 基础 URL"),
			"asset_id":     intp("可选：关联资产 ID"),
		}, "url"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				URL         string            `json:"url"`
				PromptField string            `json:"prompt_field"`
				Headers     map[string]string `json:"headers"`
				Body        map[string]any    `json:"body"`
				Canary      string            `json:"canary"`
				OOBURL      string            `json:"oob_url"`
				VectorDBURL string            `json:"vectordb_url"`
				AssetID     int64             `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			mode, dryRun := t.domainSuiteDryRun()
			if dryRun {
				return toolError("【Dry-Run 模式拦截】dry-run 模式禁止向 AI/LLM 接口发送 POST 探针"), nil
			}
			rel, err := t.preflightProgramHTTP(ctx, http.MethodPost, in.URL)
			if err != nil {
				return toolError("【范围安全拦截】" + err.Error()), nil
			}
			defer rel()
			if strings.TrimSpace(in.VectorDBURL) != "" {
				relV, vErr := t.preflightProgramHTTP(WithProgramSlotHeld(ctx), http.MethodGet, strings.TrimSpace(in.VectorDBURL))
				if vErr != nil {
					return toolError("【范围安全拦截】" + vErr.Error()), nil
				}
				if relV != nil {
					relV()
				}
			}
			if t.taskID > 0 && strings.TrimSpace(in.URL) != "" {
				if err := WaitTargetGuard(ctx, t.taskID, in.URL); err != nil {
					return jsonResult(map[string]any{"error": err.Error()})
				}
			}
			scriptPath := resolveSkillScript("skills", "ai-llm-app-attack", "scripts", "llm_app_auditor.py")
			cfgBytes, _ := json.Marshal(map[string]any{
				"url":               in.URL,
				"prompt_field":      in.PromptField,
				"headers":           in.Headers,
				"body":              in.Body,
				"canary":            in.Canary,
				"oob_url":           in.OOBURL,
				"vectordb_url":      in.VectorDBURL,
				"asset_id":          in.AssetID,
				"dry_run":           dryRun,
				"exploitation_mode": mode,
			})
			out, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, []string{scriptPath}, cfgBytes, RuntimeConfigSnapshot().EffectivePythonExecTimeout(), 8)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("llm_app_audit failed: %v", err), "output": truncateUTF8Bytes(string(out), 2000)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": truncateUTF8Bytes(string(out), 2000)})
			}
			t.processDomainSuiteGuardFeedback(ctx, "llm_app_audit", in.URL, res)
			if fList, ok := res["findings"].([]any); ok {
				for _, rf := range fList {
					fm, _ := rf.(map[string]any)
					ftype, _ := fm["type"].(string)
					pClass := ClassAIInjection
					if strings.Contains(ftype, "xss") {
						pClass = ClassXSS
					} else if strings.Contains(ftype, "vectordb") || strings.Contains(ftype, "rag") {
						pClass = ClassInfoLeak
					}
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      pClass,
						Name:       fmt.Sprintf("LLM Application Issue: %s", ftype),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     []Capability{{Type: "LLM_AUDIT", Key: strings.ToUpper(ftype), Value: in.URL}},
						Context:    fm,
					}, false)
				}
				if t.taskID > 0 && len(fList) > 0 {
					tb := GetTaskBlackboard(t.taskID)
					host := extractHostFromRawURL(in.URL)
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:            host,
						EndpointPattern: in.URL,
						ToolName:        "llm_app_audit",
						Class:           FailNone,
						Success:         true,
						Technique:       "llm_app_boundary",
					})
					tb.RecordBreakthrough(host, "", in.URL, "llm_app_audit", "llm_app_boundary", "", "", "", "", "")
				}
			}
			return jsonResult(res)
		},
	)
}

// smartContractAudit audits Solidity contracts inside a confined workspace directory for DeFi/EVM vulnerabilities.
func (t *ToolSet) smartContractAudit() actool.CoreTool {
	return readTool(
		"smart_contract_audit",
		"【Solidity 智能合约与 DeFi 安全静态/沙箱审计】在任务工作区内扫描 .sol 合约的重入 (CEI 违反)、tx.origin 鉴权、未检查外部调用、delegatecall 风险、ERC-4626 通胀、AMM 现货预言机依赖及 EIP-712 重放漏洞，并可选触发 Slither / Foundry test 本地验证。",
		obj(map[string]any{
			"project_dir": str("合约项目目录路径（须位于任务工作区内）"),
			"run_slither": boolp("可选：若环境安装 slither 则执行 JSON 扫描"),
			"run_forge":   boolp("可选：若环境安装 forge 则在本地运行 Foundry 测试"),
			"asset_id":    intp("可选：关联资产 ID"),
		}, "project_dir"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				ProjectDir string `json:"project_dir"`
				RunSlither bool   `json:"run_slither"`
				RunForge   bool   `json:"run_forge"`
				AssetID    int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			proj, pErr := resolveConfinedTaskPath(ctx, t.runDir, in.ProjectDir, false)
			if pErr != nil {
				return toolError("【路径越权拦截】" + pErr.Error()), nil
			}
			scriptPath := resolveSkillScript("skills", "smart-contract-audit", "scripts", "smart_contract_auditor.py")
			cfgBytes, _ := json.Marshal(map[string]any{
				"project_dir": proj,
				"run_slither": in.RunSlither,
				"run_forge":   in.RunForge,
			})
			out, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, []string{scriptPath}, cfgBytes, RuntimeConfigSnapshot().EffectivePythonExecTimeout(), 0)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("smart_contract_audit failed: %v", err), "output": truncateUTF8Bytes(string(out), 2000)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": truncateUTF8Bytes(string(out), 2000)})
			}
			if fList, ok := res["findings"].([]any); ok {
				for _, rf := range fList {
					fm, _ := rf.(map[string]any)
					ftype, _ := fm["type"].(string)
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      ClassWeb3DeFi,
						Name:       fmt.Sprintf("Smart Contract Issue: %s", ftype),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     []Capability{{Type: "SMART_CONTRACT", Key: strings.ToUpper(ftype), Value: proj}},
						Context:    fm,
					}, false)
				}
				if t.taskID > 0 && len(fList) > 0 {
					GetTaskBlackboard(t.taskID).RecordAttemptOutcome(AttemptOutcome{
						EndpointPattern: proj,
						ToolName:        "smart_contract_audit",
						Class:           FailNone,
						Success:         true,
						Technique:       "solidity_defi_audit",
					})
				}
			}
			return jsonResult(res)
		},
	)
}

// paymentSecurityAudit validates payment amount invariants, webhook HMAC signatures, and order IDOR isolation.
func (t *ToolSet) paymentSecurityAudit() actool.CoreTool {
	return writeTool(
		"payment_security_audit",
		"【支付安全与回调验签审计器】在授权作用域与 ProgramProfile（DryRun/AllowRace/RPS）策略控制下，自动检测负数/零/小数舍入篡改、币种不匹配、Webhook HMAC 签名绕过与订单越权（IDOR），并写入 PrimitiveGraph。",
		obj(map[string]any{
			"checkout_url":     str("可选：下单/结算接口 URL"),
			"webhook_url":      str("可选：支付回调通知 Webhook URL"),
			"order_url":        str("可选：订单详情查询 URL（用于双账号越权验证）"),
			"headers":          map[string]any{"type": "object", "description": "可选：主身份请求头"},
			"alt_headers":      map[string]any{"type": "object", "description": "可选：第二身份请求头（订单 IDOR 验证）"},
			"body":             map[string]any{"type": "object", "description": "可选：结算请求体基准 JSON"},
			"webhook_body":     map[string]any{"type": "object", "description": "可选：回调载荷示例"},
			"amount_field":     str("可选：金额字段名（默认 amount）"),
			"currency_field":   str("可选：币种字段名（默认 currency）"),
			"signature_header": str("可选：Webhook 签名请求头名（默认 X-Webhook-Signature）"),
			"asset_id":         intp("可选：关联资产 ID"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				CheckoutURL     string            `json:"checkout_url"`
				WebhookURL      string            `json:"webhook_url"`
				OrderURL        string            `json:"order_url"`
				Headers         map[string]string `json:"headers"`
				AltHeaders      map[string]string `json:"alt_headers"`
				Body            map[string]any    `json:"body"`
				WebhookBody     map[string]any    `json:"webhook_body"`
				AmountField     string            `json:"amount_field"`
				CurrencyField   string            `json:"currency_field"`
				SignatureHeader string            `json:"signature_header"`
				AssetID         int64             `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			var checkURLs []string
			for _, u := range []string{in.CheckoutURL, in.WebhookURL, in.OrderURL} {
				if strings.TrimSpace(u) != "" {
					checkURLs = append(checkURLs, strings.TrimSpace(u))
				}
			}
			if len(checkURLs) == 0 {
				return toolError("checkout_url / webhook_url / order_url 至少提供一项"), nil
			}
			mode, dryRun := t.domainSuiteDryRun()
			if dryRun && (strings.TrimSpace(in.CheckoutURL) != "" || strings.TrimSpace(in.WebhookURL) != "") {
				return toolError("【Dry-Run 模式拦截】dry-run 模式禁止执行状态变更的结算/Webhook POST 探针"), nil
			}
			var holdRel func()
			for _, u := range []string{in.CheckoutURL, in.WebhookURL} {
				if trimmed := strings.TrimSpace(u); trimmed != "" {
					preCtx := ctx
					if holdRel != nil {
						preCtx = WithProgramSlotHeld(ctx)
					}
					rel, pErr := t.preflightProgramHTTP(preCtx, http.MethodPost, trimmed)
					if pErr != nil {
						if holdRel != nil {
							holdRel()
						}
						return toolError("【范围安全拦截】" + pErr.Error()), nil
					}
					if holdRel == nil {
						holdRel = rel
					} else if rel != nil {
						rel()
					}
					if vErr := verifyProxiedTargetIPs(ctx, t.taskID, trimmed); vErr != nil {
						if holdRel != nil {
							holdRel()
						}
						return toolError("【SSRF/范围安全拦截】" + vErr.Error()), nil
					}
				}
			}
			if trimmed := strings.TrimSpace(in.OrderURL); trimmed != "" {
				preCtx := ctx
				if holdRel != nil {
					preCtx = WithProgramSlotHeld(ctx)
				}
				rel, pErr := t.preflightProgramHTTP(preCtx, http.MethodGet, trimmed)
				if pErr != nil {
					if holdRel != nil {
						holdRel()
					}
					return toolError("【范围安全拦截】" + pErr.Error()), nil
				}
				if holdRel == nil {
					holdRel = rel
				} else if rel != nil {
					rel()
				}
				if vErr := verifyProxiedTargetIPs(ctx, t.taskID, trimmed); vErr != nil {
					if holdRel != nil {
						holdRel()
					}
					return toolError("【SSRF/范围安全拦截】" + vErr.Error()), nil
				}
			}
			if holdRel != nil {
				defer holdRel()
			}
			if t.taskID > 0 {
				if err := WaitTargetGuard(ctx, t.taskID, checkURLs[0]); err != nil {
					return jsonResult(map[string]any{"error": err.Error()})
				}
			}
			primHeaders, altHeaders := t.resolveDomainSuiteHeaders(in.Headers, in.AltHeaders)
			scriptPath := resolveSkillScript("skills", "payment-security", "scripts", "payment_security_auditor.py")
			cfgBytes, _ := json.Marshal(map[string]any{
				"checkout_url":      in.CheckoutURL,
				"webhook_url":       in.WebhookURL,
				"order_url":         in.OrderURL,
				"headers":           primHeaders,
				"alt_headers":       altHeaders,
				"body":              in.Body,
				"webhook_body":      in.WebhookBody,
				"amount_field":      in.AmountField,
				"currency_field":    in.CurrencyField,
				"signature_header":  in.SignatureHeader,
				"dry_run":           dryRun,
				"exploitation_mode": mode,
			})
			out, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, []string{scriptPath}, cfgBytes, RuntimeConfigSnapshot().EffectivePythonExecTimeout(), 8)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("payment_security_audit failed: %v", err), "output": truncateUTF8Bytes(string(out), 2000)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": truncateUTF8Bytes(string(out), 2000)})
			}
			t.processDomainSuiteGuardFeedback(ctx, "payment_security_audit", checkURLs[0], res)
			if fList, ok := res["findings"].([]any); ok {
				for _, rf := range fList {
					fm, _ := rf.(map[string]any)
					ftype, _ := fm["type"].(string)
					pCls := ClassBusinessLogic
					if strings.Contains(ftype, "webhook") || strings.Contains(ftype, "idor") {
						pCls = ClassAuthBypass
					}
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      pCls,
						Name:       fmt.Sprintf("Payment Security Issue: %s", ftype),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     []Capability{{Type: "PAYMENT_FLAW", Key: strings.ToUpper(ftype), Value: checkURLs[0]}},
						Context:    fm,
					}, false)
				}
				if t.taskID > 0 && len(fList) > 0 {
					tb := GetTaskBlackboard(t.taskID)
					host := extractHostFromRawURL(checkURLs[0])
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:            host,
						EndpointPattern: checkURLs[0],
						ToolName:        "payment_security_audit",
						Class:           FailNone,
						Success:         true,
						Technique:       "payment_webhook_idor",
					})
					tb.RecordBreakthrough(host, "", checkURLs[0], "payment_security_audit", "payment_webhook_idor", "", "", "", "", "")
				}
			}
			return jsonResult(res)
		},
	)
}
