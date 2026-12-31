package agent

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/opsec"
	"github.com/Autumn-27/artex/payload"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

type chainPoVStep struct {
	Name         string            `json:"name"`
	Kind         string            `json:"kind,omitempty"` // "http" (default) | "local_binary"
	Method       string            `json:"method,omitempty"`
	URL          string            `json:"url,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Body         string            `json:"body,omitempty"`
	BinaryPath   string            `json:"binary_path,omitempty"`
	Args         []string          `json:"args,omitempty"`
	Extract      map[string]string `json:"extract,omitempty"` // var -> "json:a.b" | "regex:pat" | "header:X-Foo" | "cookie:session"
	ExpectStatus []int             `json:"expect_status,omitempty"`
	PrimitiveID  string            `json:"primitive_id,omitempty"`
}

type chainPoVOracle struct {
	ExpectStatus    []int  `json:"expect_status,omitempty"`
	BodyContains    string `json:"body_contains,omitempty"`
	BodyNotContains string `json:"body_not_contains,omitempty"`
	HeaderContains  string `json:"header_contains,omitempty"`
	MinBodyBytes    int    `json:"min_body_bytes,omitempty"`
	ExitCode        *int   `json:"exit_code,omitempty"`
	JSONPath        string `json:"json_path,omitempty"`
	JSONEquals      string `json:"json_equals,omitempty"`
	DiffFromStep    int    `json:"diff_from_step,omitempty"`
}

// forgeVerifyChainPoV executes an ordered, non-destructive multi-step causal chain
// (extracting state/tokens from step k into step k+1 and checking the final step
// against an assertion oracle) and mints a task-bound cryptographic povverify marker.
func (t *ToolSet) forgeVerifyChainPoV() actool.CoreTool {
	return writeTool(
		"forge_verify_chain_pov",
		"【多跳利用链非破坏性验证器】按因果顺序执行 1–8 步利用链验证（支持 HTTP 链与受控本地二进制验证），将第 k 步提取的变量/Token（json:/regex:/header:）安全注入第 k+1 步（{{step1.var}}），并对最终步运行确定性断言 Oracle。\n"+
			"严格遵循 task_scope / ProgramProfile / DryRun / SSRF 与沙箱路径边界；全部步骤与断言通过后自动签发加密验证标记（povverify:<nonce>:<hmac12>:pass）并把相关原语状态升级为 verified。",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"title": map[string]any{
					"type":        "string",
					"description": "Chain title describing the causal escalation path",
				},
				"chain_goal_primitive_id": map[string]any{
					"type":        "string",
					"description": "Optional goal Primitive ID in PrimitiveGraph to promote to verified upon pass",
				},
				"follow_redirects": map[string]any{
					"type":        "boolean",
					"description": "Follow HTTP redirects within scope (default true)",
				},
				"insecure_tls": map[string]any{
					"type":        "boolean",
					"description": "Skip TLS certificate chain verification for lab targets (default false)",
				},
				"steps": map[string]any{
					"type":        "array",
					"description": "Ordered chain verification steps (max 8)",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"name":          map[string]any{"type": "string"},
							"kind":          map[string]any{"type": "string", "description": "http (default) or local_binary"},
							"method":        map[string]any{"type": "string"},
							"url":           map[string]any{"type": "string"},
							"headers":       map[string]any{"type": "object"},
							"body":          map[string]any{"type": "string"},
							"binary_path":   map[string]any{"type": "string"},
							"args":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"extract":       map[string]any{"type": "object", "description": "Map variable name -> json:<dot.path> | regex:<re> | header:<Name> | cookie:<Name> (reuse via {{step1.var}} or {{urlencode:step1.var}})"},
							"expect_status": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
							"primitive_id":  map[string]any{"type": "string"},
						},
					},
				},
				"oracle": map[string]any{
					"type":        "object",
					"description": "Final step verification oracle",
					"properties": map[string]any{
						"expect_status":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
						"body_contains":     map[string]any{"type": "string"},
						"body_not_contains": map[string]any{"type": "string"},
						"header_contains":   map[string]any{"type": "string"},
						"min_body_bytes":    map[string]any{"type": "integer"},
						"exit_code":         map[string]any{"type": "integer"},
						"json_path":         map[string]any{"type": "string", "description": "JSON dot-path (supports * wildcard, e.g. users.*.role)"},
						"json_equals":       map[string]any{"type": "string"},
						"diff_from_step":    map[string]any{"type": "integer", "description": "1-indexed earlier step number whose body/status must differ from final step (state-diff oracle)"},
					},
				},
			},
			"required": []any{"steps"},
		},
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				Title                string         `json:"title"`
				ChainGoalPrimitiveID string         `json:"chain_goal_primitive_id"`
				FollowRedirects      *bool          `json:"follow_redirects"`
				InsecureTLS          bool           `json:"insecure_tls"`
				Steps                []chainPoVStep `json:"steps"`
				Oracle               chainPoVOracle `json:"oracle"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if len(in.Steps) == 0 {
				return toolError("steps 不能为空，至少需要 1 个验证步骤"), nil
			}
			capProf := EffectiveCapabilityProfile(t.taskID)
			if !capProf.IsUnlimited && capProf.Level < 16 && len(in.Steps) > 8 {
				return toolError("steps 最多支持 8 步，请拆分为聚焦验证链"), nil
			}
			rc := RuntimeConfigSnapshot()
			stepTimeout := 15 * time.Second
			if capProf.IsUnlimited || capProf.Level >= 16 {
				stepTimeout = 25 * time.Second
			}
			if rc != nil && rc.TimeoutScale > 0 && rc.TimeoutScale != 1.0 {
				stepTimeout = max(time.Second, time.Duration(float64(stepTimeout)*rc.TimeoutScale))
			}

			follow := true
			if in.FollowRedirects != nil {
				follow = *in.FollowRedirects
			}
			jar, _ := cookiejar.New(nil)
			client, err := t.buildValidatorHTTPClient(jar, follow, in.InsecureTLS, stepTimeout)
			if err != nil {
				return toolErrorf("初始化受控 HTTP 客户端失败: %v", err), nil
			}

			vars := map[string]string{}
			stepResults := make([]map[string]any, 0, len(in.Steps))
			stepBodies := make([]string, len(in.Steps))
			stepStatuses := make([]int, len(in.Steps))
			var transcript strings.Builder
			var lastStatus int
			var lastBody string
			var lastHeaders http.Header
			var lastExitCode int
			var lastExecErr string

			for idx, st := range in.Steps {
				stepLabel := fmt.Sprintf("step%d", idx+1)
				kind := strings.ToLower(strings.TrimSpace(st.Kind))
				if kind == "" {
					kind = "http"
				}

				switch kind {
				case "http":
					method := strings.ToUpper(strings.TrimSpace(st.Method))
					if method == "" {
						method = http.MethodGet
					}
					resolvedURL := substituteChainVars(strings.TrimSpace(st.URL), vars)
					if resolvedURL == "" {
						return jsonResult(map[string]any{
							"verified": false,
							"reason":   fmt.Sprintf("%s url 不能为空", stepLabel),
							"steps":    stepResults,
						})
					}
					rel, pErr := t.preflightProgramHTTP(ctx, method, resolvedURL)
					if pErr != nil {
						return toolErrorf("【范围/策略拦截】%s: %v", stepLabel, pErr), nil
					}
					mode := t.EffectiveExploitationMode()
					if mode == db.ExploitationModeNonDestructive && !isSafeHTTPMethod(method) {
						if u, uErr := url.Parse(resolvedURL); uErr == nil && reDestructivePath.MatchString(u.Path) {
							rel()
							return toolErrorf("【测试模态拦截】%s: 当前为 non_destructive 模式，禁止向敏感破坏性路径 (%s) 发送 %s 请求；如需验证请切换至 maximum_destructive 模式", stepLabel, u.Path, method), nil
						}
					}
					if sErr := verifyProxiedTargetIPs(ctx, t.taskID, resolvedURL); sErr != nil {
						rel()
						return toolErrorf("【SSRF/范围安全拦截】%s: %v", stepLabel, sErr), nil
					}
					resolvedBody := substituteChainVars(st.Body, vars)
					stepHeaders := make(map[string]string, len(st.Headers)+4)
					for hk, hv := range st.Headers {
						stepHeaders[hk] = substituteChainVars(hv, vars)
					}
					parsedStepURL, _ := url.Parse(resolvedURL)
					stepHost := ""
					stepPath := ""
					if parsedStepURL != nil {
						stepHost = parsedStepURL.Hostname()
						stepPath = parsedStepURL.Path
					}
					var tb *TaskBlackboard
					if t.taskID > 0 {
						tb = GetTaskBlackboard(t.taskID)
						if bp := tb.ActiveBypassPolicyForEndpoint(stepHost, stepPath); bp != nil {
							if bp.ContentType != "" && headerCI(stepHeaders, "Content-Type") == "" {
								stepHeaders["Content-Type"] = bp.ContentType
							}
							if bp.HeaderTrick != "" {
								if hk, hv, ok := strings.Cut(bp.HeaderTrick, ":"); ok {
									hk = strings.TrimSpace(hk)
									if headerCI(stepHeaders, hk) == "" {
										stepHeaders[hk] = strings.TrimSpace(hv)
									}
								}
							}
						}
					}

					maxStepWaves := capProf.ValidatorWAFWaves
					unlimitedWaves := capProf.IsKnobUnlimited(maxStepWaves) || capProf.IsUnlimited
					stallCutoff := capProf.Protection.UnlimitedStallCutoff
					if stallCutoff <= 0 {
						stallCutoff = 4
					}
					if !unlimitedWaves && maxStepWaves <= 0 {
						maxStepWaves = 3
					}

					var resp *http.Response
					var doErr error
					var rawBytes []byte
					var bodyStr string
					var fc FailureClassification
					initCap := maxStepWaves
					if unlimitedWaves {
						initCap = max(stallCutoff*2, 8)
					}
					adaptedTechniques := make([]string, 0, initCap)
					var lastStepFailClass FailureClass
					sameFailStreak := 0

					for wave := 0; unlimitedWaves || wave < maxStepWaves; wave++ {
						if err := WaitTargetGuard(ctx, t.taskID, resolvedURL); err != nil {
							rel()
							return toolErrorf("%s guard wait aborted: %v", stepLabel, err), nil
						}
						var bodyReader io.Reader
						if resolvedBody != "" {
							bodyReader = strings.NewReader(resolvedBody)
						}
						stepCtx, cancel := context.WithTimeout(ctx, stepTimeout)
						req, rErr := http.NewRequestWithContext(stepCtx, method, resolvedURL, bodyReader)
						if rErr != nil {
							cancel()
							rel()
							return jsonResult(map[string]any{
								"verified": false,
								"reason":   fmt.Sprintf("%s 构造请求失败: %v", stepLabel, rErr),
								"steps":    stepResults,
							})
						}
						for hk, hv := range stepHeaders {
							req.Header.Set(hk, hv)
						}
						if rt := t.CRSRuntime(); rt != nil {
							for _, art := range rt.PeekAuthArtifacts() {
								if strings.TrimSpace(art.Value) == "" {
									continue
								}
								if artHost := extractHostFromRawURL(art.OriginURL); artHost != "" && stepHost != "" && !chainHostMatches(stepHost, artHost) {
									continue
								}
								hk := strings.TrimSpace(art.Header)
								if hk == "" && art.Kind == "cookie" {
									hk = "Cookie"
								}
								if hk != "" && req.Header.Get(hk) == "" {
									req.Header.Set(hk, art.Value)
								}
							}
						}
						resp, doErr = client.Do(req)
						if doErr == nil && resp != nil {
							rawBytes, _ = io.ReadAll(io.LimitReader(resp.Body, 512*1024))
							_ = resp.Body.Close()
							bodyStr = string(rawBytes)
						}
						cancel()
						if doErr != nil || resp == nil {
							break
						}
						statusMatched := false
						if len(st.ExpectStatus) > 0 {
							statusMatched = intInSlice(resp.StatusCode, st.ExpectStatus)
						} else {
							statusMatched = resp.StatusCode < 400
						}
						hdrFlat := make(map[string]string, len(resp.Header))
						for hk, hvals := range resp.Header {
							if len(hvals) > 0 {
								hdrFlat[hk] = hvals[0]
							}
						}
						fc = ClassifyFailureCatchAll(resp.StatusCode, hdrFlat, bodyStr, !statusMatched && resp.StatusCode >= 400)
						if statusMatched && fc.Class != FailHumanChallenge {
							if stepHost != "" && resp.StatusCode >= 200 && resp.StatusCode < 300 {
								RecordTargetGuardSuccess(t.taskID, stepHost)
							}
							if tb != nil && len(adaptedTechniques) > 0 && resp.StatusCode < 400 {
								ctSent := headerCI(stepHeaders, "Content-Type")
								tb.RecordAttemptOutcome(AttemptOutcome{
									Host:            stepHost,
									WAFVendor:       fc.WAFVendor,
									EndpointPattern: stepPath,
									ToolName:        "forge_verify_chain_pov",
									Class:           lastStepFailClass,
									Success:         true,
									Technique:       strings.Join(adaptedTechniques, "->"),
									ContentType:     ctSent,
								})
							}
							break
						}

						if resp.StatusCode == 403 || resp.StatusCode == 406 || resp.StatusCode == 423 || resp.StatusCode == 429 || resp.StatusCode == 503 ||
							fc.Class == FailWAFBlock || fc.Class == FailRateLimited || fc.Class == FailFingerprintBlock {
							RecordTargetGuardSignal(t.taskID, stepHost, resp.StatusCode, fc.Class, fc.RetryAfterSec, bodyStr)
						}
						if fc.Class != FailNone && fc.Class == lastStepFailClass {
							sameFailStreak++
						} else {
							sameFailStreak = 1
						}
						if tb != nil && fc.Class != FailNone {
							lastStepFailClass = fc.Class
							tb.RecordFailure(fc)
							tb.RecordAttemptOutcome(AttemptOutcome{
								Host:            stepHost,
								WAFVendor:       fc.WAFVendor,
								EndpointPattern: stepPath,
								ToolName:        "forge_verify_chain_pov",
								Class:           fc.Class,
								Success:         false,
								Technique:       method,
								ErrorSample:     bodyStr,
							})
						}
						if (!unlimitedWaves && wave+1 >= maxStepWaves) || statusMatched || (unlimitedWaves && sameFailStreak >= stallCutoff) {
							break
						}
						if fc.Class == FailHumanChallenge {
							if clr := t.maybeTriggerHumanClearance(ctx, resolvedURL, resp.StatusCode, fc, true); clr != nil && clr.Resolved {
								adaptedTechniques = append(adaptedTechniques, "human_browser_clearance")
								continue
							}
							break
						}
						if fc.Class == FailRateLimited || resp.StatusCode == 429 {
							maxBackoffSec := 30
							if capProf.ValidatorBackoffMaxMs > 0 {
								maxBackoffSec = max(2, capProf.ValidatorBackoffMaxMs/1000)
							}
							shift := min(wave+1, 5)
							backoff := time.Duration(min(maxBackoffSec, 1<<shift)) * time.Second
							if fc.RetryAfterSec > 0 && fc.RetryAfterSec <= maxBackoffSec && time.Duration(fc.RetryAfterSec)*time.Second > backoff {
								backoff = time.Duration(fc.RetryAfterSec) * time.Second
							}
							select {
							case <-ctx.Done():
								rel()
								return toolErrorf("%s aborted while backing off 429: %v", stepLabel, ctx.Err()), nil
							case <-time.After(backoff):
							}
							adaptedTechniques = append(adaptedTechniques, "rate_limit_backoff")
							continue
						}
						if fc.Class == FailWAFBlock || fc.Class == FailFingerprintBlock || fc.Class == FailContentTypeReject || resp.StatusCode == 403 || resp.StatusCode == 500 {
							_ = opsec.RotateTargetProfile(t.taskID, stepHost)
							if t.taskID > 0 {
								_ = triggerEgressRotate(t.taskID, stepHost, string(fc.Class))
							}
							switch wave % 3 {
							case 0:
								if headerCI(stepHeaders, "X-Original-URL") == "" && stepPath != "" {
									stepHeaders["X-Original-URL"] = stepPath
								}
								if headerCI(stepHeaders, "X-Forwarded-For") == "" {
									stepHeaders["X-Forwarded-For"] = "127.0.0.1"
								}
								adaptedTechniques = append(adaptedTechniques, "waf_header_pivot")
							case 1:
								if strings.EqualFold(headerCI(stepHeaders, "Content-Type"), "application/json") {
									stepHeaders["Content-Type"] = "application/x-www-form-urlencoded"
								} else if headerCI(stepHeaders, "Content-Type") == "" && resolvedBody != "" {
									stepHeaders["Content-Type"] = "application/json; charset=utf-8"
								}
								adaptedTechniques = append(adaptedTechniques, "content_type_pivot")
							default:
								adaptedTechniques = append(adaptedTechniques, "egress_opsec_rotate")
							}
							continue
						}
						break
					}
					rel()
					if doErr != nil || resp == nil {
						return jsonResult(map[string]any{
							"verified": false,
							"reason":   fmt.Sprintf("%s 请求失败: %v", stepLabel, doErr),
							"steps":    stepResults,
						})
					}
					lastStatus = resp.StatusCode
					lastBody = bodyStr
					lastHeaders = resp.Header.Clone()
					stepBodies[idx] = bodyStr
					stepStatuses[idx] = resp.StatusCode

					if len(st.ExpectStatus) > 0 && !intInSlice(resp.StatusCode, st.ExpectStatus) {
						return jsonResult(map[string]any{
							"verified": false,
							"reason":   fmt.Sprintf("%s 状态码 %d 不在预期 %v 中", stepLabel, resp.StatusCode, st.ExpectStatus),
							"steps":    stepResults,
						})
					}
					extractedKeys := extractChainVars(stepLabel, bodyStr, resp.Header, st.Extract, vars)
					snippet := truncateUTF8Bytes(bodyStr, 320)
					fmt.Fprintf(&transcript, "[%s] %s %s -> %d (%d bytes)\n", stepLabel, method, resolvedURL, resp.StatusCode, len(rawBytes))
					stepResults = append(stepResults, map[string]any{
						"step":           idx + 1,
						"name":           st.Name,
						"kind":           kind,
						"method":         method,
						"url":            resolvedURL,
						"status":         resp.StatusCode,
						"body_bytes":     len(rawBytes),
						"extracted_vars": extractedKeys,
						"body_snippet":   snippet,
					})

				case "local_binary":
					base := t.defaultWorkPath("fuzz_workspace")
					relBin := strings.TrimSpace(st.BinaryPath)
					if relBin == "" {
						return jsonResult(map[string]any{
							"verified": false,
							"reason":   fmt.Sprintf("%s local_binary 需要 binary_path", stepLabel),
							"steps":    stepResults,
						})
					}
					cleanBin, pathErr := cleanChainBinaryPath(base, relBin)
					if pathErr != nil {
						return toolErrorf("【路径安全拦截】%s: %v", stepLabel, pathErr), nil
					}
					if pp, ok := guard.PathPolicyFromContext(ctx); ok {
						if reason, blocked := pp.ValidatePath(cleanBin, base, false); blocked {
							return toolErrorf("【路径安全拦截】%s: %s", stepLabel, reason), nil
						}
					}
					resolvedArgs := make([]string, len(st.Args))
					for i, a := range st.Args {
						resolvedArgs[i] = substituteChainVars(a, vars)
					}
					binTimeout := 10 * time.Second
					if rc != nil && rc.TimeoutScale > 0 && rc.TimeoutScale != 1.0 {
						binTimeout = max(time.Second, time.Duration(float64(binTimeout)*rc.TimeoutScale))
					}
					stepCtx, cancel := context.WithTimeout(ctx, binTimeout)
					out, execErr := sandbox.RunToolExec(stepCtx, sandbox.ExecRequest{
						Program:    cleanBin,
						Args:       resolvedArgs,
						WorkingDir: filepath.Dir(cleanBin),
						Timeout:    binTimeout,
					})
					cancel()
					lastBody = string(out)
					lastExitCode = 0
					lastExecErr = ""
					if execErr != nil {
						lastExitCode = 1
						var ee *exec.ExitError
						if errors.As(execErr, &ee) && ee.ExitCode() != 0 {
							lastExitCode = ee.ExitCode()
						}
						lastExecErr = execErr.Error()
						if strings.TrimSpace(lastBody) == "" {
							lastBody = lastExecErr
						}
					}
					stepBodies[idx] = lastBody
					stepStatuses[idx] = lastExitCode
					extractedKeys := extractChainVars(stepLabel, lastBody, nil, st.Extract, vars)
					if lastExecErr != "" {
						fmt.Fprintf(&transcript, "[%s] BIN %s -> exit=%d (%d bytes, err=%s)\n", stepLabel, filepath.Base(cleanBin), lastExitCode, len(out), lastExecErr)
					} else {
						fmt.Fprintf(&transcript, "[%s] BIN %s -> exit=%d (%d bytes)\n", stepLabel, filepath.Base(cleanBin), lastExitCode, len(out))
					}
					stepRec := map[string]any{
						"step":           idx + 1,
						"name":           st.Name,
						"kind":           kind,
						"binary":         filepath.Base(cleanBin),
						"exit_code":      lastExitCode,
						"extracted_vars": extractedKeys,
						"output_len":     len(out),
					}
					if lastExecErr != "" {
						stepRec["error"] = lastExecErr
					}
					stepResults = append(stepResults, stepRec)

				default:
					return toolErrorf("不支持的 step kind: %s", kind), nil
				}
			}

			// Evaluate final-step deterministic oracle.
			hasOracleAssertion := len(in.Oracle.ExpectStatus) > 0 ||
				strings.TrimSpace(in.Oracle.BodyContains) != "" ||
				strings.TrimSpace(in.Oracle.JSONPath) != "" ||
				in.Oracle.DiffFromStep > 0 ||
				strings.TrimSpace(in.Oracle.HeaderContains) != "" ||
				in.Oracle.ExitCode != nil ||
				in.Oracle.MinBodyBytes > 0
			if !hasOracleAssertion {
				return jsonResult(map[string]any{
					"verified": false,
					"reason":   "oracle 断言不能为空：至少需要提供 expect_status、body_contains、json_path、diff_from_step、header_contains、exit_code 或 min_body_bytes 中的一项",
					"steps":    stepResults,
				})
			}
			if len(in.Oracle.ExpectStatus) > 0 && !intInSlice(lastStatus, in.Oracle.ExpectStatus) {
				return jsonResult(map[string]any{
					"verified": false,
					"reason":   fmt.Sprintf("最终步状态码 %d 不满足 oracle.expect_status %v", lastStatus, in.Oracle.ExpectStatus),
					"steps":    stepResults,
				})
			}
			if in.Oracle.ExitCode != nil && lastExitCode != *in.Oracle.ExitCode {
				reason := fmt.Sprintf("最终步退出码 %d != 预期 %d", lastExitCode, *in.Oracle.ExitCode)
				if lastExecErr != "" {
					reason += " (" + lastExecErr + ")"
				}
				return jsonResult(map[string]any{
					"verified": false,
					"reason":   reason,
					"steps":    stepResults,
				})
			}
			if in.Oracle.MinBodyBytes > 0 && len(lastBody) < in.Oracle.MinBodyBytes {
				return jsonResult(map[string]any{
					"verified": false,
					"reason":   fmt.Sprintf("最终步响应字节数 %d < min_body_bytes %d", len(lastBody), in.Oracle.MinBodyBytes),
					"steps":    stepResults,
				})
			}
			if sub := substituteChainVars(in.Oracle.BodyContains, vars); sub != "" && !strings.Contains(lastBody, sub) {
				return jsonResult(map[string]any{
					"verified": false,
					"reason":   fmt.Sprintf("最终步响应未命中 oracle.body_contains=%q", sub),
					"steps":    stepResults,
				})
			}
			if neg := substituteChainVars(in.Oracle.BodyNotContains, vars); neg != "" && strings.Contains(lastBody, neg) {
				return jsonResult(map[string]any{
					"verified": false,
					"reason":   fmt.Sprintf("最终步响应包含禁止特征 oracle.body_not_contains=%q", neg),
					"steps":    stepResults,
				})
			}
			if jp := strings.TrimSpace(in.Oracle.JSONPath); jp != "" {
				var parsedFinal any
				if json.Unmarshal([]byte(lastBody), &parsedFinal) != nil {
					return jsonResult(map[string]any{
						"verified": false,
						"reason":   "最终步响应非合法 JSON，无法断言 oracle.json_path",
						"steps":    stepResults,
					})
				}
				gotVal := lookupJSONDotPath(parsedFinal, jp)
				wantVal := substituteChainVars(in.Oracle.JSONEquals, vars)
				if gotVal == "" || (wantVal != "" && gotVal != wantVal) {
					return jsonResult(map[string]any{
						"verified": false,
						"reason":   fmt.Sprintf("oracle.json_path=%q 实际值 %q != 预期 %q", jp, gotVal, wantVal),
						"steps":    stepResults,
					})
				}
			}
			if in.Oracle.DiffFromStep > 0 {
				refIdx := in.Oracle.DiffFromStep - 1
				if refIdx < 0 || refIdx >= len(stepBodies)-1 {
					return jsonResult(map[string]any{
						"verified": false,
						"reason":   fmt.Sprintf("oracle.diff_from_step=%d 超出前置步骤范围", in.Oracle.DiffFromStep),
						"steps":    stepResults,
					})
				}
				if lastBody == stepBodies[refIdx] && lastStatus == stepStatuses[refIdx] {
					return jsonResult(map[string]any{
						"verified": false,
						"reason":   fmt.Sprintf("最终步状态/响应体与 step%d 完全相同，未观察到状态差异", in.Oracle.DiffFromStep),
						"steps":    stepResults,
					})
				}
			}
			if hdrSub := strings.TrimSpace(in.Oracle.HeaderContains); hdrSub != "" {
				foundHdr := false
				for k, vs := range lastHeaders {
					joined := k + ": " + strings.Join(vs, ", ")
					if strings.Contains(strings.ToLower(joined), strings.ToLower(hdrSub)) {
						foundHdr = true
						break
					}
				}
				if !foundHdr {
					return jsonResult(map[string]any{
						"verified": false,
						"reason":   fmt.Sprintf("最终步响应头未命中 oracle.header_contains=%q", hdrSub),
						"steps":    stepResults,
					})
				}
			}

			marker := MintValidationMarker(t.taskID, "povverify")
			ledger, _ := ToolOutputsFromContext(ctx)
			if ledger != nil {
				ledger.Add(transcript.String() + marker)
			}
			var assetIDs []int64
			seenAsset := map[int64]bool{}
			addAssetID := func(id int64) {
				if id > 0 && !seenAsset[id] {
					seenAsset[id] = true
					assetIDs = append(assetIDs, id)
				}
			}
			chainVulnClass := strings.TrimSpace(in.Title)
			if pg := t.PrimitiveGraph(); pg != nil {
				if !pg.HasStore() && t.ps != nil && t.taskID > 0 {
					pg.AttachStore(t.taskID, t.ps)
				}
				for _, st := range in.Steps {
					if pid := strings.TrimSpace(st.PrimitiveID); pid != "" {
						pg.UpdateConfidence(pid, "verified")
						if p, ok := pg.Get(pid); ok {
							addAssetID(p.AssetID)
						}
					}
				}
				if gid := strings.TrimSpace(in.ChainGoalPrimitiveID); gid != "" {
					pg.UpdateConfidence(gid, "verified")
					pg.UpdateState(gid, "consumed")
					if gp, ok := pg.Get(gid); ok {
						addAssetID(gp.AssetID)
						if gp.Class != "" {
							chainVulnClass = string(gp.Class)
						}
					}
				}
			}
			if gid := strings.TrimSpace(in.ChainGoalPrimitiveID); gid != "" {
				GetTaskBlackboard(t.taskID).MarkChainSettled(gid)
			}
			if rt := t.CRSRuntime(); rt != nil {
				rt.EmitEvent("crs_chain_pov_verified", in.Title, marker)
			}
			variantCount := 0
			variantNote := ""
			if len(assetIDs) > 0 && t.ts != nil && t.as != nil && t.taskID > 0 {
				variantCount, variantNote = DispatchVariantIntentsWithLedger(t, chainVulnClass, "high", marker+"\n"+transcript.String(), 0, 0, assetIDs, ledger)
			}

			resp := map[string]any{
				"verified":          true,
				"title":             in.Title,
				"exploitation_mode": t.EffectiveExploitationMode(),
				"proof_marker":      marker,
				"steps_count":       len(stepResults),
				"step_results":      stepResults,
				"transcript":        transcript.String(),
				"guidance":          "多跳利用链验证通过！请将 proof_marker 与关键实测输出附入 report_finding.evidence 以完成可核验上报与 playbook 沉淀。",
			}
			if variantCount > 0 {
				resp["variant_intents_dispatched"] = variantCount
				resp["variant_note"] = variantNote
			}
			return jsonResult(resp)
		},
	)
}

var (
	reChainSHA256  = regexp.MustCompile(`\{\{sha256:([^{}]*)\}\}`)
	reChainHMAC256 = regexp.MustCompile(`\{\{hmac_sha256:([^:{}]+):([^{}]*)\}\}`)
	reChainHMAC512 = regexp.MustCompile(`\{\{hmac_sha512:([^:{}]+):([^{}]*)\}\}`)
	reChainJWTHS   = regexp.MustCompile(`\{\{jwt_hs256:([^:{}]*):(.+?)\}\}`)
	reChainJWTNone = regexp.MustCompile(`\{\{jwt_none:(.+?)\}\}`)
)

func chainHostMatches(stepHost, artifactHost string) bool {
	sh := strings.ToLower(strings.TrimSpace(stepHost))
	ah := strings.ToLower(strings.TrimSpace(artifactHost))
	if sh == "" || ah == "" {
		return false
	}
	return sh == ah || strings.HasSuffix(sh, "."+ah) || strings.HasSuffix(ah, "."+sh)
}

func mintJWT(alg, secret, payloadJSON string) string {
	hdrJSON := fmt.Sprintf(`{"alg":%q,"typ":"JWT"}`, alg)
	hdrB64 := base64.RawURLEncoding.EncodeToString([]byte(hdrJSON))
	payB64 := base64.RawURLEncoding.EncodeToString([]byte(payloadJSON))
	signingInput := hdrB64 + "." + payB64
	if strings.EqualFold(alg, "none") {
		return signingInput + "."
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sigB64
}

func substituteChainVars(tmpl string, vars map[string]string) string {
	out := tmpl
	if len(vars) > 0 {
		keys := make([]string, 0, len(vars))
		for k := range vars {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool {
			if len(keys[i]) != len(keys[j]) {
				return len(keys[i]) > len(keys[j])
			}
			return keys[i] < keys[j]
		})
		for _, k := range keys {
			v := vars[k]
			out = strings.ReplaceAll(out, "{{"+k+"}}", v)
			out = strings.ReplaceAll(out, "{{urlencode:"+k+"}}", url.QueryEscape(v))
		}
	}
	out = reChainSHA256.ReplaceAllStringFunc(out, func(m string) string {
		sub := reChainSHA256.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		return payload.TransformWebPayload(sub[1], "sha256_hex")
	})
	out = reChainHMAC256.ReplaceAllStringFunc(out, func(m string) string {
		sub := reChainHMAC256.FindStringSubmatch(m)
		if len(sub) < 3 {
			return m
		}
		return payload.TransformWebPayload(sub[2], "hmac_sha256:"+sub[1])
	})
	out = reChainHMAC512.ReplaceAllStringFunc(out, func(m string) string {
		sub := reChainHMAC512.FindStringSubmatch(m)
		if len(sub) < 3 {
			return m
		}
		return payload.TransformWebPayload(sub[2], "hmac_sha512:"+sub[1])
	})
	out = reChainJWTHS.ReplaceAllStringFunc(out, func(m string) string {
		sub := reChainJWTHS.FindStringSubmatch(m)
		if len(sub) < 3 {
			return m
		}
		return mintJWT("HS256", sub[1], sub[2])
	})
	out = reChainJWTNone.ReplaceAllStringFunc(out, func(m string) string {
		sub := reChainJWTNone.FindStringSubmatch(m)
		if len(sub) < 2 {
			return m
		}
		return mintJWT("none", "", sub[1])
	})
	return out
}

func extractChainVars(stepLabel, body string, hdrs http.Header, spec map[string]string, dst map[string]string) []string {
	var extracted []string
	var parsedJSON any
	jsonLoaded := false
	for varName, rule := range spec {
		vName := strings.TrimSpace(varName)
		if vName == "" {
			continue
		}
		var val string
		switch {
		case strings.HasPrefix(rule, "json:"):
			if !jsonLoaded {
				_ = json.Unmarshal([]byte(body), &parsedJSON)
				jsonLoaded = true
			}
			val = lookupJSONDotPath(parsedJSON, strings.TrimSpace(strings.TrimPrefix(rule, "json:")))
		case strings.HasPrefix(rule, "regex:"):
			pat := strings.TrimPrefix(rule, "regex:")
			if re, err := regexp.Compile(pat); err == nil {
				if m := re.FindStringSubmatch(body); len(m) > 1 {
					val = m[1]
				} else if len(m) == 1 {
					val = m[0]
				}
			}
		case strings.HasPrefix(rule, "header:") && hdrs != nil:
			hKey := strings.TrimSpace(strings.TrimPrefix(rule, "header:"))
			val = strings.TrimSpace(hdrs.Get(hKey))
		case strings.HasPrefix(rule, "cookie:") && hdrs != nil:
			cKey := strings.TrimSpace(strings.TrimPrefix(rule, "cookie:"))
			for _, sc := range hdrs.Values("Set-Cookie") {
				semi := strings.IndexByte(sc, ';')
				kv := sc
				if semi >= 0 {
					kv = sc[:semi]
				}
				if eq := strings.IndexByte(kv, '='); eq > 0 && strings.EqualFold(strings.TrimSpace(kv[:eq]), cKey) {
					val = strings.TrimSpace(kv[eq+1:])
					break
				}
			}
		}
		if val != "" {
			dst[stepLabel+"."+vName] = val
			dst[vName] = val
			extracted = append(extracted, stepLabel+"."+vName)
		}
	}
	return extracted
}

func lookupJSONDotPath(root any, path string) string {
	parts := strings.Split(path, ".")
	return lookupJSONParts(root, parts)
}

func lookupJSONParts(cur any, parts []string) string {
	for idx, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || cur == nil {
			return ""
		}
		if part == "*" {
			rest := parts[idx+1:]
			switch typed := cur.(type) {
			case []any:
				for _, elem := range typed {
					if val := lookupJSONParts(elem, rest); val != "" {
						return val
					}
				}
				return ""
			case map[string]any:
				keys := make([]string, 0, len(typed))
				for k := range typed {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					if val := lookupJSONParts(typed[k], rest); val != "" {
						return val
					}
				}
				return ""
			default:
				return ""
			}
		}
		switch typed := cur.(type) {
		case map[string]any:
			cur = typed[part]
		case []any:
			n, err := strconv.Atoi(part)
			if err != nil || n < 0 || n >= len(typed) {
				return ""
			}
			cur = typed[n]
		default:
			return ""
		}
	}
	switch v := cur.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		return strconv.FormatBool(v)
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

func intInSlice(v int, list []int) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

func cleanChainBinaryPath(baseDir, relPath string) (string, error) {
	baseAbs, err := filepath.Abs(strings.TrimSpace(baseDir))
	if err != nil {
		return "", err
	}
	cand := relPath
	if !filepath.IsAbs(cand) {
		cand = filepath.Join(baseAbs, cand)
	}
	candAbs, err := filepath.Abs(cand)
	if err != nil {
		return "", err
	}
	rel, err := filepath.Rel(baseAbs, candAbs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("binary path %q escapes sandbox workspace %q", relPath, baseAbs)
	}
	if realBase, bErr := filepath.EvalSymlinks(baseAbs); bErr == nil {
		if realCand, cErr := filepath.EvalSymlinks(candAbs); cErr == nil {
			rRel, rErr := filepath.Rel(realBase, realCand)
			if rErr != nil || rRel == ".." || strings.HasPrefix(rRel, ".."+string(filepath.Separator)) {
				return "", fmt.Errorf("symlink %q escapes sandbox workspace", relPath)
			}
		}
	}
	return candAbs, nil
}
