package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	actool "github.com/Autumn-27/norma/tool"
)

// apiFuzzSharedDir resolves <taskRoot>/shared/api_fuzz and ensures shared group
// rw permissions (0770 dirs, 0660 files) across artex (1000) and artex-runner (1001).
func (t *ToolSet) apiFuzzSharedDir(sub string) (string, error) {
	base := t.sharedDir()
	if base == "" {
		base = t.defaultWorkPath("fuzz_workspace", "shared")
	}
	if abs, err := filepath.Abs(base); err == nil {
		base = abs
	}
	target := filepath.Join(base, "api_fuzz")
	if strings.TrimSpace(sub) != "" {
		cleanSub := strings.Trim(sanitizeScriptName(sub), ".")
		if cleanSub != "" {
			target = filepath.Join(target, cleanSub)
		}
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o770); err != nil {
		return "", err
	}
	_ = os.Chmod(filepath.Dir(target), 0o770)
	if err := os.MkdirAll(target, 0o770); err != nil {
		return "", err
	}
	_ = os.Chmod(target, 0o770)
	return target, nil
}

func writeSharedGroupFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o770); err != nil {
		return err
	}
	_ = os.Chmod(filepath.Dir(path), 0o770)
	if err := os.WriteFile(path, data, 0o660); err != nil {
		return err
	}
	_ = os.Chmod(path, 0o660)
	return nil
}

func (t *ToolSet) checkAPIFuzzPath(ctx context.Context, rawPath string, isWrite bool) (string, bool) {
	rawPath = strings.TrimSpace(rawPath)
	if rawPath == "" {
		return "", false
	}
	pp, ok := guard.PathPolicyFromContext(ctx)
	if !ok {
		return "", false
	}
	return pp.ValidatePath(rawPath, t.runDir, isWrite)
}

// 1. api_ingest_surface
func (t *ToolSet) apiIngestSurface() actool.CoreTool {
	return writeTool(
		"api_ingest_surface",
		"【API 攻击面摄取与依赖图构建】融合 OpenAPI 2.0/3.x（含 $ref/requestBody/allOf）、GraphQL Introspection、Postman 集合、URL 列表或已知流量样本，生成结构化的 Producer→Consumer 依赖图（api_surface.json）并标注高危参数（IDOR/SSRF/SQLi/RCE/MassAssignment）。",
		obj(map[string]any{
			"base_url":      str("目标 API 基础 URL（如 https://api.target.com/v1）"),
			"contract_url":  str("可选：自动安全抓取 OpenAPI/Swagger/GraphQL 契约 JSON 的 URL"),
			"contract_json": str("可选：直接传入 OpenAPI/Swagger/GraphQL 契约 JSON 原文"),
			"contract_path": str("可选：工作区内契约 JSON 文件路径"),
			"traffic_path":  str("可选：工作区内捕获流量 JSON 数组文件路径"),
			"urls":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：已发现的 API URL 列表"},
			"out_dir":       str("可选：输出目录（默认写入任务共享 shared/api_fuzz/ 下以便 runner 访问）"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				BaseURL      string   `json:"base_url"`
				ContractURL  string   `json:"contract_url"`
				ContractJSON string   `json:"contract_json"`
				ContractPath string   `json:"contract_path"`
				TrafficPath  string   `json:"traffic_path"`
				Urls         []string `json:"urls"`
				OutDir       string   `json:"out_dir"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}

			outDir := strings.TrimSpace(a.OutDir)
			if outDir == "" {
				var derr error
				outDir, derr = t.apiFuzzSharedDir("surface_" + randomHex(4))
				if derr != nil {
					return toolErrorf("创建共享 api_fuzz 目录失败: %v", derr), nil
				}
			} else {
				if reason, blocked := t.checkAPIFuzzPath(ctx, outDir, true); blocked {
					return toolError("【沙箱路径拦截】" + reason), nil
				}
				if err := os.MkdirAll(outDir, 0o770); err != nil {
					return toolErrorf("创建 out_dir 失败: %v", err), nil
				}
				_ = os.Chmod(outDir, 0o770)
			}
			if reason, blocked := t.checkAPIFuzzPath(ctx, a.ContractPath, false); blocked {
				return toolError("【沙箱路径拦截】" + reason), nil
			}
			if reason, blocked := t.checkAPIFuzzPath(ctx, a.TrafficPath, false); blocked {
				return toolError("【沙箱路径拦截】" + reason), nil
			}

			contractFile := strings.TrimSpace(a.ContractPath)
			if contractFile == "" && strings.TrimSpace(a.ContractJSON) != "" {
				contractFile = filepath.Join(outDir, "input_contract.json")
				if err := writeSharedGroupFile(contractFile, []byte(a.ContractJSON)); err != nil {
					return toolErrorf("写入 input_contract.json 失败: %v", err), nil
				}
			} else if contractFile == "" && strings.TrimSpace(a.ContractURL) != "" {
				cURL := strings.TrimSpace(a.ContractURL)
				if allowed, reason := t.authorizeWebTarget(ctx, cURL); !allowed {
					return toolError("【范围安全拦截】" + reason), nil
				}
				if err := verifyProxiedTargetIPs(ctx, t.taskID, cURL); err != nil {
					return toolError("【SSRF 安全拦截】" + err.Error()), nil
				}
				cli, err := t.buildHTTPClient(nil, true, false, 15*time.Second)
				if err != nil {
					return toolErrorf("构建 HTTP 客户端失败: %v", err), nil
				}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, cURL, nil)
				if err != nil {
					return toolErrorf("构建抓取请求失败: %v", err), nil
				}
				resp, err := cli.Do(req)
				if err != nil {
					return toolErrorf("抓取契约失败: %v", err), nil
				}
				rawB, _, _ := readBoundedHTTPBody(resp, 4*1024*1024, 500*time.Millisecond)
				_ = resp.Body.Close()
				contractFile = filepath.Join(outDir, "fetched_contract.json")
				if err := writeSharedGroupFile(contractFile, rawB); err != nil {
					return toolErrorf("写入 fetched_contract.json 失败: %v", err), nil
				}
			}

			if rt := t.CRSRuntime(); rt != nil {
				if root := t.taskWorkRoot(); root != "" {
					rt.HarvestReconArtifacts(root, func(u string) bool {
						ok, _ := t.checkTaskScope(u)
						return ok
					})
				}
				for _, qep := range rt.SnapshotEndpoints() {
					if qep.URL != "" {
						a.Urls = append(a.Urls, qep.URL)
					}
				}
			}

			urlsFile := ""
			if len(a.Urls) > 0 {
				urlSeen := make(map[string]bool, len(a.Urls))
				var dedupURLs []string
				for _, u := range a.Urls {
					u = strings.TrimSpace(u)
					if u == "" || urlSeen[u] {
						continue
					}
					if allowed, _ := t.checkTaskScope(u); !allowed {
						continue
					}
					urlSeen[u] = true
					dedupURLs = append(dedupURLs, u)
				}
				if len(dedupURLs) > 0 {
					urlsFile = filepath.Join(outDir, "input_urls.txt")
					if err := writeSharedGroupFile(urlsFile, []byte(strings.Join(dedupURLs, "\n")+"\n")); err != nil {
						return toolErrorf("写入 input_urls.txt 失败: %v", err), nil
					}
				}
			}

			surfacePath := filepath.Join(outDir, "api_surface.json")
			scriptPath := resolveSkillScript("skills", "api-fuzz-brain", "scripts", "api_surface_ingest.py")
			args := []string{scriptPath, "--out", surfacePath}
			if a.BaseURL != "" {
				args = append(args, "--base-url", strings.TrimSpace(a.BaseURL))
			}
			if contractFile != "" {
				args = append(args, "--contract-file", contractFile)
			}
			if strings.TrimSpace(a.TrafficPath) != "" {
				args = append(args, "--traffic-file", strings.TrimSpace(a.TrafficPath))
			}
			if urlsFile != "" {
				args = append(args, "--urls-file", urlsFile)
			}

			out, err := t.runTaskPythonTool(ctx, outDir, args, nil)
			if err != nil {
				return toolErrorf("api_surface_ingest 执行失败: %v (%s)", err, string(out)), nil
			}
			_ = os.Chmod(surfacePath, 0o660)

			var res map[string]any
			if json.Unmarshal(out, &res) == nil && res != nil {
				res["surface_path"] = surfacePath
				return jsonResult(res)
			}
			return actool.Text(string(out)), nil
		},
	)
}

// 2. api_synthesize_viable_harness
func (t *ToolSet) apiSynthesizeViableHarness() actool.CoreTool {
	return writeTool(
		"api_synthesize_viable_harness",
		"【闭环自愈 API 测试 Harness 合成器】基于 api_surface.json 合成带状态多身份会话（主身份+对照身份）与 CRUD 依赖链的可执行 API Harness，并通过最多 N 轮实时探测与 400/415/422 校验错误闭环自愈，自动补齐缺失请求头、必填字段与合法枚举值直到提高端点可达率。",
		obj(map[string]any{
			"surface_path":       str("api_ingest_surface 输出的 api_surface.json 路径"),
			"base_url":           str("目标基础 URL（可选，覆盖 surface 内默认地址）"),
			"session_a":          str("主测试会话名（对应 shared/sessions/<name>.jar，默认 default）"),
			"session_b":          str("可选：第二个低权/对照租户会话名，用于 BOLA/IDOR 跨租户对照"),
			"max_repair_rounds":  intp("闭环校准自愈最大轮数（默认 3，上限 5）"),
			"verify_viability":   boolp("是否向授权目标发起轻量校准探针触发闭环自愈（默认 true）"),
			"route_through_burp": boolp("是否经过 Burp Proxy 发送校准请求（默认跟随配置）"),
		}, "surface_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SurfacePath      string `json:"surface_path"`
				BaseURL          string `json:"base_url"`
				SessionA         string `json:"session_a"`
				SessionB         string `json:"session_b"`
				MaxRepairRounds  int    `json:"max_repair_rounds"`
				VerifyViability  *bool  `json:"verify_viability"`
				RouteThroughBurp *bool  `json:"route_through_burp"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if strings.TrimSpace(a.SurfacePath) == "" {
				return toolError("surface_path 必填"), nil
			}
			if reason, blocked := t.checkAPIFuzzPath(ctx, a.SurfacePath, false); blocked {
				return toolError("【沙箱路径拦截】" + reason), nil
			}
			outDir := filepath.Dir(a.SurfacePath)
			if reason, blocked := t.checkAPIFuzzPath(ctx, outDir, true); blocked {
				return toolError("【沙箱路径拦截】" + reason), nil
			}
			if a.MaxRepairRounds <= 0 {
				a.MaxRepairRounds = 3
			}
			if a.MaxRepairRounds > 5 {
				a.MaxRepairRounds = 5
			}
			verify := true
			if a.VerifyViability != nil {
				verify = *a.VerifyViability
			}

			harnessPath := filepath.Join(outDir, "api_harness.json")
			synthScript := resolveSkillScript("skills", "api-fuzz-brain", "scripts", "api_harness_synth.py")

			initArgs := []string{synthScript, "init", "--surface", a.SurfacePath, "--out", harnessPath}
			if strings.TrimSpace(a.BaseURL) != "" {
				initArgs = append(initArgs, "--base-url", strings.TrimSpace(a.BaseURL))
			}
			if strings.TrimSpace(a.SessionA) != "" {
				initArgs = append(initArgs, "--session-a", strings.TrimSpace(a.SessionA))
			}
			if strings.TrimSpace(a.SessionB) != "" {
				initArgs = append(initArgs, "--session-b", strings.TrimSpace(a.SessionB))
			}
			// Collect all 5-tier roles discovered in CRSAuthArtifact + sessions
			roleSeen := map[string]bool{}
			var roleList []string
			addRole := func(r string) {
				r = strings.TrimSpace(r)
				if r != "" && !roleSeen[r] {
					roleSeen[r] = true
					roleList = append(roleList, r)
				}
			}
			addRole(a.SessionA)
			addRole(a.SessionB)
			if rt := t.CRSRuntime(); rt != nil {
				for _, art := range rt.PeekAuthArtifacts() {
					addRole(art.PrincipalTier)
				}
			}
			addRole("anon")
			if len(roleList) > 0 {
				initArgs = append(initArgs, "--roles", strings.Join(roleList, ","))
			}
			if out, err := t.runTaskPythonTool(ctx, outDir, initArgs, nil); err != nil {
				return toolErrorf("api_harness_synth init 失败: %v (%s)", err, string(out)), nil
			}
			_ = os.Chmod(harnessPath, 0o660)

			// Closed-loop live HTTP calibration + validation healing across primary + SessionB + anon + PeekAuthArtifacts()
			skippedTargets := map[string]string{}
			if verify {
				proxyURL := resolveSessionProxyURL(a.RouteThroughBurp)
				mode := t.EffectiveExploitationMode()
				var authArtifacts []CRSAuthArtifact
				if rt := t.CRSRuntime(); rt != nil {
					authArtifacts = rt.PeekAuthArtifacts()
				}
				for round := 0; round < a.MaxRepairRounds; round++ {
					rawH, rerr := os.ReadFile(harnessPath)
					if rerr != nil {
						break
					}
					var hDoc struct {
						BaseURL        string  `json:"base_url"`
						ViabilityScore float64 `json:"viability_score"`
						Sessions       struct {
							Primary   string   `json:"primary"`
							Secondary string   `json:"secondary"`
							Roles     []string `json:"roles"`
						} `json:"sessions"`
						Targets []struct {
							EndpointID      string              `json:"endpoint_id"`
							Method          string              `json:"method"`
							Path            string              `json:"path"`
							Protocol        string              `json:"protocol"`
							Headers         map[string]string   `json:"headers"`
							Query           map[string]string   `json:"query"`
							PathVars        map[string]string   `json:"path_vars"`
							Body            map[string]any      `json:"body"`
							RawBodyTemplate string              `json:"raw_body_template"`
							ProtoFields     []apiProtoFieldSpec `json:"proto_fields"`
							Viable          bool                `json:"viable"`
						} `json:"targets"`
					}
					if json.Unmarshal(rawH, &hDoc) != nil || hDoc.BaseURL == "" || len(hDoc.Targets) == 0 {
						break
					}
					calibSeen := map[string]bool{}
					var calibRoles []string
					addCalibRole := func(r string) {
						r = strings.TrimSpace(r)
						if r != "" && !calibSeen[r] {
							calibSeen[r] = true
							calibRoles = append(calibRoles, r)
						}
					}
					addCalibRole(hDoc.Sessions.Primary)
					addCalibRole(hDoc.Sessions.Secondary)
					addCalibRole(a.SessionB)
					for _, art := range authArtifacts {
						addCalibRole(art.PrincipalTier)
					}
					for _, rr := range hDoc.Sessions.Roles {
						addCalibRole(rr)
					}
					addCalibRole("anon")
					if len(calibRoles) == 0 {
						calibRoles = []string{"default", "anon"}
					}

					base := strings.TrimRight(hDoc.BaseURL, "/")
					var feedbacks []map[string]any
					for _, tgt := range hDoc.Targets {
						if tgt.Viable {
							continue
						}
						m := strings.ToUpper(tgt.Method)
						if (t.dryRun || mode == db.ExploitationModeDryRun) && !isSafeHTTPMethod(m) {
							skippedTargets[tgt.EndpointID] = "skipped_dry_run_unsafe_method"
							continue
						}
						p := tgt.Path
						for k, v := range tgt.PathVars {
							p = strings.ReplaceAll(p, "{"+k+"}", url.PathEscape(v))
						}
						p = strings.ReplaceAll(p, "{id}", "1")
						fullURL := base + p
						if len(tgt.Query) > 0 {
							if u, uerr := url.Parse(fullURL); uerr == nil {
								qv := u.Query()
								for qk, qval := range tgt.Query {
									qv.Set(qk, qval)
								}
								u.RawQuery = qv.Encode()
								fullURL = u.String()
							}
						}
						if mode != db.ExploitationModeMaximumDestructive && reDestructivePath.MatchString(p) && !isSafeHTTPMethod(m) {
							skippedTargets[tgt.EndpointID] = "skipped_destructive_path"
							continue
						}
						if verifyProxiedTargetIPs(ctx, t.taskID, fullURL) != nil {
							skippedTargets[tgt.EndpointID] = "blocked_ssrf_or_scope"
							continue
						}
						bodyBytes, resolvedCT := serializeAPIFuzzBodyWithSpec(tgt.Body, headerCI(tgt.Headers, "Content-Type"), m, tgt.RawBodyTemplate, tgt.ProtoFields)

						var bestFB map[string]any
						for _, role := range calibRoles {
							relSlot, pErr := t.preflightProgramHTTP(ctx, m, fullURL)
							if pErr != nil {
								skippedTargets[tgt.EndpointID] = "preflight_blocked: " + pErr.Error()
								break
							}
							req, err := http.NewRequestWithContext(ctx, m, fullURL, bytes.NewReader(bodyBytes))
							if err != nil {
								relSlot()
								continue
							}
							var cli *http.Client
							if strings.EqualFold(role, "anon") {
								for hk, hv := range tgt.Headers {
									if strings.EqualFold(hk, "Authorization") || strings.EqualFold(hk, "Cookie") {
										continue
									}
									req.Header.Set(hk, hv)
								}
								c, cerr := t.buildHTTPClient(nil, false, false, 10*time.Second)
								if cerr != nil {
									relSlot()
									continue
								}
								cli = c
							} else {
								state := getTaskSessionClientForRun(t.taskID, t.runDir, role, 10*time.Second, proxyURL)
								prepareSessionHTTPRequest(req, state, tgt.Headers, false)
								for _, art := range authArtifacts {
									if art.Header != "" && art.Value != "" && (strings.EqualFold(art.PrincipalTier, role) || (role == hDoc.Sessions.Primary && art.PrincipalTier == "")) {
										if req.Header.Get(art.Header) == "" {
											req.Header.Set(art.Header, art.Value)
										}
									}
								}
								state.mu.Lock()
								c := *state.client
								state.mu.Unlock()
								c.Timeout = 10 * time.Second
								cli = &c
							}
							if len(bodyBytes) > 0 && resolvedCT != "" && (strings.HasPrefix(resolvedCT, "multipart/form-data;") || req.Header.Get("Content-Type") == "") {
								req.Header.Set("Content-Type", resolvedCT)
							}
							resp, doErr := cli.Do(req)
							relSlot()
							if doErr != nil {
								continue
							}
							rawB, _, _ := readBoundedHTTPBody(resp, 8192, 200*time.Millisecond)
							_ = resp.Body.Close()
							fb := map[string]any{
								"endpoint_id":  tgt.EndpointID,
								"status":       resp.StatusCode,
								"headers":      anonymizeResponseHeaders(resp.Header),
								"body_excerpt": config.RedactSecrets(string(rawB)),
								"role":         role,
							}
							if bestFB == nil || (200 <= resp.StatusCode && resp.StatusCode < 300) {
								bestFB = fb
							}
							if 200 <= resp.StatusCode && resp.StatusCode < 300 {
								delete(skippedTargets, tgt.EndpointID)
								break
							}
							if resp.StatusCode != 401 && resp.StatusCode != 403 {
								break
							}
						}
						if bestFB != nil {
							feedbacks = append(feedbacks, bestFB)
						}
					}
					if len(feedbacks) == 0 {
						break
					}
					fbPath := filepath.Join(outDir, fmt.Sprintf("calib_feedback_%d.json", round))
					fbBytes, _ := json.Marshal(feedbacks)
					_ = writeSharedGroupFile(fbPath, fbBytes)
					repArgs := []string{synthScript, "repair", "--harness", harnessPath, "--feedback", fbPath, "--out", harnessPath}
					if _, err := t.runTaskPythonTool(ctx, outDir, repArgs, nil); err != nil {
						break
					}
					_ = os.Chmod(harnessPath, 0o660)
				}
			}

			finalH, err := os.ReadFile(harnessPath)
			if err != nil {
				return toolErrorf("读取最终 harness 失败: %v", err), nil
			}
			var summary map[string]any
			if json.Unmarshal(finalH, &summary) == nil {
				res := map[string]any{
					"status":               "ok",
					"harness_path":         harnessPath,
					"base_url":             summary["base_url"],
					"repair_round":         summary["repair_round"],
					"viability_score":      summary["viability_score"],
					"repaired_constraints": summary["repaired_constraints"],
					"target_count":         len(asSlice(summary["targets"])),
				}
				if len(skippedTargets) > 0 {
					res["skipped_endpoints"] = skippedTargets
				}
				return jsonResult(res)
			}
			return jsonResult(map[string]any{"status": "ok", "harness_path": harnessPath})
		},
	)
}

func asSlice(v any) []any {
	s, _ := v.([]any)
	return s
}

func (t *ToolSet) buildAPIFuzzAuthFunc() APIFuzzAuthFunc {
	return func(ctx context.Context, method, fullURL string) (bool, func(), string) {
		if t.dryRun && !isSafeHTTPMethod(method) {
			return false, nil, "dry-run blocks state-changing method " + method
		}
		if allowed, reason := t.authorizeWebTarget(ctx, fullURL); !allowed {
			return false, nil, reason
		}
		if err := verifyProxiedTargetIPs(ctx, t.taskID, fullURL); err != nil {
			return false, nil, "SSRF/RoE check blocked: " + err.Error()
		}
		if pu, perr := url.Parse(fullURL); perr == nil && t.programProfile != nil {
			if err := checkProgramEgress(pu.Hostname(), time.Now(), t.programAllowedHosts, t.programDeniedHosts, t.programWindowStart, t.programWindowEnd, t.programLoc); err != nil {
				return false, nil, "program egress blocked: " + err.Error()
			}
		}
		rel, err := t.acquireStealthProgramPacing(ctx)
		if err != nil {
			return false, nil, err.Error()
		}
		return true, rel, ""
	}
}

// BuildAPIFuzzCallbacksForTask constructs server-safe scope/SSRF/RPS, ProgramProfile,
// credential re-hydration, and OAST callbacks for restoring checkpointed API FuzzBrain daemons.
func BuildAPIFuzzCallbacksForTask(taskID int64, as *db.AssetStore, ts *db.ExplorationStore) (APIFuzzAuthFunc, APIFuzzOASTFunc) {
	t := NewToolSet(ts, "crs-restore")
	t.SetTaskID(taskID)
	if as != nil {
		t.SetAssetStore(as, as.Companies())
	}
	if pp := GetTaskProgramProfile(taskID); pp != nil {
		t.SetProgramProfile(pp)
	}
	if rt := PeekTaskCRSRuntime(taskID); rt != nil {
		t.AttachCRSRuntime(rt)
		if root := rt.WorkRoot(); root != "" {
			t.SetRunDir(root)
		}
		if credRes := GetTaskCredentialResolver(taskID); credRes != nil {
			t.SetTaskCredentialResolver(credRes)
		}
	}
	if px := strings.TrimSpace(firstNonEmptyEnv("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy")); px != "" {
		t.SetEgressProxy(px, strings.TrimSpace(os.Getenv("ARTEX_PROXY_CA_CERT")))
	}
	return t.buildAPIFuzzAuthFunc(), t.buildAPIFuzzOASTFunc()
}

func (t *ToolSet) buildAPIFuzzOASTFunc() APIFuzzOASTFunc {
	return func(ctx context.Context, tag string) (string, func(time.Duration) bool) {
		om := getOAST()
		if om == nil {
			return "", nil
		}
		tok, err := om.Mint(t.taskID, tag, 2*time.Minute)
		if err != nil || tok.CallbackURL == "" {
			return "", nil
		}
		return tok.CallbackURL, func(wait time.Duration) bool {
			deadline := time.Now().Add(wait)
			for time.Now().Before(deadline) {
				if cur := getOAST(); cur != nil {
					if hits, perr := cur.Poll(t.taskID, tok.Token, 0, 10); perr == nil && len(hits) > 0 {
						return true
					}
				}
				select {
				case <-ctx.Done():
					return false
				case <-time.After(250 * time.Millisecond):
				}
			}
			return false
		}
	}
}

// 3. api_fuzz_start_daemon
func (t *ToolSet) apiFuzzStartDaemon() actool.CoreTool {
	return writeTool(
		"api_fuzz_start_daemon",
		"【持续状态机 API 模糊测试后台引擎】基于 api_harness.json 启动异步双平面 API FuzzBrain 后台任务：沙箱内依赖图/验证错误求解大脑与控制平面 SSRF/RoE/多身份 HTTP 执行器协同运行，自动触发 7 类安全预言机（BOLA/IDOR、BFLA、MassAssignment、5xx注入、OAST SSRF、时间盲注、敏感泄露）。",
		obj(map[string]any{
			"harness_path":       str("api_synthesize_viable_harness 生成的 api_harness.json 路径"),
			"base_url":           str("可选：覆盖目标基础 URL"),
			"session_id":         str("可选：自定义会话 ID（默认自动生成）"),
			"max_requests":       intp("最大请求总预算（0 或 <=0 表示无上限，默认 0）"),
			"max_time":           intp("最大持续运行秒数（默认随能力档位/隐匿策略自适应）"),
			"plateau_timeout":    intp("连续无新响应 AST 覆盖停滞触发秒数（默认 60）"),
			"workers":            intp("并发 HTTP 执行协程数（默认按 resource.Detect() CPU 核数自适应）"),
			"rps_limit":          intp("每秒请求速率上限 RPS（0 表示不限速；默认随 Program/Stealth 策略）"),
			"allow_destructive":  boolp("是否允许访问敏感退出/账务端点（默认 false）"),
			"route_through_burp": boolp("是否经过 Burp Proxy 记录流量（默认跟随配置）"),
		}, "harness_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				HarnessPath      string `json:"harness_path"`
				BaseURL          string `json:"base_url"`
				SessionID        string `json:"session_id"`
				MaxRequests      int    `json:"max_requests"`
				MaxTime          int    `json:"max_time"`
				PlateauTimeout   int    `json:"plateau_timeout"`
				Workers          int    `json:"workers"`
				RPSLimit         int    `json:"rps_limit"`
				AllowDestructive bool   `json:"allow_destructive"`
				RouteThroughBurp *bool  `json:"route_through_burp"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if reason, blocked := t.checkAPIFuzzPath(ctx, a.HarnessPath, false); blocked {
				return toolError("【沙箱路径拦截】" + reason), nil
			}

			daemonCtx := context.Background()
			if rt := GetTaskCRSRuntime(t.taskID, t.ps); rt != nil {
				daemonCtx = rt.Context()
			}

			mode := t.EffectiveExploitationMode()
			allowDestructive := a.AllowDestructive
			disableRace := t.programProfile != nil && !t.programProfile.AllowRace
			switch mode {
			case db.ExploitationModeDryRun:
				allowDestructive = false
				disableRace = true
			case db.ExploitationModeMaximumDestructive:
				allowDestructive = true
				disableRace = false
			default:
				if t.programProfile != nil && t.programProfile.ExploitationMode == db.ExploitationModeNonDestructive {
					allowDestructive = false
				}
			}

			workers := a.Workers
			if workers <= 0 {
				workers = resolveAPIFuzzDefaultWorkers()
			}
			tel, err := t.APIFuzzMgr().StartSession(
				daemonCtx,
				APIFuzzStartRequest{
					SessionID:        a.SessionID,
					TaskID:           t.taskID,
					RunDir:           t.runDir,
					HarnessPath:      a.HarnessPath,
					BaseURL:          a.BaseURL,
					MaxRequests:      a.MaxRequests,
					MaxTimeSec:       a.MaxTime,
					PlateauSec:       a.PlateauTimeout,
					Workers:          workers,
					RPSLimit:         float64(a.RPSLimit),
					DryRun:           t.dryRun || mode == db.ExploitationModeDryRun,
					RouteThroughBurp: a.RouteThroughBurp,
					AllowDestructive: allowDestructive,
					DisableRace:      disableRace,
				},
				t.buildAPIFuzzAuthFunc(),
				t.buildAPIFuzzOASTFunc(),
			)
			if err != nil {
				return toolErrorf("启动 API FuzzBrain 失败: %v", err), nil
			}
			if rt := t.CRSRuntime(); rt != nil {
				if root := t.taskWorkRoot(); root != "" {
					rt.SetWorkRoot(root)
				}
				seedLimit, epLimit := 16, 24
				if EffectiveCapabilityProfile(t.taskID).IsUnlimited {
					seedLimit, epLimit = 0, 0
				}
				drainedSeeds := 0
				for _, hs := range rt.DrainHTTPSeeds(seedLimit) {
					seed := map[string]any{
						"method": hs.Method,
						"path":   hs.Path,
						"query":  map[string]any{"q": hs.Pattern, "param": hs.Param},
						"source": hs.Source,
					}
					if t.APIFuzzMgr().InjectSeed(tel.SessionID, seed) == nil {
						drainedSeeds++
					}
				}
				for _, ep := range rt.DrainEndpoints(epLimit) {
					if t.APIFuzzMgr().InjectSeed(tel.SessionID, map[string]any{
						"method": ep.Method,
						"url":    ep.URL,
						"params": ep.Params,
						"source": ep.Source,
					}) == nil {
						drainedSeeds++
					}
				}
				tel.SeedsInjected += drainedSeeds
				rt.SaveAPIFuzzCheckpoint(APIFuzzCheckpointSpec{
					SessionID:        tel.SessionID,
					HarnessPath:      a.HarnessPath,
					BaseURL:          a.BaseURL,
					MaxRequests:      a.MaxRequests,
					MaxTimeSec:       a.MaxTime,
					PlateauSec:       a.PlateauTimeout,
					Workers:          workers,
					RPSLimit:         float64(a.RPSLimit),
					DryRun:           t.dryRun || mode == db.ExploitationModeDryRun,
					AllowDestructive: allowDestructive,
					DisableRace:      disableRace,
					RouteThroughBurp: a.RouteThroughBurp,
					StartedAtUnix:    time.Now().Unix(),
				})
			}
			return jsonResult(tel)
		},
	)
}

// 4. api_fuzz_status_daemon
func (t *ToolSet) apiFuzzStatusDaemon() actool.CoreTool {
	return readTool(
		"api_fuzz_status_daemon",
		"查询运行中或已结束的 API FuzzBrain 会话实时态势与已去重异常数量。",
		obj(map[string]any{
			"session_id": str("目标会话 ID"),
		}, "session_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.SessionID) == "" {
				return toolError("session_id 必填"), nil
			}
			tel, err := t.APIFuzzMgr().GetStatus(a.SessionID)
			if err != nil {
				return toolErrorf("%v", err), nil
			}
			return jsonResult(tel)
		},
	)
}

// 5. api_fuzz_inject_seed
func (t *ToolSet) apiFuzzInjectSeed() actool.CoreTool {
	return writeTool(
		"api_fuzz_inject_seed",
		"向运行中的 API FuzzBrain 会话动态注入新种子（自定义路径/方法/JSON参数/GraphQL查询），用于打破覆盖率停滞或针对新发现参数深度变异。",
		obj(map[string]any{
			"session_id": str("目标会话 ID"),
			"method":     str("HTTP 方法，如 POST/GET"),
			"path":       str("端点路径（如 /api/v1/admin/export）"),
			"query":      map[string]any{"type": "object", "description": "Query 参数键值对"},
			"body":       map[string]any{"type": "object", "description": "JSON 请求体模板"},
			"headers":    map[string]any{"type": "object", "description": "附加请求头"},
		}, "session_id", "path"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SessionID string            `json:"session_id"`
				Method    string            `json:"method"`
				Path      string            `json:"path"`
				Query     map[string]any    `json:"query"`
				Body      map[string]any    `json:"body"`
				Headers   map[string]string `json:"headers"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			seed := map[string]any{
				"method":  a.Method,
				"path":    a.Path,
				"query":   a.Query,
				"body":    a.Body,
				"headers": a.Headers,
			}
			if err := t.APIFuzzMgr().InjectSeed(a.SessionID, seed); err != nil {
				return toolErrorf("注入种子失败: %v", err), nil
			}
			return jsonResult(map[string]any{"ok": true, "session_id": a.SessionID, "path": a.Path})
		},
	)
}

// 6. api_fuzz_stop_daemon
func (t *ToolSet) apiFuzzStopDaemon() actool.CoreTool {
	return writeTool(
		"api_fuzz_stop_daemon",
		"停止指定的 API FuzzBrain 会话并返回完整汇总（统计指标 + 去重异常列表）。",
		obj(map[string]any{
			"session_id": str("目标会话 ID"),
		}, "session_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.SessionID) == "" {
				return toolError("session_id 必填"), nil
			}
			sum, err := t.APIFuzzMgr().StopSession(a.SessionID)
			if err != nil {
				return toolErrorf("%v", err), nil
			}
			if rt := t.CRSRuntime(); rt != nil {
				rt.RemoveAPIFuzzCheckpoint(a.SessionID)
			}
			return jsonResult(sum)
		},
	)
}

// 7. api_fuzz_list_sessions
func (t *ToolSet) apiFuzzListSessions() actool.CoreTool {
	return readTool(
		"api_fuzz_list_sessions",
		"列出当前任务内全部 API FuzzBrain 会话及其统计快照。",
		obj(map[string]any{}),
		func(_ context.Context, _ json.RawMessage) (actool.Result, error) {
			sessions := t.APIFuzzMgr().ListSessions()
			return jsonResult(map[string]any{"sessions": sessions, "count": len(sessions)})
		},
	)
}

// 8. api_fuzz_dedup_anomalies
func (t *ToolSet) apiFuzzDedupAnomalies() actool.CoreTool {
	return readTool(
		"api_fuzz_dedup_anomalies",
		"按（方法 × 归一化路由 × 预言机类型 × 错误特征）提取 API FuzzBrain 去重后的候选异常列表。",
		obj(map[string]any{
			"session_id": str("目标会话 ID"),
		}, "session_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SessionID string `json:"session_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.SessionID) == "" {
				return toolError("session_id 必填"), nil
			}
			anoms, err := t.APIFuzzMgr().GetAnomalies(a.SessionID)
			if err != nil {
				return toolErrorf("%v", err), nil
			}
			return jsonResult(map[string]any{"session_id": a.SessionID, "anomalies": anoms, "count": len(anoms)})
		},
	)
}

// 9. api_fuzz_triage_anomaly
func (t *ToolSet) apiFuzzTriageAnomaly() actool.CoreTool {
	return writeTool(
		"api_fuzz_triage_anomaly",
		"对 API FuzzBrain 捕获的候选异常执行 2/2 清洁重放验证，确认稳定性后自动作为高置信原语（Primitive）登记到 CRS Blackboard 供利用链合成与 report_finding 上报。",
		obj(map[string]any{
			"session_id":         str("会话 ID"),
			"anomaly_id":         str("可选：指定异常 ID；不传则自动验证该会话下所有未验证异常"),
			"route_through_burp": boolp("重放验证是否经过 Burp Proxy（默认跟随配置）"),
		}, "session_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				SessionID        string `json:"session_id"`
				AnomalyID        string `json:"anomaly_id"`
				RouteThroughBurp *bool  `json:"route_through_burp"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			anoms, err := t.APIFuzzMgr().GetAnomalies(a.SessionID)
			if err != nil {
				return toolErrorf("%v", err), nil
			}
			proxyURL := resolveSessionProxyURL(a.RouteThroughBurp)
			authFn := t.buildAPIFuzzAuthFunc()
			oastFn := t.buildAPIFuzzOASTFunc()
			mode := t.EffectiveExploitationMode()
			dryRunMode := t.dryRun || mode == db.ExploitationModeDryRun

			var triaged []map[string]any
			for _, anom := range anoms {
				if a.AnomalyID != "" && anom.ID != a.AnomalyID {
					continue
				}
				confirmed := false
				skippedReason := ""
				replayStatuses := make([]int, 0, 2)
				if dryRunMode && !isSafeHTTPMethod(anom.Method) {
					skippedReason = "skipped_dry_run_unsafe_method"
				} else if mode != db.ExploitationModeMaximumDestructive && reDestructivePath.MatchString(anom.Path) && !isSafeHTTPMethod(anom.Method) {
					skippedReason = "skipped_destructive_path"
				} else {
					switch anom.OracleType {
					case "oast_ssrf", "xxe_oob":
						// Require real OAST correlation before marking oast_ssrf / xxe_oob confirmed.
						cbURL, pollFn := oastFn(ctx, "triage-"+anom.ID)
						if cbURL != "" && pollFn != nil {
							targetURL := anom.URL
							if anom.OASTCallbackURL != "" {
								targetURL = strings.ReplaceAll(targetURL, anom.OASTCallbackURL, cbURL)
								targetURL = strings.ReplaceAll(targetURL, url.QueryEscape(anom.OASTCallbackURL), url.QueryEscape(cbURL))
							}
							targetURL = strings.ReplaceAll(targetURL, "__OAST_URL__", url.QueryEscape(cbURL))

							reqHeaders := make(map[string]string, len(anom.RequestHeaders))
							for hk, hv := range anom.RequestHeaders {
								if anom.OASTCallbackURL != "" {
									hv = strings.ReplaceAll(hv, anom.OASTCallbackURL, cbURL)
								}
								hv = strings.ReplaceAll(hv, "__OAST_URL__", cbURL)
								reqHeaders[hk] = hv
							}
							reqBody := anom.RequestBody
							if reqBody != nil && (anom.OASTCallbackURL != "" || bytes.Contains([]byte(fmt.Sprintf("%v", reqBody)), []byte("__OAST_URL__"))) {
								if rawB, merr := json.Marshal(reqBody); merr == nil {
									repB := rawB
									if anom.OASTCallbackURL != "" {
										repB = bytes.ReplaceAll(repB, []byte(anom.OASTCallbackURL), []byte(cbURL))
									}
									repB = bytes.ReplaceAll(repB, []byte("__OAST_URL__"), []byte(cbURL))
									var updatedBody any
									if json.Unmarshal(repB, &updatedBody) == nil {
										reqBody = updatedBody
									}
								}
							}
							allowed, rel, reason := authFn(ctx, anom.Method, targetURL)
							if !allowed {
								if rel != nil {
									rel()
								}
								skippedReason = "blocked_by_scope_or_roe"
								if reason != "" {
									skippedReason += ": " + reason
								}
							} else {
								bodyBytes, resolvedCT := serializeAPIFuzzBodyWithSpec(reqBody, headerCI(reqHeaders, "Content-Type"), anom.Method, anom.RawBodyTemplate, anom.ProtoFields)
								req, rerr := http.NewRequestWithContext(ctx, anom.Method, targetURL, bytes.NewReader(bodyBytes))
								if rerr != nil {
									if rel != nil {
										rel()
									}
									skippedReason = "invalid_request: " + rerr.Error()
								} else {
									var cli *http.Client
									var cerr error
									if anom.SessionRole == "anon" {
										for hk, hv := range reqHeaders {
											if strings.EqualFold(hk, "Authorization") || strings.EqualFold(hk, "Cookie") {
												continue
											}
											req.Header.Set(hk, hv)
										}
										cli, cerr = t.buildHTTPClient(nil, false, false, 12*time.Second)
									} else {
										st := getTaskSessionClientForRun(t.taskID, t.runDir, anom.SessionRole, 12*time.Second, proxyURL)
										prepareSessionHTTPRequest(req, st, reqHeaders, false)
										if rt := t.CRSRuntime(); rt != nil {
											for _, art := range rt.PeekAuthArtifacts() {
												if art.Header != "" && art.Value != "" && strings.EqualFold(art.PrincipalTier, anom.SessionRole) {
													if req.Header.Get(art.Header) == "" {
														req.Header.Set(art.Header, art.Value)
													}
												}
											}
										}
										st.mu.Lock()
										c := *st.client
										st.mu.Unlock()
										cli = &c
									}
									if cerr != nil {
										if rel != nil {
											rel()
										}
										skippedReason = "http_client_error: " + cerr.Error()
									} else {
										if len(bodyBytes) > 0 && resolvedCT != "" && (strings.HasPrefix(resolvedCT, "multipart/form-data;") || req.Header.Get("Content-Type") == "") {
											req.Header.Set("Content-Type", resolvedCT)
										}
										_ = WaitTargetGuard(ctx, t.taskID, targetURL)
										resp, derr := cli.Do(req)
										if rel != nil {
											rel()
										}
										if derr != nil {
											skippedReason = "request_failed: " + derr.Error()
										} else {
											_, _, _ = readBoundedHTTPBody(resp, 8192, 200*time.Millisecond)
											_ = resp.Body.Close()
											replayStatuses = append(replayStatuses, resp.StatusCode)
											if pollFn(1500 * time.Millisecond) {
												confirmed = true
											} else {
												skippedReason = "oast_callback_not_observed"
											}
										}
									}
								}
							}
						} else if anom.OASTCorrelated && anom.OASTCallbackURL != "" && strings.Contains(anom.Evidence, "oob_") {
							confirmed = true
						} else {
							skippedReason = "oast_correlation_missing"
						}
					default:
						passCount := 0
						for r := 0; r < 2; r++ {
							if isWebSocketAPIProbe(apiBrainProbe{Protocol: anom.Protocol, OracleHint: anom.OracleType}, anom.URL) {
								hint := anom.OracleType
								if hint == "websocket_cswsh" {
									hint = "ws_cswsh_handshake"
								}
								wsRes := t.APIFuzzMgr().executeWebSocketProbe(ctx, &managedAPIFuzzSession{
									taskID:   t.taskID,
									proxyURL: proxyURL,
									authFn:   authFn,
								}, apiBrainProbe{
									ProbeID:    fmt.Sprintf("triage_%s_%d", anom.ID, r),
									EndpointID: anom.EndpointID,
									Method:     "GET",
									Protocol:   anom.Protocol,
									Headers:    anom.RequestHeaders,
									Body:       anom.RequestBody,
									OracleHint: hint,
								}, anom.URL, anom.RequestBody, func(reason string) map[string]any {
									return map[string]any{"status": 0, "error": reason}
								})
								stWS, _ := wsRes["status"].(int)
								replayStatuses = append(replayStatuses, stWS)
								if stWS == http.StatusSwitchingProtocols || (stWS > 0 && stWS == anom.Status) {
									passCount++
								} else if errStr, _ := wsRes["error"].(string); errStr != "" && skippedReason == "" {
									skippedReason = errStr
								}
								continue
							}
							allowed, rel, reason := authFn(ctx, anom.Method, anom.URL)
							if !allowed {
								if rel != nil {
									rel()
								}
								skippedReason = "blocked_by_scope_or_roe"
								if reason != "" {
									skippedReason += ": " + reason
								}
								break
							}
							bodyBytes, resolvedCT := serializeAPIFuzzBodyWithSpec(anom.RequestBody, headerCI(anom.RequestHeaders, "Content-Type"), anom.Method, anom.RawBodyTemplate, anom.ProtoFields)
							req, rerr := http.NewRequestWithContext(ctx, anom.Method, anom.URL, bytes.NewReader(bodyBytes))
							if rerr != nil {
								if rel != nil {
									rel()
								}
								skippedReason = "invalid_request: " + rerr.Error()
								break
							}
							role := anom.SessionRole
							var cli *http.Client
							if role == "anon" {
								for hk, hv := range anom.RequestHeaders {
									if strings.EqualFold(hk, "Authorization") || strings.EqualFold(hk, "Cookie") {
										continue
									}
									req.Header.Set(hk, hv)
								}
								var cerr error
								cli, cerr = t.buildHTTPClient(nil, false, false, 12*time.Second)
								if cerr != nil {
									if rel != nil {
										rel()
									}
									skippedReason = "http_client_error: " + cerr.Error()
									break
								}
							} else {
								st := getTaskSessionClientForRun(t.taskID, t.runDir, role, 12*time.Second, proxyURL)
								prepareSessionHTTPRequest(req, st, anom.RequestHeaders, false)
								if rt := t.CRSRuntime(); rt != nil {
									for _, art := range rt.PeekAuthArtifacts() {
										if art.Header != "" && art.Value != "" && strings.EqualFold(art.PrincipalTier, role) {
											if req.Header.Get(art.Header) == "" {
												req.Header.Set(art.Header, art.Value)
											}
										}
									}
								}
								st.mu.Lock()
								c := *st.client
								st.mu.Unlock()
								cli = &c
							}
							if len(bodyBytes) > 0 && resolvedCT != "" && (strings.HasPrefix(resolvedCT, "multipart/form-data;") || req.Header.Get("Content-Type") == "") {
								req.Header.Set("Content-Type", resolvedCT)
							}
							t0Replay := time.Now()
							resp, derr := cli.Do(req)
							if rel != nil {
								rel()
							}
							if derr != nil {
								skippedReason = "request_failed: " + derr.Error()
								break
							}
							replayDur := time.Since(t0Replay)
							rb, _, _ := readBoundedHTTPBody(resp, 32768, 250*time.Millisecond)
							_ = resp.Body.Close()
							replayStatuses = append(replayStatuses, resp.StatusCode)
							rbStr := string(rb)
							matched := false
							switch anom.OracleType {
							case "sqli_5xx_leak":
								matched = resp.StatusCode >= 500 || reAPI5xxLeak.MatchString(rbStr)
							case "bola_idor":
								matched = 200 <= resp.StatusCode && resp.StatusCode < 300 && len(strings.TrimSpace(rbStr)) > 2 && !isSoftRejectAPIBody(rbStr)
								if matched && len(anom.OwnerMarkers) > 0 {
									hasLong := false
									for _, mk := range anom.OwnerMarkers {
										if len(mk) >= 5 {
											hasLong = true
											break
										}
									}
									overlap := false
									for _, mk := range anom.OwnerMarkers {
										if hasLong && len(mk) < 5 {
											continue
										}
										if mk != "" && strings.Contains(rbStr, mk) {
											overlap = true
											break
										}
									}
									if !overlap {
										matched = false
									}
								}
							case "bfla_auth_bypass":
								matched = 200 <= resp.StatusCode && resp.StatusCode < 300 && len(strings.TrimSpace(rbStr)) > 2 && !isSoftRejectAPIBody(rbStr)
							case "mass_assignment":
								matched = 200 <= resp.StatusCode && resp.StatusCode < 300 && !isSoftRejectAPIBody(rbStr)
								if field := strings.TrimPrefix(anom.Evidence, "persisted_"); matched && field != "" && field != anom.Evidence && strings.HasPrefix(strings.TrimSpace(rbStr), "{") {
									matched = strings.Contains(rbStr, `"`+field+`"`) || resp.StatusCode == anom.Status
								}
							case "timing_blind":
								matched = replayDur >= 3500*time.Millisecond || (resp.StatusCode == anom.Status && replayDur >= 2500*time.Millisecond)
							case "sensitive_exposure":
								matched = reAPISecret.MatchString(rbStr)
							case "nosql_auth_bypass":
								matched = 200 <= resp.StatusCode && resp.StatusCode < 300 &&
									(strings.Contains(rbStr, `"token"`) || strings.Contains(rbStr, `"user"`) || strings.Contains(rbStr, `"id"`) || strings.Contains(rbStr, `"email"`))
							case "crlf_header_injection":
								matched = resp.Header.Get("X-Artex-CRLF") != "" || strings.Contains(strings.ToLower(strings.Join(resp.Header.Values("Set-Cookie"), ";")), "artex_crlf")
							case "cors_misconfig":
								po := headerCI(anom.RequestHeaders, "Origin")
								acao := strings.TrimSpace(resp.Header.Get("Access-Control-Allow-Origin"))
								matched = po != "" && (strings.EqualFold(acao, po) || (acao == "*" && strings.EqualFold(resp.Header.Get("Access-Control-Allow-Credentials"), "true")))
							case "open_redirect":
								loc := strings.ToLower(resp.Header.Get("Location"))
								ref := strings.ToLower(resp.Header.Get("Refresh"))
								matched = (300 <= resp.StatusCode && resp.StatusCode < 400 && (strings.Contains(loc, "artex-redirect.invalid") || strings.Contains(loc, "//evil.artex"))) ||
									(200 <= resp.StatusCode && resp.StatusCode < 400 && (strings.Contains(ref, "artex-redirect.invalid") || strings.Contains(ref, "//evil.artex")))
							case "ssti_eval":
								matched = strings.Contains(rbStr, "9801547") || strings.Contains(rbStr, "7777777")
							case "lfi_traversal", "xxe_disclosure":
								matched = reAPIFuzzFileLeak.MatchString(rbStr)
							case "cmdi_output":
								matched = reAPIFuzzCmdi.MatchString(rbStr)
							case "xss_reflection":
								ctLow := strings.ToLower(resp.Header.Get("Content-Type"))
								htmlish := ctLow == "" || strings.Contains(ctLow, "html") || strings.Contains(ctLow, "svg") || strings.Contains(ctLow, "xhtml")
								matched = htmlish && strings.Contains(rbStr, "<artex_xss_canary>")
							case "graphql_exposure_dos":
								matched = 200 <= resp.StatusCode && resp.StatusCode < 300 && (strings.Contains(rbStr, `"__schema"`) || strings.Count(rbStr, `"data"`) >= 3)
							case "race_idempotency_conflict":
								matched = 200 <= resp.StatusCode && resp.StatusCode < 300 && resp.StatusCode == anom.Status && !isSoftRejectAPIBody(rbStr)
							case "graphql_field_suggestion":
								rbLow := strings.ToLower(rbStr)
								matched = strings.Contains(rbLow, "did you mean") || strings.Contains(rbLow, "suggestions")
							case "grpc_reflection_or_unauth":
								gs := strings.TrimSpace(resp.Header.Get("Grpc-Status"))
								ctLow := strings.ToLower(resp.Header.Get("Content-Type"))
								grpcErr := gs != "" && gs != "0"
								matched = 200 <= resp.StatusCode && resp.StatusCode < 300 && !grpcErr &&
									(gs == "0" || (strings.Contains(ctLow, "application/grpc") && len(strings.TrimSpace(rbStr)) > 5 && !isSoftRejectAPIBody(rbStr)))
							case "websocket_cswsh", "ws_cswsh_handshake":
								matched = resp.StatusCode == http.StatusSwitchingProtocols || (strings.HasPrefix(strings.ToLower(anom.URL), "ws") && resp.StatusCode == anom.Status)
							case "openapi_excessive_data_exposure":
								matched = 200 <= resp.StatusCode && resp.StatusCode < 300 && strings.HasPrefix(strings.TrimSpace(rbStr), "{")
								if matched && anom.Evidence != "" {
									firstKey := strings.TrimSpace(strings.Split(anom.Evidence, ",")[0])
									if firstKey != "" && !strings.Contains(rbStr, `"`+firstKey+`"`) {
										matched = false
									}
								}
							default:
								matched = resp.StatusCode == anom.Status
							}
							if matched {
								passCount++
							}
						}
						confirmed = passCount == 2
						if !confirmed && skippedReason == "" {
							skippedReason = fmt.Sprintf("replay_oracle_mismatch_%d_of_2", passCount)
						}
					}
				}

				var validationMarker string
				var primActions []map[string]any
				if confirmed {
					validationMarker = MintValidationMarker(t.taskID, "apifuzz")
					updated, ok := t.APIFuzzMgr().MarkAnomalyVerified(a.SessionID, anom.ID, true, fmt.Sprintf("replays=%v | %s", replayStatuses, validationMarker))
					if ok {
						anom = updated
					}
					pClass := mapOracleToPrimitiveClass(anom.OracleType)
					var assetID int64
					if t.as != nil && t.taskID > 0 && anom.URL != "" {
						dom := extractHostFromRawURL(anom.URL)
						if ids, aerr := t.as.ResolveHostAssets(t.taskID, []string{dom}, []string{anom.URL}, 1); aerr == nil && len(ids) > 0 {
							assetID = ids[0]
						}
					}
					t.persistPrimitive(assetID, Primitive{
						Class:      pClass,
						Name:       fmt.Sprintf("API %s on %s %s", anom.OracleType, anom.Method, anom.Path),
						Confidence: "verified",
						AssetID:    assetID,
						Yields: []Capability{
							{Type: "API_CAPABILITY", Key: anom.OracleType, Value: anom.EndpointID},
						},
						Context: map[string]any{
							"target":            anom.URL,
							"source_tool":       "api_fuzz_triage_anomaly",
							"evidence":          anom.Evidence,
							"validation_marker": validationMarker,
							"method":            anom.Method,
							"path":              anom.Path,
						},
					}, true)
					switch pClass {
					case ClassSSRFPivot:
						primActions = append(primActions, map[string]any{"tool": "web_pivot_cloud_ssrf", "url": anom.URL, "reason": "Pivot verified SSRF anomaly to cloud metadata/K8s tokens."})
					case ClassAuthBypass:
						primActions = append(primActions, map[string]any{"tool": "web_test_auth_matrix", "url": anom.URL, "reason": "Confirm multi-principal escalation across roles."})
					}
					primActions = append(primActions,
						map[string]any{"tool": "forge_verify_chain_pov", "reason": "Chain verified API primitive into multi-step impact proof."},
						map[string]any{"tool": "post_exploit_handoff", "domain": "api", "target_url": anom.URL, "verified_marker": validationMarker, "reason": "Verify downstream scoped post-exploitation impact."},
					)
				}
				entry := map[string]any{
					"anomaly_id":        anom.ID,
					"oracle_type":       anom.OracleType,
					"verified":          confirmed,
					"replay_statuses":   replayStatuses,
					"url":               anom.URL,
					"evidence":          anom.Evidence,
					"exploitation_mode": mode,
				}
				if skippedReason != "" {
					entry["skipped_reason"] = skippedReason
				}
				if len(primActions) > 0 {
					entry["next_actions"] = primActions
				}
				if validationMarker != "" {
					entry["validation_marker"] = validationMarker
					entry["evidence_note"] = "在 report_finding 的 evidence 中原样保留验证标记 " + validationMarker + " 以自动触发同类变体检索与 Playbook 沉淀"
				}
				triaged = append(triaged, entry)
			}
			return jsonResult(map[string]any{"session_id": a.SessionID, "exploitation_mode": mode, "triaged": triaged, "count": len(triaged)})
		},
	)
}

func mapOracleToPrimitiveClass(oracle string) PrimitiveClass {
	low := strings.ToLower(strings.TrimSpace(oracle))
	switch low {
	case "cmdi_output", "ssti_eval", "xxe_oob", "cmd_execution", "code_execution":
		return ClassCodeExecution
	case "bfla_auth_bypass", "bola_idor", "mass_assignment", "nosql_auth_bypass", "cors_misconfig", "crlf_header_injection", "race_idempotency_conflict", "jwt_alg_none_bypass", "cors_wildcard_credentials", "auth_bypass":
		return ClassAuthBypass
	case "oast_ssrf", "ssrf_pivot":
		return ClassSSRFPivot
	case "sqli_5xx_leak", "sql_error_oracle", "timing_blind", "lfi_traversal", "xxe_disclosure":
		return ClassArbitraryRead
	default:
		switch {
		case strings.Contains(low, "cmdi") || strings.Contains(low, "ssti") || strings.Contains(low, "rce") || strings.Contains(low, "deserial"):
			return ClassCodeExecution
		case strings.Contains(low, "jwt") || strings.Contains(low, "bfla") || strings.Contains(low, "bola") || strings.Contains(low, "auth") || strings.Contains(low, "cors") || strings.Contains(low, "mass_assign") || strings.HasPrefix(low, "race_") || strings.Contains(low, "_race_") || strings.Contains(low, "idempotency") || strings.Contains(low, "crlf"):
			return ClassAuthBypass
		case strings.Contains(low, "ssrf"):
			return ClassSSRFPivot
		case strings.Contains(low, "sqli") || strings.Contains(low, "sql_error") || strings.Contains(low, "lfi") || strings.Contains(low, "xxe") || strings.Contains(low, "timing_blind"):
			return ClassArbitraryRead
		default:
			return ClassInfoLeak
		}
	}
}
