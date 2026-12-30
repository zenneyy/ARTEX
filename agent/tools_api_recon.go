package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

func (t *ToolSet) reconScopeChecker(ctx context.Context) func(string) bool {
	return func(u string) bool {
		ok, _ := t.authorizeWebTarget(ctx, u)
		return ok
	}
}

func (t *ToolSet) apiReconPythonEnv() []string {
	return append([]string{}, t.pythonExecEnv()...)
}

func harvestTextArtifactCounts(outDir string, names []string) map[string]int {
	counts := make(map[string]int, len(names))
	for _, n := range names {
		raw, err := os.ReadFile(filepath.Join(outDir, n))
		if err != nil {
			continue
		}
		cnt := 0
		for _, ln := range strings.Split(string(raw), "\n") {
			if strings.TrimSpace(ln) != "" {
				cnt++
			}
		}
		if cnt > 0 {
			counts[n] = cnt
		}
	}
	return counts
}

// apiReconHarvestStatic executes skills/api-recon/scripts/harvest_static.py and harvests
// discovered API routes, forms, and static endpoints into CRSRuntime.
func (t *ToolSet) apiReconHarvestStatic() actool.CoreTool {
	return writeTool(
		"api_recon_harvest_static",
		"【API 静态前端侦察】下载入口 HTML 与关联 JS bundle，提取静态 API 路径/路由/表单并自动注入 CRSRuntime 攻击面队列（harvest_static.py）。",
		obj(map[string]any{
			"url":     str("目标入口 URL（须在任务 RoE scope 内）"),
			"out_dir": str("可选：产物输出目录（默认写入 runDir/api_recon_static）"),
		}, "url"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				URL    string `json:"url"`
				OutDir string `json:"out_dir"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			in.URL = strings.TrimSpace(in.URL)
			if in.URL == "" {
				return jsonResult(map[string]any{"error": "url is required"})
			}
			rel, err := t.preflightProgramHTTP(ctx, http.MethodGet, in.URL)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			if rel != nil {
				defer rel()
			}
			if err := verifyProxiedTargetIPs(ctx, t.taskID, in.URL); err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			outDir := strings.TrimSpace(in.OutDir)
			if outDir == "" {
				outDir = t.defaultWorkPath("api_recon_static")
			}
			if !filepath.IsAbs(outDir) {
				outDir = t.defaultWorkPath(outDir)
			}
			if reason, blocked := t.checkAPIFuzzPath(ctx, outDir, true); blocked {
				return jsonResult(map[string]any{"error": "【沙箱路径拦截】" + reason})
			}
			_ = os.MkdirAll(outDir, 0o755)
			if rt := t.CRSRuntime(); rt != nil {
				if u, perr := url.Parse(in.URL); perr == nil && u.Scheme != "" && u.Host != "" {
					rt.QueueEndpoint(CRSSeedEndpoint{Method: "GET", URL: in.URL, Source: "api_recon_static_seed"})
				}
			}

			scriptPath := resolveSkillScript("skills", "api-recon", "scripts", "harvest_static.py")
			out, runErr := runPythonToolWithEnv(ctx, outDir, []string{scriptPath, in.URL, outDir}, t.apiReconPythonEnv(), nil)
			var harvestedEndpoints, harvestedAuth, harvestedTech int
			if rt := t.CRSRuntime(); rt != nil {
				harvestedEndpoints, harvestedAuth, harvestedTech = rt.HarvestReconArtifacts(outDir, t.reconScopeChecker(ctx))
			}
			counts := harvestTextArtifactCounts(outDir, []string{"api_static.txt", "routes.txt", "api_inline.txt", "forms.txt", "links.txt"})
			res := map[string]any{
				"url":                 in.URL,
				"out_dir":             outDir,
				"artifact_counts":     counts,
				"harvested_endpoints": harvestedEndpoints,
				"harvested_auth":      harvestedAuth,
				"harvested_tech":      harvestedTech,
				"output":              string(out),
				"next_actions": []map[string]any{
					{"tool": "api_recon_route_perm_tree", "js_dir": outDir, "base_url": in.URL, "reason": "Reconstruct frontend admin/RBAC routes from harvested bundles."},
					{"tool": "target_version_recon", "targets": []string{in.URL}, "reason": "Check detected frameworks/JS bundles against vulnintel."},
					{"tool": "api_fuzz_start_daemon", "reason": "Launch API FuzzBrain across newly queued static endpoints."},
				},
			}
			if runErr != nil {
				res["error"] = runErr.Error()
			}
			return jsonResult(res)
		},
	)
}

// apiReconSpiderMPA executes skills/api-recon/scripts/spider_mpa.py for BFS MPA/HTML crawling
// and feeds discovered links/forms/endpoints directly into CRSRuntime.
func (t *ToolSet) apiReconSpiderMPA() actool.CoreTool {
	return writeTool(
		"api_recon_spider_mpa",
		"【MPA/多页面应用爬虫】受控 BFS 爬取认证后或公开站点链接、表单及路由，沉淀 site_map.json 与端点队列（spider_mpa.py）。",
		obj(map[string]any{
			"url":      str("起始页面 URL（须在任务 RoE scope 内）"),
			"out_dir":  str("可选：产物输出目录（默认写入 runDir/api_recon_mpa）"),
			"cookie":   str("可选：会话 Cookie 头或文件"),
			"max":      intp("可选：最大抓取页面数（默认随 CapabilityProfile，未配置时回退 80；0 表示不限）"),
			"depth":    intp("可选：最大爬行深度（默认随 CapabilityProfile，未配置时回退 3；0 表示不限）"),
			"delay":    str("可选：请求间隔秒数（如 0.1）"),
			"include":  str("可选：只保留匹配此正则的 URL"),
			"exclude":  str("可选：排除匹配此正则的 URL（如 logout|signout）"),
			"insecure": boolp("可选：允许自签名 TLS 证书"),
		}, "url"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				URL      string `json:"url"`
				OutDir   string `json:"out_dir"`
				Cookie   string `json:"cookie"`
				Max      *int   `json:"max"`
				Depth    *int   `json:"depth"`
				Delay    string `json:"delay"`
				Include  string `json:"include"`
				Exclude  string `json:"exclude"`
				Insecure bool   `json:"insecure"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			in.URL = strings.TrimSpace(in.URL)
			if in.URL == "" {
				return jsonResult(map[string]any{"error": "url is required"})
			}
			rel, err := t.preflightProgramHTTP(ctx, http.MethodGet, in.URL)
			if err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			if rel != nil {
				defer rel()
			}
			if err := verifyProxiedTargetIPs(ctx, t.taskID, in.URL); err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			outDir := strings.TrimSpace(in.OutDir)
			if outDir == "" {
				outDir = t.defaultWorkPath("api_recon_mpa")
			}
			if !filepath.IsAbs(outDir) {
				outDir = t.defaultWorkPath(outDir)
			}
			if reason, blocked := t.checkAPIFuzzPath(ctx, outDir, true); blocked {
				return jsonResult(map[string]any{"error": "【沙箱路径拦截】" + reason})
			}
			_ = os.MkdirAll(outDir, 0o755)
			if rt := t.CRSRuntime(); rt != nil {
				rt.QueueEndpoint(CRSSeedEndpoint{Method: "GET", URL: in.URL, Source: "api_recon_mpa_seed"})
			}

			capProf := EffectiveCapabilityProfile(t.taskID)
			maxPages := 80
			if in.Max != nil {
				if *in.Max <= 0 {
					maxPages = 0
				} else {
					maxPages = *in.Max
				}
			} else if capProf.IsKnobUnlimited(capProf.CrawlerMaxPages) || capProf.IsUnlimited {
				maxPages = 0
			} else if capProf.CrawlerMaxPages > 0 {
				maxPages = capProf.CrawlerMaxPages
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

			scriptPath := resolveSkillScript("skills", "api-recon", "scripts", "spider_mpa.py")
			args := []string{scriptPath}
			if c := strings.TrimSpace(in.Cookie); c != "" {
				args = append(args, "--cookie", c)
			}
			args = append(args, "--max", strconv.Itoa(maxPages), "--depth", strconv.Itoa(depth))
			if d := strings.TrimSpace(in.Delay); d != "" {
				args = append(args, "--delay", d)
			}
			if inc := strings.TrimSpace(in.Include); inc != "" {
				args = append(args, "--include", inc)
			}
			if exc := strings.TrimSpace(in.Exclude); exc != "" {
				args = append(args, "--exclude", exc)
			}
			if in.Insecure {
				args = append(args, "--insecure")
			}
			args = append(args, in.URL, outDir)

			out, runErr := runPythonToolWithEnv(ctx, outDir, args, t.apiReconPythonEnv(), nil)
			var harvestedEndpoints, harvestedAuth, harvestedTech int
			if rt := t.CRSRuntime(); rt != nil {
				harvestedEndpoints, harvestedAuth, harvestedTech = rt.HarvestReconArtifacts(outDir, t.reconScopeChecker(ctx))
			}
			// Propagate form HTTP methods (POST/PUT/DELETE/PATCH) and parameter names cleanly from forms.txt.
			if rawForms, ferr := os.ReadFile(filepath.Join(outDir, "forms.txt")); ferr == nil {
				baseParsed, _ := url.Parse(in.URL)
				for _, line := range strings.Split(string(rawForms), "\n") {
					ln := strings.TrimSpace(line)
					if ln == "" {
						continue
					}
					fields := strings.Fields(ln)
					if len(fields) < 2 {
						continue
					}
					m := normalizeReconHTTPMethod(fields[0])
					targetPath := fields[1]
					fullURL := targetPath
					if baseParsed != nil && !strings.HasPrefix(strings.ToLower(targetPath), "http://") && !strings.HasPrefix(strings.ToLower(targetPath), "https://") {
						if ref, rerr := url.Parse(targetPath); rerr == nil {
							fullURL = baseParsed.ResolveReference(ref).String()
						}
					}
					var params []string
					if lb := strings.IndexByte(ln, '['); lb >= 0 {
						if rb := strings.LastIndexByte(ln, ']'); rb > lb {
							for _, part := range strings.Split(ln[lb+1:rb], ",") {
								if p := strings.TrimSpace(strings.Trim(part, `"'`)); p != "" {
									params = append(params, p)
								}
							}
						}
					}
					if _, qOK, _ := t.ingestDiscoveredEndpoint(ctx, fullURL, m, "api_recon_mpa_forms", params, false, in.URL); qOK {
						harvestedEndpoints++
					}
				}
			}
			counts := harvestTextArtifactCounts(outDir, []string{"endpoints.txt", "urls.txt", "forms.txt", "links.txt"})
			res := map[string]any{
				"url":                 in.URL,
				"out_dir":             outDir,
				"artifact_counts":     counts,
				"harvested_endpoints": harvestedEndpoints,
				"harvested_auth":      harvestedAuth,
				"harvested_tech":      harvestedTech,
				"output":              string(out),
				"next_actions": []map[string]any{
					{"tool": "api_recon_route_perm_tree", "js_dir": outDir, "base_url": in.URL, "reason": "Reconstruct frontend admin/RBAC routes from harvested bundles."},
					{"tool": "target_version_recon", "targets": []string{in.URL}, "reason": "Check detected frameworks/JS bundles against vulnintel."},
					{"tool": "api_fuzz_start_daemon", "reason": "Launch API FuzzBrain across newly queued static endpoints."},
				},
			}
			if runErr != nil {
				res["error"] = runErr.Error()
			}
			return jsonResult(res)
		},
	)
}

// apiReconRoutePermTree executes extract_route_map.py + build_perm_tree.py over harvested JS
// bundles to reconstruct frontend admin/RBAC routes and auto-ingest them into CRSRuntime.
func (t *ToolSet) apiReconRoutePermTree() actool.CoreTool {
	return writeTool(
		"api_recon_route_perm_tree",
		"【前端路由与 RBAC 权限树还原】从 JS bundle 提取路由映射表（route_map.json）并重构权限控制树（permissions_tree.json），挖掘隐藏后台/特权端点。",
		obj(map[string]any{
			"js_dir":      str("已采集的 JS 目录（例如 api_recon_static/js 或 jsmap 输出目录）"),
			"out_dir":     str("可选：输出目录（默认与 js_dir 同级或 runDir/api_recon_perm_tree）"),
			"role":        str("可选：权限树Stub角色标识（默认 SUPER_ADMIN）"),
			"config_json": str("可选：同时补丁写入的 config.json 路径"),
			"base_url":    str("可选：授权目标基地址；若提供则将 route_map/permissions_tree 中的相对路由规范化入库并向 PrimitiveGraph 写入特权 BFLA/IDOR 原语"),
		}, "js_dir"),
		func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var in struct {
				JSDir      string `json:"js_dir"`
				OutDir     string `json:"out_dir"`
				Role       string `json:"role"`
				ConfigJSON string `json:"config_json"`
				BaseURL    string `json:"base_url"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return jsonResult(map[string]any{"error": err.Error()})
			}
			jsDir := strings.TrimSpace(in.JSDir)
			if jsDir == "" {
				return jsonResult(map[string]any{"error": "js_dir is required"})
			}
			if !filepath.IsAbs(jsDir) {
				jsDir = t.defaultWorkPath(jsDir)
			}
			if reason, blocked := t.checkAPIFuzzPath(ctx, jsDir, false); blocked {
				return jsonResult(map[string]any{"error": "【沙箱路径拦截】" + reason})
			}
			outDir := strings.TrimSpace(in.OutDir)
			if outDir == "" {
				outDir = t.defaultWorkPath("api_recon_perm_tree")
			} else if !filepath.IsAbs(outDir) {
				outDir = t.defaultWorkPath(outDir)
			}
			if reason, blocked := t.checkAPIFuzzPath(ctx, outDir, true); blocked {
				return jsonResult(map[string]any{"error": "【沙箱路径拦截】" + reason})
			}
			_ = os.MkdirAll(outDir, 0o755)
			cfgPath := strings.TrimSpace(in.ConfigJSON)
			if cfgPath != "" {
				if !filepath.IsAbs(cfgPath) {
					cfgPath = t.defaultWorkPath(cfgPath)
				}
				if reason, blocked := t.checkAPIFuzzPath(ctx, cfgPath, true); blocked {
					return jsonResult(map[string]any{"error": "【沙箱路径拦截】" + reason})
				}
			}

			routeScript := resolveSkillScript("skills", "api-recon", "scripts", "extract_route_map.py")
			permScript := resolveSkillScript("skills", "api-recon", "scripts", "build_perm_tree.py")

			routeOut, routeErr := runPythonToolWithEnv(ctx, outDir, []string{routeScript, jsDir, outDir}, t.pythonExecEnv(), nil)
			permArgs := []string{permScript}
			if role := strings.TrimSpace(in.Role); role != "" {
				permArgs = append(permArgs, "--role", role)
			}
			if cfgPath != "" {
				permArgs = append(permArgs, "--config", cfgPath)
			}
			permArgs = append(permArgs, jsDir, outDir)
			permOut, permErr := runPythonToolWithEnv(ctx, outDir, []string(permArgs), t.pythonExecEnv(), nil)

			var harvestedEndpoints, harvestedAuth, harvestedTech int
			if rt := t.CRSRuntime(); rt != nil {
				harvestedEndpoints, harvestedAuth, harvestedTech = rt.HarvestReconArtifacts(outDir, t.reconScopeChecker(ctx))
			}
			normalizedRoutesIngested := 0
			privilegedPrimitives := 0
			baseURL := strings.TrimSpace(in.BaseURL)
			if baseURL != "" {
				relBase, bErr := t.preflightProgramHTTP(ctx, http.MethodGet, baseURL)
				if bErr != nil {
					return jsonResult(map[string]any{"error": bErr.Error()})
				}
				if relBase != nil {
					defer relBase()
				}
				if err := verifyProxiedTargetIPs(ctx, t.taskID, baseURL); err != nil {
					return jsonResult(map[string]any{"error": err.Error()})
				}
				{
					baseParsed, perr := url.Parse(baseURL)
					if perr != nil {
						baseParsed = nil
					}
					seenNorm := map[string]bool{}
					ingestRel := func(relPath, method, roleHint string) {
						relPath = strings.TrimSpace(relPath)
						if relPath == "" {
							return
						}
						if fields := strings.Fields(relPath); len(fields) >= 2 && isReconHTTPMethodToken(fields[0]) {
							if method == "" {
								method = fields[0]
							}
							relPath = fields[1]
						}
						normMethod := normalizeReconHTTPMethod(method)
						fullURL := relPath
						if baseParsed != nil && !strings.HasPrefix(strings.ToLower(relPath), "http://") && !strings.HasPrefix(strings.ToLower(relPath), "https://") {
							if ref, rerr := url.Parse(relPath); rerr == nil {
								fullURL = baseParsed.ResolveReference(ref).String()
							} else {
								fullURL = strings.TrimRight(baseURL, "/") + "/" + strings.TrimLeft(relPath, "/")
							}
						}
						dedupKey := normMethod + " " + fullURL
						if seenNorm[dedupKey] {
							return
						}
						seenNorm[dedupKey] = true
						if _, qOK, _ := t.ingestDiscoveredEndpoint(ctx, fullURL, normMethod, "api_recon_route_perm_tree", nil, false, baseURL); qOK {
							normalizedRoutesIngested++
						}
						lowPath := strings.ToLower(fullURL + " " + roleHint)
						if strings.Contains(lowPath, "admin") || strings.Contains(lowPath, "internal") || strings.Contains(lowPath, "manage") || strings.Contains(lowPath, "role") || strings.Contains(lowPath, "super") {
							if t.PrimitiveGraph() != nil {
								t.persistPrimitive(0, Primitive{
									Class:      ClassAuthBypass,
									Name:       fmt.Sprintf("Frontend Privileged Route Discovered: %s %s", normMethod, fullURL),
									Confidence: "inferred",
									SourceNode: t.ownerNode,
									Yields: []Capability{
										{Type: "API_ENDPOINT", Key: normMethod, Value: fullURL},
										{Type: "PRIVILEGED_ROUTE", Key: "RBAC_CANDIDATE", Value: fullURL},
									},
									Context: map[string]any{
										"url":         fullURL,
										"method":      normMethod,
										"role_hint":   roleHint,
										"source_tool": "api_recon_route_perm_tree",
									},
								}, false)
								privilegedPrimitives++
							}
						}
					}
					ingestEntryMethods := func(entry map[string]any, fallbackPath string) {
						u, _ := entry["link"].(string)
						if u == "" {
							u, _ = entry["url"].(string)
						}
						if u == "" {
							u, _ = entry["path"].(string)
						}
						if u == "" {
							u, _ = entry["route"].(string)
						}
						if u == "" {
							u = fallbackPath
						}
						r, _ := entry["role"].(string)
						methods := extractReconMethods(entry)
						for _, hm := range methods {
							ingestRel(u, hm, r)
						}
					}
					if rawMap, err := os.ReadFile(filepath.Join(outDir, "route_map.json")); err == nil {
						var doc map[string]any
						if json.Unmarshal(rawMap, &doc) == nil {
							for key, val := range doc {
								if entry, ok := val.(map[string]any); ok {
									fb := ""
									if strings.HasPrefix(key, "/") {
										fb = key
									}
									ingestEntryMethods(entry, fb)
								} else if strings.HasPrefix(key, "/") {
									ingestRel(key, "", "")
								}
							}
						}
					}
					if rawPerm, err := os.ReadFile(filepath.Join(outDir, "permissions_tree.json")); err == nil {
						var arr []any
						if json.Unmarshal(rawPerm, &arr) == nil {
							var walk func([]any)
							walk = func(nodes []any) {
								for _, rn := range nodes {
									m, _ := rn.(map[string]any)
									if m == nil {
										continue
									}
									r, _ := m["role"].(string)
									methods := extractReconMethods(m)
									for _, fk := range []string{"url", "path", "link", "route"} {
										if u, _ := m[fk].(string); u != "" {
											for _, hm := range methods {
												ingestRel(u, hm, r)
											}
										}
									}
									if ch, ok := m["children"].([]any); ok {
										walk(ch)
									}
								}
							}
							walk(arr)
						} else {
							var doc map[string]any
							if json.Unmarshal(rawPerm, &doc) == nil {
								if entries, ok := doc["entries"].(map[string]any); ok {
									for _, val := range entries {
										if entry, ok := val.(map[string]any); ok {
											ingestEntryMethods(entry, "")
										}
									}
								}
							}
						}
					}
				}
			}
			res := map[string]any{
				"js_dir":                     jsDir,
				"out_dir":                    outDir,
				"route_map_exists":           fileExists(filepath.Join(outDir, "route_map.json")),
				"perm_tree_exists":           fileExists(filepath.Join(outDir, "permissions_tree.json")),
				"harvested_endpoints":        harvestedEndpoints,
				"harvested_auth":             harvestedAuth,
				"harvested_tech":             harvestedTech,
				"normalized_routes_ingested": normalizedRoutesIngested,
				"privileged_primitives":      privilegedPrimitives,
				"extract_route_output":       string(routeOut),
				"build_perm_output":          string(permOut),
				"next_actions": []map[string]any{
					{"tool": "web_test_auth_matrix", "reason": "Test extracted privileged/admin frontend routes across multiple user roles for BFLA/IDOR."},
					{"tool": "api_fuzz_start_daemon", "reason": "Fuzz newly normalized API routes discovered from JS bundles."},
				},
			}
			if routeErr != nil || permErr != nil {
				res["errors"] = fmt.Sprintf("route=%v perm=%v", routeErr, permErr)
			}
			return jsonResult(res)
		},
	)
}

func isReconHTTPMethodToken(s string) bool {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch, http.MethodHead, http.MethodOptions:
		return true
	default:
		return false
	}
}

func normalizeReconHTTPMethod(m string) string {
	up := strings.ToUpper(strings.TrimSpace(m))
	if isReconHTTPMethodToken(up) {
		return up
	}
	return http.MethodGet
}

func extractReconMethods(entry map[string]any) []string {
	seen := map[string]bool{}
	var out []string
	add := func(m string) {
		up := strings.ToUpper(strings.TrimSpace(m))
		if isReconHTTPMethodToken(up) && !seen[up] {
			seen[up] = true
			out = append(out, up)
		}
	}
	if ms, ok := entry["method"].(string); ok {
		for _, part := range strings.Split(ms, ",") {
			add(part)
		}
	}
	if arr, ok := entry["methods"].([]any); ok {
		for _, item := range arr {
			if s, ok := item.(string); ok {
				add(s)
			}
		}
	} else if s, ok := entry["methods"].(string); ok {
		for _, part := range strings.Split(s, ",") {
			add(part)
		}
	}
	if len(out) == 0 {
		return []string{http.MethodGet}
	}
	return out
}
