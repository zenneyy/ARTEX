package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func normalizeMiniAppRoutePath(raw string) string {
	norm := strings.TrimSpace(raw)
	if norm == "" || strings.ContainsAny(norm, "\r\n\x00\t \"'<>`") {
		return ""
	}
	norm = strings.ReplaceAll(norm, `\/`, "/")
	if strings.HasPrefix(norm, "http://") || strings.HasPrefix(norm, "https://") {
		return norm
	}
	if strings.HasPrefix(norm, "//") {
		norm = "/" + strings.TrimLeft(norm, "/")
	} else if !strings.HasPrefix(norm, "/") {
		if !strings.Contains(norm, "/") {
			return ""
		}
		norm = "/" + strings.TrimLeft(norm, "/")
	}
	return norm
}

func resolveMiniAppAuthHeader(kind, explicitHdr, val string) (string, string, bool) {
	k := strings.ToLower(strings.TrimSpace(kind))
	h := strings.TrimSpace(explicitHdr)
	v := strings.TrimSpace(val)
	if v == "" || strings.Contains(v, "***") || strings.ContainsAny(k+h+v, "\r\n\x00") {
		return "", "", false
	}
	if h == "" {
		switch {
		case k == "jwt" || k == "bearer":
			h = "Authorization"
			if !strings.HasPrefix(strings.ToLower(v), "bearer ") {
				v = "Bearer " + v
			}
		case k == "cookie" || k == "session_cookie":
			h = "Cookie"
		case k == "api_key" || k == "apikey" || k == "x-api-key":
			h = "X-API-Key"
		default:
			h = strings.TrimSpace(kind)
		}
	} else if strings.EqualFold(h, "authorization") && (k == "jwt" || k == "bearer") && !strings.HasPrefix(strings.ToLower(v), "bearer ") {
		v = "Bearer " + v
	}
	if h == "" || strings.ContainsAny(h+v, "\r\n\x00") {
		return "", "", false
	}
	return h, v, true
}

// miniapp_audit（v0.4.99）：微信小程序解包产物静态审计。
// 直接执行内置 Python AST/正则审计管线（js_audit.py --dir），支持 <dir>/raw 与
// <dir>/source 两种布局，并把提取到的路由、接口、硬编码密钥与云函数自动回灌入资产与事实表。
func (t *ToolSet) miniappAudit() actool.CoreTool {
	return readTool(
		"miniapp_audit",
		"微信小程序解包产物静态审计（纯本地，不发请求；OSV 依赖查询除外）："+
			"扫描接口/域名、硬编码密钥（AppSecret/AK/SK/JWT/AES/地图 key）、云开发 env/云函数/集合、"+
			"签名候选、页面路由、sourceMap 与依赖漏洞。自动执行审计并回灌端点/密钥发现。",
		obj(map[string]any{
			"dir":   str("解包产物目录：相对本次 run 目录，或任务根内的绝对路径（支持 <appid>、<appid>/raw 或 <appid>/source）"),
			"appid": str("小程序 AppID（可选，仅用于报告标注；不要传微信账号 wxid）"),
			"osv":   map[string]any{"type": "boolean", "description": "是否查询 OSV 依赖漏洞（默认 true）"},
		}, "dir"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Dir   string `json:"dir"`
				AppID string `json:"appid"`
				OSV   *bool  `json:"osv"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			dir := normalizeCrossOSPath(a.Dir)
			if dir == "" {
				return actool.Errorf("dir 不能为空"), nil
			}
			if guard.IsUnsafePartialOrRootedPath(dir) {
				return actool.Errorf(fmt.Sprintf("dir 超出任务目录范围: %s", a.Dir)), nil
			}
			if strings.TrimSpace(t.runDir) == "" {
				return actool.Errorf("miniapp_audit 未启用: 本次 run 没有可用的工作目录"), nil
			}
			runDir := normalizeCrossOSPath(t.runDir)
			taskRoot := runDir
			// worker 的 runDir 形如 tasks/<id>/i<N>；任务根是它的父目录。
			if ok, _ := regexp.MatchString(`^i[0-9]+$`, filepath.Base(runDir)); ok {
				taskRoot = filepath.Dir(runDir)
			}
			abs := dir
			if !filepath.IsAbs(abs) {
				abs = filepath.Join(runDir, abs)
			}
			abs = filepath.Clean(abs)
			if _, statErr := os.Stat(abs); statErr != nil && filepath.Base(abs) == "source" {
				// Auto-map .../source -> .../raw produced by miniapp_unpack when source does not exist.
				rawCand := filepath.Join(filepath.Dir(abs), "raw")
				if stRaw, rErr := os.Stat(rawCand); rErr == nil && stRaw.IsDir() {
					abs = rawCand
				}
			} else if statErr == nil {
				// Only descend into raw/ when abs has no unpacked .js/.json/.wxml artifacts of its own.
				hasDirectFiles := false
				if ents, rErr := os.ReadDir(abs); rErr == nil {
					for _, ent := range ents {
						if !ent.IsDir() {
							ext := strings.ToLower(filepath.Ext(ent.Name()))
							if ext == ".js" || ext == ".json" || ext == ".wxml" {
								hasDirectFiles = true
								break
							}
						}
					}
				}
				if !hasDirectFiles {
					rawCand := filepath.Join(abs, "raw")
					if stRaw, rErr := os.Stat(rawCand); rErr == nil && stRaw.IsDir() {
						abs = rawCand
					}
				}
			}
			if pp, ok := guard.PathPolicyFromContext(ctx); ok {
				if reason, blocked := pp.ValidatePath(abs, taskRoot, false); blocked {
					return actool.Errorf(fmt.Sprintf("dir 超出任务目录范围: %s (%s)", a.Dir, reason)), nil
				}
			}
			confinedDir, cErr := sandbox.ResolveConfinedPath(taskRoot, abs, true)
			if cErr != nil {
				if os.IsNotExist(cErr) {
					return actool.Errorf(fmt.Sprintf("目录不存在或不可读: %v", cErr)), nil
				}
				return actool.Errorf(fmt.Sprintf("dir 超出任务目录范围: %s", a.Dir)), nil
			}
			abs = confinedDir
			info, err := os.Stat(abs)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("目录不存在或不可读: %v", err)), nil
			}
			if !info.IsDir() {
				return actool.Errorf(fmt.Sprintf("dir 不是目录: %s", a.Dir)), nil
			}
			outDir, outErr := resolveConfinedTaskPath(ctx, runDir, "miniapp-audit", true)
			if outErr != nil {
				return actool.Errorf(fmt.Sprintf("out_dir 超出任务目录范围: %v", outErr)), nil
			}
			script := t.ensureJsAuditScript()
			if script == "" {
				return actool.Errorf("miniapp_audit 未启用: 脚本落盘失败"), nil
			}
			pyArgs := []string{script, "--dir", abs, "--out", outDir}
			quotedParts := []string{"python3", quoteShell(script), "--dir", quoteShell(abs), "--out", quoteShell(outDir)}
			if appid := strings.TrimSpace(a.AppID); appid != "" {
				pyArgs = append(pyArgs, "--appid", appid)
				quotedParts = append(quotedParts, "--appid", quoteShell(appid))
			}
			if a.OSV != nil && !*a.OSV {
				pyArgs = append(pyArgs, "--no-osv")
				quotedParts = append(quotedParts, "--no-osv")
			}
			runCmd := strings.Join(quotedParts, " ")
			execOut, execErr := runPythonToolWithTimeout(
				ctx, runDir, pyArgs,
				append(t.pythonExecEnv(), "ARTEX_RAW_AUTH_SIDECAR=1"),
				nil, RuntimeConfigSnapshot().EffectivePythonExecTimeout(), 0,
			)
			rawSidecarPath := filepath.Join(outDir, "raw_auth_artifacts.json")
			defer os.Remove(rawSidecarPath)
			reportPath := filepath.Join(outDir, "report.json")
			var reportDoc map[string]any
			if rawRep, rErr := os.ReadFile(reportPath); rErr == nil {
				_ = json.Unmarshal(rawRep, &reportDoc)
			}
			ingestedEndpoints := 0
			ingestedSecrets := 0
			if reportDoc != nil {
				rt := t.CRSRuntime()
				for _, k := range []string{"endpoints", "routes"} {
					if arr, ok := reportDoc[k].([]any); ok {
						for _, item := range arr {
							var epURL string
							epMethod := "GET"
							switch v := item.(type) {
							case string:
								epURL = strings.TrimSpace(v)
							case map[string]any:
								epURL, _ = v["url"].(string)
								if epURL == "" {
									epURL, _ = v["path"].(string)
								}
								if m, _ := v["method"].(string); strings.TrimSpace(m) != "" {
									epMethod = normalizeHTTPMethodOrGET(m)
								}
							}
							if norm := normalizeMiniAppRoutePath(epURL); norm != "" {
								if strings.HasPrefix(norm, "http://") || strings.HasPrefix(norm, "https://") {
									if _, added, _ := t.ingestDiscoveredEndpoint(ctx, norm, epMethod, "miniapp_audit", nil, false, ""); added {
										ingestedEndpoints++
										continue
									}
								}
								if rt != nil && rt.QueueEndpoint(CRSSeedEndpoint{Method: epMethod, URL: norm, Source: "miniapp_audit"}) {
									ingestedEndpoints++
								}
							}
						}
					}
				}
				if sideRaw, sErr := os.ReadFile(rawSidecarPath); sErr == nil {
					var rawSecs []map[string]any
					if json.Unmarshal(sideRaw, &rawSecs) == nil {
						for _, mObj := range rawSecs {
							kind, _ := mObj["type"].(string)
							explicitHdr, _ := mObj["header"].(string)
							val, _ := mObj["value"].(string)
							hdr, hVal, ok := resolveMiniAppAuthHeader(kind, explicitHdr, val)
							if !ok {
								continue
							}
							if rt != nil && rt.RecordAuthArtifact(CRSAuthArtifact{Kind: kind, PrincipalTier: "miniapp_secret", Header: hdr, Value: hVal}) {
								ingestedSecrets++
							}
							t.persistPrimitive(0, Primitive{
								Class:      ClassInfoLeak,
								Name:       fmt.Sprintf("MiniApp Secret Exposure (%s)", kind),
								Confidence: "verified",
								SourceNode: t.ownerNode,
								Yields:     []Capability{{Type: "SECRET", Key: strings.ToUpper(kind), Value: hdr}},
								Context:    map[string]any{"source": "miniapp_audit", "appid": a.AppID, "type": kind},
							}, true)
						}
					}
				} else if secs, ok := reportDoc["secrets"].([]any); ok {
					for _, item := range secs {
						if mObj, ok := item.(map[string]any); ok {
							kind, _ := mObj["type"].(string)
							explicitHdr, _ := mObj["header"].(string)
							val, _ := mObj["value"].(string)
							if strings.TrimSpace(val) == "" {
								val, _ = mObj["snippet"].(string)
							}
							hdr, hVal, ok := resolveMiniAppAuthHeader(kind, explicitHdr, val)
							if !ok {
								continue
							}
							if rt != nil && rt.RecordAuthArtifact(CRSAuthArtifact{Kind: kind, PrincipalTier: "miniapp_secret", Header: hdr, Value: hVal}) {
								ingestedSecrets++
							}
							t.persistPrimitive(0, Primitive{
								Class:      ClassInfoLeak,
								Name:       fmt.Sprintf("MiniApp Secret Exposure (%s)", kind),
								Confidence: "observed",
								SourceNode: t.ownerNode,
								Yields:     []Capability{{Type: "SECRET", Key: strings.ToUpper(kind), Value: hdr}},
								Context:    map[string]any{"source": "miniapp_audit", "appid": a.AppID, "type": kind},
							}, false)
						}
					}
				}
				if store := getPatchWatchStore(t); store != nil {
					var sbomItems []sbomPendingItem
					for _, depKey := range []string{"dependencies", "packages", "osv_vulnerabilities"} {
						if arr, ok := reportDoc[depKey].([]any); ok {
							for _, item := range arr {
								dm, _ := item.(map[string]any)
								if dm == nil {
									continue
								}
								prod, _ := dm["name"].(string)
								if prod == "" {
									prod, _ = dm["package"].(string)
								}
								ver, _ := dm["version"].(string)
								if strings.TrimSpace(prod) != "" {
									sbomItems = append(sbomItems, sbomPendingItem{
										row: db.AssetTechSBOM{
											TaskID:      t.taskID,
											Domain:      a.AppID,
											Ecosystem:   "npm",
											Product:     prod,
											Version:     ver,
											SourceProbe: "miniapp_audit",
											PatchStatus: "unknown",
										},
									})
								}
							}
						}
					}
					if len(sbomItems) > 0 {
						upsertTechSBOMBatch(ctx, t, store, sbomItems)
					}
				}
				if t.ts != nil && (ingestedEndpoints > 0 || ingestedSecrets > 0) {
					_, _ = t.ts.AddNode(db.KindFact, map[string]any{
						"summary":            fmt.Sprintf("MiniApp 静态审计完成（%s）：endpoints=%d secrets=%d", abs, ingestedEndpoints, ingestedSecrets),
						"source":             "miniapp_audit",
						"appid":              a.AppID,
						"ingested_endpoints": ingestedEndpoints,
						"ingested_secrets":   ingestedSecrets,
					}, 0, "confirmed", "miniapp_audit", nil)
				}
			}
			resMap := map[string]any{
				"status":             "completed",
				"dir":                abs,
				"out":                outDir,
				"report_path":        reportPath,
				"run_with_bash":      runCmd,
				"ingested_endpoints": ingestedEndpoints,
				"ingested_secrets":   ingestedSecrets,
				"stdout":             truncateUTF8Bytes(string(execOut), 4000),
			}
			if reportDoc != nil {
				resMap["report"] = reportDoc
			}
			if reportDoc == nil {
				resMap["status"] = "error"
				if execErr != nil {
					resMap["error"] = execErr.Error()
				} else {
					resMap["error"] = "report.json was not generated"
				}
			} else if execErr != nil {
				resMap["status"] = "error"
				resMap["error"] = execErr.Error()
			}
			return jsonResult(resMap)
		})
}

// miniappUnpack unpacks .wxapkg (including V1MMWX encrypted bundles) and runs the JS deobfuscation pass.
func (t *ToolSet) miniappUnpack() actool.CoreTool {
	return writeTool(
		"miniapp_unpack",
		"【微信小程序 .wxapkg 安全解包与 JS 反混淆】执行 wxapkg 解包（支持 V1MMWX AppID 解密）与纯 Python AST/常量折叠/字符串表还原反混淆，生成 clean 源码目录供 miniapp_audit / js_audit 直接扫描。",
		obj(map[string]any{
			"pkg_path": str(".wxapkg 包文件路径（须在任务工作目录内）"),
			"appid":    str("可选：微信小程序 AppID（解密加密 V1MMWX 包时必填）"),
			"out_dir":  str("可选：解包输出目录（默认 <runDir>/miniapp/<appid_or_pkg>）"),
			"deobf":    boolp("可选：是否执行 JS 反混淆管线（默认 true）"),
		}, "pkg_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				PkgPath string `json:"pkg_path"`
				AppID   string `json:"appid"`
				OutDir  string `json:"out_dir"`
				Deobf   *bool  `json:"deobf"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if strings.TrimSpace(t.runDir) == "" {
				return toolError("miniapp_unpack 未启用: 缺少任务工作目录"), nil
			}
			rawPkg := normalizeCrossOSPath(a.PkgPath)
			if rawPkg == "" || guard.IsUnsafePartialOrRootedPath(rawPkg) {
				return actool.Errorf(fmt.Sprintf("pkg_path 超出任务目录范围: %s", a.PkgPath)), nil
			}
			runDir := normalizeCrossOSPath(t.runDir)
			absPkg := filepath.Clean(rawPkg)
			if !filepath.IsAbs(absPkg) {
				absPkg = filepath.Join(runDir, absPkg)
			}
			taskRoot := runDir
			if ok, _ := regexp.MatchString(`^i[0-9]+$`, filepath.Base(runDir)); ok {
				taskRoot = filepath.Dir(runDir)
			}
			if pp, ok := guard.PathPolicyFromContext(ctx); ok {
				if reason, blocked := pp.ValidatePath(absPkg, taskRoot, false); blocked {
					return actool.Errorf(fmt.Sprintf("pkg_path 超出任务目录范围: %s (%s)", a.PkgPath, reason)), nil
				}
			}
			confinedPkg, pErr := sandbox.ResolveConfinedPath(taskRoot, absPkg, true)
			if pErr != nil {
				return actool.Errorf(fmt.Sprintf("pkg_path 超出任务目录范围或不可读: %s (%v)", a.PkgPath, pErr)), nil
			}
			absPkg = confinedPkg

			outDir := normalizeCrossOSPath(a.OutDir)
			if outDir == "" {
				tag := strings.TrimSpace(a.AppID)
				if tag == "" {
					tag = strings.TrimSuffix(filepath.Base(absPkg), filepath.Ext(absPkg))
				}
				outDir = filepath.Join(runDir, "miniapp", tag)
			} else {
				if guard.IsUnsafePartialOrRootedPath(outDir) {
					return actool.Errorf(fmt.Sprintf("out_dir 超出任务目录范围: %s", a.OutDir)), nil
				}
				if !filepath.IsAbs(outDir) {
					outDir = filepath.Join(runDir, outDir)
				}
			}
			if pp, ok := guard.PathPolicyFromContext(ctx); ok {
				if reason, blocked := pp.ValidatePath(outDir, taskRoot, true); blocked {
					return actool.Errorf(fmt.Sprintf("out_dir 超出任务目录范围: %s (%s)", a.OutDir, reason)), nil
				}
			}
			outDirAbs, cErr := sandbox.ResolveConfinedPath(taskRoot, outDir, false)
			if cErr != nil {
				return actool.Errorf(fmt.Sprintf("out_dir 超出任务目录范围: %s (%v)", a.OutDir, cErr)), nil
			}
			outDir = outDirAbs

			pyTimeout := RuntimeConfigSnapshot().EffectivePythonExecTimeout()
			scriptPath := resolveSkillScript("skills", "mini-program", "scripts", "miniapp_unpack_deobf.py")
			args := []string{scriptPath, "--in", absPkg, "--out", outDir}
			if strings.TrimSpace(a.AppID) != "" {
				args = append(args, "--appid", strings.TrimSpace(a.AppID))
			}
			if a.Deobf != nil && !*a.Deobf {
				args = append(args, "--no-deobf")
			}
			out, err := t.runTaskPythonToolWithBudget(ctx, runDir, args, nil, pyTimeout, 0)
			if err != nil {
				return jsonResult(map[string]any{"status": "error", "error": fmt.Sprintf("miniapp_unpack failed: %v", err), "output": truncateUTF8Bytes(string(out), 2000)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"status": "error", "error": fmt.Sprintf("miniapp_unpack invalid JSON: %v", jerr), "raw_output": truncateUTF8Bytes(string(out), 2000)})
			}
			if srcDir, ok := res["source_dir"].(string); ok && srcDir != "" {
				srcDir = normalizeCrossOSPath(srcDir)
				res["audit_dir"] = srcDir
				qgTarget := outDir
				if _, err := os.Stat(filepath.Join(srcDir, "app.json")); err == nil {
					qgTarget = srcDir
				} else if _, err := os.Stat(filepath.Join(srcDir, "app-config.json")); err == nil {
					qgTarget = srcDir
				}
				qgScript := resolveSkillScript("skills", "mini-program", "scripts", "quality_gate.py")
				qgOut, qgErr := t.runTaskPythonToolWithBudget(ctx, runDir, []string{qgScript, "--dir", qgTarget}, nil, pyTimeout, 0)
				var qgDoc map[string]any
				if len(qgOut) > 0 && json.Unmarshal(qgOut, &qgDoc) == nil {
					res["quality_gate"] = qgDoc
				} else if qgErr == nil {
					res["quality_gate_raw"] = truncateUTF8Bytes(string(qgOut), 2000)
				} else {
					res["quality_gate_error"] = qgErr.Error()
					if len(qgOut) > 0 {
						res["quality_gate_raw"] = truncateUTF8Bytes(string(qgOut), 2000)
					}
				}
			}
			return jsonResult(res)
		},
	)
}
