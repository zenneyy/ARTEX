package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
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
			quotedParts := []string{"python3", quoteShell(miniappBashPath(script)), "--dir", quoteShell(miniappBashPath(abs)), "--out", quoteShell(miniappBashPath(outDir))}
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
			astAudit := auditMiniAppFiles(abs)
			if reportDoc != nil {
				reportDoc["wxml_issues"] = astAudit.WXMLIssues
				reportDoc["wxss_issues"] = astAudit.WXSSIssues
				reportDoc["wx_request_issues"] = astAudit.WXRequestIssues
				reportDoc["setdata_issues"] = astAudit.SetDataIssues
				reportDoc["webview_issues"] = astAudit.WebviewIssues
				if encoded, mErr := json.MarshalIndent(reportDoc, "", "  "); mErr == nil {
					_ = os.WriteFile(reportPath, encoded, 0o644)
				}
			}
			ingestedEndpoints := 0
			ingestedSecrets := 0
			for _, ep := range astAudit.Endpoints {
				if norm := normalizeMiniAppRoutePath(ep); norm != "" {
					if strings.HasPrefix(norm, "http://") || strings.HasPrefix(norm, "https://") {
						if _, added, _ := t.ingestDiscoveredEndpoint(ctx, norm, "GET", "miniapp_audit_ast", nil, false, ""); added {
							ingestedEndpoints++
							continue
						}
					}
					if rt := t.CRSRuntime(); rt != nil && rt.QueueEndpoint(CRSSeedEndpoint{Method: "GET", URL: norm, Source: "miniapp_audit_ast"}) {
						ingestedEndpoints++
					}
				}
			}
			for _, iss := range astAudit.WXRequestIssues {
				if iss.Kind == "unvalidated_wx_request" {
					t.persistPrimitive(0, Primitive{
						Class:      ClassSSRFPivot,
						Name:       fmt.Sprintf("MiniApp Unvalidated wx.request (%s:%d)", iss.File, iss.Line),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						Yields:     []Capability{{Type: "DYNAMIC_REQUEST_URL", Key: iss.File, Value: iss.Detail}},
						Context:    map[string]any{"source": "miniapp_audit", "appid": a.AppID, "file": iss.File, "line": iss.Line, "kind": iss.Kind},
					}, false)
				} else if iss.Kind == "hardcoded_request_secret" {
					ingestedSecrets++
					t.persistPrimitive(0, Primitive{
						Class:      ClassInfoLeak,
						Name:       fmt.Sprintf("MiniApp Hardcoded Request Secret (%s:%d)", iss.File, iss.Line),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						Yields:     []Capability{{Type: "SECRET", Key: "WX_REQUEST_HEADER", Value: iss.File}},
						Context:    map[string]any{"source": "miniapp_audit", "appid": a.AppID, "file": iss.File, "line": iss.Line},
					}, false)
				}
			}
			for _, iss := range astAudit.WebviewIssues {
				if iss.Kind == "webview_unvalidated" {
					t.persistPrimitive(0, Primitive{
						Class:      ClassSSRFPivot,
						Name:       fmt.Sprintf("MiniApp Unvalidated <web-view> URL (%s:%d)", iss.File, iss.Line),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						Yields:     []Capability{{Type: "WEBVIEW_URL_INJECTION", Key: iss.File, Value: iss.Detail}},
						Context:    map[string]any{"source": "miniapp_audit", "appid": a.AppID, "file": iss.File, "line": iss.Line},
					}, false)
				}
			}
			for _, iss := range astAudit.SetDataIssues {
				if iss.Kind == "setdata_dynamic_key" || iss.Kind == "setdata_sensitive_sink" || iss.Kind == "setdata_unvalidated_passthrough" {
					t.persistPrimitive(0, Primitive{
						Class:      ClassXSS,
						Name:       fmt.Sprintf("MiniApp Unsafe setData (%s:%d)", iss.File, iss.Line),
						Confidence: "inferred",
						SourceNode: t.ownerNode,
						Yields:     []Capability{{Type: "DOM_STATE_SINK", Key: iss.Kind, Value: iss.Detail}},
						Context:    map[string]any{"source": "miniapp_audit", "appid": a.AppID, "file": iss.File, "line": iss.Line},
					}, false)
				}
			}
			for _, sec := range astAudit.Secrets {
				ingestedSecrets++
				t.persistPrimitive(0, Primitive{
					Class:      ClassInfoLeak,
					Name:       fmt.Sprintf("MiniApp Markup/Style Secret (%s)", sec.Kind),
					Confidence: "observed",
					SourceNode: t.ownerNode,
					Yields:     []Capability{{Type: "SECRET", Key: strings.ToUpper(sec.Kind), Value: sec.File}},
					Context:    map[string]any{"source": "miniapp_audit", "appid": a.AppID, "file": sec.File, "line": sec.Line},
				}, false)
			}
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
				"miniapp_ast_audit":  astAudit,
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

func miniappBashPath(p string) string {
	if runtime.GOOS != "windows" {
		return p
	}
	bashBin, _ := exec.LookPath("bash")
	return miniappBashPathFor(bashBin, p)
}

func miniappBashPathFor(bashBin, p string) string {
	if runtime.GOOS != "windows" {
		return p
	}
	low := strings.ToLower(bashBin)
	if strings.Contains(low, "windowsapps") || strings.Contains(low, `\system32\bash.exe`) || sandbox.ActiveRunner().IsRemote() {
		return toWSLPath(p)
	}
	return filepath.ToSlash(p)
}

type miniAppAuditFinding struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Detail   string `json:"detail"`
}

type miniAppStaticAuditResult struct {
	FilesScanned    int                   `json:"files_scanned"`
	Endpoints       []string              `json:"endpoints,omitempty"`
	Secrets         []miniAppAuditFinding `json:"secrets,omitempty"`
	WXMLIssues      []miniAppAuditFinding `json:"wxml_issues,omitempty"`
	WXSSIssues      []miniAppAuditFinding `json:"wxss_issues,omitempty"`
	WXRequestIssues []miniAppAuditFinding `json:"wx_request_issues,omitempty"`
	SetDataIssues   []miniAppAuditFinding `json:"setdata_issues,omitempty"`
	WebviewIssues   []miniAppAuditFinding `json:"webview_issues,omitempty"`
}

var (
	reMiniWXMLWebview     = regexp.MustCompile(`(?is)<web-view\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']`)
	reMiniWXMLRichText    = regexp.MustCompile(`(?is)<rich-text\b[^>]*?\bnodes\s*=\s*["']([^"']*\{\{[^"']*\}\}[^"']*)["']`)
	reMiniWXMLRBAC        = regexp.MustCompile(`(?is)\b(?:wx:if|wx:elif|hidden)\s*=\s*["']([^"']*\{\{[^"']*(?:admin|role|vip|debug|internal|super)[^"']*\}\}[^"']*)["']`)
	reMiniWXSSURL         = regexp.MustCompile(`(?i)\burl\s*\(\s*["']?([^"')]+)["']?\s*\)|@import\s+["']([^"']+)["']`)
	reMiniURLOrAPI        = regexp.MustCompile(`(?:https?://[A-Za-z0-9.\-:_]+(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?|/(?:api|v\d|graphql|admin|oauth|auth|token|upload)[A-Za-z0-9._\-/{}]*)`)
	reMiniSecretKV        = regexp.MustCompile(`(?i)\b(?:app[_-]?secret|api[_-]?key|access[_-]?key|secret[_-]?key|private[_-]?key|authorization|bearer)\b\s*[:=]\s*["']([^"'\r\n]{8,160})["']`)
	reMiniWXRequestCall   = regexp.MustCompile(`(?s)wx\.(request|uploadFile|downloadFile|connectSocket)\s*\(\s*\{(.{0,600}?)\}`)
	reMiniWXReqURLStatic  = regexp.MustCompile(`(?i)\burl\s*:\s*["']([^"'\r\n]+)["']`)
	reMiniWXReqURLDyn     = regexp.MustCompile("(?i)\\burl\\s*:\\s*(`[^`]*\\$\\{[^`]+`|[A-Za-z_$][\\w$.]*(?:\\s*\\+[^,}\\r\\n]+)?|[\"'][^\"']*[\"']\\s*\\+[^,}\\r\\n]+)")
	reMiniSetDataCall     = regexp.MustCompile(`\.setData\s*\(\s*([^)]{1,400})\)`)
	reMiniSetDataDynKey   = regexp.MustCompile(`\{\s*\[[^\]]+\]\s*:`)
	reMiniSetDataPassthru = regexp.MustCompile(`^(?:[A-Za-z_$][\w$]*\.)?(?:detail|options|query|params|data|payload|input|e\.detail|res\.data)$`)
)

func auditMiniAppFiles(root string) miniAppStaticAuditResult {
	var out miniAppStaticAuditResult
	seenEP := map[string]bool{}
	addEP := func(ep string) {
		ep = strings.TrimSpace(ep)
		if ep == "" || seenEP[ep] || len(out.Endpoints) >= 500 {
			return
		}
		seenEP[ep] = true
		out.Endpoints = append(out.Endpoints, ep)
	}
	lineAt := func(s string, idx int) int {
		if idx < 0 || idx > len(s) {
			return 1
		}
		return strings.Count(s[:idx], "\n") + 1
	}

	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == "node_modules" || name == "__pycache__" {
				return fs.SkipDir
			}
			return nil
		}
		if out.FilesScanned >= 2000 {
			return fs.SkipAll
		}
		ext := strings.ToLower(filepath.Ext(d.Name()))
		switch ext {
		case ".wxml", ".wxss", ".js", ".ts", ".wxs", ".json":
		default:
			return nil
		}
		info, ierr := d.Info()
		if ierr != nil || info.Size() > 2<<20 {
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		out.FilesScanned++
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		text := string(raw)

		switch ext {
		case ".wxml":
			for _, idx := range reMiniWXMLWebview.FindAllStringSubmatchIndex(text, 50) {
				src := strings.TrimSpace(text[idx[2]:idx[3]])
				ln := lineAt(text, idx[0])
				if strings.Contains(src, "{{") {
					out.WebviewIssues = append(out.WebviewIssues, miniAppAuditFinding{
						Kind: "webview_unvalidated", Severity: "high", File: rel, Line: ln,
						Detail: clipText("<web-view> binds dynamic URL expression: "+src, 180),
					})
					out.WXMLIssues = append(out.WXMLIssues, miniAppAuditFinding{
						Kind: "webview_unvalidated", Severity: "high", File: rel, Line: ln,
						Detail: clipText(src, 180),
					})
				} else {
					addEP(src)
					sev := "info"
					kind := "webview_url"
					if strings.HasPrefix(strings.ToLower(src), "http://") {
						sev = "medium"
						kind = "cleartext_webview"
					}
					out.WebviewIssues = append(out.WebviewIssues, miniAppAuditFinding{
						Kind: kind, Severity: sev, File: rel, Line: ln, Detail: clipText(src, 180),
					})
				}
			}
			for _, idx := range reMiniWXMLRichText.FindAllStringSubmatchIndex(text, 50) {
				out.WXMLIssues = append(out.WXMLIssues, miniAppAuditFinding{
					Kind: "wxml_rich_text_xss", Severity: "medium", File: rel, Line: lineAt(text, idx[0]),
					Detail: clipText("dynamic <rich-text nodes>: "+text[idx[2]:idx[3]], 180),
				})
			}
			for _, idx := range reMiniWXMLRBAC.FindAllStringSubmatchIndex(text, 50) {
				out.WXMLIssues = append(out.WXMLIssues, miniAppAuditFinding{
					Kind: "wxml_client_rbac_gate", Severity: "low", File: rel, Line: lineAt(text, idx[0]),
					Detail: clipText("client-side privilege UI check: "+text[idx[2]:idx[3]], 180),
				})
			}
			for _, m := range reMiniURLOrAPI.FindAllString(text, 50) {
				addEP(m)
			}
			for _, idx := range reMiniSecretKV.FindAllStringSubmatchIndex(text, 20) {
				out.Secrets = append(out.Secrets, miniAppAuditFinding{
					Kind: "wxml_hardcoded_secret", Severity: "high", File: rel, Line: lineAt(text, idx[0]),
					Detail: "hardcoded secret token in WXML template",
				})
			}

		case ".wxss":
			for _, idx := range reMiniWXSSURL.FindAllStringSubmatchIndex(text, 50) {
				ref := ""
				if idx[2] >= 0 {
					ref = strings.TrimSpace(text[idx[2]:idx[3]])
				} else if idx[4] >= 0 {
					ref = strings.TrimSpace(text[idx[4]:idx[5]])
				}
				if ref == "" || strings.HasPrefix(strings.ToLower(ref), "data:") {
					continue
				}
				ln := lineAt(text, idx[0])
				low := strings.ToLower(ref)
				if strings.HasPrefix(low, "http://") {
					addEP(ref)
					out.WXSSIssues = append(out.WXSSIssues, miniAppAuditFinding{
						Kind: "wxss_cleartext_url", Severity: "medium", File: rel, Line: ln, Detail: clipText(ref, 180),
					})
				} else if strings.HasPrefix(low, "https://") || strings.HasPrefix(ref, "/") {
					addEP(ref)
					out.WXSSIssues = append(out.WXSSIssues, miniAppAuditFinding{
						Kind: "wxss_external_url", Severity: "info", File: rel, Line: ln, Detail: clipText(ref, 180),
					})
				}
			}
			for _, idx := range reMiniSecretKV.FindAllStringSubmatchIndex(text, 20) {
				out.Secrets = append(out.Secrets, miniAppAuditFinding{
					Kind: "wxss_hardcoded_secret", Severity: "high", File: rel, Line: lineAt(text, idx[0]),
					Detail: "hardcoded secret token in WXSS stylesheet",
				})
			}

		case ".js", ".ts", ".wxs":
			for _, idx := range reMiniWXRequestCall.FindAllStringSubmatchIndex(text, 100) {
				apiName := text[idx[2]:idx[3]]
				body := text[idx[4]:idx[5]]
				ln := lineAt(text, idx[0])
				if sm := reMiniWXReqURLStatic.FindStringSubmatch(body); len(sm) >= 2 {
					u := strings.TrimSpace(sm[1])
					addEP(u)
					if strings.HasPrefix(strings.ToLower(u), "http://") {
						out.WXRequestIssues = append(out.WXRequestIssues, miniAppAuditFinding{
							Kind: "cleartext_wx_request", Severity: "medium", File: rel, Line: ln,
							Detail: fmt.Sprintf("wx.%s cleartext URL: %s", apiName, clipText(u, 160)),
						})
					}
				} else if dm := reMiniWXReqURLDyn.FindStringSubmatch(body); len(dm) >= 2 {
					out.WXRequestIssues = append(out.WXRequestIssues, miniAppAuditFinding{
						Kind: "unvalidated_wx_request", Severity: "high", File: rel, Line: ln,
						Detail: fmt.Sprintf("wx.%s dynamic/unvalidated URL: %s", apiName, clipText(strings.TrimSpace(dm[1]), 160)),
					})
				}
				if reMiniSecretKV.MatchString(body) {
					out.WXRequestIssues = append(out.WXRequestIssues, miniAppAuditFinding{
						Kind: "hardcoded_request_secret", Severity: "high", File: rel, Line: ln,
						Detail: fmt.Sprintf("wx.%s contains hardcoded secret/credential header", apiName),
					})
				}
			}
			for _, idx := range reMiniSetDataCall.FindAllStringSubmatchIndex(text, 100) {
				arg := strings.TrimSpace(text[idx[2]:idx[3]])
				ln := lineAt(text, idx[0])
				lowArg := strings.ToLower(arg)
				switch {
				case reMiniSetDataDynKey.MatchString(arg):
					out.SetDataIssues = append(out.SetDataIssues, miniAppAuditFinding{
						Kind: "setdata_dynamic_key", Severity: "medium", File: rel, Line: ln,
						Detail: clipText("setData computed/dynamic key: "+arg, 160),
					})
				case reMiniSetDataPassthru.MatchString(arg):
					out.SetDataIssues = append(out.SetDataIssues, miniAppAuditFinding{
						Kind: "setdata_unvalidated_passthrough", Severity: "medium", File: rel, Line: ln,
						Detail: clipText("setData direct object passthrough: "+arg, 160),
					})
				case strings.Contains(lowArg, "webview") || strings.Contains(lowArg, "richtext") || strings.Contains(lowArg, "nodes") || strings.Contains(lowArg, "isadmin"):
					out.SetDataIssues = append(out.SetDataIssues, miniAppAuditFinding{
						Kind: "setdata_sensitive_sink", Severity: "medium", File: rel, Line: ln,
						Detail: clipText("setData mutates sensitive UI/webview/auth field: "+arg, 160),
					})
				}
			}
		}
		return nil
	})
	return out
}
