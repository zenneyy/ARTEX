package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// cloudAuditSurface executes skills/cloud-attack-methods/scripts/cloud_enum_pivot.py
// (read-only IAM trust-graph BFS, STS/ACL checks, Attempt -> AccessDenied -> Pivot)
// and records discovered IAM privilege-escalation / object-storage primitives.
func (t *ToolSet) cloudAuditSurface() actool.CoreTool {
	return readTool(
		"cloud_audit_surface",
		"【只读云面与 IAM 信任链审计】分析授权范围内的云 IAM 角色策略拓扑（AssumeRole/PassRole/Wildcard Trust 提权链 BFS）、使用纯 Python AWS SigV4 / GCP / Azure 只读枚举授权云账号并自动核查公开对象存储桶 ACL，自动将命中原语写入 PrimitiveGraph。",
		obj(map[string]any{
			"iam_bundle":    map[string]any{"type": "object", "description": "可选：IAM 策略/角色 JSON 文档（含 roles/policies）"},
			"storage_urls":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "待核查的对象存储 URL 列表（须在任务授权范围内）"},
			"assume_roles":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：待验证 sts:AssumeRole 的目标角色 ARN"},
			"run_aws_cli":   boolp("可选：是否在具备受控凭据时执行只读 AWS SigV4 / CLI STS/IAM/S3 检查"),
			"asset_id":      intp("关联资产 ID"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				IAMBundle   map[string]any `json:"iam_bundle"`
				StorageURLs []string       `json:"storage_urls"`
				AssumeRoles []string       `json:"assume_roles"`
				RunAWSCLI   bool           `json:"run_aws_cli"`
				AssetID     int64          `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if len(in.StorageURLs) > 0 {
				if ok, reason := t.authorizeWebTargets(ctx, in.StorageURLs); !ok {
					return toolError("【范围安全拦截】" + reason), nil
				}
			}
			payloadMap := map[string]any{
				"iam_bundle":   in.IAMBundle,
				"storage_urls": in.StorageURLs,
				"assume_roles": in.AssumeRoles,
				"run_aws_cli":  in.RunAWSCLI,
			}
			awsEnv := map[string]string{}
			if rt := t.CRSRuntime(); rt != nil {
				for _, art := range rt.PeekAuthArtifacts() {
					tier := strings.ToLower(art.PrincipalTier)
					hdr := strings.ToLower(art.Header)
					switch {
					case hdr == "x-aws-accesskeyid":
						awsEnv["AWS_ACCESS_KEY_ID"] = art.Value
					case hdr == "x-aws-secretaccesskey":
						awsEnv["AWS_SECRET_ACCESS_KEY"] = art.Value
					case hdr == "x-aws-sessiontoken":
						awsEnv["AWS_SESSION_TOKEN"] = art.Value
					case strings.Contains(tier, "gcp") && strings.HasPrefix(art.Value, "Bearer "):
						payloadMap["gcp_token"] = strings.TrimPrefix(art.Value, "Bearer ")
					case strings.Contains(tier, "azure") && strings.HasPrefix(art.Value, "Bearer "):
						payloadMap["azure_token"] = strings.TrimPrefix(art.Value, "Bearer ")
					}
				}
			}
			if len(awsEnv) > 0 {
				payloadMap["aws_env"] = awsEnv
			}
			scriptPath := resolveSkillScript("skills", "cloud-attack-methods", "scripts", "cloud_enum_pivot.py")
			cfgBytes, _ := json.Marshal(payloadMap)
			out, err := t.runTaskPythonTool(ctx, t.runDir, []string{scriptPath}, cfgBytes)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("cloud_audit_surface failed: %v", err), "output": string(out)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			if iamDoc, ok := res["iam_analysis"].(map[string]any); ok {
				if fList, ok := iamDoc["findings"].([]any); ok {
					for _, rf := range fList {
						fm, _ := rf.(map[string]any)
						rsrc, _ := fm["resource"].(string)
						ftype, _ := fm["type"].(string)
						t.persistPrimitive(in.AssetID, Primitive{
							Class:      ClassPrivEsc,
							Name:       fmt.Sprintf("Cloud IAM Escalation Path: %s (%s)", ftype, rsrc),
							Confidence: "verified",
							SourceNode: t.ownerNode,
							AssetID:    in.AssetID,
							Yields:     []Capability{{Type: "CLOUD_IAM", Key: "ROLE_ESCALATION", Value: rsrc}},
							Context:    fm,
						}, true)
					}
				}
			}
			if stList, ok := res["storage_checks"].([]any); ok {
				for _, rs := range stList {
					sm, _ := rs.(map[string]any)
					if exp, _ := sm["exposed"].(bool); exp {
						u, _ := sm["url"].(string)
						t.persistPrimitive(in.AssetID, Primitive{
							Class:      ClassInfoLeak,
							Name:       fmt.Sprintf("Public Cloud Bucket Listing: %s", u),
							Confidence: "verified",
							SourceNode: t.ownerNode,
							AssetID:    in.AssetID,
							Yields:     []Capability{{Type: "SECRET", Key: "BUCKET_READ", Value: u}},
							Context:    sm,
						}, true)
					}
				}
			}
			if sigAudit, ok := res["aws_sigv4_audit"].(map[string]any); ok {
				if pivots, ok := sigAudit["assume_role_pivots"].([]any); ok {
					for _, rp := range pivots {
						pm, _ := rp.(map[string]any)
						assumed, _ := pm["assumed"].(bool)
						roleARN, _ := pm["role_arn"].(string)
						if !assumed || strings.TrimSpace(roleARN) == "" {
							continue
						}
						t.persistPrimitive(in.AssetID, Primitive{
							Class:      ClassPrivEsc,
							Name:       fmt.Sprintf("AWS Multi-Hop AssumeRole Pivot: %s", roleARN),
							Confidence: "verified",
							SourceNode: t.ownerNode,
							AssetID:    in.AssetID,
							Yields:     []Capability{{Type: "CLOUD_IAM", Key: "ROLE_ASSUME_PIVOT", Value: roleARN}},
							Context:    pm,
						}, true)
					}
				}
			}
			if gaDoc, ok := res["gcp_azure_audit"].(map[string]any); ok {
				for _, prov := range []string{"gcp", "azure"} {
					pObj, _ := gaDoc[prov].(map[string]any)
					stFloat, _ := pObj["status"].(float64)
					if int(stFloat) >= 200 && int(stFloat) < 300 {
						t.persistPrimitive(in.AssetID, Primitive{
							Class:      ClassInfoLeak,
							Name:       fmt.Sprintf("Cloud %s Active Token Enumeration (HTTP %d)", strings.ToUpper(prov), int(stFloat)),
							Confidence: "verified",
							SourceNode: t.ownerNode,
							AssetID:    in.AssetID,
							Yields:     []Capability{{Type: "CLOUD_IAM", Key: strings.ToUpper(prov) + "_TOKEN_ACTIVE", Value: prov}},
							Context:    pObj,
						}, true)
					}
				}
			}
			return jsonResult(res)
		},
	)
}

// k8sSurfaceAudit executes skills/cloud-k8s-hunting/scripts/k8s_audit.py covering
// API Server (:6443 SelfSubjectRulesReview), Kubelet (:10250), etcd (:2379), Docker TCP (:2375),
// and container escape capabilities (CAP_SYS_ADMIN / docker.sock).
func (t *ToolSet) k8sSurfaceAudit() actool.CoreTool {
	return readTool(
		"k8s_surface_audit",
		"【Kubernetes/容器控制面只读审计】对授权主机执行 API Server (:6443 + SelfSubjectRulesReview auth can-i)、Kubelet (:10250)、etcd (:2379 /v2 /v3)、Docker API (:2375) 未授权暴露及容器逃逸面（CAP_SYS_ADMIN/docker.sock）排查，并自动写入 PrimitiveGraph。",
		obj(map[string]any{
			"host":                str("目标 K8s/容器宿主机域名或 IP（须在任务 scope 内；若仅检查本地沙箱逃逸姿态可留空）"),
			"apiserver_url":       str("可选：显式 API Server URL（如 https://k8s.target.internal:6443）"),
			"token":               str("可选：Bearer / ServiceAccount Token，用于执行 SelfSubjectRulesReview 权限枚举"),
			"namespace":           str("可选：目标 Namespace（默认 default）"),
			"check_local_posture": boolp("可选：检查当前容器进程的 CapEff CAP_SYS_ADMIN / docker.sock / SA token 状态"),
			"c2_session_id":       intp("可选：已审批在线的原生 C2 会话 ID（用于在远端受损主机上派发只读容器逃逸姿态检查）"),
			"asset_id":            intp("关联资产 ID"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Host              string `json:"host"`
				APIServerURL      string `json:"apiserver_url"`
				Token             string `json:"token"`
				Namespace         string `json:"namespace"`
				CheckLocalPosture bool   `json:"check_local_posture"`
				C2SessionID       int64  `json:"c2_session_id"`
				AssetID           int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if in.C2SessionID > 0 {
				if nativeC2 == nil || t.taskID <= 0 {
					return toolError("原生 C2 会话不可用或缺少任务上下文"), nil
				}
				sessions, serr := nativeC2.C2ListSessions(ctx, t.taskID, 0)
				if serr != nil {
					return toolErrorf("查询 C2 会话失败: %v", serr), nil
				}
				approvedOnline := false
				for _, s := range sessions {
					if s.ID == in.C2SessionID && s.Status == "online" {
						approvedOnline = true
						break
					}
				}
				if !approvedOnline {
					return toolError(fmt.Sprintf("【权限/边界拦截】C2 会话 #%d 未处于 approved+online 状态，禁止派发远端容器检查", in.C2SessionID)), nil
				}
				inspectCmd := `sh -c 'grep -E "CapEff" /proc/self/status 2>/dev/null; ls -la /var/run/docker.sock /var/run/secrets/kubernetes.io/serviceaccount/namespace 2>/dev/null; head -n 5 /proc/1/cgroup 2>/dev/null'`
				c2Task, err := nativeC2.C2EnqueueTask(ctx, t.taskID, in.C2SessionID, inspectCmd, false)
				if err != nil {
					return toolErrorf("C2 容器姿态检查下发失败: %v", err), nil
				}
				return jsonResult(map[string]any{
					"status":        "dispatched_remote_c2_posture_audit",
					"c2_session_id": in.C2SessionID,
					"c2_task":       c2Task,
					"next_step":     "调用 c2_tasks 或等待会话回传输出后解析 CapEff/docker.sock/SA token",
				})
			}
			var checkURLs []string
			if strings.TrimSpace(in.Host) != "" {
				checkURLs = append(checkURLs, "https://"+strings.TrimSpace(in.Host))
			}
			if strings.TrimSpace(in.APIServerURL) != "" {
				checkURLs = append(checkURLs, strings.TrimSpace(in.APIServerURL))
			}
			if len(checkURLs) > 0 {
				if ok, reason := t.authorizeWebTargets(ctx, checkURLs); !ok {
					return toolError("【范围安全拦截】" + reason), nil
				}
			}
			scriptPath := resolveSkillScript("skills", "cloud-k8s-hunting", "scripts", "k8s_audit.py")
			cfgBytes, _ := json.Marshal(in)
			out, err := t.runTaskPythonTool(ctx, t.runDir, []string{scriptPath}, cfgBytes)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("k8s_surface_audit failed: %v", err), "output": string(out)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			if fList, ok := res["findings"].([]any); ok {
				for _, rf := range fList {
					fm, _ := rf.(map[string]any)
					clsName, _ := fm["class"].(string)
					title, _ := fm["title"].(string)
					pClass := ClassPrivEsc
					if strings.TrimSpace(clsName) != "" {
						pClass = normalizePrimitiveClass(clsName)
					}
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      pClass,
						Name:       title,
						Confidence: "verified",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     []Capability{{Type: "K8S_CONTROL", Key: "CLUSTER_OR_NODE_ACCESS", Value: title}},
						Context:    fm,
					}, true)
				}
			}
			return jsonResult(res)
		},
	)
}

// mobileAPKAudit runs skills/apk-reverse/scripts/apk_attack_pipeline.py --mode apk,
// pushing discovered HTTP APIs into CRSRuntime + APIFuzzManager and escalating JNI .so libs to binary fuzzing.
func (t *ToolSet) mobileAPKAudit() actool.CoreTool {
	return writeTool(
		"mobile_apk_audit",
		"【Android APK 逆向、Intent PoC 与 JNI 二进制自动衔接】解包并审计目标 APK：提取 AndroidManifest 导出组件并生成 ADB Intent/content:// 复现命令、提取 API 端点并自动送入 APIFuzzBrain 队列、自动解包 JNI `lib/<abi>/*.so` 识别导出函数并喂入二进制模糊/Driller 管道。",
		obj(map[string]any{
			"apk_path": str("APK 文件路径"),
			"out_dir":  str("可选：解包与 JNI .so 输出目录"),
			"asset_id": intp("关联资产 ID"),
		}, "apk_path"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				APKPath string `json:"apk_path"`
				OutDir  string `json:"out_dir"`
				AssetID int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if !filepath.IsAbs(in.APKPath) && t.runDir != "" {
				cand := filepath.Join(t.runDir, in.APKPath)
				if _, err := os.Stat(cand); err == nil {
					in.APKPath = cand
				}
			}
			outDir := strings.TrimSpace(in.OutDir)
			if outDir == "" && t.runDir != "" {
				outDir = filepath.Join(t.runDir, "apk_audit")
			}
			scriptPath := resolveSkillScript("skills", "apk-reverse", "scripts", "apk_attack_pipeline.py")
			args := []string{scriptPath, "--mode", "apk", "--apk", in.APKPath}
			if outDir != "" {
				args = append(args, "--out-dir", outDir)
			}
			out, err := t.runTaskPythonTool(ctx, t.runDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("mobile_apk_audit failed: %v", err), "output": string(out)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			rt := t.CRSRuntime()
			queuedEP := 0
			if eps, ok := res["endpoints"].([]any); ok {
				for _, re := range eps {
					u, _ := re.(string)
					if u == "" {
						continue
					}
					if ok, _ := t.checkTaskScope(u); ok && rt != nil {
						rt.QueueEndpoint(CRSSeedEndpoint{URL: u, Method: "GET", Source: "mobile_apk_audit"})
						queuedEP++
					}
				}
			}
			queuedJNI := 0
			if jnis, ok := res["jni_binaries"].([]any); ok && rt != nil {
				for _, rj := range jnis {
					jm, _ := rj.(map[string]any)
					soPath, _ := jm["extracted_path"].(string)
					hasJNI, _ := jm["has_jni_exports"].(bool)
					harnessC, _ := jm["jni_fuzz_harness"].(string)
					archHint, _ := jm["qemu_hint"].(string)
					if soPath != "" && hasJNI {
						rt.QueueBinaryTarget(CRSBinaryTarget{
							Path:     soPath,
							Kind:     "jni_so",
							ArchHint: archHint,
							HarnessC: harnessC,
							Source:   "mobile_apk_audit:" + filepath.Base(soPath),
						})
						queuedJNI++
					}
				}
			}
			res["queued_in_scope_endpoints"] = queuedEP
			res["queued_jni_binaries"] = queuedJNI
			return jsonResult(res)
		},
	)
}

// mobileFridaHook runs adaptive Frida SSL pinning & runtime endpoint hooking (OkHttp3/BoringSSL/Cronet + Gadget fallback).
func (t *ToolSet) mobileFridaHook() actool.CoreTool {
	return writeTool(
		"mobile_frida_hook",
		"【自适应 Frida Pinning 绕过与运行时抓包】生成并按策略轮换执行覆盖 OkHttp3/Conscrypt/X509TrustManager/BoringSSL/Cronet 的通用 Hook（自动切换 USB/remote、spawn/attach，并在被反调试拦截时返回 Frida-Gadget 重打包方案），将捕获到的在作用域内 API 自动喂入 CRSRuntime。",
		obj(map[string]any{
			"package":  str("Android 应用包名（如 com.example.app）"),
			"remote":   str("可选：frida-server 地址（默认 127.0.0.1:27042）"),
			"out_dir":  str("可选：Hook 脚本生成目录"),
		}, "package"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Package string `json:"package"`
				Remote  string `json:"remote"`
				OutDir  string `json:"out_dir"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if strings.TrimSpace(in.Package) == "" {
				return toolError("package 必填"), nil
			}
			if r := strings.TrimSpace(in.Remote); r != "" {
				rHost, _, _ := strings.Cut(r, ":")
				if rHost != "" && rHost != "127.0.0.1" && rHost != "localhost" {
					if ok, reason := t.authorizeWebTarget(ctx, "http://"+r); !ok {
						return toolError("【范围安全拦截】remote Frida 服务不在授权范围: " + reason), nil
					}
				}
			}
			for _, ch := range in.Package {
				if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-') {
					return toolError("【参数安全拦截】非法 Android 包名格式"), nil
				}
			}
			outDir := strings.TrimSpace(in.OutDir)
			if outDir == "" && t.runDir != "" {
				outDir = filepath.Join(t.runDir, "frida_hooks")
			}
			scriptPath := resolveSkillScript("skills", "apk-reverse", "scripts", "apk_attack_pipeline.py")
			args := []string{scriptPath, "--mode", "frida", "--package", in.Package}
			if in.Remote != "" {
				args = append(args, "--remote", in.Remote)
			}
			if outDir != "" {
				args = append(args, "--out-dir", outDir)
			}
			out, err := t.runTaskPythonTool(ctx, t.runDir, args, nil)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("mobile_frida_hook failed: %v", err), "output": string(out)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			if st, _ := res["status"].(string); st != "hooked" && t.taskID > 0 {
				GetTaskBlackboard(t.taskID).RecordFailure(FailureClassification{
					Class:     FailMobileHookBlocked,
					Pivots:    []string{"frida_gadget_repack", "rotate_spawn_attach"},
					Directive: "Frida attach/spawn blocked or unavailable; use generated gadget_repack_recipe.",
				})
			}
			if urls, ok := res["captured_urls"].([]any); ok {
				if rt := t.CRSRuntime(); rt != nil {
					for _, ru := range urls {
						if u, _ := ru.(string); u != "" {
							if allowed, _ := t.checkTaskScope(u); allowed {
								rt.QueueEndpoint(CRSSeedEndpoint{URL: u, Method: "GET", Source: "mobile_frida_hook"})
							}
						}
					}
				}
			}
			return jsonResult(res)
		},
	)
}
