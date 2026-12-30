package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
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
			"iam_bundle":   map[string]any{"type": "object", "description": "可选：IAM 策略/角色 JSON 文档（含 roles/policies）"},
			"storage_urls": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "待核查的对象存储 URL 列表（须在任务授权范围内）"},
			"imds_urls":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：显式作用域内的实例元数据基址列表（先试 IMDSv1，被 401/403 拦截时自动切换 IMDSv2 Token 试探）"},
			"assume_roles": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "可选：待验证 sts:AssumeRole 的目标角色 ARN"},
			"aws_env":      map[string]any{"type": "object", "description": "可选：AWS 凭据字典（AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN / AWS_DEFAULT_REGION）"},
			"gcp_token":    str("可选：GCP OAuth Bearer Token"),
			"azure_token":  str("可选：Azure ARM OAuth Bearer Token"),
			"run_aws_cli":  boolp("可选：是否在具备受控凭据时执行只读 AWS SigV4 / CLI STS/IAM/S3 检查"),
			"asset_id":     intp("关联资产 ID"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				IAMBundle   map[string]any    `json:"iam_bundle"`
				StorageURLs []string          `json:"storage_urls"`
				IMDSURLs    []string          `json:"imds_urls"`
				AssumeRoles []string          `json:"assume_roles"`
				AWSEnv      map[string]string `json:"aws_env"`
				GCPToken    string            `json:"gcp_token"`
				AzureToken  string            `json:"azure_token"`
				RunAWSCLI   bool              `json:"run_aws_cli"`
				AssetID     int64             `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			var scopeURLs []string
			scopeURLs = append(scopeURLs, in.StorageURLs...)
			scopeURLs = append(scopeURLs, in.IMDSURLs...)
			if len(scopeURLs) > 0 {
				ok, rel, reason := t.authorizeWebTargetsHeld(ctx, scopeURLs)
				if !ok {
					return toolError("【范围安全拦截】" + reason), nil
				}
				defer rel()
				if t.taskID > 0 {
					if err := WaitTargetGuard(ctx, t.taskID, scopeURLs[0]); err != nil {
						return jsonResult(map[string]any{"error": err.Error()})
					}
				}
			}
			mode := t.EffectiveExploitationMode()
			dryRun := t.dryRun || mode == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)
			if mode == db.ExploitationModeMaximumDestructive && (t.programProfile == nil || !t.programProfile.DryRun) {
				dryRun = false
			}
			payloadMap := map[string]any{
				"iam_bundle":        in.IAMBundle,
				"storage_urls":      in.StorageURLs,
				"imds_urls":         in.IMDSURLs,
				"assume_roles":      in.AssumeRoles,
				"run_aws_cli":       in.RunAWSCLI,
				"dry_run":           dryRun,
				"exploitation_mode": mode,
				"allow_destructive": mode == db.ExploitationModeMaximumDestructive,
			}
			if strings.TrimSpace(in.GCPToken) != "" {
				payloadMap["gcp_token"] = strings.TrimSpace(in.GCPToken)
			}
			if strings.TrimSpace(in.AzureToken) != "" {
				payloadMap["azure_token"] = strings.TrimSpace(in.AzureToken)
			}
			awsEnv := map[string]string{}
			for k, v := range in.AWSEnv {
				if strings.TrimSpace(v) != "" {
					awsEnv[k] = v
				}
			}
			if rt := t.CRSRuntime(); rt != nil {
				for _, art := range rt.PeekAuthArtifacts() {
					tier := strings.ToLower(art.PrincipalTier)
					hdr := strings.ToLower(art.Header)
					switch {
					case hdr == "x-aws-accesskeyid" && awsEnv["AWS_ACCESS_KEY_ID"] == "":
						awsEnv["AWS_ACCESS_KEY_ID"] = art.Value
					case hdr == "x-aws-secretaccesskey" && awsEnv["AWS_SECRET_ACCESS_KEY"] == "":
						awsEnv["AWS_SECRET_ACCESS_KEY"] = art.Value
					case hdr == "x-aws-sessiontoken" && awsEnv["AWS_SESSION_TOKEN"] == "":
						awsEnv["AWS_SESSION_TOKEN"] = art.Value
					case strings.Contains(tier, "gcp") && strings.HasPrefix(art.Value, "Bearer ") && payloadMap["gcp_token"] == nil:
						payloadMap["gcp_token"] = strings.TrimPrefix(art.Value, "Bearer ")
					case strings.Contains(tier, "azure") && strings.HasPrefix(art.Value, "Bearer ") && payloadMap["azure_token"] == nil:
						payloadMap["azure_token"] = strings.TrimPrefix(art.Value, "Bearer ")
					}
				}
			}
			if len(awsEnv) > 0 {
				payloadMap["aws_env"] = awsEnv
			}
			scriptPath := resolveSkillScript("skills", "cloud-attack-methods", "scripts", "cloud_enum_pivot.py")
			cfgBytes, _ := json.Marshal(payloadMap)
			out, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, []string{scriptPath}, cfgBytes, RuntimeConfigSnapshot().EffectivePythonExecTimeout(), len(scopeURLs)+len(in.AssumeRoles))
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
			var cloudNextActions []map[string]any
			if iamDoc, ok := res["iam_analysis"].(map[string]any); ok {
				if fList, ok := iamDoc["findings"].([]any); ok && len(fList) > 0 {
					cloudNextActions = append(cloudNextActions, map[string]any{
						"tool":   "patch_semantic_diff",
						"reason": "Compare baseline vs widened IAM role trust policies if IaC manifests are available.",
					})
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
				if rt := t.CRSRuntime(); rt != nil {
					if hopCreds, ok := sigAudit["assumed_hop_creds"].([]any); ok && len(hopCreds) > 0 {
						for idx, hc := range hopCreds {
							hm, _ := hc.(map[string]any)
							ak, _ := hm["access_key_id"].(string)
							sk, _ := hm["secret_access_key"].(string)
							st, _ := hm["session_token"].(string)
							if ak != "" && sk != "" {
								tier := fmt.Sprintf("cloud_aws_hop_%d", idx+1)
								rt.RecordAuthArtifact(CRSAuthArtifact{Kind: "aws_sts", PrincipalTier: tier, Header: "X-AWS-AccessKeyId", Value: ak})
								rt.RecordAuthArtifact(CRSAuthArtifact{Kind: "aws_sts", PrincipalTier: tier, Header: "X-AWS-SecretAccessKey", Value: sk})
								if st != "" {
									rt.RecordAuthArtifact(CRSAuthArtifact{Kind: "aws_sts", PrincipalTier: tier, Header: "X-AWS-SessionToken", Value: st})
								}
							}
						}
						cloudNextActions = append(cloudNextActions,
							map[string]any{"tool": "cloud_audit_surface", "reason": "Hop credentials harvested into CRSRuntime; chain multi-hop STS role assumption or storage enumeration."},
							map[string]any{"tool": "post_exploit_handoff", "reason": "Validate scoped cloud impact under current exploitation_mode.", "domain": "cloud_k8s"},
							map[string]any{"tool": "forge_verify_chain_pov", "reason": "Synthesize multi-step cloud privilege escalation PoV."},
						)
					}
				}
				if hopCreds, ok := sigAudit["assumed_hop_creds"].([]any); ok {
					redactedHops := make([]map[string]any, 0, len(hopCreds))
					for _, hc := range hopCreds {
						hm, _ := hc.(map[string]any)
						roleARN, _ := hm["role_arn"].(string)
						ak, _ := hm["access_key_id"].(string)
						akPref := ak
						if len(akPref) > 4 {
							akPref = akPref[:4] + "***"
						} else if akPref != "" {
							akPref = "***"
						}
						redactedHops = append(redactedHops, map[string]any{
							"role_arn":          roleARN,
							"access_key_prefix": akPref,
							"secret_redacted":   true,
						})
					}
					sigAudit["assumed_hop_creds"] = redactedHops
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
						cloudNextActions = append(cloudNextActions, map[string]any{
							"tool":   "post_exploit_handoff",
							"domain": "cloud_k8s",
							"reason": fmt.Sprintf("Verified %s active token; confirm read-only resource reachability & chain.", strings.ToUpper(prov)),
						})
					}
				}
			}
			res["exploitation_mode"] = mode
			if t.taskID > 0 {
				if outcomes, ok := res["attempt_outcomes"].([]any); ok {
					tb := GetTaskBlackboard(t.taskID)
					for _, ro := range outcomes {
						om, _ := ro.(map[string]any)
						if om == nil {
							continue
						}
						succ, _ := om["success"].(bool)
						strat, _ := om["strategy"].(string)
						tgt, _ := om["target"].(string)
						cls := FailNone
						if !succ {
							cls = FailAuthStale
						}
						tb.RecordAttemptOutcome(AttemptOutcome{
							Host:      tgt,
							ToolName:  "cloud_audit_surface",
							Class:     cls,
							Success:   succ,
							Technique: strat,
						})
					}
				}
			}
			if rt := t.CRSRuntime(); rt != nil {
				cloudTargets := make([]string, 0, len(in.StorageURLs)+len(in.AssumeRoles))
				cloudTargets = append(cloudTargets, in.StorageURLs...)
				cloudTargets = append(cloudTargets, in.AssumeRoles...)
				if consumed := rt.ConsumeCloudSurface(cloudTargets...); consumed > 0 {
					res["consumed_cloud_surfaces"] = consumed
				}
			}
			if len(cloudNextActions) > 0 {
				res["next_actions"] = cloudNextActions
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
			"kubelet_port":        intp("可选：Kubelet 端口（默认 10250）"),
			"etcd_port":           intp("可选：etcd 端口（默认 2379）"),
			"docker_port":         intp("可选：Docker API 端口（默认 2375）"),
			"check_local_posture": boolp("可选：检查当前容器进程的 CapEff CAP_SYS_ADMIN / docker.sock / SA token 状态"),
			"command":             str("可选：授权只读自省命令（kubectl get / describe / auth can-i / version，或 id / cat /proc/self/status）；非只读或 C2 命令需审批及 maximum_destructive"),
			"c2_session_id":       intp("可选：已审批在线的原生 C2 会话 ID（用于在远端受损主机上派发只读容器逃逸姿态检查）"),
			"c2_stdout":           str("可选：解析已回传的远端 C2 容器检查标准输出（自动提取 CapEff / docker.sock / SA token 并写入 PrimitiveGraph）"),
			"asset_id":            intp("关联资产 ID"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Host              string `json:"host"`
				APIServerURL      string `json:"apiserver_url"`
				Token             string `json:"token"`
				Namespace         string `json:"namespace"`
				KubeletPort       int    `json:"kubelet_port"`
				EtcdPort          int    `json:"etcd_port"`
				DockerPort        int    `json:"docker_port"`
				CheckLocalPosture bool   `json:"check_local_posture"`
				Command           string `json:"command"`
				C2SessionID       int64  `json:"c2_session_id"`
				C2Stdout          string `json:"c2_stdout"`
				AssetID           int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if strings.TrimSpace(in.C2Stdout) != "" {
				c2s := strings.ToLower(in.C2Stdout)
				var detected []string
				if strings.Contains(c2s, "docker.sock") {
					detected = append(detected, "docker.sock")
				}
				if strings.Contains(c2s, "serviceaccount") {
					detected = append(detected, "k8s_sa_token")
				}
				if strings.Contains(c2s, "capeff:") && !strings.Contains(c2s, "capeff:\t0000000000000000") {
					detected = append(detected, "non_zero_capeff")
				}
				if len(detected) > 0 {
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      ClassPrivEsc,
						Name:       "Remote C2 Container Escape Vector: " + strings.Join(detected, ", "),
						Confidence: "verified",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     []Capability{{Type: "K8S_CONTROL", Key: "CONTAINER_ESCAPE", Value: strings.Join(detected, ",")}},
						Context:    map[string]any{"c2_signals": detected},
					}, true)
				}
				return jsonResult(map[string]any{"status": "c2_posture_parsed", "signals": detected})
			}
			mode := t.EffectiveExploitationMode()
			if cmd := strings.TrimSpace(in.Command); cmd != "" && in.C2SessionID <= 0 {
				if t.dryRun || mode == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun) {
					return toolError("【Dry-Run / Program Profile 拦截】dry-run 模式禁止执行 k8s_surface_audit 命令探查"), nil
				}
				argv, readOnlyOK := parseReadOnlyK8sIntrospection(cmd)
				if !readOnlyOK {
					if mode != db.ExploitationModeMaximumDestructive {
						return toolError("【测试模态拦截】非只读 K8s/容器命令在 non_destructive 模式下被拒绝；只读自省仅允许 kubectl get/describe/auth can-i/version、id、cat /proc/self/status"), nil
					}
					return toolError("【安全拦截】k8s_surface_audit 不支持任意写操作命令，请使用受审批的 C2 或标准只读自省命令"), nil
				}
				var checkURLs []string
				if strings.TrimSpace(in.Host) != "" {
					checkURLs = append(checkURLs, "https://"+strings.TrimSpace(in.Host))
				}
				if strings.TrimSpace(in.APIServerURL) != "" {
					checkURLs = append(checkURLs, strings.TrimSpace(in.APIServerURL))
				}
				if len(checkURLs) > 0 {
					ok, rel, reason := t.authorizeWebTargetsHeld(ctx, checkURLs)
					if !ok {
						return toolError("【范围安全拦截】" + reason), nil
					}
					defer rel()
				}
				runner := sandbox.ActiveRunner()
				binPath := argv[0]
				if !runner.IsRemote() {
					lp, lerr := exec.LookPath(argv[0])
					if lerr != nil || lp == "" {
						return jsonResult(map[string]any{"status": "unavailable", "command": cmd, "error": "binary not found in PATH: " + argv[0]})
					}
					binPath = lp
				}
				res, err := runner.Exec(ctx, sandbox.ExecRequest{
					Program:    binPath,
					Args:       argv[1:],
					WorkingDir: t.runDir,
					Timeout:    t.scaledExecTimeout(ctx, 20*time.Second),
				})
				outText := ""
				exitCode := 0
				if res != nil {
					outText = res.Output
					exitCode = res.ExitCode
				}
				if err != nil && outText == "" {
					return jsonResult(map[string]any{"status": "error", "command": cmd, "error": err.Error()})
				}
				return jsonResult(map[string]any{
					"status":            "completed",
					"read_only":         true,
					"exploitation_mode": mode,
					"command":           cmd,
					"exit_code":         exitCode,
					"output":            outText,
				})
			}
			if in.C2SessionID > 0 {
				if t.dryRun || mode == db.ExploitationModeDryRun {
					return toolError("【Dry-Run / Program Profile 拦截】dry-run 模式禁止通过 C2 会话下发远端容器检查"), nil
				}
				if mode != db.ExploitationModeMaximumDestructive {
					if t.programProfile != nil && t.programProfile.ExploitationMode == db.ExploitationModeNonDestructive {
						return toolError("【测试模态拦截】non_destructive 模式禁止通过 C2 会话下发远端容器侵入检查；如需开启请切换至 maximum_destructive"), nil
					}
					if t.programProfile != nil && !t.isLabAuthorized() {
						return toolError("【Program Profile / RoE 拦截】未开启 maximum_destructive 或 PrivateLab 时，众测 ProgramProfile 模式下禁止通过 C2 会话执行远端容器检查"), nil
					}
				}
				c2Store := getNativeC2Store()
				if c2Store == nil || t.taskID <= 0 {
					return toolError("原生 C2 会话不可用或缺少任务上下文"), nil
				}
				sessions, serr := c2Store.C2ListSessions(ctx, t.taskID, 0)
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
				c2Task, err := c2Store.C2EnqueueTask(ctx, t.taskID, in.C2SessionID, inspectCmd, false)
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
				ok, rel, reason := t.authorizeWebTargetsHeld(ctx, checkURLs)
				if !ok {
					return toolError("【范围安全拦截】" + reason), nil
				}
				defer rel()
				if t.taskID > 0 {
					if err := WaitTargetGuard(ctx, t.taskID, checkURLs[0]); err != nil {
						return jsonResult(map[string]any{"error": err.Error()})
					}
				}
			}
			dryRun := t.dryRun || mode == db.ExploitationModeDryRun || (t.programProfile != nil && t.programProfile.DryRun)
			if mode == db.ExploitationModeMaximumDestructive && (t.programProfile == nil || !t.programProfile.DryRun) {
				dryRun = false
			}
			scriptPath := resolveSkillScript("skills", "cloud-k8s-hunting", "scripts", "k8s_audit.py")
			cfgBytes, _ := json.Marshal(map[string]any{
				"host":                in.Host,
				"apiserver_url":       in.APIServerURL,
				"token":               in.Token,
				"namespace":           in.Namespace,
				"kubelet_port":        in.KubeletPort,
				"etcd_port":           in.EtcdPort,
				"docker_port":         in.DockerPort,
				"check_local_posture": in.CheckLocalPosture,
				"c2_session_id":       in.C2SessionID,
				"c2_stdout":           in.C2Stdout,
				"asset_id":            in.AssetID,
				"dry_run":             dryRun,
				"exploitation_mode":   mode,
			})
			out, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, []string{scriptPath}, cfgBytes, RuntimeConfigSnapshot().EffectivePythonExecTimeout(), len(checkURLs))
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("k8s_surface_audit failed: %v", err), "output": string(out)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			k8sFindingsCount := 0
			if fList, ok := res["findings"].([]any); ok {
				k8sFindingsCount = len(fList)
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
			res["exploitation_mode"] = mode
			if t.taskID > 0 {
				if outcomes, ok := res["attempt_outcomes"].([]any); ok {
					tb := GetTaskBlackboard(t.taskID)
					for _, ro := range outcomes {
						om, _ := ro.(map[string]any)
						if om == nil {
							continue
						}
						succ, _ := om["success"].(bool)
						strat, _ := om["strategy"].(string)
						cls := FailNone
						if !succ {
							cls = FailAuthStale
						}
						tb.RecordAttemptOutcome(AttemptOutcome{
							Host:      strings.TrimSpace(in.Host),
							ToolName:  "k8s_surface_audit",
							Class:     cls,
							Success:   succ,
							Technique: strat,
						})
					}
				}
			}
			if rt := t.CRSRuntime(); rt != nil {
				k8sTargets := []string{}
				if strings.TrimSpace(in.Host) != "" {
					k8sTargets = append(k8sTargets, strings.TrimSpace(in.Host), "https://"+strings.TrimSpace(in.Host), "http://"+strings.TrimSpace(in.Host))
				}
				if strings.TrimSpace(in.APIServerURL) != "" {
					k8sTargets = append(k8sTargets, strings.TrimSpace(in.APIServerURL))
				}
				if consumed := rt.ConsumeCloudSurface(k8sTargets...); consumed > 0 {
					res["consumed_cloud_surfaces"] = consumed
				}
			}
			if k8sFindingsCount > 0 {
				res["next_actions"] = []map[string]any{
					{"tool": "post_exploit_handoff", "domain": "cloud_k8s", "reason": "Confirmed K8s/container surface findings; pivot to read-only cluster verification or SA chain."},
					{"tool": "target_version_recon", "reason": "Match discovered K8s gitVersion against known CVEs in vulnintel."},
					{"tool": "forge_verify_chain_pov", "reason": "Chain K8s/container control-plane findings into verified impact."},
				}
			}
			return jsonResult(res)
		},
	)
}

// parseReadOnlyK8sIntrospection validates strictly read-only Kubernetes & container
// posture commands (kubectl get/describe/auth can-i/version, id, cat /proc/self/status)
// so authorized non_destructive audits run without bypassing mutating/C2 gates.
func parseReadOnlyK8sIntrospection(rawCmd string) ([]string, bool) {
	cmd := strings.TrimSpace(rawCmd)
	if cmd == "" || strings.ContainsAny(cmd, "\r\n\x00;`$&|><") {
		return nil, false
	}
	fields := splitQuotedArgs(cmd)
	if len(fields) == 0 {
		return nil, false
	}
	bin := strings.ToLower(filepath.Base(fields[0]))
	switch bin {
	case "id":
		if len(fields) == 1 {
			return []string{"id"}, true
		}
		return nil, false
	case "cat":
		if len(fields) == 2 && fields[1] == "/proc/self/status" {
			return []string{"cat", "/proc/self/status"}, true
		}
		return nil, false
	case "kubectl":
		if len(fields) < 2 {
			return nil, false
		}
		// Reject mutating/exec verbs anywhere in the command tokens.
		for _, tok := range fields[1:] {
			low := strings.ToLower(strings.TrimSpace(tok))
			switch low {
			case "exec", "cp", "apply", "create", "delete", "patch", "edit", "replace", "run", "port-forward", "proxy", "attach", "drain", "cordon", "taint":
				return nil, false
			}
		}
		sub := strings.ToLower(fields[1])
		// Allow flags before subcommand? Scan for the first non-flag subcommand token.
		subIdx := 1
		for subIdx < len(fields) && strings.HasPrefix(fields[subIdx], "-") {
			if !strings.Contains(fields[subIdx], "=") && subIdx+1 < len(fields) {
				subIdx += 2
			} else {
				subIdx++
			}
		}
		if subIdx >= len(fields) {
			return nil, false
		}
		sub = strings.ToLower(fields[subIdx])
		switch sub {
		case "get", "describe", "version":
			return append([]string{"kubectl"}, fields[1:]...), true
		case "auth":
			if subIdx+1 < len(fields) && strings.ToLower(fields[subIdx+1]) == "can-i" {
				return append([]string{"kubectl"}, fields[1:]...), true
			}
		}
		return nil, false
	default:
		return nil, false
	}
}

// extractAPKDeepLinks normalizes deep_links from explicit deep_links, exported_components, and intent_pocs.
func extractAPKDeepLinks(res map[string]any) []string {
	if res == nil {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	addURI := func(raw string) {
		u := strings.TrimSpace(strings.Trim(raw, `"'`))
		if u == "" || !strings.Contains(u, "://") || seen[u] {
			return
		}
		seen[u] = true
		out = append(out, u)
	}
	if links, ok := res["deep_links"].([]any); ok {
		for _, rl := range links {
			switch v := rl.(type) {
			case string:
				addURI(v)
			case map[string]any:
				if uri, _ := v["uri"].(string); uri != "" {
					addURI(uri)
				} else if sch, _ := v["scheme"].(string); sch != "" {
					addURI(sch)
				}
			}
		}
	}
	if expComps, ok := res["exported_components"].([]any); ok {
		for _, rc := range expComps {
			cm, _ := rc.(map[string]any)
			if cm == nil {
				continue
			}
			if u, _ := cm["uri"].(string); u != "" {
				addURI(u)
			}
			if dls, ok := cm["deep_links"].([]any); ok {
				for _, d := range dls {
					if ds, _ := d.(string); ds != "" {
						addURI(ds)
					}
				}
			}
		}
	}
	if pocs, ok := res["intent_pocs"].([]any); ok {
		for _, rp := range pocs {
			ps, _ := rp.(string)
			if idx := strings.Index(ps, " -d "); idx >= 0 {
				rest := strings.TrimSpace(ps[idx+4:])
				fields := strings.Fields(rest)
				if len(fields) > 0 {
					addURI(fields[0])
				}
			}
		}
	}
	return out
}

// recordAPKExportedPrimitives converts exported Android components and deep links from apk_attack_pipeline.py
// into typed PrimitiveGraph entries (MOBILE_IPC capabilities) for cross-domain chaining.
func recordAPKExportedPrimitives(t *ToolSet, assetID int64, pkgName string, res map[string]any) int {
	if t == nil || res == nil {
		return 0
	}
	count := 0
	if expComps, ok := res["exported_components"].([]any); ok && len(expComps) > 0 {
		for idx, rc := range expComps {
			if idx >= 30 {
				break
			}
			cm, _ := rc.(map[string]any)
			if cm == nil {
				continue
			}
			compKind, _ := cm["kind"].(string)
			compName, _ := cm["name"].(string)
			if compName == "" {
				compName, _ = cm["authorities"].(string)
			}
			if compName == "" {
				continue
			}
			pClass := ClassAuthBypass
			if strings.EqualFold(compKind, "provider") {
				pClass = ClassInfoLeak
			}
			t.persistPrimitive(assetID, Primitive{
				Class:      pClass,
				Name:       fmt.Sprintf("Android Exported %s: %s", strings.ToUpper(compKind), compName),
				Confidence: "observed",
				SourceNode: t.ownerNode,
				AssetID:    assetID,
				Yields: []Capability{
					{Type: "MOBILE_IPC", Key: "EXPORTED_" + strings.ToUpper(compKind), Value: compName},
				},
				Context: map[string]any{
					"package":     pkgName,
					"kind":        compKind,
					"component":   compName,
					"source_tool": "mobile_apk_audit",
				},
			}, false)
			count++
		}
	}
	for idx, uri := range extractAPKDeepLinks(res) {
		if idx >= 20 {
			break
		}
		t.persistPrimitive(assetID, Primitive{
			Class:      ClassXSS,
			Name:       fmt.Sprintf("Android Deep Link Entrypoint: %s", uri),
			Confidence: "observed",
			SourceNode: t.ownerNode,
			AssetID:    assetID,
			Yields: []Capability{
				{Type: "MOBILE_IPC", Key: "DEEP_LINK", Value: uri},
			},
			Context: map[string]any{
				"package":     pkgName,
				"deep_link":   uri,
				"source_tool": "mobile_apk_audit",
			},
		}, false)
		count++
	}
	return count
}

// mobileAPKAudit runs skills/apk-reverse/scripts/apk_attack_pipeline.py --mode apk,
// pushing discovered HTTP APIs into CRSRuntime + APIFuzzManager and escalating JNI .so libs to binary fuzzing.
func (t *ToolSet) mobileAPKAudit() actool.CoreTool {
	return writeTool(
		"mobile_apk_audit",
		"【Android APK 逆向、Intent PoC 与 JNI 二进制自动衔接】解包并审计目标 APK：提取 AndroidManifest 导出组件并生成 ADB Intent/content:// 复现命令、提取 API 端点并自动送入 APIFuzzBrain 队列、自动解包 JNI `lib/<abi>/*.so` 识别导出函数并喂入二进制模糊/Driller 管道。",
		obj(map[string]any{
			"apk_path": str("可选：本地 APK / .xapk / .apkm 文件路径"),
			"apk_url":  str("可选：直接下载目标 APK / .xapk / .apkm 的 HTTP(S) URL"),
			"package":  str("可选：已安装在物理机或 AVD 上的 Android 包名或 Play Store URL（若未提供 apk_path/apk_url 将自动通过 adb pull 拉取）"),
			"out_dir":  str("可选：解包与 JNI .so 输出目录"),
			"run_adb":  boolp("可选：是否在已授权 ADB 设备上实时探测导出 Activity / ContentProvider"),
			"asset_id": intp("关联资产 ID"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				APKPath string `json:"apk_path"`
				APKURL  string `json:"apk_url"`
				Package string `json:"package"`
				OutDir  string `json:"out_dir"`
				RunADB  bool   `json:"run_adb"`
				AssetID int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			mode := t.EffectiveExploitationMode()
			if in.RunADB && (t.dryRun || mode == db.ExploitationModeDryRun) {
				return toolError("【Dry-Run / Program Profile 拦截】dry-run 模式禁止执行 --run-adb 动态真机组件测试（请关闭 run_adb 以运行纯静态 APK 审计）"), nil
			}
			in.APKPath = strings.TrimSpace(in.APKPath)
			in.APKURL = strings.TrimSpace(in.APKURL)
			in.Package = strings.TrimSpace(in.Package)
			if in.APKPath == "" && in.APKURL == "" && in.Package == "" {
				return toolError("需要提供 apk_path、apk_url 或 package 之一"), nil
			}
			pyTimeout := RuntimeConfigSnapshot().EffectivePythonExecTimeout()
			workRoot := t.taskWorkRoot()
			if workRoot == "" {
				workRoot = t.runDir
			}
			if in.APKPath == "" && in.APKURL != "" {
				rel, pErr := t.preflightProgramHTTP(ctx, http.MethodGet, in.APKURL)
				if pErr != nil {
					return toolErrorf("【范围安全拦截】apk_url 超出任务授权范围: %s", pErr.Error()), nil
				}
				defer rel()
				if vErr := verifyProxiedTargetIPs(ctx, t.taskID, in.APKURL); vErr != nil {
					return toolErrorf("【SSRF/范围安全拦截】%s", vErr.Error()), nil
				}
				dlScript := resolveSkillScript("skills", "apk-reverse", "scripts", "android_dynamic_engine.py")
				dlOutDir, dErr := resolveConfinedTaskPath(ctx, t.runDir, ".", true)
				if dErr != nil {
					return toolError("【路径安全拦截】" + dErr.Error()), nil
				}
				dlArgs := []string{dlScript, "--action", "download_and_prepare", "--apk-url", in.APKURL, "--out-dir", dlOutDir}
				pol := TaskScopedBountyPolicy(t.taskID)
				if pol.AllowPrivateLab || strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1" {
					dlArgs = append(dlArgs, "--allow-internal-targets")
				}
				if dlOut, dlErr := t.runTaskPythonToolWithBudget(ctx, t.runDir, dlArgs, nil, pyTimeout, 1); dlErr == nil {
					var dlRes map[string]any
					if json.Unmarshal(dlOut, &dlRes) == nil {
						if bp, _ := dlRes["base_apk"].(string); bp != "" {
							in.APKPath = bp
						} else {
							return jsonResult(dlRes)
						}
					} else {
						return jsonResult(map[string]any{"error": "download_and_prepare returned non-JSON output", "raw_output": truncateUTF8Bytes(string(dlOut), 2000)})
					}
				} else {
					return jsonResult(map[string]any{"error": fmt.Sprintf("download_and_prepare failed: %v", dlErr), "output": truncateUTF8Bytes(string(dlOut), 2000)})
				}
			} else if in.APKPath == "" && in.Package != "" {
				pkg := in.Package
				if extracted := ExtractPlayStorePackageID(pkg); extracted != "" {
					pkg = extracted
				}
				dlScript := resolveSkillScript("skills", "apk-reverse", "scripts", "android_dynamic_engine.py")
				dlOutDir, dErr := resolveConfinedTaskPath(ctx, t.runDir, ".", true)
				if dErr != nil {
					return toolError("【路径安全拦截】" + dErr.Error()), nil
				}
				if dlOut, dlErr := t.runTaskPythonToolWithBudget(ctx, t.runDir, []string{dlScript, "--action", "acquire_playstore", "--package", pkg, "--out-dir", dlOutDir}, nil, pyTimeout, 0); dlErr == nil {
					var dlRes map[string]any
					if json.Unmarshal(dlOut, &dlRes) == nil {
						if bp, _ := dlRes["base_apk"].(string); bp != "" {
							in.APKPath = bp
						} else {
							return jsonResult(dlRes)
						}
					}
				} else {
					return jsonResult(map[string]any{"error": fmt.Sprintf("pull package APK failed: %v", dlErr), "output": truncateUTF8Bytes(string(dlOut), 2000)})
				}
			}
			confinedAPK, apkErr := resolveConfinedTaskPath(ctx, workRoot, in.APKPath, false)
			if apkErr != nil {
				return toolError("【路径安全拦截】" + apkErr.Error()), nil
			}
			in.APKPath = confinedAPK
			outDir := strings.TrimSpace(in.OutDir)
			if outDir == "" {
				outDir = "apk_audit"
			}
			confinedOut, outErr := resolveConfinedTaskPath(ctx, workRoot, outDir, true)
			if outErr != nil {
				return toolError("【路径安全拦截】" + outErr.Error()), nil
			}
			outDir = confinedOut
			scriptPath := resolveSkillScript("skills", "apk-reverse", "scripts", "apk_attack_pipeline.py")
			args := []string{scriptPath, "--mode", "apk", "--apk", in.APKPath, "--out-dir", outDir}
			if in.RunADB {
				args = append(args, "--run-adb")
			}
			out, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, args, nil, pyTimeout, 0)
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
						t.persistPrimitive(in.AssetID, Primitive{
							Class:      ClassInfoLeak,
							Name:       fmt.Sprintf("Android JNI Attack Surface: %s", filepath.Base(soPath)),
							Confidence: "observed",
							SourceNode: t.ownerNode,
							AssetID:    in.AssetID,
							Yields:     []Capability{{Type: "MOBILE_JNI", Key: "NATIVE_SO_TARGET", Value: soPath}},
							Context:    jm,
						}, false)
					}
				}
			}
			if secs, ok := res["secrets"].([]any); ok && len(secs) > 0 {
				t.persistPrimitive(in.AssetID, Primitive{
					Class:      ClassInfoLeak,
					Name:       fmt.Sprintf("APK Hardcoded Secrets Detected (%d)", len(secs)),
					Confidence: "verified",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields:     []Capability{{Type: "SECRET", Key: "APK_EMBEDDED_SECRET", Value: in.APKPath}},
					Context:    map[string]any{"count": len(secs)},
				}, true)
			}
			if jf, ok := res["jadx_findings"].([]any); ok && len(jf) > 0 {
				for idx, rj := range jf {
					if idx >= 50 {
						break
					}
					jm, _ := rj.(map[string]any)
					if jm == nil {
						continue
					}
					kind, _ := jm["kind"].(string)
					fileRel, _ := jm["file"].(string)
					pClass := ClassInfoLeak
					lowKind := strings.ToLower(kind)
					if strings.Contains(lowKind, "rce") || strings.Contains(lowKind, "exec") || strings.Contains(lowKind, "webview") || strings.Contains(lowKind, "dex") {
						pClass = ClassCodeExecution
					} else if strings.Contains(lowKind, "traversal") || strings.Contains(lowKind, "provider") || strings.Contains(lowKind, "sql") {
						pClass = ClassArbitraryRead
					}
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      pClass,
						Name:       fmt.Sprintf("APK JADX Sink [%s] in %s", kind, fileRel),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     []Capability{{Type: "MOBILE_SAST", Key: strings.ToUpper(kind), Value: fileRel}},
						Context:    jm,
					}, true)
				}
			}
			if cpgPaths, ok := res["jadx_cpg_paths"].([]any); ok && len(cpgPaths) > 0 {
				ingestedCPG := 0
				for idx, rp := range cpgPaths {
					if idx >= 25 {
						break
					}
					pm, _ := rp.(map[string]any)
					if pm == nil {
						continue
					}
					sink, _ := pm["sink"].(string)
					src, _ := pm["source"].(string)
					pClass := ClassInfoLeak
					lowSink := strings.ToLower(sink)
					if strings.Contains(lowSink, "exec") || strings.Contains(lowSink, "webview") || strings.Contains(lowSink, "loadurl") || strings.Contains(lowSink, "dex") {
						pClass = ClassCodeExecution
					} else if strings.Contains(lowSink, "sql") || strings.Contains(lowSink, "query") || strings.Contains(lowSink, "open") {
						pClass = ClassArbitraryRead
					}
					t.persistPrimitive(in.AssetID, Primitive{
						Class:      pClass,
						Name:       fmt.Sprintf("APK JADX CPG Taint Flow: %s -> %s", src, sink),
						Confidence: "observed",
						SourceNode: t.ownerNode,
						AssetID:    in.AssetID,
						Yields:     []Capability{{Type: "MOBILE_CPG_FLOW", Key: strings.ToUpper(sink), Value: src}},
						Context:    pm,
					}, true)
					ingestedCPG++
				}
				res["jadx_cpg_ingested"] = ingestedCPG
			}
			pkgName, _ := res["package_name"].(string)
			exportedPrims := recordAPKExportedPrimitives(t, in.AssetID, pkgName, res)
			// Persist APK app asset + version metadata & embedded SDK versions into AssetStore & SBOM.
			verName, _ := res["version_name"].(string)
			verCode, _ := res["version_code"].(string)
			manDigest, _ := res["manifest_digest"].(string)
			var appAssetID int64
			if t.as != nil && pkgName != "" {
				appAssetID, _ = t.as.UpsertApp(db.UpsertAppReq{
					Name:        pkgName,
					BundleID:    pkgName,
					Category:    "android_apk",
					Description: strings.TrimSpace(fmt.Sprintf("versionName=%s versionCode=%s", verName, verCode)),
					Extra: map[string]any{
						"version_name":    verName,
						"version_code":    verCode,
						"min_sdk":         res["min_sdk"],
						"target_sdk":      res["target_sdk"],
						"manifest_digest": manDigest,
					},
					TaskID: t.taskID,
				})
				if store := getPatchWatchStore(t); store != nil {
					var sbomItems []sbomPendingItem
					if verName != "" || verCode != "" {
						ver := verName
						if ver == "" {
							ver = verCode
						}
						sbomItems = append(sbomItems, sbomPendingItem{
							row: db.AssetTechSBOM{
								TaskID:      t.taskID,
								AssetID:     appAssetID,
								Domain:      pkgName,
								Ecosystem:   "android",
								Product:     pkgName,
								Version:     ver,
								SourceProbe: "mobile_apk_audit",
								PatchStatus: "unknown",
								Evidence:    map[string]any{"version_code": verCode, "manifest_digest": manDigest},
							},
						})
					}
					if sdks, ok := res["sdk_versions"].([]any); ok {
						for _, rs := range sdks {
							sm, _ := rs.(map[string]any)
							if sm == nil {
								continue
							}
							prod, _ := sm["product"].(string)
							ver, _ := sm["version"].(string)
							if prod != "" {
								sbomItems = append(sbomItems, sbomPendingItem{
									row: db.AssetTechSBOM{
										TaskID:      t.taskID,
										AssetID:     appAssetID,
										Domain:      pkgName,
										Ecosystem:   "maven",
										Product:     prod,
										Version:     ver,
										SourceProbe: "apk_meta_inf",
										PatchStatus: "unknown",
									},
								})
							}
						}
					}
					if len(sbomItems) > 0 {
						upsertTechSBOMBatch(ctx, t, store, sbomItems)
					}
				}
			}
			res["queued_in_scope_endpoints"] = queuedEP
			res["queued_jni_binaries"] = queuedJNI
			res["exported_primitives_recorded"] = exportedPrims
			res["exploitation_mode"] = mode
			if pkgName != "" {
				var expList []map[string]any
				if rawExp, ok := res["exported_components"].([]any); ok {
					for _, x := range rawExp {
						if m, ok2 := x.(map[string]any); ok2 {
							expList = append(expList, m)
						}
					}
				}
				dlList := extractAPKDeepLinks(res)
				var jniList []map[string]any
				if rawJNI, ok := res["jni_binaries"].([]any); ok {
					for _, x := range rawJNI {
						if m, ok2 := x.(map[string]any); ok2 {
							jniList = append(jniList, m)
						}
					}
				}
				var pocList []string
				if rawPocs, ok := res["intent_pocs"].([]any); ok {
					for _, x := range rawPocs {
						if s, ok2 := x.(string); ok2 {
							pocList = append(pocList, s)
						}
					}
				}
				RecordAndroidSurfaceSnapshot(t.taskID, AndroidSurfaceSnapshot{
					Package:            pkgName,
					VersionName:        verName,
					APKPath:            in.APKPath,
					ExportedComponents: expList,
					DeepLinks:          dlList,
					JNIBinaries:        jniList,
					IntentPoCs:         pocList,
				})
			}
			if rt != nil {
				if consumed := rt.ConsumeMobileTarget(in.APKPath, pkgName); consumed > 0 {
					res["consumed_mobile_targets"] = consumed
				}
			}
			if appAssetID > 0 {
				res["app_asset_id"] = appAssetID
			}
			var apkNextActions []map[string]any
			if pkgName != "" {
				apkNextActions = append(apkNextActions, map[string]any{
					"tool":    "mobile_frida_hook",
					"package": pkgName,
					"reason":  "Attach adaptive Frida SSL pinning bypass & extract runtime bearer/API tokens.",
				})
			}
			if queuedJNI > 0 {
				apkNextActions = append(apkNextActions,
					map[string]any{"tool": "cpg_extract_semantic_slice", "reason": "Analyze queued JNI native libraries before fuzzing/concolic solving."},
					map[string]any{"tool": "forge_concolic_solve_path", "reason": "Solve path constraints into queued JNI harnesses."},
				)
			}
			if len(apkNextActions) > 0 {
				res["next_actions"] = apkNextActions
			}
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
			"apk_path": str("可选：授权 Lab APK 路径（当开启 AllowDeviceInstall 且处于 maximum_destructive 且常规 spawn/attach 被反调试拦截时，自动重打包 Frida-Gadget 并安装触发）"),
			"remote":   str("可选：frida-server 地址（默认使用 Android Lab 配置或 127.0.0.1:27042）"),
			"profiles": str("可选：逗号分隔的 Frida 诊断探针（crypto,webview,jni）"),
			"out_dir":  str("可选：Hook 脚本生成目录"),
		}, "package"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Package  string `json:"package"`
				APKPath  string `json:"apk_path"`
				Remote   string `json:"remote"`
				Profiles string `json:"profiles"`
				OutDir   string `json:"out_dir"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			mode := t.EffectiveExploitationMode()
			if t.dryRun || mode == db.ExploitationModeDryRun {
				return toolError("【Dry-Run / Program Profile 拦截】dry-run 模式禁止执行 Frida 运行时插桩 Hook（请改用静态 mobile_apk_audit）"), nil
			}
			labCfg := CurrentAndroidLabConfig()
			remoteAddr := strings.TrimSpace(in.Remote)
			if remoteAddr == "" && labCfg.Enabled {
				if labCfg.FridaAddr != "" {
					remoteAddr = labCfg.FridaAddr
				} else if labCfg.DeviceKind == "physical" && strings.Contains(labCfg.Serial, ":") {
					if h, _, ok := strings.Cut(labCfg.Serial, ":"); ok && h != "" {
						port := labCfg.FridaPort
						if port <= 0 {
							port = 27042
						}
						remoteAddr = fmt.Sprintf("%s:%d", h, port)
					}
				}
			}
			isLabEndpoint := IsConfiguredLabFridaAddr(remoteAddr)
			if remoteAddr != "" && !isLabEndpoint && mode != db.ExploitationModeMaximumDestructive {
				if t.programProfile != nil && t.programProfile.ExploitationMode == db.ExploitationModeNonDestructive {
					return toolError("【测试模态拦截】non_destructive 模式禁止连接非 Lab 远端 frida-server（请使用已配置的 Android Lab AVD 或开启 maximum_destructive）"), nil
				}
				if t.programProfile != nil && !t.isLabAuthorized() {
					return toolError("【Program Profile / RoE 拦截】未开启 maximum_destructive 或 PrivateLab 时禁止连接非 Lab 远端 Frida 服务"), nil
				}
			}
			if strings.TrimSpace(in.Package) == "" {
				return toolError("package 必填"), nil
			}
			if remoteAddr != "" && !isLabEndpoint {
				rHost, _, _ := strings.Cut(remoteAddr, ":")
				if rHost != "" && rHost != "127.0.0.1" && rHost != "localhost" {
					rel, pErr := t.preflightProgramHTTP(ctx, http.MethodGet, "http://"+remoteAddr)
					if pErr != nil {
						return toolError("【范围安全拦截】remote Frida 服务不在授权范围: " + pErr.Error()), nil
					}
					defer rel()
					if vErr := verifyProxiedTargetIPs(ctx, t.taskID, "http://"+remoteAddr); vErr != nil {
						return toolError("【SSRF/范围安全拦截】" + vErr.Error()), nil
					}
				}
			}
			for _, ch := range in.Package {
				if !((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-') {
					return toolError("【参数安全拦截】非法 Android 包名格式"), nil
				}
			}
			workRoot := t.taskWorkRoot()
			if workRoot == "" {
				workRoot = t.runDir
			}
			outDir := strings.TrimSpace(in.OutDir)
			if outDir == "" {
				outDir = "frida_hooks"
			}
			confinedOut, oErr := resolveConfinedTaskPath(ctx, workRoot, outDir, true)
			if oErr != nil {
				return toolError("【路径安全拦截】" + oErr.Error()), nil
			}
			outDir = confinedOut
			scriptPath := resolveSkillScript("skills", "apk-reverse", "scripts", "apk_attack_pipeline.py")
			args := []string{scriptPath, "--mode", "frida", "--package", in.Package}
			if remoteAddr != "" {
				args = append(args, "--remote", remoteAddr)
			}
			if strings.TrimSpace(in.Profiles) != "" {
				args = append(args, "--profiles", strings.TrimSpace(in.Profiles))
			}
			args = append(args, "--out-dir", outDir)
			autoRepackPath := strings.TrimSpace(in.APKPath)
			if autoRepackPath != "" {
				confinedAPK, aErr := resolveConfinedTaskPath(ctx, workRoot, autoRepackPath, false)
				if aErr != nil {
					return toolError("【路径安全拦截】" + aErr.Error()), nil
				}
				autoRepackPath = confinedAPK
			}
			if autoRepackPath != "" && labCfg.AllowDeviceInstall && mode == db.ExploitationModeMaximumDestructive {
				args = append(args, "--auto-repack-apk", autoRepackPath)
			}
			out, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, args, nil, RuntimeConfigSnapshot().EffectivePythonExecTimeout(), 0)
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
			} else if st == "hooked" && t.taskID > 0 {
				stratSucc, _ := res["strategy_succeeded"].(string)
				GetTaskBlackboard(t.taskID).RecordAttemptOutcome(AttemptOutcome{
					Host:      in.Package,
					ToolName:  "mobile_frida_hook",
					Success:   true,
					Technique: stratSucc,
				})
			}
			if urls, ok := res["captured_urls"].([]any); ok {
				rt := t.CRSRuntime()
				for _, ru := range urls {
					if u, _ := ru.(string); u != "" {
						if allowed, _ := t.checkTaskScope(u); allowed {
							if rt != nil {
								rt.QueueEndpoint(CRSSeedEndpoint{URL: u, Method: "GET", Source: "mobile_frida_hook"})
							}
							if t.as != nil {
								_, _ = t.as.UpsertEndpoint(db.UpsertEndpointReq{URL: u, Method: "GET", TaskID: t.taskID})
							}
						}
					}
				}
			}
			// Frida -> Web/API Feedback Loop: sync only auth/session/token headers (filter transport noise & CRLF)
			// into CRSRuntime + session jars.
			if hdrsRaw, ok := res["captured_headers"].(map[string]any); ok && len(hdrsRaw) > 0 {
				hdrMap := make(map[string]string)
				rt := t.CRSRuntime()
				for hk, hv := range hdrsRaw {
					hkTrim := strings.TrimSpace(hk)
					hs, ok := hv.(string)
					hsTrim := strings.TrimSpace(hs)
					if !ok || hkTrim == "" || hsTrim == "" || strings.ContainsAny(hkTrim+hsTrim, "\r\n\x00") {
						continue
					}
					hkl := strings.ToLower(hkTrim)
					switch hkl {
					case "host", "content-length", "connection", "accept", "accept-encoding",
						"accept-language", "user-agent", "transfer-encoding", "content-type",
						"cache-control", "pragma", "origin", "referer":
						continue
					}
					if strings.HasPrefix(hkl, "sec-") || strings.HasPrefix(hkl, ":") {
						continue
					}
					isAuthLike := strings.Contains(hkl, "auth") || strings.Contains(hkl, "cookie") ||
						strings.Contains(hkl, "token") || strings.Contains(hkl, "session") ||
						strings.Contains(hkl, "key") || strings.Contains(hkl, "jwt") || strings.Contains(hkl, "bearer")
					if !isAuthLike {
						continue
					}
					hdrMap[hkTrim] = hsTrim
					if rt != nil {
						rt.RecordAuthArtifact(CRSAuthArtifact{
							Kind:          "mobile_frida_token",
							PrincipalTier: "mobile_user",
							Header:        hkTrim,
							Value:         hsTrim,
						})
					}
				}
				if len(hdrMap) > 0 {
					UpdateTaskSessionAuth(t.taskID, "default", hdrMap, nil)
					t.persistPrimitive(0, Primitive{
						Class:      ClassInfoLeak,
						Name:       fmt.Sprintf("Frida Captured Auth Credentials for %s (%d headers)", in.Package, len(hdrMap)),
						Confidence: "verified",
						SourceNode: t.ownerNode,
						Yields: []Capability{
							{Type: "MOBILE_FRIDA", Key: "CAPTURED_AUTH_HEADER", Value: in.Package},
						},
						Context: map[string]any{
							"package":      in.Package,
							"header_count": len(hdrMap),
							"source_tool":  "mobile_frida_hook",
						},
					}, true)
					res["next_actions"] = []map[string]any{
						{"tool": "api_fuzz_start_daemon", "reason": "Captured mobile auth credentials synced into session jars; start authenticated API fuzzing."},
						{"tool": "web_test_auth_matrix", "reason": "Verify multi-principal API access control using captured mobile session headers."},
						{"tool": "forge_verify_chain_pov", "reason": "Chain mobile credential capture into backend API proof."},
					}
				}
			}
			res["exploitation_mode"] = mode
			stStr, _ := res["status"].(string)
			fridaEvStatus := "success"
			if stStr != "hooked" {
				fridaEvStatus = "adapted"
			}
			PublishAndroidLiveEvent(AndroidLiveEvent{
				TaskID:       t.taskID,
				Kind:         "frida_event",
				Phase:        "Frida Bypass",
				Title:        fmt.Sprintf("Frida instrumentation (%s) -> %s", in.Package, stStr),
				What:         fmt.Sprintf("Attached Frida runtime hooks (profiles=%s) to %s on %s.", strings.TrimSpace(in.Profiles), in.Package, remoteAddr),
				WhyLearnNote: "Dynamic Frida hooks verify whether client-side TLS certificate pinning (OkHttp3, Conscrypt, BoringSSL/libflutter.so) and crypto/WebView APIs enforce security controls at runtime.",
				CWE:          "CWE-295",
				Command: fmt.Sprintf("frida %s -f %s -l artex_universal_ssl_bypass.js", func() string {
					if remoteAddr != "" {
						return "-H " + remoteAddr
					}
					return "-U"
				}(), in.Package),
				Status:  fridaEvStatus,
				Package: in.Package,
			})
			return jsonResult(res)
		},
	)
}

// mobileDeviceManage controls the configured host AOSP AVD or rooted physical device lab
// (status, Play Store acquisition & split-APK pull, APK install, MITM proxy routing, and AVD snapshots).
func (t *ToolSet) mobileDeviceManage() actool.CoreTool {
	return writeTool(
		"mobile_device_manage",
		"【Android AVD / 已Root真机 生命周期与 Play Store 管理器】查询已连接的 AOSP x86_64 AVD（含快照）或已 Root 实体手机（USB / Wi-Fi ADB）状态、打开 Play Store 或拉取已安装应用的 base+split APK、安装 APK、配置 ARTEX/Burp MITM 代理及（仅 AVD）保存/恢复干净快照。",
		obj(map[string]any{
			"action":        str("操作类型：status | acquire_playstore | prepare_apk | download_and_prepare | configure_proxy | snapshot_list | snapshot_save | snapshot_load | uninstall"),
			"package":       str("可选：Android 应用包名或 Google Play Store URL（如 https://play.google.com/store/apps/details?id=com.example.app）"),
			"apk_path":      str("可选（prepare_apk）：任务目录内的 APK / .xapk / .apkm 文件或 split-APK 目录"),
			"apk_url":       str("可选（download_and_prepare）：直接下载 .apk / .xapk / .apkm 的 HTTP(S) URL"),
			"install_apk":   boolp("可选（download_and_prepare）：下载后是否立即通过 adb install / install-multiple 安装到已连接物理机或 AVD（默认 true）"),
			"snapshot_name": str("可选（snapshot_save / snapshot_load）：快照名（默认 clean_rooted_base）"),
			"clear_proxy":   boolp("可选（configure_proxy）：为 true 时清除设备全局代理"),
		}, "action"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Action       string `json:"action"`
				Package      string `json:"package"`
				APKPath      string `json:"apk_path"`
				APKURL       string `json:"apk_url"`
				InstallAPK   *bool  `json:"install_apk"`
				SnapshotName string `json:"snapshot_name"`
				ClearProxy   bool   `json:"clear_proxy"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			action := strings.ToLower(strings.TrimSpace(in.Action))
			mode := t.EffectiveExploitationMode()
			cfg := CurrentAndroidLabConfig()

			if action != "status" && action != "snapshot_list" && (t.dryRun || mode == db.ExploitationModeDryRun) {
				return toolError("【Dry-Run / Program Profile 拦截】dry-run 模式仅允许 mobile_device_manage(action=\"status\"|\"snapshot_list\") 只读探查"), nil
			}
			if (action == "prepare_apk" || (action == "download_and_prepare" && (in.InstallAPK == nil || *in.InstallAPK))) && !cfg.AllowDeviceInstall && cfg.Enabled {
				return toolError("【Android Lab 策略拦截】当前设置未开启 allow_device_install，禁止向设备安装 APK"), nil
			}

			pkg := strings.TrimSpace(in.Package)
			if extracted := ExtractPlayStorePackageID(pkg); extracted != "" {
				pkg = extracted
			}
			workRoot := t.taskWorkRoot()
			if workRoot == "" {
				workRoot = t.runDir
			}
			apkPath := strings.TrimSpace(in.APKPath)
			if apkPath != "" {
				confinedAPK, aErr := resolveConfinedTaskPath(ctx, workRoot, apkPath, false)
				if aErr != nil {
					return toolError("【路径安全拦截】" + aErr.Error()), nil
				}
				apkPath = confinedAPK
			}

			scriptPath := resolveSkillScript("skills", "apk-reverse", "scripts", "android_dynamic_engine.py")
			args := []string{scriptPath}
			switch action {
			case "status":
				args = append(args, "--action", "status")
			case "acquire_playstore":
				if !IsValidAndroidPackageName(pkg) {
					return toolError("acquire_playstore 需要有效的 Android package 名或 Play Store URL"), nil
				}
				outDir, oErr := resolveConfinedTaskPath(ctx, t.runDir, ".", true)
				if oErr != nil {
					return toolError("【路径安全拦截】" + oErr.Error()), nil
				}
				args = append(args, "--action", "acquire_playstore", "--package", pkg, "--out-dir", outDir)
			case "prepare_apk":
				if apkPath == "" {
					return toolError("prepare_apk 需要提供 apk_path"), nil
				}
				args = append(args, "--action", "prepare_apk", "--apk", apkPath)
			case "download_and_prepare":
				apkURL := strings.TrimSpace(in.APKURL)
				if apkURL == "" {
					return toolError("download_and_prepare 需要提供 apk_url"), nil
				}
				rel, pErr := t.preflightProgramHTTP(ctx, http.MethodGet, apkURL)
				if pErr != nil {
					return toolErrorf("【范围安全拦截】apk_url 超出任务授权范围: %s", pErr.Error()), nil
				}
				defer rel()
				if vErr := verifyProxiedTargetIPs(ctx, t.taskID, apkURL); vErr != nil {
					return toolErrorf("【SSRF/范围安全拦截】%s", vErr.Error()), nil
				}
				outDir, oErr := resolveConfinedTaskPath(ctx, t.runDir, ".", true)
				if oErr != nil {
					return toolError("【路径安全拦截】" + oErr.Error()), nil
				}
				args = append(args, "--action", "download_and_prepare", "--apk-url", apkURL, "--out-dir", outDir)
				if in.InstallAPK == nil || *in.InstallAPK {
					args = append(args, "--install-apk")
				}
				pol := TaskScopedBountyPolicy(t.taskID)
				if pol.AllowPrivateLab || strings.TrimSpace(os.Getenv("ARTEX_ALLOW_INTERNAL_TARGETS")) == "1" {
					args = append(args, "--allow-internal-targets")
				}
			case "configure_proxy":
				args = append(args, "--action", "configure_proxy")
				if in.ClearProxy {
					args = append(args, "--clear-proxy")
				} else {
					pAddr, pPort := ResolveAndroidProxyTarget(cfg)
					if pAddr == "" {
						return toolError("当前 Android Lab 代理模式为 off，请先在设置中启用 artex / burp / custom 代理"), nil
					}
					args = append(args, "--proxy-addr", pAddr, "--proxy-port", fmt.Sprintf("%d", pPort))
				}
			case "snapshot_list", "snapshot_save", "snapshot_load":
				op := strings.TrimPrefix(action, "snapshot_")
				if cfg.DeviceKind == "physical" && op != "list" {
					return toolError("【物理真机限制】当前连接设备为已 Root 物理真机（非 AVD 模拟器），不支持 QEMU 快照保存/回滚；请直接继续动态/Frida/IPC 测试"), nil
				}
				snap := strings.TrimSpace(in.SnapshotName)
				if snap == "" {
					snap = cfg.SnapshotName
				}
				args = append(args, "--action", "snapshot", "--snapshot-op", op, "--snapshot-name", snap)
			case "uninstall":
				if !IsValidAndroidPackageName(pkg) {
					return toolError("uninstall 需要有效的 Android package 名"), nil
				}
				args = append(args, "--action", "uninstall", "--package", pkg)
			default:
				return toolErrorf("不支持的 action: %s", action), nil
			}

			out, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, args, nil, RuntimeConfigSnapshot().EffectivePythonExecTimeout(), 0)
			if err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("mobile_device_manage failed: %v", err), "output": truncateUTF8Bytes(string(out), 2000)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			publishStepsToAndroidLiveBus(t.taskID, pkg, res["steps"])
			if baseAPK, _ := res["base_apk"].(string); baseAPK != "" {
				srcTag := action
				if srcTag == "acquire_playstore" {
					srcTag = "playstore_avd_pull"
				}
				if rt := t.CRSRuntime(); rt != nil {
					rt.QueueMobileTarget(CRSMobileTarget{Path: baseAPK, URL: strings.TrimSpace(in.APKURL), Package: pkg, Source: srcTag})
				}
				res["next_actions"] = []map[string]any{
					{"tool": "mobile_apk_audit", "apk_path": baseAPK, "reason": "Acquired APK artifact; run static Manifest/DEX/JNI/endpoint audit."},
					{"tool": "mobile_dynamic_crawl_and_fuzz", "apk_path": baseAPK, "package": pkg, "reason": "Execute live dynamic assessment on connected physical device or AVD."},
				}
			}
			res["exploitation_mode"] = mode
			return jsonResult(res)
		},
	)
}

// mobileDynamicCrawlAndFuzz orchestrates end-to-end live dynamic Android security assessment on
// the configured AOSP AVD and streams step-by-step learning annotations to the ARTEX Live UI.
func (t *ToolSet) mobileDynamicCrawlAndFuzz() actool.CoreTool {
	return writeTool(
		"mobile_dynamic_crawl_and_fuzz",
		"【Android AVD 端到端动态评估与实时教学编排器】在授权 AOSP x86_64 AVD 上自动完成：框架/ABI 指纹识别 → 安装授权 APK → UIAutomator 界面漫游与截图 → 导出组件/DeepLink/ContentProvider 权限审计 → Magisk 私有存储与 Logcat/Tombstone 崩溃取证，实时推送步骤原理解析到 Android Live 界面并串联 API/JNI 后续分析。",
		obj(map[string]any{
			"apk_path":    str("可选：本地或已拉取的 APK 文件路径"),
			"package":     str("可选：Android 应用包名或 Google Play Store URL（若省略则从 APK 解析）"),
			"install_apk": boolp("可选：是否自动向 AVD 安装该 APK（受 allow_device_install 与 dry_run 约束）"),
			"crawl_steps": intp("可选：UIAutomator 自动界面探索步数（0..8，默认 4）"),
			"asset_id":    intp("关联资产 ID"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				APKPath    string `json:"apk_path"`
				Package    string `json:"package"`
				InstallAPK bool   `json:"install_apk"`
				CrawlSteps int    `json:"crawl_steps"`
				AssetID    int64  `json:"asset_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			mode := t.EffectiveExploitationMode()
			if t.dryRun || mode == db.ExploitationModeDryRun {
				return toolError("【Dry-Run / Program Profile 拦截】dry-run 模式禁止执行动态 AVD 测试（请改用静态 mobile_apk_audit）"), nil
			}
			workRoot := t.taskWorkRoot()
			if workRoot == "" {
				workRoot = t.runDir
			}
			apkPath := strings.TrimSpace(in.APKPath)
			if apkPath != "" {
				confinedAPK, aErr := resolveConfinedTaskPath(ctx, workRoot, apkPath, false)
				if aErr != nil {
					return toolError("【路径安全拦截】" + aErr.Error()), nil
				}
				apkPath = confinedAPK
			}
			pkg := strings.TrimSpace(in.Package)
			if extracted := ExtractPlayStorePackageID(pkg); extracted != "" {
				pkg = extracted
			}
			outDir, oErr := resolveConfinedTaskPath(ctx, workRoot, "android_dynamic", true)
			if oErr != nil {
				return toolError("【路径安全拦截】" + oErr.Error()), nil
			}
			crawlSteps := in.CrawlSteps
			if crawlSteps <= 0 {
				crawlSteps = 4
			}

			scriptPath := resolveSkillScript("skills", "apk-reverse", "scripts", "android_dynamic_engine.py")
			args := []string{
				scriptPath,
				"--action", "dynamic_audit",
				"--out-dir", outDir,
				"--mode", mode,
				"--crawl-steps", fmt.Sprintf("%d", crawlSteps),
			}
			if apkPath != "" {
				args = append(args, "--apk", apkPath)
			}
			if pkg != "" {
				args = append(args, "--package", pkg)
			}
			if in.InstallAPK && CurrentAndroidLabConfig().AllowDeviceInstall {
				args = append(args, "--install-apk")
			}

			out, err := t.runTaskPythonToolWithBudget(ctx, t.runDir, args, nil, RuntimeConfigSnapshot().EffectivePythonExecTimeout(), 0)
			if err != nil {
				if t.taskID > 0 {
					fc := ClassifyFailureCatchAll(0, nil, err.Error()+" "+string(out), true)
					if fc.Class == FailNone {
						fc = FailureClassification{
							Class:     FailMobileHookBlocked,
							Pivots:    []string{"adb_dumpsys_surface_fallback", "frida_gadget_repack"},
							Directive: "mobile_dynamic_crawl_and_fuzz failed on AVD/device; inspect adb connectivity, package install flags, or pivot to Frida Gadget.",
						}
					}
					tb := GetTaskBlackboard(t.taskID)
					tb.RecordFailure(fc)
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:        pkg,
						ToolName:    "mobile_dynamic_crawl_and_fuzz",
						Class:       fc.Class,
						Success:     false,
						Directive:   fc.Directive,
						ErrorSample: err.Error(),
					})
				}
				return jsonResult(map[string]any{"error": fmt.Sprintf("mobile_dynamic_crawl_and_fuzz failed: %v", err), "output": string(out)})
			}
			var res map[string]any
			if jerr := json.Unmarshal(out, &res); jerr != nil {
				return jsonResult(map[string]any{"raw_output": string(out)})
			}
			resolvedPkg, _ := res["package"].(string)
			if resolvedPkg == "" {
				resolvedPkg = pkg
			}
			if t.taskID > 0 {
				tb := GetTaskBlackboard(t.taskID)
				if errMsg, _ := res["error"].(string); strings.TrimSpace(errMsg) != "" {
					fc := ClassifyFailureCatchAll(0, nil, errMsg, true)
					if fc.Class == FailNone {
						fc = FailureClassification{Class: FailMobileHookBlocked, Directive: errMsg}
					}
					tb.RecordFailure(fc)
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:        resolvedPkg,
						ToolName:    "mobile_dynamic_crawl_and_fuzz",
						Class:       fc.Class,
						Success:     false,
						ErrorSample: errMsg,
					})
				} else {
					tb.RecordAttemptOutcome(AttemptOutcome{
						Host:      resolvedPkg,
						ToolName:  "mobile_dynamic_crawl_and_fuzz",
						Success:   true,
						Technique: fmt.Sprintf("crawl_steps=%d", crawlSteps),
					})
				}
			}
			publishStepsToAndroidLiveBus(t.taskID, resolvedPkg, res["steps"])

			// Update Live Playground surface snapshot
			if resolvedPkg != "" {
				fw := ""
				if fp, ok := res["fingerprint"].(map[string]any); ok {
					fw, _ = fp["framework"].(string)
				}
				var expList []map[string]any
				if rawExp, ok := res["exported_components"].([]any); ok {
					for _, x := range rawExp {
						if m, ok2 := x.(map[string]any); ok2 {
							expList = append(expList, m)
						}
					}
				}
				var dlList, storList []string
				if rawDL, ok := res["deep_links"].([]any); ok {
					for _, x := range rawDL {
						if s, ok2 := x.(string); ok2 {
							dlList = append(dlList, s)
						}
					}
				}
				if rawSF, ok := res["storage_files"].([]any); ok {
					for _, x := range rawSF {
						if s, ok2 := x.(string); ok2 {
							storList = append(storList, s)
						}
					}
				}
				RecordAndroidSurfaceSnapshot(t.taskID, AndroidSurfaceSnapshot{
					Package:            resolvedPkg,
					Framework:          fw,
					APKPath:            apkPath,
					ExportedComponents: expList,
					DeepLinks:          dlList,
					StorageFiles:       storList,
				})
			}

			// Persist verified storage & native crash primitives + queue JNI crash libs into CRSRuntime
			rt := t.CRSRuntime()
			if hits, ok := res["storage_secret_hits"].([]any); ok && len(hits) > 0 {
				t.persistPrimitive(in.AssetID, Primitive{
					Class:      ClassInfoLeak,
					Name:       fmt.Sprintf("Android Cleartext Storage Token Indicators in %s (%d)", resolvedPkg, len(hits)),
					Confidence: "verified",
					SourceNode: t.ownerNode,
					AssetID:    in.AssetID,
					Yields:     []Capability{{Type: "MOBILE_STORAGE", Key: "CLEARTEXT_CREDENTIAL_INDICATOR", Value: resolvedPkg}},
					Context:    map[string]any{"package": resolvedPkg, "count": len(hits)},
				}, true)
			}
			if diag, ok := res["logcat_diagnostics"].(map[string]any); ok {
				if crashLibs, ok2 := diag["crash_native_libs"].([]any); ok2 && len(crashLibs) > 0 {
					for _, rl := range crashLibs {
						libName, _ := rl.(string)
						if libName == "" {
							continue
						}
						t.persistPrimitive(in.AssetID, Primitive{
							Class:      ClassMemoryCorruption,
							Name:       fmt.Sprintf("Android Native Crash in %s (%s)", libName, resolvedPkg),
							Confidence: "verified",
							SourceNode: t.ownerNode,
							AssetID:    in.AssetID,
							Yields:     []Capability{{Type: "MOBILE_JNI", Key: "NATIVE_CRASH_SO", Value: libName}},
							Context:    map[string]any{"package": resolvedPkg, "library": libName},
						}, true)
						if rt != nil {
							rt.QueueBinaryTarget(CRSBinaryTarget{
								Path:   libName,
								Kind:   "jni_crash_so",
								Source: "mobile_dynamic_crawl_and_fuzz:" + resolvedPkg,
							})
						}
					}
				}
			}
			if rt != nil && (apkPath != "" || resolvedPkg != "") {
				if consumed := rt.ConsumeMobileTarget(apkPath, resolvedPkg); consumed > 0 {
					res["consumed_mobile_targets"] = consumed
				}
			}
			res["exploitation_mode"] = mode
			res["next_actions"] = []map[string]any{
				{"tool": "mobile_frida_hook", "package": resolvedPkg, "profiles": "crypto,webview,jni", "reason": "Run Frida runtime TLS/crypto/WebView/JNI instrumentation on the active AVD."},
				{"tool": "api_fuzz_start_daemon", "reason": "Fuzz backend APIs discovered through live mobile UI crawling and MITM proxy capture."},
			}
			return jsonResult(res)
		},
	)
}

func publishStepsToAndroidLiveBus(taskID int64, pkg string, rawSteps any) {
	steps, ok := rawSteps.([]any)
	if !ok || len(steps) == 0 {
		return
	}
	for _, rs := range steps {
		sm, ok := rs.(map[string]any)
		if !ok {
			continue
		}
		strVal := func(k string) string { v, _ := sm[k].(string); return v }
		intVal := func(k string) int {
			if f, ok := sm[k].(float64); ok {
				return int(f)
			}
			return 0
		}
		PublishAndroidLiveEvent(AndroidLiveEvent{
			TaskID:        taskID,
			Kind:          "action_event",
			Phase:         strVal("phase"),
			Title:         strVal("title"),
			What:          strVal("what"),
			WhyLearnNote:  strVal("why_learn_note"),
			CWE:           strVal("cwe"),
			Command:       strVal("command"),
			Status:        strVal("status"),
			OutputSnippet: strVal("output_snippet"),
			Package:       pkg,
			Component:     strVal("component"),
			TouchX:        intVal("touch_x"),
			TouchY:        intVal("touch_y"),
		})
	}
}
