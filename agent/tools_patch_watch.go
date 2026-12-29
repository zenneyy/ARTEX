package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/honeyguard"
	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// WatchPollHook allows server-side PatchWatchWorker to poll a single watch source on demand.
type WatchPollHook func(ctx context.Context, watchID int64) (map[string]any, error)

var (
	patchWatchHookMu sync.RWMutex
	patchWatchStore  *db.PatchWatchStore
	watchPollHook    WatchPollHook
)

// SetPatchWatchHooks wires the PostgreSQL PatchWatchStore and live poll callback from server/.
func SetPatchWatchHooks(store *db.PatchWatchStore, pollFn WatchPollHook) {
	patchWatchHookMu.Lock()
	patchWatchStore = store
	watchPollHook = pollFn
	patchWatchHookMu.Unlock()
}

func getPatchWatchStore(t *ToolSet) *db.PatchWatchStore {
	patchWatchHookMu.RLock()
	st := patchWatchStore
	patchWatchHookMu.RUnlock()
	if st != nil {
		return st
	}
	if t != nil && t.as != nil && t.as.DB() != nil {
		return db.NewPatchWatchStore(t.as.DB())
	}
	return nil
}

// runSemanticDiffEngine invokes skills/patch-watch/scripts/semantic_diff_engine.py cleanly.
func (t *ToolSet) runSemanticDiffEngine(ctx context.Context, domain, projectDir, diffText, oldManifest, newManifest, oldSchema, newSchema, oldIaC, newIaC, outJSON string) (map[string]any, error) {
	scriptPath := resolveSkillScript("skills", "patch-watch", "scripts", "semantic_diff_engine.py")
	workDir := strings.TrimSpace(t.runDir)
	if workDir == "" {
		workDir = os.TempDir()
	}
	tmpDir, err := os.MkdirTemp(workDir, ".semdiff_")
	if err != nil {
		tmpDir = os.TempDir()
	} else {
		_ = os.Chmod(tmpDir, 0o770)
		defer os.RemoveAll(tmpDir)
	}
	args := []string{scriptPath}
	if domain != "" {
		args = append(args, "--domain", domain)
	}
	if projectDir != "" {
		var pErr error
		if projectDir, pErr = t.resolveConfinedBinToolPath(ctx, projectDir, "", false); pErr != nil {
			return nil, pErr
		}
		args = append(args, "--project-dir", projectDir)
	}
	writeTmp := func(name, content string, flag string) {
		if strings.TrimSpace(content) == "" {
			return
		}
		p := filepath.Join(tmpDir, name)
		if werr := os.WriteFile(p, []byte(content), 0o660); werr == nil {
			_ = os.Chmod(p, 0o660)
			args = append(args, flag, p)
		}
	}
	writeTmp("patch.diff", diffText, "--diff-file")
	writeTmp("old_manifest.xml", oldManifest, "--old-manifest")
	writeTmp("new_manifest.xml", newManifest, "--new-manifest")
	writeTmp("old_schema.json", oldSchema, "--old-schema")
	writeTmp("new_schema.json", newSchema, "--new-schema")
	writeTmp("old_iac.txt", oldIaC, "--old-iac")
	writeTmp("new_iac.txt", newIaC, "--new-iac")
	if outJSON != "" {
		var pErr error
		if outJSON, pErr = t.resolveConfinedBinToolPath(ctx, outJSON, "", true); pErr != nil {
			return nil, pErr
		}
		args = append(args, "--out-json", outJSON)
	}
	rawOut, runErr := t.runTaskPythonTool(ctx, workDir, args, nil)
	if runErr != nil {
		return nil, fmt.Errorf("semantic_diff_engine failed: %w (%s)", runErr, truncateUTF8Bytes(strings.TrimSpace(string(rawOut)), 512))
	}
	var parsed map[string]any
	if jerr := json.Unmarshal(rawOut, &parsed); jerr != nil {
		return nil, fmt.Errorf("invalid semantic_diff_engine output: %w (%s)", jerr, truncateUTF8Bytes(string(rawOut), 512))
	}
	return parsed, nil
}

// patchWatchManage lets Planner/Recon/Static agents configure opt-in continuous monitors and poll diffs.
func (t *ToolSet) patchWatchManage() actool.CoreTool {
	return writeTool(
		"patch_watch_manage",
		"【Stage 1 持续补丁监测管理】按需创建、启停、立即轮询并查看多域（Web/Plugin/JS/API/Cloud/K8s/Android/Git）v_{n-1} vs v_n 不可变快照与语义差分事件；严格遵循按需启用原则，不影响常规扫描性能。",
		obj(map[string]any{
			"action":            str("操作：add | list | enable | disable | poll | diffs | delete"),
			"watch_id":          intp("监测源 ID（enable/disable/poll/diffs/delete 时使用）"),
			"name":              str("监测源名称（action=add 时必填）"),
			"domain_kind":       str("域分类：web_plugin | js_bundle | api_schema | cloud_iac | k8s | android_apk | browser_extension | git_repo"),
			"source_type":       str("源类型：git | npm | pypi | wp_plugin | composer | maven | gomod | cargo | js_sourcemap | openapi | graphql | proto | iac_helm | container_digest | apk | browser_extension | cloud_iam | k8s_cluster | web_target"),
			"target_url_or_ref": str("监控 URL 或本地工作区仓库路径（action=add 时必填）"),
			"poll_interval_sec": intp("轮询间隔秒（10-86400，默认 300）"),
			"enabled":           boolp("是否启用后台自动轮询（默认 false，按需开启）"),
			"auto_draft":        boolp("发现变化时是否自动生成 Draft A/B 草案（默认 true）"),
			"auto_execute":      boolp("是否自动闭环验证（默认 false）"),
			"auth_cred_id":      intp("可选 Vault 凭据 ID（只存加密引用的掩码，绝不进代理环境）"),
		}, "action"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Action          string `json:"action"`
				WatchID         int64  `json:"watch_id"`
				Name            string `json:"name"`
				DomainKind      string `json:"domain_kind"`
				SourceType      string `json:"source_type"`
				TargetURLOrRef  string `json:"target_url_or_ref"`
				PollIntervalSec int    `json:"poll_interval_sec"`
				Enabled         *bool  `json:"enabled"`
				AutoDraft       *bool  `json:"auto_draft"`
				AutoExecute     *bool  `json:"auto_execute"`
				AuthCredID      int64  `json:"auth_cred_id"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			store := getPatchWatchStore(t)
			if store == nil {
				return toolError("patch_watch 数据库存储未就绪"), nil
			}
			act := strings.ToLower(strings.TrimSpace(in.Action))
			switch act {
			case "add":
				tgt := strings.TrimSpace(in.TargetURLOrRef)
				if strings.HasPrefix(tgt, "http://") || strings.HasPrefix(tgt, "https://") {
					if ok, reason := t.authorizeWebTarget(ctx, tgt); !ok {
						return toolError("【范围安全拦截】" + reason), nil
					}
				} else if tgt != "" {
					if _, pErr := t.resolveConfinedBinToolPath(ctx, tgt, "", false); pErr != nil {
						return toolError("【路径安全拦截】" + pErr.Error()), nil
					}
					if pp, ok := guard.PathPolicyFromContext(ctx); ok {
						checkPayload, _ := json.Marshal(map[string]any{"local_path": tgt})
						if reason, blocked := pp.ValidateToolCall("patch_watch_manage", checkPayload); blocked {
							return toolError("【路径安全拦截】" + reason), nil
						}
					}
				}
				dk := strings.TrimSpace(in.DomainKind)
				if dk == "" {
					dk = "git_repo"
				}
				st := strings.TrimSpace(in.SourceType)
				if st == "" {
					st = "git"
				}
				en := false
				if in.Enabled != nil {
					en = *in.Enabled
				}
				ad := true
				if in.AutoDraft != nil {
					ad = *in.AutoDraft
				}
				ae := false
				if in.AutoExecute != nil {
					ae = *in.AutoExecute
				}
				created, err := store.CreateWatchSource(ctx, db.PatchWatchSource{
					TaskID:          t.taskID,
					DomainKind:      dk,
					SourceType:      st,
					Name:            in.Name,
					TargetURLOrRef:  tgt,
					AuthCredID:      in.AuthCredID,
					PollIntervalSec: in.PollIntervalSec,
					Enabled:         en,
					AutoDraft:       ad,
					AutoExecute:     ae,
				})
				if err != nil {
					return toolErrorf("创建监测源失败: %v", err), nil
				}
				return jsonResult(map[string]any{"status": "created", "source": created})
			case "list":
				list, err := store.ListWatchSources(ctx, t.taskID, false)
				if err != nil {
					return toolErrorf("查询监测源失败: %v", err), nil
				}
				return jsonResult(map[string]any{"count": len(list), "sources": list})
			case "enable", "disable":
				if in.WatchID <= 0 {
					return toolError("watch_id 必填"), nil
				}
				v := act == "enable"
				upd, err := store.UpdateWatchSourceFlags(ctx, in.WatchID, &v, in.AutoDraft, in.AutoExecute, nil)
				if err != nil {
					return toolErrorf("更新状态失败: %v", err), nil
				}
				return jsonResult(map[string]any{"status": "updated", "source": upd})
			case "poll":
				if in.WatchID <= 0 {
					return toolError("watch_id 必填"), nil
				}
				patchWatchHookMu.RLock()
				pfn := watchPollHook
				patchWatchHookMu.RUnlock()
				if pfn == nil {
					return toolError("后台 PatchWatch 轮询器未绑定（仅服务端运行态可实时轮询远端）"), nil
				}
				out, err := pfn(ctx, in.WatchID)
				if err != nil {
					return toolErrorf("轮询执行失败: %v", err), nil
				}
				return jsonResult(out)
			case "diffs":
				events, err := store.ListDiffEvents(ctx, t.taskID, in.WatchID, 50)
				if err != nil {
					return toolErrorf("查询差分事件失败: %v", err), nil
				}
				return jsonResult(map[string]any{"count": len(events), "events": events})
			case "delete":
				if in.WatchID <= 0 {
					return toolError("watch_id 必填"), nil
				}
				if err := store.DeleteWatchSource(ctx, in.WatchID); err != nil {
					return toolErrorf("删除失败: %v", err), nil
				}
				return jsonResult(map[string]any{"status": "deleted", "watch_id": in.WatchID})
			default:
				return toolError("不支持的 action: " + in.Action), nil
			}
		},
	)
}

// patchSemanticDiff performs multi-domain pre-vs-post AST/schema/IAM/Android diffing (detecting added_guard, weakened_check, and +-line new_sink_regression).
func (t *ToolSet) patchSemanticDiff() actool.CoreTool {
	return readTool(
		"patch_semantic_diff",
		"【Stage 1 多域全量语义补丁差分引擎】对 Code（Go/JS/TS/PHP/Py/Java/C）、API Contract（OpenAPI/GraphQL）、Cloud/IaC/K8s 清单或 AndroidManifest/JADX/JNI 执行前后对比；识别 added_guard、weakened_check、removed_guard 与新增 + 行 new_sink_regression，解析 1-2 跳调用链并同步生成 Draft A 与 Draft B 蓝图。",
		obj(map[string]any{
			"domain":        str("目标域：git_repo | web_plugin | js_bundle | api_schema | cloud_iac | k8s | android_apk | browser_extension"),
			"diff_text":     str("可选：unified diff 文本"),
			"repo_path":     str("可选：本地 Git 仓库路径（配合 old_ref / new_ref）"),
			"project_dir":   str("可选：完整源码根目录，用于 1-2 跳 caller/callee 路由解析"),
			"old_ref":       str("可选：旧版本 Git ref"),
			"new_ref":       str("可选：新版本 Git ref"),
			"old_schema":    str("可选：旧版 OpenAPI/GraphQL JSON 文本"),
			"new_schema":    str("可选：新版 OpenAPI/GraphQL JSON 文本"),
			"old_iac":       str("可选：旧版 Cloud/IAM/K8s/Terraform 文本"),
			"new_iac":       str("可选：新版 Cloud/IAM/K8s/Terraform 文本"),
			"old_manifest":  str("可选：旧版 AndroidManifest.xml 文本"),
			"new_manifest":  str("可选：新版 AndroidManifest.xml 文本"),
			"diff_event_id": intp("可选：关联的 patch_diff_events.id，自动落库语义结果"),
			"out_json":      str("可选：结果输出路径"),
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				Domain      string `json:"domain"`
				DiffText    string `json:"diff_text"`
				RepoPath    string `json:"repo_path"`
				ProjectDir  string `json:"project_dir"`
				OldRef      string `json:"old_ref"`
				NewRef      string `json:"new_ref"`
				OldSchema   string `json:"old_schema"`
				NewSchema   string `json:"new_schema"`
				OldIaC      string `json:"old_iac"`
				NewIaC      string `json:"new_iac"`
				OldManifest string `json:"old_manifest"`
				NewManifest string `json:"new_manifest"`
				DiffEventID int64  `json:"diff_event_id"`
				OutJSON     string `json:"out_json"`
			}
			if err := json.Unmarshal(input, &in); err != nil {
				return toolErrorf("参数解析失败: %v", err), nil
			}
			if in.RepoPath != "" {
				var pErr error
				if in.RepoPath, pErr = t.resolveConfinedBinToolPath(ctx, in.RepoPath, "", false); pErr != nil {
					return toolErrorf("【路径安全拦截】repo_path: %v", pErr), nil
				}
			}
			diffText := in.DiffText
			if diffText == "" && in.RepoPath != "" && in.OldRef != "" && in.NewRef != "" {
				oldRef, oErr := validateGitRefArg(in.OldRef)
				if oErr != nil {
					return toolErrorf("【参数安全拦截】old_ref 非法: %v", oErr), nil
				}
				newRef, nErr := validateGitRefArg(in.NewRef)
				if nErr != nil {
					return toolErrorf("【参数安全拦截】new_ref 非法: %v", nErr), nil
				}
				if strings.Contains(oldRef, "..") || strings.Contains(newRef, "..") {
					return toolError("【参数安全拦截】Git ref 不允许包含 '..'"), nil
				}
				gitArgs := append(append([]string{}, honeyguard.GitSafeConfigFlags()...),
					"diff", "--no-ext-diff", "--no-textconv", "--unified=5", "--", oldRef+".."+newRef)
				gitEnv := append(sandbox.SafeGitEnv(), honeyguard.GitSafeEnv(false)...)
				out, gerr := sandbox.RunToolExec(ctx, sandbox.ExecRequest{
					Program:    "git",
					Args:       gitArgs,
					Env:        gitEnv,
					WorkingDir: in.RepoPath,
				})
				if gerr != nil {
					return toolErrorf("git diff 执行失败: %v (%s)", gerr, string(out)), nil
				}
				diffText = string(out)
			}
			projDir := strings.TrimSpace(in.ProjectDir)
			if projDir == "" {
				projDir = strings.TrimSpace(in.RepoPath)
			}
			res, err := t.runSemanticDiffEngine(ctx, in.Domain, projDir, diffText, in.OldManifest, in.NewManifest, in.OldSchema, in.NewSchema, in.OldIaC, in.NewIaC, in.OutJSON)
			if err != nil {
				return toolErrorf("语义差分执行失败: %v", err), nil
			}
			if store := getPatchWatchStore(t); store != nil && in.DiffEventID > 0 {
				var dbFindings []db.PatchSemanticFinding
				if flist, ok := res["findings"].([]any); ok {
					for _, rawF := range flist {
						fm, _ := rawF.(map[string]any)
						if fm == nil {
							continue
						}
						var chainArr []map[string]any
						if cc, ok := fm["call_chain_json"].([]any); ok {
							for _, ci := range cc {
								if cm, ok := ci.(map[string]any); ok {
									chainArr = append(chainArr, cm)
								}
							}
						}
						conf := 0.8
						if cf, ok := fm["confidence"].(float64); ok {
							conf = cf
						}
						dbFindings = append(dbFindings, db.PatchSemanticFinding{
							FindingKind:       stringVal(fm["finding_kind"]),
							DomainKind:        stringVal(fm["domain_kind"]),
							Language:          stringVal(fm["language"]),
							FilePath:          stringVal(fm["file_path"]),
							SymbolName:        stringVal(fm["symbol_name"]),
							RouteOrEntrypoint: stringVal(fm["route_or_entrypoint"]),
							SinkClass:         stringVal(fm["sink_class"]),
							Confidence:        conf,
							ASTDelta:          mapVal(fm["ast_delta_json"]),
							CallChain:         chainArr,
							DraftA:            mapVal(fm["draft_a_json"]),
							DraftB:            mapVal(fm["draft_b_json"]),
						})
					}
				}
				_ = store.SaveDiffAnalysis(ctx, in.DiffEventID, "analyzed", "", res, dbFindings)
			}
			return jsonResult(res)
		},
	)
}

func stringVal(v any) string {
	s, _ := v.(string)
	return s
}

func mapVal(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// CallPatchTool invokes one of the Stage 1-4 patch-watch/drafting/recon/execution tools cleanly from server handlers.
func (t *ToolSet) CallPatchTool(ctx context.Context, toolName string, raw json.RawMessage) (string, bool, error) {
	if t == nil {
		return "", true, fmt.Errorf("nil ToolSet")
	}
	if pp, ok := guard.PathPolicyFromContext(ctx); ok {
		if reason, blocked := pp.ValidateToolCall(toolName, raw); blocked {
			return reason, true, nil
		}
	}
	var tool actool.CoreTool
	switch toolName {
	case "patch_watch_manage":
		tool = t.patchWatchManage()
	case "patch_semantic_diff":
		tool = t.patchSemanticDiff()
	case "patch_draft_exploits":
		tool = t.patchDraftExploits()
	case "target_version_recon":
		tool = t.targetVersionRecon()
	case "patch_resolve_upstream_diff":
		tool = t.patchResolveUpstreamDiff()
	case "patch_execute_loop":
		tool = t.patchExecuteLoop()
	case "post_exploit_handoff":
		tool = t.postExploitHandoff()
	default:
		return "", true, fmt.Errorf("unknown patch tool: %s", toolName)
	}
	res, err := tool.Call(ctx, raw, nil)
	return res.Flatten(), res.IsError, err
}
