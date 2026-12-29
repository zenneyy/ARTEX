package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// 本文件实现 P2「跨任务编排工具集」(docs/跑分编排 §2 P2)。这些是 host 工具——需要
// 访问 Manager(任意任务的 Store)、Engine(暂停)、以及建任务流程,所以住在 server 层。
// 读类工具把「现有 per-task 工具」重定向到目标任务的 store 上跑(建一个临时 ToolSet
// 并 Call 其对应工具),从而复用完全相同的逻辑;控制类(spawn/pause)直接调 Manager/Engine。
// 它们像流量工具一样 seed 进 tools 表、按 agent 绑定(只绑给编排 agent 才可见)。

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append(s.m.HostTools(), s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...) // 平台操作工具(建改 skill/工具/MCP，给 Auto 用)
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] 加载失败: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
	// name into a deferred entry only for agents it's actually bound to (so we don't
	// advertise a tool the per-agent binding will drop from the callable set).
	deferred := map[string][]string{}
	rows, _ := s.m.pg.ListCustomTools()
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
	}
}

// --- schema helpers ---

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// parseProfileID reads an LLM profile id from a tool arg that may arrive as a JSON
// number (5) or a numeric string ("5"); returns 0 when absent/unparseable.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// delegateToTask resolves the `task_id` in the input, builds a ToolSet bound to
// that task's store, strips task_id, and calls the chosen per-task tool — so the
// cross-task read reuses the exact in-task logic against another task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id 为必填"), nil
	}
	t, ok := s.m.Task(head.TaskID)
	if !ok {
		return actool.Errorf("task 不存在: " + head.TaskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if tid, err := parseTaskID(t.ID); err == nil && tid > 0 {
		tsx.SetTaskID(tid)
		if s.m.PG() != nil {
			if pp, found, perr := s.m.PG().GetTaskProgramProfile(t.ID); perr == nil && found && pp != nil {
				tsx.SetProgramProfile(pp)
			}
		}
		if ps := s.m.PrimitiveStore(); ps != nil {
			tsx.SetPrimitiveStore(ps)
		}
		tsx.AttachCRSRuntime(agent.GetTaskCRSRuntime(tid, s.m.PrimitiveStore()))
		tsx.SetEgressProxy(s.m.AuthenticatedProxyAddrForTask(tid), s.m.ProxyCACert())
		tsx.SetCoverageEnabled(s.m.Assets() == nil || s.m.Assets().CoverageEnabled(tid))
	} else {
		tsx.SetEgressProxy(s.m.AuthenticatedProxyAddrForTask(0), s.m.ProxyCACert())
	}
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetFindingRecorder(s.evidenceStore())
	tsx.SetFindingAuditor(s.m.PG())
	tsx.SetArtifactRecorder(s)
	tsx.SetTaskCredentialResolver(s)
	tsx.SetNotify(t.Notify)         // 通用唤醒（无专用回调的写操作走它；读工具为 no-op）
	tsx.SetNotifyHint(t.NotifyHint) // add_hint → 记一条「人新增了 N 条战略提示：…」触发并唤醒 planner
	return pick(tsx).Call(ctx, inner, nil)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"列出所有任务(id/描述/目标/状态/运行时长/父任务/LLM 配置)，编排 agent 用它掌握全局、看哪些任务卡太久、各自用哪个 LLM。运行时长：运行中=创建→现在，终态=创建→最后活动(秒)。llm_profile：任务 planner/worker 用的配置名，(激活配置)=跟随全局激活。",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				end := lastAct[t.ExpID]
				if live := s.engine.LastActivity(t.ID); live > end {
					end = live
				}
				dur := int64(0)
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(激活配置)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(已删除)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// orchestration agent can pick one for spawn_task's llm_profile. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"列出可用的 LLM 配置(profile)：id、名称、模型、格式、是否为当前激活配置。用 id 给 spawn_task 的 llm_profile_id 参数指定子任务专属 LLM（如侦察用便宜模型、利用用强模型）。不含 API Key。",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"新建一个子任务并启动探索引擎，返回 task_id。用于把一件事(如一道题/一个目标)派成独立任务。parent_ref 可选：填当前编排关联的父任务 id 做父子关联。",
		objSchema(map[string]any{
			"description":            strParam("任务描述(简短标题)"),
			"goal":                   strParam("任务目标(要达成什么)"),
			"parent_ref":             strParam("可选：父任务 id(做父子关联)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("可选：只读继承的来源任务 id 列表(最多 %d 个)。子任务可只读引用这些任务已探明的资产/结论作为起点；与 parent_ref 的纯父子指针不同，这是内容继承。", db.MaxTaskSourceCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "可选：指定本子任务 planner/worker 用的 LLM 配置 id(见 list_llm_profiles)；留空则继承父任务、再回退全局激活配置"},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "可选：任务级超时(秒)。到点后触发优雅收尾并进入 timeout 终态；留空或 0 = 不限时"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "可选：planner 心跳触发间隔(秒)。距上轮规划结束/任务开始满该值且期间无触发 → 触发一轮规划(兜底死锁 + 唤醒去监督飞行中的 worker)。留空或 0 = 默认 600(10min)；"},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "可选：对于简单任务可开启，创建时直接下发一条种子意图(内容=描述+目标)让 worker 免等首轮 planner 直接开跑测试；默认 false(走标准先规划再执行)。"},
		}, "description", "goal"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "未命名任务"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal 为必填"), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			// 只读继承来源任务：数量上限 + 每个 id 有效/去重/存在，校验规则与 HTTP 建任务一致。
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("关联任务最多选择 %d 个", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("关联任务 id 无效或重复"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("关联任务 #%d 不存在", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			// Shared inherited task spawning (preserves ParentRef, SourceTaskIDs, CompanyIDs,
			// LLMProfileIDs, ProgramProfile/RPS, CapabilityLevel, StealthMode).
			var explicitLLMs []int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM 配置 #%d 不存在或未设置 API Key", id)), nil
				}
				explicitLLMs = []int64{id}
			}
			var parentID int64
			if strings.TrimSpace(a.ParentRef) != "" {
				parentID, _ = strconv.ParseInt(strings.TrimSpace(a.ParentRef), 10, 64)
			}
			t, err := s.spawnInheritedTask(parentID, inheritedTaskOpts{
				Description:          a.Description,
				Goal:                 a.Goal,
				ParentRefOverride:    strings.TrimSpace(a.ParentRef),
				SourceTaskIDs:        sourceIDs,
				LLMProfileIDs:        explicitLLMs,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
				SeedFirstIntent:      a.SeedFirstIntent,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
		})
}

type inheritedTaskOpts struct {
	Name                 string
	Description          string
	Goal                 string
	ParentRefOverride    string
	CompanyID            *int64
	SourceTaskIDs        []int64
	LLMProfileIDs        []int64
	TimeoutSeconds       int
	PlanHeartbeatSeconds int
	SeedText             string
	SeedFirstIntent      bool
}

func (s *Server) spawnInheritedTask(parentTaskID int64, opts inheritedTaskOpts) (*Task, error) {
	if s == nil || s.m == nil {
		return nil, fmt.Errorf("server manager unavailable")
	}
	parentRef := strings.TrimSpace(opts.ParentRefOverride)
	if parentRef == "" && parentTaskID > 0 {
		parentRef = strconv.FormatInt(parentTaskID, 10)
	}
	var parentTask *Task
	if parentRef != "" {
		if pt, ok := s.m.Task(parentRef); ok {
			parentTask = pt
		}
	}

	seenSrc := map[int64]bool{}
	var srcIDs []int64
	addSrc := func(id int64) {
		if id > 0 && !seenSrc[id] && len(srcIDs) < db.MaxTaskSourceCount {
			seenSrc[id] = true
			srcIDs = append(srcIDs, id)
		}
	}
	for _, id := range opts.SourceTaskIDs {
		addSrc(id)
	}
	if parentTaskID > 0 {
		addSrc(parentTaskID)
	}
	if parentTask != nil {
		for _, sid := range parentTask.SourceTaskIDs {
			addSrc(sid)
		}
	}

	seenComp := map[int64]bool{}
	var compIDs []int64
	addComp := func(id int64) {
		if id > 0 && !seenComp[id] {
			seenComp[id] = true
			compIDs = append(compIDs, id)
		}
	}
	if opts.CompanyID != nil {
		addComp(*opts.CompanyID)
	}
	if parentTask != nil {
		for _, cid := range parentTask.CompanyIDs {
			addComp(cid)
		}
	}

	llmIDs := append([]int64(nil), opts.LLMProfileIDs...)
	if len(llmIDs) == 0 && parentTask != nil {
		if len(parentTask.LLMProfileIDs) > 0 {
			llmIDs = append(llmIDs, parentTask.LLMProfileIDs...)
		} else if parentTask.LLMProfileID != nil {
			llmIDs = []int64{*parentTask.LLMProfileID}
		}
	}

	var capLevel int
	var stealthMode string
	var capOverrides *db.CapabilityOverrides
	if parentTask != nil {
		capLevel = parentTask.CapabilityLevel
		stealthMode = parentTask.StealthMode
		capOverrides = parentTask.CapabilityOverrides
	}

	var progProf *db.ProgramProfile
	if s.m.pg != nil && parentTaskID > 0 {
		if pp, found, err := s.m.pg.GetTaskProgramProfile(strconv.FormatInt(parentTaskID, 10)); err == nil && found && pp != nil && !pp.IsZero() {
			progProf = pp
		}
	}

	t, err := s.m.CreateTaskWithOptions(opts.Description, opts.Goal, db.TaskCreateOptions{
		Name:                 opts.Name,
		SourceTaskIDs:        srcIDs,
		CompanyIDs:           compIDs,
		LLMProfileIDs:        llmIDs,
		TimeoutSeconds:       opts.TimeoutSeconds,
		PlanHeartbeatSeconds: opts.PlanHeartbeatSeconds,
		ProgramProfile:       progProf,
		CapabilityLevel:      capLevel,
		CapabilityOverrides:  capOverrides,
		StealthMode:          stealthMode,
	})
	if err != nil {
		return nil, err
	}
	childID, _ := strconv.ParseInt(t.ID, 10, 64)
	if parentRef != "" {
		t.ParentRef = parentRef
		if childID > 0 && s.m.PG() != nil {
			_ = s.m.PG().SetParentRef(childID, parentRef)
		}
	}
	if progProf != nil && !progProf.IsZero() && childID > 0 {
		agent.RegisterTaskProgramProfile(childID, progProf)
		agent.ConfigureProgramRPS(childID, progProf.RPS)
	}
	seedText := strings.TrimSpace(opts.SeedText)
	if seedText == "" {
		seedText = opts.Description + " " + opts.Goal
	} else {
		seedText = seedText + " " + opts.Description
	}
	if s.engine != nil {
		s.launchTask(t, seedText, opts.SeedFirstIntent)
	}
	return t, nil
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "暂停指定任务(停止其 planner/worker 循环)。",
		objSchema(map[string]any{"task_id": strParam("要暂停的任务 id")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task 不存在: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "读指定任务的探索图总览(同 graph_overview：资产计数/frontier/发现/覆盖等)，用 task_id 指定任务。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "读指定任务的确认漏洞(含 flag/PoC；每条带 id/task_id/intent_id/vulnclass/severity/摘要/状态)，用 task_id 指定任务。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "给指定任务注入战略提示(该任务的 planner 下轮生成意图时会读到)。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（返回 ids 数组，与 hints 等长同序，失败项 id=0）；单条则省略 hints 直接给顶层 text。",
		objSchema(map[string]any{
			"task_id":      strParam("任务 id"),
			"hints":        map[string]any{"type": "array", "description": "【优先用这个】提示数组，每个元素字段同顶层（text/asset_ids/traffic_refs）。", "items": objSchema(map[string]any{"text": strParam("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()})},
			"text":         strParam("[单条] 提示内容"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个；该任务内的资产 id）"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"看指定任务里某个 work(意图)的执行过程：get_task_worker_trace(task_id, intent_id) 看步骤摘要；再带 step_ids=[...] 取那几步完整内容(一次最多 5 个,多传只返回前 5 个)。",
		objSchema(map[string]any{
			"task_id":   strParam("任务 id"),
			"intent_id": map[string]any{"type": "integer", "description": "意图 id(该任务里的 work)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "可选：要取完整内容的步骤 id(一次最多 5 个,多传只返回前 5 个,其余在 omitted_step_ids 里列出)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "列出指定任务里跑过哪些 work(意图) + 各自步数，用于发现哪些 work 值得翻看(再用 get_task_worker_trace)。",
		objSchema(map[string]any{"task_id": strParam("任务 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "在指定任务里按关键字搜索所有 work 的执行过程(返回命中步骤摘要 + intent_id)。",
		objSchema(map[string]any{"task_id": strParam("任务 id"), "q": strParam("搜索关键字")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"读指定任务里某个探索图节点的完整内容(发现/事实/意图/目标：摘要 + 详情/证据/PoC)。id 为探索节点 id(如 report_finding 返回、或 list_task_findings 里的 id)。写漏洞报告前用它取该漏洞的完整证据。",
		objSchema(map[string]any{
			"task_id": strParam("任务 id"),
			"id":      map[string]any{"type": "integer", "description": "探索图节点 id(非资产 id)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// finding_id is the id report_finding returned ("finding recorded: <id>", the
// finding node id). The write (SetFindingReportByNodeID) is keyed by node_id and
// task-agnostic, so this host tool needs no task_id / exploration store.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"为已登记的漏洞写入/更新【详细报告正文】(Markdown 正文直接从 ## Executive Summary / ## 漏洞概述 开始，止步于 Remediation Guidance / 修复建议；严禁在正文写入评分卡表/内部标记/root_cause_key/原始证据堆砌)。平台与分诊元数据请通过本工具的结构化参数单独传入。finding_id 传 report_finding 返回的 id。",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "目标漏洞 id(report_finding 返回的 finding_node_id 或 finding_id)"},
			"report":           strParam("干净的 8 节通用渗透测试/赏金报告正文（Markdown，EN 从 `## Executive Summary` 开始，ZH 从 `## 漏洞概述` 开始）"),
			"evidence_version": map[string]any{"type": "integer", "description": "get_finding_traffic 返回的证据 version；用于防止报告覆盖新的证据变更"},
			"report_lang":      strParam("报告语言（en 或 zh；应与任务 ProgramProfile.report_language 一致）"),
			"title":            strParam("规范化的漏洞提交标题"),
			"severity":         strParam("按平台标尺校准后的内部严重度（critical|high|medium|low|info）"),
			"taxonomy_entry":   strParam("严格匹配的平台分类 / Bugcrowd VRT 条目，如 Broken Access Control > IDOR"),
			"vulnerable_part":  strParam("平台受影响组件位置（如 API Endpoint / Parameter / Header / Mobile IPC）"),
			"cvss_vector":      strParam("FIRST CVSS v3.1 向量，如 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"),
			"cwe_id":           strParam("CWE 编号，如 CWE-639"),
			"metric_rationale": strParam("CVSS/VRT 评分依据（将保存在平台外置助手面板中，不混入对外正文）"),
			"target_endpoint":  strParam("受影响 URL / 组件 / 路由"),
			"http_method":      strParam("HTTP 方法或传输方式（GET/POST/PUT/GraphQL/Intent 等）"),
			"parameter":        strParam("攻击者可控参数或入口名"),
			"preconditions":    strParam("所需前置权限与环境条件（如 None (unauthenticated) / Low-privileged user account）"),
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
				ReportLang      string          `json:"report_lang"`
				Title           string          `json:"title"`
				Severity        string          `json:"severity"`
				TaxonomyEntry   string          `json:"taxonomy_entry"`
				VulnerablePart  string          `json:"vulnerable_part"`
				CVSSVector      string          `json:"cvss_vector"`
				CWEID           string          `json:"cwe_id"`
				MetricRationale string          `json:"metric_rationale"`
				TargetEndpoint  string          `json:"target_endpoint"`
				HTTPMethod      string          `json:"http_method"`
				Parameter       string          `json:"parameter"`
				Preconditions   string          `json:"preconditions"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("参数 JSON 无效: %v", err)), nil
			}
			nodeID := parseProfileID(a.FindingID) // 复用「数字或数字字符串」解析
			if nodeID <= 0 {
				return actool.Errorf("finding_id 无效"), nil
			}
			f, ferr := s.m.pg.GetFindingByIDOrNodeID(ctx, nodeID)
			if ferr != nil {
				return actool.Errorf(fmt.Sprintf("读取漏洞记录失败: %v", ferr)), nil
			}
			if f == nil {
				return actool.Errorf(fmt.Sprintf("未找到 finding_id=%d 对应的漏洞记录(先用 report_finding 登记)", nodeID)), nil
			}
			var pp *db.ProgramProfile
			var artNames map[int64]string
			if f.TaskID != nil && *f.TaskID > 0 {
				taskIDStr := strconv.FormatInt(*f.TaskID, 10)
				artNames = s.reportArtifactNames(taskIDStr)
				profile, found, perr := s.m.pg.GetTaskProgramProfile(taskIDStr)
				if perr != nil {
					return actool.Errorf(fmt.Sprintf("读取任务 ProgramProfile 失败: %v", perr)), nil
				}
				if found && profile != nil && (!profile.IsZero() || profile.StrictTaxonomy) {
					pp = profile
				}
			}
			if pp == nil && (config.Snapshot().StrictTaxonomy || config.Snapshot().Config.StrictTaxonomy) {
				pp = &db.ProgramProfile{StrictTaxonomy: true}
			}
			cleanReport := db.SanitizeReportBody(a.Report, artNames)
			lang := report.ResolveLang(a.ReportLang, pp, f)
			vec := db.ExtractCVSS31Vector(a.CVSSVector)
			if strings.TrimSpace(a.CVSSVector) != "" && vec == "" {
				return actool.Errorf("cvss_vector 格式无效，请提供标准 CVSS:3.1/... 向量"), nil
			}
			var cvssScore float64
			platformName := ""
			if pp != nil {
				platformName = pp.Platform
			}
			if vec != "" {
				res, cerr := db.ParseAndScoreCVSS31(vec, platformName)
				if cerr != nil {
					return actool.Errorf(fmt.Sprintf("cvss_vector 解析失败: %v", cerr)), nil
				}
				if res != nil {
					cvssScore = res.Score
				}
			}
			sev := strings.ToLower(strings.TrimSpace(a.Severity))
			if sev != "" {
				switch sev {
				case "exceptional", "critical", "high", "medium", "low", "info":
				default:
					return actool.Errorf(fmt.Sprintf("severity 无效 %q（允许 exceptional/critical/high/medium/low/info）", a.Severity)), nil
				}
			}
			meta := db.ReportStructuredMeta{
				Title:           strings.TrimSpace(a.Title),
				Severity:        sev,
				TaxonomyEntry:   strings.TrimSpace(a.TaxonomyEntry),
				VulnerablePart:  strings.TrimSpace(a.VulnerablePart),
				CVSSVector:      vec,
				CWEID:           strings.TrimSpace(a.CWEID),
				MetricRationale: strings.TrimSpace(a.MetricRationale),
				TargetEndpoint:  strings.TrimSpace(a.TargetEndpoint),
				HTTPMethod:      strings.TrimSpace(a.HTTPMethod),
				Parameter:       strings.TrimSpace(a.Parameter),
				Preconditions:   strings.TrimSpace(a.Preconditions),
				ReportLang:      lang,
			}
			if issues := db.ValidateUniversalTriageReport(pp, cleanReport, lang, &meta, f); len(issues) > 0 {
				return actool.Errorf("报告未通过结构化质量/语言/平台规范校验，请修正后重新调用 update_finding_report：\n- " + strings.Join(issues, "\n- ")), nil
			}
			var updatedRows int64
			txErr := s.m.pg.WithFindingEvidenceTx(ctx, f.ID, func(tx *sql.Tx) error {
				if err := db.LockFindingEvidenceTx(tx, f.ID, a.EvidenceVersion); err != nil {
					return err
				}
				res, err := tx.ExecContext(ctx, `UPDATE findings SET
					report                  = $2,
					report_evidence_version = COALESCE($3::bigint, CASE WHEN evidence_version=0 THEN 0 ELSE -1 END),
					name                    = CASE WHEN $4  <> '' THEN $4  ELSE name END,
					severity                = CASE WHEN $5  <> '' THEN $5  ELSE severity END,
					cvss_vector             = CASE WHEN $6  <> '' THEN $6  ELSE cvss_vector END,
					cvss_score              = CASE WHEN $7  >  0  THEN $7  ELSE cvss_score END,
					cwe_id                  = CASE WHEN $8  <> '' THEN $8  ELSE cwe_id END,
					taxonomy_entry          = CASE WHEN $9  <> '' THEN $9  ELSE taxonomy_entry END,
					target_endpoint         = CASE WHEN $10 <> '' THEN $10 ELSE target_endpoint END,
					http_method             = CASE WHEN $11 <> '' THEN $11 ELSE http_method END,
					parameter               = CASE WHEN $12 <> '' THEN $12 ELSE parameter END,
					vulnerable_part         = CASE WHEN $13 <> '' THEN $13 ELSE vulnerable_part END,
					preconditions           = CASE WHEN $14 <> '' THEN $14 ELSE preconditions END,
					triage_reason           = CASE WHEN $15 <> '' THEN $15 ELSE triage_reason END,
					report_lang             = CASE WHEN $16 <> '' THEN $16 ELSE report_lang END
				WHERE id = $1`,
					f.ID,
					cleanReport,
					a.EvidenceVersion,
					meta.Title,
					meta.Severity,
					meta.CVSSVector,
					cvssScore,
					meta.CWEID,
					meta.TaxonomyEntry,
					meta.TargetEndpoint,
					meta.HTTPMethod,
					meta.Parameter,
					meta.VulnerablePart,
					meta.Preconditions,
					meta.MetricRationale,
					lang,
				)
				if err != nil {
					return err
				}
				updatedRows, err = res.RowsAffected()
				if err != nil {
					return err
				}
				if updatedRows == 0 {
					return nil
				}
				if f.NodeID != nil && *f.NodeID > 0 && (meta.Title != "" || meta.Severity != "") {
					if _, err := tx.ExecContext(ctx, `UPDATE exploration_nodes
						SET payload = payload
							|| CASE WHEN $2 <> '' THEN jsonb_build_object('name', $2::text) ELSE '{}'::jsonb END
							|| CASE WHEN $3 <> '' THEN jsonb_build_object('severity', $3::text) ELSE '{}'::jsonb END
						WHERE id = $1`, *f.NodeID, meta.Title, meta.Severity); err != nil {
						return err
					}
				}
				return nil
			})
			if txErr != nil {
				return actool.Errorf(txErr.Error()), nil
			}
			if updatedRows == 0 {
				return actool.Errorf(fmt.Sprintf("未找到 finding_id=%d 对应的漏洞记录(先用 report_finding 登记)", nodeID)), nil
			}
			return actool.Text(fmt.Sprintf("finding %d report updated (lang=%s, %d chars)", nodeID, lang, len(cleanReport))), nil
		})
}

// deriveTaskStatus mirrors listTasks' status derivation for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

const orchestrationMigrationLockKey int64 = 7337741011

func (s *Server) withOrchestrationMigrationLock(ctx context.Context, fn func() error) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	conn, err := s.m.pg.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, orchestrationMigrationLockKey); err != nil {
		return fmt.Errorf("orchestration migration advisory lock: %w", err)
	}
	defer func() {
		if _, uerr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, orchestrationMigrationLockKey); uerr != nil {
			log.Printf("[migration] orchestration advisory unlock failed: %v", uerr)
		}
	}()
	return fn()
}

// orchestrationToolSeeds seeds the cross-task tools into the tools table so they
// are bindable per-agent (default: bound to nobody — opt-in for orchestration
// agents). First-insert only, like the traffic seeds.
func (s *Server) seedOrchestrationTools() {
	if err := s.withOrchestrationMigrationLock(s.ctx, func() error {
		// task-op + platform tools default-bind to the built-in Auto agent (它天生用来
		// 操作平台)。SeedTool 首插入生效;老库已 seed 的行由 seedAutoDefaultBindings 补绑。
		autoAgents, _ := json.Marshal([]string{"auto"})
		for _, t := range s.orchestrationTools() {
			schema, _ := json.Marshal(t.InputSchema())
			bindings := autoAgents
			if t.Name() == "bind_finding_traffic" {
				bindings = json.RawMessage(`["reporter"]`)
			}
			if err := s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings); err != nil {
				log.Printf("[tools] seed orchestration tool %s failed: %v", t.Name(), err)
			}
		}
		for _, t := range s.platformTools() {
			schema, _ := json.Marshal(t.InputSchema())
			if err := s.m.PG().SeedTool(t.Name(), t.Description(), schema, autoAgents); err != nil {
				log.Printf("[tools] seed platform tool %s failed: %v", t.Name(), err)
			}
		}
		s.refreshBuiltinToolSchemas()
		s.seedAutoDefaultBindings()
		s.seedPlannerDefaultBindings()
		s.seedPlannerListAssetsBinding()
		s.seedCompanyScopeRebind()
		s.seedWorkerReadToolsUnbind() // list_facts/list_companies/list_worker_traces 从 worker 默认解绑(一次性)
		s.seedWorkerReadbackRebind()  // 修复旧迁移误删：把 search_all_worker_traces/get_worker_trace/node_detail 补绑回 worker(一次性)
		s.seedAutoReportFindingBinding()
		s.unbindGoalMetDefault()
		s.reseedGoalsPrompt()             // goals 提示词加入「抽操作约束」步 → 旧库追加一版新默认(一次性)
		s.reseedMainAgentPrompt()         // mainagent 提示词加入「目标达成后 add_intent 反问是否建目标」(一次性)
		s.reseedPlannerPrompt()           // planner 提示词:重写「0 意图」正当理由 + 加量化验收核对(一次性)
		s.reseedWorkerPrompt()            // worker 提示词:加否定结论证据门槛(一次性)
		s.seedSpecialistToolBindings()    // 补齐 5 个 CRS 专家及其新增工具（含 web_rscan）在已有 DB 上的绑定(一次性)
		s.reseedSpecialistPrompts()       // 刷齐 5 个 CRS 专家提示词到最新代码默认(一次性)
		s.seedReporterAgent()             // 预置「报告撰写」agent + 工具绑定 + finding 触发器(一次性)
		s.upgradeReporterTriggerMessage() // 老库补迁移:让 reporter 回传 evidence_version(一次性)
		s.seedFindingTrafficTools()       // 增加可选证据参数及只读证据工具，保留用户配置
		s.seedFindingWorkflowTools()
		s.seedFindingAuditTools()             // 补齐 audit_finding / triage_finding 及 reporter 技能可见性(一次性)
		s.seedTaxonomyLookupTool()            // 补齐 lookup_platform_taxonomy 工具与绑定(一次性)
		s.seedSpecialistMaxDepthBindings()    // 补齐专家跨领域工具集与最大深度能力绑定(一次性)
		s.seedSpecialistChainUpgradeV3()      // 补齐多跳链式非破坏验证器 forge_verify_chain_pov 绑定(一次性)
		s.seedSpecialistFullDepthV4()         // 补齐 D1-D5 跨域补丁/云/K8s/Android 工具集与 patch_resolve_upstream_diff 绑定(一次性)
		s.seedAndroidLabToolsV5()             // 补齐 M1-M5 Android AVD 靶机与动态测试工具集绑定(一次性)
		s.seedDeepSkillsAndPattV6()           // 补齐 PayloadsAllTheThings 工具集与深度技能绑定(一次性)
		s.seedBypassAndCrafterV7()            // 补齐 worker_bypass / worker_payload_crafter 工具集与联动绑定(一次性)
		s.seedAllAgentsMaxDepthV8()           // 全量对齐 17 个内置 agent 的工具/技能/默认提示词至最大深度(一次性)
		s.seedUpgradedAgentToolBindings()     // 补齐 pentest / retester / web_burp_send_websocket 升级库绑定(一次性)
		s.reseedBypassCrafterChainPromptsV6() // 刷齐 bypass / payload_crafter / exploit_architect 深度闭合与链接提示词(一次性)
		s.seedChainingSpecialistV9()          // 补齐 worker_chaining 工具/技能/提示词及全量专家对齐(一次性)
		s.seedExtensionSpecialistV10()        // 补齐 worker_extension 工具/技能/提示词与浏览器扩展能力(一次性)
		return nil
	}); err != nil {
		log.Printf("[migration] orchestration startup migrations failed: %v", err)
	}
	InvalidateAssemblySnapshot()
}

// refreshBuiltinToolSchemas propagates code schema/description changes on the
// orchestration + platform tools into already-seeded rows ONCE per version flag —
// SeedTool is first-insert-only, so a new param (e.g. spawn_task 的 llm_profile) never
// reaches an old DB otherwise. Preserves each tool's agent binding + enabled flag.
// Bump the flag whenever these tools' schemas/descriptions change in code.
func (s *Server) refreshBuiltinToolSchemas() {
	const flag = "tool_schema_refresh_v20_all_builtin"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	tools := append(s.orchestrationTools(), s.platformTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
			ok = false
		}
	}
	for _, sd := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
			ok = false
		}
	}
	if !ok {
		return
	}
	if err := s.m.pg.SetSetting(flag, "true"); err != nil {
		log.Printf("[tools] set %s flag failed: %v", flag, err)
		return
	}
	log.Printf("[tools] 已刷新全部 builtin/orchestration/platform 工具 schema 到代码默认(一次性)")
}

// seedUpgradedAgentToolBindings ensures upgraded DBs receive newly added pentest,
// retester, and web_burp_send_websocket bindings without clobbering user customizations.
func (s *Server) seedUpgradedAgentToolBindings() {
	const flag = "agent_tool_bindings_backfill_v9_final_closure"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	byAgent := map[string][]string{}
	for _, sd := range agent.BuiltinToolSeeds() {
		if sd.Key == "web_burp_send_websocket" || containsStr(sd.Agents, "pentest") || containsStr(sd.Agents, "retester") {
			schema, _ := json.Marshal(sd.Schema)
			agentsJSON, _ := json.Marshal(sd.Agents)
			if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agentsJSON); err != nil {
				log.Printf("[tools] seed %s failed: %v", sd.Key, err)
				ok = false
			}
			for _, ag := range sd.Agents {
				if ag == "pentest" || ag == "retester" || sd.Key == "web_burp_send_websocket" {
					byAgent[ag] = append(byAgent[ag], sd.Key)
				}
			}
		}
	}
	for ag, keys := range byAgent {
		if err := s.m.pg.AddAgentToToolBinding(ag, keys); err != nil {
			log.Printf("[tools] bind %s upgraded tools failed: %v", ag, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

func containsStr(list []string, target string) bool {
	for _, s := range list {
		if s == target {
			return true
		}
	}
	return false
}

// unbindGoalMetDefault removes goal_met's default "planner" binding ONCE (guarded by
// a settings flag), so existing DBs match the new default of NO agent. goal_met bypasses
// per-goal prove_goal to declare the whole task done — powerful/risky and redundant with
// the prove_goal→auto-complete path — so it ships unbound; users can re-bind it per agent
// in the UI. A user's own binding to another agent is untouched (we only strip planner).
func (s *Server) unbindGoalMetDefault() {
	const flag = "goal_met_unbind_default_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("planner", "goal_met"); err != nil {
		log.Printf("[tools] goal_met 解绑 planner 失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedGoalsPrompt 把 goals 目标拆解器的提示词刷成【当前代码默认】——因为默认正文新增了
// 「先抽操作约束(set_constraints)再拆目标」这一步,而 SeedPromptIfEmpty 首插入only,旧库
// 已有的 version 1 收不到这步。这里用版本管理【追加一个新版本】并切过去(ResetPromptToDefault),
// 旧的版本仍保留在历史里,用户若自定义过可从版本记录找回。settings flag 守卫 → 只做一次;
// 以后默认再变就 bump 这个 flag。全新库无需处理(SeedPromptIfEmpty 已 seed 最新默认)。
func (s *Server) reseedGoalsPrompt() {
	const flag = "goals_prompt_constraint_step_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := s.m.pg.GetAgentByKey("goals")
	if err != nil {
		log.Printf("[prompts] 查询 goals agent 失败: %v", err)
		return
	}
	if a == nil {
		_ = s.m.pg.SetSetting(flag, "true")
		return // 全新库尚未建 agent 行时,seedPrompts 会直接 seed 最新默认,无需此迁移
	}
	tmpl := agent.BuiltinPromptSeeds()["goals"]
	if tmpl == "" {
		return
	}
	// 全新库 seedPrompts 已 seed 最新默认 → 当前版本已等于代码默认,不必再追加重复版本。
	if cur, cerr := s.m.pg.CurrentPrompt(a.ID); cerr != nil {
		log.Printf("[prompts] 读取 goals 当前提示词失败: %v", cerr)
		return
	} else if cur != tmpl {
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] goals 提示词重刷为新默认失败: %v", err)
			return
		}
		log.Printf("[prompts] goals 提示词已追加新默认版本(加入抽操作约束步,一次性)")
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedMainAgentPrompt 把 mainagent 提示词刷成【当前代码默认】——默认正文新增了「目标全部
// 达成后 add_intent 直投意图时,反问人是否登记为正式目标」这段引导,而 SeedPromptIfEmpty 首插入
// only,旧库已有版本收不到。用版本管理【追加一个新版本】并切过去(ResetPromptToDefault),旧版本仍
// 保留在历史里,用户若自定义过可从版本记录找回。settings flag 守卫 → 只做一次。全新库无需处理
// (SeedPromptIfEmpty 已 seed 最新默认)。与 reseedGoalsPrompt 完全同构。
func (s *Server) reseedMainAgentPrompt() {
	const flag = "mainagent_prompt_goalless_intent_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := s.m.pg.GetAgentByKey("mainagent")
	if err != nil {
		log.Printf("[prompts] 查询 mainagent agent 失败: %v", err)
		return
	}
	if a == nil {
		_ = s.m.pg.SetSetting(flag, "true")
		return // 全新库尚未建 agent 行时,seedPrompts 会直接 seed 最新默认,无需此迁移
	}
	tmpl := agent.BuiltinPromptSeeds()["mainagent"]
	if tmpl == "" {
		return
	}
	// 全新库 seedPrompts 已 seed 最新默认 → 当前版本已等于代码默认,不必再追加重复版本。
	if cur, cerr := s.m.pg.CurrentPrompt(a.ID); cerr != nil {
		log.Printf("[prompts] 读取 mainagent 当前提示词失败: %v", cerr)
		return
	} else if cur != tmpl {
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] mainagent 提示词重刷为新默认失败: %v", err)
			return
		}
		log.Printf("[prompts] mainagent 提示词已追加新默认版本(加入目标达成后反问建目标,一次性)")
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedPlannerPrompt 把 planner 提示词刷成【当前代码默认】——默认正文做了精简重构,并把「克制」降级为
// 仅去重、新增「深度优先于覆盖度」「硬底线:目标未达成且无在跑意图必须产出」、给否定结论复核加上界。
// 每次默认有实质变更就 bump 下面的 flag(当前 v2)让存量旧库再刷一次。SeedPromptIfEmpty 首插入only,旧库已有版本收不到,故用版本管理
// 【追加一个新版本】并切过去(ResetPromptToDefault),旧版本仍保留在历史里,用户若自定义过可从版本记录
// 找回。settings flag 守卫 → 只做一次。全新库无需处理(SeedPromptIfEmpty 已 seed 最新默认)。与
// reseedGoalsPrompt 完全同构。
func (s *Server) reseedPlannerPrompt() {
	const flag = "planner_prompt_mode_v6_bypass_crafter"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := s.m.pg.GetAgentByKey("planner")
	if err != nil {
		log.Printf("[prompts] 查询 planner agent 失败: %v", err)
		return
	}
	if a == nil {
		_ = s.m.pg.SetSetting(flag, "true")
		return // 全新库尚未建 agent 行时,seedPrompts 会直接 seed 最新默认,无需此迁移
	}
	tmpl := agent.BuiltinPromptSeeds()["planner"]
	if tmpl == "" {
		return
	}
	// 全新库 seedPrompts 已 seed 最新默认 → 当前版本已等于代码默认,不必再追加重复版本。
	if cur, cerr := s.m.pg.CurrentPrompt(a.ID); cerr != nil {
		log.Printf("[prompts] 读取 planner 当前提示词失败: %v", cerr)
		return
	} else if cur != tmpl {
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] planner 提示词重刷为新默认失败: %v", err)
			return
		}
		log.Printf("[prompts] planner 提示词已追加新默认版本(精简重构+克制降级去重+深度优先+否定复核上界,一次性)")
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// reseedWorkerPrompt 把 worker 提示词刷成【当前代码默认】——默认正文 record_fact 段删掉了「否定类结论
// 写观察+试探性读法」整句、并把 confidence(observed/inferred)与「是否穷尽本意图手段」解耦(这些易误导规划者),
// 同时把 facts 数组分条收紧为「彼此完全独立、无法归并」的极少数例外。bump flag 至 v3 让存量旧库再刷一次。
// SeedPromptIfEmpty 首插入only,旧库已有版本收不到,故用版本管理【追加一个新版本】并切过去,旧版本仍保留在历史里可找回。
// settings flag 守卫 → 只做一次。全新库无需处理。与 reseedGoalsPrompt 完全同构。
func (s *Server) reseedWorkerPrompt() {
	const flag = "worker_prompt_mode_v6"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	a, err := s.m.pg.GetAgentByKey("worker")
	if err != nil {
		log.Printf("[prompts] 查询 worker agent 失败: %v", err)
		return
	}
	if a == nil {
		_ = s.m.pg.SetSetting(flag, "true")
		return // 全新库尚未建 agent 行时,seedPrompts 会直接 seed 最新默认,无需此迁移
	}
	tmpl := agent.BuiltinPromptSeeds()["worker"]
	if tmpl == "" {
		return
	}
	// 全新库 seedPrompts 已 seed 最新默认 → 当前版本已等于代码默认,不必再追加重复版本。
	if cur, cerr := s.m.pg.CurrentPrompt(a.ID); cerr != nil {
		log.Printf("[prompts] 读取 worker 当前提示词失败: %v", cerr)
		return
	} else if cur != tmpl {
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] worker 提示词重刷为新默认失败: %v", err)
			return
		}
		log.Printf("[prompts] worker 提示词已追加新默认版本(查上下文段收敛为 list_assets/list_findings,去掉 list_facts/node_detail/asset_neighbors,一次性)")
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedSpecialistToolBindings backfills the 5 CRS specialist agent bindings and newly
// added tools (including web_rscan) onto existing databases once. Fresh databases already
// receive these from BuiltinToolSeeds(), while existing DBs otherwise keep old bindings.
func (s *Server) seedSpecialistToolBindings() {
	const flag = "crs_specialist_bindings_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	for agentKey, toolKeys := range agent.SpecialistToolKeys() {
		if err := s.m.pg.AddAgentToToolBinding(agentKey, toolKeys); err != nil {
			log.Printf("[tools] 补绑专家 %s 工具失败: %v", agentKey, err)
			ok = false
		}
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"web_rscan",
		"blackboard_bridge_chains",
		"cloud_audit_surface",
		"k8s_surface_audit",
		"mobile_apk_audit",
		"mobile_frida_hook",
		"mobile_device_manage",
		"mobile_dynamic_crawl_and_fuzz",
		"cli_run_adapted",
		"infra_middleware_audit",
		"business_invariant_fuzz",
		"llm_app_audit",
		"smart_contract_audit",
		"payment_security_audit",
		"miniapp_unpack",
	}); err != nil {
		log.Printf("[tools] 补绑 worker P7-P9 工具失败: %v", err)
		ok = false
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"blackboard_bridge_chains"}); err != nil {
		log.Printf("[tools] 补绑 planner blackboard_bridge_chains 失败: %v", err)
		ok = false
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// reseedSpecialistPrompts syncs the 5 CRS specialist prompt bodies to the latest code
// defaults once, preserving version history in agent_prompts.
func (s *Server) reseedSpecialistPrompts() {
	const flag = "crs_specialist_prompts_v5_bypass_crafter"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	seeds := agent.BuiltinPromptSeeds()
	for _, key := range []string{
		"worker_recon",
		"worker_static_research",
		"worker_fuzzer",
		"worker_debugger_triage",
		"worker_bypass",
		"worker_payload_crafter",
		"worker_exploit_architect",
	} {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil {
			log.Printf("[prompts] 查询 %s 失败: %v", key, err)
			ok = false
			continue
		}
		if a == nil {
			continue
		}
		tmpl := seeds[key]
		if tmpl == "" {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] %s 提示词重刷失败: %v", key, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// reseedBypassCrafterChainPromptsV6 refreshes worker_bypass, worker_payload_crafter, and
// worker_exploit_architect default prompts once when upgraded with closed-loop negative
// memory, constraint-aware synthesis, and N-hop chain PoV variable piping.
func (s *Server) reseedBypassCrafterChainPromptsV6() {
	const flag = "crs_specialist_prompts_v6_bypass_crafter_chain"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	seeds := agent.BuiltinPromptSeeds()
	for _, key := range agent.SpecialistAgentKeys() {
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil {
			log.Printf("[prompts] 查询 %s 失败: %v", key, err)
			ok = false
			continue
		}
		if a == nil {
			continue
		}
		tmpl := seeds[key]
		if tmpl == "" {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[prompts] %s v6 提示词重刷失败: %v", key, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedChainingSpecialistV9 idempotently synchronizes worker_chaining, planner/bypass/crafter
// updated default prompts, and dynamic tool/skill bindings across all registered specialists.
func (s *Server) seedChainingSpecialistV9() {
	const flag = "crs_chaining_and_zero_hardcoding_v9"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	for _, sd := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(sd.Schema)
		agentsJSON, _ := json.Marshal(sd.Agents)
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agentsJSON); err != nil {
			log.Printf("[v9] seed tool %s failed: %v", sd.Key, err)
			ok = false
		}
	}
	for ak, keys := range agent.SpecialistToolKeys() {
		if err := s.m.pg.AddAgentToToolBinding(ak, keys); err != nil {
			log.Printf("[v9] sync tools for %s failed: %v", ak, err)
			ok = false
		}
	}
	var trafficKeys []string
	for _, tm := range traffic.SeedToolMetas() {
		trafficKeys = append(trafficKeys, tm.Name())
	}
	if len(trafficKeys) > 0 {
		for _, ak := range agent.SpecialistAgentKeys() {
			if err := s.m.pg.AddAgentToToolBinding(ak, trafficKeys); err != nil {
				log.Printf("[v9] bind traffic tools for %s failed: %v", ak, err)
				ok = false
			}
		}
	}
	if _, err := s.m.pg.Exec(`UPDATE agents SET interactive_shell=true WHERE key='worker_chaining'`); err != nil {
		log.Printf("[v9] enable interactive_shell for worker_chaining failed: %v", err)
		ok = false
	}
	if err := s.m.pg.SeedBuiltinSkillVisibility(); err != nil {
		log.Printf("[v9] seed skill visibility failed: %v", err)
		ok = false
	}

	prompts := agent.BuiltinPromptSeeds()
	for _, key := range append([]string{"planner", "pentest", "retester"}, agent.SpecialistAgentKeys()...) {
		tmpl := prompts[key]
		if strings.TrimSpace(tmpl) == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil {
			log.Printf("[v9] lookup agent %s failed: %v", key, err)
			ok = false
			continue
		}
		if a == nil {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[v9] refresh prompt for %s failed: %v", key, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedExtensionSpecialistV10 idempotently seeds worker_extension, ext_* tool bindings,
// traffic tools, interactive_shell, browser-extension-audit skill visibility, and refreshed prompts.
func (s *Server) seedExtensionSpecialistV10() {
	const flag = "crs_extension_auditor_v10"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	for _, sd := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(sd.Schema)
		agentsJSON, _ := json.Marshal(sd.Agents)
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agentsJSON); err != nil {
			log.Printf("[v10] seed tool %s failed: %v", sd.Key, err)
			ok = false
		}
	}
	for ak, keys := range agent.SpecialistToolKeys() {
		if err := s.m.pg.AddAgentToToolBinding(ak, keys); err != nil {
			log.Printf("[v10] sync tools for %s failed: %v", ak, err)
			ok = false
		}
	}
	extKeys := []string{"ext_browser_matrix", "ext_acquire_and_audit", "ext_dynamic_probe", "ext_craft_ipc_fuzz"}
	for _, ak := range []string{"worker", "mainagent", "pentest", "retester", "worker_chaining", "worker_extension"} {
		if err := s.m.pg.AddAgentToToolBinding(ak, extKeys); err != nil {
			log.Printf("[v10] bind ext tools for %s failed: %v", ak, err)
			ok = false
		}
	}
	var trafficKeys []string
	for _, tm := range traffic.SeedToolMetas() {
		trafficKeys = append(trafficKeys, tm.Name())
	}
	if len(trafficKeys) > 0 {
		for _, ak := range agent.SpecialistAgentKeys() {
			if err := s.m.pg.AddAgentToToolBinding(ak, trafficKeys); err != nil {
				log.Printf("[v10] bind traffic tools for %s failed: %v", ak, err)
				ok = false
			}
		}
	}
	if _, err := s.m.pg.Exec(`UPDATE agents SET interactive_shell=true WHERE key='worker_extension'`); err != nil {
		log.Printf("[v10] enable interactive_shell for worker_extension failed: %v", err)
		ok = false
	}
	if err := s.m.pg.SeedBuiltinSkillVisibility(); err != nil {
		log.Printf("[v10] seed skill visibility failed: %v", err)
		ok = false
	}

	prompts := agent.BuiltinPromptSeeds()
	for _, key := range append([]string{"planner", "pentest", "retester"}, agent.SpecialistAgentKeys()...) {
		tmpl := prompts[key]
		if strings.TrimSpace(tmpl) == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil {
			log.Printf("[v10] lookup agent %s failed: %v", key, err)
			ok = false
			continue
		}
		if a == nil {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[v10] refresh prompt for %s failed: %v", key, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// reporterToolCallMessage 必须无条件要求先读一次 get_finding_traffic 再写报告。
// 该工具是只读的、「不依赖捕获开关」,自动绑定关不关都能读到人工绑定的证据。若这里
// 写成「启用自动绑定才读」,默认关闭配置下 reporter 就不会传 evidence_version,
// SetFindingReportVersionByNodeID 便按 legacy 语义写 -1,漏洞详情与 Markdown 导出
// 从此常驻「证据已变更，报告待更新」,而 UI 上没有任何入口能把它清掉。
const reporterToolCallMessage = "上面刚有一个漏洞被 report_finding 登记。请读取返回 JSON 的 finding_id（独立漏洞记录 ID）与 finding_node_id（探索节点 ID），" +
	"先用 get_finding_traffic(finding_id) 读取当前证据清单及其 version（空清单是正常情况，照常写报告）；" +
	"若运行指引启用自动绑定，在读取前先核实并关联本次漏洞的流量。节点详情使用 finding_node_id。" +
	"最后调用 update_finding_report(finding_id=finding_node_id, report, evidence_version=实际读取版本) 保存，" +
	"evidence_version 必须传，否则报告会被永久标记为待更新。不要混用两种编号。"

// 旧版触发消息(0.3.8 及更早)。只有仍与它逐字相同的记录才会被迁移覆盖，用户改过的保持原样。
const reporterToolCallMessageV1 = "上面刚有一个漏洞被 report_finding 登记。请从触发上下文里取出 finding_id" +
	"（工具返回 \"finding recorded: <id>\" 里的数字）与任务 id，按你的职责撰写该漏洞的详细报告，" +
	"最后调用 update_finding_report(finding_id, report) 保存。"

// upgradeReporterTriggerMessage 把老库里仍是默认文案的 reporter 触发消息刷成新版本。
// seedReporterAgent 受 reporter_agent_seed_v1 守卫且只在新建 agent 时写触发器，所以
// 升级上来的库拿不到新文案 —— 工具 schema 由 seedFindingTrafficTools 补齐了
// evidence_version，但没有任何东西告诉 reporter 去用它。一次性，且只覆盖未被改动的文案。
func (s *Server) upgradeReporterTriggerMessage() {
	const flag = "reporter_trigger_evidence_version_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] 读取触发器失败: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV1 {
			continue // 用户改过或不是 finding 触发器，不动。
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] 升级触发消息失败: %v", err)
			return
		}
		log.Printf("[reporter] 触发消息已升级为读取并回传 evidence_version")
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedReporterAgent 预置一个「报告撰写」自定义 agent(builtin=false，可在 UI 编辑/删除)：
// 绑定 update_finding_report + 任务查询工具，并挂一个「report_finding 被调用即触发」的
// 触发器 —— 每登记一个漏洞就唤起它写详细报告。一次性(settings flag 守卫)：用户删掉后不再重建。
// 依赖：orchestration 工具已在本函数上方 SeedTool 入库，故绑定得上。
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		if exist, _ := s.m.pg.GetAgentByKey("reporter"); exist != nil {
			list, lerr := s.m.pg.ListTriggersFor("reporter")
			hasReportTrigger := false
			for _, tr := range list {
				if tr.OnToolCall {
					for _, tn := range tr.ToolNames {
						if tn == "report_finding" {
							hasReportTrigger = true
							break
						}
					}
				}
			}
			if lerr == nil && !hasReportTrigger {
				if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
					AgentKey:        "reporter",
					Enabled:         true,
					OnToolCall:      true,
					ToolNames:       []string{"report_finding"},
					ToolCallMessage: reporterToolCallMessage,
				}); err != nil {
					log.Printf("[reporter] 修复触发器失败: %v", err)
				}
			}
		}
		return
	}

	if exist, err := s.m.pg.GetAgentByKey("reporter"); err != nil {
		log.Printf("[reporter] 检查 agent 失败: %v", err)
		return
	} else if exist != nil {
		_ = s.m.pg.SetSetting(flag, "true")
		return // key 已被占用(用户手建过)——不覆盖
	}
	a, err := s.m.pg.CreateAgent("reporter", "报告撰写",
		"漏洞详细报告撰写：发现漏洞时自动触发，查取证据与执行过程后写 Markdown 报告并回写。")
	if err != nil {
		log.Printf("[reporter] 创建 agent 失败: %v", err)
		return
	}
	ok := true
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.ReporterDefaultPrompt); err != nil {
		log.Printf("[reporter] seed prompt 失败: %v", err)
		ok = false
	}
	// 触发运行策略：parallel + none —— 一漏洞一报告、多个 finding 并发各写各的。
	// merge 必须为 none：否则(默认 all)一波 finding 会被合并成一次运行，并行就没意义。
	// maxParallel=5：同时最多 5 个报告会话，避免瞬时太多 LLM 调用。
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] 设置触发运行策略失败: %v", err)
		ok = false
	}
	// 绑定它需要的工具：写报告 + 读证据/执行过程/态势。
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] 绑定工具失败: %v", err)
		ok = false
	}
	// 触发器：report_finding 被调用即触发（工具返回 "finding recorded: <id>" 带上 finding_id，
	// 任务 id 也在触发消息里）。
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	}); err != nil {
		log.Printf("[reporter] 创建触发器失败: %v", err)
		ok = false
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
		log.Printf("[reporter] 已预置「报告撰写」agent + finding 触发器")
	}
}

// seedAutoReportFindingBinding adds "auto" to report_finding's binding ONCE so
// conversation-context agents can call it without requiring an intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] report_finding 默认绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerDefaultBindings adds "planner" to report_finding's binding ONCE
// (guarded by a settings flag), so existing DBs — whose report_finding row was
// seeded as worker-only — also let the planner record findings. Fresh DBs already
// get it via PlannerTools(); this only backfills without overriding a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] report_finding 默认绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedFindingAuditTools idempotently binds audit_finding and triage_finding onto
// existing agent rows and seeds reporter visibility for reporting/verification skills.
func (s *Server) seedFindingAuditTools() {
	const flag = "finding_audit_triage_tools_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	auditAgents := []string{
		"planner", "worker", "mainagent",
		"worker_recon", "worker_static_research", "worker_fuzzer", "worker_debugger_triage", "worker_exploit_architect",
		"auto", "pentest", "reporter",
	}
	for _, ak := range auditAgents {
		if err := s.m.pg.AddAgentToToolBinding(ak, []string{"audit_finding", "triage_finding"}); err != nil {
			log.Printf("[tools] 补绑 %s audit_finding/triage_finding 失败: %v", ak, err)
			ok = false
		}
	}
	if rep, err := s.m.pg.GetAgentByKey("reporter"); err != nil {
		log.Printf("[reporter] 查询 agent 失败: %v", err)
		ok = false
	} else if rep != nil {
		for _, skillName := range []string{
			"pentest-verification", "pentest-output-standards", "reporting",
			"blackgray-hunting", "business-fraud-testing", "payment-security",
		} {
			if _, e := s.m.pg.Exec(`INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled) VALUES($1, $2, true) ON CONFLICT (agent_id, skill_name) DO NOTHING`, rep.ID, skillName); e != nil {
				log.Printf("[reporter] 补绑技能 %s 失败: %v", skillName, e)
				ok = false
			}
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedTaxonomyLookupTool idempotently seeds lookup_platform_taxonomy and binds it onto
// existing worker/planner/specialist/assistant agents on upgraded databases.
func (s *Server) seedTaxonomyLookupTool() {
	const flag = "taxonomy_lookup_tool_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	for _, sd := range agent.BuiltinToolSeeds() {
		if sd.Key != "lookup_platform_taxonomy" {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		agentsJSON, _ := json.Marshal(sd.Agents)
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agentsJSON); err != nil {
			log.Printf("[tools] seed %s failed: %v", sd.Key, err)
			ok = false
		}
	}
	targetAgents := []string{
		"planner", "worker", "mainagent",
		"worker_recon", "worker_static_research", "worker_fuzzer", "worker_debugger_triage", "worker_exploit_architect",
		"auto", "pentest", "reporter",
	}
	for _, ak := range targetAgents {
		if err := s.m.pg.AddAgentToToolBinding(ak, []string{"lookup_platform_taxonomy"}); err != nil {
			log.Printf("[tools] 补绑 %s lookup_platform_taxonomy 失败: %v", ak, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedSpecialistMaxDepthBindings idempotently backfills newly expanded cross-domain tools
// onto existing specialist agent rows without overriding operator unbinds.
func (s *Server) seedSpecialistMaxDepthBindings() {
	const flag = "specialist_tools_max_depth_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	for ak, keys := range agent.SpecialistToolKeys() {
		if err := s.m.pg.AddAgentToToolBinding(ak, keys); err != nil {
			log.Printf("[tools] 补绑专家 %s 扩展工具失败: %v", ak, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedSpecialistChainUpgradeV3 idempotently seeds and binds forge_verify_chain_pov onto
// existing worker, pentest, retester, debugger_triage, and exploit_architect rows.
func (s *Server) seedSpecialistChainUpgradeV3() {
	const flag = "specialist_tools_chain_upgrade_v3"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	for _, sd := range agent.BuiltinToolSeeds() {
		if sd.Key != "forge_verify_chain_pov" {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		agentsJSON, _ := json.Marshal(sd.Agents)
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agentsJSON); err != nil {
			log.Printf("[tools] seed %s failed: %v", sd.Key, err)
			ok = false
		}
	}
	for _, ak := range []string{"worker", "pentest", "retester", "worker_static_research", "worker_debugger_triage", "worker_exploit_architect"} {
		if err := s.m.pg.AddAgentToToolBinding(ak, []string{"forge_verify_chain_pov"}); err != nil {
			log.Printf("[tools] 补绑 %s forge_verify_chain_pov 失败: %v", ak, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedSpecialistFullDepthV4 idempotently seeds patch_resolve_upstream_diff and synchronizes
// the D1-D5 cross-domain tool bindings across all 5 CRS specialists, worker, planner, pentest, and mainagent.
func (s *Server) seedSpecialistFullDepthV4() {
	const flag = "specialist_tools_full_depth_v4"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	for _, sd := range agent.BuiltinToolSeeds() {
		if sd.Key != "patch_resolve_upstream_diff" {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		agentsJSON, _ := json.Marshal(sd.Agents)
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agentsJSON); err != nil {
			log.Printf("[tools] seed %s failed: %v", sd.Key, err)
			ok = false
		}
	}
	for ak, keys := range agent.SpecialistToolKeys() {
		if err := s.m.pg.AddAgentToToolBinding(ak, keys); err != nil {
			log.Printf("[tools] 补绑专家 %s D1-D5 工具集失败: %v", ak, err)
			ok = false
		}
	}
	for _, ak := range []string{"worker", "pentest", "mainagent", "planner"} {
		if err := s.m.pg.AddAgentToToolBinding(ak, []string{"patch_resolve_upstream_diff"}); err != nil {
			log.Printf("[tools] 补绑 %s patch_resolve_upstream_diff 失败: %v", ak, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedAndroidLabToolsV5 idempotently seeds mobile_device_manage and mobile_dynamic_crawl_and_fuzz
// and binds them across CRS specialists, worker, pentest, mainagent, and planner.
func (s *Server) seedAndroidLabToolsV5() {
	const flag = "specialist_tools_android_lab_v5"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	for _, sd := range agent.BuiltinToolSeeds() {
		if sd.Key != "mobile_device_manage" && sd.Key != "mobile_dynamic_crawl_and_fuzz" {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		agentsJSON, _ := json.Marshal(sd.Agents)
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agentsJSON); err != nil {
			log.Printf("[tools] seed %s failed: %v", sd.Key, err)
			ok = false
		}
	}
	for ak, keys := range agent.SpecialistToolKeys() {
		if err := s.m.pg.AddAgentToToolBinding(ak, keys); err != nil {
			log.Printf("[tools] 补绑专家 %s Android Lab 工具集失败: %v", ak, err)
			ok = false
		}
	}
	for _, ak := range []string{"worker", "pentest", "mainagent", "planner"} {
		if err := s.m.pg.AddAgentToToolBinding(ak, []string{"mobile_device_manage", "mobile_dynamic_crawl_and_fuzz"}); err != nil {
			log.Printf("[tools] 补绑 %s Android Lab 工具失败: %v", ak, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedDeepSkillsAndPattV6 idempotently seeds payload_corpus_search/get/wordlists
// and binds them across CRS specialists, worker, planner, pentest, retester, and mainagent.
func (s *Server) seedDeepSkillsAndPattV6() {
	const flag = "specialist_tools_patt_skills_v6"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	pattKeys := []string{"payload_corpus_search", "payload_corpus_get", "payload_corpus_wordlists"}
	isPattKey := map[string]bool{
		"payload_corpus_search":    true,
		"payload_corpus_get":       true,
		"payload_corpus_wordlists": true,
	}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !isPattKey[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		agentsJSON, _ := json.Marshal(sd.Agents)
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agentsJSON); err != nil {
			log.Printf("[tools] seed %s failed: %v", sd.Key, err)
			ok = false
		}
	}
	for ak, keys := range agent.SpecialistToolKeys() {
		if err := s.m.pg.AddAgentToToolBinding(ak, keys); err != nil {
			log.Printf("[tools] 补绑专家 %s PATT 工具集失败: %v", ak, err)
			ok = false
		}
	}
	for _, ak := range []string{"worker", "pentest", "retester", "mainagent", "planner"} {
		if err := s.m.pg.AddAgentToToolBinding(ak, pattKeys); err != nil {
			log.Printf("[tools] 补绑 %s PATT 工具失败: %v", ak, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedBypassAndCrafterV7 idempotently seeds bypass_probe_oracle, payload_craft_adaptive,
// payload_transform_pipeline, and bypass_record_winning, and synchronizes all CRS
// specialist + worker/planner/pentest/retester/mainagent bindings.
func (s *Server) seedBypassAndCrafterV7() {
	const flag = "specialist_tools_bypass_crafter_v7"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	bcKeys := []string{"bypass_probe_oracle", "payload_craft_adaptive", "payload_transform_pipeline", "bypass_record_winning"}
	isBCKey := map[string]bool{
		"bypass_probe_oracle":        true,
		"payload_craft_adaptive":     true,
		"payload_transform_pipeline": true,
		"bypass_record_winning":      true,
	}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !isBCKey[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		agentsJSON, _ := json.Marshal(sd.Agents)
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agentsJSON); err != nil {
			log.Printf("[tools] seed %s failed: %v", sd.Key, err)
			ok = false
		}
	}
	for ak, keys := range agent.SpecialistToolKeys() {
		if err := s.m.pg.AddAgentToToolBinding(ak, keys); err != nil {
			log.Printf("[tools] 补绑专家 %s Bypass/Crafter 工具集失败: %v", ak, err)
			ok = false
		}
	}
	for _, ak := range []string{"worker", "pentest", "retester", "mainagent"} {
		if err := s.m.pg.AddAgentToToolBinding(ak, bcKeys); err != nil {
			log.Printf("[tools] 补绑 %s Bypass/Crafter 工具失败: %v", ak, err)
			ok = false
		}
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"payload_craft_adaptive", "payload_transform_pipeline"}); err != nil {
		log.Printf("[tools] 补绑 planner Crafter 只读工具失败: %v", err)
		ok = false
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedAllAgentsMaxDepthV8 idempotently synchronizes expanded tool sets, audit/taxonomy
// bindings, deep skill visibility, and updated default prompts across all 17 built-in agents.
func (s *Server) seedAllAgentsMaxDepthV8() {
	const flag = "agents_full_depth_upgrade_v8"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	ok := true
	for _, sd := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(sd.Schema)
		agentsJSON, _ := json.Marshal(sd.Agents)
		if err := s.m.pg.SeedTool(sd.Key, sd.Desc, schema, agentsJSON); err != nil {
			log.Printf("[v8] seed tool %s failed: %v", sd.Key, err)
			ok = false
		}
	}

	ts := agent.NewToolSet(nil, "")
	toolNames := func(list []actool.CoreTool) []string {
		out := make([]string, 0, len(list))
		for _, t := range list {
			out = append(out, t.Name())
		}
		return out
	}
	syncBindings := map[string][]string{
		"worker":    toolNames(ts.WorkerTools()),
		"planner":   toolNames(ts.PlannerTools()),
		"mainagent": toolNames(ts.MainAgentTools()),
		"pentest":   toolNames(ts.PentestTools()),
		"retester":  toolNames(ts.RetesterTools()),
		"planreview": {
			"blackboard_get_state", "resolve_exploit_chains",
			"search_all_worker_traces", "list_companies", "lookup_platform_taxonomy",
		},
	}
	for ak, keys := range agent.SpecialistToolKeys() {
		syncBindings[ak] = keys
	}
	for ak, keys := range syncBindings {
		if err := s.m.pg.AddAgentToToolBinding(ak, keys); err != nil {
			log.Printf("[v8] sync tools for %s failed: %v", ak, err)
			ok = false
		}
	}
	for _, ak := range []string{"worker_bypass", "worker_payload_crafter", "retester"} {
		if err := s.m.pg.AddAgentToToolBinding(ak, []string{"audit_finding", "triage_finding", "lookup_platform_taxonomy"}); err != nil {
			log.Printf("[v8] sync audit/taxonomy tools for %s failed: %v", ak, err)
			ok = false
		}
	}

	prompts := agent.BuiltinPromptSeeds()
	prompts["retester"] = agent.RetesterDefaultPrompt
	prompts["reporter"] = agent.ReporterDefaultPrompt
	for ak, tmpl := range prompts {
		if strings.TrimSpace(tmpl) == "" {
			continue
		}
		a, err := s.m.pg.GetAgentByKey(ak)
		if err != nil {
			log.Printf("[v8] lookup agent %s failed: %v", ak, err)
			ok = false
			continue
		}
		if a == nil {
			continue
		}
		if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
			continue
		}
		if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
			log.Printf("[v8] refresh prompt for %s failed: %v", ak, err)
			ok = false
		}
	}
	if ok {
		_ = s.m.pg.SetSetting(flag, "true")
	}
}

// seedPlannerListAssetsBinding adds "planner" to list_assets's binding ONCE
// (guarded by a settings flag), so existing DBs — whose list_assets row was seeded
// as auto/pentest-only — also let the planner query the asset store by DSL. Fresh
// DBs already get it via PlannerTools(); this only backfills without overriding a
// user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] list_assets 默认绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedCompanyScopeRebind changes add_company_scope's default binding ONCE on
// existing DBs (guarded by a settings flag): the tool moves off worker and onto
// planner — defining a company's asset scope is a planning/main/auto concern, not
// something a worker does mid-exploration. Fresh DBs already get planner via
// PlannerTools() and lack worker via WorkerTools(); this only backfills old rows.
// One-shot + flag-guarded so a user who later re-binds worker isn't overridden.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // worker→planner 默认绑定切换
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] add_company_scope 默认绑定失败: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] add_company_scope 解绑失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadToolsUnbind strips the read-context tools off worker's default
// binding ONCE on existing DBs (guarded by a settings flag): a worker executes one
// intent and writes back — reading facts/companies and listing all workers' traces is
// a planning/main concern, not the executor's. Fresh DBs already lack these via
// WorkerTools(); this only backfills old rows without overriding a user who
// deliberately re-binds worker. Each RemoveAgentFromTool is per-tool +
// membership-guarded, so planner/mainagent bindings of the same tool are untouched.
//
// NOTE: search_all_worker_traces / get_worker_trace / node_detail are intentionally NOT
// unbound — worker owns them for cross-work look-back + node drill-down (see WorkerTools).
// They used to be in this list back when worker lacked them; seedWorkerReadbackRebind
// repairs DBs whose old run stripped them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] %s 从 worker 解绑失败: %v", k, err)
			return // 出错则不落 flag，下次启动重试
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadbackRebind re-binds the cross-work look-back / drill-down tools onto
// worker ONCE (guarded by a settings flag): an earlier seedWorkerReadToolsUnbind wrongly
// stripped search_all_worker_traces / get_worker_trace / node_detail from worker after
// they had been added to WorkerTools(), so any DB that ran that migration lost them.
// Fresh DBs already have them via WorkerTools() and this is a harmless no-op there.
// One-shot + flag-guarded so a user who later deliberately unbinds them isn't overridden.
func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2: 追加 node_detail
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] 回看/详情工具补绑失败: %v", err)
		return // 出错则不落 flag，下次启动重试
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedAutoDefaultBindings adds "auto" to the task-op + platform tools' bindings
// ONCE (guarded by a settings flag), so existing DBs whose tool rows were seeded
// before Auto existed still give Auto its default toolset — without re-adding it
// after a user deliberately unbinds.
func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3" // v3: 替换旧资产工具名，加入 insert_assets/add_company_scope
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	// 资产工具：Auto 操作平台常要看/登记资产、管理公司范围。
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] 默认绑定失败: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}
