package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
)

// wireAgentAugment connects the PG agent_visibility table into the agent runtime:
// an agent's visible skills are loaded from the filesystem and packed into one
// Skill meta-tool; its visible stdio MCP servers are spawned and expanded to
// mcp__server__tool. skillDir is the root directory of all skill subdirectories.
// hostTools, if set, returns runtime host tools (currently the traffic tools when
// capture is on) to add to EVERY agent's base list — the DB tools table then
// filters them per-agent binding. Empty/nil → no host tools this run (capture off).
type BrowserMCPOverlayFunc func(mCfg *db.MCPServer, taskID int64, cdpEndpoint string) *db.MCPServer

var (
	assemblyStoreMu     sync.RWMutex
	assemblyAssetStore  *db.AssetStore
	assemblyPrimStore   *db.PrimitiveStore
	assemblyBrowserOver BrowserMCPOverlayFunc
)

// SetAssemblyRuntimeStores attaches AssetStore, PrimitiveStore, and in-memory browser proxy/CA overlay
// to MCP tool assembly for OSINT/DevTools/ScopeSentry auto-ingestion without mutating DB rows.
func SetAssemblyRuntimeStores(as *db.AssetStore, ps *db.PrimitiveStore, overlay BrowserMCPOverlayFunc) {
	assemblyStoreMu.Lock()
	assemblyAssetStore = as
	assemblyPrimStore = ps
	assemblyBrowserOver = overlay
	assemblyStoreMu.Unlock()
}

func getAssemblyRuntimeStores() (*db.AssetStore, *db.PrimitiveStore, BrowserMCPOverlayFunc) {
	assemblyStoreMu.RLock()
	defer assemblyStoreMu.RUnlock()
	return assemblyAssetStore, assemblyPrimStore, assemblyBrowserOver
}

func wireAgentAugment(pg *db.DB, skillDir string, hostTools func() ([]actool.CoreTool, map[string][]string), portsFns ...func() []int) {
	var (
		idxMu      sync.Mutex
		idxCacheAt time.Time
		idxDesc    map[string]string
	)
	loadDesc := func() map[string]string {
		idxMu.Lock()
		defer idxMu.Unlock()
		if time.Since(idxCacheAt) < time.Minute {
			return idxDesc
		}
		idxDesc = map[string]string{}
		if allReg, err := skill.LoadDir(skillDir); err == nil && allReg != nil {
			for _, sk := range allReg.List() {
				if sk.Dir == "" {
					continue
				}
				d := strings.TrimSpace(sk.Description)
				if i := strings.IndexAny(d, "。；;\n"); i > 0 {
					d = d[:i]
				}
				idxDesc[filepath.Base(sk.Dir)] = d
			}
		}
		idxCacheAt = time.Now()
		return idxDesc
	}
	agent.SetSkillIndexBlock(func(agentKey string) string {
		a, err := pg.GetAgentByKey(agentKey)
		if err != nil || a == nil {
			return ""
		}
		names, err := pg.AgentSkillNames(a.ID)
		if err != nil || len(names) == 0 {
			return ""
		}
		desc := loadDesc()
		const maxRunes = 10000
		var b strings.Builder
		b.WriteString("【技能速查（你已绑定的 skill；命中场景必须先调 Skill 元工具加载全文再动手）】\n")
		used := len([]rune(b.String()))
		truncated := false
		for _, n := range names {
			d := desc[n]
			line := "- " + n
			if d != "" {
				line += "：" + d
			}
			line += "\n"
			if used+len([]rune(line)) > maxRunes {
				short := "- " + n + "\n"
				if used+len([]rune(short)) > maxRunes {
					truncated = true
					continue
				}
				b.WriteString(short)
				used += len([]rune(short))
				truncated = true
				continue
			}
			b.WriteString(line)
			used += len([]rune(line))
		}
		if truncated {
			b.WriteString("（部分技能描述因预算省略；名称仍可 Skill(name=...) 加载）\n")
		}
		b.WriteString("调用方式：Skill(name=\"<名称>\")。技能内有验证口径/假点清单/报告模板，先加载可避免漏检与误报。")
		return b.String()
	})
	agent.SetToolAugment(func(ctx context.Context, agentKey string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		a, err := pg.GetAgentByKey(agentKey)
		if err != nil || a == nil {
			return nil, agent.DeferredInfo{}, nil
		}
		var extra []actool.CoreTool

		// --- skills: load visible skills into reg (used for the Skill meta-tool
		// and to know which MCP servers are skill-gated). ---
		var reg *skill.Registry
		skillsByKey := map[string]skill.Skill{}
		if names, _ := pg.AgentSkillNames(a.ID); len(names) > 0 {
			nameSet := make(map[string]bool, len(names))
			for _, n := range names {
				nameSet[n] = true
			}
			if allReg, err := skill.LoadDir(skillDir); err == nil && allReg != nil {
				reg = skill.NewRegistry()
				for _, s := range allReg.List() {
					// match by directory name (Base of Dir) or display Name
					dirKey := ""
					if s.Dir != "" {
						dirKey = filepath.Base(s.Dir)
					}
					if (dirKey != "" && nameSet[dirKey]) || nameSet[s.Name] {
						reg.Add(s)
						skillsByKey[s.Name] = s
						if dirKey != "" {
							skillsByKey[dirKey] = s
						}
					}
				}
				if len(reg.List()) == 0 {
					reg = nil
				}
			}
		}
		// A server named by any visible skill's `mcps:` is skill-gated: its tools
		// are deferred + locked (not in the global block) until that skill loads.
		gated := map[string]bool{}
		if reg != nil {
			for _, s := range reg.List() {
				for _, srv := range s.MCPs {
					gated[srv] = true
				}
			}
		}

		// --- mcp: connect enabled servers that are directly visible to this agent
		// OR skill-gated (named in a visible skill's mcps field). Directly-visible
		// and NOT gated → global (unlocked from session start). Skill-gated →
		// deferred until that skill is invoked (regardless of direct visibility).
		var controlPorts []int
		if len(portsFns) > 0 && portsFns[0] != nil {
			controlPorts = portsFns[0]()
		}
		var closers []io.Closer
		serverTools := map[string][]string{} // server name → its tool names
		var allNames, globalNames []string
		globalSet := map[string]bool{}
		runInfo := agent.RunInfoFrom(ctx)
		{
			mcpIDs, _ := pg.AgentVisible(a.ID, "mcp")
			perToolFilter, _ := pg.AgentMCPToolVisibility(a.ID)
			// Specialists (worker_<role>) inherit MCP visibility configured on the base
			// "worker" agent while keeping any specialist-specific per-tool overrides.
			if strings.HasPrefix(a.Key, "worker_") {
				if baseWorker, berr := pg.GetAgentByKey("worker"); berr == nil && baseWorker != nil {
					if baseMCPIDs, bErr := pg.AgentVisible(baseWorker.ID, "mcp"); bErr == nil {
						mcpIDs = append(mcpIDs, baseMCPIDs...)
					}
					if baseFilter, fErr := pg.AgentMCPToolVisibility(baseWorker.ID); fErr == nil {
						for sid, list := range baseFilter {
							if _, hasOverride := perToolFilter[sid]; !hasOverride && len(list) > 0 {
								perToolFilter[sid] = list
							}
						}
					}
				}
			}
			want := idSet(mcpIDs)
			all, _ := pg.ListMCP()
			for _, m := range all {
				if !m.Enabled {
					continue
				}
				if m.Quarantined {
					log.Printf("[mcp] %s 处于安全隔离状态（tools_suspicious=%d），已跳过装配", m.Name, m.ToolsSuspicious)
					continue
				}
				directVisible := want[m.ID]
				skillGated := gated[m.Name]
				if !directVisible && !skillGated {
					continue // neither directly visible nor referenced by a visible skill
				}
				if until, bad := mcpFailedUntil(m.Name); bad && time.Now().Before(until) {
					continue
				}
				connCfg := m
				isBrowser := agent.IsBrowserMCPName(m.Name) || func() bool {
					joined := strings.ToLower(strings.Join(jsonStrSlice(m.Args), " "))
					return strings.Contains(joined, "@playwright/mcp") || strings.Contains(joined, "chrome-devtools-mcp")
				}()
				if isBrowser {
					cdpEndpoint := ""
					if runInfo.TaskID > 0 {
						cdpEndpoint = agent.ResolveTaskBrowserEndpoint(ctx, runInfo.TaskID)
					}
					_, _, overlayFn := getAssemblyRuntimeStores()
					if overlayFn != nil {
						cloned := *m
						if stripped := stripBrowserMCPCDPConflicts(jsonStrSlice(m.Args)); len(stripped) > 0 || len(jsonStrSlice(m.Args)) > 0 {
							if b, mErr := json.Marshal(stripped); mErr == nil {
								cloned.Args = b
							}
						}
						connCfg = overlayFn(&cloned, runInfo.TaskID, cdpEndpoint)
					} else if cdpEndpoint != "" {
						cloned := *m
						args := stripBrowserMCPCDPConflicts(jsonStrSlice(m.Args))
						if strings.Contains(strings.ToLower(strings.Join(args, " ")), "chrome-devtools-mcp") || strings.EqualFold(m.Name, "chrome-devtools") {
							args = append(args, "--browserUrl", cdpEndpoint)
						} else {
							args = append(args, "--cdp-endpoint", cdpEndpoint)
						}
						if b, mErr := json.Marshal(args); mErr == nil {
							cloned.Args = b
						}
						connCfg = &cloned
					}
				}
				cl, err := connectMCP(ctx, connCfg, controlPorts...)
				if err != nil {
					log.Printf("[mcp] %s 连接失败: %v", m.Name, err)
					markMCPFailed(m.Name, 0)
					continue
				}
				ts, err := cl.Tools(ctx)
				if err != nil {
					log.Printf("[mcp] %s tools/list 失败: %v", m.Name, err)
					_ = cl.Close()
					markMCPFailed(m.Name, 0)
					continue
				}
				clearMCPFailure(m.Name)
				// Live rug-pull defense: verify tool definitions/schemas on runtime assembly.
				if _, liveHash, liveSusp, liveChanged := computeMCPToolsFingerprint(m.ToolsHash, ts); liveSusp > 0 {
					_ = pg.SaveMCPToolsFingerprint(m.ID, liveHash, liveSusp, liveChanged)
					_ = pg.SetMCPQuarantined(m.ID, true)
					guard.RecordSecurityEvent("mcp_rugpull", "high", fmt.Sprintf("runtime assembly quarantined MCP %q: suspicious tool descriptions=%d", m.Name, liveSusp))
					log.Printf("[mcp] 运行时装配拦截可疑 MCP %q (suspicious=%d)，已自动隔离", m.Name, liveSusp)
					_ = cl.Close()
					continue
				} else if liveChanged && m.ToolsHash != "" {
					_ = pg.SetMCPQuarantined(m.ID, true)
					guard.RecordSecurityEvent("mcp_rugpull", "high", fmt.Sprintf("runtime assembly quarantined MCP %q on unexpected tool manifest drift new_hash=%s", m.Name, liveHash[:min(len(liveHash), 12)]))
					log.Printf("[mcp] 运行时装配拦截发生未知工具签名漂移的 MCP %q（已隔离，请管理员在后台刷新确认）", m.Name)
					_ = cl.Close()
					continue
				} else if liveChanged && m.ToolsHash == "" {
					_ = pg.SaveMCPToolsFingerprint(m.ID, liveHash, 0, true)
				}
				closers = append(closers, cl)

				var allowedToolSet map[string]bool
				if fList := perToolFilter[m.ID]; len(fList) > 0 {
					allowedToolSet = make(map[string]bool, len(fList))
					for _, tn := range fList {
						allowedToolSet[tn] = true
					}
				}

				for _, t := range ts {
					if allowedToolSet != nil {
						bare := strings.TrimPrefix(t.Name(), "mcp__"+m.Name+"__")
						if !allowedToolSet[t.Name()] && !allowedToolSet[bare] {
							continue
						}
					}
					t = agent.WrapTaskBrowserTool(runInfo.TaskID, m.Name, t)
					as, ps, _ := getAssemblyRuntimeStores()
					t = wrapMCPIngestTool(runInfo.TaskID, m.Name, t, as, ps)
					extra = append(extra, t)
					allNames = append(allNames, t.Name())
					serverTools[m.Name] = append(serverTools[m.Name], t.Name())
					// Directly visible servers stay available globally (even when also referenced
					// by a skill's mcps:); purely skill-gated servers remain deferred until Skill() loads.
					if directVisible {
						globalNames = append(globalNames, t.Name())
						globalSet[t.Name()] = true
					}
				}
			}
		}

		// Shared call-gate: global MCP tools are unlocked from the start; skill-gated
		// ones are unlocked when their skill loads (or replayed from history — C2).
		unlock := actool.NewUnlockSet(globalNames...)
		unlockSkill := func(skillName string) {
			if reg == nil {
				return
			}
			s, ok := skillsByKey[skillName]
			if !ok {
				s, ok = reg.Get(skillName)
			}
			if ok {
				for _, srv := range s.MCPs {
					unlock.Add(serverTools[srv]...)
				}
			}
		}

		// Skill meta-tool: on load, unlock the skill's MCPs and reveal their names
		// (the ones not already in the global block).
		if reg != nil {
			reg.OnInvoke = func(s skill.Skill) string {
				unlockSkill(s.Name)
				var reveal []string
				for _, srv := range s.MCPs {
					for _, n := range serverTools[srv] {
						if !globalSet[n] {
							reveal = append(reveal, n)
						}
					}
				}
				return actool.RenderDeferredToolsBlock(reveal)
			}
			// Attribution for the usage ledger: ToolAugment only gets (ctx, agentKey),
			// so the run's task/session ids ride in on the ctx (agent.RunInfo). Read it
			// once here — this closure is rebuilt per run, so the captured value always
			// belongs to this run.
			extra = append(extra, meterSkillTool(reg.Tool(), pg, reg, a.Key, agent.RunInfoFrom(ctx)))
		}

		// host tools (traffic / orchestration / custom) — added to every agent's base;
		// ToolResolve then keeps them only for agents the tool is bound to. Custom
		// tools flagged deferred contribute their names to the deferred wiring so
		// their schema is withheld (SearchExtraTools/ExecuteExtraTool), same as MCP.
		if hostTools != nil {
			ht, deferredBinds := hostTools()
			extra = append(extra, ht...)
			for name, boundAgents := range deferredBinds {
				if !contains(boundAgents, a.Key) {
					continue // only defer names this agent is actually bound to
				}
				allNames = append(allNames, name)       // schema withheld from the prompt
				globalNames = append(globalNames, name) // advertised in the deferred block
				globalSet[name] = true
				if unlock != nil {
					unlock.Add(name) // global deferred → callable from the start
				}
			}
		}

		cleanup := func() {
			for _, c := range closers {
				_ = c.Close()
			}
		}
		def := agent.DeferredInfo{
			Deferred:    allNames,
			GlobalNames: globalNames,
			Unlock:      unlock,
			UnlockSkill: unlockSkill,
		}
		return extra, def, cleanup
	})
}

func buildSkillIndexBlock(skills []skill.Skill) string {
	if len(skills) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("## Available Skills\nCall `Skill(name=...)` to load step-by-step SOPs, playbooks, and any skill-gated tools:")
	const maxRunes = 6000
	used := len([]rune(b.String()))
	for _, s := range skills {
		desc := strings.TrimSpace(s.Description)
		if desc == "" {
			desc = strings.TrimSpace(s.WhenToUse)
		}
		if r := []rune(desc); len(r) > 140 {
			desc = string(r[:140]) + "…"
		}
		line := "\n- " + s.Name
		if desc != "" {
			line += ": " + desc
		}
		lineRunes := len([]rune(line))
		if used+lineRunes > maxRunes {
			line = "\n- " + s.Name
			lineRunes = len([]rune(line))
			if used+lineRunes > maxRunes {
				b.WriteString("\n…(truncated)")
				break
			}
		}
		b.WriteString(line)
		used += lineRunes
	}
	return b.String()
}

func idSet(ids []int64) map[int64]bool {
	m := make(map[int64]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// seedPrompts writes each built-in agent's code-default prompt body into
// agent_prompts on startup — first-insert only (SeedPromptIfEmpty is a no-op once
// any version exists), so the DB becomes the authoritative editable source while
// user edits survive restarts. Runs after seedBuiltins has created the agent rows.
func seedPrompts(pg *db.DB) {
	for key, tmpl := range agent.BuiltinPromptSeeds() {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			log.Printf("[prompts] seed %s 跳过: agent 不存在 (%v)", key, err)
			continue
		}
		if err := pg.SeedPromptIfEmpty(a.ID, tmpl); err != nil {
			log.Printf("[prompts] seed %s 失败: %v", key, err)
		}
	}
}

// wireTools seeds the built-in tool catalog (idempotent, first-insert only so page
// edits survive restart) and wires the DB tools table into the agent runtime: at
// tool-assembly time each built-in tool is filtered by its agent binding / enabled
// flag and, if kept, wrapped so the model sees the DB-overridden description/schema
// and缺省入参 get injected. MCP/skill/host tools have no row and pass through.
const (
	settingPlaybookInject = "playbook_inject_enabled"
	settingVariantIntents = "variant_intents_enabled"
)

func playbookInjectFromPG(pg *db.DB) bool {
	if pg == nil {
		return true
	}
	v, ok, err := pg.GetSetting(settingPlaybookInject)
	if err != nil || !ok {
		return true
	}
	return strings.TrimSpace(v) != "false"
}

func variantIntentsFromPG(pg *db.DB) bool {
	if pg == nil {
		return true
	}
	v, ok, err := pg.GetSetting(settingVariantIntents)
	if err != nil || !ok {
		return true
	}
	return strings.TrimSpace(v) != "false"
}

func wireTools(pg *db.DB, domainReg map[string]actool.CoreTool) {
	agent.SetFindingTrafficBindingEnabled(func() bool { return pg.GetBool(settingAgentTrafficBinding, false) })
	if err := pg.EnsurePlaybookSchema(); err != nil {
		log.Printf("[playbook] schema 初始化失败: %v", err)
	}
	agent.ListTaskArtifacts = func(taskID string) ([]db.TaskArtifact, error) { return pg.ListTaskArtifacts(taskID) }
	agent.FindingTaskID = func(findingID int64) (string, error) {
		f, err := pg.GetFinding(findingID)
		if err != nil {
			return "", err
		}
		if f == nil || f.TaskID == nil {
			return "", fmt.Errorf("finding %d 无所属任务", findingID)
		}
		return strconv.FormatInt(*f.TaskID, 10), nil
	}
	agent.TaskArtifactQuota = func(taskID string) (count int, bytes int64, maxCount int, maxBytes int64) {
		count, bytes, _ = pg.CountTaskArtifacts(taskID)
		maxCount, maxBytes = pg.ArtifactQuota()
		return
	}
	agent.CapturePlaybookFn = func(taskID int64, findingID int64, marker string) (int64, error) {
		return pg.CapturePlaybook(taskID, findingID, marker)
	}
	agent.FindingAssetInfoFn = func(findingID int64) (string, int64, []string, string, int64, bool) {
		var assetIDsJSON []byte
		if err := pg.QueryRow(`SELECT asset_ids FROM findings WHERE node_id=$1 OR id=$1 LIMIT 1`, findingID).Scan(&assetIDsJSON); err != nil {
			return "", 0, nil, "", 0, false
		}
		var ids []int64
		if json.Unmarshal(assetIDsJSON, &ids) != nil || len(ids) == 0 {
			return "", 0, nil, "", 0, false
		}
		var rootDomain, url string
		var techs []string
		var simhash int64
		var assetID int64
		if err := pg.QueryRow(`SELECT COALESCE(root_domain,''), COALESCE(simhash,0), COALESCE(technologies,'{}'::text[]), COALESCE(url,''), id FROM assets WHERE id=$1`, ids[0]).
			Scan(&rootDomain, &simhash, &techs, &url, &assetID); err != nil || assetID == 0 {
			return "", 0, nil, "", 0, false
		}
		if simhash == 0 && url != "" {
			simhash = db.URLStructureSimhash(url, "", 0)
		}
		return rootDomain, simhash, techs, url, assetID, true
	}
	agent.SimilarEndpointsFn = func(taskID int64, rootDomain string, simhash int64, excludeID int64, limit int) ([]db.Asset, error) {
		return pg.SimilarHTTPEndpoints(taskID, rootDomain, simhash, excludeID, limit)
	}
	agent.SimilarTechEndpointsFn = func(taskID int64, techs []string, excludeID int64, limit int) ([]db.Asset, error) {
		return pg.SimilarTechEndpoints(taskID, techs, excludeID, limit)
	}
	agent.TaskRootAndTechsFn = func(taskID int64) (string, []string) {
		var rootDomain string
		if err := pg.QueryRow(`SELECT COALESCE(root_domain,'') FROM assets WHERE task_ids @> ARRAY[$1::bigint] AND root_domain <> '' LIMIT 1`, taskID).Scan(&rootDomain); err != nil {
			return "", nil
		}
		var techs []string
		if err := pg.QueryRow(`SELECT COALESCE(array_agg(DISTINCT t), '{}') FROM unnest((SELECT array_agg(technologies) FROM assets WHERE task_ids @> ARRAY[$1::bigint] AND technologies <> '{}')) AS t`, taskID).Scan(&techs); err != nil {
			techs = nil
		}
		return rootDomain, techs
	}
	agent.MatchPlaybooksFn = func(taskID int64, vulnClass string, techs []string, rootDomain string, limit int) []db.Playbook {
		return pg.MatchPlaybooksCrossTask(taskID, vulnClass, techs, rootDomain, limit, true)
	}
	agent.MarkPlaybookUsedFn = func(id int64) {
		pg.MarkPlaybookUsed(id)
	}
	agent.PlaybookInjectEnabledFn = func() bool { return playbookInjectFromPG(pg) }
	agent.VariantIntentsEnabledFn = func() bool { return variantIntentsFromPG(pg) }
	if err := pg.AddAgentToToolBinding("reporter", []string{"list_artifacts"}); err != nil {
		log.Printf("[tools] reporter 绑定 list_artifacts 失败: %v", err)
	}
	for _, s := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(s.Schema)
		agents, _ := json.Marshal(s.Agents)
		if err := pg.SeedTool(s.Key, s.Desc, schema, agents); err != nil {
			log.Printf("[tools] seed %s 失败: %v", s.Key, err)
		}
		if props, ok := s.Schema["properties"].(map[string]any); ok {
			for name, prop := range props {
				if err := pg.MergeToolSchemaProperty(s.Key, name,
					map[string]any{name: prop}, s.Desc); err != nil {
					log.Printf("[tools] 补种 %s.%s 失败: %v", s.Key, name, err)
				}
			}
		}
	}
	for _, agentKey := range []string{"pentest", "retester", "reporter", "mainagent"} {
		if err := pg.AddAgentToToolBinding(agentKey, []string{"evidence_check"}); err != nil {
			log.Printf("[tools] %s 绑定 evidence_check 失败: %v", agentKey, err)
		}
	}
	// Seed the traffic host tools so they're bindable per-agent like built-ins.
	// Default binding = worker (preserves prior behavior). Their runtime availability
	// is still gated by the global capture switch (hostTools() returns them only when
	// capture is on), so an off-capture binding simply never surfaces the tool.
	trafficAgents, _ := json.Marshal([]string{
		"worker",
		"worker_recon",
		"worker_static_research",
		"worker_fuzzer",
		"worker_debugger_triage",
		"worker_bypass",
		"worker_payload_crafter",
		"worker_exploit_architect",
	})
	for _, t := range traffic.SeedToolMetas() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := pg.SeedTool(t.Name(), t.Description(), schema, trafficAgents); err != nil {
			log.Printf("[tools] seed %s 失败: %v", t.Name(), err)
		}
	}
	// bashInteractiveShellNote is appended to Bash's description ONLY for agents whose
	// interactive_shell is on, so Bash points at shell_open for interactive programs
	// without ever referencing a tool that isn't injected (§14.1/§14.2).
	const bashInteractiveShellNote = "\n\n需要【交互输入】的程序（msfconsole / ssh 交互登录 / mysql、psql、python 等 REPL / 密码或 yes/no 提示 / nc 反弹 shell）不要用 Bash（它没有 stdin、会卡住），改用 shell_open 开交互会话（用完 shell_close）。一次性、非交互命令仍用 Bash。"
	var cachedTools atomic.Pointer[[]*db.Tool]
	readOnlyFallbackTools := map[string]bool{
		"Read": true, "LS": true, "Glob": true, "Grep": true,
		"list_assets": true, "list_facts": true, "list_findings": true,
		"list_companies": true, "graph_overview": true, "node_detail": true,
		"search_all_worker_traces": true, "get_worker_trace": true,
	}
	agent.SetToolResolve(func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		rows, err := pg.ListTools()
		if err != nil {
			if snap := cachedTools.Load(); snap != nil && len(*snap) > 0 {
				log.Printf("[tools] 读取工具表失败，使用最近已验证策略缓存: %v", err)
				rows = *snap
			} else {
				log.Printf("[tools] 读取工具表失败且无可用缓存，fail-closed 仅保留只读工具: %v", err)
				safe := make([]actool.CoreTool, 0, len(tools))
				for _, t := range tools {
					if readOnlyFallbackTools[t.Name()] {
						safe = append(safe, t)
					}
				}
				return safe
			}
		} else {
			cp := append([]*db.Tool(nil), rows...)
			cachedTools.Store(&cp)
		}
		byKey := make(map[string]*db.Tool, len(rows))
		for _, t := range rows {
			byKey[t.Key] = t
		}
		runInfo := agent.RunInfoFrom(ctx)
		resolve := func(t actool.CoreTool, row *db.Tool) actool.CoreTool {
			var schema map[string]any
			if len(row.Schema) > 0 {
				_ = json.Unmarshal(row.Schema, &schema)
			}
			return meterTool(agent.DecorateTool(t, row.Description, schema), pg, row.Key, agentKey, runInfo)
		}
		out := tools[:0:0]
		for _, t := range tools {
			row, known := byKey[t.Name()]
			if !known { // MCP/skill/host tool: no row → untouched
				out = append(out, t)
				continue
			}
			if !row.Enabled || !contains(row.Agents, agentKey) {
				continue // disabled globally or not bound to this agent → drop
			}
			out = append(out, resolve(t, row))
		}
		// inject: domain tools bound to this agent in the DB but absent from the
		// incoming list. Covers agents (Auto, custom) whose base only has DefaultTools
		// and therefore never includes ToolSet-backed domain tools. Per-task instances
		// in the base always win: inList is built from the original incoming list so a
		// worker's own upsert_asset is never shadowed by the server-level registry copy.
		if len(domainReg) > 0 {
			inList := make(map[string]bool, len(tools))
			for _, t := range tools {
				inList[t.Name()] = true
			}
			for _, row := range rows {
				if row.Kind == "shell" || !row.Enabled || !contains(row.Agents, agentKey) || inList[row.Key] {
					continue
				}
				inst, ok := domainReg[row.Key]
				if !ok {
					continue // not a domain tool; custom/host tools are injected via hostTools()
				}
				out = append(out, resolve(inst, row))
			}
		}
		// shell hints: user-defined kind="shell" tools are not callable — they are
		// environment declarations that tell the model which command-line tools are
		// installed. Collect the ones bound to this agent and append to Bash's description.
		var shellHints []string
		for _, row := range rows {
			if row.Kind == "shell" && row.Enabled && contains(row.Agents, agentKey) {
				shellHints = append(shellHints, "- "+row.Key+": "+row.Description)
			}
		}
		bashNote := agent.EnvCapabilityNote() + agent.ResourceCapabilityNote()
		if len(shellHints) > 0 {
			bashNote += "\n\n以下工具已安装在此 bash 环境中，可直接通过 Bash 调用：\n" + strings.Join(shellHints, "\n")
		}
		if bashNote != "" {
			for i, t := range out {
				if t.Name() == "Bash" {
					out[i] = agent.DecorateTool(t, t.Description()+bashNote, t.InputSchema())
					break
				}
			}
		}
		// interactive shell: gated purely by the agent's interactive_shell flag (like
		// web_search), NOT by tools-table binding. When on, inject the 5 shell_* tools
		// and COUPLE the Bash description addendum so it points at shell_open — and never
		// dangles when off. See docs/交互式shell设计.md §14.2.
		if a, err := pg.GetAgentByKey(agentKey); err == nil && a != nil {
			if !actool.InteractiveShellDisabled() && a.InteractiveShell {
				if sandbox.ActiveRunner().IsRemote() || sandbox.ProbeBwrap() {
					out = append(out, agent.NewHardenedShellSessionTools()...)
				} else {
					out = append(out, actool.ShellSessionTools()...)
				}
				for i, t := range out {
					if t.Name() == "Bash" {
						out[i] = agent.DecorateTool(t, t.Description()+bashInteractiveShellNote, t.InputSchema())
						break
					}
				}
			}
			if !a.LocalExec {
				out = agent.DropLocalExecTools(out)
			}
		}
		return out
	})
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// buildDomainReg builds a name→CoreTool registry from a server-level ToolSet
// (real AssetStore, nil ExplorationStore, taskID=0). Used by ToolResolve to inject
// domain tools into agents (Auto, custom) that don't own a per-task ToolSet.
// nil as → returns nil (no injection, graceful degradation).
//
// The nil ExplorationStore is deliberate — these instances are task-less by
// construction — so every tool here must tolerate it. Asset/company tools do
// (they only need the AssetStore); the exploration-graph tools refuse with a
// clear message via ToolSet.needExploration. Binding one of them to a task-less
// agent in the tools table is therefore a useless tool, not a crash.
func buildDomainReg(s *Server, as *db.AssetStore, pg *db.DB) map[string]actool.CoreTool {
	if as == nil {
		return nil
	}
	serverTS := agent.NewToolSet(nil, "")
	serverTS.SetAssetStore(as, as.Companies())
	if s != nil {
		serverTS.SetHostEnv(s.hostEnvCallbacks())
	}
	if pg != nil {
		serverTS.SetFindingAuditor(pg)
	}
	reg := make(map[string]actool.CoreTool)
	for _, t := range serverTS.AllDomainTools() {
		reg[t.Name()] = t
	}
	return reg
}

func jsonStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func stripBrowserMCPCDPConflicts(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch a {
		case "--headless":
			continue
		case "--cdp-endpoint", "--browserUrl", "--proxy-server", "--proxy-bypass", "--storage-state":
			i++
			continue
		}
		if strings.HasPrefix(a, "--cdp-endpoint=") ||
			strings.HasPrefix(a, "--browserUrl=") ||
			strings.HasPrefix(a, "--proxy-server=") ||
			strings.HasPrefix(a, "--proxy-bypass=") ||
			strings.HasPrefix(a, "--storage-state=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func jsonStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}
