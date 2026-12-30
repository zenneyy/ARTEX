package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/skill"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/sync/singleflight"
	"gopkg.in/yaml.v3"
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

type skillCatalogSnapshot struct {
	skillDir  string
	reg       *skill.Registry
	byDir     map[string]skill.Skill
	descByDir map[string]string
	tagsByDir map[string]SkillTags
}

type assemblyDBSnapshot struct {
	pg              *db.DB
	agentsByKey     map[string]*db.Agent
	skillNamesByKey map[string][]string
	mcpVisibleByKey map[string][]int64
	mcpToolVisByKey map[string]map[int64][]string
	mcpServers      []*db.MCPServer
	tools           []*db.Tool
	toolsByKey      map[string]*db.Tool
	effortOverrides map[int64][]db.AgentEffortRef
	retryPolicy     db.LLMRetryPolicy
}

var (
	skillFSSnapPtr    atomic.Pointer[skillCatalogSnapshot]
	assemblyDBSnapPtr atomic.Pointer[assemblyDBSnapshot]
	assemblySnapSF    singleflight.Group
	assemblySnapGen   atomic.Uint64
)

// InvalidateAssemblySnapshot drops the lock-free skill, tool, and agent assembly
// snapshots so subsequent agent runs refresh from filesystem and PostgreSQL.
func InvalidateAssemblySnapshot() {
	assemblySnapGen.Add(1)
	skillFSSnapPtr.Store(nil)
	assemblyDBSnapPtr.Store(nil)
}

// InvalidateSkillSnapshot drops only the cached filesystem skill snapshot.
func InvalidateSkillSnapshot() {
	assemblySnapGen.Add(1)
	skillFSSnapPtr.Store(nil)
}

// InvalidateToolSnapshot drops only the cached DB tools, visibility, and agent snapshot.
func InvalidateToolSnapshot() {
	assemblySnapGen.Add(1)
	assemblyDBSnapPtr.Store(nil)
}

type yamlStringOrList []string

func (s *yamlStringOrList) UnmarshalYAML(value *yaml.Node) error {
	if value == nil {
		return nil
	}
	var str string
	if err := value.Decode(&str); err == nil {
		str = strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(str, "["), "]"))
		if str == "" {
			return nil
		}
		var out []string
		for _, part := range strings.Split(str, ",") {
			if p := strings.TrimSpace(strings.Trim(part, `"' `)); p != "" {
				out = append(out, p)
			}
		}
		*s = out
		return nil
	}
	var list []string
	if err := value.Decode(&list); err == nil {
		out := make([]string, 0, len(list))
		for _, part := range list {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
		*s = out
		return nil
	}
	return nil
}

type skillYAMLFrontmatter struct {
	Name           string           `yaml:"name"`
	Description    string           `yaml:"description"`
	License        string           `yaml:"license"`
	Compatibility  string           `yaml:"compatibility"`
	WhenToUse      string           `yaml:"whenToUse"`
	WhenToUseUS    string           `yaml:"when_to_use"`
	WhenToUseKebab string           `yaml:"when-to-use"`
	MCPs           yamlStringOrList `yaml:"mcps"`
	MCP            yamlStringOrList `yaml:"mcp"`
	Tags           struct {
		CWE    yamlStringOrList `yaml:"cwe"`
		Attack yamlStringOrList `yaml:"attack"`
		Class  yamlStringOrList `yaml:"class"`
	} `yaml:"tags"`
}

func isIgnoredSkillEntry(name string) bool {
	if name == "" || name == "_common" || name == "__pycache__" {
		return true
	}
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") {
		return true
	}
	low := strings.ToLower(name)
	return strings.HasSuffix(low, ".pyc") || strings.HasSuffix(low, ".pyo")
}

func parseSkillMarkdownYAML(raw, fallbackName, dir string) (skill.Skill, SkillTags) {
	var sk skill.Skill
	var tags SkillTags
	trimmed := strings.TrimPrefix(raw, "\xef\xbb\xbf")
	body := trimmed
	if strings.HasPrefix(trimmed, "---") {
		rest := strings.TrimPrefix(trimmed, "---")
		rest = strings.TrimPrefix(rest, "\r")
		if strings.HasPrefix(rest, "\n") {
			rest = rest[1:]
			end := -1
			sepLen := 0
			if idx := strings.Index(rest, "\r\n---"); idx >= 0 {
				end = idx
				sepLen = len("\r\n---")
			}
			if idx := strings.Index(rest, "\n---"); idx >= 0 && (end < 0 || idx < end) {
				end = idx
				sepLen = len("\n---")
			}
			if end >= 0 {
				head := rest[:end]
				body = strings.TrimLeft(rest[end+sepLen:], "-\r\n")
				var fm skillYAMLFrontmatter
				if err := yaml.Unmarshal([]byte(head), &fm); err == nil {
					sk.Name = strings.TrimSpace(fm.Name)
					sk.Description = strings.TrimSpace(strings.Join(strings.Fields(fm.Description), " "))
					sk.License = strings.TrimSpace(fm.License)
					sk.Compatibility = strings.TrimSpace(fm.Compatibility)
					sk.WhenToUse = strings.TrimSpace(strings.Join(strings.Fields(fm.WhenToUse), " "))
					if sk.WhenToUse == "" {
						sk.WhenToUse = strings.TrimSpace(strings.Join(strings.Fields(fm.WhenToUseUS), " "))
					}
					if sk.WhenToUse == "" {
						sk.WhenToUse = strings.TrimSpace(strings.Join(strings.Fields(fm.WhenToUseKebab), " "))
					}
					sk.MCPs = fm.MCPs
					if len(sk.MCPs) == 0 {
						sk.MCPs = fm.MCP
					}
					tags.CWE = normalizeUpper(fm.Tags.CWE)
					tags.Attack = normalizeUpper(fm.Tags.Attack)
					tags.Class = normalizeLower(fm.Tags.Class)
				}
			}
		}
	}
	if sk.Name == "" {
		sk.Name = fallbackName
	}
	sk.Instructions = strings.TrimSpace(body)
	sk.Dir = dir
	return sk, tags
}

func loadSkillsSnapshot(skillDir string) *skillCatalogSnapshot {
	if snap := skillFSSnapPtr.Load(); snap != nil && snap.skillDir == skillDir {
		return snap
	}
	startGen := assemblySnapGen.Load()
	val, _, _ := assemblySnapSF.Do(fmt.Sprintf("fs:%s:%d", skillDir, startGen), func() (any, error) {
		if snap := skillFSSnapPtr.Load(); snap != nil && snap.skillDir == skillDir {
			return snap, nil
		}
		reg := skill.NewRegistry()
		byDir := map[string]skill.Skill{}
		descByDir := map[string]string{}
		tagsByDir := map[string]SkillTags{}
		entries, err := os.ReadDir(skillDir)
		if err == nil {
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, e := range entries {
				name := e.Name()
				if isIgnoredSkillEntry(name) {
					continue
				}
				var mdPath, dirKey, skDir string
				switch {
				case e.IsDir():
					cand := filepath.Join(skillDir, name, "SKILL.md")
					if fi, serr := os.Stat(cand); serr == nil && !fi.IsDir() {
						mdPath = cand
						dirKey = name
						skDir = filepath.Join(skillDir, name)
					}
				case strings.HasSuffix(strings.ToLower(name), ".md"):
					mdPath = filepath.Join(skillDir, name)
					dirKey = strings.TrimSuffix(name, filepath.Ext(name))
					skDir = skillDir
				}
				if mdPath == "" {
					continue
				}
				raw, rerr := os.ReadFile(mdPath)
				if rerr != nil {
					continue
				}
				sk, tags := parseSkillMarkdownYAML(string(raw), dirKey, skDir)
				reg.Add(sk)
				byDir[dirKey] = sk
				d := sk.Description
				if d == "" {
					d = sk.WhenToUse
				}
				if i := strings.IndexAny(d, "。；;\n"); i > 0 {
					d = d[:i]
				}
				descByDir[dirKey] = d
				if !tags.Empty() {
					tagsByDir[dirKey] = tags
				}
			}
		}
		snap := &skillCatalogSnapshot{
			skillDir:  skillDir,
			reg:       reg,
			byDir:     byDir,
			descByDir: descByDir,
			tagsByDir: tagsByDir,
		}
		if assemblySnapGen.Load() == startGen {
			skillFSSnapPtr.Store(snap)
		}
		return snap, nil
	})
	if snap, ok := val.(*skillCatalogSnapshot); ok && snap != nil {
		return snap
	}
	return &skillCatalogSnapshot{
		skillDir:  skillDir,
		reg:       skill.NewRegistry(),
		byDir:     map[string]skill.Skill{},
		descByDir: map[string]string{},
		tagsByDir: map[string]SkillTags{},
	}
}

func filterSkillNames(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	out := make([]string, 0, len(names))
	seen := make(map[string]bool, len(names))
	for _, n := range names {
		n = strings.TrimSpace(n)
		if n == "" || isIgnoredSkillEntry(n) || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, n)
	}
	return out
}

func getAssemblyDBSnapshot(pg *db.DB) (*assemblyDBSnapshot, error) {
	if pg == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	if snap := assemblyDBSnapPtr.Load(); snap != nil && snap.pg == pg {
		return snap, nil
	}
	startGen := assemblySnapGen.Load()
	val, err, _ := assemblySnapSF.Do(fmt.Sprintf("db:%p:%d", pg, startGen), func() (any, error) {
		if snap := assemblyDBSnapPtr.Load(); snap != nil && snap.pg == pg {
			return snap, nil
		}
		tools, err := pg.ListTools()
		if err != nil {
			return nil, err
		}
		toolsCopy := append([]*db.Tool(nil), tools...)
		toolsByKey := make(map[string]*db.Tool, len(toolsCopy))
		for _, t := range toolsCopy {
			if t != nil {
				toolsByKey[t.Key] = t
			}
		}
		agentsByKey := map[string]*db.Agent{}
		skillNamesByKey := map[string][]string{}
		mcpVisibleByKey := map[string][]int64{}
		mcpToolVisByKey := map[string]map[int64][]string{}
		if ags, aErr := pg.ListAgents(); aErr == nil {
			for _, a := range ags {
				if a == nil {
					continue
				}
				agentsByKey[a.Key] = a
				if names, sErr := pg.AgentSkillNames(a.ID); sErr == nil {
					skillNamesByKey[a.Key] = filterSkillNames(names)
				}
				if ids, mErr := pg.AgentVisible(a.ID, "mcp"); mErr == nil {
					mcpVisibleByKey[a.Key] = ids
				}
				if tf, fErr := pg.AgentMCPToolVisibility(a.ID); fErr == nil {
					mcpToolVisByKey[a.Key] = tf
				}
			}
			// Ensure worker_* specialists inherit base worker skills & MCP visibility
			// if not already resolved on the specialist row.
			if baseWorker := agentsByKey["worker"]; baseWorker != nil {
				baseSkills := skillNamesByKey["worker"]
				baseMCPIDs := mcpVisibleByKey["worker"]
				baseFilter := mcpToolVisByKey["worker"]
				for key, a := range agentsByKey {
					if !strings.HasPrefix(key, "worker_") {
						continue
					}
					if len(skillNamesByKey[a.Key]) == 0 && len(baseSkills) > 0 {
						skillNamesByKey[a.Key] = append([]string(nil), baseSkills...)
					}
					if len(baseMCPIDs) > 0 {
						combined := make([]int64, 0, len(mcpVisibleByKey[a.Key])+len(baseMCPIDs))
						combined = append(combined, mcpVisibleByKey[a.Key]...)
						combined = append(combined, baseMCPIDs...)
						mcpVisibleByKey[a.Key] = combined
					}
					if len(baseFilter) > 0 {
						dst := mcpToolVisByKey[a.Key]
						if dst == nil {
							dst = map[int64][]string{}
							mcpToolVisByKey[a.Key] = dst
						}
						for sid, list := range baseFilter {
							if _, hasOverride := dst[sid]; !hasOverride && len(list) > 0 {
								dst[sid] = append([]string(nil), list...)
							}
						}
					}
				}
			}
		}
		mcps, _ := pg.ListMCP()
		effortOverrides, _ := pg.AllEffortOverrides()
		retryPolicy := pg.LLMRetryPolicy()
		snap := &assemblyDBSnapshot{
			pg:              pg,
			agentsByKey:     agentsByKey,
			skillNamesByKey: skillNamesByKey,
			mcpVisibleByKey: mcpVisibleByKey,
			mcpToolVisByKey: mcpToolVisByKey,
			mcpServers:      mcps,
			tools:           toolsCopy,
			toolsByKey:      toolsByKey,
			effortOverrides: effortOverrides,
			retryPolicy:     retryPolicy,
		}
		if assemblySnapGen.Load() == startGen {
			assemblyDBSnapPtr.Store(snap)
		}
		return snap, nil
	})
	if err != nil {
		return nil, err
	}
	return val.(*assemblyDBSnapshot), nil
}

func closeAllClosers(closers []io.Closer) {
	for _, c := range closers {
		if c != nil {
			_ = c.Close()
		}
	}
}

func wireAgentAugment(pg *db.DB, skillDir string, hostTools func() ([]actool.CoreTool, map[string][]string), portsFns ...func() []int) {
	InvalidateAssemblySnapshot()
	agent.SetSkillIndexBlock(func(agentKey string) string {
		snap, err := getAssemblyDBSnapshot(pg)
		if err != nil || snap == nil {
			return ""
		}
		a := snap.agentsByKey[agentKey]
		if a == nil {
			return ""
		}
		names := snap.skillNamesByKey[a.Key]
		if len(names) == 0 {
			return ""
		}
		fsSnap := loadSkillsSnapshot(skillDir)
		maxRunes := agent.MaxSkillIndexRunes()
		var b strings.Builder
		b.WriteString("【技能速查（你已绑定的 skill；命中场景必须先调 Skill 元工具加载全文再动手）】\n")
		used := len([]rune(b.String()))
		truncated := false
		for _, n := range names {
			d := fsSnap.descByDir[n]
			line := "- " + n
			if d != "" {
				line += "：" + d
			}
			line += "\n"
			if maxRunes > 0 && used+len([]rune(line)) > maxRunes {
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
		snap, err := getAssemblyDBSnapshot(pg)
		if err != nil || snap == nil {
			return nil, agent.DeferredInfo{}, func() {}
		}
		a := snap.agentsByKey[agentKey]
		if a == nil {
			return nil, agent.DeferredInfo{}, func() {}
		}
		var closers []io.Closer
		returned := false
		defer func() {
			if !returned {
				closeAllClosers(closers)
			}
		}()

		var extra []actool.CoreTool

		// --- skills: load visible skills into reg (used for the Skill meta-tool
		// and to know which MCP servers are skill-gated). ---
		var reg *skill.Registry
		skillsByKey := map[string]skill.Skill{}
		if names := snap.skillNamesByKey[a.Key]; len(names) > 0 {
			fsSnap := loadSkillsSnapshot(skillDir)
			nameSet := make(map[string]bool, len(names))
			for _, n := range names {
				nameSet[n] = true
			}
			reg = skill.NewRegistry()
			for _, s := range fsSnap.reg.List() {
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
		serverTools := map[string][]string{} // server name → its tool names
		var allNames, globalNames []string
		globalSet := map[string]bool{}
		runInfo := agent.RunInfoFrom(ctx)
		{
			mcpIDs := snap.mcpVisibleByKey[a.Key]
			perToolFilter := snap.mcpToolVisByKey[a.Key]
			want := idSet(mcpIDs)
			for _, m := range snap.mcpServers {
				if ctx.Err() != nil {
					break
				}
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
					if ctx.Err() != nil {
						break
					}
					log.Printf("[mcp] %s 连接失败: %v", m.Name, err)
					markMCPFailed(m.Name, 0)
					continue
				}
				if ctx.Err() != nil {
					_ = cl.Close()
					break
				}
				ts, err := cl.Tools(ctx)
				if err != nil {
					_ = cl.Close()
					if ctx.Err() != nil {
						break
					}
					log.Printf("[mcp] %s tools/list 失败: %v", m.Name, err)
					markMCPFailed(m.Name, 0)
					continue
				}
				if ctx.Err() != nil {
					_ = cl.Close()
					break
				}
				clearMCPFailure(m.Name)
				// Live rug-pull defense: verify tool definitions/schemas on runtime assembly.
				if _, liveHash, liveSusp, liveChanged := computeMCPToolsFingerprint(m.ToolsHash, ts); liveSusp > 0 {
					_ = pg.SaveMCPToolsFingerprint(m.ID, liveHash, liveSusp, liveChanged)
					_ = pg.SetMCPQuarantined(m.ID, true)
					InvalidateAssemblySnapshot()
					guard.RecordSecurityEvent("mcp_rugpull", "high", fmt.Sprintf("runtime assembly quarantined MCP %q: suspicious tool descriptions=%d", m.Name, liveSusp))
					log.Printf("[mcp] 运行时装配拦截可疑 MCP %q (suspicious=%d)，已自动隔离", m.Name, liveSusp)
					_ = cl.Close()
					continue
				} else if liveChanged && m.ToolsHash != "" {
					_ = pg.SetMCPQuarantined(m.ID, true)
					InvalidateAssemblySnapshot()
					guard.RecordSecurityEvent("mcp_rugpull", "high", fmt.Sprintf("runtime assembly quarantined MCP %q on unexpected tool manifest drift new_hash=%s", m.Name, liveHash[:min(len(liveHash), 12)]))
					log.Printf("[mcp] 运行时装配拦截发生未知工具签名漂移的 MCP %q（已隔离，请管理员在后台刷新确认）", m.Name)
					_ = cl.Close()
					continue
				} else if liveChanged && m.ToolsHash == "" {
					_ = pg.SaveMCPToolsFingerprint(m.ID, liveHash, 0, true)
					InvalidateAssemblySnapshot()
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

		if ctx.Err() != nil {
			return nil, agent.DeferredInfo{}, func() {}
		}

		var closeOnce sync.Once
		capturedClosers := closers
		cleanup := func() {
			closeOnce.Do(func() {
				closeAllClosers(capturedClosers)
			})
		}
		def := agent.DeferredInfo{
			Deferred:    allNames,
			GlobalNames: globalNames,
			Unlock:      unlock,
			UnlockSkill: unlockSkill,
		}
		returned = true
		return extra, def, cleanup
	})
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
		f, err := pg.GetFindingByIDOrNodeID(context.Background(), findingID)
		if err != nil || f == nil || len(f.AssetIDs) == 0 {
			return "", 0, nil, "", 0, false
		}
		assets, err := pg.Assets().GetByIDs(f.AssetIDs)
		if err != nil || len(assets) == 0 {
			return "", 0, nil, "", 0, false
		}
		byID := make(map[int64]*db.Asset, len(assets))
		for _, item := range assets {
			if item != nil && item.ID > 0 {
				byID[item.ID] = item
			}
		}
		var primary *db.Asset
		if first, ok := byID[f.AssetIDs[0]]; ok {
			primary = first
		} else {
			for _, item := range assets {
				if item != nil && item.ID > 0 {
					primary = item
					break
				}
			}
		}
		if primary == nil || primary.ID == 0 {
			return "", 0, nil, "", 0, false
		}

		rootDomain := primary.RootDomain
		primaryURL := primary.URL
		var simhashAsset *db.Asset
		if primary.URL != "" {
			simhashAsset = primary
		}

		seenTech := make(map[string]bool)
		var techs []string
		addTech := func(raw string) {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || seenTech[trimmed] {
				return
			}
			seenTech[trimmed] = true
			techs = append(techs, trimmed)
		}

		parentURLSet := make(map[string]bool)
		parentDomainSet := make(map[string]bool)
		for _, item := range assets {
			if item == nil || item.ID == 0 {
				continue
			}
			if rootDomain == "" {
				if item.RootDomain != "" {
					rootDomain = item.RootDomain
				} else if item.Type == "root_domain" && item.Domain != "" {
					rootDomain = item.Domain
				}
			}
			if primaryURL == "" && item.URL != "" {
				primaryURL = item.URL
			}
			if simhashAsset == nil && item.URL != "" {
				simhashAsset = item
			}
			for _, t := range item.Technologies {
				addTech(t)
			}
			if d := strings.TrimSpace(item.Domain); d != "" {
				parentDomainSet[d] = true
			}
			if rd := strings.TrimSpace(item.RootDomain); rd != "" {
				parentDomainSet[rd] = true
			}
			if item.URL != "" {
				if u, uerr := url.Parse(item.URL); uerr == nil && u.Scheme != "" && u.Host != "" {
					origin := u.Scheme + "://" + u.Host
					parentURLSet[origin] = true
					parentURLSet[origin+"/"] = true
					if h := strings.TrimSpace(u.Hostname()); h != "" {
						parentDomainSet[h] = true
					}
				}
			}
		}

		if len(parentURLSet) > 0 || len(parentDomainSet) > 0 {
			parentURLs := make([]string, 0, len(parentURLSet))
			for u := range parentURLSet {
				parentURLs = append(parentURLs, u)
			}
			parentDomains := make([]string, 0, len(parentDomainSet))
			for d := range parentDomainSet {
				parentDomains = append(parentDomains, d)
			}
			rows, qerr := pg.Query(`
SELECT COALESCE(array_to_json(technologies)::text, '[]')
FROM assets
WHERE type IN ('service', 'subdomain', 'root_domain')
  AND technologies <> '{}'
  AND (
    (COALESCE(array_length($1::text[], 1), 0) > 0 AND url = ANY($1::text[]))
    OR (COALESCE(array_length($2::text[], 1), 0) > 0 AND domain = ANY($2::text[]))
  )`, parentURLs, parentDomains)
			if qerr == nil {
				for rows.Next() {
					var techJSON string
					if serr := rows.Scan(&techJSON); serr == nil {
						var pTechs []string
						if json.Unmarshal([]byte(techJSON), &pTechs) == nil {
							for _, pt := range pTechs {
								addTech(pt)
							}
						}
					}
				}
				rows.Close()
			}
		}

		var simhash int64
		if simhashAsset != nil && simhashAsset.URL != "" {
			var cl int64
			if simhashAsset.ContentLength != nil {
				cl = *simhashAsset.ContentLength
			}
			simhash = db.URLStructureSimhash(simhashAsset.URL, simhashAsset.PageTitle, cl)
		}
		return rootDomain, simhash, techs, primaryURL, primary.ID, true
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
	trafficAgents, _ := json.Marshal(append([]string{"worker"}, agent.SpecialistAgentKeys()...))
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
	db.RegisterToolMutationHook(InvalidateToolSnapshot)
	InvalidateToolSnapshot()
	var cachedTools atomic.Pointer[[]*db.Tool]
	agent.SetToolResolve(func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		var rows []*db.Tool
		var byKey map[string]*db.Tool
		var agentsByKey map[string]*db.Agent
		snap, err := getAssemblyDBSnapshot(pg)
		if err != nil || snap == nil {
			if prev := cachedTools.Load(); prev != nil && len(*prev) > 0 {
				log.Printf("[tools] 读取工具表失败，使用最近已验证策略缓存: %v", err)
				rows = *prev
				byKey = make(map[string]*db.Tool, len(rows))
				for _, t := range rows {
					byKey[t.Key] = t
				}
			} else {
				log.Printf("[tools] 读取工具表失败且无可用缓存，fail-closed 仅保留只读工具: %v", err)
				safe := make([]actool.CoreTool, 0, len(tools))
				for _, t := range tools {
					if isReadOnlyFallbackTool(t) {
						safe = append(safe, t)
					}
				}
				return safe
			}
		} else {
			rows = snap.tools
			byKey = snap.toolsByKey
			agentsByKey = snap.agentsByKey
			cp := append([]*db.Tool(nil), rows...)
			cachedTools.Store(&cp)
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
		if a := agentsByKey[agentKey]; a != nil {
			if !actool.InteractiveShellDisabled() && a.InteractiveShell {
				out = append(out, agent.NewHardenedShellSessionTools()...)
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

func isReadOnlyFallbackTool(t actool.CoreTool) bool {
	if t == nil {
		return false
	}
	caps := agent.ToolCapabilitiesOf(t)
	if caps.Mutating || caps.Destructive || caps.RequiresApproval {
		return false
	}
	if caps.ReadOnly {
		return true
	}
	return caps.Category == "" && t.IsReadOnly(nil)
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
