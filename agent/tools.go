package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/remediation"
	"github.com/Autumn-27/artex/sandbox"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 上游：本意图派生自哪些节点（多个事实可共同产生一个意图）
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // 下游：本意图产生了哪些事实/发现
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder      FindingRecorder
	findingAuditor       FindingAuditor
	artifactRecorder     ArtifactRecorder
	ScopeWriteGuard      bool
	ScopeInheritWrites   bool
	CrossTaskNotifyDedup bool
	egressProxy          string
	egressCA             string
	programProfile       *db.ProgramProfile
	programHandle        string
	dryRun               bool
	programAllowedHosts  []string
	programDeniedHosts   []string
	programWindowStart   string
	programWindowEnd     string
	programLoc           *time.Location
	programMaxConcurrent int
	vision               bool
	runDir               string
	retiredThisRun       int
	as                   *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs                   *db.CompanyStore // company store (optional)
	ts                   *db.ExplorationStore
	ps                   *db.PrimitiveStore // persistent PostgreSQL primitive store
	crsRuntime           *CRSRuntime        // shared task CRS runtime (lazy fallback to GetTaskCRSRuntime when taskID>0)
	primitiveGraph       *PrimitiveGraph    // typed exploit capability & chaining graph
	fuzzMgr              *FuzzManager       // continuous fuzzing daemon session manager
	apiFuzzMgr           *APIFuzzManager    // continuous stateful API fuzzing engine manager
	crashMu              sync.Mutex
	crashReg             *CrashBucketRegistry // per-task isolated crash deduplication registry
	scratchMu            sync.Mutex
	scratchFindings      []map[string]any // taskless solo pentest finding store (t.ts == nil)
	toolCacheMu          sync.RWMutex
	cachedRoleTools      map[SpecialistRole][]actool.CoreTool
	cachedDomainByName   map[string]actool.CoreTool
	sandboxMgr           *sandbox.SandboxManager        // ephemeral sandbox verification cluster manager
	remediationEng       *remediation.RemediationEngine // automated dual-use remediation & patching engine
	worker               string
	taskID               int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	writes    WriteCounts
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal, if set, wakes the planner AND records ONE "人新增了 N 个目标：…" trigger
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "人新增了 N 条战略提示：…"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
	// taskCredResolver resolves task-level named credential pools (#24).
	taskCredResolver TaskCredentialResolver
	hostEnv          *HostEnvCallbacks
	attributions     func() map[string]any
}

// SetAttributions wires the Guard failure-attribution reader for graph_overview.
func (t *ToolSet) SetAttributions(fn func() map[string]any) { t.attributions = fn }

// SetTaskCredentialResolver injects the task credential pool resolver.
func (t *ToolSet) SetTaskCredentialResolver(r TaskCredentialResolver) { t.taskCredResolver = r }

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) {
	t.notify = fn
	if t != nil && t.taskID > 0 && t.ts != nil {
		RegisterTaskOODAStores(t.taskID, t.ts, t.as, fn)
	}
}

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// SetPrimitiveGraph attaches the typed exploit capability and chaining graph.
func (t *ToolSet) SetPrimitiveGraph(pg *PrimitiveGraph) { t.primitiveGraph = pg }

// SetPrimitiveStore attaches the persistent PostgreSQL primitive store.
func (t *ToolSet) SetPrimitiveStore(ps *db.PrimitiveStore) { t.ps = ps }

// SetFuzzManager attaches the continuous fuzzing daemon session manager.
func (t *ToolSet) SetFuzzManager(fm *FuzzManager) { t.fuzzMgr = fm }

// FuzzMgr returns the active FuzzManager, preferring the shared task CRSRuntime
// singleton when bound (or resolvable via taskID) so all callers share one manager.
func (t *ToolSet) FuzzMgr() *FuzzManager {
	if t == nil {
		return NewFuzzManager()
	}
	if t.fuzzMgr == nil {
		if rt := t.CRSRuntime(); rt != nil && rt.FuzzMgr != nil {
			t.fuzzMgr = rt.FuzzMgr
			return t.fuzzMgr
		}
		t.fuzzMgr = NewFuzzManager()
		if t.taskID > 0 {
			t.fuzzMgr.SetTaskID(t.taskID)
		}
	}
	return t.fuzzMgr
}

// APIFuzzMgr returns the active APIFuzzManager, preferring the shared task CRSRuntime
// singleton when bound (or resolvable via taskID) so all callers share one manager.
func (t *ToolSet) APIFuzzMgr() *APIFuzzManager {
	if t.apiFuzzMgr == nil {
		if rt := t.CRSRuntime(); rt != nil && rt.APIFuzzMgr != nil {
			t.apiFuzzMgr = rt.APIFuzzMgr
			return t.apiFuzzMgr
		}
		t.apiFuzzMgr = NewAPIFuzzManager()
		t.apiFuzzMgr.SetPrimitiveCallback(func(p Primitive, promote bool) {
			t.persistPrimitive(0, p, promote)
		})
	}
	return t.apiFuzzMgr
}

// SetSandboxManager attaches the ephemeral sandbox verification cluster manager.
func (t *ToolSet) SetSandboxManager(sm *sandbox.SandboxManager) { t.sandboxMgr = sm }

// SandboxMgr returns the active SandboxManager, initializing a default if nil.
func (t *ToolSet) SandboxMgr() *sandbox.SandboxManager {
	if t.sandboxMgr == nil {
		t.sandboxMgr = sandbox.NewSandboxManager()
	}
	return t.sandboxMgr
}

// SetRemediationEngine attaches the automated remediation and patching engine.
func (t *ToolSet) SetRemediationEngine(re *remediation.RemediationEngine) { t.remediationEng = re }

// AttachCRSRuntime wires shared task-level CRS managers (PrimitiveGraph,
// PrimitiveStore, FuzzManager, SandboxManager, RemediationEngine) onto this ToolSet
// without overwriting any graph/manager already explicitly injected by the caller.
func (t *ToolSet) AttachCRSRuntime(rt *CRSRuntime) {
	if t == nil || rt == nil {
		return
	}
	t.crsRuntime = rt
	if t.primitiveGraph == nil && rt.PG != nil {
		t.primitiveGraph = rt.PG
	}
	if t.ps == nil && rt.PS != nil {
		t.ps = rt.PS
	}
	if t.fuzzMgr == nil && rt.FuzzMgr != nil {
		t.fuzzMgr = rt.FuzzMgr
	}
	if t.apiFuzzMgr == nil && rt.APIFuzzMgr != nil {
		t.apiFuzzMgr = rt.APIFuzzMgr
	}
	if t.sandboxMgr == nil && rt.SandboxMgr != nil {
		t.sandboxMgr = rt.SandboxMgr
	}
	if t.remediationEng == nil && rt.RemEng != nil {
		t.remediationEng = rt.RemEng
	}
}

// CRSRuntime returns the attached shared runtime or resolves and binds the task's global runtime.
func (t *ToolSet) CRSRuntime() *CRSRuntime {
	if t == nil {
		return nil
	}
	if t.crsRuntime != nil {
		return t.crsRuntime
	}
	if t.taskID > 0 {
		rt := GetTaskCRSRuntime(t.taskID, t.ps)
		t.AttachCRSRuntime(rt)
		return rt
	}
	return nil
}

// persistPrimitive ensures the PrimitiveGraph store is attached when available and persists
// a primitive via pg.Register alone (avoiding duplicate Insert calls). Optionally emits
// crs_primitive_verified when notifyVerified is true and confidence == "verified".
func (t *ToolSet) persistPrimitive(assetID int64, p Primitive, notifyVerified bool) Primitive {
	pg := t.PrimitiveGraph()
	if pg == nil {
		return p
	}
	if !pg.HasStore() && t.ps != nil && t.taskID > 0 {
		pg.AttachStore(t.taskID, t.ps)
	}
	if assetID > 0 && p.AssetID <= 0 {
		p.AssetID = assetID
	}
	if t.ownerNode > 0 && p.SourceNode <= 0 {
		p.SourceNode = t.ownerNode
	}
	registered := pg.Register(p)
	if notifyVerified && strings.EqualFold(registered.Confidence, "verified") {
		if rt := t.CRSRuntime(); rt != nil {
			rt.EmitEvent("crs_primitive_verified", registered.ID, fmt.Sprintf("%s (%s)", registered.Name, registered.Class))
		}
	}
	return registered
}

// RemediationEng returns the active RemediationEngine, initializing a default if nil.
func (t *ToolSet) RemediationEng() *remediation.RemediationEngine {
	if t.remediationEng == nil {
		t.remediationEng = remediation.NewRemediationEngine(t.SandboxMgr())
		if hook := getGlobalLLMRepairHook(); hook != nil {
			t.remediationEng.SetLLMRepairHook(hook)
		}
	}
	return t.remediationEng
}

// PrimitiveGraph returns the active PrimitiveGraph, initializing a default if nil.
func (t *ToolSet) PrimitiveGraph() *PrimitiveGraph {
	if t.primitiveGraph == nil {
		t.primitiveGraph = NewPrimitiveGraph()
	}
	return t.primitiveGraph
}

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// ScopedEnrichTrigger optionally binds per-task RoE, ProgramProfile, and Stealth
// gates onto asynchronous enrichment jobs while preserving EnrichTrigger mocks.
type ScopedEnrichTrigger interface {
	EnrichTrigger
	ResolveDomainWithGate(id int64, host string, gate func(rawURL string) bool)
	ProbeSiteWithGate(id int64, url string, gate func(rawURL string) bool)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "事实1 资产25 漏洞0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("事实%d 资产%d 漏洞%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) {
	t.taskID = id
	if id > 0 && t.ts != nil {
		RegisterTaskOODAStores(id, t.ts, t.as, t.notify)
	}
	if t.programProfile != nil {
		ConfigureProgramRPS(id, t.programProfile.RPS)
	}
}

// SetProgramProfile injects the per-task SRC/bounty program profile. Nil clears limits.
func (t *ToolSet) SetProgramProfile(p *db.ProgramProfile) {
	t.programProfile = p
	if t.taskID > 0 {
		RegisterTaskProgramProfile(t.taskID, p)
	}
	if p == nil || p.IsZero() {
		t.programHandle, t.dryRun = "", false
		t.programAllowedHosts, t.programDeniedHosts = nil, nil
		t.programWindowStart, t.programWindowEnd, t.programLoc = "", "", nil
		t.programMaxConcurrent = 0
		if t.taskID > 0 {
			ConfigureProgramRPS(t.taskID, 0)
		}
		return
	}
	effDryRun := p.DryRun || p.EffectiveExploitationMode() == db.ExploitationModeDryRun
	if p.EffectiveExploitationMode() == db.ExploitationModeMaximumDestructive {
		effDryRun = false
	}
	t.programHandle, t.dryRun = strings.TrimSpace(p.Handle), effDryRun
	t.programAllowedHosts, t.programDeniedHosts = p.AllowedHosts, p.DeniedHosts
	t.programWindowStart, t.programWindowEnd = p.WindowStart, p.WindowEnd
	t.programMaxConcurrent = p.MaxConcurrent
	t.programLoc = db.ResolveLocationOrUTC(p.Timezone)
	if t.taskID > 0 {
		ConfigureProgramRPS(t.taskID, p.RPS)
	}
}

// SetRunDir sets this run's working directory (base for save_evidence / code audit / jsaudit).
func (t *ToolSet) SetRunDir(dir string) { t.runDir = dir }

// SetArtifactRecorder wires the host-side artifact persistence implementation.
func (t *ToolSet) SetArtifactRecorder(r ArtifactRecorder) { t.artifactRecorder = r }

// SetScopeFlags sets authorization-scope write guard and cross-task dedup toggles.
func (t *ToolSet) SetScopeFlags(scopeGuard, scopeInheritWrites, crossTaskNotifyDedup bool) {
	t.ScopeWriteGuard = scopeGuard
	t.ScopeInheritWrites = scopeInheritWrites
	t.CrossTaskNotifyDedup = crossTaskNotifyDedup
}

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own范围定义 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	caps, _ := LookupToolCapabilities(name)
	caps.ReadOnly = true
	return BuildTool(ToolSpec{
		Spec: actool.Spec{
			Name: name, Description: desc, Schema: schema,
			ReadOnly:    func(json.RawMessage) bool { return true },
			Concurrent:  func(json.RawMessage) bool { return true },
			Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
			Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				return run(ctx, in)
			},
		},
		Capabilities: caps,
	})
}

func rawWriteTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	caps, _ := LookupToolCapabilities(name)
	if !caps.ReadOnly {
		caps.Mutating = true
	}
	return BuildTool(ToolSpec{
		Spec: actool.Spec{
			Name: name, Description: desc, Schema: schema, RawInput: true,
			Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
			Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				return run(ctx, in)
			},
		},
		Capabilities: caps,
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	caps, _ := LookupToolCapabilities(name)
	if !caps.ReadOnly {
		caps.Mutating = true
	}
	return BuildTool(ToolSpec{
		Spec: actool.Spec{
			Name: name, Description: desc, Schema: schema,
			Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
			Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
				return run(ctx, in)
			},
		},
		Capabilities: caps,
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// inside a task (auto/pentest/reporter/自定义 agent/旁路提问). Refusing there
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " 需要任务上下文（探索图）：当前 agent 不在某个任务内运行，取不到任务的探索图，该工具不可用。请在任务内使用它，或改用带 task_id 的跨任务读取工具（get_task_node_detail / list_task_findings / get_task_graph 等）。"), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(探索链路图)探索态势蒸馏摘要：资产计数、无接口的站点、frontier、发现、hints(人类/主 agent 的战略提示，生成意图时须纳入)。规划时先调它。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			return jsonResult(t.graphOverviewData())
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	if t == nil || t.ts == nil {
		var tid int64
		var pg *PrimitiveGraph
		if t != nil {
			tid = t.taskID
			pg = t.PrimitiveGraph()
		}
		tb := GetTaskBlackboard(tid)
		snap := tb.ComputeSnapshot(pg)
		out["blackboard"] = snap
		out["running_count"] = 0
		out["frontier_open"] = 0
		out["ooda"] = NewOODALoopEngine().EvaluateForTask(tid, snap, 0, 0)
		return out
	}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gsum = append(gsum, map[string]any{"id": g.ID, "state": g.State, "text": p["text"]})
	}
	out["goals"] = gsum
	// hints: 人类/主 agent 通过 add_hint 挂上图的战略提示；folded in so the
	// planner reads them every round when generating intents (否则只写不读).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	const openIntentsCap = 60
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC —— 优先级最高的前 N 条；真实总数见 frontier_open
	all, _ := t.ts.ListByKind(db.KindIntent, 1000)
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // 最新在前（all 按 id 降序）；折叠的已剔除，输出时截最新 N
		}
	}
	const recentDoneCap = 24
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	// done_intents_total：已结束意图（done/blocked/exhausted）总数，与 recent_done_intents
	// 平行命名——后者只是它的最新窗口截断视图。两键并排即自描述："看到的是 N/总数"，
	// 让 planner 去重时别把"没显示"当成"没派过"，无需在提示词里另行解释。
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open：开放意图真实总数（open_intents 只是其中优先级最高的前 N 条截断视图）。
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	out["findings_total"] = len(vulnNodes)
	if totalFindings, cerr := t.ts.CountByKind(db.KindFinding); cerr == nil && totalFindings > len(vulnNodes) {
		out["findings_total"] = totalFindings
	}
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000)
	out["facts"] = len(factNodes)
	if totalFacts, cerr := t.ts.CountByKind(db.KindFact); cerr == nil && totalFacts > len(factNodes) {
		out["facts"] = totalFacts
	}
	const findingListCap = 30
	if len(vulnNodes) > findingListCap {
		vulnNodes = vulnNodes[:findingListCap]
	}
	const recentFactsCap = 40
	recentFactNodes := make([]*db.Node, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFactNodes) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue // 已折进 digest 且仍冷 —— 见 cold_digests
		}
		recentFactNodes = append(recentFactNodes, n)
	}

	// lineage from the exploration edges touching active/non-folded visible nodes:
	// avoids arbitrary LIMIT 5000 truncation on large graphs without pulling folded cold edges.
	visibleIDSeen := make(map[int64]bool, len(fr)+len(running)+len(recentDone)+len(vulnNodes)+len(recentFactNodes))
	visibleIDs := make([]int64, 0, len(fr)+len(running)+len(recentDone)+len(vulnNodes)+len(recentFactNodes))
	addVisibleIDs := func(nodes []*db.Node) {
		for _, n := range nodes {
			if n != nil && n.ID > 0 && !visibleIDSeen[n.ID] {
				visibleIDSeen[n.ID] = true
				visibleIDs = append(visibleIDs, n.ID)
			}
		}
	}
	addVisibleIDs(fr)
	addVisibleIDs(running)
	addVisibleIDs(recentDone)
	addVisibleIDs(vulnNodes)
	addVisibleIDs(recentFactNodes)

	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	if t.ts.DB() != nil && len(visibleIDs) > 0 {
		seenEdge := make(map[db.Edge]bool)
		const edgeBatchSize = 500
		for start := 0; start < len(visibleIDs); start += edgeBatchSize {
			end := start + edgeBatchSize
			if end > len(visibleIDs) {
				end = len(visibleIDs)
			}
			edges, _ := t.ts.EdgesTouching(visibleIDs[start:end])
			for _, e := range edges {
				if seenEdge[e] {
					continue
				}
				seenEdge[e] = true
				switch e.Rel {
				case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
					parentsOf[e.To] = append(parentsOf[e.To], e.From)
				case db.RelYields: // intent --yields--> fact/finding
					yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
					factFrom[e.To] = e.From
				}
			}
		}
	}

	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf)
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf)
	// findings 是任务里最高价值的产物 → 概览带最新一窗（≤10 条，vulnNodes 已按 id 降序即最新在前），
	// 让 planner 每轮判目标时一眼看到最近确认的漏洞；全量/更早的用 list_findings 取。
	// 每条只留 {id, summary, from_intent?}：from_intent 是产生本漏洞的意图。
	// evidence/assets/vulnclass/severity/state 等仍可用 list_findings / node_detail(id) 取。
	findingList := make([]map[string]any, 0, len(vulnNodes))
	for _, n := range vulnNodes {
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本漏洞由哪个意图产生
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// recent_facts：非折叠事实里最新的一窗（≤N，factNodes 按 id 降序即最新在前）。已折进
	// digest 且仍冷的（hidden）走 cold_digests，不在此重复。每条 {id, summary, from_intent?,
	// confidence?}；evidence 等详情用 node_detail(id)。更早的用 list_facts 翻。
	recentFacts := make([]map[string]any, 0, len(recentFactNodes))
	for _, n := range recentFactNodes {
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 本事实由哪个意图产生
		}
		// confidence 带进概览：让规划者一眼看出哪条结论只是 inferred（尤其否定结论
		// 别当铁案）；evidence 较长，留给 node_detail(id)。
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	// recent_done_intents：非折叠的已结束意图里最新的一窗（≤N，recentDone 已按 id 降序）。
	// 更早的看 done_intents_total 计数 + node_detail(id)。
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf)
	if t.attributions != nil {
		if att := t.attributions(); len(att) > 0 {
			out["guard_attributions"] = att
		}
	}
	// cold-digest §6.1: 折叠冷区的 digest body，按最新成员时间降序取前 N；被截的更旧 digest
	// 只给裸 id（仍可 expand_digest 展开），避免冷区唯一出口被无限拉长。
	const coldDigestsCap = 25
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] —— 直接读 body (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // 被截断的更旧 digest 的 id；用 expand_digest(id) 展开
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage：粗略的资产测试覆盖度参考——范围(task_scope)内的资产里，被 fact 碰过的
	// 占比 + by_type(按类型的 总数/已测)。要看未测的具体资产由 agent 按需调 list_untested_assets 自行判断。仅任务上下文有。
	// 资产覆盖度功能关闭时(coverageDisabled)：只保留 host_count(目标主机数的感知信息)，
	// 丢弃 denominator/tested/pct/by_type/note 等覆盖度度量，避免污染上下文、也不诱导
	// 已隐藏的 add_task_scope/list_untested_assets。
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage资产测试覆盖度（包括接口等各种相关资产），粗略估计、仅供参考：包含当前任务与直接关联任务的 scope、事实锚点；关联 scope 只读。容器型资产/大量枚举会让它偏低，勿据此认为已测完；可用 add_task_scope 增补本任务范围、list_untested_assets 看未测资产【通常不调用list_untested_assets，按照任务推进即可】；"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "范围未锚定"
					} else {
						m["pct"] = cov.Pct
					}
				}
				if scopes, err := t.as.ListTaskScopeWithSources(t.taskID); err == nil && len(scopes) > 0 {
					scopeRows := make([]map[string]any, 0, len(scopes))
					for _, sc := range scopes {
						row := map[string]any{"kind": sc.Kind, "source": sc.Source}
						if sc.Domain != "" {
							row["value"] = sc.Domain
						} else if sc.Net != "" {
							row["value"] = sc.Net
						} else if sc.Value != "" {
							row["value"] = sc.Value
						}
						if sc.CompanyID != nil {
							row["company_id"] = *sc.CompanyID
							if t.cs != nil {
								if rules, err := t.cs.GetScope(*sc.CompanyID); err == nil {
									compScope := make([]map[string]any, 0, len(rules))
									var compKeywords []string
									for _, r := range rules {
										val := strings.TrimSpace(r.Raw)
										if val == "" {
											val = r.Domain
										}
										if val == "" {
											val = r.Net
										}
										if val == "" {
											val = r.Value
										}
										compScope = append(compScope, map[string]any{"kind": r.Kind, "value": val})
										if r.Kind == "keyword" && val != "" {
											compKeywords = append(compKeywords, val)
										}
									}
									row["company_scope"] = compScope
									if len(compKeywords) > 0 {
										row["company_keywords"] = compKeywords
									}
								}
							}
						}
						scopeRows = append(scopeRows, row)
					}
					m["scope"] = scopeRows
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// 只给主机总数，不再把 host 列表平铺进 graph_overview（大范围任务里那是每轮
				// 都重复携带的大量字符串，对规划决策价值有限）；具体主机按需 list_assets 查。
				m["host_count"] = len(hosts)
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	// Central Reasoning Blackboard (Phase 13: Continuous Autonomous Exploration Loop)
	// Pure read-only observation here so Worker/overview reads never inflate stagnation.
	tb := GetTaskBlackboard(t.taskID)
	pg := t.PrimitiveGraph()
	snap := tb.ComputeSnapshot(pg)
	out["blackboard"] = snap

	openCount := len(fr)
	if fo, ok := out["frontier_open"].(int); ok {
		openCount = fo
	}
	out["running_count"] = len(running)
	out["exploitation_mode"] = t.EffectiveExploitationMode()
	if t.taskID > 0 && t.ts != nil {
		if cm := CoverageMatrixForTask(t.as, t.ts, t.taskID); cm != nil {
			topGaps := cm.TopGaps
			if len(topGaps) > 5 {
				topGaps = topGaps[:5]
			}
			var zeroDims []string
			for _, ds := range cm.ByDimension {
				if ds.Done == 0 && ds.Finding == 0 && ds.Running == 0 && ds.Open == 0 && dimensionWeight[ds.Dimension] >= 2 {
					zeroDims = append(zeroDims, ds.Dimension)
				}
			}
			out["coverage_matrix_gaps"] = map[string]any{
				"assets":                   cm.Assets,
				"tested":                   cm.Tested,
				"untested_assets":          cm.UntestedAssets,
				"findings":                 cm.Findings,
				"top_gaps":                 topGaps,
				"zero_coverage_dimensions": zeroDims,
			}
		}
	}
	pendingPatchDiffs := 0
	unpatchedSBOM := 0
	var patchWatchOverview map[string]any
	if pw := getPatchWatchStore(t); pw != nil && t.taskID > 0 {
		pwCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		srcs, _ := pw.ListWatchSources(pwCtx, t.taskID, false)
		evs, _ := pw.ListDiffEvents(pwCtx, t.taskID, 0, 15)
		sbom, _ := pw.ListTechSBOM(pwCtx, t.taskID)
		if len(srcs) > 0 || len(evs) > 0 || len(sbom) > 0 {
			enabledCnt := 0
			for _, s := range srcs {
				if s.Enabled {
					enabledCnt++
				}
			}
			for _, item := range sbom {
				if item.PatchStatus == "unpatched" {
					unpatchedSBOM++
				} else if item.PatchStatus == "unknown" && item.Evidence != nil {
					if cves, ok := item.Evidence["matched_cves"].([]any); ok && len(cves) > 0 {
						unpatchedSBOM++
					} else if cvesStr, ok := item.Evidence["matched_cves"].([]string); ok && len(cvesStr) > 0 {
						unpatchedSBOM++
					}
				}
			}
			recentEvs := make([]map[string]any, 0, len(evs))
			for _, ev := range evs {
				if (ev.Status == "pending" || ev.Status == "analyzed" || ev.Status == "drafted") &&
					ev.ExecutionState != "completed_confirmed" && ev.ExecutionState != "completed_unconfirmed" {
					pendingPatchDiffs++
				}
				if len(recentEvs) < 5 {
					recentEvs = append(recentEvs, map[string]any{
						"id":              ev.ID,
						"status":          ev.Status,
						"severity":        ev.Severity,
						"high_signal":     ev.HighSignalCount,
						"regressions":     ev.RegressionCount,
						"execution_state": ev.ExecutionState,
						"child_task_id":   ev.ChildTaskID,
					})
				}
			}
			patchWatchOverview = map[string]any{
				"sources_total":        len(srcs),
				"sources_enabled":      enabledCnt,
				"sbom_total":           len(sbom),
				"sbom_unpatched_count": unpatchedSBOM,
				"unpatched_sbom_count": unpatchedSBOM,
				"pending_patch_diffs":  pendingPatchDiffs,
				"recent_events":        recentEvs,
			}
		}
	}
	out["ooda"] = NewOODALoopEngine().EvaluateForTaskWithPatchState(t.taskID, snap, openCount, len(running), pendingPatchDiffs, unpatchedSBOM)
	if rt := t.CRSRuntime(); rt != nil {
		rs := map[string]any{}
		for k, v := range rt.ReconQueuesSummary() {
			if v > 0 {
				rs[k] = v
			}
		}
		if priorities := correlateTechPriorities(rt.PeekTechFingerprints()); len(priorities) > 0 {
			rs["tech_priorities"] = priorities
		}
		if len(rs) > 0 {
			out["recon_surface"] = rs
		}
	}
	if patchWatchOverview != nil {
		out["patch_watch"] = patchWatchOverview
	}

	return out
}

// recordPlanningRound advances stagnation/progress counters strictly once per real
// Planner.Plan wakeup and refreshes the snapshot + OODA decision inside overviewData.
func (t *ToolSet) recordPlanningRound(overviewData map[string]any) {
	if t == nil || overviewData == nil {
		return
	}
	tb := GetTaskBlackboard(t.taskID)
	vulnCount := 0
	if v, ok := overviewData["findings_total"].(int); ok {
		vulnCount = v
	}
	factCount := 0
	if t.ts != nil {
		if _, _, totalFacts, ferr := t.ts.ListByKindPageWithSources(db.KindFact, 0, 1, ""); ferr == nil {
			factCount = totalFacts
		}
	}
	assetCount := 0
	if cov, ok := overviewData["coverage"].(map[string]any); ok {
		if v, ok2 := cov["tested"].(int); ok2 {
			assetCount += v
		}
		if v, ok2 := cov["host_count"].(int); ok2 {
			assetCount += v
		}
	}
	daemonCovScore := 0
	if rt := PeekTaskCRSRuntime(t.taskID); rt != nil {
		if rt.FuzzMgr != nil {
			for _, s := range rt.FuzzMgr.ListSessions() {
				daemonCovScore += s.PeakFeatures + s.CorpusCount
			}
		}
		if rt.APIFuzzMgr != nil {
			for _, s := range rt.APIFuzzMgr.ListSessions() {
				daemonCovScore += s.UniqueResponseShapes
			}
		}
	}
	pg := t.PrimitiveGraph()
	primCount := 0
	if pg != nil {
		primCount = len(pg.List())
	}
	tb.RecordExplorationMetrics(primCount, vulnCount, factCount, assetCount, daemonCovScore)
	snap := tb.ComputeSnapshot(pg)
	overviewData["blackboard"] = snap

	openCount, _ := overviewData["frontier_open"].(int)
	runningCount, _ := overviewData["running_count"].(int)
	pendingPatchDiffs := 0
	unpatchedSBOM := 0
	if pw, ok := overviewData["patch_watch"].(map[string]any); ok && pw != nil {
		if v, ok := pw["pending_patch_diffs"].(int); ok {
			pendingPatchDiffs = v
		}
		if v, ok := pw["unpatched_sbom_count"].(int); ok {
			unpatchedSBOM = v
		} else if v, ok := pw["sbom_unpatched_count"].(int); ok {
			unpatchedSBOM = v
		}
	}
	overviewData["ooda"] = NewOODALoopEngine().EvaluateForTaskWithPatchState(t.taskID, snap, openCount, runningCount, pendingPatchDiffs, unpatchedSBOM)
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // 被截断的更旧 digest 的 id；expand_digest(id) 展开
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	return m
}

// CleanupSoloScratchFindings clears in-memory and on-disk solo scratch findings for this ToolSet.
func (t *ToolSet) CleanupSoloScratchFindings() error {
	if t == nil {
		return nil
	}
	t.scratchMu.Lock()
	defer t.scratchMu.Unlock()
	t.scratchFindings = nil
	if dir := strings.TrimSpace(t.runDir); dir != "" {
		p := filepath.Join(dir, "solo_findings.jsonl")
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// loadSoloScratchFindingsLocked hydrates t.scratchFindings from <runDir>/solo_findings.jsonl
// when starting a fresh ChatAgent turn so solo findings persist across turns with monotonic IDs.
func (t *ToolSet) loadSoloScratchFindingsLocked() {
	if len(t.scratchFindings) > 0 || strings.TrimSpace(t.runDir) == "" {
		return
	}
	p, err := sandbox.ResolveConfinedPath(t.runDir, "solo_findings.jsonl", false)
	if err != nil {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil || len(raw) == 0 {
		return
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec map[string]any
		if json.Unmarshal([]byte(line), &rec) == nil && len(rec) > 0 {
			t.scratchFindings = append(t.scratchFindings, rec)
		}
	}
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return readTool("list_findings", "列本任务及直接关联任务的【确认漏洞】(紧凑：id+task_id+intent_id+vulnclass+severity+摘要+状态)。关联任务条目带 source_task_id/inherited=true 且只读；独立 solo 会话（无任务探索图）时返回本地暂存漏洞清单。这里只含漏洞；普通探索事实用 list_facts，详情用 node_detail(id)。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				t.scratchMu.Lock()
				t.loadSoloScratchFindingsLocked()
				cp := make([]map[string]any, len(t.scratchFindings))
				copy(cp, t.scratchFindings)
				t.scratchMu.Unlock()
				return jsonResult(cp)
			}
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 产生它的 intent id
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "分页列本任务及直接关联任务的【探索事实/结论】，最新在前(紧凑：id+摘要+状态，摘要过长会截断，全文用 node_detail(id))。参数均可选：limit(默认 20，上限 100)、before(游标，传上一页返回的 next_before 取更旧的一页；省略/0=最新一页)、q(按摘要关键词过滤)。返回 {facts, total, has_more, next_before}：total 是过滤后的总数，has_more=true 时用 next_before 继续翻页。关联任务条目带 source_task_id/inherited=true 且只读。漏洞看 list_findings。",
		obj(map[string]any{
			"limit":  intp("返回条数，默认 20，上限 100"),
			"before": intp("分页游标：只返回 id 小于该值的更旧事实；省略或 0 = 最新一页"),
			"q":      str("按事实摘要关键词过滤（不区分大小写）；省略 = 不过滤"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 传回它取下一页(更旧的)
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "按 id 取本任务或直接关联任务的【探索图节点】完整内容。继承节点带 source_task_id/inherited=true 且只读。仅限 list_facts/list_findings/graph_overview 返回的探索节点 id；资产请用 list_assets/asset_neighbors。",
		obj(map[string]any{"id": idp("探索图节点 id(非资产 id)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id 必填"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("未找到探索节点 %d。若你想查的是资产，请用 list_assets / asset_neighbors（资产与探索节点是不同的 id 空间，资产 id 不能传给 node_detail）。", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem 是 add_intent 批量/单条的一条探索方向。
const maxIntentSummaryRunes = 800

func clampIntentSummary(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= maxIntentSummaryRunes {
		return s
	}
	head := string([]rune(s)[:maxIntentSummaryRunes])
	return head + "…（summary 超长已截断，细节请写进 fact 的 detail）"
}

const maxContinuationDepth = 8

func hasContinuationProductiveYield(ts *db.ExplorationStore, intentID int64) bool {
	if ts == nil || intentID <= 0 {
		return false
	}
	if fids, err := ts.FactsYielded(intentID); err == nil && len(fids) > 0 {
		return true
	}
	if refs, err := ts.RecentReflections(40); err == nil {
		for _, r := range refs {
			if r.IntentID == intentID && r.WroteBack > 0 {
				return true
			}
		}
	}
	return false
}

func continuationDepthOf(n *db.Node) int {
	if n == nil {
		return 1
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return 1
	}
	switch v := p["continuation_depth"].(type) {
	case float64:
		if v >= 1 {
			return int(v)
		}
	case int:
		if v >= 1 {
			return v
		}
	}
	return 1
}

type intentItem struct {
	Summary         string            `json:"summary"`
	Dimension       string            `json:"dimension,omitempty"`
	Specialist      string            `json:"specialist"`
	AssetIDs        []json.RawMessage `json:"asset_ids"`
	ParentIDs       []json.RawMessage `json:"parent_ids"`
	Priority        int               `json:"priority"`
	Continues       []json.RawMessage `json:"continues"`
	Hypothesis      string            `json:"hypothesis"`
	SuccessCriteria string            `json:"success_criteria"`
	RequiresIntents []json.RawMessage `json:"requires_intents"`
	GoalPrimitiveID string            `json:"goal_primitive_id,omitempty"`
	C2SessionID     int64             `json:"c2_session_id,omitempty"`
	BridgeMissing   []string          `json:"bridge_missing,omitempty"`
}

func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	summary := clampIntentSummary(it.Summary)
	if strings.TrimSpace(summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	if rootDesc, rootGoal, rootErr := t.ts.Root(); rootErr == nil {
		for _, src := range []string{rootDesc, rootGoal} {
			src = strings.TrimSpace(src)
			if len(src) < 40 {
				continue
			}
			probe := truncateUTF8Bytes(src, 60)
			if strings.Contains(summary, probe) {
				return 0, fmt.Errorf(
					"意图 summary 是任务目标/描述的复读，不是可执行的子步骤。" +
						"请把它拆成 3–5 条具体意图（如「DNS 解析 + 子域名枚举」「端口扫描与服务识别」「未授权面探测」等），" +
						"每条 summary 写清【对哪个资产 + 做什么具体动作 + 期望产出】；总目标的完整背景留在任务描述里即可，不需要复述。")
			}
		}
	}
	// 先校验锚点（建节点前，避免坏锚点留下孤儿意图）。
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d 不存在于本任务或直接关联任务：parent_ids 必须是已存在的【事实(fact)/发现(finding)】节点 id；顶层全新方向请留空 parent_ids", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d 是 %q 节点，不能作为意图锚点：意图只能锚在已确认的【事实(fact)/发现(finding)】上，不能挂在意图/目标/提示上；顶层全新方向请留空 parent_ids", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	continues := pidList(it.Continues)
	depth := 1
	for _, cid := range continues {
		cn, err := t.ts.GetNodeWithSources(cid)
		if err != nil || cn == nil {
			return 0, fmt.Errorf("continues %d 不存在：continues 只能填已存在的【意图】节点 id", cid)
		}
		if cn.Kind != db.KindIntent {
			return 0, fmt.Errorf("continues %d 是 %q 节点，不能作为接续来源：continues 只能填【意图】id（接续的是一条探索方向）", cid, cn.Kind)
		}
		if cn.State == "running" {
			return 0, fmt.Errorf("continues %d 正在执行中，不能接续：等它结束后再派接续意图", cid)
		}
		// Reset continuation streak whenever the parent intent yielded real discoveries
		// so deep N-hop chains keep progressing, while zero-yield loops remain capped.
		branchDepth := continuationDepthOf(cn) + 1
		if hasContinuationProductiveYield(t.ts, cn.ID) {
			branchDepth = 1
		}
		if branchDepth > depth {
			depth = branchDepth
		}
	}
	if depth > maxContinuationDepth {
		return 0, fmt.Errorf("连续零产出接续代数已达上限（%d 代）：这条方向已经连续 %d 次无新产出，继续接下去是在重复劳动。"+
			"请改为：①换一种本质不同的打法（换入口/换方法/换目标面）；②或直接放弃这个方向，转向尚未覆盖的方向",
			maxContinuationDepth, depth)
	}
	requires := pidList(it.RequiresIntents)
	for _, rid := range requires {
		rn, err := t.ts.GetNode(rid)
		if err != nil || rn == nil {
			return 0, fmt.Errorf("requires_intents %d 不存在于本任务：只能填本任务已存在的意图 id", rid)
		}
		if rn.Kind != db.KindIntent {
			return 0, fmt.Errorf("requires_intents %d 是 %q 节点：只能填意图 id（前置是某条探索方向）", rid, rn.Kind)
		}
		if rn.State == "deleted" {
			return 0, fmt.Errorf("requires_intents %d 已被删除，不能作为前置", rid)
		}
	}
	anchors := pidList(it.AssetIDs)
	// 资产拦截：意图绑定的资产若命中系统资产拦截规则，则禁止下发该意图。
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("资产拦截校验失败：%w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "意图「%s」绑定的资产未通过测试范围校验，请停止对相关资产进行测试：", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	payload := map[string]any{"summary": summary}
	if d := intentDimension(it.Dimension, summary); d != "" {
		payload["dimension"] = d
	}
	if it.Specialist != "" {
		payload["specialist"] = it.Specialist
	}
	if h := strings.TrimSpace(it.Hypothesis); h != "" {
		payload["hypothesis"] = h
	}
	if sc := strings.TrimSpace(it.SuccessCriteria); sc != "" {
		payload["success_criteria"] = sc
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if len(continues) > 0 {
		payload["continues"] = continues
		payload["continuation_depth"] = depth
	}
	if len(requires) > 0 {
		payload["requires_intents"] = requires
	}
	if gp := strings.TrimSpace(it.GoalPrimitiveID); gp != "" {
		payload["goal_primitive_id"] = gp
	}
	if it.C2SessionID > 0 {
		payload["c2_session_id"] = it.C2SessionID
	}
	if len(it.BridgeMissing) > 0 {
		payload["bridge_missing"] = it.BridgeMissing
	}
	if existID, existSum, similar, err := t.ts.FindSimilarOpenIntent(summary); err == nil && similar {
		return 0, fmt.Errorf("已存在高度相似的未完成意图 #%d「%s」，未重复下发；若确实要做不同的事，请在 summary 里写清区别",
			existID, firstLine(existSum, 60))
	}
	if blockMsg := t.reflectionRetryGuard(summary, it.Dimension, it.Specialist, it.Hypothesis, parents, anchors); blockMsg != "" {
		return 0, fmt.Errorf("%s", blockMsg)
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

// dispatchBlackboardIntent enqueues a deduplicated open intent triggered by the
// OODA/blackboard subsystem and wakes the planner/worker frontier.
func (t *ToolSet) dispatchBlackboardIntent(summary string, specialist SpecialistRole, assetID int64, parentNodeID int64, priority int) (int64, bool, error) {
	return t.dispatchBlackboardIntentWithItem(intentItem{
		Summary:    summary,
		Specialist: string(specialist),
		Priority:   priority,
	}, assetID, parentNodeID)
}

func (t *ToolSet) dispatchBlackboardIntentWithItem(it intentItem, assetID int64, parentNodeID int64) (int64, bool, error) {
	if t == nil || t.ts == nil {
		return 0, false, nil
	}
	normSummary := strings.TrimSpace(it.Summary)
	if normSummary == "" {
		return 0, false, fmt.Errorf("intent summary cannot be empty")
	}

	// Deduplicate against currently open or running intents (and goal_primitive_id / c2_session_id)
	// so repeated calls do not flood the frontier with identical directives.
	existing, _ := t.ts.ListByKind(db.KindIntent, 2000)
	for _, n := range existing {
		if n.State != "open" && n.State != "running" {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(n.Payload, &payload) == nil {
			if s, _ := payload["summary"].(string); strings.EqualFold(strings.TrimSpace(s), normSummary) {
				return n.ID, false, nil
			}
			if gp := strings.TrimSpace(it.GoalPrimitiveID); gp != "" {
				if existingGP, _ := payload["goal_primitive_id"].(string); existingGP == gp {
					return n.ID, false, nil
				}
			}
			if it.C2SessionID > 0 {
				if sidNum, ok := payload["c2_session_id"].(float64); ok && int64(sidNum) == it.C2SessionID {
					return n.ID, false, nil
				}
			}
		}
	}

	var assetRaw []json.RawMessage
	if assetID > 0 {
		assetRaw = []json.RawMessage{json.RawMessage(strconv.FormatInt(assetID, 10))}
	}
	var parentRaw []json.RawMessage
	if parentNodeID > 0 {
		if pn, err := t.ts.GetNodeWithSources(parentNodeID); err == nil && pn != nil && (pn.Kind == db.KindFact || pn.Kind == db.KindFinding) {
			parentRaw = []json.RawMessage{json.RawMessage(strconv.FormatInt(parentNodeID, 10))}
		}
	}

	it.Summary = normSummary
	if len(it.AssetIDs) == 0 && len(assetRaw) > 0 {
		it.AssetIDs = assetRaw
	}
	if len(it.ParentIDs) == 0 && len(parentRaw) > 0 {
		it.ParentIDs = parentRaw
	}
	id, err := t.addOneIntent(it)
	if err != nil {
		return 0, false, err
	}
	if t.notify != nil {
		t.notify()
	}
	return id, true, nil
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "生成【探索方向】写入 frontier，并连入探索链路。意图是开放的探索方向，不是固定类型——用 summary 一句话自由描述要探索/验证/利用什么。\n"+
		"★优先批量：一轮筛出的多个新方向放进 intents 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 intents 等长同序（失败项 id=0，详情见 errors）。单条则省略 intents 直接给顶层 summary。",
		obj(map[string]any{
			"intents":    map[string]any{"type": "array", "description": "【优先用这个】要新增的探索方向数组，按顺序处理。每个元素字段同下方顶层字段（summary/specialist/asset_ids/parent_ids/priority）。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":    str("[单条] 一句话描述这个探索方向：做什么+为什么。已写清方向即可，不依赖资产 id。"),
			"specialist": str(FormatSpecialistSchemaDescription()),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "本方向要测试/攻击的【目标资产 id】（**尽量传**，0/1/多个；是 list_assets 返回的资产 id，不是探索节点 id）：这条探索方向针对哪些资产（站点/接口/参数/主机等）。只要方向围绕某些具体资产就务必传上——它是「这条探索打哪些目标」的结构化标记，用于覆盖去重、把意图连入资产链路。仅当纯全局侦察、确实没有具体目标资产时才留空。"},
			"parent_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "上游锚点 id（可选，0/1/多个）：本方向由哪些【已确认的事实(fact)/发现(finding)】综合得出。**只能填已存在的 fact/finding 节点 id,不能填意图/目标/提示**——意图必须锚在已确认知识上,发现驱动而非凭空规划。多个事实共同产生一个新意图就传多个;顶层全新侦察方向请留空（会自动挂到任务起点 origin fact）。"},
			"priority":   intp("优先级 0-10，默认5"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 单条模式：顶层 summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			createdAny := false
			for i, it := range items {
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				createdAny = true
			}

			// 人经主 agent 直投意图 → 若任务已 done（无 open 目标的 goalless 分支），把它
			// 拉回 running，worker 才能领这条意图执行。resumeTask 仅由主 agent 的 Chat 接入
			// (SetResumeTask)；planner 的 ToolSet 为 nil，故 planner 自己调 add_intent 时此段
			// no-op，不影响其正常产意图。意图节点已在上面建好(open)，复活时不会被误判抽干。
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "列出本任务的目标节点及其状态（open/met），用于判断是否达成。",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "当你判断某个发现/事实证明了某个目标达成时调用：把证据节点连到目标节点，并标记目标 met。",
		obj(map[string]any{
			"goal_id":     idp("目标节点 id"),
			"evidence_id": idp("证明它的发现/事实节点 id"),
			"reason":      str("为什么这个证据满足该目标"),
		}, "goal_id", "evidence_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id 和 evidence_id 必填"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id 必须是本任务的目标节点（关联任务目标只读）"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id 必须是本任务或直接关联任务的事实/漏洞节点"), nil
			}
			if msg := capabilityEvidenceErrorForTask(t.ts, t.as, t.taskID, goalNode, evidenceNode); msg != "" {
				return actool.Errorf(msg), nil
			}
			_ = t.ts.Link(ev, db.RelProves, goal)
			// 先原子性检查：若本目标标为 met 将导致全部目标达成，必须在落库 met 之前通过未竟义务守卫，
			// 否则下一次循环会在 !HasOpenGoal() 分支绕过守卫直接标 done。
			goals, gErr := t.ts.ListByKind(db.KindGoal, 1000)
			wouldAllBeMet := false
			if gErr == nil && len(goals) > 0 {
				wouldAllBeMet = true
				for _, g := range goals {
					if g.ID == goal {
						continue
					}
					if g.State != "met" {
						wouldAllBeMet = false
						break
					}
				}
			}
			if wouldAllBeMet {
				if blockReason := t.checkCompletionObligations(ctx); blockReason != "" {
					return actool.Text(fmt.Sprintf("goal %d 的证据已关联；但因全局深度/利用链/覆盖面义务尚未完结（防止过早收敛）：%s。目标保持 open 状态，请补全上述事项后再调用 prove_goal。", goal, blockReason)), nil
				}
				_ = t.ts.SetNodeState(goal, "met")
				t.GoalMet = true
				t.Reason = fmt.Sprintf("所有 %d 个目标均已 met（最后由 goal %d 触发）", len(goals), goal)
				return actool.Text(fmt.Sprintf("goal %d marked met；本任务所有目标均已达成，任务自动判定完成", goal)), nil
			}
			_ = t.ts.SetNodeState(goal, "met")
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "【立即结束整个任务】——仅当你确认任务的【全部目标都已真正达成、整体收官】时才调（注意是任务【整体】完成；仅仅达成了其中某一个目标/某一个 flag/某一个漏洞【不算】——那种情况用 prove_goal 标记该目标即可）。⚠️它不是用来“结束本轮规划”的：本轮没有新意图要派、或在等 worker 产出，都【直接结束本轮即可，不要调本工具】（0 个意图是完全正常的）。正常判定优先用 prove_goal 逐个证明目标；goal_met 只是绕过逐个证明、直接从全局收官的手段。",
		obj(map[string]any{"reason": str("达成理由（必须是目标真正达成的证据，不能是“本轮无新方向”这类结束本轮的理由）")}, "reason"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			if blockReason := t.checkCompletionObligations(ctx); blockReason != "" {
				return actool.Errorf(fmt.Sprintf("拒绝过早结束任务（Never-Stop-Prematurely 守卫拦截）：%s", blockReason)), nil
			}
			t.GoalMet = true
			t.Reason = a.Reason
			return actool.Text("acknowledged: goal marked met"), nil
		})
}

// reflectionRetryGuard blocks verbatim zero-yield retries from RecentReflections while suggesting concrete pivots.
func (t *ToolSet) reflectionRetryGuard(summary, explicitDim, specialist, hypothesis string, parents, anchors []int64) string {
	if t == nil || t.ts == nil || len(parents) > 0 {
		return ""
	}
	dim := intentDimension(explicitDim, summary)
	if dim == "" {
		dim = dimOther
	}
	items, err := t.ts.RecentReflections(40)
	if err != nil || len(items) == 0 {
		return ""
	}
	anchorSet := map[int64]bool{}
	for _, aid := range anchors {
		anchorSet[aid] = true
	}
	hypNorm := strings.ToLower(strings.TrimSpace(hypothesis))
	for _, r := range items {
		if r.WroteBack > 0 || r.Success || r.Dimension != dim {
			continue
		}
		overlap := len(anchors) == 0 && len(r.AssetIDs) == 0
		for _, rid := range r.AssetIDs {
			if anchorSet[rid] {
				overlap = true
				break
			}
		}
		if !overlap {
			continue
		}
		rHyp := strings.ToLower(strings.TrimSpace(r.Hypothesis))
		if hypNorm != "" && hypNorm != rHyp {
			continue
		}
		if specialist != "" && !strings.Contains(strings.ToLower(r.Summary), strings.ToLower(specialist)) && len(anchors) > 0 {
			// Still allow explicitly changing specialist vector if different Hypothesis/Summary; only block same hypothesis/dimension
			if rHyp == "" && hypNorm != "" {
				continue
			}
		}
		pivot := "pivot_to_api_fuzzbrain / pivot_to_concolic_angr / pivot_to_parser_differential"
		if t.taskID > 0 {
			pivot = GetTaskBlackboard(t.taskID).StagnationInfo().SuggestedPivot
		}
		return fmt.Sprintf(
			"反思闸拦截：同维度 [%s] 在重叠资产上刚出现零产出（状态=%s 原因=%q 教训=%q）。请勿原样重复提交：请附带新依据 parent_ids、修改 hypothesis，或切换进攻策略（推荐：%s / blackboard_break_plateau）。",
			dim, r.TerminalState, r.TerminalReason, r.Lesson, pivot,
		)
	}
	return ""
}

// isShallowFindingWaived allows an external-block waiver ONLY when an attempted exploitation/verification
// intent scoped to THAT finding's node, asset, or dimension actually ran and ended blocked/exhausted/terminal —
// text keywords or unrelated blocked intents elsewhere cannot waive L3/L4 validation.
func isShallowFindingWaived(finding *db.Node, evidence string, intents []*db.Node, reflections []db.IntentReflection) bool {
	lowEv := strings.ToLower(evidence)
	if !strings.Contains(lowEv, "外部约束") && !strings.Contains(lowEv, "阻塞") && !strings.Contains(lowEv, "无法验证") {
		return false
	}
	var findingVuln, findingDim string
	findingAssets := map[int64]bool{}
	if finding != nil {
		for _, aid := range finding.Anchors {
			if aid > 0 {
				findingAssets[aid] = true
			}
		}
		if len(finding.Payload) > 0 {
			var fp struct {
				VulnClass string  `json:"vulnclass"`
				AssetIDs  []int64 `json:"asset_ids"`
			}
			_ = json.Unmarshal(finding.Payload, &fp)
			findingVuln = strings.ToLower(strings.TrimSpace(fp.VulnClass))
			findingDim = intentDimension("", fp.VulnClass)
			for _, aid := range fp.AssetIDs {
				if aid > 0 {
					findingAssets[aid] = true
				}
			}
		}
	}
	assetsIntersect := func(ids []int64) bool {
		if len(findingAssets) == 0 || len(ids) == 0 {
			return false
		}
		for _, id := range ids {
			if findingAssets[id] {
				return true
			}
		}
		return false
	}
	for _, r := range reflections {
		st := strings.ToLower(strings.TrimSpace(r.TerminalState))
		if (st != "exhausted" && st != "blocked") || r.ToolCalls <= 0 {
			continue
		}
		dimMatch := findingDim != "" && r.Dimension != "" && strings.EqualFold(r.Dimension, findingDim)
		assetMatch := assetsIntersect(r.AssetIDs)
		if dimMatch && (assetMatch || len(findingAssets) == 0) {
			return true
		}
	}
	for _, it := range intents {
		if it == nil || (it.State != "done" && it.State != "failed") {
			continue
		}
		var ip struct {
			Summary    string  `json:"summary"`
			Specialist string  `json:"specialist"`
			Dimension  string  `json:"dimension"`
			ParentIDs  []int64 `json:"parent_ids"`
			AssetIDs   []int64 `json:"asset_ids"`
		}
		_ = json.Unmarshal(it.Payload, &ip)
		if finding != nil && finding.ID > 0 {
			for _, pid := range ip.ParentIDs {
				if pid == finding.ID {
					return true
				}
			}
		}
		assetMatch := assetsIntersect(it.Anchors) || assetsIntersect(ip.AssetIDs)
		dimMatch := findingDim != "" && strings.EqualFold(strings.TrimSpace(ip.Dimension), findingDim)
		vulnMatch := findingVuln != "" && (strings.Contains(strings.ToLower(ip.Summary), findingVuln) || strings.Contains(strings.ToLower(ip.Dimension), findingVuln))
		if (assetMatch || (len(findingAssets) == 0 && vulnMatch)) && (dimMatch || vulnMatch) && strings.EqualFold(strings.TrimSpace(ip.Specialist), string(RoleExploitArchitect)) {
			return true
		}
	}
	return false
}

// chainBridgeAttemptStats returns completed/failed bridge attempt count and set of tried specialist roles for goal.
func chainBridgeAttemptStats(intents []*db.Node, goalID, goalName string) (int, map[string]bool) {
	triedRoles := map[string]bool{}
	if goalID == "" && goalName == "" {
		return 0, triedRoles
	}
	count := 0
	for _, it := range intents {
		if it == nil || (it.State != "done" && it.State != "failed" && it.State != "exhausted" && it.State != "stopped" && it.State != "blocked" && it.State != "paused") {
			continue
		}
		var ip struct {
			Summary         string `json:"summary"`
			GoalPrimitiveID string `json:"goal_primitive_id"`
			Specialist      string `json:"specialist"`
		}
		_ = json.Unmarshal(it.Payload, &ip)
		if (goalID != "" && ip.GoalPrimitiveID == goalID) ||
			(strings.Contains(ip.Summary, "半成利用链") &&
				((goalID != "" && strings.Contains(ip.Summary, goalID)) ||
					(goalName != "" && strings.Contains(ip.Summary, goalName)))) {
			count++
			if sp := strings.TrimSpace(ip.Specialist); sp != "" {
				triedRoles[sp] = true
			}
		}
	}
	return count, triedRoles
}

func isChainBridgeAttempted(intents []*db.Node, goalID, goalName string) bool {
	cnt, _ := chainBridgeAttemptStats(intents, goalID, goalName)
	return cnt > 0
}

func isHighImpactChainClass(c PrimitiveClass) bool {
	switch c {
	case ClassCodeExecution, ClassAuthBypass, ClassSSRFPivot,
		ClassArbitraryWrite, ClassArbitraryRead, ClassMemoryCorruption,
		ClassCredentialReuse, ClassPrivEsc, ClassLateralMovement:
		return true
	default:
		return false
	}
}

func isChainBridgeExhausted(intents []*db.Node, taskID int64, goalID, goalName string) bool {
	capProf := EffectiveCapabilityProfile(taskID)
	maxAttempts := capProf.ChainBridgeAttempts
	if capProf.IsKnobUnlimited(maxAttempts) {
		cutoff := capProf.Protection.UnlimitedStallCutoff
		return cutoff > 0 && GetTaskBlackboard(taskID).StagnationInfo().ConsecutiveStagnantRounds >= cutoff
	}
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	cnt, _ := chainBridgeAttemptStats(intents, goalID, goalName)
	return cnt >= maxAttempts
}

// checkCoverageGapObligation inspects CoverageMatrix top gaps across all attack asset classes and dimensions.
func checkCoverageGapObligation(m *CoverageMatrix) string {
	if m == nil {
		return ""
	}
	for _, gap := range m.TopGaps {
		if gap.Untested > 0 &&
			(gap.Dimension == dimAuthz || gap.Dimension == dimInjection || gap.Dimension == dimRCE || gap.Dimension == dimSSRF || gap.Dimension == dimUpload || gap.Dimension == dimMemory) {
			return fmt.Sprintf("覆盖矩阵仍有 %d 个 %s 资产未在【%s】维度测试（样本：%s）",
				gap.Untested, gap.AssetType, DimensionLabel(gap.Dimension), strings.Join(gap.Samples, ", "))
		}
	}
	return ""
}

// checkCompletionObligations implements Layer 1 of the Never-Stop-Prematurely guard on both prove_goal & goal_met.
// Respects explicit bounded TimeoutSeconds > 0 deadline exhaustion (clk.Final && clk.DeadlineUnix > 0),
// while keeping unbounded / relentless runs (DeadlineUnix == 0) enforced until all obligations pass.
func (t *ToolSet) checkCompletionObligations(ctx context.Context) string {
	if t == nil {
		return ""
	}
	clk := taskClockFrom(ctx)
	if clk.Final && clk.DeadlineUnix > 0 {
		return ""
	}
	var obligations []string

	// 1. Live CRS background fuzzers / OAST / unconsumed endpoint & seed queues
	if rt := t.CRSRuntime(); rt != nil && rt.HasPendingWork() {
		obligations = append(obligations, "CRS 后台模糊测试守护进程或待测端点/种子队列仍有活跃探索任务未消耗")
	}

	// 2. Unpromoted high-impact ReadyChains and actionable IncompleteChains on Blackboard
	if pg := t.PrimitiveGraph(); pg != nil {
		tb := GetTaskBlackboard(t.taskID)
		snap := tb.ComputeSnapshot(pg)
		chainReadyBlocked := false
		for _, ch := range snap.ReadyChains {
			if tb.IsChainSettled(ch.GoalPrimitive.ID) || !isHighImpactChainClass(ch.GoalPrimitive.Class) {
				continue
			}
			if existingIID, promoted := tb.IsChainPromoted(ch.GoalPrimitive.ID); promoted && existingIID > 0 && t.ts != nil {
				if n, err := t.ts.GetNode(existingIID); err == nil && n != nil && n.State == "done" {
					tb.MarkChainSettled(ch.GoalPrimitive.ID)
					continue
				}
			}
			obligations = append(obligations, fmt.Sprintf("黑板存在尚未武器化验证的就绪利用链 [%s: %s]", ch.GoalPrimitive.Class, ch.GoalPrimitive.Name))
			chainReadyBlocked = true
			break
		}
		if !chainReadyBlocked && t.ts != nil {
			intents, _ := t.ts.ListByKind(db.KindIntent, 300)
			for _, inc := range snap.IncompleteChains {
				if tb.IsChainSettled(inc.GoalPrimitive.ID) || len(inc.UnsatisfiedRequirements) == 0 {
					continue
				}
				if !isHighImpactChainClass(inc.GoalPrimitive.Class) {
					continue
				}
				if isChainBridgeExhausted(intents, t.taskID, inc.GoalPrimitive.ID, inc.GoalPrimitive.Name) {
					tb.MarkChainSettled(inc.GoalPrimitive.ID)
					continue
				}
				obligations = append(obligations, fmt.Sprintf("黑板存在尚可补齐前置条件的半成利用链 [%s: %s, 缺 %s:%s]",
					inc.GoalPrimitive.Class, inc.GoalPrimitive.Name,
					inc.UnsatisfiedRequirements[0].Type, inc.UnsatisfiedRequirements[0].Key))
				break
			}
		}
	}

	// 3. Shallow High/Critical (and impact-required Medium) findings missing L3/L4 impact evidence
	if t.ts != nil && t.taskID > 0 {
		if fNodes, err := t.ts.ListByKind(db.KindFinding, 500); err == nil {
			intents, _ := t.ts.ListByKind(db.KindIntent, 500)
			reflections, _ := t.ts.RecentReflections(60)
			shallowCount := 0
			for _, n := range fNodes {
				var p struct {
					Severity  string `json:"severity"`
					VulnClass string `json:"vulnclass"`
					Evidence  string `json:"evidence"`
				}
				_ = json.Unmarshal(n.Payload, &p)
				sev := strings.ToLower(strings.TrimSpace(p.Severity))
				if sev != "critical" && sev != "high" && sev != "medium" {
					continue
				}
				rev := ReviewEvidenceForTask(t.taskID, sev, p.VulnClass, p.Evidence)
				if sev == "medium" {
					impactReq := false
					for _, chk := range rev.Checks {
						if chk.ID == "impact" && chk.Required {
							impactReq = true
							break
						}
					}
					if !impactReq {
						continue
					}
				}
				if isShallowFindingWaived(n, p.Evidence, intents, reflections) {
					continue
				}
				if strings.TrimSpace(p.Evidence) == "" || len(rev.Missing) > 0 {
					shallowCount++
				}
			}
			if shallowCount > 0 {
				obligations = append(obligations, fmt.Sprintf("有 %d 条高影响漏洞尚停在存在性证据、缺少 L3/L4 全量危害证明", shallowCount))
			}
		}
	}

	// 4. Core untested attack surface gaps across all 6 dimensions
	if t.as != nil && t.ts != nil && t.taskID > 0 && !t.coverageDisabled {
		if msg := checkCoverageGapObligation(CoverageMatrixForTask(t.as, t.ts, t.taskID)); msg != "" {
			obligations = append(obligations, msg)
		}
	}

	// 5. Recoverable blocked / exhausted intents still under CapabilityProfile reopen budget
	if t.ts != nil && t.taskID > 0 {
		if iNodes, err := t.ts.ListByKind(db.KindIntent, 200); err == nil {
			capProf := EffectiveCapabilityProfile(t.taskID)
			maxRecover := capProf.MaxBlockedAutoRecover
			unlimitedRecover := capProf.IsKnobUnlimited(maxRecover)
			stalledUnlimited := false
			if unlimitedRecover {
				cutoff := capProf.Protection.UnlimitedStallCutoff
				if cutoff > 0 && GetTaskBlackboard(t.taskID).StagnationInfo().ConsecutiveStagnantRounds >= cutoff {
					stalledUnlimited = true
				}
			}
			recoverable := 0
			for _, n := range iNodes {
				if n == nil {
					continue
				}
				if n.State != "exhausted" && !(n.State == "blocked" && strings.TrimSpace(n.BlockedReason) != "") {
					continue
				}
				cnt := 0
				if len(n.Payload) > 0 {
					var meta struct {
						RecoverCount int `json:"recover_count"`
					}
					if json.Unmarshal(n.Payload, &meta) == nil {
						cnt = meta.RecoverCount
					}
				}
				if (unlimitedRecover && !stalledUnlimited) || (!unlimitedRecover && cnt < maxRecover) {
					recoverable++
				}
			}
			if recoverable > 0 {
				obligations = append(obligations, fmt.Sprintf("仍有 %d 条可恢复阻塞或中断意图尚未重开闭环", recoverable))
			}
		}
	}

	return strings.Join(obligations, "；")
}

// --- worker write tools ---

func (t *ToolSet) retireIntent() actool.CoreTool {
	return t.writeExpTool("retire_intent",
		"退役【尚未开始】的排队意图（open）。当你的新事实已否定某条意图的前提时调用，例如目标被证实是死目标、"+
			"真实业务入口已在别处定位到、或该方向已被结论排除。退役不删除证据/血缘，只置为 deleted 并记录原因，"+
			"之后不会再被 worker 领取。正在执行的意图不能退役——先用 kill_work 终止。\n"+
			"护栏：每轮上限由运行配置决定（默认 24 条）；因『重复』退役必须用 superseded_by 指明存活的替代意图（不能指向已退役的）；"+
			"声称『前提失效』时必须在 reason 里引用否定它的事实/finding 节点号。",
		obj(map[string]any{
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要退役的意图节点 id（必须是 open 状态，可多条；受每轮累计上限约束）"},
			"reason": str("退役原因（必填）：写清哪条事实否定了它的前提，或为什么不再需要这条方向"),
			"superseded_by": map[string]any{"type": "array", "items": map[string]any{"type": "integer"},
				"description": "【因重复而退役时必填】替代它的存活意图 id（open/running/done）。禁止指向已 deleted 的意图——那会造成覆盖断链。前提失效类退役不需要填。"},
		}, "ids", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IDs          []json.RawMessage `json:"ids"`
				Reason       string            `json:"reason"`
				SupersededBy []json.RawMessage `json:"superseded_by"`
			}
			_ = json.Unmarshal(in, &a)
			ids := pidList(a.IDs)
			reason := strings.TrimSpace(a.Reason)
			sup := pidList(a.SupersededBy)
			if len(ids) == 0 {
				return actool.Errorf("ids 不能为空"), nil
			}
			if reason == "" {
				return actool.Errorf("reason 必填：写清是哪条事实/结论否定了它的前提"), nil
			}
			retireLimit := EffectiveMaxIntentRetirePerRun()
			if remaining := retireLimit - t.retiredThisRun; remaining <= 0 {
				return actool.Errorf(fmt.Sprintf("本轮退役已达上限 %d 条：先让 worker 消化积压，下一轮再清理（避免一轮清空导致链式误伤）", retireLimit)), nil
			} else if len(ids) > remaining {
				return actool.Errorf(fmt.Sprintf("本轮最多还能退役 %d 条，本次提交 %d 条：请分轮处理，优先保留证据更完整的替代方向", remaining, len(ids))), nil
			}
			if len(sup) > 0 {
				for _, sid := range sup {
					if sid <= 0 {
						continue
					}
					for _, id := range ids {
						if sid == id {
							return actool.Errorf(fmt.Sprintf("superseded_by 不能指向本次要退役的意图 #%d（自指替代等于没有覆盖）", sid)), nil
						}
					}
					sn, err := t.ts.GetNode(sid)
					if err != nil || sn == nil {
						return actool.Errorf(fmt.Sprintf("superseded_by #%d 不存在：替代必须是本任务已存在的意图", sid)), nil
					}
					if sn.Kind != db.KindIntent {
						return actool.Errorf(fmt.Sprintf("superseded_by #%d 是 %q 节点：只能是意图 id", sid, sn.Kind)), nil
					}
					switch sn.State {
					case "open", "running", "done":
					default:
						return actool.Errorf(fmt.Sprintf("superseded_by #%d 当前状态为 %s：替代已被退役/终止，禁止链式退役", sid, sn.State)), nil
					}
				}
				reason += "；替代意图：" + joinNodeRefs(sup)
			}
			if reasonClaimsPremiseInvalid(reason) && !t.reasonCitesKnowledge(reason) {
				return actool.Errorf("reason 声称『前提失效/被否定』但没有引用任何现存 fact/finding 节点号：请写出否定它的事实 id，或改为 superseded_by 表达重复"), nil
			}
			retired := []int64{}
			errs := map[string]string{}
			for _, id := range ids {
				key := strconv.FormatInt(id, 10)
				n, err := t.ts.GetNode(id)
				if err != nil || n == nil {
					errs[key] = "意图不存在"
					continue
				}
				if n.Kind != db.KindIntent {
					errs[key] = "不是意图节点：" + n.Kind
					continue
				}
				switch n.State {
				case "open":
				case "running", "paused":
					errs[key] = "正在执行：先用 kill_work 终止，再退役"
					continue
				default:
					errs[key] = "已是终态（" + n.State + "），无需退役"
					continue
				}
				if _, err := t.ts.SoftDeleteIntent(id, "planner 退役："+reason); err != nil {
					errs[key] = err.Error()
					continue
				}
				t.retiredThisRun++
				retired = append(retired, id)
			}
			out := map[string]any{"retired": retired, "retired_this_round": t.retiredThisRun, "round_limit": retireLimit}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func reasonClaimsPremiseInvalid(reason string) bool {
	for _, w := range []string{"前提", "否定", "失效", "证伪", "已被回答", "死目标"} {
		if strings.Contains(reason, w) {
			return true
		}
	}
	return false
}

func (t *ToolSet) reasonCitesKnowledge(reason string) bool {
	for _, id := range nodeRefIDs(reason) {
		n, err := t.ts.GetNode(id)
		if err != nil || n == nil {
			continue
		}
		if n.Kind == db.KindFact || n.Kind == db.KindFinding {
			return true
		}
	}
	return false
}

func nodeRefIDs(s string) []int64 {
	var out []int64
	for i := 0; i < len(s); i++ {
		if s[i] != '#' {
			continue
		}
		j := i + 1
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j > i+1 {
			if n, err := strconv.ParseInt(s[i+1:j], 10, 64); err == nil && n > 0 && n < 1<<40 {
				out = append(out, n)
			}
		}
		i = j
	}
	return out
}

func joinNodeRefs(ids []int64) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, "#"+strconv.FormatInt(id, 10))
	}
	return strings.Join(parts, "/")
}

func quoteShell(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func clipText(s string, n int) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func (t *ToolSet) scopeGuardError(ids []int64) string {
	if !t.ScopeWriteGuard || t.as == nil || t.taskID <= 0 || len(ids) == 0 {
		return ""
	}
	own, source, foreign, err := t.as.ClassifyAssetsForTask(t.taskID, ids)
	if err != nil {
		return ""
	}
	_ = own
	if t.ScopeInheritWrites {
		source = nil
	}
	if len(source) == 0 && len(foreign) == 0 {
		return ""
	}
	label := func(ids []int64) string {
		assets, err := t.as.GetByIDs(ids)
		if err != nil {
			return ""
		}
		parts := make([]string, 0, len(assets))
		for _, a := range assets {
			if a == nil {
				continue
			}
			name := a.Domain
			if name == "" {
				name = a.URL
			}
			if name == "" {
				name = a.IP
			}
			parts = append(parts, fmt.Sprintf("#%d(%s)", a.ID, name))
		}
		return strings.Join(parts, ", ")
	}
	return fmt.Sprintf("授权边界守卫拒绝写回：目标资产超出本任务自有范围（source=%s, foreign=%s）；请先在规划端核实归属后写回。", label(source), label(foreign))
}

func (t *ToolSet) lookupPlatformTaxonomy() actool.CoreTool {
	return readTool(
		"lookup_platform_taxonomy",
		"查询当前任务选定平台（Bugcrowd VRT / YesWeHack / Intigriti）的真实漏洞分类与条目，返回匹配条目及 [ALLOWED]/[DISALLOWED] 范围状态、规范优先级（如 P1–P5）和评分模式（taxonomy_priority / cvss31）。调用 report_finding 之前应先调用此工具确认精确 taxonomy_entry，避免误报未勾选档位或用错变体。",
		obj(map[string]any{
			"query":    str("漏洞关键词、漏洞类别、CWE 或特征（例如 IDOR、UUID、XSS、Reflected、source map、SSRF、CWE-79）"),
			"platform": str("可选：当任务未配置 Program Profile 时指定平台（bugcrowd|yeswehack|intigriti）；任务已配置时自动使用任务平台"),
			"limit":    map[string]any{"type": "integer", "description": "最多返回条数（默认 15，上限 30）"},
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query    string `json:"query"`
				Platform string `json:"platform"`
				Limit    int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败: " + err.Error()), nil
			}
			effProfile := t.programProfile
			if effProfile == nil && t.taskID > 0 {
				effProfile = GetTaskProgramProfile(t.taskID)
			}
			platform := strings.TrimSpace(a.Platform)
			var allowedCats []string
			scoringMode := db.ScoringModeCVSS31
			if effProfile != nil && !effProfile.IsZero() {
				if effProfile.Platform != "" {
					platform = effProfile.Platform
				}
				allowedCats = effProfile.AllowedTaxonomyCategories
				scoringMode = effProfile.EffectiveScoringMode()
			}
			lookupProf := effProfile
			if lookupProf == nil || lookupProf.Platform == "" {
				lookupProf = &db.ProgramProfile{
					Platform:                  platform,
					AllowedTaxonomyCategories: allowedCats,
				}
			}
			tax, ok := db.GetPlatformTaxonomy(lookupProf.Platform)
			if !ok || tax == nil {
				return jsonResult(map[string]any{
					"platform":     lookupProf.Platform,
					"scoring_mode": scoringMode,
					"has_taxonomy": false,
					"note":         "当前任务未启用内置 VRT 分类目录（如 HackerOne 或未指定平台），按 FIRST.org CVSS 3.1 实际 C/I/A 影响定级；report_finding 无需填写 taxonomy_entry。",
				})
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 15
			}
			if limit > 30 {
				limit = 30
			}
			matches := db.LookupTaxonomyEntries(lookupProf, a.Query, limit)
			guidance := "请选择最精确匹配实际已验证条件的条目（例如对象标识为不可枚举 UUIDv4 时应选 Non-Iterable / Complex Object Identifiers 变体而非 Iterable）。"
			if tax.ScoringMode == db.ScoringModeTaxonomyPriority {
				guidance += " 当前平台采用 taxonomy_priority 模式：VRT 条目对应的规范优先级（P1–P5）为权威级别，不可用原始 CVSS 4.x–6.x 强行抬升。"
			} else {
				guidance += " 当前平台采用 cvss31 模式：须同时满足已选分类范围与 FIRST.org CVSS 3.1 实测分数档位。"
			}
			return jsonResult(map[string]any{
				"platform":           tax.Platform,
				"display_name":       tax.DisplayName,
				"scoring_mode":       tax.ScoringMode,
				"has_taxonomy":       true,
				"allowed_categories": allowedCats,
				"count":              len(matches),
				"matches":            matches,
				"guidance":           guidance,
			})
		},
	)
}

func (t *ToolSet) addFinding() actool.CoreTool {
	return rawWriteTool("report_finding", "记录确认的漏洞，用 evidence 提供命令输出、日志等可验证证据。若任务配置了平台 VRT/分类（Bugcrowd/YesWeHack/Intigriti），请先调 lookup_platform_taxonomy 确认精确条目并传入 taxonomy_entry。任务上下文传当前 intent_id。返回的 finding_id 是独立漏洞记录 ID，finding_node_id 是探索节点 ID（第一行保留该节点编号）。", obj(map[string]any{
		"vulnclass": str("漏洞类别"), "name": str("漏洞名称"), "severity": str("critical|high|medium|low"), "summary": str("发现摘要"),
		"intent_id": idp("当前任务的意图 id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "受影响资产 id"},
		"evidence":         str("证据/PoC 文本"),
		"taxonomy_entry":   str("当任务配置了 Bugcrowd/YesWeHack/Intigriti 平台分类时必填：由 lookup_platform_taxonomy 返回的精确官方条目名（例如 Broken Access Control (BAC) > Insecure Direct Object References (IDOR) > Modify Sensitive Information(Iterable Object Identifiers) 或 IDOR (Insecure Direct Object Reference)）"),
		"cvss_vector":      str("推荐填写（YesWeHack/Intigriti/HackerOne 必填）：官方 FIRST.org CVSS 3.1 基础向量（如 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N）；C:N/I:N/A:N（0.0）将自动隔离。Bugcrowd 等 taxonomy_priority 平台以 VRT 规范优先级为准，不可用 CVSS 抬升 P4/P5"),
		"cwe_id":           str("可选：CWE 编号（如 CWE-639）"),
		"target_endpoint":  str("可选：受影响完整 URL / API 路径 / Android 组件 / Cloud 资源"),
		"http_method":      str("可选：HTTP 方法或传输方式（GET/POST/PUT/Binder/...）"),
		"parameter":        str("可选：受控参数名或字段路径（如 q / invoice_id）"),
		"vulnerable_part":  str("可选（YesWeHack 建议填写）：13 选 1 受影响部位（如 GET Parameter / POST Parameter / Path / Header / Cookie / Others）"),
		"preconditions":    str("可选：利用前置条件与鉴权要求（无则填 None (Unauthenticated)）"),
		"root_cause_key":   str("可选：跨端点标识同一根因的稳定短标识"),
		"evidence_hint_id": idp("可选：本任务中对应此漏洞的提示节点 ID，自动携带其结构化 traffic_refs；不能引用继承提示或其他漏洞的提示"),
		"traffic_refs": map[string]any{"type": "array", "description": "可选；HTTP/HTTPS 漏洞先检索并逐条核实请求/响应确实支持漏洞结论，再按复现顺序填写真实 ID。TCP 等非 HTTP 漏洞、未采集或找不到确切记录时省略或传 []，不阻止上报；可在 evidence 说明原因并提供其他可验证证据。不要猜测 ID、按域名/时间推定关联或仅为补包重复探测。用途 baseline 正常对照 / proof 漏洞证明 / verification 补充验证 / supporting 辅助证据。",
			"items": obj(map[string]any{"traffic_id": str("traffic_search 返回的真实流量 ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("该流量如何支持漏洞结论")}, "traffic_id")},
	}, "vulnclass", "severity", "summary"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			TaxonomyEntry                                string            `json:"taxonomy_entry"`
			CVSSVector                                   string            `json:"cvss_vector"`
			CWEID                                        string            `json:"cwe_id"`
			TargetEndpoint                               string            `json:"target_endpoint"`
			HTTPMethod                                   string            `json:"http_method"`
			Parameter                                    string            `json:"parameter"`
			VulnerablePart                               string            `json:"vulnerable_part"`
			Preconditions                                string            `json:"preconditions"`
			RootCauseKey                                 string            `json:"root_cause_key"`
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
		}
		normalizedNote := ""
		normIn := in
		if norm, nerr := normalizeToolInput(in, "finding", "vulnerability", "result", "data"); nerr == nil {
			normIn = norm
			var orig bytes.Buffer
			if json.Compact(&orig, in) == nil && string(norm) != orig.String() {
				normalizedNote = "已自动归一写入参数格式"
			}
		}
		if err := json.Unmarshal(normIn, &a); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		a.VulnClass = db.NormalizeVulnClass(a.VulnClass)
		if a.VulnClass == "" {
			a.VulnClass = deriveVulnClass(a.Name + " " + a.Summary + " " + a.Evidence)
		}
		if strings.TrimSpace(a.Summary) == "" {
			a.Summary = firstLine(strings.TrimSpace(a.Name+" "+a.Evidence), 160)
		}
		if strings.TrimSpace(a.Name) == "" {
			a.Name = a.VulnClass
		}
		if strings.TrimSpace(a.Severity) == "" {
			return actool.Errorf("severity 必填（critical|high|medium|low），禁止省略并默认落入 medium"), nil
		}
		if normSev, okSev := db.NormalizeProgramSeverity(a.Severity); okSev {
			a.Severity = normSev
		}
		if !db.ValidSeverity(a.Severity) {
			return actool.Errorf(fmt.Sprintf("severity %q 非法；仅允许 critical|high|medium|low|info（或 P1–P5）", a.Severity)), nil
		}
		effProfile := t.programProfile
		if effProfile == nil && t.taskID > 0 {
			effProfile = GetTaskProgramProfile(t.taskID)
		}
		platform := ""
		if effProfile != nil {
			platform = effProfile.Platform
		}
		if effProfile != nil && !effProfile.IsZero() {
			if excluded, reason := effProfile.IsVulnClassExcluded(a.VulnClass, a.Name, a.Summary); excluded {
				return actool.Errorf("report_finding 被 Program Profile 漏洞分类门控拦截：" + reason), nil
			}
		}

		// Parse CVSS 3.1 vector first so we know its exact score (e.g. 0.0), but apply
		// taxonomy resolution BEFORE deciding whether CVSS may set internal severity.
		var cvssRes *db.CVSS31Result
		rawVec := strings.TrimSpace(a.CVSSVector)
		explicitVec := rawVec != ""
		if rawVec == "" {
			rawVec = db.ExtractCVSS31Vector(a.Evidence + "\n" + a.Summary)
		}
		if rawVec != "" {
			res, verr := db.ParseAndScoreCVSS31(rawVec, platform)
			if verr != nil {
				if explicitVec {
					return actool.Errorf("cvss_vector 格式错误（需符合 FIRST.org CVSS 3.1 规范，例如 CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N）: " + verr.Error()), nil
				}
			} else {
				cvssRes = res
			}
		}

		// Pre-Reporter platform taxonomy resolution (zero platform hardcoding; driven by PlatformTaxonomy).
		var taxRes *db.TaxonomyResolution
		rawTaxEntry := strings.TrimSpace(a.TaxonomyEntry)
		if rawTaxEntry == "" {
			rawTaxEntry = extractStoredTaxonomyEntry(a.Evidence)
		}
		if effProfile != nil {
			if _, hasTax := db.GetPlatformTaxonomy(effProfile.Platform); hasTax {
				isZeroImpact := a.Severity == "info" || (cvssRes != nil && cvssRes.Score <= 0.0)
				if rawTaxEntry != "" {
					resolved, ok := db.ResolveTaxonomyEntry(effProfile, rawTaxEntry)
					if !ok {
						matches := db.LookupTaxonomyEntries(effProfile, rawTaxEntry, 6)
						var sug []string
						for _, m := range matches {
							sug = append(sug, fmt.Sprintf("%s %s (%s)", m.Tag, m.Name, m.CategoryLabel))
						}
						msg := fmt.Sprintf("taxonomy_entry %q 不存在于 %s 官方分类目录中。请先调用 lookup_platform_taxonomy 查询并传入精确条目名。", rawTaxEntry, effProfile.Platform)
						if len(sug) > 0 {
							msg += " 候选匹配：" + strings.Join(sug, " ; ")
						}
						return actool.Errorf(msg), nil
					}
					taxRes = &resolved
					taxLine := fmt.Sprintf("[Taxonomy: %s | Category: %s]", taxRes.Entry.Name, taxRes.Category.Label)
					if !strings.Contains(strings.ToLower(a.Evidence), strings.ToLower(taxRes.Entry.Name)) {
						if strings.TrimSpace(a.Evidence) == "" {
							a.Evidence = taxLine
						} else {
							a.Evidence = strings.TrimSpace(a.Evidence) + "\n" + taxLine
						}
					}
					if taxRes.ScoringMode == db.ScoringModeTaxonomyPriority && taxRes.CanonicalSeverity != "" {
						a.Severity = taxRes.CanonicalSeverity
					}
				} else if !isZeroImpact && (effProfile.StrictTaxonomy || len(effProfile.AllowedTaxonomyCategories) > 0) {
					matches := db.LookupTaxonomyEntries(effProfile, a.VulnClass+" "+a.Name, 6)
					var sug []string
					for _, m := range matches {
						sug = append(sug, fmt.Sprintf("%s %s (%s)", m.Tag, m.Name, m.CategoryLabel))
					}
					msg := fmt.Sprintf("当前任务启用了 %s 平台分类门控，report_finding 必须传入精确 taxonomy_entry。请先调用 lookup_platform_taxonomy 核实真实条目（含 [ALLOWED]/[DISALLOWED] 标记）。", effProfile.Platform)
					if len(sug) > 0 {
						msg += " 候选参考：" + strings.Join(sug, " ; ")
					}
					return actool.Errorf(msg), nil
				}
			}
		}

		// Apply CVSS 3.1 internal severity ONLY when not governed by a canonical taxonomy_priority entry
		// (mathematical 0.0 / C:N/I:N/A:N always downgrades to info/P5 regardless of platform).
		if cvssRes != nil {
			if cvssRes.Score <= 0.0 {
				a.Severity = "info"
			} else if taxRes == nil || taxRes.ScoringMode != db.ScoringModeTaxonomyPriority || taxRes.CanonicalSeverity == "" {
				a.Severity = cvssRes.InternalSeverity
			}
			if !strings.Contains(strings.ToUpper(a.Evidence), cvssRes.Vector) {
				cvssLine := fmt.Sprintf("[CVSS 3.1: %s | Score: %.1f (%s)]", cvssRes.Vector, cvssRes.Score, cvssRes.PlatformRating)
				if strings.TrimSpace(a.Evidence) == "" {
					a.Evidence = cvssLine
				} else {
					a.Evidence = strings.TrimSpace(a.Evidence) + "\n" + cvssLine
				}
			}
		}

		quarantined := false
		quarantineReason := ""
		if taxRes != nil && !taxRes.InSelectedScope {
			quarantined = true
			quarantineReason = fmt.Sprintf("平台分类 %q (%s) 不在当前 Program Profile 已勾选范围内", taxRes.Entry.Name, taxRes.Category.Label)
		}
		if !quarantined && effProfile != nil && !effProfile.IsZero() {
			var okSev bool
			var reason string
			if effProfile.EffectiveScoringMode() == db.ScoringModeTaxonomyPriority {
				okSev, reason = effProfile.IsSeverityAllowed(a.Severity)
			} else if cvssRes != nil {
				okSev, reason = effProfile.IsCVSSAllowed(cvssRes)
			} else {
				okSev, reason = effProfile.IsSeverityAllowed(a.Severity)
			}
			if !okSev {
				quarantined = true
				if effProfile.EffectiveScoringMode() == db.ScoringModeTaxonomyPriority && taxRes != nil {
					quarantineReason = fmt.Sprintf("平台 VRT 条目 %q 规范优先级为 %s（%s），%s", taxRes.Entry.Name, taxRes.Category.Label, db.PlatformSeverityLabel(platform, a.Severity), reason)
				} else if cvssRes != nil {
					quarantineReason = fmt.Sprintf("CVSS 3.1 %s 计算得分 %.1f（%s），%s", cvssRes.Vector, cvssRes.Score, cvssRes.PlatformRating, reason)
				} else {
					quarantineReason = reason
				}
			}
		}
		if !quarantined && (a.Severity == "info" || (cvssRes != nil && cvssRes.Score <= 0.0)) {
			if effProfile == nil || !effProfile.AllowsInformative() {
				quarantined = true
				if cvssRes != nil {
					quarantineReason = fmt.Sprintf("CVSS 3.1 %s 数学得分为 0.0（%s，无实质 C/I/A 影响）", cvssRes.Vector, cvssRes.PlatformRating)
				} else {
					quarantineReason = "Informative / P5 级别（无实质安全影响）"
				}
			}
		}
		// Self-contradicting claim / proof-consistency gate (works with or without VRT and with or without findingAuditor).
		if consVerdict, consQuar, consReason, consGuidance := evaluateProofConsistency(findingAuditCandidate{
			TaskID:         t.taskID,
			VulnClass:      a.VulnClass,
			Name:           a.Name,
			Severity:       a.Severity,
			TaxonomyEntry:  rawTaxEntry,
			CVSSVector:     a.CVSSVector,
			Summary:        a.Summary,
			Evidence:       a.Evidence,
			ProgramProfile: effProfile,
		}, taxRes); consVerdict != "" {
			switch consVerdict {
			case "quarantine":
				if consQuar {
					a.Severity = "info"
					quarantined = true
					quarantineReason = consReason
				}
			case "needs_verification":
				return actool.Errorf(fmt.Sprintf("report_finding 证据一致性校验未通过：%s。%s", consReason, consGuidance)), nil
			}
		}
		if !quarantined {
			if msg := validateFindingEvidence(a.Severity, a.Evidence); msg != "" {
				return actool.Errorf(msg), nil
			}
			if msg := validateMechanicalEvidenceForTask(t.taskID, a.Severity, a.Evidence); msg != "" {
				return actool.Errorf(msg), nil
			}
		}
		if t.ts == nil {
			// Taskless interactive solo pentest fallback: store verified findings in local scratch store
			// (+ solo_findings.jsonl when runDir is set) instead of failing on nil exploration store.
			statusLabel := "recorded_solo_scratch"
			if quarantined {
				statusLabel = "quarantined_solo_scratch"
			}
			rec := func() map[string]any {
				t.scratchMu.Lock()
				defer t.scratchMu.Unlock()
				t.loadSoloScratchFindingsLocked()
				maxSoloNum := len(t.scratchFindings)
				for _, sf := range t.scratchFindings {
					if idStr, _ := sf["id"].(string); strings.HasPrefix(idStr, "solo-") {
						if n, perr := strconv.Atoi(strings.TrimPrefix(idStr, "solo-")); perr == nil && n >= maxSoloNum {
							maxSoloNum = n
						}
					}
				}
				soloID := fmt.Sprintf("solo-%d", maxSoloNum+1)
				rec := map[string]any{
					"id":        soloID,
					"vulnclass": a.VulnClass,
					"name":      a.Name,
					"severity":  a.Severity,
					"summary":   a.Summary,
					"evidence":  a.Evidence,
					"status":    statusLabel,
					"ts":        time.Now().UTC().Format(time.RFC3339),
				}
				if quarantined && quarantineReason != "" {
					rec["quarantine_reason"] = quarantineReason
				}
				t.scratchFindings = append(t.scratchFindings, rec)
				if strings.TrimSpace(t.runDir) != "" {
					if dstPath, perr := sandbox.ResolveConfinedPath(t.runDir, "solo_findings.jsonl", false); perr == nil {
						if line, merr := json.Marshal(rec); merr == nil {
							if f, ferr := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); ferr == nil {
								_, _ = f.Write(append(line, '\n'))
								_ = f.Close()
							}
						}
					}
				}
				return rec
			}()
			t.writes.Findings++
			if !quarantined {
				RecordKBTechniqueAsync(KBTechniqueInput{
					Title:       a.Name,
					Description: a.Summary,
					Detail:      a.Evidence,
					VulnClass:   a.VulnClass,
					Source:      "report_finding",
					TaskID:      t.taskID,
					CreatedBy:   t.worker,
				})
			}
			soloID, _ := rec["id"].(string)
			respJSON, _ := json.Marshal(rec)
			return actool.Text("finding recorded (solo_scratch): " + soloID + "\n" + string(respJSON)), nil
		}
		verifyNote := ""
		ledger, verifyMode := ToolOutputsFromContext(ctx)
		if ledger != nil && verifyMode != EvidenceVerifyOff && strings.TrimSpace(a.Evidence) != "" {
			matched, total := ledger.VerifyEvidence(a.Evidence)
			switch evidenceVerdict(matched, total) {
			case "none":
				if verifyMode == EvidenceVerifyBlock && !quarantined && (a.Severity == "critical" || a.Severity == "high" || a.Severity == "medium") {
					return actool.Errorf(fmt.Sprintf(
						"证据逐字回验未通过：evidence 里没有任何一行能在本次工具输出中找到出处（已比对 %d 行有效内容）。"+
							"critical/high/medium 必须带本会话真实命令输出：请把工具回显中的关键行原样粘进 evidence（命令 + 输出特征），"+
							"或改用 record_fact 记为待验证线索。", total)), nil
				}
				verifyNote = fmt.Sprintf("⚠️ 证据出处核对：0/%d 行可在本次工具输出中逐字找到——报告读者将无法复核，建议补粘命令与输出原文。", total)
			case "partial":
				verifyNote = fmt.Sprintf("⚠️ 证据出处核对：仅 %d/%d 行可在本次工具输出中逐字找到，其余为转述；关键结论请引用原文。", matched, total)
			}
		}
		review := ReviewEvidenceForTask(t.taskID, a.Severity, a.VulnClass, a.Evidence)
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id 必须为有效的提示节点 ID；无交接提示时省略"), nil
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if msg := t.scopeGuardError(pidList(a.AssetIDs)); msg != "" {
			return actool.Errorf(msg), nil
		}
		var auditRep *findingAuditReport
		if t.findingAuditor != nil {
			existing := t.existingFindingsForAudit(ctx, t.taskID)
			rep := evaluateFindingCandidate(findingAuditCandidate{
				TaskID:         t.taskID,
				VulnClass:      a.VulnClass,
				Name:           a.Name,
				Severity:       a.Severity,
				TaxonomyEntry:  rawTaxEntry,
				CVSSVector:     a.CVSSVector,
				Summary:        a.Summary,
				Evidence:       a.Evidence,
				RootCauseKey:   a.RootCauseKey,
				AssetIDs:       pidList(a.AssetIDs),
				TrafficRefs:    refs,
				ProgramProfile: effProfile,
			}, existing)
			if rep.Verdict == "quarantine" {
				quarantined = true
				if rep.QuarantineReason != "" {
					quarantineReason = rep.QuarantineReason
				}
			} else if rep.Verdict == "reject_false_positive" || rep.Verdict == "duplicate" ||
				(rep.Verdict == "needs_verification" && (a.Severity == "critical" || a.Severity == "high" || a.Severity == "medium")) {
				b, _ := json.Marshal(rep)
				return actool.Errorf(fmt.Sprintf("report_finding 被反误报门控拦截 (%s): %s", rep.Verdict, string(b))), nil
			}
			auditRep = &rep
		}
		storedSeverity := a.Severity
		if !db.ValidSeverity(storedSeverity) {
			return actool.Errorf(fmt.Sprintf("severity %q 非法；仅允许 critical|high|medium|low|info", storedSeverity)), nil
		}
		storedSummary := a.Summary
		initialStatus := db.FindingPending
		if quarantined {
			initialStatus = db.FindingIgnored
			if !strings.HasPrefix(storedSummary, "[Quarantined") {
				storedSummary = fmt.Sprintf("[Quarantined · %s] %s", quarantineReason, storedSummary)
			}
		}
		resolvedTax := rawTaxEntry
		if taxRes != nil && strings.TrimSpace(taxRes.Entry.Name) != "" {
			resolvedTax = taxRes.Entry.Name
		}
		resolvedCWE := strings.TrimSpace(a.CWEID)
		if resolvedCWE == "" && taxRes != nil && strings.TrimSpace(taxRes.Entry.CWE) != "" {
			resolvedCWE = strings.TrimSpace(taxRes.Entry.CWE)
		}
		resolvedCVSSVec := strings.TrimSpace(rawVec)
		var resolvedCVSSScore float64
		if cvssRes != nil {
			resolvedCVSSVec = cvssRes.Vector
			resolvedCVSSScore = cvssRes.Score
		}
		resolvedAuditVerdict := ""
		resolvedTriageReason := quarantineReason
		if auditRep != nil {
			resolvedAuditVerdict = auditRep.Verdict
			if resolvedTriageReason == "" && len(auditRep.Reasons) > 0 {
				resolvedTriageReason = strings.Join(auditRep.Reasons, "; ")
			}
		}
		resolvedLang := db.ReportLangZH
		if effProfile != nil {
			resolvedLang = effProfile.EffectiveReportLanguage()
		}
		input := db.RecordFindingInput{
			TaskID:               t.taskID,
			ExplorationID:        t.ts.ID(),
			IntentID:             pid(a.IntentID),
			VulnClass:            a.VulnClass,
			Name:                 a.Name,
			Severity:             storedSeverity,
			Summary:              storedSummary,
			Evidence:             a.Evidence,
			RootCauseKey:         a.RootCauseKey,
			Worker:               t.worker,
			AssetIDs:             pidList(a.AssetIDs),
			Endpoint:             strings.TrimSpace(a.TargetEndpoint),
			HTTPMethod:           strings.TrimSpace(a.HTTPMethod),
			Parameter:            strings.TrimSpace(a.Parameter),
			CVSSVector:           resolvedCVSSVec,
			CVSSScore:            resolvedCVSSScore,
			CWEID:                resolvedCWE,
			TaxonomyEntry:        resolvedTax,
			VulnerablePart:       strings.TrimSpace(a.VulnerablePart),
			Preconditions:        strings.TrimSpace(a.Preconditions),
			AuditVerdict:         resolvedAuditVerdict,
			TriageReason:         resolvedTriageReason,
			ReportLang:           resolvedLang,
			CrossTaskNotifyDedup: t.CrossTaskNotifyDedup,
			InitialStatus:        initialStatus,
			SkipNotification:     quarantined,
		}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("流量证据存储不可用；未登记漏洞"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		t.writes.Findings++
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus   string                 `json:"evidence_status"`
			EvidenceNote     string                 `json:"evidence_note,omitempty"`
			PrimitiveID      string                 `json:"primitive_id,omitempty"`
			ChainIntentID    int64                  `json:"chain_intent_id,omitempty"`
			ChainNote        string                 `json:"chain_note,omitempty"`
			SRCReview        *EvidenceReview        `json:"src_review,omitempty"`
			Audit            *findingAuditReport    `json:"audit,omitempty"`
			CVSS             *db.CVSS31Result       `json:"cvss,omitempty"`
			Taxonomy         *db.TaxonomyResolution `json:"taxonomy,omitempty"`
			Quarantined      bool                   `json:"quarantined,omitempty"`
			QuarantineReason string                 `json:"quarantine_reason,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound", EvidenceNote: normalizedNote, SRCReview: &review, Audit: auditRep, CVSS: cvssRes, Taxonomy: taxRes, Quarantined: quarantined, QuarantineReason: quarantineReason}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "漏洞已保存，未绑定流量。TCP/无包情形可正常继续；若已有核实的 HTTP 流量，请用可用的 bind_finding_traffic 或漏洞页面补绑，再完成证据交接。不要重复创建漏洞。"
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "漏洞已保存。Agent 自动绑定流量已关闭，可在页面人工关联流量。"
			}
		}
		if quarantined {
			result.EvidenceNote = fmt.Sprintf("⚠️ 已隔离留档（status=ignored，自动跳过 Reporter 撰写报告以节省额度）：%s。如需人工复核并升级，可在 Findings 页面修改状态。", quarantineReason)
		}
		if verifyNote != "" {
			if result.EvidenceNote != "" {
				result.EvidenceNote += "\n"
			}
			result.EvidenceNote += verifyNote
		}
		// Unify every proven finding (including genuine P4/low enablers) into PrimitiveGraph so
		// Blackboard/ReadyChains/OODALoopEngine see Bash/manual/diff_responses discoveries alongside validate_finding.
		var registeredPrim Primitive
		if !recorded.Duplicate && (!quarantined || storedSeverity == db.SeverityLow) {
			aIDs := pidList(a.AssetIDs)
			var primaryAssetID int64
			for _, id := range aIDs {
				if id > 0 {
					primaryAssetID = id
					break
				}
			}
			prim := t.buildPrimitiveFromFinding(a.VulnClass, a.Name, a.Summary, a.Evidence, storedSeverity, primaryAssetID, recorded.FindingID, recorded.NodeID, ledger)
			registeredPrim = t.persistPrimitive(primaryAssetID, prim, !quarantined && review.SRCReady)
			result.PrimitiveID = registeredPrim.ID
		}
		// Allow genuine P4/low enablers (e.g. non-iterable UUIDv4 IDOR) to dispatch an escalation chain intent
		// even when quarantined from Reporter so ARTEX automatically hunts P4 → P3/P2/P1 upgrades while spending $0 on Reporter.
		if !recorded.Duplicate && (!quarantined || storedSeverity == db.SeverityLow) {
			if cid, note := t.dispatchChainIntentForPrimitive(a.VulnClass, a.Name, a.Summary, storedSeverity,
				pidList(a.AssetIDs), recorded.NodeID, pid(a.IntentID), review.Missing, registeredPrim.ID); cid > 0 || note != "" {
				result.ChainIntentID = cid
				result.ChainNote = note
			}
		}
		if !recorded.Duplicate && !quarantined && (storedSeverity == "critical" || storedSeverity == "high" || storedSeverity == "medium") {
			if marker := ValidateVerifiedMarker(t.taskID, a.Evidence, ledger); marker != "" {
				if CapturePlaybookFn != nil && t.taskID > 0 && recorded.FindingID > 0 {
					if pbID, pbErr := CapturePlaybookFn(t.taskID, recorded.FindingID, marker); pbErr == nil && pbID > 0 {
						result.EvidenceNote += fmt.Sprintf(" ✅ 成功链路已沉淀为 playbook #%d（同类目标将自动参考）。", pbID)
					}
				}
			}
			if n, vnote := DispatchVariantIntentsWithLedger(t, a.VulnClass, storedSeverity, a.Evidence,
				recorded.NodeID, pid(a.IntentID), pidList(a.AssetIDs), ledger); n > 0 && vnote != "" {
				result.EvidenceNote += " " + vnote
			}
		}
		if !recorded.Duplicate && !quarantined {
			RecordKBTechniqueAsync(KBTechniqueInput{
				Title:       a.Name,
				Description: a.Summary,
				Detail:      a.Evidence,
				VulnClass:   a.VulnClass,
				Source:      "report_finding",
				TaskID:      t.taskID,
				FindingID:   recorded.FindingID,
				CreatedBy:   t.worker,
			})
		}
		if bindIntent := pid(a.IntentID); bindIntent > 0 && t.taskID > 0 {
			if n, rErr := t.ts.RetroBindIntentEvidence(t.taskID, bindIntent, recorded.FindingID); rErr == nil && n > 0 {
				result.EvidenceNote += fmt.Sprintf(" ✨ 自动归属了本意图的 %d 条历史证据。", n)
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

func (t *ToolSet) buildPrimitiveFromFinding(vulnClass, name, summary, evidence, severity string, assetID, findingID, findingNodeID int64, ledger *ToolOutputLedger) Primitive {
	vcLow := strings.ToLower(strings.TrimSpace(vulnClass))
	pClass := normalizePrimitiveClass(vulnClass)
	// Only re-check name when vulnClass did not explicitly specify info/leak/disclosure.
	explicitInfo := strings.Contains(vcLow, "info") || strings.Contains(vcLow, "leak") || strings.Contains(vcLow, "disclos") || strings.Contains(vcLow, "expos")
	if pClass == ClassInfoLeak && !explicitInfo {
		if alt := normalizePrimitiveClass(name + " " + vulnClass); alt != ClassInfoLeak {
			pClass = alt
		}
	}
	conf := "observed"
	if severity == db.SeverityCritical || severity == db.SeverityHigh || severity == db.SeverityMedium {
		if ValidateVerifiedMarker(t.taskID, evidence, ledger) != "" {
			conf = "verified"
		}
	}
	ctxMap := map[string]any{
		"vuln_class":  vulnClass,
		"severity":    severity,
		"source_tool": "report_finding",
	}
	if findingID > 0 {
		ctxMap["finding_id"] = findingID
	}
	if findingNodeID > 0 {
		ctxMap["finding_node_id"] = findingNodeID
	}
	if urls := extractURLsFromCLIOutput(summary+"\n"+evidence, 4); len(urls) > 0 {
		ctxMap["url"] = urls[0]
		if h := extractHostFromRawURL(urls[0]); h != "" {
			ctxMap["host"] = h
		}
		if path := extractURLPathSafe(urls[0]); path != "" {
			ctxMap["endpoint"] = path
		}
	} else if t.as != nil && assetID > 0 {
		if list, err := t.as.GetByIDs([]int64{assetID}); err == nil && len(list) > 0 && list[0] != nil {
			a := list[0]
			switch {
			case strings.TrimSpace(a.URL) != "":
				ctxMap["url"] = strings.TrimSpace(a.URL)
				if h := extractHostFromRawURL(a.URL); h != "" {
					ctxMap["host"] = h
				}
				if path := extractURLPathSafe(a.URL); path != "" {
					ctxMap["endpoint"] = path
				}
			case strings.TrimSpace(a.Domain) != "":
				ctxMap["host"] = strings.TrimSpace(a.Domain)
			case strings.TrimSpace(a.RootDomain) != "":
				ctxMap["host"] = strings.TrimSpace(a.RootDomain)
			case strings.TrimSpace(a.IP) != "":
				ctxMap["host"] = strings.TrimSpace(a.IP)
			}
		}
	}
	populateHTTPContextHintsFromText(summary+"\n"+evidence, ctxMap)
	var requires []Requirement
	if conf != "verified" {
		requires = inferConditionalPrimitiveRequires(pClass, name+"\n"+summary)
	}
	prim := Primitive{
		Class:      pClass,
		Name:       name,
		Confidence: conf,
		SourceNode: findingNodeID,
		AssetID:    assetID,
		Requires:   requires,
		Context:    ctxMap,
	}
	inferDefaultPrimitiveYields(&prim)
	return prim
}

var (
	reHTTPMethodURL = regexp.MustCompile(`(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://[^\s"'<>]+|/[^\s"'<>?]+(?:\?[^\s"'<>]+)?)`)
	reParamKVHint   = regexp.MustCompile(`(?i)(?:\bparam(?:eter)?\s*[:=]\s*|\?[a-zA-Z0-9_.\-]+=|&\s*)([a-zA-Z_][a-zA-Z0-9_.\-]{0,40})`)
	reWAFBypassHint = regexp.MustCompile(`(?i)\b(?:waf_bypass|winning_bypass|bypass_technique|header_trick|encoding)\s*[:=]\s*([^\s,;\n"']+)`)
)

func extractURLPathSafe(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Path == "" {
		return ""
	}
	return u.Path
}

func populateHTTPContextHintsFromText(text string, dst map[string]any) {
	if strings.TrimSpace(text) == "" || dst == nil {
		return
	}
	if m := reHTTPMethodURL.FindStringSubmatch(text); len(m) >= 3 {
		if _, exists := dst["method"]; !exists {
			dst["method"] = strings.ToUpper(m[1])
		}
		if _, exists := dst["endpoint"]; !exists {
			if p := extractURLPathSafe(m[2]); p != "" {
				dst["endpoint"] = p
			} else if strings.HasPrefix(m[2], "/") {
				dst["endpoint"] = m[2]
			}
		}
	}
	if m := reParamKVHint.FindStringSubmatch(text); len(m) >= 2 {
		if _, exists := dst["param"]; !exists {
			dst["param"] = strings.TrimSpace(m[1])
		}
	}
	if m := reWAFBypassHint.FindStringSubmatch(text); len(m) >= 2 {
		if _, exists := dst["waf_bypass"]; !exists {
			dst["waf_bypass"] = strings.TrimSpace(m[1])
		}
	}
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem 是 record_fact 批量/单条的一条事实。
type factItem struct {
	Summary    string            `json:"summary"`
	Detail     string            `json:"detail"`
	Evidence   string            `json:"evidence"`   // 一行关键证据（命令+关键输出行），支撑结论、便于事后核对
	Confidence string            `json:"confidence"` // observed（直接看到）| inferred（据现象推断）
	IntentID   json.RawMessage   `json:"intent_id"`
	AssetIDs   []json.RawMessage `json:"asset_ids"`
}

// recordOneFact 写一条 fact 节点并连到意图（intent→yields→fact）。defaultIntent 为
// 批量时的默认意图（本条未给 intent_id 时用）。
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary 不能为空")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）")
		}
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, pidList(it.AssetIDs))
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	return id, nil
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.writeExpTool("record_fact", "把探索【事实/结论】写入探索图，连到产生它的意图（intent_id）。用于记录探索结果——包括指纹/枚举等【正向结论】，和'端口关闭'/'参数不可注入'/'未发现登录入口'等【否定结论】。\n"+
		"⚠️一次探索的多个观察要【汇总成一条事实】，不要拆成多条，可以合并成一条事实的就尽量用一条事实表示：summary=对本次结论的总结性一句话，detail=相关细节（可含多个具体项）。例：指纹意图→一条事实 {summary:'识别了 X 站点的技术栈与响应特征', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}，而不是状态码、指纹、标题各记一条。一条意图通常只产出一条事实，拆太碎会让图谱无限膨胀。\n"+
		"★facts 数组用于一次写多条【彼此不同】的结论（每条可省略 intent_id，默认用顶层 intent_id）。返回 ids 数组，与 facts 等长同序。\n"+
		"⚠️只写你在工具输出里【真实看到】的结论，不要脑补。evidence 与 confidence 用来防止不准确的结论污染图谱：\n"+
		"  · evidence=支撑本结论的【一行】关键证据（命令+最能证明的那一两行输出），**务必简洁**——细节已在 detail，这里不要再粘大段输出。\n"+
		"  · confidence=observed（输出里直接看到）| inferred（据现象推断）。\n"+
		"  · **否定类结论**（不可注入/端口关闭/未发现入口等）只写\"观察 + 试探性读法\"——陈述你实际看到什么，方向是否放弃由规划者综合全局定；务必给 evidence，手段没穷尽或证据弱（含只探一次、看起来像）标 inferred，确已穷尽且直接看到才标 observed。",
		obj(map[string]any{
			"facts":      map[string]any{"type": "array", "description": "【有多条不同结论时用】事实数组，元素字段同下方顶层字段（summary/detail/evidence/confidence/intent_id/asset_ids）；省略 intent_id 则用顶层 intent_id。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"summary":    str("对本次探索结论的【总结性一句话】（是对 detail 的概括）"),
			"intent_id":  idp("产生本事实的意图 id（你领到的意图；批量时作为各条默认）"),
			"detail":     str("本事实的相关细节：把这次探索的多个观察事实都写进这里"),
			"evidence":   str("【一行】关键证据：命令 + 最能证明结论的那一两行输出。务必简洁，不要粘大段输出（细节放 detail）。"),
			"confidence": str("observed（输出里直接看到）| inferred（据现象推断）。否定结论务必如实标注。"),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "相关资产 id（可选，0/1/多个）：该事实涉及哪些资产"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 单条模式 + 批量默认 intent_id
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Facts) > 0
			items := a.Facts
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 顶层 intent_id = 批量默认

			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.recordOneFact(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("fact recorded: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint 挂一条 hint 节点(active/human)到探索图,可锚定资产,返回 id。
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("Agent 自动绑定流量已关闭，未保存携带 traffic_refs 的提示；可在系统设置开启，或仅交接文字")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// 唤醒 planner 不在此处逐条做——由 addHint 在整批写完后统一触发一次（带上提示文本），
	// 避免一次 add_hint 多条提示逐条刷屏 planner 的触发行。
	return t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
}

// addOneGoal 挂一条 goal 节点(open)到探索图:连到任务根(origin fact,rel spawns)。
// origin 取 t.worker(缺省 system):goals 拆解器写入的记 "goals"、主 agent 运行时记
// "human"。唤醒 planner 由 setGoals 在整批写完后统一做(见下),这里只负责落库。
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals 给【本任务】新增探索目标(goal 节点)。既是目标拆解器的提交工具,也是主
// agent 运行时补目标的工具——同一个受管工具,可在 web 端改描述/schema、按 agent 绑定。
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"给【本任务】新增探索目标(goal)。目标=最终可交付/可核验的结果,不是攻击步骤或侦察动作。\n"+
			"★优先批量:多个目标放进 goals 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 goals 直接给顶层 text。\n"+
			"vulnclass 可选:对应漏洞类(如 SQLi/IDOR),业务逻辑类目标留空。目标是否达成由系统判定标记 met,本工具只负责新增。",
		obj(map[string]any{
			"goals":     map[string]any{"type": "array", "description": "【优先用这个】要新增的目标数组,按顺序处理。每个元素:text(必填,一个独立可验证的最终目标)+ vulnclass(可选)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":      str("[单条] 一个独立可验证的最终目标"),
			"vulnclass": str("[单条] 对应漏洞类(若明确),如 SQLi/IDOR;业务逻辑目标可留空"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // 单条模式:顶层 text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner(整批一次)。优先 notifyGoal:一次 set_goals 记一条「人新增了
				// N 个目标:…」触发,不逐条刷屏;拆解器/worker 无此回调 → 退回纯 notify(拆解器
				// round-0 连 notify 也没接,即无操作,因为此时 planner 尚未启动)。
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 主 agent 运行时新增目标 → 把已完成/暂停的任务拉回 running 继续跑(终态门会
				// 吞掉普通 notify,必须显式复活)。仅 mainagent 接了此回调;拆解器/worker 为 nil。
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // 单条:保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint 落一条操作约束到 task_constraints。origin 取 t.worker(缺省 system):
// 拆解器写 "goals"、主 agent 写 "human"。
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text 不能为空")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 默认按禁止处理:未标注类型时更保守
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type 必须是 allow 或 deny")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints 给【本任务】新增操作约束(allow=允许做什么 / deny=禁止做什么)。既是目标
// 拆解器 round-0 抽约束的提交工具,也是主 agent 运行时补约束的工具——同一受管工具,可在 web
// 端改描述/schema、按 agent 绑定。约束会被注入 planner/worker 的系统提示以约束探索边界。
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"给【本任务】新增操作约束,用来框定探索边界:type=allow(允许做的操作)或 deny(禁止做的操作)。\n"+
			"约束=对『可以/不可以做哪些操作』的规定(如『仅测当前端口,不扫其他端口』『禁止对生产库做写操作』『只允许被动侦察』),不是目标、也不是攻击步骤。\n"+
			"★优先批量:多条放进 constraints 数组一次提交,返回 ids 与之等长同序(失败项 id=0,详情见 errors)。单条则省略 constraints 直接给顶层 text/type。\n"+
			"只登记任务目标/描述里【明确写出】的约束,不要臆造;拿不准类型时用 deny(更保守)。",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "【优先用这个】要新增的约束数组,按顺序处理。每个元素:text(必填,一条约束)+ type(allow|deny)。返回 ids 与本数组等长、同序。", "items": map[string]any{"type": "object"}},
			"text":        str("[单条] 一条操作约束的内容"),
			"type":        str("[单条] allow(允许)或 deny(禁止);缺省按 deny 处理"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints 未启用: ExplorationStore 未初始化"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 单条模式:顶层 text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // 单条:保持简单返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "把人类/主 agent 的战略提示挂到探索图，规划者下次生成意图时会读到它。\n"+
		"★优先批量：多条提示放进 hints 数组一次提交（比逐条调用省往返）。返回 ids 数组，与 hints 等长同序（失败项 id=0，详情见 errors）。单条则省略 hints 直接给顶层 text。",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "【优先用这个】要新增的提示数组，按顺序处理。每个元素字段同下方顶层字段（text/asset_ids/traffic_refs）。返回 ids 与本数组等长、同序。", "items": obj(map[string]any{"text": str("提示内容"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[单条] 提示内容，如'重点挖认证后接口'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "锚定的资产 id（可选，0/1/多个）"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 单条模式：顶层 text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// 唤醒 planner（整批一次）。优先 notifyHint：一次 add_hint 记一条「人新增了
				// N 条战略提示：…」触发，让 planner 明确"本轮由新增 hint 触发"并看到提示内容；
				// 未接该回调时退回纯 notify（bare wake，hint 仍折在图里供其自行读取）。
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 单条：保持原返回
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "终止一条正在运行的意图(work)。用于叫停跑偏/无意义的探索；被终止的意图标记为 stopped，不再自动重领。先用 get_worker_output 看看它在干嘛再决定。",
		obj(map[string]any{"intent_id": idp("要终止的意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 发送终止信号", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("停做 X、聚焦 Y"); if the whole direction is wrong use kill_work + a new intent.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "给一条正在运行的意图(work)实时注入纠偏指令，不打断它、不丢已有进展：worker 会在下一步动作前收到你的指令并据此调整。用于'别再走 X、聚焦 Y'这类【意图内】纠偏；若方向整个错了应改用 kill_work 再下新意图。建议先用 get_worker_output 看它在干嘛。",
		obj(map[string]any{
			"intent_id": idp("要纠偏的意图 id（= work 句柄）"),
			"message":   str("给 worker 的纠偏指令，明确让它停止什么、转向什么"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work 当前不可用"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id 必须是本任务的意图（关联任务意图只读）"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message 必填"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("已向意图 %d 的 work 注入纠偏指令（下一步生效）", id)), nil
		})
}

// getWorkerOutput returns a work's final (or截至中止时的) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "取本任务或直接关联任务某条意图(work)的最终输出结论。关联任务结果带 source_task_id/inherited=true 且只读。正常结束返回其总结；被终止(stopped)/异常的 work 返回其截至中止时的最后输出。",
		obj(map[string]any{"intent_id": idp("意图 id（= work 句柄）")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "（该 work 尚无任何输出）",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("（该 work 尚无任何输出）"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"查看某条意图(work)的【执行过程】（区别于 get_worker_output 只给最终结论）。三种用法：\n"+
			"① 只传 intent_id → 返回该 work 每一步的摘要流（summary≤100字，含 step_id；只是动作轮廓，不含完整输出）；\n"+
			"② intent_id + q → 只返回命中关键字的步骤摘要（在摘要和完整输出里都搜；仍只给 summary，要看内容用③）；\n"+
			"③ intent_id + step_ids → 返回这些步骤的完整内容(detail)；一次最多取 5 个，超出只返回前 5 个并在 notice/omitted_step_ids 里告知未取的。\n"+
			"典型流程：先①/②定位可疑步骤的 step_id，再用③取其完整输出。不含思考(thinking)步骤。支持直接关联任务的历史 trace；其结果带 source_task_id/inherited=true 且只读。",
		obj(map[string]any{
			"intent_id": idp("意图 id（= work 句柄）"),
			"q":         str("关键字：只返回摘要/完整输出命中它的步骤（可选；与 step_ids 互斥）"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "要取完整内容的 step_id（来自①/②返回；一次最多取 5 个，多传只返回前 5 个，其余在 omitted_step_ids 里列出）"},
			"limit":     intp("摘要流/检索的返回上限（可选）"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id 必填"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id 不属于本任务或其直接关联任务"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"每次最多取 %d 个步骤的完整内容，本次已返回前 %d 个（%v），未取的 %d 个为 %v。"+
							"若这些内容已足够定位，则无需再取剩余步骤；确需继续时，用这些 step_id 再调一次。",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】在【本任务其他 work 的执行过程】里按关键字(q)检索——用于找回某个 worker 见过、却没写进 fact 的东西（某路径/token/报错等）。"+
			"已自动排除你自己这条意图的步骤（那些本就在你上下文里）。"+
			"只返回命中步骤的摘要(summary≤100字)，每条带 intent_id；据此再用 get_worker_trace(intent_id, step_ids=[...]) 取完整内容。",
		obj(map[string]any{
			"q":     str("关键字（在所有 work 步骤的摘要+完整输出里搜）"),
			"limit": intp("返回上限，默认 100（可选）"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q 必填"), nil
			}
			// 排除调用者自身这条意图的步骤（worker 的自有 trace 已在其上下文里）。
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives a worker (which has no graph_overview and can't see the
// intent graph) a lightweight index of the works in this task — intent_id +
// one-line summary + state — so it can DISCOVER which works to inspect via
// get_worker_trace. Without this a worker only knows intent_ids that come back
// from search_all_worker_traces hits. Excludes still-open intents (not yet run →
// no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"【通常不推荐使用，因为系统中已经给了大部分信息了】列出本任务里【已跑过的 work（意图）】索引：intent_id + 一句话方向(summary) + 状态。"+
			"你(worker)看不到探索图，用它来发现有哪些 work 值得翻看——再用 get_worker_trace(intent_id) 看其步骤、get_worker_trace(intent_id, step_ids=[...]) 取详情。"+
			"只列已执行的(running/done/exhausted/blocked/stopped)，不含还没跑的 open。注意：你的任务边界仍是你领到的那条意图，看别的 work 只为复用观察/避免重复劳动。",
		obj(map[string]any{
			"q":     str("按 summary 关键字过滤（可选）"),
			"limit": intp("返回上限，默认 50（可选）"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listWorkerTraces(), t.listGoals(), t.addIntent(), t.retireIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(),
		// Central Reasoning Blackboard & Plateau Breakthrough Tools (Phase 13)
		t.blackboardGetState(),
		t.blackboardBreakPlateau(),
		t.blackboardPromoteChain(),
		t.blackboardBridgeChains(),
		// Comprehensive Verification, SARIF Reporting & Audit Packaging Tools (Phase 14)
		t.reportGenerateSARIF(),
		t.reportGenerateAuditPackage(),
		t.reportCalculateCVSS(),
		// Exploit Capability & Chaining Tools
		t.recordPrimitive(),
		t.resolveChains(),
		// report_finding + audit_finding / triage_finding / lookup_platform_taxonomy：规划态势研判与去误报/分诊工具。
		t.addFinding(),
		t.auditFinding(),
		t.triageFinding(),
		t.lookupPlatformTaxonomy(),
		// list_companies：查看企业列表 + scope + 资产数（拿 company_id / 理解归属范围）。
		t.listCompanies(),
		// list_assets：规划时按 DSL 检索全资产库（配合 list_untested_assets 的"范围内未测"视角，
		// 补上"按域名/指纹/端口/状态码等条件在整库里查"的能力）。
		t.listAssets(),
		// add_company_scope：规划时可把域名/IP/CIDR/ICP/关键词纳入某公司的资产范围（自动认领命中资产）。
		t.addCompanyScope(),
		// add_task_scope：主动把整根域/整公司/某子域/IP 纳入本任务测试范围(覆盖度分母)。
		t.addTaskScope(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
		t.oastToken(), t.oastPoll(),
		t.searchVulns(), t.getVuln(), t.getPoc(), t.searchRecentCritical(), t.scanWithNuclei(), t.netContext(),
		t.authRequest(), t.diffResponses(), t.apiContract(), t.validateFinding(),
		t.apiIngestSurface(), t.apiFuzzStatusDaemon(), t.apiFuzzInjectSeed(), t.apiFuzzStopDaemon(), t.apiFuzzListSessions(), t.apiFuzzDedupAnomalies(), t.apiFuzzTriageAnomaly(),
		t.fuzzListSessions(), t.fuzzStatusDaemon(), t.fuzzGetUniqueCrashes(), t.fuzzInjectSeed(), t.fuzzStopDaemon(),
		t.kbSearch(), t.kbGet(), t.kbMarkUsed(), t.kbRecord(), t.searchExperience(),
		t.payloadCorpusSearch(), t.payloadCorpusGet(), t.payloadCorpusWordlists(),
		t.payloadCraftAdaptive(), t.payloadTransformPipeline(),
		t.webBurpStatus(), t.webBurpProxyHistory(), t.webBurpWebsocketHistory(), t.webBurpGetSitemap(),
		t.webBurpScanStatus(), t.webBurpGetIssues(), t.webBurpListBChecks(), t.webBurpCoverageSync(),
		t.repoMap(), t.evidenceCheck(), t.listArtifacts(), t.readOutput(), t.hexstrikeStatus(), t.hexstrikePipelineTransform(),
		t.patchWatchManage(), t.patchSemanticDiff(), t.patchDraftExploits(), t.targetVersionRecon(), t.patchResolveUpstreamDiff(),
	}
}
