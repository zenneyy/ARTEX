package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func taskBountySettingKey(taskID int64) string {
	return fmt.Sprintf("task_bounty_policy:%d", taskID)
}

func taskPlaywrightSettingKey(taskID int64) string {
	return fmt.Sprintf("task_playwright_profile:%d", taskID)
}

// wireCRSPersistence hooks agent-level CRS callbacks into PostgreSQL settings and
// hydrates any previously saved policies/profiles for active tasks.
func (s *Server) wireCRSPersistence() {
	agent.OnBountyPolicyCommitted = func(taskID int64, policy guard.BountyScopePolicy) {
		if s == nil || s.m == nil || taskID <= 0 {
			return
		}
		if s.m.pg != nil {
			if raw, err := json.Marshal(policy); err == nil {
				_ = s.m.pg.SetSetting(taskBountySettingKey(taskID), string(raw))
			}
		}
		s.applyTaskScopeEngine(taskID, policy)
	}
}

// applyTaskScopeEngine compiles a BountyScopePolicy into a deterministic ScopeEngine
// and hot-swaps it onto the live task Guard so Planner/Worker/MainAgent enforce RoE immediately.
func (s *Server) applyTaskScopeEngine(taskID int64, policy guard.BountyScopePolicy) {
	if s == nil || s.m == nil || taskID <= 0 {
		return
	}
	t, _ := s.m.Task(strconv.FormatInt(taskID, 10))
	if t == nil || t.Guard == nil {
		return
	}
	se, err := guard.NewScopeEngineFromBountyPolicy(policy)
	if err != nil {
		return
	}
	t.Guard.SetScopeEngine(se)
}

// hydrateTaskCRSSettings restores saved per-task BountyScopePolicy and Playwright
// auth storageState bindings from PostgreSQL settings into the live task runtime.
func (s *Server) hydrateTaskCRSSettings(taskID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || taskID <= 0 {
		return
	}
	if raw, ok, err := s.m.pg.GetSetting(taskBountySettingKey(taskID)); err == nil && ok && strings.TrimSpace(raw) != "" {
		var policy guard.BountyScopePolicy
		if json.Unmarshal([]byte(raw), &policy) == nil {
			_, _ = agent.SetTaskBountyPolicy(taskID, policy)
			s.applyTaskScopeEngine(taskID, policy)
		}
	}
	if prof := s.m.TaskPlaywrightProfile(taskID); prof != "" {
		if statePath, ok := s.pwStatePath(prof); ok {
			if _, statErr := os.Stat(statePath); statErr == nil {
				agent.SetTaskPlaywrightProfile(taskID, statePath)
			}
		}
	}
}

func (s *Server) resolveTaskNumericID(w http.ResponseWriter, r *http.Request) (*Task, int64, bool) {
	idStr := strings.TrimSpace(r.PathValue("id"))
	t, _ := s.m.Task(idStr)
	if t == nil {
		writeErr(w, 404, "task not found")
		return nil, 0, false
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, 400, "invalid task id")
		return nil, 0, false
	}
	return t, tid, true
}

// GET /api/tasks/{id}/crs returns the unified live + PostgreSQL CRS state for a task.
func (s *Server) taskCRSOverview(w http.ResponseWriter, r *http.Request) {
	t, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	rt := agent.PeekTaskCRSRuntime(taskID)
	var (
		pg              *agent.PrimitiveGraph
		reconQueues     map[string]int
		fuzzSessions    []agent.FuzzTelemetry
		apiFuzzSessions []agent.APIFuzzTelemetry
		activeSandboxes int
	)
	if rt != nil {
		pg = rt.PG
		reconQueues = rt.ReconQueuesSummary()
		if rt.FuzzMgr != nil {
			fuzzSessions = rt.FuzzMgr.ListSessions()
		}
		if rt.APIFuzzMgr != nil {
			apiFuzzSessions = rt.APIFuzzMgr.ListSessions()
		}
		if rt.SandboxMgr != nil {
			activeSandboxes = rt.SandboxMgr.ActiveCount()
		}
	} else {
		pg = agent.NewPrimitiveGraph()
		if ps := s.m.PrimitiveStore(); ps != nil {
			pg.AttachStore(taskID, ps)
			_ = pg.HydrateFromStore(r.Context())
		}
		reconQueues = map[string]int{
			"pending_endpoints":         0,
			"pending_binary_seeds":      0,
			"pending_binary_targets":    0,
			"pending_http_seeds":        0,
			"pending_mobile_targets":    0,
			"pending_extension_targets": 0,
			"pending_cloud_surfaces":    0,
			"auth_artifacts":            0,
			"tech_fingerprints":         0,
		}
	}
	primitives := pg.List()

	tb := agent.GetTaskBlackboard(taskID)
	snap := tb.ComputeSnapshot(pg)

	var openIntents int
	runningCount := 0
	if t != nil && t.Store != nil {
		openIntents, _ = t.Store.CountOpenIntents()
		if activeIntents, err := t.Store.CountActiveIntents(); err == nil && activeIntents > openIntents {
			runningCount = activeIntents - openIntents
		}
	}

	pendingPatchDiffs := 0
	unpatchedSBOM := 0
	patchWatchSummary := map[string]any{
		"sources_total":        0,
		"sources_enabled":      0,
		"sbom_total":           0,
		"unpatched_sbom_count": 0,
		"pending_patch_diffs":  0,
	}
	if pw := s.patchWatchStore(); pw != nil {
		pwCtx, pwCancel := context.WithTimeout(r.Context(), 2*time.Second)
		srcs, _ := pw.ListWatchSources(pwCtx, taskID, false)
		evs, _ := pw.ListDiffEvents(pwCtx, taskID, 0, 15)
		sbom, _ := pw.ListTechSBOM(pwCtx, taskID)
		pwCancel()
		enabledCnt := 0
		for _, src := range srcs {
			if src.Enabled {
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
		for _, ev := range evs {
			if (ev.Status == "pending" || ev.Status == "analyzed" || ev.Status == "drafted") &&
				ev.ExecutionState != "completed_confirmed" && ev.ExecutionState != "completed_unconfirmed" {
				pendingPatchDiffs++
			}
		}
		patchWatchSummary = map[string]any{
			"sources_total":        len(srcs),
			"sources_enabled":      enabledCnt,
			"sbom_total":           len(sbom),
			"unpatched_sbom_count": unpatchedSBOM,
			"pending_patch_diffs":  pendingPatchDiffs,
		}
	}

	ooda := agent.NewOODALoopEngine().EvaluateForTaskWithPatchState(taskID, snap, openIntents, runningCount, pendingPatchDiffs, unpatchedSBOM)

	exploitationMode := db.ExploitationModeNonDestructive
	if s.m != nil && s.m.pg != nil {
		if prof, found, err := s.m.pg.GetTaskProgramProfile(strconv.FormatInt(taskID, 10)); err == nil && found && prof != nil {
			exploitationMode = prof.EffectiveExploitationMode()
		}
	}

	if fuzzSessions == nil {
		fuzzSessions = []agent.FuzzTelemetry{}
	}
	if apiFuzzSessions == nil {
		apiFuzzSessions = []agent.APIFuzzTelemetry{}
	}

	bountyPolicy, bountyAudit := agent.GetTaskBountySnapshot(taskID)
	if s.m != nil && s.m.pg != nil {
		if raw, ok, err := s.m.pg.GetSetting(taskBountySettingKey(taskID)); err == nil && ok && strings.TrimSpace(raw) != "" {
			var persisted guard.BountyScopePolicy
			if json.Unmarshal([]byte(raw), &persisted) == nil {
				bountyPolicy = persisted
			}
		}
	}
	pwProfile := s.m.TaskPlaywrightProfile(taskID)

	writeJSON(w, 200, map[string]any{
		"task_id":               taskID,
		"primitives":            primitives,
		"blackboard":            snap,
		"ooda":                  ooda,
		"exploitation_mode":     exploitationMode,
		"recon_queues":          reconQueues,
		"patch_watch":           patchWatchSummary,
		"android_lab":           agent.CurrentAndroidLabConfig(),
		"fuzz_sessions":         fuzzSessions,
		"api_fuzz_sessions":     apiFuzzSessions,
		"active_sandboxes":      activeSandboxes,
		"bounty_policy":         bountyPolicy,
		"bounty_audit":          bountyAudit,
		"playwright_profile":    pwProfile,
		"available_strategies":  agent.BreakthroughStrategyCatalog(),
		"available_specialists": agent.RegisteredSpecialistsOrdered(),
	})
}

// POST /api/tasks/{id}/crs/blackboard/breakthrough dispatches an OODA plateau pivot intent.
func (s *Server) taskCRSBreakthrough(w http.ResponseWriter, r *http.Request) {
	t, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	var in struct {
		Strategy string `json:"strategy"`
		Reason   string `json:"reason"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)

	origin, _ := t.Store.OriginFactID()
	res, err := agent.TriggerTaskBreakthrough(r.Context(), t.Store, s.m.Assets(), taskID, origin, in.Strategy, in.Reason, t.Notify)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// POST /api/tasks/{id}/crs/blackboard/promote promotes a ready chain into an open ExploitArchitect intent.
func (s *Server) taskCRSPromoteChain(w http.ResponseWriter, r *http.Request) {
	t, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	var in struct {
		GoalID string `json:"goal_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil || strings.TrimSpace(in.GoalID) == "" {
		writeErr(w, 400, "goal_id is required")
		return
	}

	rt := agent.GetTaskCRSRuntime(taskID, s.m.PrimitiveStore())
	res, err := agent.PromoteTaskExploitChain(r.Context(), rt.PG, t.Store, s.m.Assets(), taskID, strings.TrimSpace(in.GoalID), t.Notify)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// PUT /api/tasks/{id}/bounty-scope configures and persists the per-task Bug Bounty RoE policy.
func (s *Server) taskUpdateBountyScope(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	var policy guard.BountyScopePolicy
	if err := json.NewDecoder(r.Body).Decode(&policy); err != nil {
		writeErr(w, 400, "invalid JSON payload: "+err.Error())
		return
	}
	if strings.TrimSpace(policy.ProgramName) == "" {
		policy.ProgramName = fmt.Sprintf("Task-%d", taskID)
	}
	if policy.MaxRequestsPerSec < 0 {
		policy.MaxRequestsPerSec = 0
	}
	gov, err := agent.SetTaskBountyPolicy(taskID, policy)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	s.applyTaskScopeEngine(taskID, policy)
	writeJSON(w, 200, map[string]any{
		"ok":     true,
		"policy": gov.Policy(),
	})
}

// POST /api/tasks/{id}/crs/fuzz/{sessionID}/stop terminates an active fuzzing daemon.
func (s *Server) taskCRSStopFuzzSession(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	sid := strings.TrimSpace(r.PathValue("sessionID"))
	if sid == "" {
		writeErr(w, 400, "sessionID is required")
		return
	}
	rt := agent.PeekTaskCRSRuntime(taskID)
	if rt == nil || rt.FuzzMgr == nil {
		writeErr(w, 404, "no active fuzzing manager for task")
		return
	}
	summary, err := rt.FuzzMgr.StopSession(sid)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "summary": summary})
}

// POST /api/tasks/{id}/crs/api-fuzz/{sessionID}/stop terminates an active API FuzzBrain daemon.
func (s *Server) taskCRSStopAPIFuzzSession(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	sid := strings.TrimSpace(r.PathValue("sessionID"))
	if sid == "" {
		writeErr(w, 400, "sessionID is required")
		return
	}
	rt := agent.PeekTaskCRSRuntime(taskID)
	if rt == nil || rt.APIFuzzMgr == nil {
		writeErr(w, 404, "no active API fuzzing manager for task")
		return
	}
	summary, err := rt.APIFuzzMgr.StopSession(sid)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "summary": summary})
}

// PUT /api/tasks/{id}/playwright-profile binds or clears a saved Playwright auth state profile for a task.
func (s *Server) taskSetPlaywrightProfile(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	var in struct {
		Profile string `json:"profile"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, "invalid JSON payload: "+err.Error())
		return
	}

	profile := strings.TrimSpace(in.Profile)
	if profile == "" || profile == "__none__" {
		if s.m.pg != nil {
			_ = s.m.pg.SetSetting(taskPlaywrightSettingKey(taskID), "")
		}
		agent.SetTaskPlaywrightProfile(taskID, "")
		s.m.SyncBrowserMCP()
		writeJSON(w, 200, map[string]any{"ok": true, "playwright_profile": ""})
		return
	}

	clean, valid := sanitizePWProfileName(profile)
	if !valid {
		writeErr(w, 400, "invalid playwright profile name")
		return
	}
	statePath, okPath := s.pwStatePath(clean)
	if !okPath {
		writeErr(w, 400, "invalid playwright profile path")
		return
	}
	if _, err := os.Stat(statePath); err != nil {
		writeErr(w, 404, "saved playwright profile not found")
		return
	}

	if s.m.pg != nil {
		_ = s.m.pg.SetSetting(taskPlaywrightSettingKey(taskID), clean)
	}
	agent.SetTaskPlaywrightProfile(taskID, statePath)
	s.m.SyncBrowserMCP()
	writeJSON(w, 200, map[string]any{
		"ok":                 true,
		"playwright_profile": clean,
		"state_path":         statePath,
	})
}

// GET /api/tasks/{id}/crs/burp/status probes live connectivity across external host Burp Proxy, REST API, and Official Burp MCP Server.
func (s *Server) taskCRSBurpStatus(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	st, err := agent.CallBurpStatusQuickForTask(ctx, taskID)
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"status": "offline",
			"error":  err.Error(),
		})
		return
	}
	writeJSON(w, 200, st)
}

// POST /api/tasks/{id}/crs/burp/sync-scope pushes task RoE / task_scope domains into Burp Suite Pro Target Scope.
func (s *Server) taskCRSBurpSyncScope(w http.ResponseWriter, r *http.Request) {
	_, taskID, ok := s.resolveTaskNumericID(w, r)
	if !ok {
		return
	}
	s.hydrateTaskCRSSettings(taskID)
	policy, _ := agent.GetTaskBountySnapshot(taskID)
	inScope := make([]string, 0, len(policy.InScopeDomains)+8)
	seenIn := map[string]bool{}
	addIn := func(d string) {
		d = strings.TrimSpace(d)
		if d == "" || d == "*" || seenIn[d] {
			return
		}
		seenIn[d] = true
		inScope = append(inScope, d)
	}
	for _, d := range policy.InScopeDomains {
		addIn(d)
	}
	if as := s.m.Assets(); as != nil {
		if scopes, err := as.ListTaskScope(taskID); err == nil {
			for _, sc := range scopes {
				if sc.Domain != "" {
					addIn(sc.Domain)
				} else if sc.Value != "" {
					addIn(sc.Value)
				}
			}
		}
	}
	if len(inScope) == 0 {
		writeErr(w, 400, "no concrete in-scope domains configured on this task to push to Burp")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := agent.CallBurpSyncScopeQuickForTask(ctx, taskID, inScope, policy.OutOfScopeDomains)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, res)
}
