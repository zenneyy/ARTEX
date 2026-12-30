package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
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
	agent.SetOnTaskScopeChanged(func(taskID int64) {
		if s == nil || s.m == nil || taskID <= 0 {
			return
		}
		s.refreshTaskScopeEngine(taskID)
	})
}

// applyTaskScopeEngine compiles a BountyScopePolicy merged with DB task_scope and
// intercept rules into a deterministic ScopeEngine and hot-swaps it onto the live task Guard.
func (s *Server) applyTaskScopeEngine(taskID int64, policy guard.BountyScopePolicy) {
	s.refreshTaskScopeEngineWithPolicy(taskID, &policy)
}

// refreshTaskScopeEngine rebuilds and hot-swaps the task's Guard.ScopeEngine from
// any persisted BountyScopePolicy, DB task_scope rows, and global/task intercept rules.
func (s *Server) refreshTaskScopeEngine(taskID int64) {
	s.refreshTaskScopeEngineWithPolicy(taskID, nil)
}

func (s *Server) refreshTaskScopeEngineWithPolicy(taskID int64, explicitPolicy *guard.BountyScopePolicy) {
	if s == nil || s.m == nil || taskID <= 0 {
		return
	}
	t, _ := s.m.Task(strconv.FormatInt(taskID, 10))
	if t == nil || t.Guard == nil {
		return
	}
	bountyPolicy := explicitPolicy
	if bountyPolicy == nil && s.m.pg != nil {
		if raw, ok, err := s.m.pg.GetSetting(taskBountySettingKey(taskID)); err == nil && ok && strings.TrimSpace(raw) != "" {
			var pol guard.BountyScopePolicy
			if json.Unmarshal([]byte(raw), &pol) == nil {
				bountyPolicy = &pol
			}
		}
	}
	var (
		scopes       []db.TaskScope
		globalBlocks []db.AssetInterceptRule
		taskBlocks   []db.AssetInterceptRule
		taskAllows   []db.AssetInterceptRule
	)
	if as := s.m.Assets(); as != nil {
		scopes, _ = as.ListTaskScopeWithSources(taskID)
		globalBlocks, _ = as.ListAssetInterceptRules()
		taskBlocks, taskAllows, _ = as.TaskInterceptRulesSplit(taskID)
	}
	se, err := buildTaskScopeEngine(taskID, bountyPolicy, scopes, globalBlocks, taskBlocks, taskAllows)
	if err != nil || se == nil {
		return
	}
	t.Guard.SetScopeEngine(se)
}

func buildTaskScopeEngine(
	taskID int64,
	bountyPolicy *guard.BountyScopePolicy,
	scopes []db.TaskScope,
	globalBlocks []db.AssetInterceptRule,
	taskBlocks []db.AssetInterceptRule,
	taskAllows []db.AssetInterceptRule,
) (*guard.ScopeEngine, error) {
	var policy guard.ScopePolicy
	if bountyPolicy != nil {
		baseSE, err := guard.NewScopeEngineFromBountyPolicy(*bountyPolicy)
		if err != nil {
			return nil, err
		}
		policy = baseSE.GetPolicy()
	} else {
		strictDNS := strings.TrimSpace(os.Getenv("ARTEX_STRICT_DNS")) == "1"
		baseSE := guard.NewScopeEngine(guard.ScopePolicy{
			Name:            fmt.Sprintf("task-%d", taskID),
			AllowPrivateLab: config.AllowInternalTargets(),
			StrictDNS:       strictDNS,
		})
		policy = baseSE.GetPolicy()
	}
	policy.BlockedCIDRs = append([]*net.IPNet(nil), policy.BlockedCIDRs...)
	policy.AllowedDomains = append([]string(nil), policy.AllowedDomains...)
	policy.AllowedCIDRs = append([]*net.IPNet(nil), policy.AllowedCIDRs...)
	policy.ExplicitExclusions = append([]string(nil), policy.ExplicitExclusions...)
	policy.OutOfScopePatterns = append([]*regexp.Regexp(nil), policy.OutOfScopePatterns...)

	seenDomain := make(map[string]bool, len(policy.AllowedDomains)+len(scopes))
	hasWildcard := false
	for _, d := range policy.AllowedDomains {
		ld := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if ld == "*" {
			hasWildcard = true
		}
		if ld != "" {
			seenDomain[ld] = true
		}
	}
	seenCIDR := make(map[string]bool, len(policy.AllowedCIDRs)+len(scopes))
	for _, c := range policy.AllowedCIDRs {
		if c != nil {
			seenCIDR[c.String()] = true
		}
	}
	addAllowedDomain := func(d string) {
		ld := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if ld == "" {
			return
		}
		if ld == "*" {
			hasWildcard = true
		}
		if !seenDomain[ld] {
			seenDomain[ld] = true
			policy.AllowedDomains = append(policy.AllowedDomains, ld)
		}
	}
	addAllowedCIDR := func(ipnet *net.IPNet) {
		if ipnet == nil {
			return
		}
		key := ipnet.String()
		if !seenCIDR[key] {
			seenCIDR[key] = true
			policy.AllowedCIDRs = append(policy.AllowedCIDRs, ipnet)
		}
	}
	ipToCIDR := func(ip net.IP) *net.IPNet {
		if ip == nil {
			return nil
		}
		if v4 := ip.To4(); v4 != nil {
			return &net.IPNet{IP: v4, Mask: net.CIDRMask(32, 32)}
		}
		v16 := ip.To16()
		if v16 == nil {
			return nil
		}
		return &net.IPNet{IP: v16, Mask: net.CIDRMask(128, 128)}
	}

	for _, sc := range scopes {
		kind := strings.ToLower(strings.TrimSpace(sc.Kind))
		switch kind {
		case "root_domain":
			dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sc.Domain), "."))
			if dom == "" {
				dom = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sc.Value), "."))
			}
			if dom != "" {
				addAllowedDomain("*." + dom)
			}
		case "subdomain":
			dom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sc.Domain), "."))
			if dom == "" {
				dom = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(sc.Value), "."))
			}
			if dom != "" {
				if ip := guard.NormalizeIP(dom); ip != nil {
					addAllowedCIDR(ipToCIDR(ip))
				} else {
					addAllowedDomain(dom)
				}
			}
		case "ip", "cidr":
			netStr := strings.TrimSpace(sc.Net)
			if netStr == "" {
				netStr = strings.TrimSpace(sc.Value)
			}
			if netStr == "" {
				continue
			}
			if !strings.Contains(netStr, "/") {
				if ip := guard.NormalizeIP(netStr); ip != nil {
					addAllowedCIDR(ipToCIDR(ip))
				}
			} else if _, ipnet, err := net.ParseCIDR(netStr); err == nil {
				addAllowedCIDR(ipnet)
			}
		}
	}

	hasEnabledAllow := false
	hasUnrepresentableAllow := false
	for _, r := range taskAllows {
		if !r.Enabled {
			continue
		}
		hasEnabledAllow = true
		pat := strings.TrimSpace(r.Pattern)
		if pat == "" {
			continue
		}
		switch r.Kind {
		case "exact_domain":
			addAllowedDomain(pat)
		case "fuzzy_domain":
			if strings.HasPrefix(pat, ".") && len(pat) > 1 {
				addAllowedDomain("*" + pat)
			} else {
				hasUnrepresentableAllow = true
			}
		case "exact_ip":
			if ip := guard.NormalizeIP(pat); ip != nil {
				addAllowedCIDR(ipToCIDR(ip))
			}
		case "cidr":
			if _, ipnet, err := net.ParseCIDR(pat); err == nil {
				addAllowedCIDR(ipnet)
			}
		default:
			hasUnrepresentableAllow = true
		}
	}

	if hasWildcard || hasUnrepresentableAllow || (len(policy.AllowedDomains) == 0 && len(policy.AllowedCIDRs) == 0) {
		policy.AllowUnlistedHosts = true
	} else {
		policy.AllowUnlistedHosts = false
	}

	scopeMatchesBuiltin := func(r db.AssetInterceptRule) bool {
		if len(scopes) == 0 {
			return false
		}
		var domains, ips, urls []string
		for _, sc := range scopes {
			switch strings.ToLower(strings.TrimSpace(sc.Kind)) {
			case "root_domain", "subdomain":
				if d := strings.TrimSpace(sc.Domain); d != "" {
					domains = append(domains, d)
				}
			case "ip", "cidr":
				if n := strings.TrimSpace(sc.Net); n != "" {
					if ip, _, err := net.ParseCIDR(n); err == nil {
						ips = append(ips, ip.String())
					}
				}
			}
		}
		_, _, matched := db.MatchAssetInterceptRules([]db.AssetInterceptRule{r}, domains, ips, urls)
		return matched
	}

	appendBlockRule := func(r db.AssetInterceptRule) {
		if !r.Enabled {
			return
		}
		if r.Builtin && (hasEnabledAllow || scopeMatchesBuiltin(r)) {
			return
		}
		pat := strings.TrimSpace(r.Pattern)
		if pat == "" {
			return
		}
		switch r.Kind {
		case "exact_domain":
			policy.ExplicitExclusions = append(policy.ExplicitExclusions, strings.ToLower(strings.TrimSuffix(pat, ".")))
		case "fuzzy_domain", "fuzzy_ip":
			if rx, err := regexp.Compile("(?i)(?:^|://)[^/?#]*" + regexp.QuoteMeta(pat)); err == nil {
				policy.OutOfScopePatterns = append(policy.OutOfScopePatterns, rx)
			}
		case "exact_ip":
			if ip := guard.NormalizeIP(pat); ip != nil {
				if c := ipToCIDR(ip); c != nil {
					policy.BlockedCIDRs = append(policy.BlockedCIDRs, c)
				}
			}
		case "exact_url":
			if rx, err := regexp.Compile("(?i)^" + regexp.QuoteMeta(pat) + "$"); err == nil {
				policy.OutOfScopePatterns = append(policy.OutOfScopePatterns, rx)
			}
		case "fuzzy_url":
			if rx, err := regexp.Compile("(?i)" + regexp.QuoteMeta(pat)); err == nil {
				policy.OutOfScopePatterns = append(policy.OutOfScopePatterns, rx)
			}
		case "cidr":
			if _, ipnet, err := net.ParseCIDR(pat); err == nil {
				policy.BlockedCIDRs = append(policy.BlockedCIDRs, ipnet)
			}
		}
	}
	for _, r := range globalBlocks {
		appendBlockRule(r)
	}
	for _, r := range taskBlocks {
		appendBlockRule(r)
	}

	return guard.NewScopeEngine(policy), nil
}

// hydrateTaskCRSSettings restores saved per-task BountyScopePolicy, DB task_scope/intercept
// rules, and Playwright auth storageState bindings from PostgreSQL into the live task runtime.
func (s *Server) hydrateTaskCRSSettings(taskID int64) {
	if s == nil || s.m == nil || taskID <= 0 {
		return
	}
	if s.m.pg != nil {
		if raw, ok, err := s.m.pg.GetSetting(taskBountySettingKey(taskID)); err == nil && ok && strings.TrimSpace(raw) != "" {
			var policy guard.BountyScopePolicy
			if json.Unmarshal([]byte(raw), &policy) == nil {
				_, _ = agent.SetTaskBountyPolicy(taskID, policy)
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
	s.refreshTaskScopeEngine(taskID)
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
