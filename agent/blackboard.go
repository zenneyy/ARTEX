package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/db"
	"golang.org/x/net/publicsuffix"
)

// IncompleteExploitChain represents a partial chain that is blocked waiting for prerequisites.
type IncompleteExploitChain struct {
	GoalPrimitive           Primitive     `json:"goal_primitive"`
	SatisfiedSteps          []Primitive   `json:"satisfied_steps"`
	UnsatisfiedRequirements []Requirement `json:"unsatisfied_requirements"`
}

// StagnationTelemetry tracks exploration momentum and flags plateau events.
type StagnationTelemetry struct {
	ConsecutiveStagnantRounds int       `json:"consecutive_stagnant_rounds"`
	StagnationScore           float64   `json:"stagnation_score"` // 0.0 (active progress) to 1.0 (deadlocked)
	IsPlateaued               bool      `json:"is_plateaued"`
	LastProgressAt            time.Time `json:"last_progress_at"`
	SuggestedPivot            string    `json:"suggested_pivot"`
}

// SpecialistRecommendation suggests which specialist persona should be tasked next.
type SpecialistRecommendation struct {
	Role         SpecialistRole `json:"role"`
	Priority     int            `json:"priority"` // Higher is more urgent (1-10)
	TargetVector string         `json:"target_vector"`
	Reason       string         `json:"reason"`
}

// BlackboardSnapshot is the full situational intelligence block rendered for the planner.
type BlackboardSnapshot struct {
	TaskID                 int64                      `json:"task_id"`
	TotalPrimitives        int                        `json:"total_primitives"`
	PrimitivesByClass      map[string]int             `json:"primitives_by_class"`
	ReadyChains            []ExploitChain             `json:"ready_chains"`
	IncompleteChains       []IncompleteExploitChain   `json:"incomplete_chains"`
	MissingRequirements    []string                   `json:"missing_requirements"`
	Stagnation             StagnationTelemetry        `json:"stagnation"`
	RecommendedSpecialists []SpecialistRecommendation `json:"recommended_specialists"`
	RecentFailures         []FailureClassification    `json:"recent_failures,omitempty"`
	AdaptationDirectives   []string                   `json:"adaptation_directives,omitempty"`
	HostIntelligence       []HostIntelligenceEntry    `json:"host_intelligence,omitempty"`
	WinningBypasses        []WinningBypass            `json:"winning_bypasses,omitempty"`
	CrossDomainRecipes     []CrossDomainChainRecipe   `json:"cross_domain_recipes,omitempty"`
}

// CrossDomainChainRecipe captures a built-in multi-plane attack chain blueprint across Mobile/API/Cloud/K8s/Binary/PatchDiff.
type CrossDomainChainRecipe struct {
	ID          string   `json:"id"`
	Title       string   `json:"title"`
	TriggerCues []string `json:"trigger_cues"`
	Stages      []string `json:"stages"`
}

// CrossDomainRecipeTemplates returns ARTEX's built-in cross-plane kill-chain blueprints.
func CrossDomainRecipeTemplates() []CrossDomainChainRecipe {
	return []CrossDomainChainRecipe{
		{
			ID:          "mobile_to_cloud_k8s",
			Title:       "Android Secret/JWT -> API BOLA -> SSRF -> Cloud IAM -> K8s Escape",
			TriggerCues: []string{"MOBILE_STORAGE", "MOBILE_IPC", "MOBILE_FRIDA", "TOKEN", "SECRET", "CLOUD_IAM", "K8S_CONTROL"},
			Stages: []string{
				"mobile_apk_audit / mobile_frida_hook -> harvest API host, hardcoded keys, JWT/session, exported ContentProvider/DeepLink",
				"web_test_auth_matrix / fuzz_param -> verify BOLA/IDOR & privilege escalation against extracted API endpoints",
				"web_pivot_cloud_ssrf / cloud_audit_surface -> pivot internal SSRF/IMDSv2 into IAM AssumeRole credentials",
				"k8s_surface_audit / forge_verify_chain_pov -> validate cluster/control-plane takeover inside authorized scope",
			},
		},
		{
			ID:          "patch_diff_waf_bypass_escalation",
			Title:       "PatchDiff Incomplete Fix -> WAF Bypass -> Context Polyglot -> Tenant/Account Escalation",
			TriggerCues: []string{"INFO_LEAK", "HTTP_DESYNC", "CLIENT_EXECUTION", "WAF", "BYPASS", "CSP"},
			Stages: []string{
				"target_version_recon -> patch_resolve_upstream_diff -> patch_draft_exploits (Draft A/B)",
				"bypass_probe_oracle / bypass_record_winning -> isolate blocked tokens, header overrides, CT parser mismatch & TLS pinning bypass",
				"payload_craft_adaptive / payload_transform_pipeline / patch_execute_loop -> craft surviving polyglot & verify execution",
				"auth_request / web_test_auth_matrix / forge_verify_chain_pov -> chain execution into cross-account/tenant privilege escalation",
			},
		},
		{
			ID:          "cpg_fuzz_debugger_pov",
			Title:       "CPG Taint -> Grammar/Sanitizer Fuzz -> Headless GDB Triage -> Deterministic PoV",
			TriggerCues: []string{"BASE_ADDRESS", "ARBITRARY_WRITE", "MEMORY_CORRUPTION", "MOBILE_JNI", "NATIVE_SO"},
			Stages: []string{
				"build_ingest_project -> cpg_find_interprocedural_taint / cpg_generate_vulnerability_hypotheses",
				"fuzz_build_sanitizer_matrix -> fuzz_extract_dictionary / fuzz_generate_grammar_corpus -> fuzz_start_daemon",
				"debugger_triage_binary / forge_dissect_binary_crash / forge_concolic_solve_path -> establish RIP/write controllability",
				"forge_synthesize_pov -> sandbox_verify_deterministic_pov (10x) -> remediation_synthesize_patch",
			},
		},
	}
}

// TaskBlackboard manages real-time blackboard state for an individual active task.
type TaskBlackboard struct {
	mu                        sync.RWMutex
	taskID                    int64
	consecutiveStagnantRounds int
	lastProgressAt            time.Time
	lastPrimitiveCount        int
	lastFindingCount          int
	lastFactCount             int
	lastAssetCount            int
	lastCovScore              int
	promotedChains            map[string]int64
	settledChains             map[string]bool
	chainFailCounts           map[string]int
	innerExhaustedAxes        map[string]int64
	recentFailures            []FailureClassification
	adaptationDirectives      []string
	failureStore              *db.FailureIntelligenceStore
	failureHydrated           bool
	failureIntel              map[string]*HostIntelligenceEntry
	warmTransferKeys          map[string]bool
	warmTransferInFlight      map[string]bool
	lastAutoBreakthroughAt    time.Time
	lastBreakthroughStrat     string
	hasCodeOrBinarySurface    bool
	surfaceClassified         bool
	surfaceCheckedAt          time.Time
	closedLoopLastSig         map[string]string
	closedLoopZeroNovelStreak map[string]int
	primStore                 atomic.Pointer[db.PrimitiveStore]
	stateHydrated             bool
	persistMu                 sync.Mutex
	persistInFlight           bool
	persistDirty              bool
}

// NewTaskBlackboard initializes an empty TaskBlackboard.
func NewTaskBlackboard(taskID int64) *TaskBlackboard {
	return &TaskBlackboard{
		taskID:         taskID,
		lastProgressAt: time.Now(),
		promotedChains: make(map[string]int64),
		settledChains:  make(map[string]bool),
	}
}

// AttachPrimitiveStore binds a PostgreSQL PrimitiveStore for persistent blackboard state.
func (tb *TaskBlackboard) AttachPrimitiveStore(ps *db.PrimitiveStore) {
	if tb == nil || ps == nil {
		return
	}
	tb.primStore.CompareAndSwap(nil, ps)
	tb.AttachFailureStore(ps.FailureIntelligence())
}

func (tb *TaskBlackboard) snapshotStateForDB() db.TaskBlackboardState {
	tb.mu.RLock()
	defer tb.mu.RUnlock()
	settled := make(map[string]bool, len(tb.settledChains))
	for k, v := range tb.settledChains {
		if v {
			settled[k] = true
		}
	}
	exhausted := make(map[string]int64, len(tb.innerExhaustedAxes))
	for k, v := range tb.innerExhaustedAxes {
		exhausted[k] = v
	}
	maxStreak := 0
	for _, s := range tb.closedLoopZeroNovelStreak {
		if s > maxStreak {
			maxStreak = s
		}
	}
	return db.TaskBlackboardState{
		TaskID:                    tb.taskID,
		ConsecutiveStagnantRounds: tb.consecutiveStagnantRounds,
		SettledChains:             settled,
		InnerExhaustedAxes:        exhausted,
		HasCodeOrBinarySurface:    tb.hasCodeOrBinarySurface,
		ClosedLoopZeroNovelStreak: maxStreak,
	}
}

func (tb *TaskBlackboard) schedulePersistState() {
	if tb == nil || tb.taskID <= 0 || tb.primStore.Load() == nil {
		return
	}
	tb.persistMu.Lock()
	if tb.persistInFlight {
		tb.persistDirty = true
		tb.persistMu.Unlock()
		return
	}
	tb.persistInFlight = true
	tb.persistDirty = false
	tb.persistMu.Unlock()

	go func() {
		for {
			ps := tb.primStore.Load()
			if ps != nil && tb.taskID > 0 {
				st := tb.snapshotStateForDB()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = ps.SaveBlackboardState(ctx, st)
				cancel()
			}
			tb.persistMu.Lock()
			if tb.persistDirty {
				tb.persistDirty = false
				tb.persistMu.Unlock()
				continue
			}
			tb.persistInFlight = false
			tb.persistMu.Unlock()
			return
		}
	}()
}

// FlushState synchronously saves the current TaskBlackboard state to PostgreSQL (safe no-op if unattached).
func (tb *TaskBlackboard) FlushState(ctx context.Context) error {
	if tb == nil || tb.taskID <= 0 {
		return nil
	}
	ps := tb.primStore.Load()
	if ps == nil {
		return nil
	}
	return ps.SaveBlackboardState(ctx, tb.snapshotStateForDB())
}

// HydrateState loads persisted TaskBlackboard state from PostgreSQL once without clobbering newer live state.
func (tb *TaskBlackboard) HydrateState(ctx context.Context) error {
	if tb == nil || tb.taskID <= 0 {
		return nil
	}
	ps := tb.primStore.Load()
	if ps == nil {
		return nil
	}
	tb.mu.RLock()
	already := tb.stateHydrated
	tb.mu.RUnlock()
	if already {
		return nil
	}
	st, err := ps.LoadBlackboardState(ctx, tb.taskID)
	if err != nil {
		return err
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.stateHydrated {
		return nil
	}
	tb.stateHydrated = true
	if st == nil {
		return nil
	}
	if st.ConsecutiveStagnantRounds > tb.consecutiveStagnantRounds {
		tb.consecutiveStagnantRounds = st.ConsecutiveStagnantRounds
	}
	if len(st.SettledChains) > 0 {
		if tb.settledChains == nil {
			tb.settledChains = make(map[string]bool, len(st.SettledChains))
		}
		for k, v := range st.SettledChains {
			if v {
				tb.settledChains[k] = true
			}
		}
	}
	if len(st.InnerExhaustedAxes) > 0 {
		if tb.innerExhaustedAxes == nil {
			tb.innerExhaustedAxes = make(map[string]int64, len(st.InnerExhaustedAxes))
		}
		for k, ts := range st.InnerExhaustedAxes {
			if ts > tb.innerExhaustedAxes[k] {
				tb.innerExhaustedAxes[k] = ts
			}
		}
	}
	if st.HasCodeOrBinarySurface && !tb.surfaceClassified {
		tb.hasCodeOrBinarySurface = true
		tb.surfaceClassified = true
		tb.surfaceCheckedAt = time.Now()
	}
	if st.ClosedLoopZeroNovelStreak > 0 {
		if tb.closedLoopZeroNovelStreak == nil {
			tb.closedLoopZeroNovelStreak = make(map[string]int)
		}
		if st.ClosedLoopZeroNovelStreak > tb.closedLoopZeroNovelStreak["_hydrated"] {
			tb.closedLoopZeroNovelStreak["_hydrated"] = st.ClosedLoopZeroNovelStreak
		}
	}
	return nil
}

// ClosedLoopZeroNovelStreak returns the highest active closed-loop zero-novelty streak on this blackboard.
func (tb *TaskBlackboard) ClosedLoopZeroNovelStreak() int {
	if tb == nil {
		return 0
	}
	tb.mu.RLock()
	defer tb.mu.RUnlock()
	maxStreak := 0
	for _, s := range tb.closedLoopZeroNovelStreak {
		if s > maxStreak {
			maxStreak = s
		}
	}
	return maxStreak
}

// MarkChainPromoted records an active promoted chain goal ID -> dispatched intent ID.
func (tb *TaskBlackboard) MarkChainPromoted(goalID string, intentID int64) {
	if tb == nil || goalID == "" {
		return
	}
	tb.mu.Lock()
	if tb.promotedChains == nil {
		tb.promotedChains = make(map[string]int64)
	}
	tb.promotedChains[goalID] = intentID
	tb.mu.Unlock()
}

// MarkChainSettled suppresses infinite re-dispatch of a chain whose weaponization finished/exhausted.
func (tb *TaskBlackboard) MarkChainSettled(goalID string) {
	if tb == nil || goalID == "" {
		return
	}
	tb.mu.Lock()
	if tb.settledChains == nil {
		tb.settledChains = make(map[string]bool)
	}
	tb.settledChains[goalID] = true
	delete(tb.promotedChains, goalID)
	tb.mu.Unlock()
	tb.schedulePersistState()
}

func (tb *TaskBlackboard) isChainSettledLocked(goalID string) bool {
	if tb == nil || goalID == "" {
		return false
	}
	return tb.settledChains[goalID]
}

// IsChainSettled reports whether goalID was already settled/exhausted in this task.
func (tb *TaskBlackboard) IsChainSettled(goalID string) bool {
	if tb == nil || goalID == "" {
		return false
	}
	tb.mu.RLock()
	defer tb.mu.RUnlock()
	return tb.isChainSettledLocked(goalID)
}

// IsChainPromoted reports the active promoted intent ID (if any) for goalID.
func (tb *TaskBlackboard) IsChainPromoted(goalID string) (int64, bool) {
	if tb == nil || goalID == "" {
		return 0, false
	}
	tb.mu.RLock()
	defer tb.mu.RUnlock()
	id, ok := tb.promotedChains[goalID]
	return id, ok && id > 0
}

// BlackboardRegistry manages active TaskBlackboards across all concurrent tasks.
type BlackboardRegistry struct {
	mu    sync.RWMutex
	tasks map[int64]*TaskBlackboard
}

var globalBlackboardRegistry = &BlackboardRegistry{
	tasks: make(map[int64]*TaskBlackboard),
}

// GetTaskBlackboard retrieves or lazily creates a TaskBlackboard for the given taskID.
func GetTaskBlackboard(taskID int64) *TaskBlackboard {
	globalBlackboardRegistry.mu.Lock()
	defer globalBlackboardRegistry.mu.Unlock()

	tb, ok := globalBlackboardRegistry.tasks[taskID]
	if !ok {
		tb = NewTaskBlackboard(taskID)
		globalBlackboardRegistry.tasks[taskID] = tb
	}
	return tb
}

// RecordRound updates progress metrics to accurately compute velocity and stagnation.
func (tb *TaskBlackboard) RecordRound(newPrimitiveCount, newFindingCount int) {
	tb.mu.Lock()

	hasProgress := (newPrimitiveCount > tb.lastPrimitiveCount) || (newFindingCount > tb.lastFindingCount)
	tb.lastPrimitiveCount = newPrimitiveCount
	tb.lastFindingCount = newFindingCount

	if hasProgress {
		tb.consecutiveStagnantRounds = 0
		tb.lastProgressAt = time.Now()
		for k := range tb.closedLoopZeroNovelStreak {
			tb.closedLoopZeroNovelStreak[k] = 0
		}
	} else {
		tb.consecutiveStagnantRounds++
	}
	tb.mu.Unlock()
	tb.schedulePersistState()
}

// RecordExplorationMetrics updates stagnation tracking across primitives, findings, facts, assets, and fuzzer coverage deltas.
func (tb *TaskBlackboard) RecordExplorationMetrics(newPrimitiveCount, newFindingCount, newFactCount, newAssetCount, daemonCovScore int) {
	tb.mu.Lock()

	hasProgress := (newPrimitiveCount > tb.lastPrimitiveCount) ||
		(newFindingCount > tb.lastFindingCount) ||
		(newFactCount > tb.lastFactCount) ||
		(newAssetCount > tb.lastAssetCount) ||
		(daemonCovScore > tb.lastCovScore)

	tb.lastPrimitiveCount = newPrimitiveCount
	tb.lastFindingCount = newFindingCount
	if newFactCount > tb.lastFactCount {
		tb.lastFactCount = newFactCount
	}
	if newAssetCount > tb.lastAssetCount {
		tb.lastAssetCount = newAssetCount
	}
	if daemonCovScore > tb.lastCovScore {
		tb.lastCovScore = daemonCovScore
	}

	if hasProgress {
		tb.consecutiveStagnantRounds = 0
		tb.lastProgressAt = time.Now()
		for k := range tb.closedLoopZeroNovelStreak {
			tb.closedLoopZeroNovelStreak[k] = 0
		}
	} else {
		tb.consecutiveStagnantRounds++
	}
	tb.mu.Unlock()
	tb.schedulePersistState()
}

// RecordFailure logs a structured block/failure classification and its concrete strategy-rotation directive.
func (tb *TaskBlackboard) RecordFailure(fc FailureClassification) {
	if tb == nil || fc.Class == FailNone {
		return
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	tb.recentFailures = append(tb.recentFailures, fc)
	if len(tb.recentFailures) > 12 {
		tb.recentFailures = tb.recentFailures[len(tb.recentFailures)-12:]
	}
	if fc.Directive != "" {
		tb.appendAdaptationDirectiveLocked(fc.Directive)
	}
}

func (tb *TaskBlackboard) appendAdaptationDirectiveLocked(directive string) {
	if directive == "" {
		return
	}
	for _, d := range tb.adaptationDirectives {
		if d == directive {
			return
		}
	}
	tb.adaptationDirectives = append(tb.adaptationDirectives, directive)
	if len(tb.adaptationDirectives) > 16 {
		tb.adaptationDirectives = tb.adaptationDirectives[len(tb.adaptationDirectives)-16:]
	}
}

// RecordAdaptationDirective appends a deduplicated tactical adaptation directive to the blackboard.
func (tb *TaskBlackboard) RecordAdaptationDirective(directive string) {
	if tb == nil || strings.TrimSpace(directive) == "" {
		return
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	tb.appendAdaptationDirectiveLocked(strings.TrimSpace(directive))
}

// ResetStagnation resets the stagnant rounds counter upon a successful breakthrough action.
func (tb *TaskBlackboard) ResetStagnation() {
	tb.mu.Lock()
	tb.consecutiveStagnantRounds = 0
	tb.lastProgressAt = time.Now()
	for k := range tb.closedLoopZeroNovelStreak {
		tb.closedLoopZeroNovelStreak[k] = 0
	}
	tb.mu.Unlock()
	tb.schedulePersistState()
}

// RecordInnerExhaustion records that inner adaptive waves (e.g. WAF/Rate/Schema) for a host+axis
// ran to full CapabilityProfile depth, so outer Engine recovery pivots orthogonally instead of replaying blindly.
func (tb *TaskBlackboard) RecordInnerExhaustion(host, axis string) {
	if tb == nil || strings.TrimSpace(axis) == "" {
		return
	}
	k := strings.ToLower(strings.TrimSpace(host)) + "|" + strings.ToLower(strings.TrimSpace(axis))
	tb.mu.Lock()
	if tb.innerExhaustedAxes == nil {
		tb.innerExhaustedAxes = make(map[string]int64)
	}
	tb.innerExhaustedAxes[k] = time.Now().Unix()
	tb.mu.Unlock()
	tb.schedulePersistState()
}

// IsInnerWaveExhausted reports whether an inner loop recently exhausted full adaptive waves on host+axis (within 10m).
func (tb *TaskBlackboard) IsInnerWaveExhausted(host, axis string) bool {
	if tb == nil || strings.TrimSpace(axis) == "" {
		return false
	}
	k := strings.ToLower(strings.TrimSpace(host)) + "|" + strings.ToLower(strings.TrimSpace(axis))
	tb.mu.RLock()
	ts := tb.innerExhaustedAxes[k]
	tb.mu.RUnlock()
	return ts > 0 && time.Now().Unix()-ts < 600
}

// ClearInnerExhaustion clears recorded inner exhaustion flags for a host once a breakthrough succeeds.
func (tb *TaskBlackboard) ClearInnerExhaustion(host string) {
	if tb == nil {
		return
	}
	pfx := strings.ToLower(strings.TrimSpace(host)) + "|"
	changed := false
	tb.mu.Lock()
	for k := range tb.innerExhaustedAxes {
		if host == "" || strings.HasPrefix(k, pfx) {
			delete(tb.innerExhaustedAxes, k)
			changed = true
		}
	}
	tb.mu.Unlock()
	if changed {
		tb.schedulePersistState()
	}
}

// RecordClosedLoopProgress updates zero-novelty repeat tracking for a closed-loop scope
// (e.g. "intent:123" or "chain:p1") and reports whether Unlimited retries should yield
// cleanly once identical unrecoverable failures repeat UnlimitedStallCutoff times.
func (tb *TaskBlackboard) RecordClosedLoopProgress(scopeKey, sig string, hasNovelty bool) (streak int, shouldYield bool) {
	if tb == nil || strings.TrimSpace(scopeKey) == "" {
		return 0, false
	}
	normSig := strings.ToLower(strings.TrimSpace(sig))
	capProf := EffectiveCapabilityProfile(tb.taskID)
	cutoff := capProf.Protection.UnlimitedStallCutoff

	tb.mu.Lock()
	if tb.closedLoopLastSig == nil {
		tb.closedLoopLastSig = make(map[string]string)
	}
	if tb.closedLoopZeroNovelStreak == nil {
		tb.closedLoopZeroNovelStreak = make(map[string]int)
	}
	if hasNovelty || (normSig != "" && tb.closedLoopLastSig[scopeKey] != normSig) {
		prevStreak := tb.closedLoopZeroNovelStreak[scopeKey]
		tb.closedLoopLastSig[scopeKey] = normSig
		tb.closedLoopZeroNovelStreak[scopeKey] = 0
		tb.mu.Unlock()
		if prevStreak > 0 {
			tb.schedulePersistState()
		}
		return 0, false
	}
	tb.closedLoopZeroNovelStreak[scopeKey]++
	streak = tb.closedLoopZeroNovelStreak[scopeKey]
	tb.mu.Unlock()
	tb.schedulePersistState()

	if cutoff > 0 && streak >= cutoff {
		return streak, true
	}
	return streak, false
}

// ResetClosedLoopScope resets the zero-novelty repeat counter for scopeKey after a breakthrough.
func (tb *TaskBlackboard) ResetClosedLoopScope(scopeKey string) {
	if tb == nil || strings.TrimSpace(scopeKey) == "" {
		return
	}
	tb.mu.Lock()
	_, hasSig := tb.closedLoopLastSig[scopeKey]
	prevStreak, hasStreak := tb.closedLoopZeroNovelStreak[scopeKey]
	delete(tb.closedLoopLastSig, scopeKey)
	delete(tb.closedLoopZeroNovelStreak, scopeKey)
	tb.mu.Unlock()
	if hasSig || (hasStreak && prevStreak > 0) {
		tb.schedulePersistState()
	}
}

// RecordChainAttemptOutcome tracks chain promotion attempts and only returns true (settled) on
// terminal exhaustion of maxAttempts; transient single failures keep the chain eligible.
func (tb *TaskBlackboard) RecordChainAttemptOutcome(goalID string, maxAttempts int) (attempts int, settled bool) {
	if tb == nil || goalID == "" {
		return 0, false
	}
	if maxAttempts <= 0 {
		maxAttempts = 1
	}
	tb.mu.Lock()
	if tb.chainFailCounts == nil {
		tb.chainFailCounts = make(map[string]int)
	}
	tb.chainFailCounts[goalID]++
	attempts = tb.chainFailCounts[goalID]
	if attempts >= maxAttempts {
		if tb.settledChains == nil {
			tb.settledChains = make(map[string]bool)
		}
		tb.settledChains[goalID] = true
		tb.mu.Unlock()
		tb.schedulePersistState()
		return attempts, true
	}
	tb.mu.Unlock()
	return attempts, false
}

var webBreakthroughStrategyCycle = []string{
	"pivot_to_parser_differential",
	"pivot_to_waf_auth_mobile_bypass",
	"pivot_to_adaptive_payload_craft",
	"pivot_to_cross_domain_chain",
	"pivot_to_js_and_state_graph_deep_dive",
	"pivot_to_oob_ssrf_and_second_order",
	"pivot_to_auth_matrix_concurrency",
	"pivot_to_burp_manual_repeater_and_oob",
	"pivot_to_api_fuzzbrain",
}

var binaryBreakthroughStrategyCycle = []string{
	"pivot_to_static_cpg",
	"pivot_to_concolic_angr",
	"pivot_to_grammar_fuzzing",
}

// breakthroughStrategyCycle preserves rounds 3-6 web/API pivot alignment
// (auth_matrix -> burp_manual -> api_fuzzbrain -> parser_differential) followed by
// bypass/crafting/chaining/JS/OOB pivots and binary/source-code pivots on code/binary/hybrid targets.
var breakthroughStrategyCycle = []string{
	"pivot_to_static_cpg",
	"pivot_to_concolic_angr",
	"pivot_to_grammar_fuzzing",
	"pivot_to_auth_matrix_concurrency",
	"pivot_to_burp_manual_repeater_and_oob",
	"pivot_to_api_fuzzbrain",
	"pivot_to_parser_differential",
	"pivot_to_waf_auth_mobile_bypass",
	"pivot_to_adaptive_payload_craft",
	"pivot_to_cross_domain_chain",
	"pivot_to_js_and_state_graph_deep_dive",
	"pivot_to_oob_ssrf_and_second_order",
}

// SetCodeOrBinarySurface records whether this task has source code, binary, or native mobile
// artifacts so plateau-breaking rotation selects all 9 CRS strategies on code/binary/hybrid
// targets and stays 100% web/API/cloud-relevant on pure black-box web engagements.
func (tb *TaskBlackboard) SetCodeOrBinarySurface(hasCodeOrBinary bool) {
	if tb == nil {
		return
	}
	tb.mu.Lock()
	changed := !tb.surfaceClassified || tb.hasCodeOrBinarySurface != hasCodeOrBinary
	tb.hasCodeOrBinarySurface = hasCodeOrBinary
	tb.surfaceClassified = true
	tb.surfaceCheckedAt = time.Now()
	tb.mu.Unlock()
	if changed {
		tb.schedulePersistState()
	}
}

func (tb *TaskBlackboard) activeBreakthroughCycleLocked() []string {
	if tb != nil && tb.surfaceClassified && !tb.hasCodeOrBinarySurface {
		return webBreakthroughStrategyCycle
	}
	return breakthroughStrategyCycle
}

// DetectCodeOrBinarySurface dynamically inspects the task's primitives, active binary fuzzers,
// exploration intents/facts, and workspace directory (source files, ELF/PE binaries, APK/.so)
// without any hardcoded target names, caching results on TaskBlackboard to avoid per-round DB/FS scans.
func DetectCodeOrBinarySurface(taskID int64, pg *PrimitiveGraph, ts *db.ExplorationStore, workDir string) bool {
	if pg != nil {
		for _, p := range pg.List() {
			if p.Class == ClassMemoryCorruption || p.Class == ClassArbitraryWrite {
				if taskID > 0 {
					GetTaskBlackboard(taskID).SetCodeOrBinarySurface(true)
				}
				return true
			}
		}
	}
	if taskID > 0 {
		if rt := PeekTaskCRSRuntime(taskID); rt != nil {
			if rt.FuzzMgr != nil && len(rt.FuzzMgr.ListSessions()) > 0 {
				GetTaskBlackboard(taskID).SetCodeOrBinarySurface(true)
				return true
			}
			qSum := rt.ReconQueuesSummary()
			if qSum["pending_binary_targets"] > 0 || qSum["pending_binary_seeds"] > 0 {
				GetTaskBlackboard(taskID).SetCodeOrBinarySurface(true)
				return true
			}
		}
		tb := GetTaskBlackboard(taskID)
		tb.mu.RLock()
		classified := tb.surfaceClassified
		cached := tb.hasCodeOrBinarySurface
		checkedAt := tb.surfaceCheckedAt
		tb.mu.RUnlock()
		if classified && (cached || time.Since(checkedAt) < 30*time.Second) {
			return cached
		}
	}

	found := false
	if ts != nil {
		if intents, err := ts.ListByKind(db.KindIntent, 80); err == nil {
			for _, it := range intents {
				if it == nil {
					continue
				}
				low := strings.ToLower(string(it.Payload))
				if strings.Contains(low, `"static_research"`) || strings.Contains(low, `"debugger_triage"`) ||
					strings.Contains(low, ".apk") || strings.Contains(low, "native .so") ||
					strings.Contains(low, "libfuzzer") || strings.Contains(low, "asan") {
					found = true
					break
				}
			}
		}
	}
	if !found && strings.TrimSpace(workDir) != "" {
		found = scanWorkDirForCodeOrBinary(workDir)
	}
	if taskID > 0 {
		GetTaskBlackboard(taskID).SetCodeOrBinarySurface(found)
	}
	return found
}

func scanWorkDirForCodeOrBinary(workDir string) bool {
	codeExts := map[string]bool{
		".c": true, ".cc": true, ".cpp": true, ".h": true, ".hpp": true,
		".go": true, ".rs": true, ".java": true, ".kt": true, ".apk": true,
		".ipa": true, ".so": true, ".elf": true, ".bin": true, ".dll": true, ".exe": true,
	}
	codeFiles := map[string]bool{
		"cmakelists.txt": true, "makefile": true, "cargo.toml": true,
		"go.mod": true, "pom.xml": true, "build.gradle": true,
	}
	cleanRoot := filepath.Clean(workDir)
	visited := 0
	found := false
	_ = filepath.WalkDir(cleanRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || found {
			return nil
		}
		if d.IsDir() {
			if path != cleanRoot {
				name := strings.ToLower(d.Name())
				if name == ".git" || name == "node_modules" || name == "vendor" || name == "cmd-output" {
					return filepath.SkipDir
				}
				rel, rerr := filepath.Rel(cleanRoot, path)
				if rerr == nil && strings.Count(filepath.ToSlash(rel), "/") >= 5 {
					return filepath.SkipDir
				}
			}
			return nil
		}
		visited++
		if visited > 512 {
			return fs.SkipAll
		}
		name := strings.ToLower(d.Name())
		if codeFiles[name] || codeExts[strings.ToLower(filepath.Ext(name))] {
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}

// TryClaimAutoBreakthrough debounces planner-side StatePlateauBreaking auto-execution so
// it never spams duplicate breakthrough workers every planner tick while a prior breakthrough is
// running or inside cooldown, rotating away from the last tried strategy cleanly.
func (tb *TaskBlackboard) TryClaimAutoBreakthrough(ts *db.ExplorationStore, preferred string) (string, bool) {
	if tb == nil {
		return "", false
	}
	if ts != nil {
		if intents, err := ts.ListByKind(db.KindIntent, 100); err == nil {
			for _, it := range intents {
				if it == nil || (it.State != "open" && it.State != "running") {
					continue
				}
				if strings.Contains(string(it.Payload), "[OODA Plateau Breakthrough:") {
					return "", false
				}
			}
		}
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if !tb.lastAutoBreakthroughAt.IsZero() && time.Since(tb.lastAutoBreakthroughAt) < 20*time.Second {
		return "", false
	}
	cycle := tb.activeBreakthroughCycleLocked()
	inCycle := func(s string) bool {
		for _, c := range cycle {
			if c == s {
				return true
			}
		}
		return false
	}
	chosen := strings.TrimSpace(preferred)
	if chosen == "" || chosen == "maintain_vector" || chosen == tb.lastBreakthroughStrat || !inCycle(chosen) {
		startIdx := 0
		for i, s := range cycle {
			if s == tb.lastBreakthroughStrat {
				startIdx = (i + 1) % len(cycle)
				break
			}
		}
		chosen = cycle[startIdx]
	}
	tb.lastAutoBreakthroughAt = time.Now()
	tb.lastBreakthroughStrat = chosen
	return chosen, true
}

// RollbackAutoBreakthrough clears cooldown/strategy reservation when dispatch fails so the
// planner can recover on the next tick instead of losing an entire 20s window.
func (tb *TaskBlackboard) RollbackAutoBreakthrough(strat string) {
	if tb == nil || strat == "" {
		return
	}
	tb.mu.Lock()
	defer tb.mu.Unlock()
	if tb.lastBreakthroughStrat == strat {
		tb.lastAutoBreakthroughAt = time.Time{}
		tb.lastBreakthroughStrat = ""
	}
}

// StagnationInfo computes current stagnation metrics.
func (tb *TaskBlackboard) StagnationInfo() StagnationTelemetry {
	tb.mu.RLock()
	defer tb.mu.RUnlock()
	return tb.stagnationInfoLocked()
}

func (tb *TaskBlackboard) stagnationInfoLocked() StagnationTelemetry {

	score := float64(tb.consecutiveStagnantRounds) * 0.2
	if score > 1.0 {
		score = 1.0
	}
	isPlateaued := (tb.consecutiveStagnantRounds >= 3) || (score >= 0.6)

	pivot := "maintain_vector"
	if isPlateaued {
		cycle := tb.activeBreakthroughCycleLocked()
		pivot = cycle[tb.consecutiveStagnantRounds%len(cycle)]
	}

	return StagnationTelemetry{
		ConsecutiveStagnantRounds: tb.consecutiveStagnantRounds,
		StagnationScore:           score,
		IsPlateaued:               isPlateaued,
		LastProgressAt:            tb.lastProgressAt,
		SuggestedPivot:            pivot,
	}
}

// bridgeCRSRuntimeToPrimitiveGraph idempotently surfaces CRSRuntime auth artifacts and
// sink seeds into PrimitiveGraph using deterministic non-numeric IDs (zero DB overhead).
func bridgeCRSRuntimeToPrimitiveGraph(taskID int64, pg *PrimitiveGraph) {
	if taskID <= 0 || pg == nil {
		return
	}
	rt := PeekTaskCRSRuntime(taskID)
	if rt == nil {
		return
	}
	shortHash := func(s string) string {
		sum := sha256.Sum256([]byte(s))
		return hex.EncodeToString(sum[:8])
	}

	for _, a := range rt.PeekAuthArtifacts() {
		id := "crs_auth_" + shortHash(a.Kind+"|"+a.PrincipalTier+"|"+a.OriginURL+"|"+a.Header+"|"+a.Value)
		if _, exists := pg.Get(id); exists {
			continue
		}
		var yields []Capability
		switch strings.ToLower(strings.TrimSpace(a.PrincipalTier)) {
		case "admin":
			yields = []Capability{
				{Type: "TOKEN", Key: "ADMIN_SESSION", Value: a.Header},
				{Type: "AUTH_ACCESS", Key: "PRIVILEGED_SESSION", Value: a.OriginURL},
			}
		case "service":
			yields = []Capability{
				{Type: "SECRET", Key: "SERVICE_API_KEY", Value: a.Header},
				{Type: "AUTH_ACCESS", Key: "SERVICE_AUTH", Value: a.OriginURL},
			}
		default:
			yields = []Capability{
				{Type: "TOKEN", Key: "SESSION_TOKEN", Value: a.Header},
			}
		}
		pg.Register(Primitive{
			ID:            id,
			Class:         ClassCredentialReuse,
			Name:          fmt.Sprintf("CRS Auth Artifact (%s/%s)", a.PrincipalTier, a.Kind),
			Confidence:    "observed",
			PrincipalTier: a.PrincipalTier,
			Yields:        yields,
			Context: map[string]any{
				"origin_url":     a.OriginURL,
				"principal_tier": a.PrincipalTier,
				"kind":           a.Kind,
				"header":         a.Header,
				"crs_bridged":    true,
			},
		})
	}

	rt.reconMu.Lock()
	httpSeeds := append([]CRSSeedPayload(nil), rt.pendingHTTPSeeds...)
	binSeeds := append([]CRSSeedPayload(nil), rt.pendingBinarySeeds...)
	rt.reconMu.Unlock()

	bridgeSeed := func(s CRSSeedPayload) {
		if strings.TrimSpace(s.SinkClass) == "" {
			return
		}
		id := "crs_seed_" + shortHash(s.Kind+"|"+s.SinkClass+"|"+s.Method+"|"+s.Path+"|"+s.Param+"|"+s.Pattern)
		if _, exists := pg.Get(id); exists {
			return
		}
		cls := normalizePrimitiveClass(s.SinkClass)
		if strings.EqualFold(s.SinkClass, "MASS_ASSIGNMENT") {
			cls = ClassAuthBypass
		} else if strings.EqualFold(s.SinkClass, "PARSE_DIFF") {
			cls = ClassSmugglingDesync
		}
		pg.Register(Primitive{
			ID:         id,
			Class:      cls,
			Name:       fmt.Sprintf("CRS Seed Sink (%s %s)", s.SinkClass, s.Path),
			Confidence: "inferred",
			Context: map[string]any{
				"url":         s.Path,
				"method":      s.Method,
				"param":       s.Param,
				"sink_class":  s.SinkClass,
				"source":      s.Source,
				"crs_bridged": true,
			},
		})
	}
	for _, s := range httpSeeds {
		bridgeSeed(s)
	}
	for _, s := range binSeeds {
		bridgeSeed(s)
	}
}

// ComputeSnapshot compiles a comprehensive blackboard intelligence snapshot lock-free outside tb.mu.
func (tb *TaskBlackboard) ComputeSnapshot(pg *PrimitiveGraph) BlackboardSnapshot {
	tb.mu.RLock()
	taskID := tb.taskID
	settledSnap := make(map[string]bool, len(tb.settledChains))
	for k, v := range tb.settledChains {
		settledSnap[k] = v
	}
	promotedSnap := make(map[string]bool, len(tb.promotedChains))
	for k, iid := range tb.promotedChains {
		if iid > 0 {
			promotedSnap[k] = true
		}
	}
	stagnation := tb.stagnationInfoLocked()
	recentFailures := append([]FailureClassification(nil), tb.recentFailures...)
	adaptationDirectives := append([]string(nil), tb.adaptationDirectives...)
	var hostEntries []HostIntelligenceEntry
	var winning []WinningBypass
	for _, entry := range tb.failureIntel {
		cp := *entry
		cp.FailedTechniques = append([]string(nil), entry.FailedTechniques...)
		if entry.WinningBypass != nil {
			wb := *entry.WinningBypass
			cp.WinningBypass = &wb
			winning = append(winning, wb)
		}
		hostEntries = append(hostEntries, cp)
	}
	tb.mu.RUnlock()

	if pg != nil && tb.primStore.Load() == nil {
		if ps := pg.Store(); ps != nil {
			tb.AttachPrimitiveStore(ps)
		}
	}
	if taskID > 0 && pg != nil {
		bridgeCRSRuntimeToPrimitiveGraph(taskID, pg)
	}

	summary := make(map[string]int)
	var allPrimitives []Primitive
	if pg != nil {
		allPrimitives = pg.List()
	}
	sort.Slice(allPrimitives, func(i, j int) bool {
		return allPrimitives[i].ID < allPrimitives[j].ID
	})

	for _, p := range allPrimitives {
		summary[string(p.Class)]++
	}

	providers := make(map[string][]Primitive)
	if pg != nil {
		providers = pg.AvailableCapabilityProviders()
	}

	var readyChains []ExploitChain
	var incompleteChains []IncompleteExploitChain
	missingSet := make(map[string]bool)
	readyGoalSeen := make(map[string]bool)
	stepUsed := make(map[string]bool)

	var memPrims, infoLeakPrims, ssrfPrims, authPrims, arbWritePrims, rcePrims []Primitive
	var credPrims, privescPrims, latPrims []Primitive
	for _, p := range allPrimitives {
		if strings.EqualFold(p.State, "mitigated") {
			continue
		}
		switch p.Class {
		case ClassMemoryCorruption:
			memPrims = append(memPrims, p)
		case ClassInfoLeak, ClassArbitraryRead:
			infoLeakPrims = append(infoLeakPrims, p)
		case ClassSSRFPivot:
			ssrfPrims = append(ssrfPrims, p)
		case ClassAuthBypass:
			authPrims = append(authPrims, p)
		case ClassArbitraryWrite:
			arbWritePrims = append(arbWritePrims, p)
		case ClassCodeExecution, ClassXSS:
			rcePrims = append(rcePrims, p)
		case ClassCredentialReuse:
			credPrims = append(credPrims, p)
		case ClassPrivEsc:
			privescPrims = append(privescPrims, p)
		case ClassLateralMovement:
			latPrims = append(latPrims, p)
		}
	}

	// Recursive helper to inspect incomplete dependency subtrees when ResolveChainDependencies fails
	var collectMissing func(p Primitive, vis map[string]bool) ([]Primitive, []Requirement)
	collectMissing = func(p Primitive, vis map[string]bool) ([]Primitive, []Requirement) {
		if vis[p.ID] || strings.EqualFold(p.State, "mitigated") {
			return nil, nil
		}
		nextVis := cloneVisitedMap(vis)
		nextVis[p.ID] = true
		var sat []Primitive
		var unsat []Requirement
		for _, req := range p.Requires {
			key := fmt.Sprintf("%s:%s", strings.ToUpper(req.Type), strings.ToUpper(req.Key))
			cands := providers[key]
			if len(cands) == 0 {
				unsat = append(unsat, req)
				missingSet[key] = true
				continue
			}
			var branchSat []Primitive
			branchOK := false
			for _, cand := range cands {
				if cand.ID == p.ID {
					continue
				}
				subSat, subUnsat := collectMissing(cand, nextVis)
				branchSat = append(branchSat, subSat...)
				branchSat = append(branchSat, cand)
				if len(subUnsat) == 0 {
					branchOK = true
					break
				}
				unsat = append(unsat, subUnsat...)
			}
			if branchOK {
				sat = append(sat, branchSat...)
			} else if len(branchSat) > 0 {
				sat = append(sat, branchSat...)
			} else {
				unsat = append(unsat, req)
				missingSet[key] = true
			}
		}
		return sat, unsat
	}

	// Pass 1: Evaluate transitive N-hop chains for primary top-tier exploit goal classes.
	// Track primitives consumed inside a READY chain separately from incomplete chains so
	// an unfulfilled explicit Requires list never poisons Pass 2 compositional synthesis.
	primaryGoalClasses := []PrimitiveClass{
		ClassLateralMovement, ClassCodeExecution, ClassPrivEsc,
		ClassArbitraryWrite, ClassAuthBypass, ClassCredentialReuse, ClassSSRFPivot, ClassXSS,
		ClassWeb3DeFi, ClassBusinessLogic, ClassRaceCondition, ClassSmugglingDesync,
		ClassCachePoisoning, ClassCryptoWeakness, ClassAIInjection, ClassDoSResource, ClassCustomAnomaly,
	}
	seenPrimaryClass := make(map[PrimitiveClass]bool, len(primaryGoalClasses))
	for _, c := range primaryGoalClasses {
		seenPrimaryClass[c] = true
	}
	for _, p := range allPrimitives {
		if p.Class != "" && !seenPrimaryClass[p.Class] && p.Class != ClassInfoLeak && p.Class != ClassMemoryCorruption && p.Class != ClassArbitraryRead {
			seenPrimaryClass[p.Class] = true
			primaryGoalClasses = append(primaryGoalClasses, p.Class)
		}
	}
	trivialIdx := make(map[string]int)
	incompleteGoalSeen := make(map[string]bool)
	evalGoalClass := func(goal Primitive) {
		if strings.EqualFold(goal.State, "mitigated") || strings.EqualFold(goal.State, "consumed") || settledSnap[goal.ID] {
			return
		}
		// Bridged CRS runtime inputs (auth artifacts / raw seed hints) serve as prerequisite
		// providers and Pass-2 compositional steps, never standalone Pass-1 ReadyChains.
		if goal.Context != nil {
			if bridged, _ := goal.Context["crs_bridged"].(bool); bridged {
				return
			}
		}
		if readyGoalSeen[goal.ID] || incompleteGoalSeen[goal.ID] {
			return
		}
		if pg != nil {
			if steps, ok := pg.ResolveChainDependencies(goal); ok && len(steps) > 0 {
				idx := len(readyChains)
				readyChains = append(readyChains, ExploitChain{
					GoalPrimitive: goal,
					Steps:         steps,
					TotalSteps:    len(steps),
					Ready:         true,
				})
				readyGoalSeen[goal.ID] = true
				if len(steps) == 1 && len(goal.Requires) == 0 {
					trivialIdx[goal.ID] = idx
				} else {
					stepUsed[goal.ID] = true
					for _, st := range steps {
						stepUsed[st.ID] = true
					}
				}
				return
			}
		}
		sat, unsat := collectMissing(goal, make(map[string]bool))
		if len(unsat) > 0 {
			incompleteGoalSeen[goal.ID] = true
			incompleteChains = append(incompleteChains, IncompleteExploitChain{
				GoalPrimitive:           goal,
				SatisfiedSteps:          sat,
				UnsatisfiedRequirements: unsat,
			})
		}
	}

	for _, goal := range allPrimitives {
		for _, gc := range primaryGoalClasses {
			if goal.Class == gc {
				evalGoalClass(goal)
				break
			}
		}
	}

	// Host/AssetID isolation + explicit cross-host pivot allowance for Pass-2 compositional chaining.
	primitiveHostScope := func(p Primitive) string {
		for _, k := range []string{"url", "target", "host", "origin_url", "endpoint"} {
			if raw, ok := p.Context[k].(string); ok && strings.TrimSpace(raw) != "" {
				cand := strings.TrimSpace(raw)
				if !strings.Contains(cand, "://") {
					cand = "https://" + cand
				}
				if h := extractHostFromRawURL(cand); h != "" {
					return strings.ToLower(strings.TrimSuffix(h, "."))
				}
			}
		}
		for _, y := range p.Yields {
			if strings.Contains(y.Value, "://") {
				if h := extractHostFromRawURL(y.Value); h != "" {
					return strings.ToLower(strings.TrimSuffix(h, "."))
				}
			}
		}
		if p.AssetID > 0 {
			return fmt.Sprintf("asset:%d", p.AssetID)
		}
		return ""
	}
	sameRootDomain := func(a, b string) bool {
		if a == "" || b == "" || strings.HasPrefix(a, "asset:") || strings.HasPrefix(b, "asset:") {
			return false
		}
		if net.ParseIP(a) != nil || net.ParseIP(b) != nil {
			return a == b
		}
		ea, errA := publicsuffix.EffectiveTLDPlusOne(a)
		eb, errB := publicsuffix.EffectiveTLDPlusOne(b)
		if errA != nil || errB != nil || ea == "" || eb == "" {
			return a == b
		}
		return strings.EqualFold(ea, eb)
	}
	hasTransferableYield := func(p Primitive) bool {
		switch p.Class {
		case ClassSSRFPivot, ClassCredentialReuse, ClassLateralMovement, ClassCodeExecution,
			ClassInfoLeak, ClassArbitraryRead, ClassXSS, ClassSmugglingDesync, ClassCachePoisoning, ClassCryptoWeakness:
			return true
		}
		for _, y := range p.Yields {
			switch strings.ToUpper(y.Type) {
			case "TOKEN", "SECRET", "AUTH_ACCESS", "INTERNAL_ACCESS", "CLIENT_EXECUTION",
				"HTTP_DESYNC", "CACHE_POISON", "SERVICE_ACCESS",
				"MOBILE_IPC", "MOBILE_STORAGE", "MOBILE_FRIDA", "MOBILE_JNI",
				"CLOUD_IAM", "K8S_CONTROL", "HTTP_ENDPOINT":
				return true
			}
		}
		return false
	}
	hasCrossPlaneBridgeYield := func(p Primitive) bool {
		for _, y := range p.Yields {
			switch strings.ToUpper(strings.TrimSpace(y.Type)) {
			case "MOBILE_IPC", "MOBILE_STORAGE", "MOBILE_FRIDA", "MOBILE_JNI",
				"CLOUD_IAM", "K8S_CONTROL", "INTERNAL_ACCESS", "SERVICE_ACCESS":
				return true
			}
		}
		if p.Context != nil {
			for _, k := range []string{"package", "cluster", "cloud_provider"} {
				if v, ok := p.Context[k].(string); ok && strings.TrimSpace(v) != "" {
					return true
				}
			}
		}
		return false
	}
	sameHostOrCrossBridge := func(from, to Primitive) bool {
		if from.AssetID > 0 && to.AssetID > 0 && from.AssetID == to.AssetID {
			return true
		}
		hf := primitiveHostScope(from)
		ht := primitiveHostScope(to)
		if hf == "" || ht == "" || hf == ht {
			return true
		}
		if from.Class == ClassSSRFPivot || from.Class == ClassCredentialReuse || from.Class == ClassLateralMovement || from.Class == ClassCodeExecution {
			return true
		}
		if hasCrossPlaneBridgeYield(from) {
			return true
		}
		if sameRootDomain(hf, ht) && hasTransferableYield(from) {
			return true
		}
		return false
	}
	requiresSatisfiedBy := func(target Primitive, prefix []Primitive) (bool, []Requirement) {
		if len(target.Requires) == 0 {
			return true, nil
		}
		if pg != nil {
			if _, ok := pg.resolveDependenciesWithProviders(target, providers, make(map[string]bool)); ok {
				return true, nil
			}
		}
		supplied := map[string]bool{}
		for _, p := range prefix {
			for _, y := range p.Yields {
				supplied[fmt.Sprintf("%s:%s", strings.ToUpper(y.Type), strings.ToUpper(y.Key))] = true
			}
		}
		var missingReqs []Requirement
		for _, r := range target.Requires {
			rk := fmt.Sprintf("%s:%s", strings.ToUpper(r.Type), strings.ToUpper(r.Key))
			if !supplied[rk] && len(providers[rk]) == 0 {
				missingReqs = append(missingReqs, r)
			}
		}
		return len(missingReqs) == 0, missingReqs
	}

	// Pass 2: General cross-domain N-hop compositional synthesis (up to 6 hops) across primitives.
	// Transition graph edges model realistic multi-stage attack composition across binary, web, auth, and cloud,
	// enforcing monotonic PrincipalTier elevation, trust-boundary isolation, and capability-flow compatibility.
	compEdgeOK := func(from, to Primitive) bool {
		if !compEdgeClassOK(from.Class, to.Class) {
			return false
		}
		if !sameHostOrCrossBridge(from, to) {
			return false
		}
		hf := primitiveHostScope(from)
		ht := primitiveHostScope(to)
		isCrossHostPivot := hf != "" && ht != "" && hf != ht &&
			(from.Class == ClassLateralMovement || from.Class == ClassCredentialReuse ||
				from.Class == ClassCodeExecution || from.Class == ClassSSRFPivot ||
				hasCrossPlaneBridgeYield(from))
		if !compEdgePrincipalAndBoundaryOK(from, to, isCrossHostPivot) {
			return false
		}
		return compEdgeCapabilityCompatible(from, to, providers)
	}

	supersededTrivial := make(map[string]bool)
	appendCompositional := func(goal Primitive, steps []Primitive) {
		if goal.ID == "" || stepUsed[goal.ID] || strings.EqualFold(goal.State, "consumed") || settledSnap[goal.ID] {
			return
		}
		tIdx, wasTrivial := trivialIdx[goal.ID]
		if readyGoalSeen[goal.ID] && !wasTrivial {
			return
		}
		readyGoalSeen[goal.ID] = true
		stepUsed[goal.ID] = true
		chainSteps := make([]Primitive, 0, len(steps)+1)
		seenStep := make(map[string]bool)
		for _, st := range steps {
			if !seenStep[st.ID] && st.ID != goal.ID {
				seenStep[st.ID] = true
				stepUsed[st.ID] = true
				if _, isTriv := trivialIdx[st.ID]; isTriv {
					supersededTrivial[st.ID] = true
				}
				chainSteps = append(chainSteps, st)
			}
		}
		chainSteps = append(chainSteps, goal)
		composed := ExploitChain{
			GoalPrimitive: goal,
			Steps:         chainSteps,
			TotalSteps:    len(chainSteps),
			Ready:         true,
		}
		if wasTrivial {
			delete(trivialIdx, goal.ID)
			readyChains[tIdx] = composed
		} else {
			readyChains = append(readyChains, composed)
		}
	}

	var openWorldPrims []Primitive
	for _, p := range allPrimitives {
		if strings.EqualFold(p.State, "mitigated") {
			continue
		}
		switch p.Class {
		case ClassLateralMovement, ClassCodeExecution, ClassPrivEsc, ClassArbitraryWrite, ClassMemoryCorruption, ClassCredentialReuse, ClassAuthBypass, ClassInfoLeak, ClassArbitraryRead:
		default:
			if p.Class != "" {
				openWorldPrims = append(openWorldPrims, p)
			}
		}
	}
	// Try multi-hop longest composition ending at highest-impact targets first (including open-world goal classes)
	compPools := [][]Primitive{latPrims, rcePrims, privescPrims, arbWritePrims, memPrims, credPrims, authPrims, openWorldPrims}
	seedComps := make([]Primitive, 0, len(allPrimitives))
	for _, p := range allPrimitives {
		if strings.EqualFold(p.State, "mitigated") {
			continue
		}
		seedComps = append(seedComps, p)
	}
	// Precompute reverse-transition DAG adjacency (cand -> cur) once for memoized 5-hop BFS/DP.
	compAdj := make([][]int, len(seedComps))
	compYieldKeys := make([][]string, len(seedComps))
	for i, p := range seedComps {
		if len(p.Yields) > 0 {
			yk := make([]string, 0, len(p.Yields))
			for _, y := range p.Yields {
				yk = append(yk, fmt.Sprintf("%s:%s", strings.ToUpper(y.Type), strings.ToUpper(y.Key)))
			}
			compYieldKeys[i] = yk
		}
	}
	for i := range seedComps {
		for j := range seedComps {
			if i == j || seedComps[j].ID == seedComps[i].ID {
				continue
			}
			if compEdgeOK(seedComps[j], seedComps[i]) {
				compAdj[i] = append(compAdj[i], j)
			}
		}
	}

	type dagBFSState struct {
		headIdx int
		mask    uint64
		path    []int // ordered from earliest step to step immediately preceding target
	}
	type dagMemoKey struct {
		headIdx int
		mask    uint64
	}

	for _, pool := range compPools {
		for _, target := range pool {
			_, isTrivial := trivialIdx[target.ID]
			if strings.EqualFold(target.State, "consumed") || settledSnap[target.ID] || stepUsed[target.ID] || (readyGoalSeen[target.ID] && !isTrivial) {
				continue
			}
			if target.Context != nil {
				if bridged, _ := target.Context["crs_bridged"].(bool); bridged {
					continue
				}
			}
			// Build bitmask of target.Requires not already globally satisfied by pg providers.
			reqIdxMap := make(map[string]uint)
			var fullReqMask uint64
			directOK := len(target.Requires) == 0
			if !directOK && pg != nil {
				if _, ok := pg.resolveDependenciesWithProviders(target, providers, make(map[string]bool)); ok {
					directOK = true
				}
			}
			if !directOK {
				for _, r := range target.Requires {
					rk := fmt.Sprintf("%s:%s", strings.ToUpper(r.Type), strings.ToUpper(r.Key))
					if len(providers[rk]) > 0 {
						continue
					}
					if _, seen := reqIdxMap[rk]; !seen && len(reqIdxMap) < 63 {
						bit := uint(len(reqIdxMap))
						reqIdxMap[rk] = bit
						fullReqMask |= (1 << bit)
					}
				}
			}
			candMask := make([]uint64, len(seedComps))
			if fullReqMask != 0 {
				for i := range seedComps {
					var m uint64
					for _, yk := range compYieldKeys[i] {
						if bit, ok := reqIdxMap[yk]; ok {
							m |= (1 << bit)
						}
					}
					candMask[i] = m
				}
			}

			var bestValidIdx []int
			var bestAnyIdx []int
			layer := make([]dagBFSState, 0, 16)
			seenLayer := make(map[dagMemoKey]bool)
			for i, cand := range seedComps {
				if cand.ID == target.ID {
					continue
				}
				if !compEdgeOK(cand, target) {
					continue
				}
				m := candMask[i]
				st := dagBFSState{headIdx: i, mask: m, path: []int{i}}
				mk := dagMemoKey{headIdx: i, mask: m}
				if !seenLayer[mk] {
					seenLayer[mk] = true
					layer = append(layer, st)
				}
				if (directOK || (m&fullReqMask) == fullReqMask) && len(bestValidIdx) == 0 {
					bestValidIdx = st.path
				} else if len(bestAnyIdx) == 0 {
					bestAnyIdx = st.path
				}
			}
			for depth := 2; depth <= 5 && len(layer) > 0; depth++ {
				nextLayer := make([]dagBFSState, 0, len(layer)*2)
				seenNext := make(map[dagMemoKey]bool)
				for _, st := range layer {
					for _, pred := range compAdj[st.headIdx] {
						if seedComps[pred].ID == target.ID {
							continue
						}
						inPath := false
						for _, pIdx := range st.path {
							if pIdx == pred {
								inPath = true
								break
							}
						}
						if inPath {
							continue
						}
						nm := st.mask | candMask[pred]
						mk := dagMemoKey{headIdx: pred, mask: nm}
						if seenNext[mk] {
							continue
						}
						seenNext[mk] = true
						np := make([]int, 0, len(st.path)+1)
						np = append(np, pred)
						np = append(np, st.path...)
						nextSt := dagBFSState{headIdx: pred, mask: nm, path: np}
						nextLayer = append(nextLayer, nextSt)
						if directOK || (nm&fullReqMask) == fullReqMask {
							if len(np) > len(bestValidIdx) {
								bestValidIdx = np
							}
						} else if len(np) > len(bestAnyIdx) {
							bestAnyIdx = np
						}
						if len(nextLayer) >= 256 {
							break
						}
					}
					if len(nextLayer) >= 256 {
						break
					}
				}
				layer = nextLayer
			}

			var bestValidPrefix []Primitive
			if len(bestValidIdx) > 0 {
				bestValidPrefix = make([]Primitive, len(bestValidIdx))
				for k, idx := range bestValidIdx {
					bestValidPrefix[k] = seedComps[idx]
				}
			}
			var bestPrefix []Primitive
			if len(bestAnyIdx) > 0 {
				bestPrefix = make([]Primitive, len(bestAnyIdx))
				for k, idx := range bestAnyIdx {
					bestPrefix[k] = seedComps[idx]
				}
			}

			if len(bestValidPrefix) > 0 {
				appendCompositional(target, bestValidPrefix)
			} else if len(bestPrefix) > 0 {
				_, missingReqs := requiresSatisfiedBy(target, bestPrefix)
				alreadyInc := false
				for _, ic := range incompleteChains {
					if ic.GoalPrimitive.ID == target.ID {
						alreadyInc = true
						break
					}
				}
				if !alreadyInc {
					incompleteChains = append(incompleteChains, IncompleteExploitChain{
						GoalPrimitive:           target,
						SatisfiedSteps:          bestPrefix,
						UnsatisfiedRequirements: missingReqs,
					})
				}
			}
		}
	}

	if len(supersededTrivial) > 0 {
		filtered := readyChains[:0]
		for _, ch := range readyChains {
			if ch.TotalSteps == 1 && supersededTrivial[ch.GoalPrimitive.ID] {
				continue
			}
			filtered = append(filtered, ch)
		}
		readyChains = filtered
	}

	if len(memPrims) > 0 && len(infoLeakPrims) > 0 {
		for _, mp := range memPrims {
			if strings.EqualFold(mp.State, "consumed") || settledSnap[mp.ID] || stepUsed[mp.ID] || readyGoalSeen[mp.ID] {
				continue
			}
			for _, ip := range infoLeakPrims {
				if !strings.EqualFold(ip.State, "consumed") && sameHostOrCrossBridge(ip, mp) {
					if okReq, _ := requiresSatisfiedBy(mp, []Primitive{ip}); okReq {
						appendCompositional(mp, []Primitive{ip})
						break
					}
				}
			}
		}
	}
	if len(authPrims) > 0 && len(infoLeakPrims) > 0 {
		for _, ap := range authPrims {
			if strings.EqualFold(ap.State, "consumed") || settledSnap[ap.ID] || stepUsed[ap.ID] || readyGoalSeen[ap.ID] {
				continue
			}
			for _, ip := range infoLeakPrims {
				if !strings.EqualFold(ip.State, "consumed") && sameHostOrCrossBridge(ip, ap) {
					if okReq, _ := requiresSatisfiedBy(ap, []Primitive{ip}); okReq {
						appendCompositional(ap, []Primitive{ip})
						break
					}
				}
			}
		}
	}
	if len(ssrfPrims) > 0 && len(authPrims) > 0 {
		for _, sp := range ssrfPrims {
			if strings.EqualFold(sp.State, "consumed") || settledSnap[sp.ID] {
				continue
			}
			for _, ap := range authPrims {
				if !strings.EqualFold(ap.State, "consumed") && !settledSnap[ap.ID] && !stepUsed[ap.ID] && !readyGoalSeen[ap.ID] && sameHostOrCrossBridge(sp, ap) {
					if okReq, _ := requiresSatisfiedBy(ap, []Primitive{sp}); okReq {
						appendCompositional(ap, []Primitive{sp})
					}
				}
			}
		}
	}

	// Pass 3: Include standalone ARBITRARY_READ, MEMORY_CORRUPTION, PRIV_ESC, LATERAL, CREDENTIAL_REUSE,
	// and high-signal secret INFO_LEAK primitives not already covered by an upstream ready chain.
	isHighSignalSecretLeak := func(p Primitive) bool {
		if p.Class != ClassInfoLeak {
			return false
		}
		for _, y := range p.Yields {
			u := strings.ToUpper(y.Type + "_" + y.Key)
			if strings.Contains(u, "SECRET") || strings.Contains(u, "CREDENTIAL") || strings.Contains(u, "AWS") ||
				strings.Contains(u, "AZURE") || strings.Contains(u, "JWT") || strings.Contains(u, "KEY") ||
				strings.Contains(u, "TOKEN") || strings.Contains(u, "PASSWORD") {
				return true
			}
		}
		return false
	}
	for _, goal := range allPrimitives {
		isOpenWorldGoal := goal.Class != "" && goal.Class != ClassInfoLeak &&
			(len(goal.Requires) > 0 || len(goal.Yields) > 0 ||
				strings.EqualFold(goal.Confidence, "verified") || strings.EqualFold(goal.Confidence, "confirmed") || strings.EqualFold(goal.Confidence, "observed"))
		if goal.Class != ClassArbitraryRead && goal.Class != ClassMemoryCorruption &&
			goal.Class != ClassCredentialReuse && goal.Class != ClassPrivEsc &&
			goal.Class != ClassLateralMovement && !isHighSignalSecretLeak(goal) && !isOpenWorldGoal {
			continue
		}
		if stepUsed[goal.ID] || readyGoalSeen[goal.ID] {
			continue
		}
		evalGoalClass(goal)
	}

	// Rank ReadyChains deterministically: unpromoted chains first (avoiding stalls behind already-dispatched
	// single-step primitives), then by confidence reliability (verified/confirmed/certain > observed/firm > inferred/tentative) & hop count.
	confRank := func(c string) int {
		switch strings.ToLower(strings.TrimSpace(c)) {
		case "verified", "confirmed", "certain":
			return 3
		case "observed", "firm":
			return 2
		default:
			return 1
		}
	}
	sort.SliceStable(readyChains, func(i, j int) bool {
		pi, pj := promotedSnap[readyChains[i].GoalPrimitive.ID], promotedSnap[readyChains[j].GoalPrimitive.ID]
		if pi != pj {
			return !pi
		}
		ci, cj := confRank(readyChains[i].GoalPrimitive.Confidence), confRank(readyChains[j].GoalPrimitive.Confidence)
		if ci != cj {
			return ci > cj
		}
		return readyChains[i].TotalSteps > readyChains[j].TotalSteps
	})

	var missingList []string
	for m := range missingSet {
		missingList = append(missingList, m)
	}
	sort.Strings(missingList)

	// Prioritize and deduplicate specialist recommendations
	var recs []SpecialistRecommendation
	if len(readyChains) > 0 {
		recs = append(recs, SpecialistRecommendation{
			Role:         ReadyChainSpecialist(readyChains[0]),
			Priority:     10,
			TargetVector: "exploit_chain_weaponization",
			Reason:       fmt.Sprintf("%d exploit chain(s) fully satisfied and ready for PoV synthesis.", len(readyChains)),
		})
	}
	if summary[string(ClassMemoryCorruption)] > 0 && len(missingList) > 0 {
		recs = append(recs, SpecialistRecommendation{
			Role:         RoleDebuggerTriage,
			Priority:     8,
			TargetVector: "aslr_leak_resolution",
			Reason:       "Memory corruption present; hunt for info leak or resolve ASLR slide in headless debugger.",
		})
	}
	if summary[string(ClassAuthBypass)] > 0 {
		recs = append(recs, SpecialistRecommendation{
			Role:         RoleChaining,
			Priority:     8,
			TargetVector: "auth_matrix_concurrency_escalation",
			Reason:       "Authorization bypass identified; chain into privilege escalation, account takeover, or cross-tenant proof.",
		})
	}
	if stagnation.IsPlateaued {
		recs = append(recs, SpecialistRecommendation{
			Role:         RoleFuzzer,
			Priority:     9,
			TargetVector: "fuzzer_plateau_break",
			Reason:       fmt.Sprintf("Plateau detected (score: %.2f); trigger concolic symbolic execution or structured mutator.", stagnation.StagnationScore),
		})
	}
	if len(incompleteChains) > 0 {
		first := incompleteChains[0]
		missingDesc := "prerequisite_capability"
		if len(first.UnsatisfiedRequirements) > 0 {
			missingDesc = fmt.Sprintf("%s:%s", first.UnsatisfiedRequirements[0].Type, first.UnsatisfiedRequirements[0].Key)
		}
		bridgeRole := RoleChaining
		if first.GoalPrimitive.Class == ClassMemoryCorruption || first.GoalPrimitive.Class == ClassArbitraryWrite {
			bridgeRole = RoleExploitArchitect
		}
		recs = append(recs, SpecialistRecommendation{
			Role:         bridgeRole,
			Priority:     9,
			TargetVector: "bridge_incomplete_chains",
			Reason:       fmt.Sprintf("%d incomplete chain(s) awaiting prerequisites (e.g. %s missing %s); invoke blackboard_bridge_chains.", len(incompleteChains), first.GoalPrimitive.Name, missingDesc),
		})
	}
	for _, cp := range allPrimitives {
		for _, y := range cp.Yields {
			ut := strings.ToUpper(strings.TrimSpace(y.Type))
			if strings.HasPrefix(ut, "MOBILE_") {
				mRole := RoleChaining
				mVec := "mobile_bridge_to_api"
				mReason := fmt.Sprintf("Mobile primitive '%s' (%s) available for IPC/storage extraction and API cross-plane chaining.", cp.Name, ut)
				if ut == "MOBILE_JNI" || strings.Contains(ut, "NATIVE") {
					mRole = RoleDebuggerTriage
					mVec = "mobile_jni_triage"
					mReason = fmt.Sprintf("Mobile native primitive '%s' (%s) ready for JNI/.so disassembly and binary triage.", cp.Name, ut)
				} else if ut == "MOBILE_FRIDA" || strings.Contains(ut, "PINNING") {
					mRole = RoleBypassSpecialist
					mVec = "mobile_frida_bypass"
					mReason = fmt.Sprintf("Mobile runtime primitive '%s' (%s) ready for Frida SSL-pinning/root bypass.", cp.Name, ut)
				}
				recs = append(recs, SpecialistRecommendation{
					Role:         mRole,
					Priority:     7,
					TargetVector: mVec,
					Reason:       mReason,
				})
				break
			}
			if ut == "BROWSER_EXTENSION" || strings.HasPrefix(ut, "EXT_") {
				recs = append(recs, SpecialistRecommendation{
					Role:         RoleExtensionAuditor,
					Priority:     8,
					TargetVector: "browser_extension_cross_context",
					Reason:       fmt.Sprintf("Browser extension primitive '%s' (%s) ready for Chromium/Edge/Firefox dynamic harness and cross-origin chaining.", cp.Name, ut),
				})
				break
			}
			if strings.HasPrefix(ut, "CLOUD_") || strings.HasPrefix(ut, "K8S_") {
				recs = append(recs, SpecialistRecommendation{
					Role:         RoleExploitArchitect,
					Priority:     8,
					TargetVector: "cloud_k8s_lateral_chain",
					Reason:       fmt.Sprintf("Cloud/K8s primitive '%s' (%s) available for cross-plane IAM/cluster lateral chaining.", cp.Name, ut),
				})
				break
			}
		}
	}
	if len(recs) == 0 {
		recs = append(recs, SpecialistRecommendation{
			Role:         RoleRecon,
			Priority:     5,
			TargetVector: "broad_surface_recon",
			Reason:       "Initial attack surface discovery and SPA endpoint mapping.",
		})
	}
	// Deduplicate by SpecialistRole keeping highest priority.
	dedupRecs := make([]SpecialistRecommendation, 0, len(recs))
	recIdxByRole := make(map[SpecialistRole]int, len(recs))
	for _, r := range recs {
		if idx, exists := recIdxByRole[r.Role]; exists {
			if r.Priority > dedupRecs[idx].Priority {
				dedupRecs[idx] = r
			}
			continue
		}
		recIdxByRole[r.Role] = len(dedupRecs)
		dedupRecs = append(dedupRecs, r)
	}
	sort.SliceStable(dedupRecs, func(i, j int) bool {
		return dedupRecs[i].Priority > dedupRecs[j].Priority
	})

	sort.Slice(hostEntries, func(i, j int) bool {
		return hostEntries[i].UpdatedAt > hostEntries[j].UpdatedAt
	})
	sort.Slice(winning, func(i, j int) bool {
		return winning[i].Confidence > winning[j].Confidence
	})

	return BlackboardSnapshot{
		TaskID:                 taskID,
		TotalPrimitives:        len(allPrimitives),
		PrimitivesByClass:      summary,
		ReadyChains:            readyChains,
		IncompleteChains:       incompleteChains,
		MissingRequirements:    missingList,
		Stagnation:             stagnation,
		RecommendedSpecialists: dedupRecs,
		RecentFailures:         recentFailures,
		AdaptationDirectives:   adaptationDirectives,
		HostIntelligence:       hostEntries,
		WinningBypasses:        winning,
		CrossDomainRecipes:     CrossDomainRecipeTemplates(),
	}
}

// PrincipalTierRank maps principal tiers onto a monotonic privilege lattice (0 = unset).
func PrincipalTierRank(tier string) int {
	t := normalizePrincipalTier(tier)
	switch {
	case t == "":
		return 0
	case t == "anon":
		return 1
	case t == "user" || t == "user_a" || t == "user_b" || t == "member" || t == "authenticated" || strings.HasPrefix(t, "user_"):
		return 2
	case t == "service" || t == "worker" || t == "internal_service" || t == "c2_loot":
		return 3
	case t == "admin" || t == "admin_tier" || t == "superuser" || t == "staff" || strings.HasPrefix(t, "admin_"):
		return 4
	case t == "cloud_iam" || t == "k8s_admin" || t == "cluster_admin" || strings.HasPrefix(t, "cloud_"):
		return 5
	case t == "local_root" || t == "system" || t == "kernel":
		return 6
	default:
		return 0
	}
}

func isOpenWorldPrimitiveClass(c PrimitiveClass) bool {
	if c == "" {
		return false
	}
	switch c {
	case ClassInfoLeak, ClassArbitraryRead, ClassCredentialReuse, ClassAuthBypass, ClassPrivEsc,
		ClassArbitraryWrite, ClassCodeExecution, ClassLateralMovement, ClassMemoryCorruption, ClassXSS, ClassSSRFPivot:
		return false
	default:
		return true
	}
}

func compEdgeClassOK(from, to PrimitiveClass) bool {
	if from == "" || to == "" || from == to {
		return false
	}
	if isOpenWorldPrimitiveClass(to) {
		if from == ClassWeb3DeFi || to == ClassWeb3DeFi {
			return false
		}
		switch from {
		case ClassInfoLeak, ClassArbitraryRead, ClassSSRFPivot, ClassAuthBypass,
			ClassCredentialReuse, ClassXSS, ClassPrivEsc, ClassMemoryCorruption,
			ClassArbitraryWrite, ClassLateralMovement, ClassCodeExecution,
			ClassSmugglingDesync, ClassCachePoisoning, ClassRaceCondition,
			ClassBusinessLogic, ClassCryptoWeakness, ClassAIInjection:
			return true
		default:
			return from != to
		}
	}
	switch from {
	case ClassSSRFPivot:
		return to == ClassInfoLeak || to == ClassArbitraryRead || to == ClassCredentialReuse || to == ClassAuthBypass || to == ClassPrivEsc || to == ClassArbitraryWrite || to == ClassCodeExecution || to == ClassLateralMovement || to == ClassMemoryCorruption || to == ClassXSS || to == ClassSmugglingDesync || to == ClassBusinessLogic
	case ClassInfoLeak, ClassArbitraryRead:
		return to == ClassMemoryCorruption || to == ClassCredentialReuse || to == ClassAuthBypass || to == ClassPrivEsc || to == ClassArbitraryWrite || to == ClassCodeExecution || to == ClassLateralMovement || to == ClassSSRFPivot || to == ClassXSS || to == ClassCryptoWeakness || to == ClassBusinessLogic
	case ClassCredentialReuse:
		return to == ClassAuthBypass || to == ClassPrivEsc || to == ClassArbitraryWrite || to == ClassCodeExecution || to == ClassLateralMovement || to == ClassSSRFPivot || to == ClassXSS || to == ClassBusinessLogic
	case ClassAuthBypass:
		return to == ClassPrivEsc || to == ClassCredentialReuse || to == ClassArbitraryWrite || to == ClassCodeExecution || to == ClassSSRFPivot || to == ClassLateralMovement || to == ClassXSS || to == ClassArbitraryRead || to == ClassBusinessLogic
	case ClassXSS:
		return to == ClassAuthBypass || to == ClassCredentialReuse || to == ClassPrivEsc || to == ClassCodeExecution || to == ClassInfoLeak || to == ClassArbitraryRead || to == ClassBusinessLogic || to == ClassCachePoisoning || to == ClassSmugglingDesync
	case ClassPrivEsc:
		return to == ClassCredentialReuse || to == ClassArbitraryWrite || to == ClassCodeExecution || to == ClassLateralMovement || to == ClassArbitraryRead
	case ClassMemoryCorruption:
		return to == ClassArbitraryWrite || to == ClassCodeExecution || to == ClassPrivEsc
	case ClassArbitraryWrite:
		return to == ClassCodeExecution || to == ClassPrivEsc || to == ClassLateralMovement || to == ClassXSS || to == ClassAuthBypass
	case ClassCodeExecution:
		return to == ClassCredentialReuse || to == ClassPrivEsc || to == ClassLateralMovement || to == ClassSSRFPivot || to == ClassInfoLeak || to == ClassArbitraryRead
	case ClassLateralMovement:
		return to == ClassCredentialReuse || to == ClassPrivEsc || to == ClassCodeExecution || to == ClassArbitraryRead || to == ClassInfoLeak || to == ClassSSRFPivot
	case ClassCachePoisoning:
		return to == ClassAuthBypass || to == ClassXSS || to == ClassCredentialReuse || to == ClassInfoLeak || to == ClassArbitraryRead || to == ClassCodeExecution || to == ClassPrivEsc || to == ClassBusinessLogic
	case ClassCryptoWeakness:
		return to == ClassAuthBypass || to == ClassCredentialReuse || to == ClassPrivEsc || to == ClassArbitraryRead || to == ClassArbitraryWrite || to == ClassCodeExecution || to == ClassBusinessLogic
	case ClassSmugglingDesync:
		return to == ClassCachePoisoning || to == ClassAuthBypass || to == ClassXSS || to == ClassCredentialReuse || to == ClassSSRFPivot || to == ClassCodeExecution || to == ClassInfoLeak || to == ClassArbitraryRead || to == ClassBusinessLogic
	case ClassRaceCondition, ClassBusinessLogic, ClassAIInjection, ClassCustomAnomaly:
		return to == ClassAuthBypass || to == ClassPrivEsc || to == ClassCredentialReuse || to == ClassArbitraryRead || to == ClassArbitraryWrite || to == ClassCodeExecution || to == ClassXSS || to == ClassSSRFPivot || to == ClassBusinessLogic
	case ClassWeb3DeFi:
		return to == ClassWeb3DeFi
	default:
		if strings.Contains(strings.ToUpper(string(from)), "ESCAPE") {
			return to == ClassLateralMovement || to == ClassPrivEsc
		}
		return to == ClassAuthBypass || to == ClassPrivEsc || to == ClassCodeExecution || to == ClassCredentialReuse || to == ClassArbitraryRead || to == ClassArbitraryWrite
	}
}

func compEdgePrincipalAndBoundaryOK(from, to Primitive, isCrossHostPivot bool) bool {
	tFrom := normalizePrincipalTier(from.PrincipalTier)
	if tFrom == "" {
		tFrom = derivePrimitivePrincipalTier(from.Context, from.Class, from.Name, from.Yields)
	}
	tTo := normalizePrincipalTier(to.PrincipalTier)
	if tTo == "" {
		tTo = derivePrimitivePrincipalTier(to.Context, to.Class, to.Name, to.Yields)
	}

	// Browser client execution (XSS) must bridge through auth/token/code-exec before OS local_root.
	if from.Class == ClassXSS && tTo == "local_root" {
		return false
	}

	rFrom := PrincipalTierRank(tFrom)
	rTo := PrincipalTierRank(tTo)
	if rFrom > 0 && rTo > 0 {
		// On the same host/trust-boundary, forbid privilege downgrades (e.g. admin -> anon/user_a).
		// Cross-host lateral/credential pivots may land on a lower initial principal on the new host.
		if !isCrossHostPivot && rTo < rFrom {
			return false
		}
		// Horizontal tenant jumps (user_a -> user_b) require an auth/token/logic/leak pivot capability.
		if rFrom == 2 && rTo == 2 && tFrom != "" && tTo != "" && tFrom != tTo {
			switch from.Class {
			case ClassAuthBypass, ClassCredentialReuse, ClassInfoLeak, ClassArbitraryRead,
				ClassXSS, ClassRaceCondition, ClassBusinessLogic, ClassSmugglingDesync, ClassCryptoWeakness:
			default:
				hasAuthYield := false
				for _, y := range from.Yields {
					ut := strings.ToUpper(strings.TrimSpace(y.Type))
					if ut == "TOKEN" || ut == "SECRET" || ut == "AUTH_ACCESS" {
						hasAuthYield = true
						break
					}
				}
				if !hasAuthYield {
					return false
				}
			}
		}
	}
	return true
}

func compEdgeCapabilityCompatible(from, to Primitive, providers map[string][]Primitive) bool {
	if len(to.Requires) == 0 || len(from.Yields) == 0 {
		return true
	}
	// If `to` has an unsatisfied memory-layout requirement (BASE_ADDRESS / ARBITRARY_WRITE),
	// ensure `from` isn't purely a browser/cache-only web primitive without memory/file/exec capabilities.
	needsMemoryCap := false
	for _, r := range to.Requires {
		rk := fmt.Sprintf("%s:%s", strings.ToUpper(r.Type), strings.ToUpper(r.Key))
		if len(providers[rk]) > 0 {
			continue
		}
		rt := strings.ToUpper(strings.TrimSpace(r.Type))
		if rt == "BASE_ADDRESS" || rt == "ARBITRARY_WRITE" || strings.Contains(strings.ToUpper(r.Key), "KASLR") || strings.Contains(strings.ToUpper(r.Key), "SAVED_RIP") {
			needsMemoryCap = true
			break
		}
	}
	if needsMemoryCap {
		hasRelevant := false
		for _, y := range from.Yields {
			yt := strings.ToUpper(strings.TrimSpace(y.Type))
			if yt == "BASE_ADDRESS" || yt == "ARBITRARY_WRITE" || yt == "FILE_READ" || yt == "ADDRESS" || yt == "EXECUTION" || yt == "CODE_EXECUTION" || yt == "INTERNAL_ACCESS" || yt == "MOBILE_JNI" {
				hasRelevant = true
				break
			}
		}
		if !hasRelevant {
			return false
		}
	}
	return true
}
