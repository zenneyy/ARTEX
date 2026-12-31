package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestSteerHooks_Soft403BlockTriggersSteer(t *testing.T) {
	const (
		taskID   int64 = 994411
		intentID int64 = 884411
		host           = "waf-softblock.example.com"
	)
	e := &Engine{
		work:     map[int64]*workExecution{intentID: {}},
		steerBox: map[int64][]string{},
	}

	hooks := steerHooks{
		drain:          func() (string, bool) { return e.drainSteer(intentID) },
		onPostToolFail: e.newWorkPostToolFailHandler(taskID, intentID, host),
	}

	// 1. Clean HTTP 200 JSON result must NOT trigger steer or inner exhaustion.
	hooks.PostToolUse(context.Background(), "http_request", nil, []byte(`{"status":200,"body":"ok"}`), false)
	if msg, ok := e.drainSteer(intentID); ok {
		t.Fatalf("unexpected steer on clean HTTP 200: %q", msg)
	}
	tb := agent.GetTaskBlackboard(taskID)
	if tb.IsInnerWaveExhausted(host, string(agent.FailWAFBlock)) {
		t.Fatal("expected clean HTTP 200 not to mark inner exhaustion")
	}

	// 2. Soft HTTP 403 block returned with isErr=false must trigger steer + inner exhaustion.
	soft403 := []byte(`{"status":403,"headers":{"Server":"cloudflare"},"body":"Access Denied"}`)
	hooks.PostToolUse(context.Background(), "http_request", nil, soft403, false)
	msg, ok := e.drainSteer(intentID)
	if !ok || !strings.Contains(msg, string(agent.FailWAFBlock)) {
		t.Fatalf("expected FailWAFBlock steer message on soft 403, got ok=%v msg=%q", ok, msg)
	}
	if !tb.IsInnerWaveExhausted(host, string(agent.FailWAFBlock)) {
		t.Fatal("expected tb.RecordInnerExhaustion to record FailWAFBlock on soft 403")
	}

	// 3. Deferred ExecuteExtraTool wrapping ext_* soft 429 must also trigger steer + inner exhaustion.
	deferredIn := []byte(`{"tool_name":"ext_dynamic_probe","params":{"url":"https://` + host + `"}}`)
	soft429 := []byte(`{"status_code":429,"error":"429 Too Many Requests"}`)
	hooks.PostToolUse(context.Background(), "ExecuteExtraTool", deferredIn, soft429, false)
	msg429, ok429 := e.drainSteer(intentID)
	if !ok429 || !strings.Contains(msg429, string(agent.FailRateLimited)) || !strings.Contains(msg429, "ext_dynamic_probe") {
		t.Fatalf("expected FailRateLimited steer for unwrapped ext_dynamic_probe, got ok=%v msg=%q", ok429, msg429)
	}
	if !tb.IsInnerWaveExhausted(host, string(agent.FailRateLimited)) {
		t.Fatal("expected tb.RecordInnerExhaustion to record FailRateLimited on soft 429")
	}
}

func TestGuardScopeEngine_UnifiedTaskScopeAndInterceptRules(t *testing.T) {
	ctx := context.Background()

	// 1. No BountyScopePolicy: task_scope + global/task intercept rules govern ScopeEngine.
	scopes := []db.TaskScope{
		{TaskID: 10, Kind: "root_domain", Domain: "example.com"},
		{TaskID: 10, Kind: "ip", Net: "203.0.113.10/32"},
	}
	globalBlocks := []db.AssetInterceptRule{
		{Enabled: true, Kind: "fuzzy_domain", Pattern: ".gov.cn", Builtin: true},
		{Enabled: true, Kind: "exact_domain", Pattern: "forbidden.example.com", Builtin: false},
	}
	taskBlocks := []db.AssetInterceptRule{
		{Enabled: true, Action: "block", Kind: "fuzzy_domain", Pattern: "payments."},
		{Enabled: true, Action: "block", Kind: "cidr", Pattern: "198.51.100.0/24"},
	}

	se, err := buildTaskScopeEngine(10, nil, scopes, globalBlocks, taskBlocks, nil)
	if err != nil {
		t.Fatalf("buildTaskScopeEngine: %v", err)
	}
	for _, allowed := range []string{
		"https://api.example.com/v1",
		"https://example.com/health",
		"http://203.0.113.10:8080/status",
	} {
		if err := se.CheckTarget(ctx, allowed); err != nil {
			t.Errorf("expected %s to be allowed, got: %v", allowed, err)
		}
	}
	for _, blocked := range []string{
		"https://evil.otherdomain.org/",
		"https://forbidden.example.com/login",
		"https://payments.example.com/checkout",
		"http://198.51.100.55/admin",
		"http://169.254.169.254/latest/meta-data/",
	} {
		if err := se.CheckTarget(ctx, blocked); err == nil {
			t.Errorf("expected %s to be blocked, got nil", blocked)
		}
	}

	// 2. Empty task_scope + AllowInternalTargets preserved for private labs while still enforcing intercept rules.
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.InternalTargets = true
	})
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.InternalTargets = false
		})
	})

	seLab, err := buildTaskScopeEngine(11, nil, nil, globalBlocks, taskBlocks, nil)
	if err != nil {
		t.Fatalf("buildTaskScopeEngine lab: %v", err)
	}
	if !seLab.GetPolicy().AllowPrivateLab {
		t.Fatal("expected AllowInternalTargets() to preserve AllowPrivateLab=true")
	}
	if err := seLab.CheckTarget(ctx, "http://127.0.0.1:3000/api"); err != nil {
		t.Errorf("expected private lab target allowed, got: %v", err)
	}
	if err := seLab.CheckTarget(ctx, "https://portal.gov.cn/"); err == nil {
		t.Error("expected builtin .gov.cn rule to remain enforced when not in task_scope")
	}

	// 3. Explicit task_scope authorizing a builtin-blocked domain waives the builtin rule but keeps explicit blocks.
	seGov, err := buildTaskScopeEngine(12, nil, []db.TaskScope{
		{TaskID: 12, Kind: "root_domain", Domain: "portal.gov.cn"},
	}, globalBlocks, nil, nil)
	if err != nil {
		t.Fatalf("buildTaskScopeEngine gov scope: %v", err)
	}
	if err := seGov.CheckTarget(ctx, "https://www.portal.gov.cn/"); err != nil {
		t.Errorf("expected authorized task_scope domain to waive builtin block, got: %v", err)
	}
	if err := seGov.CheckTarget(ctx, "https://forbidden.example.com/"); err == nil {
		t.Error("expected explicit non-builtin block rule to remain enforced")
	}
}

func TestTaskLLM_AgentsForTaskWiringAndScopeFlags(t *testing.T) {
	task := &Task{
		ID:            "994422",
		SourceTaskIDs: []int64{101},
		Guard:         guard.NewWithDefaultScope(nil),
	}
	s := &Server{
		m: &Manager{
			dir:   t.TempDir(),
			tasks: map[string]*Task{task.ID: task},
		},
		engine:     &Engine{},
		taskAgents: map[string]*taskAgentBundle{},
	}

	bundle := s.agentsForTask(task)
	if bundle == nil || bundle.pl == nil || bundle.wk == nil || bundle.main == nil {
		t.Fatal("expected non-nil agent bundle")
	}

	plVal := reflect.ValueOf(bundle.pl).Elem()
	if plVal.FieldByName("artifactRecorder").IsNil() {
		t.Fatal("expected Planner.artifactRecorder to be wired")
	}
	if plVal.FieldByName("taskCredResolver").IsNil() {
		t.Fatal("expected Planner.taskCredResolver to be wired")
	}
	for name, ptr := range map[string]any{
		"planner":   bundle.pl,
		"worker":    bundle.wk,
		"mainagent": bundle.main,
	} {
		v := reflect.ValueOf(ptr).Elem()
		if !v.FieldByName("scopeWriteGuard").Bool() {
			t.Errorf("%s: expected scopeWriteGuard=true when SourceTaskIDs non-empty", name)
		}
		if v.FieldByName("scopeInheritWrites").Bool() {
			t.Errorf("%s: expected scopeInheritWrites=false for inherited read-only sources", name)
		}
		if !v.FieldByName("crossTaskNotifyDedup").Bool() {
			t.Errorf("%s: expected crossTaskNotifyDedup=true when SourceTaskIDs non-empty", name)
		}
	}

	// Standalone task (no SourceTaskIDs) keeps scopeWriteGuard=false.
	standalone := &Task{ID: "994423", Guard: guard.NewWithDefaultScope(nil)}
	s.m.tasks[standalone.ID] = standalone
	sb := s.agentsForTask(standalone)
	if reflect.ValueOf(sb.wk).Elem().FieldByName("scopeWriteGuard").Bool() {
		t.Fatal("expected standalone task to keep scopeWriteGuard=false")
	}

	// wireCRSPersistence connects agent.OnTaskScopeChanged -> live Guard.ScopeEngine refresh.
	s.wireCRSPersistence()
	t.Cleanup(func() { agent.SetOnTaskScopeChanged(nil) })
	prevSE := task.Guard.ScopeEngine()
	if agent.OnTaskScopeChanged == nil {
		t.Fatal("expected agent.OnTaskScopeChanged to be wired by wireCRSPersistence")
	}
	agent.OnTaskScopeChanged(994422)
	if task.Guard.ScopeEngine() == prevSE {
		t.Fatal("expected OnTaskScopeChanged to refresh live Guard.ScopeEngine instance")
	}
}

func TestMCPGetPresets_GatesMissingHexStrike(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	req := httptest.NewRequest(http.MethodGet, "/api/mcp/presets", nil)
	rec := httptest.NewRecorder()
	s.mcpGetPresets(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Presets []struct {
			Name string `json:"name"`
		} `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	for _, p := range payload.Presets {
		if p.Name == "hexstrike" {
			t.Fatal("expected missing mcp-servers/hexstrike-ai/hexstrike_mcp.py preset to be gated out")
		}
	}
}

func TestAndroidDeepLinkURIValidationAndQuoting(t *testing.T) {
	valid := []string{
		"myapp://open/profile?id=42",
		"https://app.example.com/callback?next=home",
	}
	for _, u := range valid {
		if !isSafeAndroidDeepLinkURI(u) {
			t.Fatalf("expected valid deep link URI %q to be accepted", u)
		}
		quoted := quotePOSIXSingleArg(u)
		if !strings.HasPrefix(quoted, "'") || !strings.HasSuffix(quoted, "'") {
			t.Fatalf("expected POSIX single-quoted URI, got %q", quoted)
		}
	}
	invalid := []string{
		"",
		"myapp://open profile",
		"myapp://open'id=1",
		"myapp://open;id=1",
		"javascript:alert(1)`id`",
		"/relative/path",
		"1bad://host",
	}
	for _, u := range invalid {
		if isSafeAndroidDeepLinkURI(u) {
			t.Fatalf("expected unsafe deep link URI %q to be rejected", u)
		}
	}
}
