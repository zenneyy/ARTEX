package db

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestPlan2A_SchemaContainsTaskBlackboardState(t *testing.T) {
	for _, want := range []string{
		"CREATE TABLE IF NOT EXISTS task_blackboard_state",
		"task_id",
		"consecutive_stagnant_rounds",
		"settled_chains",
		"inner_exhausted_axes",
		"has_code_or_binary_surface",
		"closed_loop_zero_novel_streak",
		"updated_at",
	} {
		if !strings.Contains(schemaSQL, want) {
			t.Fatalf("schemaSQL missing %q", want)
		}
	}
}

func TestPlan2A_PrimitiveStoreNilSafetyAndSourceCollection(t *testing.T) {
	var nilStore *PrimitiveStore
	ctx := context.Background()

	if ids, err := nilStore.DirectSourceTaskIDs(ctx, 1); err != nil || ids != nil {
		t.Fatalf("nil DirectSourceTaskIDs = (%v, %v), want (nil, nil)", ids, err)
	}
	if list, err := nilStore.ListByTaskWithSources(ctx, 1, []int64{2}); err != nil || list != nil {
		t.Fatalf("nil ListByTaskWithSources = (%v, %v), want (nil, nil)", list, err)
	}
	if edges, err := nilStore.ListEdgesByTaskWithSources(ctx, 1, []int64{2}); err != nil || edges != nil {
		t.Fatalf("nil ListEdgesByTaskWithSources = (%v, %v), want (nil, nil)", edges, err)
	}
	if err := nilStore.SaveBlackboardState(ctx, TaskBlackboardState{TaskID: 1}); err != nil {
		t.Fatalf("nil SaveBlackboardState err = %v", err)
	}
	if st, err := nilStore.LoadBlackboardState(ctx, 1); err != nil || st != nil {
		t.Fatalf("nil LoadBlackboardState = (%v, %v), want (nil, nil)", st, err)
	}
	if err := nilStore.LinkDAG(ctx, 1, 2, 3, "TOKEN", "ADMIN"); err != nil {
		t.Fatalf("nil LinkDAG err = %v", err)
	}

	many := make([]int64, 0, MaxTaskSourceCount+10)
	many = append(many, 0, -1, 10) // invalid + duplicate of taskID=10
	for i := int64(100); i < 100+int64(MaxTaskSourceCount)+5; i++ {
		many = append(many, i)
	}
	many = append(many, 100, 101) // duplicates
	got := collectTaskAndSourceIDs(10, many)
	if len(got) != 1+MaxTaskSourceCount {
		t.Fatalf("collectTaskAndSourceIDs len = %d, want %d", len(got), 1+MaxTaskSourceCount)
	}
	if got[0] != 10 {
		t.Fatalf("collectTaskAndSourceIDs[0] = %d, want 10", got[0])
	}
}

func TestPlan2A_V4HoneypotOverlapPriorityBelowV7(t *testing.T) {
	byName := make(map[string]builtinRule, len(builtinInterceptRules))
	for _, r := range builtinInterceptRules {
		byName[r.name] = r
	}

	v7Curl, ok := byName["[内置] 蜜罐反制·远程脚本管道执行"]
	if !ok {
		t.Fatal("missing V7 curl|bash rule")
	}
	v7Pip, ok := byName["[内置] 蜜罐反制·pip 安装远端或本地路径包"]
	if !ok {
		t.Fatal("missing V7 pip install rule")
	}
	v7Npm, ok := byName["[内置] 蜜罐反制·npm 安装远端或本地路径包"]
	if !ok {
		t.Fatal("missing V7 npm install rule")
	}

	migrations := v4HoneypotOverlapMigrations()
	if len(migrations) != 2 {
		t.Fatalf("expected 2 V4 honeypot overlap migrations, got %d", len(migrations))
	}
	migByName := make(map[string]v4HoneypotRuleMigration, len(migrations))
	for _, m := range migrations {
		migByName[m.name] = m
	}

	curlMig := migByName["[内置] 远程脚本管道执行防护 (curl/wget | sh)"]
	if curlMig.newAction != "judge" || curlMig.newPriority >= v7Curl.priority {
		t.Fatalf("V4 curl|sh migration must be judge below V7 priority (%d), got %+v", v7Curl.priority, curlMig)
	}
	pkgMig := migByName["[内置] 目标源非可信依赖包安装防护 (SDK/Wheel/Tarball)"]
	if pkgMig.newAction != "judge" || pkgMig.newPriority >= v7Pip.priority || pkgMig.newPriority >= v7Npm.priority {
		t.Fatalf("V4 pip/npm migration must be judge below V7 priorities (%d/%d), got %+v", v7Pip.priority, v7Npm.priority, pkgMig)
	}
}

func TestPlan2A_CrossTaskPrimitivesAndBlackboardStatePG(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	ctx := context.Background()
	srcTask, err := d.CreateTask(fmt.Sprintf("p2a-src-%d", time.Now().UnixNano()), "source task", nil, 0, 0)
	if err != nil {
		t.Fatalf("CreateTask src: %v", err)
	}
	childTask, err := d.CreateTaskWithOptions(fmt.Sprintf("p2a-child-%d", time.Now().UnixNano()), "child task", TaskCreateOptions{
		SourceTaskIDs: []int64{srcTask.ID},
	})
	if err != nil {
		t.Fatalf("CreateTaskWithOptions child: %v", err)
	}
	t.Cleanup(func() {
		_ = d.DeleteTask(childTask.ID)
		_ = d.DeleteTask(srcTask.ID)
	})

	ps := d.Primitives()
	srcPrim, err := ps.Insert(ctx, InsertPrimitiveReq{
		TaskID:     srcTask.ID,
		Class:      "INFO_LEAK",
		Name:       "Inherited Token Leak",
		Confidence: "verified",
		Yields:     []CapabilityItem{{Type: "TOKEN", Key: "ADMIN_SESSION", Value: "tok"}},
	})
	if err != nil {
		t.Fatalf("Insert srcPrim: %v", err)
	}
	childPrim, err := ps.Insert(ctx, InsertPrimitiveReq{
		TaskID:     childTask.ID,
		Class:      "CODE_EXECUTION",
		Name:       "Child Admin RCE",
		Confidence: "observed",
		Requires:   []CapabilityItem{{Type: "TOKEN", Key: "ADMIN_SESSION"}},
	})
	if err != nil {
		t.Fatalf("Insert childPrim: %v", err)
	}
	if err := ps.LinkDAG(ctx, childTask.ID, srcPrim.ID, childPrim.ID, "TOKEN", "ADMIN_SESSION"); err != nil {
		t.Fatalf("LinkDAG: %v", err)
	}

	resolvedSources, err := ps.DirectSourceTaskIDs(ctx, childTask.ID)
	if err != nil || len(resolvedSources) != 1 || resolvedSources[0] != srcTask.ID {
		t.Fatalf("DirectSourceTaskIDs = (%v, %v), want [%d]", resolvedSources, err, srcTask.ID)
	}
	prims, err := ps.ListByTaskWithSources(ctx, childTask.ID, resolvedSources)
	if err != nil {
		t.Fatalf("ListByTaskWithSources: %v", err)
	}
	if len(prims) != 2 {
		t.Fatalf("expected 2 primitives (child + inherited), got %d", len(prims))
	}
	seenChild, seenSrc := false, false
	for _, p := range prims {
		if p.ID == childPrim.ID && !p.Inherited {
			seenChild = true
		}
		if p.ID == srcPrim.ID && p.Inherited {
			seenSrc = true
		}
	}
	if !seenChild || !seenSrc {
		t.Fatalf("expected child (Inherited=false) and src (Inherited=true), got %+v", prims)
	}

	edges, err := ps.ListEdgesByTaskWithSources(ctx, childTask.ID, resolvedSources)
	if err != nil || len(edges) != 1 {
		t.Fatalf("ListEdgesByTaskWithSources = (%+v, %v), want 1 edge", edges, err)
	}
	if edges[0].SourcePrimID != srcPrim.ID || edges[0].TargetPrimID != childPrim.ID {
		t.Fatalf("unexpected edge %+v", edges[0])
	}

	// Blackboard state save/load roundtrip
	wantState := TaskBlackboardState{
		TaskID:                    childTask.ID,
		ConsecutiveStagnantRounds: 4,
		SettledChains:             map[string]bool{"prim_9": true},
		InnerExhaustedAxes:        map[string]int64{"api.example.com|waf_block": 1700000000},
		HasCodeOrBinarySurface:    true,
		ClosedLoopZeroNovelStreak: 3,
	}
	if err := ps.SaveBlackboardState(ctx, wantState); err != nil {
		t.Fatalf("SaveBlackboardState: %v", err)
	}
	gotState, err := ps.LoadBlackboardState(ctx, childTask.ID)
	if err != nil || gotState == nil {
		t.Fatalf("LoadBlackboardState = (%+v, %v)", gotState, err)
	}
	if gotState.ConsecutiveStagnantRounds != 4 || !gotState.SettledChains["prim_9"] ||
		gotState.InnerExhaustedAxes["api.example.com|waf_block"] != 1700000000 ||
		!gotState.HasCodeOrBinarySurface || gotState.ClosedLoopZeroNovelStreak != 3 {
		t.Fatalf("loaded blackboard state mismatch: %+v", gotState)
	}

	// Test V4->judge migration on legacy untouched rows
	_, _ = d.Exec(`DELETE FROM settings WHERE key='intercept_v4_honeypot_priority_judge_v1'`)
	_, _ = d.Exec(`
UPDATE intercept_rules
   SET action='deny', priority=95, timeout_enabled=false, timeout_seconds=60, timeout_action='deny'
 WHERE name='[内置] 远程脚本管道执行防护 (curl/wget | sh)'`)
	_, _ = d.Exec(`
UPDATE intercept_rules
   SET action='deny', priority=92, timeout_enabled=false, timeout_seconds=60, timeout_action='deny'
 WHERE name='[内置] 目标源非可信依赖包安装防护 (SDK/Wheel/Tarball)'`)

	if err := d.migrateV4HoneypotOverlapRules(); err != nil {
		t.Fatalf("migrateV4HoneypotOverlapRules: %v", err)
	}
	rules, err := d.ListInterceptRules()
	if err != nil {
		t.Fatalf("ListInterceptRules: %v", err)
	}
	byName := make(map[string]InterceptRule, len(rules))
	for _, r := range rules {
		byName[r.Name] = r
	}
	v4Curl := byName["[内置] 远程脚本管道执行防护 (curl/wget | sh)"]
	v7Curl := byName["[内置] 蜜罐反制·远程脚本管道执行"]
	v4Pkg := byName["[内置] 目标源非可信依赖包安装防护 (SDK/Wheel/Tarball)"]
	v7Pip := byName["[内置] 蜜罐反制·pip 安装远端或本地路径包"]
	if v4Curl.Action != "judge" || v4Curl.Priority >= v7Curl.Priority {
		t.Fatalf("expected migrated V4 curl|sh judge priority < V7 (%d), got %+v", v7Curl.Priority, v4Curl)
	}
	if v4Pkg.Action != "judge" || v4Pkg.Priority >= v7Pip.Priority {
		t.Fatalf("expected migrated V4 pip/npm judge priority < V7 (%d), got %+v", v7Pip.Priority, v4Pkg)
	}
}
