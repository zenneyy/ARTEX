package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/artex/guard"
)

func TestBountyScopeGovernor_IsolatedPerTask(t *testing.T) {
	const taskA int64 = 77001
	const taskB int64 = 77002
	t.Cleanup(func() {
		CleanupTaskBountyGovernor(taskA)
		CleanupTaskBountyGovernor(taskB)
	})

	tsA := NewToolSet(nil, "worker-a")
	tsA.SetTaskID(taskA)
	tsB := NewToolSet(nil, "worker-b")
	tsB.SetTaskID(taskB)

	// Task A locks policy strictly to *.alpha.example
	_, err := tsA.bountySetScopePolicy().Call(context.Background(), json.RawMessage(`{
		"program_name": "Alpha",
		"in_scope_domains": ["*.alpha.example"],
		"disallow_private_ips": true
	}`), nil)
	if err != nil {
		t.Fatalf("task A set policy failed: %v", err)
	}

	// Task B locks policy strictly to *.beta.example
	_, err = tsB.bountySetScopePolicy().Call(context.Background(), json.RawMessage(`{
		"program_name": "Beta",
		"in_scope_domains": ["*.beta.example"],
		"disallow_private_ips": true
	}`), nil)
	if err != nil {
		t.Fatalf("task B set policy failed: %v", err)
	}

	// Verify Task A still allows api.alpha.example and denies api.beta.example!
	resA, err := tsA.bountyValidateTarget().Call(context.Background(), json.RawMessage(`{"target": "https://api.alpha.example/v1"}`), nil)
	if err != nil {
		t.Fatalf("task A validate failed: %v", err)
	}
	var outA map[string]any
	_ = json.Unmarshal([]byte(resA.Flatten()), &outA)
	if outA["allowed"] != true {
		t.Fatalf("expected Task A policy intact for alpha.example, got %+v", outA)
	}

	resABeta, _ := tsA.bountyValidateTarget().Call(context.Background(), json.RawMessage(`{"target": "https://api.beta.example/v1"}`), nil)
	var outABeta map[string]any
	_ = json.Unmarshal([]byte(resABeta.Flatten()), &outABeta)
	if outABeta["allowed"] != false {
		t.Fatalf("expected Task A policy to reject beta.example, got %+v", outABeta)
	}
}

func TestSessionJars_IsolatedPerTask(t *testing.T) {
	const taskA int64 = 77011
	const taskB int64 = 77012
	t.Cleanup(func() {
		CleanupTaskSessions(taskA)
		CleanupTaskSessions(taskB)
	})

	sA := getTaskSessionClient(taskA, "auth", 0)
	sB := getTaskSessionClient(taskB, "auth", 0)
	if sA == sB {
		t.Fatal("expected separate sessionState instances across different task IDs")
	}
	sA.mu.Lock()
	sA.headers["Authorization"] = "Bearer task-a-secret"
	sA.mu.Unlock()

	sB.mu.Lock()
	_, leaked := sB.headers["Authorization"]
	sB.mu.Unlock()
	if leaked {
		t.Fatal("task A session header leaked into task B")
	}
}

func TestFuzzCMPMutate_And_EntrypointAnalyzer_Wired(t *testing.T) {
	tmpDir := t.TempDir()
	seedFile := filepath.Join(tmpDir, "seed.bin")
	if err := os.WriteFile(seedFile, []byte("AAAA_hello_world"), 0o644); err != nil {
		t.Fatal(err)
	}
	outDir := filepath.Join(tmpDir, "mutated")

	ts := NewToolSet(nil, "fuzzer")
	res, err := ts.fuzzCMPMutate().Call(context.Background(), json.RawMessage(`{
		"seed": "`+filepath.ToSlash(seedFile)+`",
		"out_dir": "`+filepath.ToSlash(outDir)+`",
		"cmp_spec": "[{\"type\":\"STRCMP\",\"val\":\"MAGIC\"}]"
	}`), nil)
	if err != nil {
		t.Fatalf("fuzz_cmp_mutate failed: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal fuzz_cmp_mutate: %v (raw=%s)", err, res.Flatten())
	}
	if out["status"] != "success" {
		t.Fatalf("expected status=success, got %+v", out)
	}
	cnt, _ := out["mutations_count"].(float64)
	if cnt < 1 {
		t.Fatalf("expected at least 1 comparison-directed mutation, got %v", cnt)
	}
}

func TestPlaywrightTaskProfile_And_BountyPolicyCallback(t *testing.T) {
	const taskID int64 = 77099
	t.Cleanup(func() {
		CleanupTaskBountyGovernor(taskID)
		OnBountyPolicyCommitted = nil
	})

	var persistedProgram string
	OnBountyPolicyCommitted = func(tid int64, p guard.BountyScopePolicy) {
		if tid == taskID {
			persistedProgram = p.ProgramName
		}
	}

	_, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:    "Phase3CallbackCheck",
		InScopeDomains: []string{"*.example.org"},
	})
	if err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	if persistedProgram != "Phase3CallbackCheck" {
		t.Fatalf("expected persisted callback program name, got %q", persistedProgram)
	}

	pol, _ := GetTaskBountySnapshot(taskID)
	if pol.ProgramName != "Phase3CallbackCheck" {
		t.Fatalf("unexpected GetTaskBountySnapshot program: %+v", pol)
	}

	SetTaskPlaywrightProfile(taskID, "/tmp/auth_state.json")
	if got := GetTaskPlaywrightProfile(taskID); got != "/tmp/auth_state.json" {
		t.Fatalf("unexpected bound profile: %q", got)
	}
	env := workerBashEnv(taskID, "", "")
	found := false
	for _, entry := range env {
		if entry == "ARTEX_AUTH_STORAGE_STATE=/tmp/auth_state.json" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected ARTEX_AUTH_STORAGE_STATE in workerBashEnv, got %v", env)
	}
}
