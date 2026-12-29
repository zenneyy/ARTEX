package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeTrace(t *testing.T) {
	rawASanTrace := `
=================================================================
==12345==ERROR: AddressSanitizer: heap-use-after-free on address 0x603000000040 at pc 0x555555555234 bp 0x7fffffffe120 sp 0x7fffffffe118
WRITE of size 4 at 0x603000000040 thread T0
    #0 0x555555555233 in parse_header /tmp/build/123/src/parser.c:42:15
    #1 0x555555555312 in process_payload /tmp/build/123/src/process.c:88:5
    #2 0x7ffff7a02082 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x24082)
    #3 0x55555555510d in _start (/workspace/target+0x110d)

0x603000000040 is located 0 bytes inside of 64-byte region [0x603000000040,0x603000000080)
freed by thread T0 here:
    #0 0x7ffff7f42d2f in __interceptor_free (/usr/lib/clang/libclang_rt.asan.so+0x12d2f)
    #1 0x5555555551fa in cleanup_buffer /tmp/build/123/src/parser.c:30:5
    #2 0x555555555312 in process_payload /tmp/build/123/src/process.c:85:5

previously allocated by thread T0 here:
    #0 0x7ffff7f43118 in __interceptor_malloc (/usr/lib/clang/libclang_rt.asan.so+0x13118)
    #1 0x5555555551b0 in init_buffer /tmp/build/123/src/parser.c:20:10
    #2 0x555555555300 in process_payload /tmp/build/123/src/process.c:80:5
=================================================================
`

	registry := NewCrashBucketRegistry()
	ctx := context.Background()

	trace, err := registry.NormalizeTrace(ctx, rawASanTrace)
	if err != nil {
		t.Fatalf("NormalizeTrace failed: %v", err)
	}

	if !trace.IsSanitizer {
		t.Errorf("expected IsSanitizer=true")
	}
	if trace.CrashType != "heap-use-after-free" {
		t.Errorf("expected CrashType heap-use-after-free, got %s", trace.CrashType)
	}
	if trace.AccessType != "WRITE" || trace.AccessSize != 4 {
		t.Errorf("expected WRITE of size 4, got %s of %d", trace.AccessType, trace.AccessSize)
	}
	if trace.FaultAddress != "0x603000000040" {
		t.Errorf("unexpected fault address: %s", trace.FaultAddress)
	}

	// Verify frames were cleaned of compiler thunks (_start, __libc_start_main)
	if len(trace.PrimaryStack) != 2 {
		t.Fatalf("expected 2 canonical frames in primary stack, got %d", len(trace.PrimaryStack))
	}
	if trace.PrimaryStack[0].Function != "parse_header" || trace.PrimaryStack[0].Line != 42 {
		t.Errorf("unexpected top frame: %+v", trace.PrimaryStack[0])
	}
	// Verify path was normalized (stripped /tmp/build/123/)
	if strings.HasPrefix(trace.PrimaryStack[0].File, "/tmp/") {
		t.Errorf("path was not normalized: %s", trace.PrimaryStack[0].File)
	}

	// Verify free stack and alloc stack
	if len(trace.FreeStack) == 0 {
		t.Errorf("expected non-empty free stack")
	}
	if len(trace.AllocStack) == 0 {
		t.Errorf("expected non-empty alloc stack")
	}

	if trace.CanonicalSignature == "" || !strings.HasPrefix(trace.CanonicalSignature, "crash_sig_") {
		t.Errorf("invalid canonical signature: %s", trace.CanonicalSignature)
	}
}

func TestCrashBucketRegistryDeduplication(t *testing.T) {
	registry := NewCrashBucketRegistry()
	ctx := context.Background()

	tmpDir := t.TempDir()

	// Seed 1 (size 120 bytes)
	seed1 := filepath.Join(tmpDir, "crash-seed1")
	_ = os.WriteFile(seed1, make([]byte, 120), 0o644)

	// Seed 2 (size 45 bytes) - smallest!
	seed2 := filepath.Join(tmpDir, "crash-seed2")
	_ = os.WriteFile(seed2, make([]byte, 45), 0o644)

	// Seed 3 (size 250 bytes)
	seed3 := filepath.Join(tmpDir, "crash-seed3")
	_ = os.WriteFile(seed3, make([]byte, 250), 0o644)

	// Distinct bug seed
	seedDistinct := filepath.Join(tmpDir, "crash-distinct")
	_ = os.WriteFile(seedDistinct, make([]byte, 80), 0o644)

	traceBugA := `
==999==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000050 at pc 0x555555555200 bp 0x7fffffffe000 sp 0x7fffffffdf30
READ of size 8 at 0x602000000050 thread T0
    #0 0x555555555200 in read_token /app/src/scanner.c:105:12
    #1 0x555555555350 in tokenize_all /app/src/scanner.c:210:5
`

	traceBugB := `
==888==ERROR: AddressSanitizer: heap-use-after-free on address 0x603000000010 at pc 0x555555556100 bp 0x7fffffffe000 sp 0x7fffffffdf30
WRITE of size 4 at 0x603000000010 thread T0
    #0 0x555555556100 in dict_free /app/src/dict.c:55:8
    #1 0x555555556200 in cleanup /app/src/dict.c:90:5
`

	// 1. Register seed1 for Bug A -> must be unique
	cluster1, isNew, err := registry.RegisterCrash(ctx, traceBugA, seed1)
	if err != nil {
		t.Fatalf("RegisterCrash 1 failed: %v", err)
	}
	if !isNew {
		t.Errorf("expected isNew=true for first occurrence")
	}
	if cluster1.HitCount != 1 || cluster1.PrimarySeedSize != 120 {
		t.Errorf("unexpected cluster 1: %+v", cluster1)
	}

	// 2. Register seed2 for Bug A (smaller size: 45) -> duplicate, should be elected primary!
	cluster2, isNew, err := registry.RegisterCrash(ctx, traceBugA, seed2)
	if err != nil {
		t.Fatalf("RegisterCrash 2 failed: %v", err)
	}
	if isNew {
		t.Errorf("expected isNew=false for duplicate bug occurrence")
	}
	if cluster2.HitCount != 2 {
		t.Errorf("expected hit count 2, got %d", cluster2.HitCount)
	}
	if cluster2.PrimarySeedPath != seed2 || cluster2.PrimarySeedSize != 45 {
		t.Errorf("expected seed2 elected primary with size 45, got path %s (size %d)", cluster2.PrimarySeedPath, cluster2.PrimarySeedSize)
	}

	// 3. Register seed3 for Bug A (larger size: 250) -> duplicate, primary stays seed2
	cluster3, isNew, err := registry.RegisterCrash(ctx, traceBugA, seed3)
	if err != nil {
		t.Fatalf("RegisterCrash 3 failed: %v", err)
	}
	if isNew {
		t.Errorf("expected isNew=false for duplicate bug occurrence")
	}
	if cluster3.HitCount != 3 {
		t.Errorf("expected hit count 3, got %d", cluster3.HitCount)
	}
	if cluster3.PrimarySeedPath != seed2 {
		t.Errorf("primary seed changed unexpectedly: %s", cluster3.PrimarySeedPath)
	}

	// 4. Register distinct Bug B
	clusterB, isNew, err := registry.RegisterCrash(ctx, traceBugB, seedDistinct)
	if err != nil {
		t.Fatalf("RegisterCrash B failed: %v", err)
	}
	if !isNew {
		t.Errorf("expected isNew=true for distinct bug B")
	}
	if clusterB.HitCount != 1 {
		t.Errorf("expected clusterB hit count 1, got %d", clusterB.HitCount)
	}

	// 5. Verify total clusters
	allClusters := registry.GetClusters()
	if len(allClusters) != 2 {
		t.Fatalf("expected exactly 2 unique clusters, got %d", len(allClusters))
	}
}

func TestBackwardSlicingRootCause(t *testing.T) {
	tmpDir := t.TempDir()
	sourceFile := filepath.Join(tmpDir, "vulnerable.c")

	code := `
#include <stdio.h>
#include <string.h>

void process_data(const char *input) {
    int len = strlen(input);
    char dest[64];
    if (len < 0) {
        return;
    }
    printf("Processing length: %d\n", len);
    memcpy(dest, input, len);
}
`
	if err := os.WriteFile(sourceFile, []byte(code), 0o644); err != nil {
		t.Fatalf("failed to write test code: %v", err)
	}

	registry := NewCrashBucketRegistry()
	ctx := context.Background()

	// Crash manifests at line 12 (memcpy)
	report, err := registry.AnalyzeRootCause(ctx, sourceFile, 12, "heap-buffer-overflow", "len")
	if err != nil {
		t.Fatalf("AnalyzeRootCause failed: %v", err)
	}

	if report.Status != "success" {
		t.Fatalf("expected status success, got %s", report.Status)
	}
	if report.FaultLocation.Line != 12 {
		t.Errorf("expected fault line 12, got %d", report.FaultLocation.Line)
	}

	// Root cause introducing site should be located backward at line 6 (len = strlen(input))
	if report.RootCauseLocation.Line != 6 {
		t.Errorf("expected root cause line 6, got %d (stmt: %s)", report.RootCauseLocation.Line, report.RootCauseLocation.Statement)
	}

	if report.RemediationRecipe != "BOUNDS_CLAMP" {
		t.Errorf("expected remediation recipe BOUNDS_CLAMP, got %s", report.RemediationRecipe)
	}
}

func TestAgentCrashDedupTools(t *testing.T) {
	ts := NewToolSet(nil, "worker-triage")
	ctx := context.Background()

	// 1. Test fuzz_normalize_trace tool
	normTool := ts.fuzzNormalizeTrace()
	rawTrace := `ERROR: AddressSanitizer: SEGV on unknown address 0x000000000000
    #0 0x555555555100 in null_deref /app/src/null.c:12:4
    #1 0x7ffff7a02082 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x24082)`

	normIn, _ := json.Marshal(map[string]any{
		"trace_text": rawTrace,
	})
	res, err := normTool.Call(ctx, normIn, nil)
	if err != nil {
		t.Fatalf("fuzz_normalize_trace failed: %v", err)
	}

	var normOut map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &normOut); err != nil {
		t.Fatalf("failed to parse normalize output: %v; raw=%s", err, res.Flatten())
	}
	if normOut["crash_type"] != "SEGV" {
		t.Errorf("expected crash_type SEGV, got %v", normOut["crash_type"])
	}

	// 2. Test cpg_analyze_root_cause tool
	tmpDir := t.TempDir()
	srcFile := filepath.Join(tmpDir, "test_target.c")
	code := `
int test_func(char *p) {
    int idx = 100;
    char arr[10];
    arr[idx] = 'A';
    return 0;
}
`
	_ = os.WriteFile(srcFile, []byte(code), 0o644)

	rootCauseTool := ts.cpgAnalyzeRootCause()
	rcIn, _ := json.Marshal(map[string]any{
		"source_file": srcFile,
		"line":        6, // arr[idx] = 'A';
		"vuln_class":  "stack-buffer-overflow",
		"variable":    "idx",
	})
	res, err = rootCauseTool.Call(ctx, rcIn, nil)
	if err != nil {
		t.Fatalf("cpg_analyze_root_cause failed: %v", err)
	}

	var rcOut map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &rcOut); err != nil {
		t.Fatalf("failed to parse root cause output: %v; raw=%s", err, res.Flatten())
	}
	if rcOut["status"] != "success" {
		t.Errorf("expected status success, got %v", rcOut["status"])
	}
}

func TestCrashDedupWave2AFixes(t *testing.T) {
	// 1. PrimarySeedPath must not appear inside DuplicateSeeds when smaller seed is elected, and GetClusters returns clones.
	reg := NewCrashBucketRegistry()
	ctx := context.Background()
	tmpDir := t.TempDir()
	seedBig := filepath.Join(tmpDir, "big")
	seedSmall := filepath.Join(tmpDir, "small")
	_ = os.WriteFile(seedBig, make([]byte, 200), 0o644)
	_ = os.WriteFile(seedSmall, make([]byte, 32), 0o644)

	trace := `==111==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000050 at pc 0x555555555200 bp 0x7fffffffe000 sp 0x7fffffffdf30
READ of size 8 at 0x602000000050 thread T0
    #0 0x555555555200 in parse_x /app/src/x.c:10:4`
	if _, _, err := reg.RegisterCrash(ctx, trace, seedBig); err != nil {
		t.Fatalf("RegisterCrash big failed: %v", err)
	}
	cl, isNew, err := reg.RegisterCrash(ctx, trace, seedSmall)
	if err != nil || isNew {
		t.Fatalf("RegisterCrash small failed: isNew=%v err=%v", isNew, err)
	}
	if cl.PrimarySeedPath != seedSmall {
		t.Fatalf("expected primary seed %q, got %q", seedSmall, cl.PrimarySeedPath)
	}
	for _, dup := range cl.DuplicateSeeds {
		if dup == seedSmall {
			t.Fatalf("primary seed %q must not also be in DuplicateSeeds: %v", seedSmall, cl.DuplicateSeeds)
		}
	}
	cl.HitCount = 999
	got := reg.GetClusters()
	if len(got) != 1 || got[0].HitCount != 2 {
		t.Fatalf("GetClusters must return isolated clones, got %+v", got)
	}

	// 2. ClusterBatch rejects missing or non-dir crash_dir
	if _, err := reg.ClusterBatch(ctx, filepath.Join(tmpDir, "does-not-exist")); err == nil {
		t.Fatal("expected error for missing crash_dir")
	}
	if _, err := reg.ClusterBatch(ctx, seedSmall); err == nil {
		t.Fatal("expected error for file crash_dir")
	}

	// 3. TaskCrashRegistry(0) does not share global state
	r0a := TaskCrashRegistry(0)
	r0b := TaskCrashRegistry(0)
	if r0a == r0b {
		t.Fatal("TaskCrashRegistry(0) must return isolated non-shared registry")
	}
}
