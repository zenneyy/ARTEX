package agent

import (
	"context"
	"encoding/json"
	"testing"
)

func TestPrimitiveGraph_RegisterAndList(t *testing.T) {
	pg := NewPrimitiveGraph()

	p1 := Primitive{
		Class:      ClassSSRFPivot,
		Name:       "Internal Metadata Service Access",
		Confidence: "verified",
		AssetID:    101,
		Yields: []Capability{
			{Type: "ACCESS", Key: "CLOUD_METADATA", Value: "http://169.254.169.254"},
		},
	}

	reg := pg.Register(p1)
	if reg.ID == "" {
		t.Fatalf("Expected generated ID for registered primitive, got empty")
	}

	retrieved, ok := pg.Get(reg.ID)
	if !ok || retrieved.Name != p1.Name {
		t.Fatalf("Failed to retrieve registered primitive: %+v", retrieved)
	}

	list := pg.List()
	if len(list) != 1 {
		t.Fatalf("Expected 1 primitive in graph, got %d", len(list))
	}
}

func TestPrimitiveGraph_FindChains_MultiStepRCE(t *testing.T) {
	pg := NewPrimitiveGraph()

	// Step 1: Unauthenticated SSRF yielding internal access
	p1 := Primitive{
		ID:         "prim_ssrf",
		Class:      ClassSSRFPivot,
		Name:       "Unauthenticated SSRF",
		Confidence: "verified",
		Yields: []Capability{
			{Type: "ACCESS", Key: "INTERNAL_ADMIN_API", Value: "http://internal-admin.local"},
		},
	}

	// Step 2: Information leak on internal admin API yielding Secret Key
	p2 := Primitive{
		ID:         "prim_key_leak",
		Class:      ClassInfoLeak,
		Name:       "Admin Backup Key Leak",
		Confidence: "verified",
		Requires: []Requirement{
			{Type: "ACCESS", Key: "INTERNAL_ADMIN_API"},
		},
		Yields: []Capability{
			{Type: "SECRET", Key: "SESSION_SIGNING_KEY", Value: "sup3rs3cr3t"},
		},
	}

	// Step 3: Deserialization RCE signed with the forged session key
	p3 := Primitive{
		ID:         "prim_deser_rce",
		Class:      ClassCodeExecution,
		Name:       "Cookie Deserialization RCE",
		Confidence: "verified",
		Requires: []Requirement{
			{Type: "SECRET", Key: "SESSION_SIGNING_KEY"},
			{Type: "ACCESS", Key: "INTERNAL_ADMIN_API"},
		},
		Yields: []Capability{
			{Type: "SHELL", Key: "ROOT_SESSION", Value: "sh-4.4#"},
		},
	}

	pg.Register(p1)
	pg.Register(p2)
	pg.Register(p3)

	chains := pg.FindChains(ClassCodeExecution)
	if len(chains) == 0 {
		t.Fatalf("Expected to find valid exploit chain leading to CODE_EXECUTION, got 0")
	}

	chain := chains[0]
	if !chain.Ready {
		t.Fatalf("Expected chain to be READY, but it was marked unready")
	}

	if chain.TotalSteps != 3 {
		t.Fatalf("Expected 3-step exploit chain (SSRF -> Leak -> Deserialization), got %d steps", chain.TotalSteps)
	}

	// Verify step sequence
	if chain.Steps[0].ID != "prim_ssrf" {
		t.Errorf("Step 0 should be SSRF, got %s", chain.Steps[0].ID)
	}
	if chain.Steps[1].ID != "prim_key_leak" {
		t.Errorf("Step 1 should be Key Leak, got %s", chain.Steps[1].ID)
	}
	if chain.Steps[2].ID != "prim_deser_rce" {
		t.Errorf("Step 2 should be Deserialization RCE, got %s", chain.Steps[2].ID)
	}
}

func TestPrimitiveGraph_UnsatisfiedPrerequisite(t *testing.T) {
	pg := NewPrimitiveGraph()

	// Memory corruption requiring ASLR leak which is NOT yet registered
	pRCE := Primitive{
		ID:         "prim_heap_overflow",
		Class:      ClassCodeExecution,
		Name:       "Heap Overflow to RIP control",
		Confidence: "inferred",
		Requires: []Requirement{
			{Type: "ADDRESS", Key: "LIBC_BASE"},
		},
	}

	pg.Register(pRCE)

	chains := pg.FindChains(ClassCodeExecution)
	if len(chains) != 0 {
		t.Fatalf("Expected 0 ready chains when prerequisite is missing, got %d", len(chains))
	}
}

func TestToolSet_PrimitiveToolsIntegration(t *testing.T) {
	ts := NewToolSet(nil, "worker-1")
	pg := NewPrimitiveGraph()
	ts.SetPrimitiveGraph(pg)

	recTool := ts.recordPrimitive()
	resolveTool := ts.resolveChains()

	ctx := context.Background()

	// 1. Record an Auth Bypass primitive via tool call
	inJSON, _ := json.Marshal(RecordPrimitiveInput{
		Class:      "AUTH_BYPASS",
		Name:       "JWT Algorithm Confusion",
		Confidence: "verified",
		Yields: []Capability{
			{Type: "TOKEN", Key: "ADMIN_JWT", Value: "eyJhbGciOiJub25lIn0..."},
		},
	})

	res, err := recTool.Call(ctx, inJSON, nil)
	if err != nil {
		t.Fatalf("Tool call failed: %v", err)
	}

	var recOut map[string]any
	_ = json.Unmarshal([]byte(res.Flatten()), &recOut)
	if recOut["status"] != "registered" {
		t.Fatalf("Expected status=registered, got %+v", recOut)
	}

	// 2. Query chains via resolve_exploit_chains
	queryJSON, _ := json.Marshal(map[string]any{
		"target_class": "AUTH_BYPASS",
	})
	resChains, err := resolveTool.Call(ctx, queryJSON, nil)
	if err != nil {
		t.Fatalf("resolveTool failed: %v", err)
	}

	var chainOut map[string]any
	_ = json.Unmarshal([]byte(resChains.Flatten()), &chainOut)
	totalChains, ok := chainOut["total_chains"].(float64)
	if !ok || totalChains != 1 {
		t.Fatalf("Expected total_chains=1, got %+v", chainOut)
	}
}
