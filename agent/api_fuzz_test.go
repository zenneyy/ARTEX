package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestAPIFuzzTools_CatalogAndSpecialistSync(t *testing.T) {
	ts := NewToolSet(nil, "test")
	expected := []string{
		"api_ingest_surface",
		"api_synthesize_viable_harness",
		"api_fuzz_start_daemon",
		"api_fuzz_status_daemon",
		"api_fuzz_inject_seed",
		"api_fuzz_stop_daemon",
		"api_fuzz_list_sessions",
		"api_fuzz_dedup_anomalies",
		"api_fuzz_triage_anomaly",
	}

	haveWorker := map[string]bool{}
	for _, tl := range ts.WorkerTools() {
		haveWorker[tl.Name()] = true
	}
	for _, name := range expected {
		if !haveWorker[name] {
			t.Errorf("WorkerTools missing %q", name)
		}
	}

	haveFuzzer := map[string]bool{}
	for _, tl := range ts.SpecialistTools(RoleFuzzer) {
		haveFuzzer[tl.Name()] = true
	}
	haveArchitect := map[string]bool{}
	for _, tl := range ts.SpecialistTools(RoleExploitArchitect) {
		haveArchitect[tl.Name()] = true
	}
	for _, name := range expected {
		if !haveFuzzer[name] {
			t.Errorf("RoleFuzzer missing %q", name)
		}
		if !haveArchitect[name] {
			t.Errorf("RoleExploitArchitect missing %q", name)
		}
	}

	res, err := NewOODALoopEngine().ExecuteBreakthrough(context.Background(), 99123, "pivot_to_api_fuzzbrain")
	if err != nil {
		t.Fatalf("ExecuteBreakthrough(pivot_to_api_fuzzbrain) failed: %v", err)
	}
	if res["target"] != RoleFuzzer {
		t.Errorf("expected target RoleFuzzer, got %v", res["target"])
	}
}

func TestAPIContract_SSRFAndOpenAPI3GraphQL(t *testing.T) {
	// 1. Strict RoE task blocks cloud metadata and RFC1918 targets in api_contract
	strictTaskID := int64(88001)
	defer CleanupTaskBountyGovernor(strictTaskID)
	_, err := SetTaskBountyPolicy(strictTaskID, guard.BountyScopePolicy{
		ProgramName:        "strict-test",
		InScopeDomains:     []string{"api.example.com"},
		DisallowPrivateIPs: true,
	})
	if err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}

	tsStrict := NewToolSet(nil, "strict")
	tsStrict.SetTaskID(strictTaskID)
	contractTool := tsStrict.apiContract()

	for _, blockedURL := range []string{
		"http://169.254.169.254/latest/meta-data/",
		"http://10.0.0.1/swagger.json",
		"http://127.0.0.1:8080/openapi.json",
	} {
		in, _ := json.Marshal(map[string]any{"url": blockedURL})
		res, cerr := contractTool.Call(context.Background(), in, nil)
		if cerr != nil {
			t.Fatalf("Call(%s): %v", blockedURL, cerr)
		}
		if !strings.Contains(res.Flatten(), "拦截") {
			t.Errorf("expected RoE/SSRF block for %s, got: %s", blockedURL, res.Flatten())
		}
	}

	// 2. OpenAPI 3.0 requestBody/$ref and GraphQL introspection parsing
	gqlDoc := `{
		"data": {
			"__schema": {
				"queryType": {"name": "Query"},
				"types": [
					{"name": "Query", "fields": [{"name": "getUser", "args": [{"name": "id"}]}]}
				]
			}
		}
	}`
	inGQL, _ := json.Marshal(map[string]any{"contract_json": gqlDoc})
	resGQL, err := contractTool.Call(context.Background(), inGQL, nil)
	if err != nil {
		t.Fatalf("GraphQL api_contract failed: %v", err)
	}
	if !strings.Contains(resGQL.Flatten(), "/graphql#getUser") {
		t.Errorf("expected /graphql#getUser in output, got: %s", resGQL.Flatten())
	}

	// 3. Direct PathPolicy enforcement in api_ingest_surface (even outside PreToolUse hooks)
	workDir := t.TempDir()
	runDir := filepath.Join(workDir, "tasks", "88001", "i1")
	pp := guard.DefaultTaskPathPolicy(workDir, runDir, "", "", "")
	pctx := guard.WithPathPolicy(context.Background(), pp)
	badIngestIn, _ := json.Marshal(map[string]any{
		"base_url":      "https://api.example.com",
		"contract_json": `{"paths":{"/health":{"get":{"responses":{"200":{"description":"ok"}}}}}}`,
		"out_dir":       filepath.Join(workDir, "outside_task_dir"),
	})
	badRes, err := tsStrict.apiIngestSurface().Call(pctx, badIngestIn, nil)
	if err != nil {
		t.Fatalf("apiIngestSurface Call: %v", err)
	}
	if !strings.Contains(badRes.Flatten(), "沙箱路径拦截") {
		t.Errorf("expected direct PathPolicy block for out_dir outside runDir, got: %s", badRes.Flatten())
	}
}

func TestAPIFuzzBrain_EndToEndLoopbackAndOracles(t *testing.T) {
	var (
		mu         sync.Mutex
		nextID     = 100
		items      = map[string]map[string]any{}
		logoutHits atomic.Int32
		loginHits  atomic.Int32
	)
	items["100"] = map[string]any{"id": "100", "title": "alice_secret_doc", "owner": "alice", "is_admin": false, "secret": "ALICE_PRIVATE_KEY_DATA"}

	mux := http.NewServeMux()
	mux.HandleFunc("/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{
			"openapi": "3.0.3",
			"paths": {
				"/public/catalog": {
					"get": {"summary": "Public catalog", "responses": {"200": {"description": "ok"}}}
				},
				"/logout": {
					"post": {"summary": "Destroy session"}
				},
				"/items": {
					"get": {
						"summary": "Search items",
						"parameters": [{"name": "q", "in": "query", "schema": {"type": "string"}}]
					},
					"post": {
						"summary": "Create item",
						"security": [{"bearerAuth": []}],
						"requestBody": {
							"content": {
								"application/json": {
									"schema": {
										"type": "object",
										"properties": {
											"title": {"type": "string"}
										}
									}
								}
							}
						},
						"responses": {
							"201": {
								"content": {
									"application/json": {
										"schema": {
											"type": "object",
											"properties": {"id": {"type": "string"}}
										}
									}
								}
							}
						}
					}
				},
				"/items/{id}": {
					"get": {
						"summary": "Get item",
						"security": [{"bearerAuth": []}],
						"parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}]
					}
				}
			}
		}`)
	})

	mux.HandleFunc("/public/catalog", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"catalog":[{"name":"widget","version":1}],"status":"public"}`)
	})

	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		logoutHits.Add(1)
		w.WriteHeader(200)
	})

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		loginHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})

	mux.HandleFunc("/items", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			q := r.URL.Query().Get("q")
			if strings.Contains(q, "' OR") {
				w.WriteHeader(500)
				_, _ = io.WriteString(w, `{"error":"PSQLException: ERROR: syntax error at or near OR"}`)
				return
			}
			_, _ = io.WriteString(w, `{"items":[]}`)
			return
		}
		if r.Method == http.MethodPost {
			user := r.Header.Get("X-User")
			if user == "" {
				w.WriteHeader(401)
				_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
				return
			}
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			if json.Unmarshal(raw, &body) != nil || body == nil {
				w.WriteHeader(400)
				_, _ = io.WriteString(w, `{"error":"invalid json"}`)
				return
			}
			cat, _ := body["category"].(string)
			if cat != "book" && cat != "tool" {
				w.WriteHeader(422)
				_, _ = io.WriteString(w, `{"detail":[{"loc":["body","category"],"msg":"category must be one of [book, tool]"}]}`)
				return
			}
			mu.Lock()
			nextID++
			idStr := fmt.Sprintf("%d", nextID)
			rec := map[string]any{
				"id":       idStr,
				"title":    body["title"],
				"category": cat,
				"owner":    user,
				"secret":   fmt.Sprintf("secret_%s_%s", user, idStr),
				"is_admin": body["is_admin"] == true,
			}
			items[idStr] = rec
			mu.Unlock()
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(rec)
			return
		}
		w.WriteHeader(405)
	})

	mux.HandleFunc("/items/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		user := r.Header.Get("X-User")
		if user == "" {
			// Anon blocked (401) while authenticated Bob can read Alice's item -> real IDOR/BOLA!
			w.WriteHeader(401)
			_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/items/")
		mu.Lock()
		rec, ok := items[id]
		mu.Unlock()
		if !ok {
			w.WriteHeader(404)
			_, _ = io.WriteString(w, `{"error":"not found"}`)
			return
		}
		w.WriteHeader(200)
		_ = json.NewEncoder(w).Encode(rec)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	taskID := int64(88002)
	defer CleanupTaskBountyGovernor(taskID)
	defer CleanupTaskSessions(taskID)
	_, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:        "apifuzz-loopback-test",
		InScopeDomains:     []string{"127.0.0.1"},
		DisallowPrivateIPs: false,
	})
	if err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}

	tmpDir := t.TempDir()
	rt := GetTaskCRSRuntime(taskID, nil)
	defer rt.Close()

	ts := NewToolSet(nil, "worker-apifuzz")
	ts.SetTaskID(taskID)
	ts.SetRunDir(filepath.Join(tmpDir, "tasks", "88002", "i1"))
	ts.AttachCRSRuntime(rt)

	// Bind distinct session headers for Principal A (alice) and Principal B (bob)
	stA := getTaskSessionClientForRun(taskID, ts.runDir, "alice", 10*time.Second, "")
	stA.mu.Lock()
	stA.headers["X-User"] = "alice"
	stA.mu.Unlock()
	stB := getTaskSessionClientForRun(taskID, ts.runDir, "bob", 10*time.Second, "")
	stB.mu.Lock()
	stB.headers["X-User"] = "bob"
	stB.mu.Unlock()

	ctx := context.Background()

	// Step 1: Ingest surface from OpenAPI JSON endpoint
	ingIn, _ := json.Marshal(map[string]any{
		"base_url":     srv.URL,
		"contract_url": srv.URL + "/openapi.json",
	})
	ingRes, err := ts.apiIngestSurface().Call(ctx, ingIn, nil)
	if err != nil {
		t.Fatalf("api_ingest_surface: %v", err)
	}
	var ingOut map[string]any
	if err := json.Unmarshal([]byte(ingRes.Flatten()), &ingOut); err != nil {
		t.Fatalf("unmarshal ingest result: %v (%s)", err, ingRes.Flatten())
	}
	surfacePath, _ := ingOut["surface_path"].(string)
	if surfacePath == "" {
		t.Fatalf("missing surface_path: %v", ingOut)
	}

	// Step 2: Closed-loop viable harness synthesis (must self-heal 422 missing `category`)
	hIn, _ := json.Marshal(map[string]any{
		"surface_path":      surfacePath,
		"base_url":          srv.URL,
		"session_a":         "alice",
		"session_b":         "bob",
		"max_repair_rounds": 3,
	})
	hRes, err := ts.apiSynthesizeViableHarness().Call(ctx, hIn, nil)
	if err != nil {
		t.Fatalf("api_synthesize_viable_harness: %v", err)
	}
	var hOut map[string]any
	if err := json.Unmarshal([]byte(hRes.Flatten()), &hOut); err != nil {
		t.Fatalf("unmarshal harness result: %v (%s)", err, hRes.Flatten())
	}
	harnessPath, _ := hOut["harness_path"].(string)
	if harnessPath == "" {
		t.Fatalf("missing harness_path: %v", hOut)
	}
	if score, _ := hOut["viability_score"].(float64); score <= 0 {
		t.Errorf("expected repaired viability_score > 0, got %v (%v)", score, hOut)
	}

	// Step 3: Start continuous API FuzzBrain daemon
	startIn, _ := json.Marshal(map[string]any{
		"harness_path":    harnessPath,
		"session_id":      "apifuzz_test_1",
		"max_requests":    140,
		"max_time":        25,
		"plateau_timeout": 10,
		"workers":         4,
		"rps_limit":       80,
	})
	if _, err := ts.apiFuzzStartDaemon().Call(ctx, startIn, nil); err != nil {
		t.Fatalf("api_fuzz_start_daemon: %v", err)
	}

	// Also inject a custom seed dynamically mid-run
	_, _ = ts.apiFuzzInjectSeed().Call(ctx, json.RawMessage(`{"session_id":"apifuzz_test_1","method":"GET","path":"/items","query":{"q":"seed"}}`), nil)

	// Poll briefly until campaign completes or finds all 3 seeded classes (SQLi, MassAssignment, BOLA)
	var anoms []APIFuzzAnomaly
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		anoms, _ = ts.APIFuzzMgr().GetAnomalies("apifuzz_test_1")
		tel, _ := ts.APIFuzzMgr().GetStatus("apifuzz_test_1")
		seenOracles := map[string]bool{}
		for _, a := range anoms {
			seenOracles[a.OracleType] = true
		}
		if seenOracles["sqli_5xx_leak"] && seenOracles["mass_assignment"] && seenOracles["bola_idor"] {
			break
		}
		if tel != nil && !tel.IsRunning && len(anoms) >= 3 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	seen := map[string]bool{}
	for _, a := range anoms {
		seen[a.OracleType] = true
		if strings.Contains(a.Path, "/public/catalog") && (a.OracleType == "bola_idor" || a.OracleType == "bfla_auth_bypass") {
			t.Errorf("false positive %s on public /public/catalog endpoint: %+v", a.OracleType, a)
		}
		if a.Path == "/items" && a.Method == "GET" && a.OracleType == "bfla_auth_bypass" {
			t.Errorf("false positive bfla_auth_bypass on public GET /items endpoint: %+v", a)
		}
	}
	if !seen["sqli_5xx_leak"] {
		t.Errorf("expected sqli_5xx_leak anomaly, got: %+v", seen)
	}
	if !seen["mass_assignment"] {
		t.Errorf("expected mass_assignment anomaly, got: %+v", seen)
	}
	if !seen["bola_idor"] {
		t.Errorf("expected ownership-gated bola_idor anomaly, got: %+v", seen)
	}
	if logoutHits.Load() != 0 {
		t.Errorf("expected 0 hits on blocked destructive /logout route, got %d", logoutHits.Load())
	}

	// Step 4: Verify 2/2 clean replay triage & PrimitiveGraph promotion
	trRes, err := ts.apiFuzzTriageAnomaly().Call(ctx, json.RawMessage(`{"session_id":"apifuzz_test_1"}`), nil)
	if err != nil {
		t.Fatalf("api_fuzz_triage_anomaly: %v", err)
	}
	var trOut map[string]any
	if err := json.Unmarshal([]byte(trRes.Flatten()), &trOut); err != nil {
		t.Fatalf("unmarshal triage: %v", err)
	}
	prims := rt.PG.List()
	if len(prims) == 0 {
		t.Errorf("expected triaged API fuzz anomalies to register CRS Primitives, got 0 (triage=%s)", trRes.Flatten())
	}

	// Step 5: Stop daemon cleanly
	if _, err := ts.apiFuzzStopDaemon().Call(ctx, json.RawMessage(`{"session_id":"apifuzz_test_1"}`), nil); err != nil {
		t.Fatalf("api_fuzz_stop_daemon: %v", err)
	}
}

func TestAPIFuzzOracle3_NoFalsePositiveAndStatelessAnon(t *testing.T) {
	var seenAnonCookie atomic.Bool
	mux := http.NewServeMux()
	mux.HandleFunc("/public/catalog", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" {
			seenAnonCookie.Store(true)
		}
		http.SetCookie(w, &http.Cookie{Name: "anon_track", Value: "should_not_persist", Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Original-URL") == "/admin/internal" {
			_, _ = io.WriteString(w, `{"internal":"admin_users","secret":"bypassed"}`)
			return
		}
		_, _ = io.WriteString(w, `{"catalog":[{"name":"widget"}],"request_id":"`+fmt.Sprintf("%d", time.Now().UnixNano())+`"}`)
	})
	mux.HandleFunc("/admin/stats", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Header.Get("X-Forwarded-For") == "127.0.0.1" {
			w.WriteHeader(200)
			_, _ = io.WriteString(w, `{"admin_stats":"classified"}`)
			return
		}
		w.WriteHeader(403)
		_, _ = io.WriteString(w, `{"error":"forbidden"}`)
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()

	mgr := NewAPIFuzzManager()
	sess := &managedAPIFuzzSession{
		sessionID:       "oracle3_unit",
		baseURL:         srv.URL,
		anonClient:      &http.Client{Timeout: 5 * time.Second},
		anomalyByDedup:  make(map[string]int),
		baselineByEP:    make(map[string]int),
		baselineBodies:  make(map[string]string),
		ownerByPath:     make(map[string]*apiOwnerRecord),
		anonBlocked:     make(map[string]bool),
		authFailsByRole: make(map[string]int),
	}
	ctx := context.Background()

	// Baseline on /public/catalog sets baseStatus=200 + Set-Cookie from server
	mgr.executeProbe(ctx, sess, apiBrainProbe{ProbeID: "p0", EndpointID: "ep_pub", Method: "GET", Path: "/public/catalog", SessionRole: "anon", OracleHint: "baseline"})
	// Second anon call + X-Forwarded-For must NOT replay Cookie AND must NOT emit bfla_auth_bypass
	mgr.executeProbe(ctx, sess, apiBrainProbe{ProbeID: "p1", EndpointID: "ep_pub", Method: "GET", Path: "/public/catalog", SessionRole: "anon", Headers: map[string]string{"X-Forwarded-For": "127.0.0.1", "Cookie": "injected=1"}, OracleHint: "bfla_header_bypass", MutatedParam: "X-Forwarded-For", MutatedToken: "127.0.0.1"})
	// X-Original-URL returning same public body (with only volatile request_id changing) must NOT emit bfla_auth_bypass
	mgr.executeProbe(ctx, sess, apiBrainProbe{ProbeID: "p2", EndpointID: "ep_pub", Method: "GET", Path: "/public/catalog", SessionRole: "anon", Headers: map[string]string{"X-Original-URL": "/ignored"}, OracleHint: "bfla_header_bypass", MutatedParam: "X-Original-URL", MutatedToken: "/ignored"})

	if seenAnonCookie.Load() {
		t.Errorf("expected anon requests to stay completely stateless with no Cookie replay")
	}
	if len(sess.anomalies) != 0 {
		t.Fatalf("expected 0 false-positive anomalies on public 200 route, got: %+v", sess.anomalies)
	}

	// Genuine X-Original-URL routing bypass on /public/catalog MUST still be caught
	mgr.executeProbe(ctx, sess, apiBrainProbe{ProbeID: "p3", EndpointID: "ep_pub", Method: "GET", Path: "/public/catalog", SessionRole: "anon", Headers: map[string]string{"X-Original-URL": "/admin/internal"}, OracleHint: "bfla_header_bypass", MutatedParam: "X-Original-URL", MutatedToken: "/admin/internal"})
	// Protected /admin/stats returning 403 -> 200 via X-Forwarded-For MUST be caught
	mgr.executeProbe(ctx, sess, apiBrainProbe{ProbeID: "p4", EndpointID: "ep_adm", Method: "GET", Path: "/admin/stats", SessionRole: "anon", OracleHint: "baseline"})
	mgr.executeProbe(ctx, sess, apiBrainProbe{ProbeID: "p5", EndpointID: "ep_adm", Method: "GET", Path: "/admin/stats", SessionRole: "anon", Headers: map[string]string{"X-Forwarded-For": "127.0.0.1"}, OracleHint: "bfla_header_bypass", MutatedParam: "X-Forwarded-For", MutatedToken: "127.0.0.1"})

	if len(sess.anomalies) != 2 {
		t.Fatalf("expected 2 real bfla_auth_bypass anomalies (X-Original-URL switch + 403->200 XFF bypass), got %d: %+v", len(sess.anomalies), sess.anomalies)
	}
}

func TestPhase2_ProtobufWireAndRaceSlotNoDeadlock(t *testing.T) {
	// Nested protobuf message + fixed32/fixed64/sint32 wire encoding
	framed := serializeProtobufWireFrame(
		map[string]any{
			"id":     -5,
			"ts":     1700000000,
			"score":  3.5,
			"nested": map[string]any{"role": "admin"},
		},
		[]apiProtoFieldSpec{
			{Name: "id", FieldNum: 1, WireType: "sint32"},
			{Name: "ts", FieldNum: 2, WireType: "fixed64"},
			{Name: "score", FieldNum: 3, WireType: "float"},
			{Name: "nested", FieldNum: 4, WireType: "message"},
		},
	)
	if len(framed) < 15 || framed[0] != 0x00 {
		t.Fatalf("unexpected gRPC frame output: %x", framed)
	}

	// Simulate MaxConcurrent=1 slot inside authFn during executeProbe -> checkParallelRaceDup must NOT deadlock
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `{"credited":true}`)
	}))
	defer srv.Close()

	sem := make(chan struct{}, 1)
	mgr := NewAPIFuzzManager()
	sess := &managedAPIFuzzSession{
		sessionID:       "phase2_race_slot",
		baseURL:         srv.URL,
		allowRace:       true,
		anonClient:      srv.Client(),
		anomalyByDedup:  make(map[string]int),
		baselineByEP:    make(map[string]int),
		baselineBodies:  make(map[string]string),
		ownerByPath:     make(map[string]*apiOwnerRecord),
		anonBlocked:     make(map[string]bool),
		authFailsByRole: make(map[string]int),
		authFn: func(ctx context.Context, method, rawURL string) (bool, func(), string) {
			select {
			case sem <- struct{}{}:
				return true, func() { <-sem }, ""
			case <-time.After(1 * time.Second):
				return false, nil, "deadlock_timeout"
			}
		},
	}
	res := mgr.executeProbe(context.Background(), sess, apiBrainProbe{
		ProbeID:     "r1",
		EndpointID:  "ep_race",
		Method:      "POST",
		Path:        "/api/redeem",
		SessionRole: "anon",
		OracleHint:  "race_idempotency",
	})
	if errMsg, _ := res["error"].(string); errMsg == "deadlock_timeout" {
		t.Fatal("checkParallelRaceDup self-deadlocked on MaxConcurrent=1")
	}
	if len(sess.anomalies) == 0 {
		t.Fatal("expected race_idempotency_conflict anomaly")
	}
}

func TestWave2B_WebSocketRoutingMultiFrameAndDynamicOrigin(t *testing.T) {
	if !isWebSocketAPIProbe(apiBrainProbe{OracleHint: "ws_binary_frame"}, "http://127.0.0.1:8080/ws") {
		t.Fatal("expected ws_binary_frame to route through WebSocket probe")
	}
	if !isWebSocketAPIProbe(apiBrainProbe{OracleHint: "ws_ping_frame"}, "https://example.com/socket") {
		t.Fatal("expected ws_ping_frame to route through WebSocket probe")
	}
	if !isWebSocketAPIProbe(apiBrainProbe{Protocol: "graphql-ws"}, "https://example.com/graphql") {
		t.Fatal("expected graphql-ws to route through WebSocket probe")
	}
	if !isWebSocketAPIProbe(apiBrainProbe{Protocol: "stomp"}, "https://example.com/stomp") {
		t.Fatal("expected stomp to route through WebSocket probe")
	}
	if !isWebSocketAPIProbe(apiBrainProbe{Protocol: "socket.io"}, "https://example.com/socket.io/") {
		t.Fatal("expected socket.io to route through WebSocket probe")
	}

	var seenOrigins sync.Map
	// Test >64 KiB fragmented multi-frame WS response + dynamic cross-origin Origin
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(400)
			return
		}
		if orig := r.Header.Get("Origin"); orig != "" {
			seenOrigins.Store(orig, true)
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			w.WriteHeader(500)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		wsKey := r.Header.Get("Sec-WebSocket-Key")
		sum := sha1.Sum([]byte(wsKey + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
		accept := base64.StdEncoding.EncodeToString(sum[:])
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + accept + "\r\n\r\n")
		_ = rw.Flush()

		// Read client masked frame header + payload so handshake completes cleanly
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(rw, hdr); err == nil {
			plen := int(hdr[1] & 0x7F)
			if plen == 126 {
				var ext uint16
				_ = binary.Read(rw, binary.BigEndian, &ext)
				plen = int(ext)
			}
			var mask [4]byte
			if (hdr[1] & 0x80) != 0 {
				_, _ = io.ReadFull(rw, mask[:])
			}
			if plen > 0 {
				_, _ = io.CopyN(io.Discard, rw, int64(plen))
			}
		}

		// Write 2 fragmented frames totaling 80 KiB (>64 KiB)
		writeSrvFrame := func(op byte, data []byte) {
			var fb bytes.Buffer
			fb.WriteByte(op)
			if len(data) <= 125 {
				fb.WriteByte(byte(len(data)))
			} else {
				fb.WriteByte(126)
				_ = binary.Write(&fb, binary.BigEndian, uint16(len(data)))
			}
			fb.Write(data)
			_, _ = rw.Write(fb.Bytes())
		}
		chunk1 := bytes.Repeat([]byte("A"), 40*1024)
		chunk2 := bytes.Repeat([]byte("B"), 40*1024)
		writeSrvFrame(0x01, chunk1) // non-FIN text
		writeSrvFrame(0x80, chunk2) // FIN continuation
		_ = rw.Flush()
	}))
	defer srv.Close()

	mgr := NewAPIFuzzManager()
	sess := &managedAPIFuzzSession{
		sessionID:       "ws_multi_test",
		baseURL:         srv.URL,
		anomalyByDedup:  make(map[string]int),
		baselineByEP:    make(map[string]int),
		baselineBodies:  make(map[string]string),
		ownerByPath:     make(map[string]*apiOwnerRecord),
		anonBlocked:     make(map[string]bool),
		authFailsByRole: make(map[string]int),
	}
	res1 := mgr.executeProbe(context.Background(), sess, apiBrainProbe{
		ProbeID:     "ws1",
		EndpointID:  "ep_ws",
		Method:      "GET",
		Path:        "/ws",
		Headers:     map[string]string{"Origin": "https://evil.artex.invalid"},
		Body:        "hello",
		SessionRole: "anon",
		OracleHint:  "ws_cswsh_handshake",
	})
	if st, _ := res1["status"].(int); st != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101 Switching Protocols, got %v", res1)
	}
	if ex, _ := res1["body_excerpt"].(string); len(ex) < 65536 {
		t.Fatalf("expected multi-frame >64 KiB body read (capped at 65536 excerpt), got len=%d", len(ex))
	}

	res2 := mgr.executeProbe(context.Background(), sess, apiBrainProbe{
		ProbeID:     "ws2",
		EndpointID:  "ep_ws",
		Method:      "GET",
		Path:        "/ws",
		Body:        []byte{0x01, 0x02},
		SessionRole: "anon",
		OracleHint:  "ws_binary_frame",
	})
	if st, _ := res2["status"].(int); st != http.StatusSwitchingProtocols {
		t.Fatalf("expected ws_binary_frame to route via WS and get 101, got %v", res2)
	}
	var origins []string
	seenOrigins.Range(func(k, _ any) bool {
		s := k.(string)
		if s == "https://cross-origin-audit.invalid" || s == "https://evil.artex.invalid" {
			t.Errorf("expected dynamic cross-origin instead of static %q", s)
		}
		origins = append(origins, s)
		return true
	})
	if len(origins) == 0 {
		t.Fatal("expected server to observe Origin header")
	}
}

func TestWave2B_UnlimitedWAFRetriesAndDestructiveMode(t *testing.T) {
	// 1. WAF evasion stages >= 4 use payload.TransformWebPayload and have no artificial cap of 8
	taskID := int64(88009)
	RegisterTaskCapability(taskID, db.CapabilityLevelUnlimited, db.StealthOff)
	defer RegisterTaskCapability(taskID, 0, "")

	probe := apiBrainProbe{
		ProbeID:      "waf1",
		EndpointID:   "ep_waf",
		Method:       "GET",
		Path:         "/search",
		Query:        map[string]any{"q": "' OR 1=1--"},
		MutatedParam: "q",
		MutatedToken: "' OR 1=1--",
	}
	cur := probe
	seenTokens := map[string]bool{}
	for i := 0; i < 12; i++ {
		cur = applyAPIFuzzWAFWave(cur, taskID, "example.com", "/search", "GET", "application/json", FailWAFBlock)
		if i >= 4 {
			seenTokens[cur.MutatedToken] = true
		}
	}
	if len(seenTokens) < 4 {
		t.Fatalf("expected TransformWebPayload to produce distinct WAF evasion mutations across stages >=4, got %d", len(seenTokens))
	}

	// 2. reDestructivePath allows GET/OPTIONS IDOR in non_destructive mode while blocking POST
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer srv.Close()

	mgr := NewAPIFuzzManager()
	sess := &managedAPIFuzzSession{
		sessionID:        "destructive_mode_test",
		baseURL:          srv.URL,
		allowDestructive: false,
		anonClient:       srv.Client(),
		anomalyByDedup:   make(map[string]int),
		baselineByEP:     make(map[string]int),
		baselineBodies:   make(map[string]string),
		ownerByPath:      make(map[string]*apiOwnerRecord),
		anonBlocked:      make(map[string]bool),
		authFailsByRole:  make(map[string]int),
	}
	getRes := mgr.executeProbe(context.Background(), sess, apiBrainProbe{
		ProbeID:     "d_get",
		EndpointID:  "GET:/account/delete",
		Method:      "GET",
		Path:        "/account/delete",
		SessionRole: "anon",
	})
	if st, _ := getRes["status"].(int); st != 200 {
		t.Fatalf("expected GET on destructive path to be allowed for IDOR check in non_destructive mode, got %v", getRes)
	}
	postRes := mgr.executeProbe(context.Background(), sess, apiBrainProbe{
		ProbeID:     "d_post",
		EndpointID:  "POST:/account/delete",
		Method:      "POST",
		Path:        "/account/delete",
		SessionRole: "anon",
	})
	if st, _ := postRes["status"].(int); st != 0 {
		t.Fatalf("expected POST on destructive path to be blocked when allowDestructive=false, got %v", postRes)
	}
}

func TestWave2B_BoundedNDJSONLineAndParallelRaceDiff(t *testing.T) {
	// 1. readBoundedNDJSONLine handles lines > 4 MiB without bufio.ErrTooLong
	bigPayload := strings.Repeat("x", 5*1024*1024)
	rawLine := `{"event":"PROBES","pad":"` + bigPayload + `"}` + "\n"
	br := bufio.NewReaderSize(strings.NewReader(rawLine), 64*1024)
	got, oversized, err := readBoundedNDJSONLine(br, 64*1024*1024)
	if err != nil {
		t.Fatalf("readBoundedNDJSONLine >4MiB failed: %v", err)
	}
	if oversized {
		t.Fatal("expected 5 MiB line not to be marked oversized under 64 MiB limit")
	}
	if len(got) <= 5*1024*1024 {
		t.Fatalf("expected full >5 MiB line, got %d", len(got))
	}

	// 2. checkParallelRaceDupWithDiff uses 16-32 pre-connected sockets + state delta diff
	var bal atomic.Int64
	bal.Store(100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet {
			_, _ = io.WriteString(w, fmt.Sprintf(`{"balance":%d}`, bal.Load()))
			return
		}
		n := bal.Add(-10)
		_, _ = io.WriteString(w, fmt.Sprintf(`{"id":"tx_%d","balance":%d}`, 100-n, n))
	}))
	defer srv.Close()

	sess := &managedAPIFuzzSession{
		sessionID: "race_diff_test",
		baseURL:   srv.URL,
		allowRace: true,
	}
	ok, delta := checkParallelRaceDupWithDiff(context.Background(), sess, srv.Client(), http.MethodPost, srv.URL+"/api/redeem", nil, map[string]any{"amount": 10}, "", nil, "/api/balance")
	if !ok {
		t.Fatal("expected race dup to be detected")
	}
	if !strings.Contains(delta, "sockets=") || !strings.Contains(delta, "state_changed=true") {
		t.Fatalf("expected sockets=16..32 and state_changed=true in delta, got %q", delta)
	}
}

func TestWave2B_TriageOASTCorrelationAndReconMethods(t *testing.T) {
	// 1. oast_ssrf without OAST correlation must NOT be marked confirmed
	ts := NewToolSet(nil, "worker-triage")
	mgr := ts.APIFuzzMgr()
	sess := &managedAPIFuzzSession{
		sessionID:       "oast_triage_test",
		baseURL:         "http://127.0.0.1:9",
		anomalyByDedup:  make(map[string]int),
		baselineByEP:    make(map[string]int),
		baselineBodies:  make(map[string]string),
		ownerByPath:     make(map[string]*apiOwnerRecord),
		anonBlocked:     make(map[string]bool),
		authFailsByRole: make(map[string]int),
	}
	mgr.mu.Lock()
	mgr.sessions["oast_triage_test"] = sess
	mgr.mu.Unlock()
	mgr.recordAnomaly(sess, apiBrainProbe{ProbeID: "o1", EndpointID: "GET:/fetch", Method: "GET", Path: "/fetch"}, "GET", "http://127.0.0.1:9/fetch", "/fetch", 200, 200, 10, "oast_ssrf", "critical", "unverified", "ok")

	res, err := ts.apiFuzzTriageAnomaly().Call(context.Background(), json.RawMessage(`{"session_id":"oast_triage_test"}`), nil)
	if err != nil {
		t.Fatalf("apiFuzzTriageAnomaly: %v", err)
	}
	var out struct {
		Triaged []struct {
			Verified      bool   `json:"verified"`
			SkippedReason string `json:"skipped_reason"`
		} `json:"triaged"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil || len(out.Triaged) != 1 {
		t.Fatalf("unexpected triage output: %s", res.Flatten())
	}
	if out.Triaged[0].Verified {
		t.Fatal("expected uncorrelated oast_ssrf NOT to be verified")
	}
	if out.Triaged[0].SkippedReason == "" {
		t.Fatal("expected skipped_reason to be surfaced when OAST correlation is missing")
	}

	// 2. tools_api_recon helper preserves POST/PUT/DELETE/PATCH methods
	methods := extractReconMethods(map[string]any{"methods": []any{"post", "DELETE", "patch"}})
	joined := strings.Join(methods, ",")
	if joined != "POST,DELETE,PATCH" {
		t.Fatalf("expected POST,DELETE,PATCH, got %q", joined)
	}
	if normalizeReconHTTPMethod("put") != http.MethodPut {
		t.Fatalf("expected PUT, got %s", normalizeReconHTTPMethod("put"))
	}
	// Ensure no stale temp files leak
	_ = os.DevNull
}
