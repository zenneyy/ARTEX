package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestR7_ProactiveQuotaNestedSnapshot_TripsHealthRegistry(t *testing.T) {
	reg := newLLMHealthRegistry(nil)
	s := &Server{llmHealth: reg}
	prof := &db.LLMProfile{ID: 707, Name: "r7-quota-prof"}

	// Nested window utilization = 99.6% (remaining 0.4% <= 1% -> trips circuit breaker)
	snapJSON := json.RawMessage(`{
		"source": "claude_code_credentials",
		"balance": {"remaining": 1.25, "used": 8.75, "total": 10.0, "unit": "USD"},
		"windows": [{"key": "five_hour", "label": "5h", "utilization": 99.6}]
	}`)
	s.checkProactiveQuotaLow(prof, snapJSON)
	if !reg.IsOpen(prof.ID) {
		t.Fatalf("expected nested window utilization 99.6%% to trip llmHealth breaker")
	}

	// Nested Balance depleted
	reg2 := newLLMHealthRegistry(nil)
	s2 := &Server{llmHealth: reg2}
	prof2 := &db.LLMProfile{ID: 708, Name: "r7-balance-prof"}
	s2.checkProactiveQuotaLow(prof2, json.RawMessage(`{"balance":{"used":19.995,"total":20.0,"unit":"USD"}}`))
	if !reg2.IsOpen(prof2.ID) {
		t.Fatalf("expected depleted computed remaining balance (0.005 <= 0.01) to trip llmHealth breaker")
	}
}

func TestR7_GenerateTOTPAndFormLoginRefresh(t *testing.T) {
	// RFC 4226 / 6238 deterministic vector: secret "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" at Unix=59 -> "287082"
	// Base32 of "12345678901234567890" is "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	code, ok := generateTOTPCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0))
	if !ok || code != "287082" {
		t.Fatalf("RFC TOTP vector mismatch: got (%q, %v), want ('287082', true)", code, ok)
	}

	totpSecret := "JBSWY3DPEHPK3PXP"
	wantTOTP, _ := generateTOTPCode(totpSecret, time.Now())

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/csrf":
			http.SetCookie(w, &http.Cookie{Name: "pre_sid", Value: "pre123", Path: "/"})
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<meta name="csrf-token" content="tok-csrf-xyz">`))
		case "/login":
			var body struct {
				User string `json:"username"`
				Pass string `json:"password"`
				CSRF string `json:"_csrf"`
				TOTP string `json:"totp"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			if body.User != "alice" || body.Pass != "hunter2" || body.CSRF != "tok-csrf-xyz" || body.TOTP != wantTOTP {
				http.Error(w, "bad creds/csrf/totp", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "session", Value: "fresh-cookie-val", Path: "/"})
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"jwt-fresh-token-abc"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	srvPort, _ := strconv.Atoi(u.Port())
	taskID := int64(99701)
	gov := agent.GetOrInitTaskBountyGovernor(taskID)
	if err := gov.SetPolicy(guard.BountyScopePolicy{
		InScopeDomains:     []string{u.Hostname(), "127.0.0.1"},
		InScopePorts:       []int{srvPort},
		AllowPrivateLab:    true,
		DisallowPrivateIPs: false,
	}); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}

	cli, err := agent.NewTaskScopedHTTPClient(taskID, 5*time.Second, "", false)
	if err != nil {
		t.Fatalf("NewTaskScopedHTTPClient: %v", err)
	}
	reMeta := regexp.MustCompile(`(?is)<meta[^>]+name=["'](?:csrf-token|_csrf|xsrf-token)["'][^>]+content=["']([^"']+)["']`)
	reInput := regexp.MustCompile(`(?is)<input[^>]+name=["'](?:_csrf|csrf_token|authenticity_token)["'][^>]+value=["']([^"']+)["']`)

	okLogin := executeFormOrJSONLoginRefresh(
		context.Background(), cli, gov, nil, taskID,
		1, "password", "alice", "user", "user_primary",
		map[string]any{
			"login_url":    srv.URL + "/login",
			"csrf_url":     srv.URL + "/csrf",
			"password":     "hunter2",
			"totp_secret":  totpSecret,
			"login_format": "json",
		},
		reMeta, reInput,
	)
	if !okLogin {
		t.Fatal("expected executeFormOrJSONLoginRefresh to succeed against loopback CSRF+TOTP endpoint")
	}

	hdrs, cookies := agent.GetTaskSessionAuthSnapshot(taskID, "user_primary")
	if !strings.Contains(hdrs["Authorization"], "jwt-fresh-token-abc") {
		t.Fatalf("expected refreshed Authorization bearer token, got hdrs=%v", hdrs)
	}
	foundCookie := false
	for _, ck := range cookies {
		if ck.Name == "session" && ck.Value == "fresh-cookie-val" {
			foundCookie = true
		}
	}
	if !foundCookie {
		t.Fatalf("expected refreshed session cookie, got %+v", cookies)
	}
}

func TestR7_GoallessChainGuardGoalPrimitiveDedup(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("r7 goalless chain dedup", "verify goal_primitive_id prevents duplicate intents", nil, 120, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	primID := "prim_r7_goal_1"
	id1, err := task.Store.AddIntent(map[string]any{
		"summary":           "武器化验证黑板就绪利用链 [CODE_EXECUTION: R7 Chain]",
		"goal_primitive_id": primID,
	}, 9, nil, "goalless_chain_guard")
	if err != nil || id1 <= 0 {
		t.Fatalf("AddIntent failed: %v", err)
	}
	intents, err := task.Store.ListByKind(db.KindIntent, 50)
	if err != nil {
		t.Fatalf("ListByKind: %v", err)
	}
	matched := 0
	for _, it := range intents {
		var p struct {
			GoalPrimitiveID string `json:"goal_primitive_id"`
		}
		_ = json.Unmarshal(it.Payload, &p)
		if p.GoalPrimitiveID == primID {
			matched++
		}
	}
	if matched != 1 {
		t.Fatalf("expected 1 stored goal_primitive_id intent, got %d", matched)
	}
	// Verify production goalless_chain_guard deduplication predicate detects stored primitive and spares distinct ones.
	tb := agent.NewTaskBlackboard(0)
	if !hasActiveOrSettledChainIntent(intents, tb, primID, "就绪利用链", "R7 Chain", 10, false) {
		t.Fatalf("expected hasActiveOrSettledChainIntent=true for already queued primitive %s", primID)
	}
	if hasActiveOrSettledChainIntent(intents, tb, "prim_r7_goal_distinct_999", "就绪利用链", "Other Chain", 10, false) {
		t.Fatalf("distinct unqueued primitive must not be falsely deduplicated")
	}
}
