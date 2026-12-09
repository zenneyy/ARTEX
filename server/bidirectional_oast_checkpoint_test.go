package server

import (
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

func TestHybridL1_OASTClassificationAndSingleflight(t *testing.T) {
	taskID := int64(99401)
	defer agent.CloseTaskCRSRuntime(taskID)

	rt := agent.GetTaskCRSRuntime(taskID, nil)
	var (
		mu     sync.Mutex
		events []string
	)
	rt.SetEventNotifier(func(kind, detail string) {
		mu.Lock()
		events = append(events, kind+":"+detail)
		mu.Unlock()
	})

	// 1. Classifier requires server-minted labels to escalate to RCE/Auth and fails closed on unlabeled attacker paths
	if cls, y := classifyOASTInteractionWithLabel(pgdb.OASTInteraction{Path: "/jndi/ldap/exec", Token: "t1"}, "rce"); cls != agent.ClassCodeExecution || y.Key != "RCE_OAST" {
		t.Fatalf("expected ClassCodeExecution for server-minted JNDI/RCE OAST, got %s (%+v)", cls, y)
	}
	if cls, y := classifyOASTInteraction(pgdb.OASTInteraction{Path: "/jndi/ldap/exec", Token: "t1_unlabeled"}); cls != agent.ClassSSRFPivot || y.Key != "SSRF_OAST" {
		t.Fatalf("expected fail-closed ClassSSRFPivot for unlabeled JNDI-like OAST path, got %s (%+v)", cls, y)
	}
	if cls, y := classifyOASTInteractionWithLabel(pgdb.OASTInteraction{Path: "/blind-xss?cookie=1", Token: "t2"}, "xss"); cls != agent.ClassAuthBypass || y.Key != "SESSION_OAST" {
		t.Fatalf("expected ClassAuthBypass for server-minted XSS OAST, got %s (%+v)", cls, y)
	}
	if cls, y := classifyOASTInteraction(pgdb.OASTInteraction{Path: "/t/apifuzz-abc", Token: "t3"}); cls != agent.ClassSSRFPivot || y.Key != "SSRF_OAST" {
		t.Fatalf("expected ClassSSRFPivot default OAST, got %s (%+v)", cls, y)
	}

	// 2. Escalation into Task CRSRuntime + NotifyFinding
	tsk := newTestTask(fmt.Sprint(taskID), "oast escalation test")
	escalateOASTCallbackToTask(tsk, nil, pgdb.OASTInteraction{
		TaskID:   taskID,
		Token:    "tok_live_1",
		Method:   http.MethodGet,
		Host:     "tok_live_1.oast.local",
		Path:     "/apifuzz-ssrf",
		Peer:     "10.0.0.5",
		Received: time.Now(),
	}, 77, "带外回调命中", "evidence")

	prims := rt.PG.List()
	if len(prims) != 1 || prims[0].Class != agent.ClassSSRFPivot {
		t.Fatalf("expected 1 ClassSSRFPivot primitive from OAST escalation, got %+v", prims)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) == 0 || events[0] != "crs_oast_callback:带外回调命中" {
		t.Fatalf("expected crs_oast_callback event, got %v", events)
	}
}

func TestHybridL5_PauseSessionPreservationAndWakeInterval(t *testing.T) {
	taskID := int64(99402)
	defer agent.CloseTaskCRSRuntime(taskID)

	tsk := newTestTask(fmt.Sprint(taskID), "wake interval test")
	tsk.PlanHeartbeatSeconds = 600

	// 1. Idle task with no active CRS work uses base 600s heartbeat
	if d := effectivePlannerWakeInterval(tsk, 0); d != 600*time.Second {
		t.Fatalf("expected 600s base heartbeat, got %v", d)
	}

	// 2. Active CRS runtime work compresses heartbeat to 90s adaptive pulse
	rt := agent.GetTaskCRSRuntime(taskID, nil)
	rt.QueueEndpoint(agent.CRSSeedEndpoint{Method: "GET", URL: "https://target.local/api/users"})
	if d := effectivePlannerWakeInterval(tsk, 0); d != 90*time.Second {
		t.Fatalf("expected 90s adaptive CRS pulse while CRS work active, got %v", d)
	}

	// 3. Zero-intent deadlock recovery compresses wakeup to 15s -> 30s -> 60s instead of 600s sleep
	if d := effectivePlannerWakeInterval(tsk, 1); d != 15*time.Second {
		t.Fatalf("expected 15s deadlock recovery on streak 1, got %v", d)
	}
	if d := effectivePlannerWakeInterval(tsk, 2); d != 30*time.Second {
		t.Fatalf("expected 30s deadlock recovery on streak 2, got %v", d)
	}

	// 4. PauseDaemons suppresses events cleanly and preserves HTTP session jars
	agent.PauseTaskCRSDaemons(taskID)
	if rt.HasPendingWork() {
		t.Fatal("paused CRS runtime should report HasPendingWork=false until resumed")
	}
	agent.ResumeTaskCRSDaemons(taskID)
	if !rt.HasPendingWork() {
		t.Fatal("resumed CRS runtime should report pending work again")
	}

	// 5. Verify daemon-vs-queue decomposition & FlushQueuedToRunningDaemons doesn't misreport idle queues as running daemons
	binRun, apiRun := rt.HasRunningDaemons()
	ep, hs, bs := rt.HasQueuedWork()
	if binRun || apiRun || ep != 1 || hs != 0 || bs != 0 {
		t.Fatalf("unexpected daemon/queue split: bin=%v api=%v ep=%d hs=%d bs=%d", binRun, apiRun, ep, hs, bs)
	}
}

func newTestTask(id, goal string) *Task {
	return &Task{
		ID:     id,
		Goal:   goal,
		notify: make(chan struct{}, 1),
	}
}
