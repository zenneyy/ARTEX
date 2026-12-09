package server

// issue #110：超时任务无法重新开始，只能新开任务关联旧任务。
// 本文件覆盖 POST /api/tasks/{id}/restart 的往返行为：
//   - timeout 任务重启成功（状态/时钟/挂起标记复位、描述与 fact 记录重启历史）
//   - 残留 running 意图复位为 open
//   - 重启后 Engine 循环与 deadline 协调器重新登记（engine.Run 生效）
//   - 非 timeout 状态拒绝（幂等：重复点击无副作用）
//   - done 任务不受影响（默认行为零变化）

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func restartRequest(s *Server, taskID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+taskID+"/restart", nil)
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.restartTask(rec, req)
	return rec
}

// mustSeedTimeoutTask 造一个「跑过、盖过章、因超时结束」的任务现场：
// stamp 预算 → 记录 7 轮进度 → 留一条 running 意图 → 落 timeout 终态。
func mustSeedTimeoutTask(t *testing.T, m *Manager, timeoutSeconds int) *Task {
	t.Helper()
	task, err := m.CreateTask("timeout restart roundtrip", "continue where the previous life stopped", nil, timeoutSeconds, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatalf("stamp first run: %v", err)
	}
	if _, err := m.pg.RecordTaskProgress(task.ID, 7, 3, 1, 2); err != nil {
		t.Fatalf("record progress: %v", err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "stuck by settle"}, 1, nil, "planner")
	if err != nil {
		t.Fatalf("add intent: %v", err)
	}
	if err := task.Store.SetIntentState(intentID, "running"); err != nil {
		t.Fatalf("mark intent running: %v", err)
	}
	if err := m.SetTaskStatus(task.ID, "timeout"); err != nil {
		t.Fatalf("mark timeout: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return task
}

func TestRestartTimeoutTaskRoundTrip(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}

	task := mustSeedTimeoutTask(t, m, 120)
	s := newAdmissionTestServer(m, nil)
	// 模拟上一世留下的 Engine 残留：收尾闸门、旧 deadline、已盖章、协调器标记。
	s.engine.settling.Store(task.ID, true)
	s.engine.deadline.Store(task.ID, task.lifecycleSnapshot().DeadlineAt)
	s.engine.stamped.Store(task.ID, true)
	s.engine.coordStarted.Store(task.ID, true)
	task.requestSettle("timeout", "stale settle from the previous life")

	expIDBefore := task.ExpID
	rec := restartRequest(s, task.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("restart status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		ID             string `json:"id"`
		Status         string `json:"status"`
		Queued         bool   `json:"queued"`
		ResetIntents   int64  `json:"reset_intents"`
		TimeoutSeconds int    `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.ID != task.ID || payload.Status != "running" || payload.Queued {
		t.Fatalf("restart payload=%+v, want id=%s running queued=false", payload, task.ID)
	}
	if payload.ResetIntents != 1 || payload.TimeoutSeconds != 120 {
		t.Fatalf("restart payload=%+v, want reset_intents=1 timeout_seconds=120", payload)
	}

	// DB 复位契约：终态回 running、三个时钟清零、挂起标记全清、exploration_id 保留。
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil {
		t.Fatal("task vanished after restart")
	}
	if stored.Status != "running" || stored.Paused || stored.Queued || stored.PeakHold {
		t.Fatalf("stored lifecycle not reset: %+v", stored)
	}
	if stored.FirstRunAt != nil || stored.DeadlineAt != nil || stored.CompletedAt != nil {
		t.Fatalf("stored clocks not cleared: first=%v deadline=%v completed=%v", stored.FirstRunAt, stored.DeadlineAt, stored.CompletedAt)
	}
	if stored.ExplorationID != expIDBefore {
		t.Fatalf("exploration changed: before=%d after=%d", expIDBefore, stored.ExplorationID)
	}
	// 超时原因保留：旧预算与已完成轮数写进描述。
	if !strings.Contains(stored.Description, "【超时重启】") ||
		!strings.Contains(stored.Description, "7 轮规划") ||
		!strings.Contains(stored.Description, "timeout_seconds=120 秒") {
		t.Fatalf("description missing restart history: %q", stored.Description)
	}

	// 图谱侧：重启 fact 已挂在任务根下，exploration_id 不变（不清图）。
	foundRestartFact := false
	facts, err := task.Store.ListByKind(db.KindFact, 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range facts {
		if strings.Contains(string(f.Payload), "task_restart") && strings.Contains(string(f.Payload), "超时重启") {
			foundRestartFact = true
		}
	}
	if !foundRestartFact {
		t.Fatal("restart fact node was not written to the exploration graph")
	}

	// 残留意图复位为 open，worker 可重新认领。
	node, err := task.Store.GetNode(mustIntentID(t, task, "stuck by settle"))
	if err != nil || node == nil {
		t.Fatalf("read back intent: node=%v err=%v", node, err)
	}
	if node.State != "open" {
		t.Fatalf("residual running intent not reset: state=%q", node.State)
	}

	// 内存态与 Engine 闸门：状态同步为 running、旧闸门全清、循环与协调器重新登记。
	state := task.lifecycleSnapshot()
	if state.Status != "running" || state.FirstRunAt != 0 || state.DeadlineAt != 0 || state.CompletedAt != 0 {
		t.Fatalf("memory lifecycle not reset: %+v", state)
	}
	if s.engine.isSettling(task.ID) {
		t.Fatal("restart retained the stale settling gate")
	}
	if _, ok := s.engine.deadline.Load(task.ID); ok {
		t.Fatal("restart retained the stale in-memory deadline")
	}
	if _, ok := s.engine.stamped.Load(task.ID); ok {
		t.Fatal("restart retained the stale first-run stamp")
	}
	if !s.engine.Started(task.ID) {
		t.Fatal("engine.Run was not invoked: task loops not registered")
	}
	if _, ok := s.engine.coordStarted.Load(task.ID); !ok {
		t.Fatal("restart did not re-register the deadline coordinator")
	}
	if reason, _ := task.peekSettle(); reason != "" {
		t.Fatalf("restart retained stale pending settle %q", reason)
	}
	// 重新盖章应得到「从现在起算」的全新预算。
	dl, err := m.StampTaskFirstRun(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dl <= 0 {
		t.Fatalf("re-stamp returned no deadline: %d", dl)
	}

	// 幂等：任务已 running，重复重启必须被拒绝且无副作用。
	rec = restartRequest(s, task.ID)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate restart status=%d body=%s, want 409", rec.Code, rec.Body.String())
	}
}

func TestRestartRejectsNonTimeoutTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	for _, status := range []string{"done", "failed", "running", "paused", "created"} {
		task, err := m.CreateTask(fmt.Sprintf("restart reject %s", status), "must stay untouched", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		if err := m.SetTaskStatus(task.ID, status); err != nil {
			t.Fatal(err)
		}
		s := newAdmissionTestServer(m, nil)
		rec := restartRequest(s, task.ID)
		if rec.Code != http.StatusConflict {
			t.Fatalf("restart %s task status=%d body=%s, want 409", status, rec.Code, rec.Body.String())
		}
		stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
		if err != nil {
			t.Fatal(err)
		}
		if stored == nil || stored.Status != status {
			t.Fatalf("rejected restart mutated task %s: stored=%+v", status, stored)
		}
		if strings.Contains(stored.Description, "【超时重启】") {
			t.Fatalf("rejected restart appended restart history to a %s task", status)
		}
	}
}

func TestRestartPreservesGraphAndFindings(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task := mustSeedTimeoutTask(t, m, 60)
	// 一条已确认的 fact（模拟上一世的产出）。
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "上一年代的产出"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	s := newAdmissionTestServer(m, nil)
	if rec := restartRequest(s, task.ID); rec.Code != http.StatusOK {
		t.Fatalf("restart status=%d body=%s", rec.Code, rec.Body.String())
	}
	facts, err := task.Store.ListByKind(db.KindFact, 10000)
	if err != nil {
		t.Fatal(err)
	}
	foundOld, foundRestart := false, false
	for _, f := range facts {
		if strings.Contains(string(f.Payload), "上一年代的产出") {
			foundOld = true
		}
		if strings.Contains(string(f.Payload), "task_restart") {
			foundRestart = true
		}
	}
	if !foundOld {
		t.Fatal("restart wiped the pre-existing exploration facts")
	}
	if !foundRestart {
		t.Fatal("restart did not append its own fact")
	}
}

// mustIntentID 按摘要找到测试意图的节点 id。
func mustIntentID(t *testing.T, task *Task, summary string) int64 {
	t.Helper()
	intents, err := task.Store.ListByKind(db.KindIntent, 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range intents {
		if strings.Contains(string(n.Payload), summary) {
			return n.ID
		}
	}
	t.Fatalf("intent with summary %q not found", summary)
	return 0
}
