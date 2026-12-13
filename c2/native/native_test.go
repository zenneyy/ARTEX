package native

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/Autumn-27/artex/c2/protocol"
	"github.com/Autumn-27/artex/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires the shared PostgreSQL advisory lock (7337741002) used by server/db
// suites so concurrent `go test ./...` runs never hit SQLSTATE 40P01 DDL deadlocks.
func TestMain(m *testing.M) {
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}

func c2TestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN / POJUN_PG_DSN not set")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// 完整链路（公开版审批语义）：注册（HMAC）→ pending → poll 拿不到任务 →
// 批准 → 下发任务 → poll 收到 → 回传结果 → 重放被拒。
func TestHTTPBeaconRoundTrip(t *testing.T) {
	d := c2TestDB(t)
	task, err := d.CreateTask("C2 原生测试", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	const secret = "bootstrap-secret-0123456789abcdef"
	payloadToken := randomHex(16)
	port := freeTCPPort(t)
	row := &db.C2Listener{TaskID: task.ID, Name: "c2-test", Kind: "http",
		BindHost: "127.0.0.1", Port: port, PathToken: randomHex(12), Status: "stopped"}
	if err := d.CreateC2Listener(row); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteC2Listener(row.ID) })
	if err := d.CreateC2Payload(&db.C2Payload{ListenerID: row.ID, TokenHash: tokenHash(payloadToken),
		SecretRef: 1, OS: "linux", Format: "script", CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}

	m := New(d, func(ctx context.Context, credID int64) (string, error) { return secret, nil })
	t.Cleanup(m.StopAll)
	ctx := context.Background()
	if err := m.StartHTTP(ctx, row.ID); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d/c2/%s/", port, row.PathToken)

	// --- register ---
	reg, _ := json.Marshal(map[string]any{"payload_token": payloadToken, "ts": time.Now().Unix(),
		"nonce": "n-1", "host": "lab-1", "username": "root", "os": "linux", "arch": "amd64", "pid": 42})
	req, _ := http.NewRequest(http.MethodPost, base+"register", bytes.NewReader(reg))
	req.Header.Set("X-C2-Sign", protocol.Sign([]byte(secret), reg))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var regOut struct {
		SessionID string `json:"session_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&regOut)
	resp.Body.Close()
	if resp.StatusCode != 200 || regOut.SessionID == "" {
		t.Fatalf("register: %d %+v", resp.StatusCode, regOut)
	}

	// 无签名必须被拒。
	bad, _ := http.NewRequest(http.MethodPost, base+"register", bytes.NewReader(reg))
	if r2, err := http.DefaultClient.Do(bad); err == nil {
		if r2.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unsigned register must be 401, got %d", r2.StatusCode)
		}
		r2.Body.Close()
	}

	key, err := protocol.DeriveSessionKey([]byte(secret), row.PathToken, regOut.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := d.ListC2Sessions(task.ID, row.ID)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("session row: %v %+v", err, sessions)
	}
	// 公开版审批边界：注册后必须是 pending，不能自动上线。
	if sessions[0].Status != "pending" {
		t.Fatalf("registered session must be pending, got %q", sessions[0].Status)
	}
	// pending 会话不能下发任务。
	if _, err := m.EnqueueTask(ctx, sessions[0].ID, "id", "approved"); err == nil {
		t.Fatal("enqueue to a pending session must fail")
	}
	// 管理员批准：pending → online。
	if err := m.ApproveSession(ctx, sessions[0].ID); err != nil {
		t.Fatal(err)
	}
	// 已批准，现在可以下发。
	taskID, err := m.EnqueueTask(ctx, sessions[0].ID, "id", "approved")
	if err != nil {
		t.Fatal(err)
	}

	// --- poll（批准后应拿到任务） ---
	env, _ := json.Marshal(map[string]any{"ts": time.Now().Unix(), "seq": 1})
	sealed, _ := protocol.Seal(key, env)
	body, _ := json.Marshal(map[string]any{"data": sealed})
	resp, err = http.Post(base+"poll?sid="+regOut.SessionID, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var pollOut struct {
		Data string `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pollOut)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("poll: %d", resp.StatusCode)
	}
	pt, err := protocol.Open(key, pollOut.Data)
	if err != nil {
		t.Fatal(err)
	}
	var polled struct {
		Tasks []struct {
			ID      int64  `json:"id"`
			Command string `json:"command"`
		} `json:"tasks"`
	}
	_ = json.Unmarshal(pt, &polled)
	if len(polled.Tasks) != 1 || polled.Tasks[0].Command != "id" || polled.Tasks[0].ID != taskID {
		t.Fatalf("polled tasks: %+v", polled)
	}

	// --- result ---
	resEnv, _ := json.Marshal(map[string]any{"ts": time.Now().Unix(), "seq": 2,
		"task_id": polled.Tasks[0].ID, "status": "done", "output": "uid=0(root)", "error": ""})
	sealed, _ = protocol.Seal(key, resEnv)
	body, _ = json.Marshal(map[string]any{"data": sealed})
	resp, err = http.Post(base+"result?sid="+regOut.SessionID, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("result: %d", resp.StatusCode)
	}
	tasks, _ := d.ListC2Tasks(sessions[0].ID, 10)
	if len(tasks) != 1 || tasks[0].Status != "done" || tasks[0].Output != "uid=0(root)" {
		t.Fatalf("task row: %+v", tasks)
	}

	// 重放同一 seq 必须 401。
	resp, err = http.Post(base+"result?sid="+regOut.SessionID, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("replayed result must be 401, got %d", resp.StatusCode)
	}
}

// 审批前 poll 只回空任务表（不暴露能力），但心跳要续上。
func TestPollBeforeApprovalReturnsEmptyAndKeepsHeartbeat(t *testing.T) {
	d := c2TestDB(t)
	task, err := d.CreateTask("C2 审批前 poll", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	const secret = "s"
	payloadToken := randomHex(16)
	port := freeTCPPort(t)
	row := &db.C2Listener{TaskID: task.ID, Name: "pre-approve", Kind: "http",
		BindHost: "127.0.0.1", Port: port, PathToken: randomHex(12), Status: "stopped"}
	if err := d.CreateC2Listener(row); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteC2Listener(row.ID) })
	if err := d.CreateC2Payload(&db.C2Payload{ListenerID: row.ID, TokenHash: tokenHash(payloadToken),
		SecretRef: 1, OS: "linux", Format: "script", CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	m := New(d, func(ctx context.Context, credID int64) (string, error) { return secret, nil })
	t.Cleanup(m.StopAll)
	if err := m.StartHTTP(context.Background(), row.ID); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d/c2/%s/", port, row.PathToken)

	reg, _ := json.Marshal(map[string]any{"payload_token": payloadToken, "ts": time.Now().Unix(),
		"nonce": "n-p", "host": "h", "username": "u", "os": "linux", "arch": "amd64", "pid": 7})
	req, _ := http.NewRequest(http.MethodPost, base+"register", bytes.NewReader(reg))
	req.Header.Set("X-C2-Sign", protocol.Sign([]byte(secret), reg))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var regOut struct {
		SessionID string `json:"session_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&regOut)
	resp.Body.Close()
	sessions, _ := d.ListC2Sessions(task.ID, row.ID)
	if len(sessions) != 1 {
		t.Fatalf("sessions: %+v", sessions)
	}
	sessRow := sessions[0]
	// 直接在 DB 里塞一条已批准任务（绕过 EnqueueTask 的在线校验，模拟越权写入）：
	// 即便如此，审批前 poll 也绝不能把任务发出去。
	ct := &db.C2Task{SessionID: sessRow.ID, Command: "secret-cmd", ApprovalStatus: "approved"}
	if err := d.CreateC2Task(ct); err != nil {
		t.Fatal(err)
	}

	key, _ := protocol.DeriveSessionKey([]byte(secret), row.PathToken, regOut.SessionID)
	env, _ := json.Marshal(map[string]any{"ts": time.Now().Unix(), "seq": 1})
	sealed, _ := protocol.Seal(key, env)
	body, _ := json.Marshal(map[string]any{"data": sealed})
	resp, err = http.Post(base+"poll?sid="+regOut.SessionID, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var pollOut struct {
		Data string `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pollOut)
	resp.Body.Close()
	pt, err := protocol.Open(key, pollOut.Data)
	if err != nil {
		t.Fatal(err)
	}
	var polled struct {
		Tasks   []json.RawMessage `json:"tasks"`
		Pending bool              `json:"pending"`
	}
	_ = json.Unmarshal(pt, &polled)
	if len(polled.Tasks) != 0 || !polled.Pending {
		t.Fatalf("pre-approval poll must return empty tasks + pending, got %+v", polled)
	}
	// 心跳要续上（pending 列表能看到它是活的）。
	after, err := d.GetC2Session(sessRow.ID)
	if err != nil || after == nil {
		t.Fatalf("reload session: %v", err)
	}
	if after.Status != "pending" || time.Since(after.LastSeen) > time.Minute {
		t.Fatalf("pending session heartbeat must be touched: %+v", after)
	}
}

// 拒绝是终态：poll 立刻 401、不能再批准、事件留痕。
func TestRejectSessionIsTerminal(t *testing.T) {
	d := c2TestDB(t)
	task, err := d.CreateTask("C2 拒绝终态", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	const secret = "s"
	payloadToken := randomHex(16)
	port := freeTCPPort(t)
	row := &db.C2Listener{TaskID: task.ID, Name: "reject", Kind: "http",
		BindHost: "127.0.0.1", Port: port, PathToken: randomHex(12), Status: "stopped"}
	if err := d.CreateC2Listener(row); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteC2Listener(row.ID) })
	if err := d.CreateC2Payload(&db.C2Payload{ListenerID: row.ID, TokenHash: tokenHash(payloadToken),
		SecretRef: 1, OS: "linux", Format: "script", CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}
	m := New(d, func(ctx context.Context, credID int64) (string, error) { return secret, nil })
	t.Cleanup(m.StopAll)
	if err := m.StartHTTP(context.Background(), row.ID); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d/c2/%s/", port, row.PathToken)

	reg, _ := json.Marshal(map[string]any{"payload_token": payloadToken, "ts": time.Now().Unix(),
		"nonce": "n-r", "host": "bad-host", "username": "u", "os": "linux", "arch": "amd64", "pid": 8})
	req, _ := http.NewRequest(http.MethodPost, base+"register", bytes.NewReader(reg))
	req.Header.Set("X-C2-Sign", protocol.Sign([]byte(secret), reg))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var regOut struct {
		SessionID string `json:"session_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&regOut)
	resp.Body.Close()
	sessions, _ := d.ListC2Sessions(task.ID, row.ID)
	if len(sessions) != 1 {
		t.Fatalf("sessions: %+v", sessions)
	}
	sessRow := sessions[0]

	if err := m.RejectSession(context.Background(), sessRow.ID); err != nil {
		t.Fatal(err)
	}
	after, err := d.GetC2Session(sessRow.ID)
	if err != nil || after == nil {
		t.Fatalf("reload session: %v", err)
	}
	if after.Status != "rejected" {
		t.Fatalf("rejected session must be terminal 'rejected', got %q", after.Status)
	}
	// 拒绝后再批准必须失败（不留假回执）。
	if err := m.ApproveSession(context.Background(), sessRow.ID); err == nil {
		t.Fatal("approving a rejected session must fail")
	}
	// 拒绝后 poll 必须 401（密钥已丢）。
	key, _ := protocol.DeriveSessionKey([]byte(secret), row.PathToken, regOut.SessionID)
	env, _ := json.Marshal(map[string]any{"ts": time.Now().Unix(), "seq": 1})
	sealed, _ := protocol.Seal(key, env)
	body, _ := json.Marshal(map[string]any{"data": sealed})
	resp, err = http.Post(base+"poll?sid="+regOut.SessionID, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("poll after reject must be 401, got %d", resp.StatusCode)
	}
	// 审批事件留痕。
	events, err := d.ListC2Events(row.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.Category == "approval" && e.SessionID == sessRow.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("reject must write an approval event: %+v", events)
	}
}

// 无内存密钥（服务端重启后的残留 pending 行）的批准必须失败——
// 批准一条永远收不到任务的会话等于发假回执。
func TestApproveWithoutMemoryKeyFails(t *testing.T) {
	d := c2TestDB(t)
	task, err := d.CreateTask("C2 无密钥批准", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	row := &db.C2Listener{TaskID: task.ID, Name: "no-mem", Kind: "http",
		BindHost: "127.0.0.1", Port: freeTCPPort(t), PathToken: randomHex(8), Status: "stopped"}
	if err := d.CreateC2Listener(row); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteC2Listener(row.ID) })
	// 直接落一条 pending 行：这个管理器没见过它的注册，内存里没有密钥。
	orph := &db.C2Session{ListenerID: row.ID, SessionID: randomHex(16), Host: "stale", Status: "pending"}
	if err := d.UpsertC2Session(orph); err != nil {
		t.Fatal(err)
	}
	m := New(d, func(ctx context.Context, credID int64) (string, error) { return "s", nil })
	t.Cleanup(m.StopAll)
	if err := m.ApproveSession(context.Background(), orph.ID); err == nil {
		t.Fatal("approving a session whose key is not in memory must fail")
	}
	// DB 状态不得被改掉。
	after, _ := d.GetC2Session(orph.ID)
	if after == nil || after.Status != "pending" {
		t.Fatalf("failed approve must not touch the row: %+v", after)
	}
	// 但重复注册行的新批准路径不受影响（db 层 pending 条件更新仍然工作）。
	if _, _, err := d.ApproveC2Session(orph.ID); err != nil {
		t.Fatalf("db-level approve should still work for fresh pending rows: %v", err)
	}
}

// 不能跨会话完成别人的任务。
func TestResultCannotCompleteAnotherSessionTask(t *testing.T) {
	d := c2TestDB(t)
	task, err := d.CreateTask("C2 跨会话测试", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	listener := &db.C2Listener{TaskID: task.ID, Name: "x", Kind: "http", BindHost: "127.0.0.1",
		Port: 1, PathToken: randomHex(8), Status: "stopped"}
	if err := d.CreateC2Listener(listener); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteC2Listener(listener.ID) })
	s1 := &db.C2Session{ListenerID: listener.ID, SessionID: randomHex(8), Host: "a"}
	s2 := &db.C2Session{ListenerID: listener.ID, SessionID: randomHex(8), Host: "b"}
	if err := d.UpsertC2Session(s1); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertC2Session(s2); err != nil {
		t.Fatal(err)
	}
	ct := &db.C2Task{SessionID: s1.ID, Command: "id", ApprovalStatus: "approved"}
	if err := d.CreateC2Task(ct); err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteC2TaskForSession(s2.ID, ct.ID, "done", "x", "", false); err == nil {
		t.Fatal("cross-session completion must fail")
	}
}

// 回归（内部版实测）：DB 里的会话状态只在监听器停止时才改，植入体被杀后
// 页面永远显示「在线」。巡检必须按心跳 TTL 把过期会话置 offline，且不能误伤
// 新鲜会话；pending 也要按同一规则过期。
func TestSweepStaleC2Sessions(t *testing.T) {
	d := c2TestDB(t)
	task, err := d.CreateTask("C2 过期会话", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	row := &db.C2Listener{TaskID: task.ID, Name: "sweep", Kind: "http",
		BindHost: "127.0.0.1", Port: freeTCPPort(t), PathToken: randomHex(12), Status: "stopped"}
	if err := d.CreateC2Listener(row); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteC2Listener(row.ID) })

	fresh := &db.C2Session{ListenerID: row.ID, SessionID: randomHex(16), Host: "h1", Status: "online"}
	stale := &db.C2Session{ListenerID: row.ID, SessionID: randomHex(16), Host: "h2", Status: "online"}
	stalePending := &db.C2Session{ListenerID: row.ID, SessionID: randomHex(16), Host: "h3", Status: "pending"}
	if err := d.UpsertC2Session(fresh); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertC2Session(stale); err != nil {
		t.Fatal(err)
	}
	if err := d.UpsertC2Session(stalePending); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE c2_sessions SET last_seen = now() - interval '11 minutes' WHERE id IN ($1,$2)`, stale.ID, stalePending.ID); err != nil {
		t.Fatal(err)
	}
	orphan := &db.C2Task{SessionID: stale.ID, Command: "id", ApprovalStatus: "approved"}
	if err := d.CreateC2Task(orphan); err != nil {
		t.Fatal(err)
	}

	m := New(d, nil)
	// Clean any pre-existing >10m stale sessions from prior interrupted test runs so our delta is exact.
	_, _ = d.Exec(`UPDATE c2_sessions SET status='offline' WHERE status IN ('online','pending') AND last_seen < now() - interval '10 minutes' AND id NOT IN ($1,$2)`, stale.ID, stalePending.ID)
	if n := m.SweepStaleSessions(); n != 2 {
		t.Fatalf("应把 2 条过期会话（online+pending）置离线，实际 %d", n)
	}
	tasks, err := d.ListC2Tasks(stale.ID, 10)
	if err != nil || len(tasks) != 1 {
		t.Fatalf("load orphan task: %v %+v", err, tasks)
	}
	if tasks[0].Status != "failed" {
		t.Fatalf("离线会话上的在途任务应置 failed，收到 %q", tasks[0].Status)
	}
	sessions, err := d.ListC2Sessions(0, row.ID)
	if err != nil {
		t.Fatal(err)
	}
	got := map[int64]string{}
	for _, s := range sessions {
		got[s.ID] = s.Status
	}
	if got[stale.ID] != "offline" || got[stalePending.ID] != "offline" {
		t.Fatalf("过期会话应 offline，收到 %v", got)
	}
	if got[fresh.ID] != "online" {
		t.Fatalf("新鲜会话不应被误伤，收到 %q", got[fresh.ID])
	}
}

// 恢复时 error 状态也要重试：升级/重启瞬间旧进程可能还占着端口，首次绑定
// 失败会留下 error；只恢复 running 会让监听器永久停摆。
func TestResumeRunningRetriesErrorListener(t *testing.T) {
	d := c2TestDB(t)
	task, err := d.CreateTask("C2 resume error 测试", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	port := freeTCPPort(t)
	row := &db.C2Listener{TaskID: task.ID, Name: "resume-error", Kind: "http",
		BindHost: "127.0.0.1", Port: port, PathToken: randomHex(12), Status: "error"}
	if err := d.CreateC2Listener(row); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteC2Listener(row.ID) })
	// 进程重启前的在线会话：密钥已随旧进程丢失，恢复监听器时必须先置 offline，
	// 否则 UI 会留一排永远 401 的「在线」会话。
	stale := &db.C2Session{ListenerID: row.ID, SessionID: randomHex(16), Host: "old-host", Status: "online"}
	if err := d.UpsertC2Session(stale); err != nil {
		t.Fatal(err)
	}
	m := New(d, func(ctx context.Context, credID int64) (string, error) { return "s", nil })
	t.Cleanup(m.StopAll)
	m.ResumeRunning(context.Background())
	got, err := d.GetC2Listener(row.ID)
	if err != nil || got == nil {
		t.Fatalf("load listener: %v", err)
	}
	if got.Status != "running" {
		t.Fatalf("error listener not retried on resume: status=%s", got.Status)
	}
	sess, err := d.GetC2Session(stale.ID)
	if err != nil || sess == nil {
		t.Fatalf("load stale session: %v", err)
	}
	if sess.Status != "offline" {
		t.Fatalf("stale session must be offline after resume, got %q", sess.Status)
	}
}

// 并发点两次「启动」时，旧实现会有一个请求拿到 bind-in-use 错误，尽管监听器
// 实际已在运行；startMu 之后所有调用都应成功返回且只有一个监听实例。
func TestStartHTTPConcurrentIsIdempotent(t *testing.T) {
	d := c2TestDB(t)
	task, err := d.CreateTask("C2 并发启动测试", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	row := &db.C2Listener{TaskID: task.ID, Name: "c2-concurrent", Kind: "http",
		BindHost: "127.0.0.1", Port: freeTCPPort(t), PathToken: randomHex(12), Status: "stopped"}
	if err := d.CreateC2Listener(row); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteC2Listener(row.ID) })
	m := New(d, func(ctx context.Context, credID int64) (string, error) { return "s", nil })
	t.Cleanup(m.StopAll)
	const n = 8
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() { errs <- m.StartHTTP(context.Background(), row.ID) }()
	}
	for i := 0; i < n; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent start #%d: %v", i, err)
		}
	}
	m.mu.Lock()
	count := len(m.listeners)
	m.mu.Unlock()
	if count != 1 {
		t.Fatalf("expected exactly one running listener, got %d", count)
	}
}
