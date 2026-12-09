package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	pgdb "github.com/Autumn-27/artex/db"
)

// TestOASTLifecycleEndToEnd 验证移植要求的完整联动链：
// config(oast.enabled) → NewManager 启动 loopback 监听器 → 铸造 token →
// 目标回连 → 回调落库 → 自动生成发现草稿（findings, status=pending）。
// 无 PG 配置时 skip（与其它 db 依赖测试同策略）。
func TestOASTLifecycleEndToEnd(t *testing.T) {
	dsn := pgdb.ResolvePGDSN()
	if dsn == "" {
		t.Skip("ARTEX_PG_DSN is not set; skipping OAST end-to-end test")
	}

	// 独立的 config 文件：开启 oast，绑 loopback 随机端口（127.0.0.1:0）。
	dir := t.TempDir()
	cfg := map[string]any{
		"database": map[string]any{"dsn": dsn},
		"oast": map[string]any{
			"enabled":       true,
			"listen_addr":   "127.0.0.1:0",
			"external_base": "",
		},
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv("POJUN_CONFIG", cfgPath)

	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatalf("new manager: %v", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if m.OAST() == nil {
		t.Fatal("oast enabled in config but Manager.OAST() is nil")
	}
	if got := m.OAST().Addr(); got == "" {
		t.Fatal("oast listener has no address")
	}

	// 建一个任务（token 归属它，草稿的 task_id 引用它）。
	task, err := m.pg.CreateTask("oast e2e", "verify oast", nil, 0, 300)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}

	tok, err := m.OAST().Mint(task.ID, "blind ssrf", time.Hour)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM oast_interactions WHERE token=$1`, tok.Token)
		_, _ = m.pg.Exec(`DELETE FROM oast_tokens WHERE token=$1`, tok.Token)
	})

	// 目标回连（同机模拟）。
	req, err := http.NewRequest(http.MethodGet, tok.CallbackURL+"?probe=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "oast-e2e")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("callback: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("callback status=%d", resp.StatusCode)
	}

	// 有界轮询等回调落库 + 发现草稿生成（禁止短 sleep 断言）。
	var findingID int64
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		items, err := m.pg.ListOASTInteractions(tok.Token, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) > 0 && items[0].FindingID > 0 {
			findingID = items[0].FindingID
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if findingID == 0 {
		t.Fatal("callback recorded but no finding draft was linked")
	}

	f, err := m.pg.GetFinding(findingID)
	if err != nil {
		t.Fatalf("get finding: %v", err)
	}
	if f.TaskID == nil || *f.TaskID != task.ID {
		t.Fatalf("finding task_id=%v want %d", f.TaskID, task.ID)
	}
	if f.Status != pgdb.FindingPending {
		t.Fatalf("finding status=%q want pending (草稿)", f.Status)
	}
	if f.Worker != "oast" || f.Severity != "low" {
		t.Fatalf("finding worker=%q severity=%q", f.Worker, f.Severity)
	}
	for _, want := range []string{tok.Token, "oast-e2e", "命中规则", "来源 IP"} {
		if !strings.Contains(f.Evidence, want) {
			t.Fatalf("finding evidence 缺少 %q: %s", want, f.Evidence)
		}
	}

	// 同一 token 第二次回调复用同一条草稿（防刷屏）。
	resp2, err := http.Get(tok.CallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	deadline = time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		items, _ := m.pg.ListOASTInteractions(tok.Token, 0, 10)
		if len(items) >= 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	items, err := m.pg.ListOASTInteractions(tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) < 2 {
		t.Fatalf("interactions=%d want >=2", len(items))
	}
	if items[1].FindingID != findingID {
		t.Fatalf("second callback finding_id=%d want %d（同一 token 应复用同一条草稿）", items[1].FindingID, findingID)
	}

	// 手动清理草稿（在 manager 关闭前，避免 cleanup 顺序问题）；token 行由
	// 上面注册的 t.Cleanup 在 manager 关闭后尽力清理（失败被忽略，测试库一次性）。
	if _, err := m.pg.DeleteFinding(findingID); err != nil {
		t.Fatalf("delete finding: %v", err)
	}
	// manager 关闭时监听器停掉（Close 幂等，t.Cleanup 里的再次 Close 安全）。
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
}
