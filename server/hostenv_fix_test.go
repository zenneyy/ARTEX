package server

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestHostFixFirstMessage：首条消息必须带齐修复纪律与缺失清单——模型拿到它
// 之后才决定装什么。
func TestHostFixFirstMessage(t *testing.T) {
	msg := hostFixFirstMessage()
	for _, want := range []string{"请诊断并修复", "hostenv_inventory", "hostenv_install", "hostenv_job", "manual"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("first message missing %q:\n%s", want, msg)
		}
	}
}

// TestHostFixConversationIdempotent：全局 hostfix 会话跨打开复用一条线程
// （origin=hostenv、task_id NULL）。
func TestHostFixConversationIdempotent(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	c, err := d.FindOriginConversation(hostFixAgentKey, hostFixOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if c == nil {
		c, err = d.CreateOriginConversation(hostFixAgentKey, "AI 环境修复", nil, hostFixOrigin)
		if err != nil {
			t.Fatal(err)
		}
	}
	// 再查/再建都必须复用同一条。
	got, err := d.FindOriginConversation(hostFixAgentKey, hostFixOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != c.ID {
		t.Fatalf("ensure not idempotent: first=%d got=%v", c.ID, got)
	}
	if got.TaskID != nil {
		t.Fatalf("hostfix conversation must be task-less, got task %d", *got.TaskID)
	}
	if got.Origin != hostFixOrigin {
		t.Fatalf("origin=%q want %q", got.Origin, hostFixOrigin)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(got.ID) })
}
