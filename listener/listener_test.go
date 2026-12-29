package listener

import (
	"crypto/tls"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/config"
)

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

// 全生命周期：起监听 → 回连（发送 banner）→ 会话捕获 → 停止。
func TestListenerCatchAndCapture(t *testing.T) {
	m := NewManager()
	if _, err := m.Start("probe", 0); err == nil {
		t.Fatal("端口 0 应被拒绝")
	}
	if _, err := m.Start("test1", 18443); err != nil {
		t.Fatal(err)
	}

	// 回连方：连上并发送 banner，保持连接。
	c, err := net.Dial("tcp", "127.0.0.1:18443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("uid=0(root) gid=0(root)\r\n")); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	var sessions []Session
	for time.Now().Before(deadline) {
		sessions, _ = m.Get("test1")
		if len(sessions) > 0 && sessions[0].Preview != "" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if len(sessions) != 1 {
		t.Fatalf("sessions=%d，应为 1", len(sessions))
	}
	if !strings.Contains(sessions[0].Preview, "uid=0(root)") {
		t.Fatalf("preview=%q，应含 banner", sessions[0].Preview)
	}
	if sessions[0].Classification != "unix_shell" {
		t.Fatalf("classification=%q，应为 unix_shell", sessions[0].Classification)
	}
	if !sessions[0].Open {
		t.Fatal("连接仍打开时 Open 应为 true")
	}

	// 同名重复启动应拒绝。
	if _, err := m.Start("test1", 18446); err == nil {
		t.Fatal("同名监听器应被拒绝")
	}

	final, err := m.Stop("test1")
	if err != nil {
		t.Fatal(err)
	}
	if len(final) != 1 {
		t.Fatalf("最终快照 sessions=%d", len(final))
	}
	if _, ok := m.Get("test1"); ok {
		t.Fatal("停止后 Get 应返回 false")
	}
	if _, err := net.DialTimeout("tcp", "127.0.0.1:18443", time.Second); err == nil {
		t.Fatal("停止后端口应已关闭")
	}
}

// 校验：名字/端口越界拒绝。
func TestListenerValidation(t *testing.T) {
	m := NewManager()
	if _, err := m.Start("", 12345); err == nil {
		t.Fatal("空名字应被拒绝")
	}
	if _, err := m.Start("bad name!", 12345); err == nil {
		t.Fatal("非法字符应被拒绝")
	}
	if _, err := m.Start("low", 80); err == nil {
		t.Fatal("低端口应被拒绝")
	}
	if _, err := m.Start("ok", 65536); err == nil {
		t.Fatal("超范围端口应被拒绝")
	}
}

func TestListenerConfigBindHostMinPortOutputLimitAndHooks(t *testing.T) {
	prev := config.Snapshot().Config.Listener
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.Listener = prev
		})
	})
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.Listener = config.ListenerConfig{
			BindHost:           "127.0.0.1",
			MinPort:            1,
			MaxPort:            65535,
			DefaultOutputLimit: 10,
		}
	})

	// Explicit MinPort=1 allows validating port < 1024 at range-check stage
	// (we test range acceptance even if unprivileged bind fails with permission denied).
	m := NewManager()
	var started, stopped, opened, closed atomic.Int32
	m.SetHooks(PersistenceHooks{
		OnListenerStart: func(l ListenerInfo) { started.Add(1) },
		OnListenerStop:  func(l ListenerInfo, s []Session) { stopped.Add(1) },
		OnSessionOpen:   func(l ListenerInfo, s Session) { opened.Add(1) },
		OnSessionClose:  func(l ListenerInfo, s Session) { closed.Add(1) },
	})
	asyncCh := make(chan Session, 1)
	m.SetOnSessionOpen(func(name string, taskID int64, s Session) {
		if name == "cfg-listener" && taskID == 99 {
			select {
			case asyncCh <- s:
			default:
			}
		}
	})

	if _, err := m.Start("low-range", 80); err != nil && strings.Contains(err.Error(), "端口须在") {
		t.Fatalf("explicit MinPort=1 should allow port 80 past validation, got: %v", err)
	} else if err == nil {
		_, _ = m.Stop("low-range")
	}

	port := freeTCPPort(t)
	l, err := m.StartWithOptions(StartOptions{
		Name:   "cfg-listener",
		Port:   port,
		TaskID: 99,
	})
	if err != nil {
		t.Fatal(err)
	}
	if l.BindHost != "127.0.0.1" || l.TaskID != 99 || l.OutputLimit != 10 {
		t.Fatalf("unexpected listener config wiring: %+v", l)
	}

	c, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", "0")[:0]+l.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	// Send 12 bytes of multi-byte UTF-8 ("你好世界" = 12 bytes). With OutputLimit=10,
	// rune-safe truncation must trim at 9 bytes ("你好世") without splitting "界".
	if _, err := c.Write([]byte("你好世界")); err != nil {
		t.Fatal(err)
	}

	select {
	case s := <-asyncCh:
		if s.ID == "" {
			t.Fatal("async OnSessionOpen received empty session ID")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for async OnSessionOpen callback")
	}

	deadline := time.Now().Add(2 * time.Second)
	var snap []Session
	for time.Now().Before(deadline) {
		snap, _ = m.Get("cfg-listener")
		if len(snap) == 1 && snap[0].BytesIn == 12 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(snap) != 1 || snap[0].BytesIn != 12 {
		t.Fatalf("expected 12 bytes captured, got %+v", snap)
	}
	if !utf8.ValidString(snap[0].Preview) || snap[0].Preview != "你好世" {
		t.Fatalf("expected rune-safe preview \"你好世\", got %q", snap[0].Preview)
	}
	_ = c.Close()

	final, err := m.Stop("cfg-listener")
	if err != nil {
		t.Fatal(err)
	}
	if len(final) != 1 {
		t.Fatalf("expected 1 session on stop, got %d", len(final))
	}
	if started.Load() != 1 || stopped.Load() != 1 || opened.Load() != 1 || closed.Load() != 1 {
		t.Fatalf("unexpected hook counts start=%d stop=%d open=%d close=%d",
			started.Load(), stopped.Load(), opened.Load(), closed.Load())
	}
}

func TestListenerTLSAndBannerClassification(t *testing.T) {
	m := NewManager()
	port := freeTCPPort(t)
	l, err := m.StartWithOptions(StartOptions{
		Name:     "tls-listener",
		BindHost: "127.0.0.1",
		Port:     port,
		TLS:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !l.TLS {
		t.Fatal("expected l.TLS == true")
	}

	conn, err := tls.Dial("tcp", l.ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte("GET /healthz HTTP/1.1\r\nHost: test\r\n\r\n")); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(2 * time.Second)
	var snap []Session
	for time.Now().Before(deadline) {
		snap, _ = m.Get("tls-listener")
		if len(snap) == 1 && snap[0].Preview != "" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	_ = conn.Close()
	if len(snap) != 1 || !snap[0].TLS || snap[0].Classification != "http" {
		t.Fatalf("expected TLS HTTP classified session, got %+v", snap)
	}

	// Concurrent Start calls for the same name must race safely without holding m.mu across net.Listen.
	port2 := freeTCPPort(t)
	var wg sync.WaitGroup
	var okCount atomic.Int32
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := m.Start("race-name", port2); err == nil {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 1 {
		t.Fatalf("expected exactly 1 Start to succeed for same name, got %d", okCount.Load())
	}
	if _, err := m.Stop("race-name"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Stop("tls-listener"); err != nil {
		t.Fatal(err)
	}

	if got := ClassifyBannerBytes([]byte{0x16, 0x03, 0x01, 0x00, 0x05}); got != "tls_client_hello" {
		t.Fatalf("expected tls_client_hello, got %q", got)
	}
	if got := ClassifyBannerBytes([]byte("SSH-2.0-OpenSSH_9.6\r\n")); got != "ssh" {
		t.Fatalf("expected ssh, got %q", got)
	}
	if got := ClassifyBannerBytes([]byte("Microsoft Windows [Version 10.0.22631]\r\nC:\\Users\\admin>")); got != "windows_shell" {
		t.Fatalf("expected windows_shell, got %q", got)
	}
}
