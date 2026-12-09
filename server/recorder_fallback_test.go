package server

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/traffic"
)

// 录制端口被占用时必须换一个端口：旧实现会让录制代理直接启动失败，而工具仍被
// 指向 ProxyAddr，所有目标请求 connection refused 且没有流量。
func TestChooseRecorderAddrSkipsBusyPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busy := ln.Addr().(*net.TCPAddr).Port
	got := chooseRecorderAddr(fmt.Sprintf("127.0.0.1:%d", busy))
	if got == fmt.Sprintf("127.0.0.1:%d", busy) {
		t.Fatalf("chooseRecorderAddr kept the busy port %s", got)
	}
	host, _, err := net.SplitHostPort(got)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("unexpected addr %q (%v)", got, err)
	}
}

func TestSameProxyEndpoint(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"http://127.0.0.1:8788", "http://127.0.0.1:8788", true},
		{"127.0.0.1:8788", "http://127.0.0.1:8788", true},
		{"http://localhost:8788", "http://127.0.0.1:8788", true},
		{"http://user:pass@127.0.0.1:8788", "http://127.0.0.1:8788", true},
		{"http://127.0.0.1:8789", "http://127.0.0.1:8788", false},
		{"http://10.0.0.1:8788", "http://127.0.0.1:8788", false},
		{"", "http://127.0.0.1:8788", false},
		{"http://[::1]:8788", "http://127.0.0.1:8788", true},
	}
	for _, c := range cases {
		if got := sameProxyEndpoint(c.a, c.b); got != c.want {
			t.Errorf("sameProxyEndpoint(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

// 录制代理启动失败时，出口必须回退池/全局（而不是继续指向没人监听的 ProxyAddr）。
func TestProxyAddrFallsBackWhenRecorderDown(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic unavailable (%v)", err)
	}
	t.Cleanup(func() { tr.Close() })
	m := &Manager{trafficOn: true, traffic: tr, globalProxy: "127.0.0.1:7897"}
	m.recorderDown.Store(true)
	if got := m.ProxyAddr(); got != "127.0.0.1:7897" {
		t.Fatalf("recorder down should fall back to global, got %q", got)
	}
	if m.RecorderReady() {
		t.Fatal("recorder should not be ready when marked down")
	}
}

// 录制不可用、没有池/全局出口且严格模式开启：必须失败关闭（哨兵地址），不能直连。
func TestProxyAddrRecorderDownStrictBlocksWithoutExit(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic unavailable (%v)", err)
	}
	t.Cleanup(func() { tr.Close() })
	tr.SetStrictEgress(true)
	m := &Manager{trafficOn: true, traffic: tr}
	m.recorderDown.Store(true)
	if got := m.ProxyAddr(); got != strictEgressBlockProxy {
		t.Fatalf("strict + recorder down + no exit should block, got %q", got)
	}
}

// 录制不可用但配置了全局代理时，严格模式允许走全局代理（不泄漏真实 IP）。
func TestProxyAddrRecorderDownStrictUsesGlobal(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic unavailable (%v)", err)
	}
	t.Cleanup(func() { tr.Close() })
	tr.SetStrictEgress(true)
	m := &Manager{trafficOn: true, traffic: tr, globalProxy: "127.0.0.1:7897"}
	m.recorderDown.Store(true)
	if got := m.ProxyAddr(); got != "127.0.0.1:7897" {
		t.Fatalf("strict should use configured global proxy, got %q", got)
	}
}

// 录制代理正常时 ProxyAddr 行为不变：仍然返回录制地址（默认行为零变化）。
func TestProxyAddrRecorderHealthyUnchanged(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic unavailable (%v)", err)
	}
	t.Cleanup(func() { tr.Close() })
	m := &Manager{trafficOn: true, traffic: tr}
	if got := m.ProxyAddr(); got != tr.ProxyAddr() {
		t.Fatalf("healthy recorder should keep ProxyAddr, got %q want %q", got, tr.ProxyAddr())
	}
	if !m.RecorderReady() {
		t.Fatal("recorder should be ready by default")
	}
	if !strings.HasPrefix(m.RecorderAddr(), "http://127.0.0.1:") {
		t.Fatalf("RecorderAddr unexpected: %q", m.RecorderAddr())
	}
}

// 代理池条目/全局代理指向录制代理自身必须被判为回环。
func TestProxyLoopsToRecorder(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic unavailable (%v)", err)
	}
	t.Cleanup(func() { tr.Close() })
	m := &Manager{trafficOn: true, traffic: tr}
	s := &Server{m: m}
	rec := m.RecorderAddr()
	hostPort := strings.TrimPrefix(rec, "http://")
	if !s.proxyLoopsToRecorder(rec) || !s.proxyLoopsToRecorder(hostPort) {
		t.Fatalf("recorder addr %q / %q should be detected as loop", rec, hostPort)
	}
	if s.proxyLoopsToRecorder("http://127.0.0.1:9") {
		t.Fatal("unrelated proxy must not be flagged as loop")
	}
}
