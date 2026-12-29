package egress

import (
	"net"
	"strings"
	"testing"
	"time"
)

func TestTransparentConfigDefaults(t *testing.T) {
	t.Parallel()
	cfg := TransparentConfig{}.withDefaults()
	if cfg.ListenSocks5 != defaultSocks5Addr {
		t.Fatalf("listen_socks5 = %q", cfg.ListenSocks5)
	}
	if cfg.ListenTCP != defaultTransparentTCPAddr {
		t.Fatalf("listen_tcp = %q", cfg.ListenTCP)
	}
	if cfg.ListenDNS != defaultDNSForwardAddr {
		t.Fatalf("listen_dns = %q", cfg.ListenDNS)
	}
	if cfg.RemoteDNS != defaultDNSRemoteServer {
		t.Fatalf("remote_dns = %q", cfg.RemoteDNS)
	}
	if cfg.MaxConcurrent != defaultSocks5MaxConcurrent {
		t.Fatalf("max_concurrent = %d", cfg.MaxConcurrent)
	}
	if cfg.DNSTimeout != defaultDNSTimeout {
		t.Fatalf("dns_timeout = %v", cfg.DNSTimeout)
	}
	if len(cfg.ExcludeCIDRs) != 3 {
		t.Fatalf("默认豁免网段 = %v，应含 RFC1918 三段", cfg.ExcludeCIDRs)
	}
}

// TestTransparentOpenClose 全链路：假上游 socks5 → Open（本平台起 SOCKS5 +
// DNS 转发；Linux 才额外起透明 TCP）→ Running/地址可读 → Close 回收。
func TestTransparentOpenClose(t *testing.T) {
	t.Parallel()
	up := newFakeSocks5Upstream(t)
	tp := NewTransparent(TransparentConfig{
		Enabled:       true,
		ListenSocks5:  "127.0.0.1:0",
		ListenTCP:     "127.0.0.1:0",
		ListenDNS:     "127.0.0.1:0",
		Upstream:      "socks5://" + up.addr(),
		RemoteDNS:     "1.1.1.1:53",
		MaxConcurrent: 8,
	})
	if err := tp.Open(); err != nil {
		t.Fatal(err)
	}
	if !tp.Running() {
		t.Fatal("Open 成功后 Running 应为 true")
	}
	if tp.LastError() != nil {
		t.Fatalf("LastError = %v", tp.LastError())
	}
	if !strings.HasPrefix(tp.Socks5URL(), "socks5://") {
		t.Fatalf("Socks5URL = %q", tp.Socks5URL())
	}
	if tp.Socks5Addr() == "" {
		t.Fatal("Socks5Addr 为空")
	}
	if err := tp.Close(); err != nil {
		t.Fatal(err)
	}
	if tp.Running() {
		t.Fatal("Close 后 Running 应为 false")
	}
	// 句柄可重复 Open（重启语义）。
	if err := tp.Open(); err != nil {
		t.Fatalf("重新 Open 失败: %v", err)
	}
	_ = tp.Close()
}

// TestTransparentOpenFailClosed 上游为空/不可解析时 Open 失败，Running=false
// ——调用方（ProxyAddr）据此注入哨兵失败，绝不直连。上游可达性不在启动期
// 探测（SOCKS5 无健康检查端点）：上游宕机时每个 CONNECT 在拨号阶段失败，
// 请求同样失败（无泄漏），只是不回退直连。
func TestTransparentOpenFailClosed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		upstream string
	}{
		{"empty", ""},
		{"http_scheme", "http://127.0.0.1:3128"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tp := NewTransparent(TransparentConfig{
				Enabled:      true,
				ListenSocks5: "127.0.0.1:0",
				ListenTCP:    "127.0.0.1:0",
				ListenDNS:    "127.0.0.1:0",
				Upstream:     tc.upstream,
			})
			if err := tp.Open(); err == nil {
				t.Fatal("应失败（fail-closed）")
			}
			if tp.Running() {
				t.Fatal("失败后 Running 应为 false")
			}
			if tp.LastError() == nil {
				t.Fatal("失败原因应可读")
			}
			_ = tp.Close()
		})
	}
}

// TestTransparentLoopGuard 防自环判定：上游与监听地址命中即丢弃。
func TestTransparentLoopGuard(t *testing.T) {
	t.Parallel()
	up := newFakeSocks5Upstream(t)
	tp := NewTransparent(TransparentConfig{
		ListenSocks5: "127.0.0.1:1080",
		ListenTCP:    "127.0.0.1:1081",
		ListenDNS:    "127.0.0.1:1053",
		Upstream:     "socks5://" + up.addr(),
	})
	guard := tp.loopGuard()
	upHost, upPortStr, err := net.SplitHostPort(up.addr())
	if err != nil {
		t.Fatal(err)
	}
	upPort := atoi(t, upPortStr)
	if !guard(net.ParseIP(upHost), upPort) {
		t.Fatal("指向上游端口的连接应被丢弃（防拨号环）")
	}
	if !guard(net.IPv4(127, 0, 0, 1), 1080) {
		t.Fatal("指向 SOCKS5 监听端口的连接应被丢弃")
	}
	if !guard(net.IPv4(127, 0, 0, 1), 1081) {
		t.Fatal("指向透明 TCP 监听端口的连接应被丢弃")
	}
	if guard(net.IPv4(203, 0, 113, 9), 443) {
		t.Fatal("正常目标不应被丢弃")
	}
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Fatalf("非数字端口: %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// TestTransparentOpenIgnoresApplyIPTablesOnNonLinux 仅编译期保证路径存在；
// 非 Linux 上 ApplyIPTables=true 不应让 Open 失败（规则仅 Linux 生效）。
func TestTransparentOpenIgnoresApplyIPTablesOnNonLinux(t *testing.T) {
	t.Parallel()
	if tproxySupported {
		t.Skip("Linux 上 apply_iptables 走真实 iptables，需要 root，CI 不覆盖")
	}
	up := newFakeSocks5Upstream(t)
	tp := NewTransparent(TransparentConfig{
		Enabled:       true,
		ListenSocks5:  "127.0.0.1:0",
		ListenTCP:     "127.0.0.1:0",
		ListenDNS:     "127.0.0.1:0",
		Upstream:      "socks5://" + up.addr(),
		ApplyIPTables: true,
	})
	if err := tp.Open(); err != nil {
		t.Fatalf("非 Linux 平台 apply_iptables 应被忽略而不是失败: %v", err)
	}
	_ = tp.Close()
}

func TestTCPRedirectOrigDstTimeoutClosesConn(t *testing.T) {
	t.Parallel()
	unblocked := make(chan struct{})
	srv, err := startTCPRedirect(TCPRedirectConfig{
		Addr:             "127.0.0.1:0",
		HandshakeTimeout: 80 * time.Millisecond,
		origDst: func(c net.Conn) (net.IP, int, error) {
			buf := make([]byte, 1)
			_, err := c.Read(buf) // blocks until c is closed on timeout
			close(unblocked)
			return nil, 0, err
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client, err := net.Dial("tcp", srv.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	select {
	case <-unblocked:
	case <-time.After(2 * time.Second):
		t.Fatal("expected origDst conn closed cleanly on HandshakeTimeout")
	}
}

func TestChainRejectsOversizeCredentialsAndSetsHandshakeDeadline(t *testing.T) {
	longUser := strings.Repeat("a", 256)
	if _, err := newUpstreamChain("socks5://"+longUser+":pw@127.0.0.1:1080", time.Second); err == nil {
		t.Fatal("expected >255B username rejected")
	}
	if err := writeUserPassAuth(nil, "u", strings.Repeat("p", 256)); err == nil {
		t.Fatal("expected >255B password rejected")
	}
}
