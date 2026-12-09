//go:build linux

package egress

import (
	"net"
	"testing"
	"time"
)

// TestOriginalDstIPv4ClosedConnFails 已关闭的连接上 getsockopt 必然失败
// （EBADF），验证 Linux 实现确实走内核路径并正确返回错误。
// 注意：真实 REDIRECT 语义（内核改写 conntrack 后 SO_ORIGINAL_DST 返回原始
// 目标）需要 root + iptables，CI 不覆盖——正确性以代码审阅与真机自测为准
// （见 docs/透明代理转发.md 的自测章节）。
func TestOriginalDstIPv4ClosedConnFails(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			done <- c
		} else {
			close(done)
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	var server net.Conn
	select {
	case server = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("accept 超时")
	}
	if server == nil {
		t.Fatal("accept 失败")
	}
	_ = server.Close()
	if _, _, err := originalDstIPv4(server); err == nil {
		t.Fatal("已关闭连接上 SO_ORIGINAL_DST 应报错")
	}
}
