package server

// 透明代理转发的 ProxyAddr 接线测试：开启且就绪时返回本地 SOCKS5；
// 开启但启动失败时 fail-closed（哨兵），绝不回退直连。

import (
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/Autumn-27/artex/egress"
)

// startFakeSocks5Upstream 起一个最小假上游：完成 greeting/no-auth + CONNECT
// 握手并保持连接（不校验目标，只保证 Open 后的链可用）。
func startFakeSocks5Upstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				if _, err := io.ReadFull(conn, buf[:2]); err != nil || buf[0] != 0x05 {
					return
				}
				if _, err := io.ReadFull(conn, buf[:int(buf[1])]); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, buf[:4]); err != nil {
					return
				}
				switch buf[3] {
				case 0x01:
					if _, err := io.ReadFull(conn, buf[:4]); err != nil {
						return
					}
				case 0x03:
					if _, err := io.ReadFull(conn, buf[:1]); err != nil {
						return
					}
					if _, err := io.ReadFull(conn, buf[:int(buf[0])]); err != nil {
						return
					}
				case 0x04:
					if _, err := io.ReadFull(conn, buf[:16]); err != nil {
						return
					}
				}
				if _, err := io.ReadFull(conn, buf[:2]); err != nil {
					return
				}
				_ = binary.BigEndian.Uint16(buf[:2])
				if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// 透明代理就绪：ProxyAddr 返回本地 SOCKS5 地址（socks5 scheme，兼容
// Go http.Transport 等消费方）。
func TestProxyAddrTransparentRunning(t *testing.T) {
	up := startFakeSocks5Upstream(t)
	tp := egress.NewTransparent(egress.TransparentConfig{
		Enabled:      true,
		ListenSocks5: "127.0.0.1:0",
		ListenTCP:    "127.0.0.1:0",
		ListenDNS:    "127.0.0.1:0",
		Upstream:     "socks5://" + up,
	})
	if err := tp.Open(); err != nil {
		t.Fatal(err)
	}
	defer tp.Close()
	m := &Manager{transparent: tp}
	if got := m.ProxyAddr(); got != tp.Socks5URL() {
		t.Fatalf("ProxyAddr = %q，应为本地 SOCKS5 %q", got, tp.Socks5URL())
	}
}

// 透明代理开启但启动失败：fail-closed 哨兵，绝不直连（身份隐藏优先）。
func TestProxyAddrTransparentFailClosed(t *testing.T) {
	tp := egress.NewTransparent(egress.TransparentConfig{
		Enabled:      true,
		ListenSocks5: "127.0.0.1:0",
		Upstream:     "", // 无上游：Open 必败
	})
	if err := tp.Open(); err == nil {
		t.Fatal("无上游应启动失败")
	}
	defer tp.Close()
	m := &Manager{transparent: tp}
	if got := m.ProxyAddr(); got != strictEgressBlockProxy {
		t.Fatalf("ProxyAddr = %q，应返回严格出口哨兵（fail-closed）", got)
	}
}

// 未启用透明代理：行为不变（回退全局代理等原有分支）。
func TestProxyAddrWithoutTransparentUnchanged(t *testing.T) {
	m := &Manager{globalProxy: "http://10.0.0.1:3128"}
	if got := m.ProxyAddr(); got != "http://10.0.0.1:3128" {
		t.Fatalf("ProxyAddr = %q", got)
	}
}
