package egress

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseOriginalDstIPv4(t *testing.T) {
	t.Parallel()

	t.Run("valid", func(t *testing.T) {
		raw := make([]byte, sockaddrInSize)
		binary.NativeEndian.PutUint16(raw[0:2], afInet)
		binary.BigEndian.PutUint16(raw[2:4], 8080)
		raw[4], raw[5], raw[6], raw[7] = 10, 0, 0, 1
		ip, port, err := parseOriginalDstIPv4(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !ip.Equal(net.IPv4(10, 0, 0, 1)) || port != 8080 {
			t.Fatalf("ip=%v port=%d", ip, port)
		}
	})

	t.Run("short_buffer", func(t *testing.T) {
		if _, _, err := parseOriginalDstIPv4(make([]byte, 8)); err == nil {
			t.Fatal("短缓冲应报错")
		}
	})

	t.Run("wrong_family", func(t *testing.T) {
		raw := make([]byte, sockaddrInSize)
		binary.NativeEndian.PutUint16(raw[0:2], 99)
		if _, _, err := parseOriginalDstIPv4(raw); err == nil {
			t.Fatal("错误地址族应报错")
		}
	})

	t.Run("ipv6_family", func(t *testing.T) {
		raw := make([]byte, sockaddrInSize)
		binary.NativeEndian.PutUint16(raw[0:2], 10) // AF_INET6
		if _, _, err := parseOriginalDstIPv4(raw); err != ErrTransparentTCPIPv6Unsupported {
			t.Fatalf("err = %v，应报 IPv6 不支持", err)
		}
	})

	t.Run("zero_port", func(t *testing.T) {
		raw := make([]byte, sockaddrInSize)
		binary.NativeEndian.PutUint16(raw[0:2], afInet)
		raw[4], raw[5], raw[6], raw[7] = 10, 0, 0, 1
		if _, _, err := parseOriginalDstIPv4(raw); err == nil {
			t.Fatal("端口 0 应报错")
		}
	})

	t.Run("unspecified_ip", func(t *testing.T) {
		raw := make([]byte, sockaddrInSize)
		binary.NativeEndian.PutUint16(raw[0:2], afInet)
		binary.BigEndian.PutUint16(raw[2:4], 80)
		if _, _, err := parseOriginalDstIPv4(raw); err == nil {
			t.Fatal("0.0.0.0 应报错")
		}
	})
}

func TestIsSelfRedirect(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		origIP    net.IP
		origPort  int
		localAddr net.Addr
		want      bool
	}{
		{"matching", net.IPv4(127, 0, 0, 1), 1081, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1081}, true},
		{"port_mismatch", net.IPv4(127, 0, 0, 1), 1081, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 8080}, false},
		{"ip_mismatch", net.IPv4(10, 0, 0, 1), 1081, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1081}, false},
		{"nil_origip", nil, 1081, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1081}, false},
		{"zero_port", net.IPv4(127, 0, 0, 1), 0, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}, false},
		{"nil_local", net.IPv4(127, 0, 0, 1), 1081, nil, false},
		{"unspecified_local_ip", net.IPv4(127, 0, 0, 1), 1081, &net.TCPAddr{IP: net.IPv4zero, Port: 1081}, true},
		{"unspecified_local_nil_ip", net.IPv4(127, 0, 0, 1), 1081, &net.TCPAddr{IP: nil, Port: 1081}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isSelfRedirect(tc.origIP, tc.origPort, tc.localAddr); got != tc.want {
				t.Fatalf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestTCPRedirectRelay 端到端：注入假 origDst（模拟 SO_ORIGINAL_DST 还原），
// 验证「客户端裸 TCP → 还原目标 → Dial → 回显」全链路。
func TestTCPRedirectRelay(t *testing.T) {
	t.Parallel()

	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 1024)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						_, _ = conn.Write(buf[:n])
					}
					if err != nil {
						return
					}
				}
			}(c)
		}
	}()
	echoHost, echoPortStr, _ := net.SplitHostPort(echoLn.Addr().String())
	echoPort, _ := net.LookupPort("tcp", echoPortStr)

	var gotTarget string
	dial := func(_ context.Context, target string) (net.Conn, error) {
		gotTarget = target
		return net.Dial("tcp", echoLn.Addr().String())
	}

	srv, err := startTCPRedirect(TCPRedirectConfig{
		Addr:             "127.0.0.1:0",
		HandshakeTimeout: 5 * time.Second,
		DialTimeout:      5 * time.Second,
		IdleTimeout:      10 * time.Second,
		Dial:             dial,
		origDst: func(_ net.Conn) (net.IP, int, error) {
			return net.ParseIP(echoHost), echoPort, nil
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
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	payload := []byte("raw-syn-payload!")
	if _, err := client.Write(payload); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, len(payload))
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != string(payload) {
		t.Fatalf("回显 = %q", echo)
	}
	want := net.JoinHostPort(echoHost, echoPortStr)
	if gotTarget != want {
		t.Fatalf("Dial 收到 %q，应还原出 %q", gotTarget, want)
	}
}

// TestTCPRedirectLoopGuardDrops 还原目标命中 Drop（上游自环）时直接丢弃，
// 不发起任何拨号。
func TestTCPRedirectLoopGuardDrops(t *testing.T) {
	t.Parallel()
	dials := 0
	srv, err := startTCPRedirect(TCPRedirectConfig{
		Addr:             "127.0.0.1:0",
		HandshakeTimeout: 5 * time.Second,
		Dial: func(_ context.Context, target string) (net.Conn, error) {
			dials++
			return nil, net.ErrClosed
		},
		origDst: func(_ net.Conn) (net.IP, int, error) {
			return net.IPv4(203, 0, 113, 9), 7890, nil
		},
		Drop: func(ip net.IP, port int) bool { return true },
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
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("Drop 命中的连接应被关闭")
	}
	if dials != 0 {
		t.Fatalf("Drop 命中后不应拨号，实际 %d 次", dials)
	}
}

// TestTCPRedirectSelfRedirectDrops origDst 指向监听器自身（无 REDIRECT 直连）
// 时丢弃，防环。
func TestTCPRedirectSelfRedirectDrops(t *testing.T) {
	t.Parallel()
	srv, err := startTCPRedirect(TCPRedirectConfig{
		Addr:             "127.0.0.1:0",
		HandshakeTimeout: 5 * time.Second,
		origDst: func(c net.Conn) (net.IP, int, error) {
			ta := c.LocalAddr().(*net.TCPAddr)
			return ta.IP, ta.Port, nil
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
	_ = client.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 1)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("自指向连接应被丢弃")
	}
}
