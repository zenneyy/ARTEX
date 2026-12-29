package egress

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// SOCKS5 CONNECT 握手 + 双向转发（用本地 echo 服务代替 SSH 跳板）。
func TestSOCKSCONNECTForwards(t *testing.T) {
	// echo 目标
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		for {
			c, err := target.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { _, _ = io.Copy(c, c); _ = c.Close() }(c)
		}
	}()

	// SOCKS 服务
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		handleSOCKS(c, func(network, addr string) (net.Conn, error) { return net.Dial(network, addr) })
	}()

	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	// greeting
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil || reply[0] != 0x05 || reply[1] != 0x00 {
		t.Fatalf("greeting 失败: %v %v", reply, err)
	}
	// CONNECT 到 echo
	host, portStr, _ := net.SplitHostPort(target.Addr().String())
	port, _ := strconv.Atoi(portStr)
	req := []byte{0x05, 0x01, 0x00, 0x01}
	ip := net.ParseIP(host).To4()
	req = append(req, ip...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 10)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("connect 回复失败: %v", err)
	}
	if resp[1] != 0x00 {
		t.Fatalf("connect 被拒: %v", resp)
	}
	// echo
	msg := []byte("hello-socks")
	if _, err := c.Write(msg); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != string(msg) {
		t.Fatalf("转发失败: %q %v", got, err)
	}
}

func TestResolveHostKeyCallbackAndRejectsUnconfigured(t *testing.T) {
	if _, err := resolveHostKeyCallback(Provider{Host: "1.2.3.4", Port: 22, User: "u"}); err == nil {
		t.Fatal("expected error when neither fingerprint, known_hosts, nor InsecureIgnoreHostKey is set")
	}
	if _, err := resolveHostKeyCallback(Provider{Host: "1.2.3.4", Port: 22, User: "u", InsecureIgnoreHostKey: true}); err != nil {
		t.Fatalf("expected opt-in InsecureIgnoreHostKey to succeed: %v", err)
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	fp := ssh.FingerprintSHA256(pub)
	cb, err := resolveHostKeyCallback(Provider{Host: "1.2.3.4", Port: 22, User: "u", HostKeyFingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	if err := cb("1.2.3.4:22", &net.TCPAddr{}, pub); err != nil {
		t.Fatalf("expected matching fingerprint to pass: %v", err)
	}

	priv2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pub2, _ := ssh.NewPublicKey(&priv2.PublicKey)
	if err := cb("1.2.3.4:22", &net.TCPAddr{}, pub2); err == nil {
		t.Fatal("expected mismatched host key to fail")
	}
}

func TestHandleSOCKSRejectsUnsupportedAuthMethod(t *testing.T) {
	s, c := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handleSOCKS(s, func(network, addr string) (net.Conn, error) {
			return nil, context.DeadlineExceeded
		})
	}()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	// Offer only user/pass (0x02), not no-auth (0x00).
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		t.Fatal(err)
	}
	if reply[0] != 0x05 || reply[1] != socks5AuthNoAccept {
		t.Fatalf("expected 0x05 0xFF when no-auth not offered, got %v", reply)
	}
	_ = c.Close()
	<-done
}

func TestSSHJumpManagerCloseAndBlockedPorts(t *testing.T) {
	m := NewManager()
	_, err := m.Start(context.Background(), Provider{
		ID:                    1,
		Host:                  "127.0.0.1",
		Port:                  8787,
		User:                  "u",
		InsecureIgnoreHostKey: true,
	}, Auth{Password: "pw"})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "blocked") {
		t.Fatalf("expected control port 8787 blocked by SSRF dialer, got %v", err)
	}
	if err := m.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
