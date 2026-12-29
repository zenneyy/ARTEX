package egress

// SSH 跳板（v0.7.1）：用一台已授权的主机做 SOCKS5 出口。
//
// 做法：x/crypto/ssh 连上跳板机 → 本地监听 127.0.0.1:随机端口 → 实现最小
// SOCKS5 服务 → 每个 CONNECT 经 ssh.Client.Dial 转发。这样扫描器/worker 只要把
// 代理指向 127.0.0.1:port，流量就从跳板机出去，不需要在跳板上装任何东西。
//
// 边界：只接受显式配置的跳板；不保存明文密钥（密钥在凭据保险库）；监听仅回环。

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
)

type Provider struct {
	ID                    int64  `json:"id"`
	Name                  string `json:"name"`
	Host                  string `json:"host"`
	Port                  int    `json:"port"`
	User                  string `json:"user"`
	CredentialID          int64  `json:"credential_id,omitempty"`
	HostKeyFingerprint    string `json:"host_key_fingerprint,omitempty"`
	KnownHostsPath        string `json:"known_hosts_path,omitempty"`
	InsecureIgnoreHostKey bool   `json:"insecure_ignore_host_key,omitempty"`
}

type running struct {
	provider Provider
	ln       net.Listener
	client   *ssh.Client
	addr     string
	started  time.Time
	wg       sync.WaitGroup
}

type Manager struct {
	mu      sync.Mutex
	running map[int64]*running
}

func NewManager() *Manager { return &Manager{running: map[int64]*running{}} }

type Auth struct {
	Password   string
	PrivateKey string
}

// Start 建立 SSH 连接并在本地起 SOCKS5；返回本地代理地址（socks5://127.0.0.1:port）。
func (m *Manager) Start(ctx context.Context, p Provider, a Auth) (string, error) {
	if p.Host == "" || p.Port <= 0 || p.User == "" {
		return "", errors.New("跳板 host/port/user 必填")
	}
	var methods []ssh.AuthMethod
	if a.PrivateKey != "" {
		config.RegisterSecret(a.PrivateKey)
		signer, err := ssh.ParsePrivateKey([]byte(a.PrivateKey))
		if err != nil {
			return "", fmt.Errorf("私钥解析失败: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if a.Password != "" {
		config.RegisterSecret(a.Password)
		methods = append(methods, ssh.Password(a.Password))
	}
	if len(methods) == 0 {
		return "", errors.New("缺少密码或私钥")
	}
	hostKeyCB, err := resolveHostKeyCallback(p)
	if err != nil {
		return "", err
	}
	cfg := &ssh.ClientConfig{
		User:            p.User,
		Auth:            methods,
		HostKeyCallback: hostKeyCB,
		Timeout:         10 * time.Second,
	}
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := sandbox.SSRFProtectedDialContext(false, 8787, 5432)(dialCtx, "tcp", net.JoinHostPort(p.Host, strconv.Itoa(p.Port)))
	if err != nil {
		return "", fmt.Errorf("连接跳板失败: %w", err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, net.JoinHostPort(p.Host, strconv.Itoa(p.Port)), cfg)
	if err != nil {
		_ = conn.Close()
		return "", fmt.Errorf("SSH 握手失败: %w", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = client.Close()
		return "", err
	}
	r := &running{provider: p, ln: ln, client: client, addr: ln.Addr().String(), started: time.Now()}
	m.mu.Lock()
	old := m.running[p.ID]
	m.running[p.ID] = r
	m.mu.Unlock()
	if old != nil {
		_ = old.ln.Close()
		_ = old.client.Close()
		old.wg.Wait()
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		m.serve(r)
	}()
	return "socks5://" + r.addr, nil
}

func resolveHostKeyCallback(p Provider) (ssh.HostKeyCallback, error) {
	if fp := strings.TrimSpace(p.HostKeyFingerprint); fp != "" {
		return func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if subtle.ConstantTimeCompare([]byte(got), []byte(fp)) == 1 {
				return nil
			}
			sum := sha256.Sum256(key.Marshal())
			hexSum := hex.EncodeToString(sum[:])
			norm := strings.ToLower(strings.TrimPrefix(fp, "sha256:"))
			if len(norm) == len(hexSum) && subtle.ConstantTimeCompare([]byte(hexSum), []byte(norm)) == 1 {
				return nil
			}
			return fmt.Errorf("SSH 主机指纹不匹配: got %s", got)
		}, nil
	}
	if kh := strings.TrimSpace(p.KnownHostsPath); kh != "" {
		cb, err := knownhosts.New(kh)
		if err != nil {
			return nil, fmt.Errorf("加载 known_hosts 失败: %w", err)
		}
		return cb, nil
	}
	if p.InsecureIgnoreHostKey {
		log.Printf("[egress] WARNING: SSH jump %s:%d running with InsecureIgnoreHostKey opt-in", p.Host, p.Port)
		return ssh.InsecureIgnoreHostKey(), nil
	}
	return nil, errors.New("SSH 跳板必须配置 HostKeyFingerprint 或 KnownHostsPath（除非显式设置 InsecureIgnoreHostKey）")
}

func (m *Manager) Stop(id int64) bool {
	m.mu.Lock()
	r := m.running[id]
	delete(m.running, id)
	m.mu.Unlock()
	if r == nil {
		return false
	}
	_ = r.ln.Close()
	_ = r.client.Close()
	r.wg.Wait()
	return true
}

// Close stops all active SSH jump tunnels and waits for their goroutines to exit.
func (m *Manager) Close() error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	all := make([]*running, 0, len(m.running))
	for id, r := range m.running {
		all = append(all, r)
		delete(m.running, id)
	}
	m.mu.Unlock()
	for _, r := range all {
		_ = r.ln.Close()
		_ = r.client.Close()
	}
	for _, r := range all {
		r.wg.Wait()
	}
	return nil
}

func (m *Manager) Status(id int64) (addr string, since time.Time, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r := m.running[id]
	if r == nil {
		return "", time.Time{}, false
	}
	return "socks5://" + r.addr, r.started, true
}

func (m *Manager) serve(r *running) {
	sem := make(chan struct{}, 256)
	for {
		c, err := r.ln.Accept()
		if err != nil {
			return
		}
		select {
		case sem <- struct{}{}:
		default:
			_ = c.Close()
			continue
		}
		r.wg.Add(1)
		go func(conn net.Conn) {
			defer r.wg.Done()
			defer func() { <-sem }()
			handleSOCKS(conn, r.client.Dial)
		}(c)
	}
}

// handleSOCKS 是最小 SOCKS5（仅 RFC 1928 NO-AUTH、CONNECT、IPv4/域名/IPv6）。
func handleSOCKS(c net.Conn, dial func(network, addr string) (net.Conn, error)) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	buf := make([]byte, 512)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	if buf[0] != 0x05 || buf[1] == 0 {
		return
	}
	n := int(buf[1])
	if _, err := io.ReadFull(c, buf[:n]); err != nil {
		return
	}
	hasNoAuth := false
	for _, method := range buf[:n] {
		if method == socks5AuthNone {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = c.Write([]byte{0x05, socks5AuthNoAccept})
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
		return
	}
	if _, err := io.ReadFull(c, buf[:4]); err != nil {
		return
	}
	if buf[0] != 0x05 || buf[2] != 0x00 {
		return
	}
	if buf[1] != 0x01 { // CONNECT only
		_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	var host string
	switch buf[3] {
	case 0x01:
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case 0x03:
		if _, err := io.ReadFull(c, buf[:1]); err != nil {
			return
		}
		l := int(buf[0])
		if l == 0 {
			return
		}
		if _, err := io.ReadFull(c, buf[:l]); err != nil {
			return
		}
		host = string(buf[:l])
	case 0x04:
		if _, err := io.ReadFull(c, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	default:
		return
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(buf[:2]))
	if port <= 0 || port > 65535 {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	up, err := dial("tcp", target)
	if err != nil {
		log.Printf("[egress] ssh jump dial %s: %v", target, err)
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_ = c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	relayBidirectional(c, up, defaultSocks5IdleTimeout)
}
