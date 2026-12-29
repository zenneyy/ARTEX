package server

// Pure-Go C2 egress relay manager: supports direct interface detection, manual
// forwarding display, and SSH reverse tunnels built directly over
// golang.org/x/crypto/ssh (zero ssh/sshpass subprocess spawning inside the control plane).

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/Autumn-27/artex/config"
	pgdb "github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func netInterfaceAddrs(name string) ([]string, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out, nil
}

func netDialUDP(target string) (*net.UDPConn, error) {
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, err
	}
	return net.DialUDP("udp", nil, raddr)
}

const (
	settingC2RelayMode            = "c2_relay_mode"
	settingC2RelayHost            = "c2_relay_host"
	settingC2RelaySSH             = "c2_relay_ssh"
	settingC2RelayPass            = "c2_relay_pass"
	settingC2RelayKey             = "c2_relay_key"
	settingC2RelayIface           = "c2_relay_iface"
	settingC2RelayHostKeyFP       = "c2_relay_host_key_fp"
	settingC2RelayKnownHosts      = "c2_relay_known_hosts"
	settingC2RelayInsecureHostKey = "c2_relay_insecure_host_key"
)

type ConnectBack struct {
	Mode  string `json:"mode"`
	LHOST string `json:"lhost"`
	LPORT int    `json:"lport"`
	Via   string `json:"via,omitempty"`
}

type c2RelayCfg struct {
	Mode            string
	Host            string
	SSH             string
	Pass            string
	Key             string
	Iface           string
	HostKeyFP       string
	KnownHosts      string
	InsecureHostKey bool
}

func (s *Server) c2RelayConfig() c2RelayCfg {
	cfg := c2RelayCfg{Mode: "direct"}
	if s.m == nil || s.m.pg == nil {
		return cfg
	}
	if v, _, _ := s.m.pg.GetSetting(settingC2RelayMode); strings.TrimSpace(v) != "" {
		cfg.Mode = strings.TrimSpace(v)
	}
	cfg.Host, _, _ = s.m.pg.GetSetting(settingC2RelayHost)
	cfg.SSH, _, _ = s.m.pg.GetSetting(settingC2RelaySSH)
	cfg.Pass, _, _ = s.m.pg.GetSetting(settingC2RelayPass)
	if cfg.Pass != "" {
		config.RegisterSecret(cfg.Pass)
	}
	cfg.Key, _, _ = s.m.pg.GetSetting(settingC2RelayKey)
	cfg.Iface, _, _ = s.m.pg.GetSetting(settingC2RelayIface)
	cfg.HostKeyFP, _, _ = s.m.pg.GetSetting(settingC2RelayHostKeyFP)
	cfg.KnownHosts, _, _ = s.m.pg.GetSetting(settingC2RelayKnownHosts)
	cfg.InsecureHostKey = s.m.pg.GetBool(settingC2RelayInsecureHostKey, false)
	return cfg
}

func (s *Server) ResolveConnectBack(listenerPort int) ConnectBack {
	cfg := s.c2RelayConfig()
	switch strings.TrimSpace(cfg.Mode) {
	case "ssh", "manual":
		if strings.TrimSpace(cfg.Host) != "" {
			return ConnectBack{Mode: cfg.Mode, LHOST: strings.TrimSpace(cfg.Host), LPORT: listenerPort,
				Via: "中转 " + strings.TrimSpace(cfg.Host)}
		}
	}
	return ConnectBack{Mode: "direct", LHOST: s.localIPFor(cfg.Iface), LPORT: listenerPort}
}

func (s *Server) localIPFor(iface string) string {
	if strings.TrimSpace(iface) != "" {
		if addrs, err := netInterfaceAddrs(iface); err == nil {
			for _, a := range addrs {
				if ip := strings.Split(a, "/")[0]; ip != "" && ip != "127.0.0.1" {
					return ip
				}
			}
		}
	}
	c, err := netDialUDP("8.8.8.8:80")
	if err == nil {
		defer func() { _ = c.Close() }()
		if addr := c.LocalAddr().String(); strings.Contains(addr, ":") {
			if ip := strings.Split(addr, ":")[0]; ip != "" {
				return ip
			}
		}
	}
	return "127.0.0.1"
}

type relayTunnelEntry struct {
	port   int
	client *ssh.Client
	ln     net.Listener
	cancel context.CancelFunc
}

type relayTunnels struct {
	mu     sync.Mutex
	byName map[string]*relayTunnelEntry
}

var relayTunnelMgr = &relayTunnels{byName: map[string]*relayTunnelEntry{}}

func parseRelaySSHTarget(raw string) (user, host string, port int, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, " \t\r\n/\\") {
		return "", "", 0, errors.New("c2_relay_ssh 格式必须为 user@host[:port]")
	}
	at := strings.IndexByte(raw, '@')
	if at <= 0 || at >= len(raw)-1 {
		return "", "", 0, errors.New("c2_relay_ssh 缺少 user@host")
	}
	user = strings.TrimSpace(raw[:at])
	hostPort := strings.TrimSpace(raw[at+1:])
	if user == "" || hostPort == "" {
		return "", "", 0, errors.New("c2_relay_ssh 缺少 user 或 host")
	}
	port = 22
	if h, pStr, splitErr := net.SplitHostPort(hostPort); splitErr == nil {
		host = h
		p, perr := strconv.Atoi(pStr)
		if perr != nil || p <= 0 || p > 65535 {
			return "", "", 0, fmt.Errorf("无效 SSH 端口 %q", pStr)
		}
		port = p
	} else {
		host = strings.Trim(hostPort, "[]")
	}
	if host == "" {
		return "", "", 0, errors.New("c2_relay_ssh 主机名不能为空")
	}
	return user, host, port, nil
}

func (s *Server) buildRelaySSHConfig(user string, cfg c2RelayCfg) (*ssh.ClientConfig, error) {
	var methods []ssh.AuthMethod
	if keyVal := strings.TrimSpace(cfg.Key); keyVal != "" {
		var data []byte
		if strings.Contains(keyVal, "-----BEGIN ") {
			data = []byte(keyVal)
		} else {
			clean := filepath.Clean(keyVal)
			readData, err := os.ReadFile(clean)
			if err != nil {
				return nil, fmt.Errorf("读取 SSH 私钥失败: %w", err)
			}
			data = readData
		}
		config.RegisterSecret(string(data))
		signer, err := ssh.ParsePrivateKey(data)
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if pass := strings.TrimSpace(cfg.Pass); pass != "" {
		config.RegisterSecret(pass)
		methods = append(methods, ssh.Password(pass))
	}
	if len(methods) == 0 {
		return nil, errors.New("SSH 中继需要配置私钥或密码")
	}
	hostKeyCB, err := resolveRelayHostKeyCallback(cfg)
	if err != nil {
		return nil, err
	}
	return &ssh.ClientConfig{
		User:            user,
		Auth:            methods,
		HostKeyCallback: hostKeyCB,
		Timeout:         10 * time.Second,
	}, nil
}

func resolveRelayHostKeyCallback(cfg c2RelayCfg) (ssh.HostKeyCallback, error) {
	if fp := strings.TrimSpace(cfg.HostKeyFP); fp != "" {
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
			return fmt.Errorf("SSH 中继主机指纹不匹配: got %s", got)
		}, nil
	}
	if kh := strings.TrimSpace(cfg.KnownHosts); kh != "" {
		cb, err := knownhosts.New(kh)
		if err != nil {
			return nil, fmt.Errorf("加载 c2_relay_known_hosts 失败: %w", err)
		}
		return cb, nil
	}
	if cfg.InsecureHostKey {
		log.Printf("[c2] WARNING: SSH relay running with insecure_host_key opt-in")
		return ssh.InsecureIgnoreHostKey(), nil
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		defaultKH := filepath.Join(home, ".ssh", "known_hosts")
		if info, statErr := os.Stat(defaultKH); statErr == nil && !info.IsDir() {
			if cb, khErr := knownhosts.New(defaultKH); khErr == nil {
				return cb, nil
			}
		}
	}
	return nil, errors.New("SSH 中继必须配置 host_key_fingerprint 或 known_hosts_path（或显式启用 insecure_host_key）")
}

func (s *Server) openPureGoRelaySession(ctx context.Context, user, host string, sshPort, forwardPort int, sshCfg *ssh.ClientConfig) (*ssh.Client, net.Listener, error) {
	targetAddr := net.JoinHostPort(host, strconv.Itoa(sshPort))
	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := sandbox.SSRFProtectedDialContext(false, s.controlPorts...)(dialCtx, "tcp", targetAddr)
	if err != nil {
		return nil, nil, fmt.Errorf("连接 SSH 中继失败: %w", err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, targetAddr, sshCfg)
	if err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("SSH 握手失败: %w", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	ln, err := client.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", forwardPort))
	if err != nil {
		_ = client.Close()
		return nil, nil, fmt.Errorf("SSH 远端端口转发 :%d 失败: %w", forwardPort, err)
	}
	return client, ln, nil
}

const relayCopyIdleTimeout = 5 * time.Minute

type idleDeadlineConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleDeadlineConn) Read(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.Conn.SetReadDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Read(p)
}

func (c *idleDeadlineConn) Write(p []byte) (int, error) {
	if c.idle > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.idle))
	}
	return c.Conn.Write(p)
}

func serveRelayForwarding(ctx context.Context, client *ssh.Client, ln net.Listener, localPort int) error {
	localTarget := fmt.Sprintf("127.0.0.1:%d", localPort)
	keepAliveStop := make(chan struct{})
	defer close(keepAliveStop)
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = ln.Close()
				return
			case <-keepAliveStop:
				return
			case <-ticker.C:
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				if err != nil {
					_ = ln.Close()
					return
				}
			}
		}
	}()

	for {
		remoteConn, err := ln.Accept()
		if err != nil {
			return err
		}
		go func(rc net.Conn) {
			defer func() { _ = rc.Close() }()
			lc, err := net.DialTimeout("tcp", localTarget, 10*time.Second)
			if err != nil {
				return
			}
			defer func() { _ = lc.Close() }()
			rcWrap := &idleDeadlineConn{Conn: rc, idle: relayCopyIdleTimeout}
			lcWrap := &idleDeadlineConn{Conn: lc, idle: relayCopyIdleTimeout}
			var wg sync.WaitGroup
			wg.Add(2)
			go func() { defer wg.Done(); _, _ = io.Copy(lcWrap, rcWrap) }()
			go func() { defer wg.Done(); _, _ = io.Copy(rcWrap, lcWrap) }()
			wg.Wait()
		}(remoteConn)
	}
}

func (s *Server) startRelayTunnel(name string, port int) error {
	cfg := s.c2RelayConfig()
	user, host, sshPort, err := parseRelaySSHTarget(cfg.SSH)
	if err != nil {
		return err
	}
	sshCfg, err := s.buildRelaySSHConfig(user, cfg)
	if err != nil {
		return err
	}

	stopRelayTunnel(name)
	baseCtx := context.Background()
	if s != nil && s.ctx != nil {
		baseCtx = s.ctx
	}
	tunnelCtx, cancel := context.WithCancel(baseCtx)
	client, ln, err := s.openPureGoRelaySession(tunnelCtx, user, host, sshPort, port, sshCfg)
	if err != nil {
		cancel()
		return err
	}

	entry := &relayTunnelEntry{port: port, client: client, ln: ln, cancel: cancel}
	relayTunnelMgr.mu.Lock()
	relayTunnelMgr.byName[name] = entry
	relayTunnelMgr.mu.Unlock()

	go func() {
		backoff := 3 * time.Second
		curClient, curLn := client, ln
		for {
			waitErr := serveRelayForwarding(tunnelCtx, curClient, curLn, port)
			_ = curLn.Close()
			_ = curClient.Close()
			if tunnelCtx.Err() != nil {
				return
			}
			log.Printf("[c2] SSH 中继隧道断开（%s :%d）: %v，%s 后重连", name, port, waitErr, backoff)
			for {
				select {
				case <-tunnelCtx.Done():
					return
				case <-time.After(backoff):
				}
				if backoff < time.Minute {
					backoff *= 2
				}
				nextClient, nextLn, rerr := s.openPureGoRelaySession(tunnelCtx, user, host, sshPort, port, sshCfg)
				if rerr != nil {
					log.Printf("[c2] SSH 中继重连失败（%s :%d）: %v", name, port, rerr)
					continue
				}
				relayTunnelMgr.mu.Lock()
				if cur, ok := relayTunnelMgr.byName[name]; ok && cur == entry {
					entry.client = nextClient
					entry.ln = nextLn
				} else {
					relayTunnelMgr.mu.Unlock()
					_ = nextLn.Close()
					_ = nextClient.Close()
					return
				}
				relayTunnelMgr.mu.Unlock()
				curClient, curLn = nextClient, nextLn
				break
			}
		}
	}()
	log.Printf("[c2] Pure-Go SSH 中继隧道已建立（%s）：中转 :%d → 本机 127.0.0.1:%d", name, port, port)
	return nil
}

func stopRelayTunnel(name string) {
	relayTunnelMgr.mu.Lock()
	entry := relayTunnelMgr.byName[name]
	delete(relayTunnelMgr.byName, name)
	relayTunnelMgr.mu.Unlock()
	if entry == nil {
		return
	}
	if entry.cancel != nil {
		entry.cancel()
	}
	if entry.ln != nil {
		_ = entry.ln.Close()
	}
	if entry.client != nil {
		_ = entry.client.Close()
	}
}

// ── REST ────────────────────────────────────────────────────────────

func (s *Server) c2ConfigGet(w http.ResponseWriter, r *http.Request) {
	cfg := s.c2RelayConfig()
	keyOut := ""
	if strings.TrimSpace(cfg.Key) != "" {
		keyOut = "****"
	}
	writeJSON(w, 200, map[string]any{
		"mode":                 cfg.Mode,
		"host":                 cfg.Host,
		"ssh":                  cfg.SSH,
		"key":                  keyOut,
		"has_key":              strings.TrimSpace(cfg.Key) != "",
		"iface":                cfg.Iface,
		"has_pass":             cfg.Pass != "",
		"host_key_fingerprint": cfg.HostKeyFP,
		"known_hosts_path":     cfg.KnownHosts,
		"insecure_host_key":    cfg.InsecureHostKey,
	})
}

func (s *Server) c2ConfigPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode               *string `json:"mode"`
		Host               *string `json:"host"`
		SSH                *string `json:"ssh"`
		Pass               *string `json:"password"`
		Key                *string `json:"key"`
		Iface              *string `json:"iface"`
		HostKeyFingerprint *string `json:"host_key_fingerprint"`
		KnownHostsPath     *string `json:"known_hosts_path"`
		InsecureHostKey    *bool   `json:"insecure_host_key"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Mode != nil {
		m := strings.TrimSpace(*req.Mode)
		if m != "direct" && m != "ssh" && m != "manual" {
			writeErr(w, 400, "mode 只允许 direct/ssh/manual")
			return
		}
		if err := s.m.pg.SetSetting(settingC2RelayMode, m); err != nil {
			writeErr(w, 500, "保存 mode 失败: "+err.Error())
			return
		}
	}
	put := func(key string, v *string, seal bool) error {
		if v == nil {
			return nil
		}
		val := *v
		if seal && strings.TrimSpace(val) != "" {
			config.RegisterSecret(val)
			sealed, err := pgdb.SealSecret(val)
			if err != nil {
				return fmt.Errorf("seal %s: %w", key, err)
			}
			val = sealed
		}
		return s.m.pg.SetSetting(key, val)
	}
	if req.Key != nil && strings.TrimSpace(*req.Key) == "****" {
		req.Key = nil
	}
	for _, kv := range []struct {
		key  string
		val  *string
		seal bool
	}{
		{settingC2RelayHost, req.Host, false},
		{settingC2RelaySSH, req.SSH, false},
		{settingC2RelayPass, req.Pass, true},
		{settingC2RelayKey, req.Key, true},
		{settingC2RelayIface, req.Iface, false},
		{settingC2RelayHostKeyFP, req.HostKeyFingerprint, false},
		{settingC2RelayKnownHosts, req.KnownHostsPath, false},
	} {
		if err := put(kv.key, kv.val, kv.seal); err != nil {
			writeErr(w, 500, "保存 "+kv.key+" 失败: "+err.Error())
			return
		}
	}
	if req.InsecureHostKey != nil {
		if err := s.m.pg.SetBool(settingC2RelayInsecureHostKey, *req.InsecureHostKey); err != nil {
			writeErr(w, 500, "保存 insecure_host_key 失败: "+err.Error())
			return
		}
	}
	s.reloadActiveRelayTunnels()
	s.c2ConfigGet(w, r)
}

func (s *Server) reloadActiveRelayTunnels() {
	type activeTunnel struct {
		name string
		port int
	}
	relayTunnelMgr.mu.Lock()
	active := make([]activeTunnel, 0, len(relayTunnelMgr.byName))
	for name, entry := range relayTunnelMgr.byName {
		active = append(active, activeTunnel{name: name, port: entry.port})
	}
	relayTunnelMgr.mu.Unlock()
	if len(active) == 0 {
		return
	}
	cfg := s.c2RelayConfig()
	if cfg.Mode != "ssh" {
		for _, item := range active {
			stopRelayTunnel(item.name)
		}
		return
	}
	run := func() {
		for _, item := range active {
			if err := s.startRelayTunnel(item.name, item.port); err != nil {
				log.Printf("[c2] 重载 SSH 中继隧道失败（%s :%d）: %v", item.name, item.port, err)
			}
		}
	}
	if s.ctx != nil {
		s.goBackground(run)
	} else {
		go run()
	}
}
