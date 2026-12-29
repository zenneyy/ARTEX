// Package listener implements TCP/TLS callback receivers (回连接收器) for red team
// operations: catch reverse-shell callbacks and OOB connections while the agent
// does other work, and record every session as evidence.
//
// 设计边界（刻意不做）：
//   - 不做交互式 shell 管理器（那是 C2 框架的事，Sliver/Mythic 是集成对象不是
//     竞争对象）。监听器负责「接住连接 + 留证据」；交互式操作由 agent 用 Bash
//     里的 nc/socat 自行完成。
//   - 捕获有上限（默认每会话 64KB 预览，可按 ListenerConfig/StartOptions 调整），
//     防止目标把监听器当数据泵灌爆内存。
//   - 端口白名单默认 1024-65535（可通过 config.Snapshot().Config.Listener.MinPort
//     显式放开至 1，例如配合 hostd/CAP_NET_BIND_SERVICE）。
//
// 并发模型：每个 listener 一个 accept goroutine（计入 l.connWG）+ 每连接一个读
// goroutine；Manager.mu 仅保护 listeners/starting map（net.Listen 在锁外执行）。
// Stop 优雅关闭（cancel ctx + 关 accept + 关全部连接 + 等待全部 goroutine 与异步回调退出）。
package listener

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/config"
)

const (
	// MaxCapturePerSession 是单个会话捕获的默认字节上限（防灌爆）。
	MaxCapturePerSession = 64 * 1024
	// MaxSessionsPerListener 是每个监听器保留的会话上限。监听器按设计对公网开放，
	// 不限量的话一个扫描器就能把会话列表和 goroutine 堆到内存耗尽。
	MaxSessionsPerListener = 2000
	// MinPort/MaxPort 是默认的允许绑定端口范围。
	MinPort = 1024
	MaxPort = 65535

	sessionNotifyQueueSize = 256
)

// Session 是一次回连的记录。
type Session struct {
	ID             string    `json:"id"`
	Remote         string    `json:"remote"`
	ConnectedAt    time.Time `json:"connected_at"`
	LastActive     time.Time `json:"last_active"`
	BytesIn        int64     `json:"bytes_in"`
	// Preview 是捕获的前 OutputLimit 字节（UTF-8 容错解码）。
	// 反弹 shell 的初始输出、OOB 请求行、banner 都在这里。
	Preview        string `json:"preview"`
	Open           bool   `json:"open"`
	Classification string `json:"classification,omitempty"`
	TLS            bool   `json:"tls,omitempty"`

	conn         net.Conn // 会话超限被淘汰时用它断开，让读 goroutine 自然退出
	previewBuf   bytes.Buffer
	previewDirty bool
}

// StartOptions configures an optional TLS/task-scoped callback listener.
type StartOptions struct {
	Name          string
	BindHost      string
	Port          int
	MinPort       int
	MaxPort       int
	TaskID        int64
	OutputLimit   int
	TLS           bool
	TLSConfig     *tls.Config
	TLSCertPEM    string
	TLSKeyPEM     string
	OnSessionOpen func(Session)
}

// ListenerInfo is a lock-free metadata snapshot passed to PersistenceHooks.
type ListenerInfo struct {
	Name        string    `json:"name"`
	BindHost    string    `json:"bind_host,omitempty"`
	Port        int       `json:"port"`
	TaskID      int64     `json:"task_id,omitempty"`
	TLS         bool      `json:"tls,omitempty"`
	OutputLimit int       `json:"output_limit,omitempty"`
	StartedAt   time.Time `json:"started_at"`
}

// PersistenceHooks receives lifecycle events for optional DB/store persistence.
// Callbacks run outside Manager.mu and Listener.mu.
type PersistenceHooks struct {
	OnListenerStart func(ListenerInfo)
	OnListenerStop  func(ListenerInfo, []Session)
	OnSessionOpen   func(ListenerInfo, Session)
	OnSessionClose  func(ListenerInfo, Session)
}

// Listener 是一个运行中的回连接收器。
type Listener struct {
	Name        string     `json:"name"`
	BindHost    string     `json:"bind_host,omitempty"`
	Port        int        `json:"port"`
	TaskID      int64      `json:"task_id,omitempty"`
	TLS         bool       `json:"tls,omitempty"`
	OutputLimit int        `json:"output_limit,omitempty"`
	StartedAt   time.Time  `json:"started_at"`
	Sessions    []*Session `json:"sessions"`

	mu            sync.Mutex
	ln            net.Listener
	ctx           context.Context
	stop          context.CancelFunc
	connWG        sync.WaitGroup
	notifyWG      sync.WaitGroup
	openCh        chan Session
	sessionSeq    atomic.Int64
	onSessionOpen func(Session)
	hooks         PersistenceHooks
}

func (l *Listener) metaSnapshot() ListenerInfo {
	return ListenerInfo{
		Name:        l.Name,
		BindHost:    l.BindHost,
		Port:        l.Port,
		TaskID:      l.TaskID,
		TLS:         l.TLS,
		OutputLimit: l.OutputLimit,
		StartedAt:   l.StartedAt,
	}
}

func (l *Listener) startNotifyWorker(managerOnOpen func(string, int64, Session)) {
	if l.openCh == nil {
		return
	}
	meta := l.metaSnapshot()
	l.notifyWG.Add(1)
	go func() {
		defer l.notifyWG.Done()
		for s := range l.openCh {
			if l.onSessionOpen != nil {
				l.onSessionOpen(s)
			}
			if managerOnOpen != nil {
				managerOnOpen(meta.Name, meta.TaskID, s)
			}
			if l.hooks.OnSessionOpen != nil {
				l.hooks.OnSessionOpen(meta, s)
			}
		}
	}()
}

func (l *Listener) enqueueSessionOpen(s Session) {
	if l.openCh == nil {
		return
	}
	select {
	case l.openCh <- s:
	default:
	}
}

// toValidUTF8Preview converts raw captured bytes into valid UTF-8, trimming any
// incomplete trailing multi-byte rune at the buffer boundary.
func toValidUTF8Preview(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	end := len(b)
	start := 0
	if end > 3 {
		start = end - 3
	}
	for i := start; i < end; i++ {
		if utf8.RuneStart(b[i]) && !utf8.FullRune(b[i:end]) {
			end = i
			break
		}
	}
	if end == 0 {
		return ""
	}
	return strings.ToValidUTF8(string(b[:end]), "\uFFFD")
}

// ClassifyBannerBytes classifies the protocol or shell prompt from captured initial bytes.
func ClassifyBannerBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) >= 3 && b[0] == 0x16 && b[1] == 0x03 && b[2] <= 0x04 {
		return "tls_client_hello"
	}
	if bytes.HasPrefix(b, []byte("SSH-1.")) || bytes.HasPrefix(b, []byte("SSH-2.0-")) {
		return "ssh"
	}
	head := b
	if len(head) > 1024 {
		head = head[:1024]
	}
	upper := strings.ToUpper(string(head))
	for _, prefix := range []string{"GET ", "POST ", "PUT ", "DELETE ", "HEAD ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE ", "HTTP/1.", "HTTP/2"} {
		if strings.HasPrefix(upper, prefix) {
			return "http"
		}
	}
	lower := strings.ToLower(string(head))
	if strings.Contains(lower, "uid=") ||
		strings.Contains(lower, "gid=") ||
		strings.Contains(lower, "root@") ||
		strings.Contains(lower, "/bin/sh") ||
		strings.Contains(lower, "/bin/bash") ||
		strings.HasPrefix(lower, "sh-") ||
		strings.HasPrefix(lower, "bash-") ||
		strings.HasSuffix(strings.TrimRight(lower, "\r\n"), "$ ") ||
		strings.HasSuffix(strings.TrimRight(lower, "\r\n"), "# ") ||
		strings.HasSuffix(strings.TrimRight(lower, "\r\n"), "$") ||
		strings.HasSuffix(strings.TrimRight(lower, "\r\n"), "#") {
		return "unix_shell"
	}
	if strings.Contains(lower, "microsoft windows") ||
		strings.Contains(lower, "windows powershell") ||
		strings.Contains(lower, `c:\users\`) ||
		strings.Contains(lower, `c:\windows\`) ||
		strings.Contains(lower, `ps c:\`) ||
		strings.Contains(lower, `nt authority\`) {
		return "windows_shell"
	}
	return "raw_tcp"
}

// appendSession 记录新连接；会话数达到上限时先淘汰最老的已关闭会话，
// 若全都还开着则淘汰最老的一条并断开它，保证会话列表有界。
func (l *Listener) appendSession(s *Session) {
	var evicted *Session
	l.mu.Lock()
	if len(l.Sessions) >= MaxSessionsPerListener {
		drop := 0
		for i := range l.Sessions {
			if !l.Sessions[i].Open {
				drop = i
				break
			}
		}
		evicted = l.Sessions[drop]
		l.Sessions = append(l.Sessions[:drop], l.Sessions[drop+1:]...)
	}
	l.Sessions = append(l.Sessions, s)
	l.mu.Unlock()
	if evicted != nil && evicted.conn != nil {
		_ = evicted.conn.Close()
	}
}

// Snapshot 返回会话列表的拷贝（按连接时间倒序，最新的在前）。
func (l *Listener) Snapshot() []Session {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Session, 0, len(l.Sessions))
	for i := len(l.Sessions) - 1; i >= 0; i-- {
		s := l.Sessions[i]
		if s.previewDirty {
			s.Preview = toValidUTF8Preview(s.previewBuf.Bytes())
			s.Classification = ClassifyBannerBytes(s.previewBuf.Bytes())
			s.previewDirty = false
		}
		cp := *s
		cp.conn = nil
		cp.previewBuf = bytes.Buffer{}
		out = append(out, cp)
	}
	return out
}

// Manager 管理全部监听器（进程级单例，由 server 持有）。
type Manager struct {
	mu            sync.Mutex
	listeners     map[string]*Listener
	starting      map[string]struct{}
	hooks         PersistenceHooks
	onSessionOpen func(listenerName string, taskID int64, s Session)
}

// NewManager 构造。
func NewManager() *Manager {
	return &Manager{
		listeners: map[string]*Listener{},
		starting:  map[string]struct{}{},
	}
}

// SetHooks configures persistence lifecycle callbacks for future listeners.
func (m *Manager) SetHooks(hooks PersistenceHooks) {
	m.mu.Lock()
	m.hooks = hooks
	m.mu.Unlock()
}

// SetOnSessionOpen registers an asynchronous callback invoked when a new callback session opens.
func (m *Manager) SetOnSessionOpen(fn func(listenerName string, taskID int64, s Session)) {
	m.mu.Lock()
	m.onSessionOpen = fn
	m.mu.Unlock()
}

// validateName 校验监听器名（防路径类注入，只是个键）。
func validateName(name string) error {
	if name == "" || len(name) > 64 {
		return fmt.Errorf("名称须为 1-64 字符")
	}
	for _, r := range name {
		ok := r == '-' || r == '_' || r == '.' ||
			(r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if !ok {
			return fmt.Errorf("名称只允许字母数字与 -_.")
		}
	}
	return nil
}

func resolveListenerTLS(opts StartOptions, bindHost string) (*tls.Config, error) {
	if opts.TLSConfig != nil {
		return opts.TLSConfig.Clone(), nil
	}
	hasCert := strings.TrimSpace(opts.TLSCertPEM) != ""
	hasKey := strings.TrimSpace(opts.TLSKeyPEM) != ""
	if hasCert != hasKey {
		return nil, errors.New("TLSCertPEM 与 TLSKeyPEM 必须同时提供")
	}
	if hasCert && hasKey {
		cert, err := tls.X509KeyPair([]byte(opts.TLSCertPEM), []byte(opts.TLSKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("解析 TLS 证书失败: %w", err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}, nil
	}
	if !opts.TLS {
		return nil, nil
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("生成自签名 TLS 密钥失败: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("生成证书序列号失败: %w", err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "artex-listener"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	addHost := func(h string) {
		h = strings.TrimSpace(h)
		if h == "" || h == "0.0.0.0" || h == "::" {
			return
		}
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	addHost("127.0.0.1")
	addHost("::1")
	addHost("localhost")
	addHost(bindHost)
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("签发自签名 TLS 证书失败: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("编码 TLS 私钥失败: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("加载自签名 TLS 证书失败: %w", err)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// Start 起一个监听器。端口必须在配置的 MinPort-MaxPort；同名已存在则报错。
func (m *Manager) Start(name string, port int) (*Listener, error) {
	return m.StartWithOptions(StartOptions{Name: name, Port: port})
}

// StartWithOptions starts a TCP or TLS callback listener with explicit options
// and config.Snapshot().Config.Listener defaults. m.mu is released before net.Listen.
func (m *Manager) StartWithOptions(opts StartOptions) (*Listener, error) {
	if err := validateName(opts.Name); err != nil {
		return nil, err
	}
	rtCfg := config.Snapshot().Config.Listener
	minPort := opts.MinPort
	if minPort <= 0 {
		if rtCfg.MinPort > 0 {
			minPort = rtCfg.MinPort
		} else {
			minPort = MinPort
		}
	}
	if minPort < 1 {
		minPort = 1
	}
	maxPort := opts.MaxPort
	if maxPort <= 0 {
		if rtCfg.MaxPort > 0 {
			maxPort = rtCfg.MaxPort
		} else {
			maxPort = MaxPort
		}
	}
	if maxPort > 65535 {
		maxPort = 65535
	}
	if minPort > maxPort {
		return nil, fmt.Errorf("无效端口范围 %d-%d", minPort, maxPort)
	}
	if opts.Port < minPort || opts.Port > maxPort {
		return nil, fmt.Errorf("端口须在 %d-%d（低端口需要特权或显式配置 Listener.MinPort）", minPort, maxPort)
	}

	bindHost := strings.TrimSpace(opts.BindHost)
	if bindHost == "" {
		bindHost = strings.TrimSpace(rtCfg.BindHost)
	}
	outputLimit := opts.OutputLimit
	if outputLimit <= 0 {
		if rtCfg.DefaultOutputLimit > 0 {
			outputLimit = rtCfg.DefaultOutputLimit
		} else {
			outputLimit = MaxCapturePerSession
		}
	}

	tlsCfg, err := resolveListenerTLS(opts, bindHost)
	if err != nil {
		return nil, err
	}

	m.mu.Lock()
	if _, ok := m.listeners[opts.Name]; ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("监听器 %q 已存在", opts.Name)
	}
	if _, busy := m.starting[opts.Name]; busy {
		m.mu.Unlock()
		return nil, fmt.Errorf("监听器 %q 已存在", opts.Name)
	}
	m.starting[opts.Name] = struct{}{}
	hooks := m.hooks
	managerOnOpen := m.onSessionOpen
	m.mu.Unlock()

	releaseStarting := func() {
		m.mu.Lock()
		delete(m.starting, opts.Name)
		m.mu.Unlock()
	}

	listenAddr := net.JoinHostPort(bindHost, strconv.Itoa(opts.Port))
	rawLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		releaseStarting()
		return nil, fmt.Errorf("绑定 %s 失败: %w", listenAddr, err)
	}
	ln := rawLn
	if tlsCfg != nil {
		ln = tls.NewListener(rawLn, tlsCfg)
	}

	actualPort := opts.Port
	if tcpAddr, ok := rawLn.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
		actualPort = tcpAddr.Port
	}

	ctx, stop := context.WithCancel(context.Background())
	l := &Listener{
		Name:          opts.Name,
		BindHost:      bindHost,
		Port:          actualPort,
		TaskID:        opts.TaskID,
		TLS:           tlsCfg != nil,
		OutputLimit:   outputLimit,
		StartedAt:     time.Now(),
		ln:            ln,
		ctx:           ctx,
		stop:          stop,
		onSessionOpen: opts.OnSessionOpen,
		hooks:         hooks,
	}
	if opts.OnSessionOpen != nil || managerOnOpen != nil || hooks.OnSessionOpen != nil {
		l.openCh = make(chan Session, sessionNotifyQueueSize)
		l.startNotifyWorker(managerOnOpen)
	}

	m.mu.Lock()
	delete(m.starting, opts.Name)
	m.listeners[opts.Name] = l
	m.mu.Unlock()

	l.connWG.Add(1)
	go func() {
		defer l.connWG.Done()
		l.acceptLoop()
	}()

	if hooks.OnListenerStart != nil {
		hooks.OnListenerStart(l.metaSnapshot())
	}
	return l, nil
}

// acceptLoop 接受回连，每个连接一个读 goroutine。
func (l *Listener) acceptLoop() {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			return // 监听器已关闭
		}
		if l.ctx.Err() != nil {
			_ = conn.Close()
			return
		}
		l.connWG.Add(1)
		go func(c net.Conn) {
			defer l.connWG.Done()
			l.handleConn(c)
		}(conn)
	}
}

// handleConn 捕获一个会话：远端地址、时间、有界预览。连接保持打开（回连的
// shell/banner 通常保持连接），远端关闭或监听器停止时收尾。
func (l *Listener) handleConn(conn net.Conn) {
	seq := l.sessionSeq.Add(1)
	s := &Session{
		ID:          fmt.Sprintf("%d-%d", time.Now().UnixNano(), seq),
		Remote:      conn.RemoteAddr().String(),
		ConnectedAt: time.Now(),
		Open:        true,
		TLS:         l.TLS,
		conn:        conn,
	}
	l.appendSession(s)
	openSnap := *s
	openSnap.conn = nil
	l.enqueueSessionOpen(openSnap)

	stopWatch := context.AfterFunc(l.ctx, func() {
		_ = conn.Close()
	})
	defer func() {
		stopWatch()
		// 字段写入必须与 Snapshot 的读取同锁，否则悬空读（-race 会报）。
		l.mu.Lock()
		s.Open = false
		if s.previewDirty {
			s.Preview = toValidUTF8Preview(s.previewBuf.Bytes())
			s.Classification = ClassifyBannerBytes(s.previewBuf.Bytes())
			s.previewDirty = false
		}
		closedSnap := *s
		closedSnap.conn = nil
		closedSnap.previewBuf = bytes.Buffer{}
		l.mu.Unlock()
		_ = conn.Close()
		if l.hooks.OnSessionClose != nil {
			l.hooks.OnSessionClose(l.metaSnapshot(), closedSnap)
		}
	}()

	limit := l.OutputLimit
	if limit <= 0 {
		limit = MaxCapturePerSession
	}
	buf := make([]byte, 4096)
	for {
		if l.ctx.Err() != nil {
			return
		}
		n, err := conn.Read(buf)
		if n > 0 {
			l.mu.Lock()
			s.LastActive = time.Now()
			s.BytesIn += int64(n)
			if s.previewBuf.Len() < limit {
				take := min(n, limit-s.previewBuf.Len())
				s.previewBuf.Write(buf[:take])
				s.previewDirty = true
				s.Classification = ClassifyBannerBytes(s.previewBuf.Bytes())
			}
			l.mu.Unlock()
		}
		if err != nil {
			return // 远端关闭或监听器停止触发 conn.Close
		}
	}
}

// Stop 停一个监听器并返回它的最终会话快照。
func (m *Manager) Stop(name string) ([]Session, error) {
	m.mu.Lock()
	l, ok := m.listeners[name]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("监听器 %q 不存在", name)
	}
	delete(m.listeners, name)
	m.mu.Unlock()
	l.stop()
	_ = l.ln.Close()
	l.mu.Lock()
	var openConns []net.Conn
	for _, s := range l.Sessions {
		if s.Open && s.conn != nil {
			openConns = append(openConns, s.conn)
		}
	}
	l.mu.Unlock()
	for _, c := range openConns {
		_ = c.Close()
	}
	l.connWG.Wait()
	if l.openCh != nil {
		close(l.openCh)
		l.notifyWG.Wait()
	}
	final := l.Snapshot()
	if l.hooks.OnListenerStop != nil {
		l.hooks.OnListenerStop(l.metaSnapshot(), final)
	}
	return final, nil
}

// Get 返回一个监听器的会话快照。
func (m *Manager) Get(name string) ([]Session, bool) {
	m.mu.Lock()
	l, ok := m.listeners[name]
	m.mu.Unlock()
	if !ok {
		return nil, false
	}
	return l.Snapshot(), true
}

// List 返回全部运行中的监听器（按名字排序）。
func (m *Manager) List() []*Listener {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Listener, 0, len(m.listeners))
	for _, l := range m.listeners {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
