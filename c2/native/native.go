// Package native implements the ARTEX-native C2 for script implants: HTTP/HTTPS
// beacon listeners with HMAC registration and AES-GCM envelopes, task delivery
// and result collection.
//
// 公开版安全边界（与内部版的差异）：
//   - 植入体注册默认【不放行】：注册后写入 pending 状态，管理员（页面 / c2_session_approve
//     工具）显式 approve 后才 online（除非监听器的 AutoApproveLabSessions 或
//     config.C2.AutoApproveLabSessions 显式开启实验环境自动放行）；reject 置终态
//     并丢弃会话密钥。审批前 poll 只回空任务表，不暴露任何能力。
//   - 会话密钥由 HKDF(payload secret, listener token, session id) 派生，服务端
//     只在内存保留；重启后 implant 需重新注册（脚本植入体生命周期很短）。
//   - 心跳过期自动置离线；离线/拒绝会话上的在途任务置 failed，不留假回执。
package native

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/c2/protocol"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

const (
	maxRegisterBody            = 64 << 10
	defaultMaxOutputBytes      = 4 << 20
	defaultSessionIdleTTLDuration = 10 * time.Minute
	defaultSessionsPerListener = 1000
	defaultPollSeconds         = 5
	defaultTasksPerPoll        = 5
	defaultSignHeader          = "X-C2-Sign"
	defaultEnvelopeField       = "data"
)

// ListenerConfig represents parsed c2_listeners.Config JSONB overrides,
// falling back to config.Snapshot().Config.C2 defaults when fields are unset.
type ListenerConfig struct {
	PollSeconds            int               `json:"poll_seconds,omitempty"`
	JitterPct              int               `json:"jitter_pct,omitempty"`
	SessionIdleTTL         int               `json:"session_idle_ttl,omitempty"`     // seconds
	SessionIdleTTLMin      int               `json:"session_idle_ttl_min,omitempty"` // minutes
	MaxSessions            int               `json:"max_sessions,omitempty"`
	MaxOutputBytes         int               `json:"max_output_bytes,omitempty"`
	TasksPerPoll           int               `json:"tasks_per_poll,omitempty"`
	TLSCertPEM             string            `json:"tls_cert_pem,omitempty"`
	TLSKeyPEM              string            `json:"tls_key_pem,omitempty"`
	ProxyURL               string            `json:"proxy_url,omitempty"`
	InsecureTLS            bool              `json:"insecure_tls,omitempty"`
	AutoApproveLabSessions *bool             `json:"auto_approve_lab_sessions,omitempty"`
	RegisterURI            string            `json:"register_uri,omitempty"`
	PollURI                string            `json:"poll_uri,omitempty"`
	ResultURI              string            `json:"result_uri,omitempty"`
	Headers                map[string]string `json:"headers,omitempty"`
	ResponseHeaders        map[string]string `json:"response_headers,omitempty"`
	SignHeader             string            `json:"sign_header,omitempty"`
	SessionCookie          string            `json:"session_cookie,omitempty"`
	EnvelopeField          string            `json:"envelope_field,omitempty"`
}

type listenerConfigCamel struct {
	PollSeconds            int               `json:"PollSeconds"`
	JitterPct              int               `json:"JitterPct"`
	SessionIdleTTL         json.RawMessage   `json:"SessionIdleTTL"`
	SessionIdleTTLSec      int               `json:"session_idle_ttl_sec"`
	MaxSessions            int               `json:"MaxSessions"`
	MaxOutputBytes         int               `json:"MaxOutputBytes"`
	TasksPerPoll           int               `json:"TasksPerPoll"`
	TLSCertPEM             string            `json:"TLSCertPEM"`
	TLSKeyPEM              string            `json:"TLSKeyPEM"`
	ProxyURL               string            `json:"ProxyURL"`
	InsecureTLS            bool              `json:"InsecureTLS"`
	AutoApproveLabSessions *bool             `json:"AutoApproveLabSessions"`
	RegisterURI            string            `json:"RegisterURI"`
	PollURI                string            `json:"PollURI"`
	ResultURI              string            `json:"ResultURI"`
	Headers                map[string]string `json:"Headers"`
	ResponseHeaders        map[string]string `json:"ResponseHeaders"`
	SignHeader             string            `json:"SignHeader"`
	SessionCookie          string            `json:"SessionCookie"`
	CookieField            string            `json:"cookie_field"`
	EnvelopeField          string            `json:"EnvelopeField"`
	BodyField              string            `json:"body_field"`
}

func defaultSessionIdleTTL() time.Duration {
	c2cfg := config.Snapshot().Config.C2
	if c2cfg.SessionIdleTTLMin > 0 {
		return time.Duration(c2cfg.SessionIdleTTLMin) * time.Minute
	}
	return defaultSessionIdleTTLDuration
}

// ParseListenerConfig decodes c2_listeners.Config JSONB (accepting both
// snake_case and CamelCase keys) and fills unset fields from config.Snapshot().Config.C2.
func ParseListenerConfig(raw json.RawMessage) ListenerConfig {
	var cfg ListenerConfig
	trimmed := strings.TrimSpace(string(raw))
	if trimmed != "" && trimmed != "null" && trimmed != "{}" {
		_ = json.Unmarshal(raw, &cfg)
		var alt listenerConfigCamel
		if json.Unmarshal(raw, &alt) == nil {
			if cfg.PollSeconds <= 0 && alt.PollSeconds > 0 {
				cfg.PollSeconds = alt.PollSeconds
			}
			if cfg.JitterPct <= 0 && alt.JitterPct > 0 {
				cfg.JitterPct = alt.JitterPct
			}
			if cfg.SessionIdleTTL <= 0 && alt.SessionIdleTTLSec > 0 {
				cfg.SessionIdleTTL = alt.SessionIdleTTLSec
			}
			if cfg.SessionIdleTTL <= 0 && len(alt.SessionIdleTTL) > 0 {
				var secs int
				if json.Unmarshal(alt.SessionIdleTTL, &secs) == nil && secs > 0 {
					cfg.SessionIdleTTL = secs
				} else {
					var durStr string
					if json.Unmarshal(alt.SessionIdleTTL, &durStr) == nil {
						if d, err := time.ParseDuration(strings.TrimSpace(durStr)); err == nil && d > 0 {
							cfg.SessionIdleTTL = int(d / time.Second)
						}
					}
				}
			}
			if cfg.MaxSessions <= 0 && alt.MaxSessions > 0 {
				cfg.MaxSessions = alt.MaxSessions
			}
			if cfg.MaxOutputBytes <= 0 && alt.MaxOutputBytes > 0 {
				cfg.MaxOutputBytes = alt.MaxOutputBytes
			}
			if cfg.TasksPerPoll <= 0 && alt.TasksPerPoll > 0 {
				cfg.TasksPerPoll = alt.TasksPerPoll
			}
			if cfg.TLSCertPEM == "" && alt.TLSCertPEM != "" {
				cfg.TLSCertPEM = alt.TLSCertPEM
			}
			if cfg.TLSKeyPEM == "" && alt.TLSKeyPEM != "" {
				cfg.TLSKeyPEM = alt.TLSKeyPEM
			}
			if cfg.ProxyURL == "" && alt.ProxyURL != "" {
				cfg.ProxyURL = alt.ProxyURL
			}
			if !cfg.InsecureTLS && alt.InsecureTLS {
				cfg.InsecureTLS = true
			}
			if cfg.AutoApproveLabSessions == nil && alt.AutoApproveLabSessions != nil {
				cfg.AutoApproveLabSessions = alt.AutoApproveLabSessions
			}
			if cfg.RegisterURI == "" && alt.RegisterURI != "" {
				cfg.RegisterURI = alt.RegisterURI
			}
			if cfg.PollURI == "" && alt.PollURI != "" {
				cfg.PollURI = alt.PollURI
			}
			if cfg.ResultURI == "" && alt.ResultURI != "" {
				cfg.ResultURI = alt.ResultURI
			}
			if len(cfg.Headers) == 0 && len(alt.Headers) > 0 {
				cfg.Headers = alt.Headers
			}
			if len(cfg.ResponseHeaders) == 0 && len(alt.ResponseHeaders) > 0 {
				cfg.ResponseHeaders = alt.ResponseHeaders
			}
			if cfg.SignHeader == "" && alt.SignHeader != "" {
				cfg.SignHeader = alt.SignHeader
			}
			if cfg.SessionCookie == "" {
				if alt.SessionCookie != "" {
					cfg.SessionCookie = alt.SessionCookie
				} else if alt.CookieField != "" {
					cfg.SessionCookie = alt.CookieField
				}
			}
			if cfg.EnvelopeField == "" {
				if alt.EnvelopeField != "" {
					cfg.EnvelopeField = alt.EnvelopeField
				} else if alt.BodyField != "" {
					cfg.EnvelopeField = alt.BodyField
				}
			}
		}
	}

	c2cfg := config.Snapshot().Config.C2
	if cfg.PollSeconds <= 0 {
		if c2cfg.DefaultPollSeconds > 0 {
			cfg.PollSeconds = c2cfg.DefaultPollSeconds
		} else {
			cfg.PollSeconds = defaultPollSeconds
		}
	}
	if cfg.JitterPct < 0 {
		cfg.JitterPct = 0
	} else if cfg.JitterPct == 0 && c2cfg.DefaultJitterPct > 0 {
		cfg.JitterPct = c2cfg.DefaultJitterPct
	}
	if cfg.JitterPct > 90 {
		cfg.JitterPct = 90
	}
	if cfg.SessionIdleTTL <= 0 {
		if cfg.SessionIdleTTLMin > 0 {
			cfg.SessionIdleTTL = cfg.SessionIdleTTLMin * 60
		} else if c2cfg.SessionIdleTTLMin > 0 {
			cfg.SessionIdleTTL = c2cfg.SessionIdleTTLMin * 60
		} else {
			cfg.SessionIdleTTL = int(defaultSessionIdleTTLDuration / time.Second)
		}
	}
	if cfg.MaxSessions <= 0 {
		if c2cfg.MaxSessions > 0 {
			cfg.MaxSessions = c2cfg.MaxSessions
		} else {
			cfg.MaxSessions = defaultSessionsPerListener
		}
	}
	if cfg.MaxOutputBytes <= 0 {
		if c2cfg.MaxOutputBytes > 0 {
			cfg.MaxOutputBytes = c2cfg.MaxOutputBytes
		} else {
			cfg.MaxOutputBytes = defaultMaxOutputBytes
		}
	}
	if cfg.TasksPerPoll <= 0 {
		if c2cfg.TasksPerPoll > 0 {
			cfg.TasksPerPoll = c2cfg.TasksPerPoll
		} else {
			cfg.TasksPerPoll = defaultTasksPerPoll
		}
	}
	if cfg.AutoApproveLabSessions == nil {
		v := c2cfg.AutoApproveLabSessions
		cfg.AutoApproveLabSessions = &v
	}
	cfg.SignHeader = strings.TrimSpace(cfg.SignHeader)
	if cfg.SignHeader == "" {
		cfg.SignHeader = defaultSignHeader
	}
	cfg.EnvelopeField = strings.TrimSpace(cfg.EnvelopeField)
	if cfg.EnvelopeField == "" {
		cfg.EnvelopeField = defaultEnvelopeField
	}
	cfg.SessionCookie = strings.TrimSpace(cfg.SessionCookie)
	cfg.ProxyURL = strings.TrimSpace(cfg.ProxyURL)
	return cfg
}

// EffectiveIdleTTL returns the listener's session idle timeout as a time.Duration.
func (c ListenerConfig) EffectiveIdleTTL() time.Duration {
	if c.SessionIdleTTL > 0 {
		return time.Duration(c.SessionIdleTTL) * time.Second
	}
	if c.SessionIdleTTLMin > 0 {
		return time.Duration(c.SessionIdleTTLMin) * time.Minute
	}
	return defaultSessionIdleTTL()
}

// AutoApprove returns true when lab auto-approval is enabled for this listener.
func (c ListenerConfig) AutoApprove() bool {
	return c.AutoApproveLabSessions != nil && *c.AutoApproveLabSessions
}

type SecretResolver func(ctx context.Context, credID int64) (string, error)

// Manager owns running listeners and in-memory session keys.
type Manager struct {
	pg      *db.DB
	resolve SecretResolver
	guard   *protocol.ReplayGuard

	mu sync.Mutex
	// startMu serializes listener startup: two concurrent "start" clicks used to
	// both pass the map check and race on net.Listen; the loser surfaced a
	// bind-in-use error although the listener was actually up.
	startMu   sync.Mutex
	listeners map[int64]*httpListener
	sessions  map[string]*sessionState // session_id -> key/metadata

	sweepOnce  sync.Once
	sweepClose sync.Once
	sweepStop  chan struct{}
	wg         sync.WaitGroup
}

type sessionState struct {
	DBID       int64
	ListenerID int64
	Key        []byte
	Remote     string
	LastSeen   time.Time
	IdleTTL    time.Duration
	// approved 只有内存意义：注册后 pending，管理员批准才置 true 并允许任务下发。
	// 服务端重启后密钥丢失，植入体必须重新注册走新一轮审批。
	approved bool
}

type httpListener struct {
	row    db.C2Listener
	cfg    ListenerConfig
	srv    *http.Server
	ln     net.Listener
	done   chan struct{}
	closed sync.Once
}

func New(pg *db.DB, resolve SecretResolver) *Manager {
	return &Manager{
		pg:        pg,
		resolve:   resolve,
		guard:     protocol.NewReplayGuard(),
		listeners: map[int64]*httpListener{},
		sessions:  map[string]*sessionState{},
		sweepStop: make(chan struct{}),
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func resolveEndpointPath(prefix, override, defName string) string {
	ov := strings.TrimSpace(override)
	if ov == "" {
		return prefix + defName
	}
	if strings.HasPrefix(ov, "/") {
		cleaned := path.Clean(ov)
		if cleaned == "/" || cleaned == "." {
			return prefix + defName
		}
		return cleaned
	}
	trimmed := strings.TrimLeft(path.Clean("/"+ov), "/")
	if trimmed == "" || trimmed == "." {
		return prefix + defName
	}
	return prefix + trimmed
}

func buildListenerTLSConfig(row *db.C2Listener, cfg ListenerConfig) (*tls.Config, error) {
	hasCert := strings.TrimSpace(cfg.TLSCertPEM) != ""
	hasKey := strings.TrimSpace(cfg.TLSKeyPEM) != ""
	if hasCert != hasKey {
		return nil, errors.New("tls_cert_pem 与 tls_key_pem 必须同时配置")
	}
	if hasCert && hasKey {
		cert, err := tls.X509KeyPair([]byte(cfg.TLSCertPEM), []byte(cfg.TLSKeyPEM))
		if err != nil {
			return nil, fmt.Errorf("解析监听器 TLS 证书失败: %w", err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}, nil
	}
	if !strings.EqualFold(row.Kind, "https") {
		return nil, nil
	}
	// Auto-generate an ephemeral ECDSA self-signed cert when kind=="https" and no PEM pair was supplied.
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("生成临时 TLS 密钥失败: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("生成证书序列号失败: %w", err)
	}
	now := time.Now()
	tmpl := x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "c2-listener"},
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
	addHost(row.BindHost)
	if u, err := url.Parse(row.BaseURL); err == nil {
		addHost(u.Hostname())
	}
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

// StartHTTP binds an HTTP or HTTPS listener and serves its beacon endpoints.
// Safe failure: a bind or config error leaves the DB row untouched and returns the error.
func (m *Manager) StartHTTP(ctx context.Context, listenerID int64) error {
	m.startMu.Lock()
	defer m.startMu.Unlock()
	row, err := m.pg.GetC2Listener(listenerID)
	if err != nil || row == nil {
		return fmt.Errorf("监听器不存在")
	}
	kind := strings.ToLower(strings.TrimSpace(row.Kind))
	if kind != "http" && kind != "https" {
		return fmt.Errorf("监听器 %d 不是 HTTP/HTTPS 类型", listenerID)
	}
	m.mu.Lock()
	_, exists := m.listeners[listenerID]
	m.mu.Unlock()
	if exists {
		// 已在监听：把可能残留的 error/stopped 状态纠正回来，避免页面一直显示错误。
		_ = m.pg.SetC2ListenerStatus(listenerID, "running")
		return nil
	}
	cfg := ParseListenerConfig(row.Config)
	tlsCfg, err := buildListenerTLSConfig(row, cfg)
	if err != nil {
		return err
	}
	addr := net.JoinHostPort(row.BindHost, strconv.Itoa(row.Port))
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", addr, err)
	}
	ln := rawLn
	if tlsCfg != nil {
		ln = tls.NewListener(rawLn, tlsCfg)
	}

	prefix := "/c2/" + row.PathToken + "/"
	regPath := resolveEndpointPath(prefix, cfg.RegisterURI, "register")
	pollPath := resolveEndpointPath(prefix, cfg.PollURI, "poll")
	resPath := resolveEndpointPath(prefix, cfg.ResultURI, "result")

	maxBody := m.maxEnvelopeBody(cfg)
	mux := http.NewServeMux()
	mux.HandleFunc(regPath, m.handleRegister(row, cfg))
	mux.HandleFunc(pollPath, m.handlePoll(row, cfg, maxBody))
	mux.HandleFunc(resPath, m.handleResult(row, cfg, maxBody))
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 只接受本监听器配置的端点路径；其他路径一律 404，避免指纹与误路由。
		switch r.URL.Path {
		case regPath, pollPath, resPath:
		default:
			http.NotFound(w, r)
			return
		}
		if len(cfg.ResponseHeaders) > 0 {
			for k, v := range cfg.ResponseHeaders {
				if strings.TrimSpace(k) != "" {
					w.Header().Set(k, v)
				}
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		mux.ServeHTTP(w, r)
	}), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	hl := &httpListener{row: *row, cfg: cfg, srv: srv, ln: ln, done: make(chan struct{})}
	m.mu.Lock()
	m.listeners[listenerID] = hl
	m.mu.Unlock()
	// 会话密钥只存在内存：进程重启/重新绑定后旧会话的密钥已经不存在，DB 里却
	// 还留着 online。不先置 offline 的话，页面会显示一排点不动的「在线」会话，
	// 对新会话下任务也会 401。
	if _, err := m.pg.Exec(`UPDATE c2_sessions SET status='offline' WHERE listener_id=$1 AND status='online'`, listenerID); err != nil {
		log.Printf("[c2] 重置监听器 %d 旧会话状态失败: %v", listenerID, err)
	}
	_ = m.pg.SetC2ListenerStatus(listenerID, "running")
	protoLabel := "HTTP"
	if tlsCfg != nil {
		protoLabel = "HTTPS"
	}
	m.event(listenerID, 0, "info", "listener", protoLabel+" 监听器已启动: "+addr)
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		err := srv.Serve(ln)
		close(hl.done)
		m.mu.Lock()
		if m.listeners[listenerID] == hl {
			delete(m.listeners, listenerID)
		}
		m.mu.Unlock()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[c2] %s listener %d 退出: %v", protoLabel, listenerID, err)
			_ = m.pg.SetC2ListenerStatus(listenerID, "error")
			m.event(listenerID, 0, "error", "listener", protoLabel+" 监听器退出: "+err.Error())
		}
	}()
	return nil
}

func (m *Manager) maxEnvelopeBody(cfg ListenerConfig) int64 {
	maxBody := m.guard.Config().MaxBody
	if cfg.MaxOutputBytes > 0 {
		needed := int64(cfg.MaxOutputBytes)*4/3 + (64 << 10)
		if needed > maxBody {
			maxBody = needed
		}
	}
	if maxBody < maxRegisterBody {
		maxBody = maxRegisterBody
	}
	return maxBody
}

// StopHTTP closes one listener and marks its sessions offline.
func (m *Manager) StopHTTP(ctx context.Context, listenerID int64) error {
	m.mu.Lock()
	hl := m.listeners[listenerID]
	delete(m.listeners, listenerID)
	var dead []string
	for sid, s := range m.sessions {
		if s.ListenerID == listenerID {
			dead = append(dead, sid)
			delete(m.sessions, sid)
		}
	}
	m.mu.Unlock()
	if hl != nil {
		_ = hl.srv.Close()
	}
	_ = m.pg.SetC2ListenerStatus(listenerID, "stopped")
	m.mu.Lock()
	for _, sid := range dead {
		// 会话密钥已丢弃，重放游标也必须一起清掉；否则 seqs 会随注册次数只增不减。
		m.guard.ForgetSession(sid)
	}
	m.mu.Unlock()
	_, err := m.pg.Exec(`UPDATE c2_sessions SET status='offline' WHERE listener_id=$1 AND status IN ('online','pending')`, listenerID)
	// 会话已经不可用，挂在它上面的 pending/delivered 任务永远不会再有结果；
	// 不置终态会让 UI 一直显示「待下发/已下发」，也挡住任务列表的清理。
	_, _ = m.pg.Exec(`UPDATE c2_tasks SET status='failed', error='会话已离线，任务未完成', finished_at=now()
WHERE status IN ('pending','delivered') AND session_id IN (SELECT id FROM c2_sessions WHERE listener_id=$1)`, listenerID)
	m.event(listenerID, 0, "info", "listener", "HTTP 监听器已停止")
	return err
}

// StopAll is used on server shutdown.
func (m *Manager) StopAll() {
	m.sweepClose.Do(func() { close(m.sweepStop) })
	m.mu.Lock()
	ids := make([]int64, 0, len(m.listeners))
	for id := range m.listeners {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.StopHTTP(context.Background(), id)
	}
	m.wg.Wait()
}

// ResumeRunning restarts listeners left in running state after a process restart.
func (m *Manager) ResumeRunning(ctx context.Context) {
	rows, err := m.pg.ListC2Listeners(0)
	if err != nil {
		return
	}
	for _, l := range rows {
		// error 也要重试：上一次启动时旧进程可能还占着端口，绑定失败会留下
		// error；只在 status==running 时恢复会让监听器永久停摆，必须人工重启。
		kind := strings.ToLower(strings.TrimSpace(l.Kind))
		if (kind == "http" || kind == "https") && (l.Status == "running" || l.Status == "error") {
			if err := m.StartHTTP(ctx, l.ID); err != nil {
				log.Printf("[c2] 恢复监听器 %d 失败: %v", l.ID, err)
				_ = m.pg.SetC2ListenerStatus(l.ID, "error")
			}
		}
	}
	m.startStaleSweeper()
}

// SweepStaleSessions marks sessions past the heartbeat TTL as offline.
//
// DB rows were only flipped to offline when a listener stopped, so an implant
// that got killed (or a container that went away) kept showing 「在线」 forever
// in the UI. pending 会话同样按心跳判定：心跳停了意味着植入体已不在，留一条
// 永远等不到的 pending 只会诱导管理员批准一条死会话。
func (m *Manager) SweepStaleSessions() int64 {
	if m == nil || m.pg == nil {
		return 0
	}
	// 先清内存：密钥/游标不能只靠「下次注册」才回收，否则进程长时间运行会一直涨。
	m.pruneStaleSessions()

	customTTLs := map[int64]int{}
	m.mu.Lock()
	for lid, hl := range m.listeners {
		if hl != nil {
			customTTLs[lid] = int(hl.cfg.EffectiveIdleTTL().Seconds())
		}
	}
	m.mu.Unlock()

	var total int64
	defaultSecs := int(defaultSessionIdleTTL().Seconds())
	for lid, secs := range customTTLs {
		if secs <= 0 || secs == defaultSecs {
			delete(customTTLs, lid)
			continue
		}
		res, err := m.pg.Exec(
			`UPDATE c2_sessions SET status='offline' WHERE listener_id=$1 AND status IN ('online','pending') AND last_seen < now() - make_interval(secs => $2)`,
			lid, secs)
		if err != nil {
			log.Printf("[c2] 监听器 %d 过期会话置离线失败: %v", lid, err)
			continue
		}
		_, _ = m.pg.Exec(`UPDATE c2_tasks SET status='failed', error='会话心跳超时，任务未完成', finished_at=now()
WHERE status IN ('pending','delivered') AND session_id IN (
  SELECT id FROM c2_sessions WHERE listener_id=$1 AND status='offline' AND last_seen < now() - make_interval(secs => $2))`,
			lid, secs)
		if n, err := res.RowsAffected(); err == nil {
			total += n
		}
	}

	var excluded []int64
	for lid := range customTTLs {
		excluded = append(excluded, lid)
	}
	var resErr error
	var n int64
	if len(excluded) == 0 {
		res, err := m.pg.Exec(
			`UPDATE c2_sessions SET status='offline' WHERE status IN ('online','pending') AND last_seen < now() - make_interval(secs => $1)`,
			defaultSecs)
		resErr = err
		if err == nil {
			n, _ = res.RowsAffected()
			_, _ = m.pg.Exec(`UPDATE c2_tasks SET status='failed', error='会话心跳超时，任务未完成', finished_at=now()
WHERE status IN ('pending','delivered') AND session_id IN (
  SELECT id FROM c2_sessions WHERE status='offline' AND last_seen < now() - make_interval(secs => $1))`,
				defaultSecs)
		}
	} else {
		res, err := m.pg.Exec(
			`UPDATE c2_sessions SET status='offline' WHERE NOT (listener_id = ANY($1)) AND status IN ('online','pending') AND last_seen < now() - make_interval(secs => $2)`,
			excluded, defaultSecs)
		resErr = err
		if err == nil {
			n, _ = res.RowsAffected()
			_, _ = m.pg.Exec(`UPDATE c2_tasks SET status='failed', error='会话心跳超时，任务未完成', finished_at=now()
WHERE status IN ('pending','delivered') AND session_id IN (
  SELECT id FROM c2_sessions WHERE NOT (listener_id = ANY($1)) AND status='offline' AND last_seen < now() - make_interval(secs => $2))`,
				excluded, defaultSecs)
		}
	}
	if resErr != nil {
		log.Printf("[c2] 过期会话置离线失败: %v", resErr)
		return total
	}
	return total + n
}

// pruneStaleSessions drops expired in-memory sessions and their replay cursors.
func (m *Manager) pruneStaleSessions() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for sid, st := range m.sessions {
		ttl := st.IdleTTL
		if ttl <= 0 {
			ttl = defaultSessionIdleTTL()
		}
		if time.Since(st.LastSeen) >= ttl {
			delete(m.sessions, sid)
			m.guard.ForgetSession(sid)
		}
	}
}

// startStaleSweeper runs SweepStaleSessions once a minute until StopAll.
func (m *Manager) startStaleSweeper() {
	m.sweepOnce.Do(func() {
		m.wg.Add(1)
		go func() {
			defer m.wg.Done()
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				select {
				case <-m.sweepStop:
					return
				case <-t.C:
					m.SweepStaleSessions()
				}
			}
		}()
	})
}

// ApproveSession flips a pending session to online (审批放行). The in-memory key
// must still exist and not have exceeded sessionIdleTTL — a process restart throws
// keys away, and approving an expired/missing session would hand out a 「已批准」
// receipt that can never work.
func (m *Manager) ApproveSession(ctx context.Context, sessionDBID int64) error {
	m.mu.Lock()
	var matchedSID string
	var st *sessionState
	for sid, cand := range m.sessions {
		if cand.DBID == sessionDBID {
			matchedSID = sid
			st = cand
			break
		}
	}
	var expired bool
	if st != nil {
		ttl := st.IdleTTL
		if ttl <= 0 {
			ttl = defaultSessionIdleTTL()
		}
		if time.Since(st.LastSeen) >= ttl {
			expired = true
			delete(m.sessions, matchedSID)
			m.guard.ForgetSession(matchedSID)
		}
	}
	m.mu.Unlock()
	if st == nil {
		return errors.New("会话密钥不在内存（服务端可能已重启或会话已过期），请等待植入体重新注册后再审批")
	}
	if expired {
		if m.pg != nil {
			_, _ = m.pg.Exec(`UPDATE c2_sessions SET status='offline' WHERE id=$1 AND status='pending'`, sessionDBID)
		}
		return errors.New("会话已超过心跳 TTL（已过期置离线），请等待植入体重新注册后再审批")
	}
	listenerID, who, err := m.pg.ApproveC2Session(sessionDBID)
	if err != nil {
		if errors.Is(err, db.ErrC2SessionNotPending) {
			return errors.New("会话不在待审批状态")
		}
		return err
	}
	m.mu.Lock()
	st.approved = true
	m.mu.Unlock()
	m.event(listenerID, sessionDBID, "info", "approval",
		fmt.Sprintf("会话 #%d (%s) 已批准上线", sessionDBID, who))
	return nil
}

// RejectSession flips a pending session to its terminal rejected state and
// throws the session key away: poll 401s from now on, and the operator must
// revoke the payload if the host is not expected back.
func (m *Manager) RejectSession(ctx context.Context, sessionDBID int64) error {
	listenerID, host, err := m.pg.RejectC2Session(sessionDBID)
	if err != nil {
		if errors.Is(err, db.ErrC2SessionNotPending) {
			return errors.New("会话不在待审批状态")
		}
		return err
	}
	m.mu.Lock()
	var sid string
	for s, cand := range m.sessions {
		if cand.DBID == sessionDBID {
			sid = s
			delete(m.sessions, s)
			break
		}
	}
	if sid != "" {
		m.guard.ForgetSession(sid)
	}
	m.mu.Unlock()
	m.event(listenerID, sessionDBID, "warn", "approval",
		fmt.Sprintf("会话 #%d (%s) 已拒绝（终态）", sessionDBID, host))
	return nil
}

type registerReq struct {
	PayloadToken string `json:"payload_token"`
	TS           int64  `json:"ts"`
	Nonce        string `json:"nonce"`
	Host         string `json:"host"`
	Username     string `json:"username"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	PID          int    `json:"pid"`
}

func tokenHash(tok string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(tok)))
	return hex.EncodeToString(sum[:])
}

func (m *Manager) handleRegister(listener *db.C2Listener, cfg ListenerConfig) http.HandlerFunc {
	idleTTL := cfg.EffectiveIdleTTL()
	autoApprove := cfg.AutoApprove()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxRegisterBody))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		var req registerReq
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if err := m.guard.CheckTS(req.TS); err != nil {
			http.Error(w, "stale", http.StatusUnauthorized)
			return
		}
		payload, pl, err := m.pg.C2PayloadByToken(tokenHash(req.PayloadToken))
		if err != nil || payload == nil || pl == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if pl.ID != listener.ID || !constantEq(pl.PathToken, listener.PathToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		secret, err := m.resolve(r.Context(), payload.SecretRef)
		if err != nil || secret == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		sig := r.Header.Get(cfg.SignHeader)
		if sig == "" && !strings.EqualFold(cfg.SignHeader, defaultSignHeader) {
			sig = r.Header.Get(defaultSignHeader)
		}
		if !protocol.VerifySign([]byte(secret), body, sig) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		// 每个监听器的在内存会话上限：有效载荷被泄露时也不能无限堆内存。
		m.mu.Lock()
		live := 0
		for sid, st := range m.sessions {
			stTTL := st.IdleTTL
			if stTTL <= 0 {
				stTTL = idleTTL
			}
			if time.Since(st.LastSeen) >= stTTL {
				delete(m.sessions, sid)
				m.guard.ForgetSession(sid)
				continue
			}
			if st.ListenerID == listener.ID {
				live++
			}
		}
		if live >= cfg.MaxSessions {
			m.mu.Unlock()
			http.Error(w, "too many sessions", http.StatusTooManyRequests)
			return
		}
		err = m.guard.UseNonce(req.Nonce, req.TS)
		m.mu.Unlock()
		if err != nil {
			http.Error(w, "replay", http.StatusUnauthorized)
			return
		}
		sessionID := randomHex(16)
		key, err := protocol.DeriveSessionKey([]byte(secret), listener.PathToken, sessionID)
		if err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		status := "pending"
		if autoApprove {
			status = "online"
		}
		sess := db.C2Session{ListenerID: listener.ID, SessionID: sessionID, Host: req.Host,
			Username: req.Username, OS: req.OS, Arch: req.Arch, PID: req.PID,
			RemoteAddr: remoteHost(r), Status: status}
		if err := m.pg.UpsertC2Session(&sess); err != nil {
			log.Printf("[c2] 写入会话失败: %v", err)
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		m.mu.Lock()
		m.sessions[sessionID] = &sessionState{
			DBID:       sess.ID,
			ListenerID: listener.ID,
			Key:        key,
			Remote:     remoteHost(r),
			LastSeen:   time.Now(),
			IdleTTL:    idleTTL,
			approved:   autoApprove,
		}
		m.mu.Unlock()
		if autoApprove {
			m.event(listener.ID, sess.ID, "info", "approval",
				fmt.Sprintf("实验环境自动放行会话 #%d %s@%s (%s/%s)", sess.ID, req.Username, req.Host, req.OS, req.Arch))
		} else {
			m.event(listener.ID, sess.ID, "warn", "session",
				fmt.Sprintf("植入体注册待审批 #%d %s@%s (%s/%s)", sess.ID, req.Username, req.Host, req.OS, req.Arch))
		}
		writeJSON(w, map[string]any{
			"session_id":   sessionID,
			"poll_seconds": cfg.PollSeconds,
			"jitter_pct":   cfg.JitterPct,
			"server_ts":    time.Now().Unix(),
		})
	}
}

type envelope struct {
	TS  int64 `json:"ts"`
	Seq int64 `json:"seq"`
}

func extractSID(r *http.Request, cfg ListenerConfig) string {
	if cfg.SessionCookie != "" {
		if c, err := r.Cookie(cfg.SessionCookie); err == nil && strings.TrimSpace(c.Value) != "" {
			return strings.TrimSpace(c.Value)
		}
	}
	return r.URL.Query().Get("sid")
}

func extractEnvelopeField(body []byte, field string) (string, bool) {
	if field == "" {
		field = defaultEnvelopeField
	}
	if field == defaultEnvelopeField {
		var enc struct {
			Data string `json:"data"`
		}
		if json.Unmarshal(body, &enc) != nil {
			return "", false
		}
		return enc.Data, true
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return "", false
	}
	v, ok := m[field]
	if !ok {
		return "", false
	}
	s, ok := v.(string)
	return s, ok
}

func (m *Manager) sessionFor(listenerID int64, sid string) (*sessionState, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sid]
	if !ok || s.ListenerID != listenerID {
		return nil, false
	}
	ttl := s.IdleTTL
	if ttl <= 0 {
		ttl = defaultSessionIdleTTL()
	}
	if time.Since(s.LastSeen) > ttl {
		delete(m.sessions, sid)
		m.guard.ForgetSession(sid)
		return nil, false
	}
	return s, true
}

// touchSession updates LastSeen under the manager lock. Poll/result handlers used
// to assign it directly while register/sessionFor read it under the lock
// (data race; -race would flag it).
func (m *Manager) touchSession(sid string, s *sessionState) {
	m.mu.Lock()
	if cur, ok := m.sessions[sid]; ok && cur == s {
		s.LastSeen = time.Now()
	}
	m.mu.Unlock()
}

func (m *Manager) handlePoll(listener *db.C2Listener, cfg ListenerConfig, maxBody int64) http.HandlerFunc {
	envField := cfg.EnvelopeField
	tasksPerPoll := cfg.TasksPerPoll
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sid := extractSID(r, cfg)
		s, ok := m.sessionFor(listener.ID, sid)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		sealedIn, ok := extractEnvelopeField(body, envField)
		if !ok {
			http.Error(w, "bad envelope", http.StatusBadRequest)
			return
		}
		pt, err := protocol.Open(s.Key, sealedIn)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var env envelope
		if json.Unmarshal(pt, &env) != nil || m.guard.CheckTS(env.TS) != nil {
			http.Error(w, "stale", http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		err = m.guard.NextSeq(sid, env.Seq)
		m.mu.Unlock()
		if err != nil {
			http.Error(w, "replay", http.StatusUnauthorized)
			return
		}
		m.touchSession(sid, s)
		// 未审批的会话照常续心跳（pending 列表能看到它是活的），但不下发任何任务：
		// 审批是能力边界，等待审批期间对植入体只表现为「没有任务」。
		if !m.sessionApproved(sid) {
			_ = m.pg.TouchC2Session(s.DBID, s.Remote, "pending")
			resp, _ := json.Marshal(map[string]any{"ts": time.Now().Unix(), "tasks": []any{}, "pending": true})
			sealed, serr := protocol.Seal(s.Key, resp)
			if serr != nil {
				http.Error(w, "internal", http.StatusInternalServerError)
				return
			}
			writeJSON(w, map[string]any{envField: sealed})
			return
		}
		_ = m.pg.TouchC2Session(s.DBID, s.Remote, "online")
		tasks, err := m.pg.TakePendingC2Tasks(s.DBID, tasksPerPoll)
		if err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		type wireTask struct {
			ID      int64  `json:"id"`
			Command string `json:"command"`
		}
		out := make([]wireTask, 0, len(tasks))
		for _, t := range tasks {
			out = append(out, wireTask{ID: t.ID, Command: t.Command})
		}
		resp, _ := json.Marshal(map[string]any{"ts": time.Now().Unix(), "tasks": out})
		sealed, err := protocol.Seal(s.Key, resp)
		if err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{envField: sealed})
	}
}

type resultPayload struct {
	TaskID    int64  `json:"task_id"`
	Status    string `json:"status"`
	Output    string `json:"output"`
	Error     string `json:"error"`
	Truncated bool   `json:"truncated"`
}

func normalizeResultStatus(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "done":
		return "done", true
	case "failed", "error":
		return "failed", true
	default:
		return "", false
	}
}

// truncateUTF8Bytes trims s to at most maxBytes without splitting a multi-byte UTF-8 rune.
func truncateUTF8Bytes(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s, false
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return strings.ToValidUTF8(s[:cut], "\uFFFD"), true
}

func (m *Manager) handleResult(listener *db.C2Listener, cfg ListenerConfig, maxBody int64) http.HandlerFunc {
	envField := cfg.EnvelopeField
	maxOutput := cfg.MaxOutputBytes
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sid := extractSID(r, cfg)
		s, ok := m.sessionFor(listener.ID, sid)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		sealedIn, ok := extractEnvelopeField(body, envField)
		if !ok {
			http.Error(w, "bad envelope", http.StatusBadRequest)
			return
		}
		pt, err := protocol.Open(s.Key, sealedIn)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var env envelope
		if json.Unmarshal(pt, &env) != nil || m.guard.CheckTS(env.TS) != nil {
			http.Error(w, "stale", http.StatusUnauthorized)
			return
		}
		var res resultPayload
		if json.Unmarshal(pt, &res) != nil || res.TaskID <= 0 {
			http.Error(w, "bad result", http.StatusBadRequest)
			return
		}
		normStatus, validStatus := normalizeResultStatus(res.Status)
		if !validStatus {
			http.Error(w, "bad status", http.StatusBadRequest)
			return
		}
		if !m.envelopeSeqOK(s, sid, env.Seq) {
			http.Error(w, "replay", http.StatusUnauthorized)
			return
		}
		if !m.sessionApproved(sid) {
			_ = m.pg.TouchC2Session(s.DBID, s.Remote, "pending")
			http.Error(w, "session pending approval", http.StatusForbidden)
			return
		}
		m.touchSession(sid, s)
		_ = m.pg.TouchC2Session(s.DBID, s.Remote, "online")
		out, cut := truncateUTF8Bytes(res.Output, maxOutput)
		truncated := res.Truncated || cut
		if err := m.pg.CompleteC2TaskForSession(s.DBID, res.TaskID, normStatus, out, res.Error, truncated); err != nil {
			if errors.Is(err, db.ErrC2TaskNotOpen) {
				http.Error(w, "task closed", http.StatusConflict)
				return
			}
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}
}

func (m *Manager) sessionApproved(sid string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sid]
	return ok && s.approved
}

func (m *Manager) envelopeSeqOK(s *sessionState, sid string, seq int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.guard.NextSeq(sid, seq) == nil
}

// EnqueueTask queues one command for a session. approval should be "approved"
// (default) or "required" when the UI wants an explicit operator decision.
// 只有 online（已审批）的会话能收任务；pending/offline/rejected 一律拒绝。
func (m *Manager) EnqueueTask(ctx context.Context, sessionDBID int64, command, approval string) (int64, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return 0, errors.New("command 必填")
	}
	sess, err := m.pg.GetC2Session(sessionDBID)
	if err != nil || sess == nil {
		return 0, errors.New("C2 会话不存在")
	}
	if sess.Status != "online" {
		if sess.Status == "pending" {
			return 0, errors.New("会话待审批：请先在 C2 页批准后再下发任务")
		}
		return 0, errors.New("会话不在线")
	}
	if approval != "required" && approval != "rejected" {
		approval = "approved"
	}
	t := &db.C2Task{SessionID: sessionDBID, Command: command, ApprovalStatus: approval}
	if err := m.pg.CreateC2Task(t); err != nil {
		return 0, err
	}
	m.event(sess.ListenerID, sess.ID, "info", "task", fmt.Sprintf("任务 #%d 入队: %s", t.ID, firstLine(command, 80)))
	return t.ID, nil
}

func firstLine(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	runes := []rune(s)
	if len(runes) <= n {
		return s
	}
	return string(runes[:n]) + "…"
}

func (m *Manager) event(listenerID, sessionID int64, level, category, msg string) {
	_ = m.pg.AppendC2Event(db.C2Event{ListenerID: listenerID, SessionID: sessionID,
		Level: level, Category: category, Message: msg})
}

func constantEq(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func remoteHost(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
