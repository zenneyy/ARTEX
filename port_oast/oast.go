// Package port_oast 实现带外回调检测（OAST）的 HTTP 与多协议接收端。
//
// 原理：agent 用 oast_token 铸造不可猜测的、绑定任务的回调 token，把携带
// token 的 URL/主机名注入 payload；目标（或其服务器组件）回连监听器即证明
// 请求成立——专门解决 WAF 吞掉回显、应用层无回显场景（盲 SSRF、XXE、无回显
// SQLi/RCE 的 HTTP/DNS/LDAP/SMTP/RMI/SMB 外带）下"看不见 = 不确定"的问题。
// 回调经 oast_poll 或内存态 Subscribe 推送总线取回，命中后由 server 注入的
// 钩子自动生成发现草稿（finding draft）。
//
// 安全性质：
//   - 默认关闭，由操作员在 config.json 的 oast 段或运行时配置显式开启。
//   - 默认监听器拒绝绑定任何非 loopback 地址（除非显式配置 AllowExternalCallbacks）。
//     公网可达性由操作员用隧道/端口转发解决（external_base 配置公网入口）。
//   - 未知、过期或超速的回调在读取请求体前即丢弃，返回正常响应但不落库，
//     避免未认证扫描流量消耗内存缓冲或灌满数据库。
package port_oast

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

// TokenLength 是回调 token 的默认 base32 字符数。12 字符携带 60 比特熵，对短生命
// 周期的任务 token 远超猜测范围。可通过 config.OAST.TokenLength 动态调整。
const TokenLength = 12

const (
	minTokenLength = 8
	maxTokenLength = 64

	// DefaultTTL 是铸造 token 的默认有效期。
	DefaultTTL = time.Hour
	// MaxTTL 是铸造 token 的最大有效期。
	MaxTTL = 24 * time.Hour
	// MaxBodyBytes 是回调请求体入库前的截断上限。
	MaxBodyBytes = 64 << 10
	// maxTokenPerSec / maxGlobalPerS 是回调限速（每 token 每秒 / 全局每秒）。
	maxTokenPerSec = 20
	maxGlobalPerS  = 200

	subscriberQueueCap = 64
	maxRespondersCap   = 4096
)

// OASTInteraction aliases db.OASTInteraction so callers can use port_oast.OASTInteraction directly.
type OASTInteraction = db.OASTInteraction

// tokenAlphabet 生成小写 base32 字符集（a-z2-7）。
var tokenAlphabet = base32.StdEncoding.WithPadding(base32.NoPadding)

// Store 是 port_oast 需要的存储能力，*db.DB 满足它。定义成接口是为了让包内
// 测试可以用内存实现跑全量语义（不依赖 PostgreSQL）。
type Store interface {
	EnsureOASTTables() error
	InsertOASTToken(token string, taskID int64, label string, expiresAt time.Time) error
	LookupOASTToken(token string) (db.OASTToken, bool, error)
	InsertOASTInteraction(in db.OASTInteraction) (int64, error)
	ListOASTInteractions(token string, afterID int64, limit int) ([]db.OASTInteraction, error)
	MarkOASTInteractionFinding(id, findingID int64) error
}

// SettingStore is an optional interface satisfied by *db.DB for loading runtime
// OAST overrides from the settings table during ReloadOAST.
type SettingStore interface {
	GetSetting(key string) (string, bool, error)
}

// Config 控制监听器与回调地址构造。
type Config struct {
	// ListenAddr 是监听地址，默认只接受 loopback 主机（127.0.0.1 / ::1 / localhost），
	// 除非 AllowExternalCallbacks 为 true。
	ListenAddr string
	// ExternalBase 是外部可达的回调基地址（例如操作员自建隧道的 HTTPS 端点）。
	// 为空时铸造的 URL 指向 loopback 监听器，仅同机测试可用。
	ExternalBase string
	// Zone 可选：设置后铸造 host 形态回调（token.zone），适配只需要主机名的
	// payload（若开启 DNSListenAddr 则由内置 DNS 应答机解析）。
	Zone string

	// 可选多协议监听器地址（默认仅允许 loopback，如 127.0.0.1:0 或 127.0.0.1:5353）。
	DNSListenAddr  string
	LDAPListenAddr string
	SMTPListenAddr string
	RMIListenAddr  string
	SMBListenAddr  string

	// TokenLength overrides the generated/accepted base32 token length (0 = use config.Snapshot() / default 12).
	TokenLength int
	// SMTPBanner overrides the SMTP 220 greeting banner when non-empty.
	SMTPBanner string
	// AllowExternalCallbacks permits binding non-loopback listen addresses when explicitly enabled.
	AllowExternalCallbacks bool

	// Optional external host:port (or :port) mappings when tunnels map public ports to ephemeral local ports.
	ExternalLDAPAddr string
	ExternalRMIAddr  string
	ExternalSMTPAddr string
	ExternalSMBHost  string
}

// Token 是一枚铸造好的回调 token 及 agent 应注入的地址。
type Token struct {
	Token        string    `json:"token"`
	CallbackURL  string    `json:"callback_url"`
	CallbackHost string    `json:"callback_host,omitempty"`
	CallbackDNS  string    `json:"callback_dns,omitempty"`
	CallbackLDAP string    `json:"callback_ldap,omitempty"`
	CallbackRMI  string    `json:"callback_rmi,omitempty"`
	CallbackSMTP string    `json:"callback_smtp,omitempty"`
	CallbackSMB  string    `json:"callback_smb,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// CallbackHook 在回调命中落库后被调用，返回为其创建的发现草稿 id（<=0 表示
// 本次不联动）。server 注入 findings 写入实现，避免包依赖倒置。
type CallbackHook func(it db.OASTInteraction) (findingID int64, err error)

type oastSubscriber struct {
	id     uint64
	taskID int64
	ch     chan db.OASTInteraction
	closed atomic.Bool
}

type tokenResponderEntry struct {
	resp      TokenResponder
	expiresAt time.Time
	dnsHits   atomic.Int64
}

// OAST 是一个运行中的 HTTP 及多协议（DNS/LDAP/SMTP/RMI/SMB）回调监听器，背后是 OAST 表。
type OAST struct {
	store   Store
	limiter *rateLimiter
	now     func() time.Time

	mu           sync.RWMutex
	cfg          Config
	server       *http.Server
	ln           net.Listener
	httpDone     chan struct{}
	dnsAddr      string
	ldapAddr     string
	smtpAddr     string
	rmiAddr      string
	smbAddr      string
	multiClosers []func()
	multiWG      sync.WaitGroup

	hookMu sync.RWMutex
	hook   CallbackHook

	subMu     sync.RWMutex
	nextSubID uint64
	subs      map[uint64]*oastSubscriber

	respMu     sync.RWMutex
	responders map[string]*tokenResponderEntry

	closeOnce sync.Once
	closed    atomic.Bool
}

// ConfigFromSnapshot builds a port_oast Config from config.Snapshot().Config.OAST.
func ConfigFromSnapshot() Config {
	oc := config.Snapshot().Config.OAST
	return Config{
		ListenAddr:             strings.TrimSpace(oc.ListenAddr),
		ExternalBase:           strings.TrimSpace(oc.ExternalBase),
		Zone:                   strings.TrimSpace(oc.Zone),
		DNSListenAddr:          strings.TrimSpace(oc.DNSListenAddr),
		LDAPListenAddr:         strings.TrimSpace(oc.LDAPListenAddr),
		SMTPListenAddr:         strings.TrimSpace(oc.SMTPListenAddr),
		RMIListenAddr:          strings.TrimSpace(oc.RMIListenAddr),
		SMBListenAddr:          strings.TrimSpace(oc.SMBListenAddr),
		TokenLength:            oc.TokenLength,
		SMTPBanner:             strings.TrimSpace(oc.SMTPBanner),
		AllowExternalCallbacks: oc.AllowExternalCallbacks,
	}
}

// OpenFromSnapshot opens an OAST instance using config.Snapshot().Config.OAST (defaulting ListenAddr to 127.0.0.1:0 if unset).
func OpenFromSnapshot(store Store) (*OAST, error) {
	cfg := ConfigFromSnapshot()
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	return Open(store, cfg)
}

// Open 校验配置、确保 OAST 表存在并启动监听器。用 Close 停止。
func Open(store Store, cfg Config) (*OAST, error) {
	if store == nil {
		return nil, errors.New("port_oast: store is required")
	}
	if err := validateConfig(&cfg); err != nil {
		return nil, err
	}
	if err := store.EnsureOASTTables(); err != nil {
		return nil, fmt.Errorf("port_oast: ensure tables: %w", err)
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("port_oast: listen on %s: %w", cfg.ListenAddr, err)
	}
	o := &OAST{
		store:      store,
		cfg:        cfg,
		ln:         ln,
		limiter:    newRateLimiter(maxGlobalPerS, maxTokenPerSec),
		now:        time.Now,
		subs:       make(map[uint64]*oastSubscriber),
		responders: make(map[string]*tokenResponderEntry),
	}
	o.startHTTPServer(ln)
	if err := o.startMultiProto(); err != nil {
		_ = o.Close()
		return nil, err
	}
	return o, nil
}

func (o *OAST) startHTTPServer(ln net.Listener) {
	srv := &http.Server{
		Handler:           http.HandlerFunc(o.handle),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	done := make(chan struct{})
	o.server = srv
	o.ln = ln
	o.httpDone = done
	go func() {
		defer close(done)
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[oast] listener stopped: %v", err)
		}
	}()
}

// ReloadOAST updates active OAST settings from explicit config or, when omitted,
// from config.Snapshot().Config.OAST plus optional DB runtime overrides (settings table).
// Listen addresses that change are rebound atomically; failing to bind preserves the
// existing running listeners and returns an error.
func (o *OAST) ReloadOAST(cfgs ...Config) error {
	if o == nil {
		return errors.New("port_oast: nil OAST instance")
	}
	if o.closed.Load() {
		return errors.New("port_oast: listener is closed")
	}

	var nextCfg Config
	if len(cfgs) > 0 {
		nextCfg = cfgs[0]
		if strings.TrimSpace(nextCfg.ListenAddr) == "" {
			o.mu.RLock()
			nextCfg.ListenAddr = o.cfg.ListenAddr
			o.mu.RUnlock()
		}
	} else {
		nextCfg = o.loadEffectiveConfig()
	}

	if err := validateConfig(&nextCfg); err != nil {
		return err
	}

	o.mu.Lock()
	if o.closed.Load() {
		o.mu.Unlock()
		return errors.New("port_oast: listener is closed")
	}
	prevCfg := o.cfg
	boundHTTP := ""
	if o.ln != nil {
		boundHTTP = o.ln.Addr().String()
	}
	httpChanged := nextCfg.ListenAddr != prevCfg.ListenAddr && nextCfg.ListenAddr != boundHTTP
	multiChanged := (nextCfg.DNSListenAddr != prevCfg.DNSListenAddr && nextCfg.DNSListenAddr != o.dnsAddr) ||
		(nextCfg.LDAPListenAddr != prevCfg.LDAPListenAddr && nextCfg.LDAPListenAddr != o.ldapAddr) ||
		(nextCfg.SMTPListenAddr != prevCfg.SMTPListenAddr && nextCfg.SMTPListenAddr != o.smtpAddr) ||
		(nextCfg.RMIListenAddr != prevCfg.RMIListenAddr && nextCfg.RMIListenAddr != o.rmiAddr) ||
		(nextCfg.SMBListenAddr != prevCfg.SMBListenAddr && nextCfg.SMBListenAddr != o.smbAddr)

	var oldSrv *http.Server
	var oldDone chan struct{}
	if httpChanged {
		newLn, err := net.Listen("tcp", nextCfg.ListenAddr)
		if err != nil {
			o.mu.Unlock()
			return fmt.Errorf("port_oast: reload listen on %s: %w", nextCfg.ListenAddr, err)
		}
		oldSrv = o.server
		oldDone = o.httpDone
		o.startHTTPServer(newLn)
	}

	o.cfg = nextCfg

	var oldClosers []func()
	if multiChanged {
		oldClosers = o.multiClosers
		o.multiClosers = nil
		o.dnsAddr = ""
		o.ldapAddr = ""
		o.smtpAddr = ""
		o.rmiAddr = ""
		o.smbAddr = ""
	}
	o.mu.Unlock()

	if oldSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = oldSrv.Shutdown(ctx)
		cancel()
		if oldDone != nil {
			<-oldDone
		}
	}

	if multiChanged {
		for _, fn := range oldClosers {
			if fn != nil {
				fn()
			}
		}
		o.multiWG.Wait()
		if err := o.startMultiProto(); err != nil {
			return err
		}
	}
	return nil
}

func (o *OAST) loadEffectiveConfig() Config {
	cfg := ConfigFromSnapshot()
	if ss, ok := o.store.(SettingStore); ok && ss != nil {
		if raw, exists, err := ss.GetSetting("oast_config"); err == nil && exists && strings.TrimSpace(raw) != "" {
			var oc config.OASTConfig
			if jerr := json.Unmarshal([]byte(raw), &oc); jerr == nil {
				mergeOASTConfig(&cfg, oc)
			}
		}
		applySettingStr(ss, "oast_listen_addr", &cfg.ListenAddr)
		applySettingStr(ss, "oast_external_base", &cfg.ExternalBase)
		applySettingStr(ss, "oast_zone", &cfg.Zone)
		applySettingStr(ss, "oast_dns_listen_addr", &cfg.DNSListenAddr)
		applySettingStr(ss, "oast_ldap_listen_addr", &cfg.LDAPListenAddr)
		applySettingStr(ss, "oast_smtp_listen_addr", &cfg.SMTPListenAddr)
		applySettingStr(ss, "oast_rmi_listen_addr", &cfg.RMIListenAddr)
		applySettingStr(ss, "oast_smb_listen_addr", &cfg.SMBListenAddr)
		applySettingStr(ss, "oast_smtp_banner", &cfg.SMTPBanner)
		applySettingStr(ss, "oast_external_ldap_addr", &cfg.ExternalLDAPAddr)
		applySettingStr(ss, "oast_external_rmi_addr", &cfg.ExternalRMIAddr)
		applySettingStr(ss, "oast_external_smtp_addr", &cfg.ExternalSMTPAddr)
		applySettingStr(ss, "oast_external_smb_host", &cfg.ExternalSMBHost)
		if v, exists, err := ss.GetSetting("oast_token_length"); err == nil && exists {
			if n, perr := strconv.Atoi(strings.TrimSpace(v)); perr == nil && n > 0 {
				cfg.TokenLength = n
			}
		}
		if v, exists, err := ss.GetSetting("oast_allow_external_callbacks"); err == nil && exists {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "1", "true", "yes", "on":
				cfg.AllowExternalCallbacks = true
			case "0", "false", "no", "off":
				cfg.AllowExternalCallbacks = false
			}
		}
	}
	if cfg.ListenAddr == "" {
		o.mu.RLock()
		cfg.ListenAddr = o.cfg.ListenAddr
		o.mu.RUnlock()
	}
	return cfg
}

func mergeOASTConfig(dst *Config, oc config.OASTConfig) {
	if v := strings.TrimSpace(oc.ListenAddr); v != "" {
		dst.ListenAddr = v
	}
	if v := strings.TrimSpace(oc.ExternalBase); v != "" {
		dst.ExternalBase = v
	}
	if v := strings.TrimSpace(oc.Zone); v != "" {
		dst.Zone = v
	}
	if v := strings.TrimSpace(oc.DNSListenAddr); v != "" {
		dst.DNSListenAddr = v
	}
	if v := strings.TrimSpace(oc.LDAPListenAddr); v != "" {
		dst.LDAPListenAddr = v
	}
	if v := strings.TrimSpace(oc.SMTPListenAddr); v != "" {
		dst.SMTPListenAddr = v
	}
	if v := strings.TrimSpace(oc.RMIListenAddr); v != "" {
		dst.RMIListenAddr = v
	}
	if v := strings.TrimSpace(oc.SMBListenAddr); v != "" {
		dst.SMBListenAddr = v
	}
	if oc.TokenLength > 0 {
		dst.TokenLength = oc.TokenLength
	}
	if v := strings.TrimSpace(oc.SMTPBanner); v != "" {
		dst.SMTPBanner = v
	}
	if oc.AllowExternalCallbacks {
		dst.AllowExternalCallbacks = true
	}
}

func applySettingStr(ss SettingStore, key string, dst *string) {
	if v, ok, err := ss.GetSetting(key); err == nil && ok {
		*dst = strings.TrimSpace(v)
	}
}

func validateListenAddr(field, addr string, allowExternal bool) (string, error) {
	trimmed := strings.TrimSpace(addr)
	if trimmed == "" {
		return "", nil
	}
	host, port, err := net.SplitHostPort(trimmed)
	if err != nil {
		return "", fmt.Errorf("port_oast: invalid %s %q: %w", field, addr, err)
	}
	if !allowExternal && !isLoopbackHost(host) {
		return "", fmt.Errorf("port_oast: %s host %q is not loopback; expose via tunnel instead", field, host)
	}
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 0 || p > 65535 {
			return "", fmt.Errorf("port_oast: invalid %s port %q", field, port)
		}
	}
	return net.JoinHostPort(host, port), nil
}

func validateConfig(cfg *Config) error {
	normListen, err := validateListenAddr("listen_addr", cfg.ListenAddr, cfg.AllowExternalCallbacks)
	if err != nil {
		return err
	}
	if normListen == "" {
		return errors.New("port_oast: listen_addr is required")
	}
	cfg.ListenAddr = normListen
	if cfg.DNSListenAddr, err = validateListenAddr("dns_listen_addr", cfg.DNSListenAddr, cfg.AllowExternalCallbacks); err != nil {
		return err
	}
	if cfg.LDAPListenAddr, err = validateListenAddr("ldap_listen_addr", cfg.LDAPListenAddr, cfg.AllowExternalCallbacks); err != nil {
		return err
	}
	if cfg.SMTPListenAddr, err = validateListenAddr("smtp_listen_addr", cfg.SMTPListenAddr, cfg.AllowExternalCallbacks); err != nil {
		return err
	}
	if cfg.RMIListenAddr, err = validateListenAddr("rmi_listen_addr", cfg.RMIListenAddr, cfg.AllowExternalCallbacks); err != nil {
		return err
	}
	if cfg.SMBListenAddr, err = validateListenAddr("smb_listen_addr", cfg.SMBListenAddr, cfg.AllowExternalCallbacks); err != nil {
		return err
	}

	if cfg.ExternalBase != "" {
		u, err := url.Parse(cfg.ExternalBase)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("port_oast: external_base must be an absolute http(s) URL")
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("port_oast: external_base must use http or https")
		}
		cfg.ExternalBase = strings.TrimRight(cfg.ExternalBase, "/")
	}
	if cfg.Zone != "" {
		if strings.ContainsAny(cfg.Zone, "/: \t") || !strings.Contains(cfg.Zone, ".") {
			return fmt.Errorf("port_oast: zone must be a bare DNS zone such as oast.example.com")
		}
		cfg.Zone = strings.TrimSuffix(strings.ToLower(cfg.Zone), ".")
	}
	if cfg.TokenLength < 0 {
		return fmt.Errorf("port_oast: token_length must be non-negative")
	}
	if cfg.TokenLength > 0 && (cfg.TokenLength < minTokenLength || cfg.TokenLength > maxTokenLength) {
		return fmt.Errorf("port_oast: token_length %d out of range [%d,%d]", cfg.TokenLength, minTokenLength, maxTokenLength)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// Close 停止 HTTP 及多协议监听器并关闭推送订阅，可重复调用。
func (o *OAST) Close() error {
	if o == nil {
		return nil
	}
	var err error
	o.closeOnce.Do(func() {
		o.closed.Store(true)
		o.mu.RLock()
		closers := append([]func(){}, o.multiClosers...)
		srv := o.server
		done := o.httpDone
		o.mu.RUnlock()

		for _, fn := range closers {
			if fn != nil {
				fn()
			}
		}
		o.multiWG.Wait()
		if srv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			err = srv.Shutdown(ctx)
			cancel()
			if done != nil {
				<-done
			}
		}

		o.subMu.Lock()
		for id, sub := range o.subs {
			if sub.closed.CompareAndSwap(false, true) {
				delete(o.subs, id)
				close(sub.ch)
			}
		}
		o.subMu.Unlock()
	})
	return err
}

// Addr 返回实际绑定的监听地址（ListenAddr 用 :0 时有用）。
func (o *OAST) Addr() string {
	o.mu.RLock()
	ln := o.ln
	o.mu.RUnlock()
	if ln == nil {
		return ""
	}
	return ln.Addr().String()
}

// DNSAddr 返回实际绑定的 DNS 监听地址（未启用为空）。
func (o *OAST) DNSAddr() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.dnsAddr
}

// LDAPAddr 返回实际绑定的 LDAP 监听地址（未启用为空）。
func (o *OAST) LDAPAddr() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.ldapAddr
}

// SMTPAddr 返回实际绑定的 SMTP 监听地址（未启用为空）。
func (o *OAST) SMTPAddr() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.smtpAddr
}

// RMIAddr 返回实际绑定的 RMI 监听地址（未启用为空）。
func (o *OAST) RMIAddr() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.rmiAddr
}

// SMBAddr 返回实际绑定的 SMB 监听地址（未启用为空）。
func (o *OAST) SMBAddr() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.smbAddr
}

// ExternalBase 返回配置的外部回调基地址，空 = 仅 loopback。
func (o *OAST) ExternalBase() string {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.cfg.ExternalBase
}

// SetCallbackHook 注入回调命中钩子（server 用它写发现草稿）。线程安全，可置 nil 取消。
func (o *OAST) SetCallbackHook(h CallbackHook) {
	o.hookMu.Lock()
	o.hook = h
	o.hookMu.Unlock()
}

func (o *OAST) hookFn() CallbackHook {
	o.hookMu.RLock()
	defer o.hookMu.RUnlock()
	return o.hook
}

// Subscribe registers an in-process push channel for OAST interactions matching taskID
// (taskID == 0 receives interactions across all tasks). The returned cancel function is
// idempotent and should be deferred by callers. Delivery is non-blocking so slow
// subscribers never stall listener hot paths.
func (o *OAST) Subscribe(taskID int64) (<-chan db.OASTInteraction, func()) {
	if o == nil || o.closed.Load() {
		ch := make(chan db.OASTInteraction)
		close(ch)
		return ch, func() {}
	}
	sub := &oastSubscriber{
		taskID: taskID,
		ch:     make(chan db.OASTInteraction, subscriberQueueCap),
	}
	o.subMu.Lock()
	if o.closed.Load() {
		o.subMu.Unlock()
		close(sub.ch)
		return sub.ch, func() {}
	}
	o.nextSubID++
	sub.id = o.nextSubID
	if o.subs == nil {
		o.subs = make(map[uint64]*oastSubscriber)
	}
	o.subs[sub.id] = sub
	o.subMu.Unlock()

	cancel := func() {
		if !sub.closed.CompareAndSwap(false, true) {
			return
		}
		o.subMu.Lock()
		delete(o.subs, sub.id)
		close(sub.ch)
		o.subMu.Unlock()
	}
	return sub.ch, cancel
}

func (o *OAST) publish(it db.OASTInteraction) {
	o.subMu.RLock()
	for _, sub := range o.subs {
		if sub.taskID != 0 && sub.taskID != it.TaskID {
			continue
		}
		select {
		case sub.ch <- it:
		default:
		}
	}
	o.subMu.RUnlock()
}

func effectiveDefaultTokenLength() int {
	n := config.Snapshot().Config.OAST.TokenLength
	if n >= minTokenLength && n <= maxTokenLength {
		return n
	}
	return TokenLength
}

func (o *OAST) tokenLen() int {
	if o == nil {
		return effectiveDefaultTokenLength()
	}
	o.mu.RLock()
	n := o.cfg.TokenLength
	o.mu.RUnlock()
	if n >= minTokenLength && n <= maxTokenLength {
		return n
	}
	return effectiveDefaultTokenLength()
}

func (o *OAST) validToken(token string) bool {
	return validTokenWithLen(token, o.tokenLen())
}

// Mint 为任务铸造新 token。ttl 截到 [1 分钟, 24 小时]。
func (o *OAST) Mint(taskID int64, label string, ttl time.Duration) (Token, error) {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	label = strings.TrimSpace(label)
	if len(label) > 200 {
		label = label[:200]
	}

	o.mu.RLock()
	cfg := o.cfg
	httpAddr := ""
	if o.ln != nil {
		httpAddr = o.ln.Addr().String()
	}
	dnsAddr := o.dnsAddr
	ldapAddr := o.ldapAddr
	smtpAddr := o.smtpAddr
	rmiAddr := o.rmiAddr
	smbAddr := o.smbAddr
	o.mu.RUnlock()

	tlen := o.tokenLen()

	var lastErr error
	for range 5 {
		token, err := randomTokenWithLen(tlen)
		if err != nil {
			return Token{}, err
		}
		expires := o.now().Add(ttl)
		if err := o.store.InsertOASTToken(token, taskID, label, expires); err != nil {
			lastErr = err
			continue
		}
		out := Token{Token: token, ExpiresAt: expires}
		if cfg.ExternalBase != "" {
			out.CallbackURL = cfg.ExternalBase + "/t/" + token
		} else {
			out.CallbackURL = "http://" + httpAddr + "/t/" + token
		}
		if cfg.Zone != "" {
			out.CallbackHost = token + "." + cfg.Zone
		}
		if dnsAddr != "" {
			if out.CallbackHost != "" {
				out.CallbackDNS = out.CallbackHost
			} else {
				out.CallbackDNS = token + ".oast.local"
			}
		}
		extHost := ""
		if cfg.ExternalBase != "" {
			if eu, perr := url.Parse(cfg.ExternalBase); perr == nil && eu.Hostname() != "" {
				extHost = eu.Hostname()
			}
		}
		if extHost == "" && cfg.Zone != "" {
			extHost = cfg.Zone
		}
		if ldapAddr != "" {
			out.CallbackLDAP = "ldap://" + rewriteHostPort(ldapAddr, cfg.LDAPListenAddr, cfg.ExternalLDAPAddr, cfg.ExternalBase != "", extHost, "389") + "/" + token
		}
		if rmiAddr != "" {
			out.CallbackRMI = "rmi://" + rewriteHostPort(rmiAddr, cfg.RMIListenAddr, cfg.ExternalRMIAddr, cfg.ExternalBase != "", extHost, "1099") + "/" + token
		}
		if smtpAddr != "" {
			smtpHost := strings.TrimSpace(cfg.ExternalSMTPAddr)
			if smtpHost == "" {
				smtpHost = extHost
			}
			if smtpHost == "" {
				if h, _, serr := net.SplitHostPort(smtpAddr); serr == nil && h != "" {
					if h == "0.0.0.0" || h == "::" {
						h = "127.0.0.1"
					}
					smtpHost = h
				} else {
					smtpHost = smtpAddr
				}
			}
			out.CallbackSMTP = token + "@" + smtpHost
		}
		if smbAddr != "" {
			smbHost := strings.TrimSpace(cfg.ExternalSMBHost)
			if smbHost != "" {
				if !strings.HasPrefix(smbHost, token+".") && extHost != "" && smbHost == extHost {
					smbHost = token + "." + smbHost
				}
			} else if extHost != "" {
				smbHost = token + "." + extHost
			} else {
				if h, _, serr := net.SplitHostPort(smbAddr); serr == nil && h != "" {
					if h == "0.0.0.0" || h == "::" {
						h = "127.0.0.1"
					}
					smbHost = h
				} else {
					smbHost = strings.Split(smbAddr, ":")[0]
				}
			}
			out.CallbackSMB = `\\` + smbHost + `\share\` + token
		}
		return out, nil
	}
	return Token{}, fmt.Errorf("port_oast: could not allocate a token: %w", lastErr)
}

func isEphemeralListenAddr(configuredAddr string) bool {
	_, port, err := net.SplitHostPort(strings.TrimSpace(configuredAddr))
	return err == nil && (port == "" || port == "0")
}

func rewriteHostPort(bound, configuredListen, explicitExternal string, hasExternalBase bool, extHost, defaultPort string) string {
	host, boundPort, serr := net.SplitHostPort(bound)
	if serr == nil {
		if host == "0.0.0.0" || host == "::" || host == "" {
			host = "127.0.0.1"
		}
	} else {
		host = bound
		boundPort = defaultPort
	}

	if ext := strings.TrimSpace(explicitExternal); ext != "" {
		if eh, ep, perr := net.SplitHostPort(ext); perr == nil {
			if eh == "" {
				if extHost != "" {
					eh = extHost
				} else {
					eh = host
				}
			}
			if ep == "" {
				ep = defaultPort
			}
			return net.JoinHostPort(eh, ep)
		}
		if p, perr := strconv.Atoi(ext); perr == nil && p > 0 && p <= 65535 {
			targetHost := extHost
			if targetHost == "" {
				targetHost = host
			}
			return net.JoinHostPort(targetHost, strconv.Itoa(p))
		}
		return net.JoinHostPort(ext, defaultPort)
	}

	if extHost != "" {
		// Reverse tunnels (ExternalBase) rarely map ephemeral :0 local ports verbatim;
		// emit the protocol's standard external port unless the operator explicitly pinned a port.
		if hasExternalBase && isEphemeralListenAddr(configuredListen) && defaultPort != "" {
			return net.JoinHostPort(extHost, defaultPort)
		}
		return net.JoinHostPort(extHost, boundPort)
	}
	return net.JoinHostPort(host, boundPort)
}

// Poll 返回 token 在 afterID 之后的回调。taskID 非零时 token 必须属于该任务。
func (o *OAST) Poll(taskID int64, token string, afterID int64, limit int) ([]db.OASTInteraction, error) {
	if !o.validToken(token) {
		return nil, errors.New("port_oast: malformed token")
	}
	row, ok, err := o.store.LookupOASTToken(token)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("port_oast: unknown token")
	}
	if taskID != 0 && row.TaskID != 0 && row.TaskID != taskID {
		return nil, errors.New("port_oast: token belongs to another task")
	}
	return o.store.ListOASTInteractions(token, afterID, limit)
}

func randomToken() (string, error) {
	return randomTokenWithLen(effectiveDefaultTokenLength())
}

func randomTokenWithLen(n int) (string, error) {
	if n < minTokenLength {
		n = minTokenLength
	}
	if n > maxTokenLength {
		n = maxTokenLength
	}
	byteLen := (n*5 + 7) / 8
	if byteLen < 8 {
		byteLen = 8
	}
	buf := make([]byte, byteLen)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("port_oast: random token: %w", err)
	}
	out := strings.ToLower(tokenAlphabet.EncodeToString(buf))
	if len(out) < n {
		return "", errors.New("port_oast: random token is too short")
	}
	return out[:n], nil
}

func validToken(token string) bool {
	return validTokenWithLen(token, effectiveDefaultTokenLength())
}

func validTokenWithLen(token string, expectedLen int) bool {
	if len(token) != expectedLen {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

func (o *OAST) handle(w http.ResponseWriter, r *http.Request) {
	// Zero-allocation fast reject: validate token syntax and active registration BEFORE
	// reading r.Body so unauthenticated scanner noise triggers 0 body buffer allocations.
	token := o.tokenFromRequest(r)
	if !o.validToken(token) {
		ok(w)
		return
	}
	row, found, err := o.store.LookupOASTToken(token)
	if err != nil {
		log.Printf("[oast] token lookup: %v", err)
		ok(w)
		return
	}
	if !found || o.now().After(row.ExpiresAt) {
		ok(w)
		return
	}
	if !o.limiter.allow(token, o.now()) {
		ok(w)
		return
	}

	var bodyText string
	if r.Body != nil && r.Body != http.NoBody && r.ContentLength != 0 {
		body, _ := readLimited(r.Body, MaxBodyBytes)
		if len(body) > 0 {
			bodyText = strings.ToValidUTF8(string(body), "")
			if len(bodyText) > MaxBodyBytes {
				bodyText = trimUTF8Bytes(bodyText, MaxBodyBytes)
			}
		}
	}
	it := db.OASTInteraction{
		Token:     token,
		TaskID:    row.TaskID,
		Proto:     "http",
		Method:    truncate(r.Method, 16),
		Host:      truncate(r.Host, 255),
		Path:      truncate(r.URL.RequestURI(), 2048),
		Peer:      truncate(remoteHost(r.RemoteAddr), 64),
		UserAgent: truncate(r.UserAgent(), 512),
		Body:      bodyText,
		Received:  o.now(),
	}
	id, err := o.store.InsertOASTInteraction(it)
	if err != nil {
		log.Printf("[oast] record interaction: %v", err)
		ok(w)
		return
	}
	if id > 0 {
		it.ID = id
		o.publish(it)
		if h := o.hookFn(); h != nil {
			if fid, err := h(it); err != nil {
				log.Printf("[oast] finding draft hook: %v", err)
			} else if fid > 0 {
				if err := o.store.MarkOASTInteractionFinding(id, fid); err != nil {
					log.Printf("[oast] link finding draft: %v", err)
				}
			}
		}
	}

	if resp, hasResp := o.lookupHTTPResponder(token); hasResp {
		o.writeHTTPResponder(w, token, resp)
		return
	}
	ok(w)
}

func (o *OAST) callbackURLForToken(token string) string {
	o.mu.RLock()
	ext := o.cfg.ExternalBase
	ln := o.ln
	o.mu.RUnlock()
	if ext != "" {
		return ext + "/t/" + token
	}
	if ln != nil {
		return "http://" + ln.Addr().String() + "/t/" + token
	}
	return "/t/" + token
}

func (o *OAST) writeHTTPResponder(w http.ResponseWriter, token string, resp HTTPResponder) {
	cbURL := o.callbackURLForToken(token)
	expand := func(s string) string {
		if !strings.Contains(s, "{{") {
			return s
		}
		r := strings.NewReplacer("{{TOKEN}}", token, "{{CALLBACK_URL}}", cbURL)
		return r.Replace(s)
	}

	w.Header().Set("Cache-Control", "no-store")
	for k, v := range resp.Headers {
		if strings.TrimSpace(k) != "" {
			w.Header().Set(k, expand(v))
		}
	}
	if resp.Location != "" {
		w.Header().Set("Location", expand(resp.Location))
	}
	ct := strings.TrimSpace(resp.ContentType)
	if ct == "" {
		ct = "text/plain; charset=utf-8"
	}
	w.Header().Set("Content-Type", ct)

	status := resp.StatusCode
	if status <= 0 {
		if resp.Location != "" {
			status = http.StatusFound
		} else {
			status = http.StatusOK
		}
	}
	w.WriteHeader(status)
	if resp.Body != "" {
		_, _ = io.WriteString(w, expand(resp.Body))
	}
}

func ok(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

// tokenFromRequest 从请求中识别回调 token：路径 /t/<token>/... 或主机名首标签
// <token>.zone（含带端口的主机头）。
func tokenFromRequest(r *http.Request) string {
	return extractTokenFromHTTPRequest(r, effectiveDefaultTokenLength())
}

func (o *OAST) tokenFromRequest(r *http.Request) string {
	return extractTokenFromHTTPRequest(r, o.tokenLen())
}

func extractTokenFromHTTPRequest(r *http.Request, expectedLen int) string {
	path := strings.Trim(r.URL.Path, "/")
	if strings.HasPrefix(path, "t/") {
		first, _, _ := strings.Cut(strings.TrimPrefix(path, "t/"), "/")
		return strings.ToLower(first)
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	first, _, _ := strings.Cut(strings.ToLower(host), ".")
	if validTokenWithLen(first, expectedLen) {
		return first
	}
	return ""
}

func remoteHost(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func readLimited(r io.Reader, limit int) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, int64(limit)))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return trimUTF8Bytes(s, n)
}

func trimUTF8Bytes(s string, max int) string {
	if len(s) <= max {
		return s
	}
	if max <= 0 {
		return ""
	}
	// Back up at most 3 continuation bytes to keep valid UTF-8 boundary without scanning from start.
	i := max
	for i > 0 && (s[i]&0xc0) == 0x80 {
		i--
	}
	return s[:i]
}

// rateLimiter 执行全局与每 token 每秒预算。超速回调被丢弃，不落库。
type rateLimiter struct {
	mu      sync.Mutex
	second  int64
	global  int
	per     map[string]int
	globalM int
	tokenM  int
}

func newRateLimiter(globalMax, tokenMax int) *rateLimiter {
	return &rateLimiter{per: map[string]int{}, globalM: globalMax, tokenM: tokenMax}
}

func (l *rateLimiter) allow(token string, now time.Time) bool {
	sec := now.Unix()
	l.mu.Lock()
	defer l.mu.Unlock()
	if sec != l.second {
		l.second = sec
		l.global = 0
		l.per = map[string]int{}
	}
	if l.global >= l.globalM || l.per[token] >= l.tokenM {
		return false
	}
	l.global++
	l.per[token]++
	return true
}
