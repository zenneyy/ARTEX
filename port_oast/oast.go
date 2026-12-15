// Package port_oast 实现带外回调检测（OAST）的 HTTP 接收端，移植自
// failsafe-artex/oast（HTTP-only 阶段）。
//
// 原理：agent 用 oast_token 铸造不可猜测的、绑定任务的回调 token，把携带
// token 的 URL/主机名注入 payload；目标（或其服务器组件）回连监听器即证明
// 请求成立——专门解决 WAF 吞掉回显、应用层无回显场景（盲 SSRF、XXE、无回显
// SQLi/RCE 的 HTTP 外带）下"看不见 = 不确定"的问题。回调经 oast_poll 取回，
// 命中后由 server 注入的钩子自动生成 Pojun 发现草稿（finding draft）。
//
// 安全性质（继承源实现）：
//   - 默认关闭，由操作员在 config.json 的 oast 段显式开启。
//   - 监听器拒绝绑定任何非 loopback 地址。公网可达性由操作员用隧道/端口转发
//     自行解决（external_base 配置公网入口），监听器本身永不直接绑公网。
//   - 未知、过期或超速的回调都返回正常响应但不落库，数据库不会被未认证噪声
//     灌满；请求体入库前截断上限。
//   - 与 Pojun 现有 listener（回连接收器）职责区分：listener 是 agent 按需启动
//     的 TCP 会话接收器（接住反弹 shell/OOB 连接）；port_oast 是启动时配置开启
//     的 HTTP token 回调证明器。两者端口、表、工具完全独立，可共存。
//
// DNS/SMTP 监听在源仓库即为 deliberate follow-up，本次同样不做：HTTP 回调已
// 覆盖无回显场景的绝大多数情况（约 90%）。
package port_oast

import (
	"context"
	"crypto/rand"
	"encoding/base32"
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
	"time"

	"github.com/Autumn-27/artex/db"
)

// TokenLength 是回调 token 的 base32 字符数。12 字符携带 60 比特熵，对短生命
// 周期的任务 token 远超猜测范围。
const TokenLength = 12

const (
	// DefaultTTL 是铸造 token 的默认有效期。
	DefaultTTL = time.Hour
	// MaxTTL 是铸造 token 的最大有效期。
	MaxTTL = 24 * time.Hour
	// MaxBodyBytes 是回调请求体入库前的截断上限。
	MaxBodyBytes = 64 << 10
	// maxTokenPerSec / maxGlobalPerSec 是回调限速（每 token 每秒 / 全局每秒）。
	maxTokenPerSec = 20
	maxGlobalPerS  = 200
)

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

// Config 控制监听器与回调地址构造。
type Config struct {
	// ListenAddr 是监听地址，只接受 loopback 主机（127.0.0.1 / ::1 / localhost）。
	ListenAddr string
	// ExternalBase 是外部可达的回调基地址（例如操作员自建隧道的 HTTPS 端点）。
	// 为空时铸造的 URL 指向 loopback 监听器，仅同机测试可用。
	ExternalBase string
	// Zone 可选：设置后铸造 host 形态回调（token.zone），适配只需要主机名的
	// payload（若开启 DNSListenAddr 则由内置 DNS 应答机解析）。
	Zone string

	// 可选多协议 loopback 监听器地址（均须为 loopback，如 127.0.0.1:0 或 127.0.0.1:5353）。
	DNSListenAddr  string
	LDAPListenAddr string
	SMTPListenAddr string
	RMIListenAddr  string
	SMBListenAddr  string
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

// OAST 是一个运行中的 HTTP 及多协议（DNS/LDAP/SMTP/RMI）回调监听器，背后是 OAST 表。
type OAST struct {
	store   Store
	cfg     Config
	server  *http.Server
	ln      net.Listener
	limiter *rateLimiter
	now     func() time.Time

	dnsAddr      string
	ldapAddr     string
	smtpAddr     string
	rmiAddr      string
	smbAddr      string
	multiClosers []func()
	multiWG      sync.WaitGroup

	hookMu sync.RWMutex
	hook   CallbackHook

	closeOnce sync.Once
	done      chan struct{}
}

// Open 校验配置、确保 OAST 表存在并启动 loopback 监听器。用 Close 停止。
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
		store:   store,
		cfg:     cfg,
		ln:      ln,
		limiter: newRateLimiter(maxGlobalPerS, maxTokenPerSec),
		now:     time.Now,
		done:    make(chan struct{}),
	}
	o.server = &http.Server{
		Handler:           http.HandlerFunc(o.handle),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		defer close(o.done)
		if err := o.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[oast] listener stopped: %v", err)
		}
	}()
	if err := o.startMultiProto(); err != nil {
		_ = o.Close()
		return nil, err
	}
	return o, nil
}

func validateLoopbackAddr(field, addr string) (string, error) {
	if strings.TrimSpace(addr) == "" {
		return "", nil
	}
	host, port, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", fmt.Errorf("port_oast: invalid %s %q: %w", field, addr, err)
	}
	if !isLoopbackHost(host) {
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
	normListen, err := validateLoopbackAddr("listen_addr", cfg.ListenAddr)
	if err != nil {
		return err
	}
	if normListen == "" {
		return errors.New("port_oast: listen_addr is required")
	}
	cfg.ListenAddr = normListen
	if cfg.DNSListenAddr, err = validateLoopbackAddr("dns_listen_addr", cfg.DNSListenAddr); err != nil {
		return err
	}
	if cfg.LDAPListenAddr, err = validateLoopbackAddr("ldap_listen_addr", cfg.LDAPListenAddr); err != nil {
		return err
	}
	if cfg.SMTPListenAddr, err = validateLoopbackAddr("smtp_listen_addr", cfg.SMTPListenAddr); err != nil {
		return err
	}
	if cfg.RMIListenAddr, err = validateLoopbackAddr("rmi_listen_addr", cfg.RMIListenAddr); err != nil {
		return err
	}
	if cfg.SMBListenAddr, err = validateLoopbackAddr("smb_listen_addr", cfg.SMBListenAddr); err != nil {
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
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// Close 停止 HTTP 及多协议监听器，可重复调用。
func (o *OAST) Close() error {
	var err error
	o.closeOnce.Do(func() {
		for _, fn := range o.multiClosers {
			if fn != nil {
				fn()
			}
		}
		o.multiWG.Wait()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = o.server.Shutdown(ctx)
		<-o.done
	})
	return err
}

// Addr 返回实际绑定的监听地址（ListenAddr 用 :0 时有用）。
func (o *OAST) Addr() string { return o.ln.Addr().String() }

// DNSAddr 返回实际绑定的 DNS 监听地址（未启用为空）。
func (o *OAST) DNSAddr() string { return o.dnsAddr }

// LDAPAddr 返回实际绑定的 LDAP 监听地址（未启用为空）。
func (o *OAST) LDAPAddr() string { return o.ldapAddr }

// SMTPAddr 返回实际绑定的 SMTP 监听地址（未启用为空）。
func (o *OAST) SMTPAddr() string { return o.smtpAddr }

// RMIAddr 返回实际绑定的 RMI 监听地址（未启用为空）。
func (o *OAST) RMIAddr() string { return o.rmiAddr }

// SMBAddr 返回实际绑定的 SMB 监听地址（未启用为空）。
func (o *OAST) SMBAddr() string { return o.smbAddr }

// ExternalBase 返回配置的外部回调基地址，空 = 仅 loopback。
func (o *OAST) ExternalBase() string { return o.cfg.ExternalBase }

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

	var lastErr error
	for range 5 {
		token, err := randomToken()
		if err != nil {
			return Token{}, err
		}
		expires := o.now().Add(ttl)
		if err := o.store.InsertOASTToken(token, taskID, label, expires); err != nil {
			lastErr = err
			continue
		}
		out := Token{Token: token, ExpiresAt: expires}
		if o.cfg.ExternalBase != "" {
			out.CallbackURL = o.cfg.ExternalBase + "/t/" + token
		} else {
			out.CallbackURL = "http://" + o.Addr() + "/t/" + token
		}
		if o.cfg.Zone != "" {
			out.CallbackHost = token + "." + o.cfg.Zone
		}
		if o.dnsAddr != "" {
			if out.CallbackHost != "" {
				out.CallbackDNS = out.CallbackHost
			} else {
				out.CallbackDNS = token + ".oast.local"
			}
		}
		extHost := ""
		if o.cfg.ExternalBase != "" {
			if eu, perr := url.Parse(o.cfg.ExternalBase); perr == nil && eu.Hostname() != "" {
				extHost = eu.Hostname()
			}
		}
		if extHost == "" && o.cfg.Zone != "" {
			extHost = o.cfg.Zone
		}
		rewriteHostPort := func(bound string) string {
			host, port, serr := net.SplitHostPort(bound)
			if serr != nil {
				if extHost != "" {
					return extHost
				}
				return bound
			}
			if extHost != "" {
				return net.JoinHostPort(extHost, port)
			}
			if host == "0.0.0.0" || host == "::" || host == "" {
				host = "127.0.0.1"
			}
			return net.JoinHostPort(host, port)
		}
		if o.ldapAddr != "" {
			out.CallbackLDAP = "ldap://" + rewriteHostPort(o.ldapAddr) + "/" + token
		}
		if o.rmiAddr != "" {
			out.CallbackRMI = "rmi://" + rewriteHostPort(o.rmiAddr) + "/" + token
		}
		if o.smtpAddr != "" {
			smtpHost := extHost
			if smtpHost == "" {
				if h, _, serr := net.SplitHostPort(o.smtpAddr); serr == nil && h != "" {
					if h == "0.0.0.0" || h == "::" {
						h = "127.0.0.1"
					}
					smtpHost = h
				} else {
					smtpHost = o.smtpAddr
				}
			}
			out.CallbackSMTP = token + "@" + smtpHost
		}
		if o.smbAddr != "" {
			smbHost := token + "." + extHost
			if extHost == "" {
				if h, _, serr := net.SplitHostPort(o.smbAddr); serr == nil && h != "" {
					if h == "0.0.0.0" || h == "::" {
						h = "127.0.0.1"
					}
					smbHost = h
				} else {
					smbHost = strings.Split(o.smbAddr, ":")[0]
				}
			}
			out.CallbackSMB = `\\` + smbHost + `\share\` + token
		}
		return out, nil
	}
	return Token{}, fmt.Errorf("port_oast: could not allocate a token: %w", lastErr)
}

// Poll 返回 token 在 afterID 之后的回调。taskID 非零时 token 必须属于该任务。
func (o *OAST) Poll(taskID int64, token string, afterID int64, limit int) ([]db.OASTInteraction, error) {
	if !validToken(token) {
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
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("port_oast: random token: %w", err)
	}
	out := strings.ToLower(tokenAlphabet.EncodeToString(buf))
	if len(out) < TokenLength {
		return "", errors.New("port_oast: random token is too short")
	}
	return out[:TokenLength], nil
}

func validToken(token string) bool {
	if len(token) != TokenLength {
		return false
	}
	for _, r := range token {
		if (r < 'a' || r > 'z') && (r < '2' || r > '7') {
			return false
		}
	}
	return true
}

func (o *OAST) handle(w http.ResponseWriter, r *http.Request) {
	// 最多读 MaxBodyBytes 字节，超大体不整体缓冲。
	body, _ := readLimited(r.Body, MaxBodyBytes)
	token := tokenFromRequest(r)
	if !validToken(token) {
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
	// Apply global/token rate limiting only after validating the token exists and is active,
	// preventing unauthenticated unknown-token floods from exhausting legitimate callbacks.
	if !o.limiter.allow(token, o.now()) {
		ok(w)
		return
	}

	bodyText := strings.ToValidUTF8(string(body), "�")
	if len(bodyText) > MaxBodyBytes {
		bodyText = bodyText[:MaxBodyBytes]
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
	// 回调命中 → 发现草稿联动（server 注入）。钩子失败只记日志：证据已落库，
	// 草稿联动是锦上添花，不让它影响监听器可用性。
	if id > 0 {
		if h := o.hookFn(); h != nil {
			it.ID = id
			if fid, err := h(it); err != nil {
				log.Printf("[oast] finding draft hook: %v", err)
			} else if fid > 0 {
				if err := o.store.MarkOASTInteractionFinding(id, fid); err != nil {
					log.Printf("[oast] link finding draft: %v", err)
				}
			}
		}
	}
	ok(w)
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
	if validToken(first) {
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
	return s[:n]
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
