package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/guard"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename     = "jwt.key"
	authPassKey        = "auth.password_hash"
	authTokenVerKey    = "auth.token_version"
	authRevokedJTIsKey = "auth.revoked_jtis"
	jwtTTL             = 7 * 24 * time.Hour
	keyChars           = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	maxDefaultAPIJSON  = 4 << 20 // 4 MiB default JSON body ceiling

	// 下限与 setup 页的前端校验一致——校验只放在前端等于没放，直接打 API 就能
	// 绕过。上限是 bcrypt 的硬限制：超过 72 字节 GenerateFromPassword 会返回
	// ErrPasswordTooLong，提前挡掉好过让用户收到一句含义不明的「密码加密失败」。
	minPasswordRunes = 8
	maxPasswordBytes = 72

	sseTicketTTL        = 30 * time.Second
	maxPendingSSETicket = 2048
	maxRevokedJTIs      = 4096
)

type authAttemptState struct {
	failures    []time.Time
	lockedUntil time.Time
}

// authRateLimiter tracks per-IP failed authentication/setup attempts using a
// 60-second sliding window with exponential backoff lockout (max 15 minutes).
type authRateLimiter struct {
	mu      sync.Mutex
	clients map[string]*authAttemptState
}

func newAuthRateLimiter() *authRateLimiter {
	return &authRateLimiter{clients: map[string]*authAttemptState{}}
}

func (s *Server) currentJWTKey() []byte {
	if s == nil {
		return nil
	}
	return s.jwtKey
}

func (l *authRateLimiter) allow(ip string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.clients[ip]
	if st == nil {
		return true, 0
	}
	if now.Before(st.lockedUntil) {
		sec := int(st.lockedUntil.Sub(now).Seconds()) + 1
		return false, sec
	}
	return true, 0
}

func (l *authRateLimiter) recordFailure(ip string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := l.clients[ip]
	if st == nil {
		if len(l.clients) >= 4096 {
			// Evict expired/inactive entries first while preserving active lockouts.
			cutoff := now.Add(-60 * time.Second)
			for k, v := range l.clients {
				if !now.Before(v.lockedUntil) && (len(v.failures) == 0 || v.failures[len(v.failures)-1].Before(cutoff)) {
					delete(l.clients, k)
				}
			}
			// If still at capacity (flood of active attackers), drop only the earliest-expiring unlocked/oldest entry.
			if len(l.clients) >= 4096 {
				var dropKey string
				var oldest time.Time
				for k, v := range l.clients {
					if now.Before(v.lockedUntil) {
						continue
					}
					last := time.Time{}
					if len(v.failures) > 0 {
						last = v.failures[len(v.failures)-1]
					}
					if dropKey == "" || last.Before(oldest) {
						dropKey = k
						oldest = last
					}
				}
				if dropKey != "" {
					delete(l.clients, dropKey)
				}
			}
		}
		st = &authAttemptState{}
		l.clients[ip] = st
	}
	cutoff := now.Add(-60 * time.Second)
	kept := st.failures[:0]
	for _, ts := range st.failures {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	st.failures = kept

	if len(kept) >= 5 {
		shift := len(kept) - 5
		if shift > 6 {
			shift = 6
		}
		lockDur := (15 * time.Second) << shift // 15s, 30s, 1m, 2m, 4m, 8m, 15m cap
		if lockDur > 15*time.Minute {
			lockDur = 15 * time.Minute
		}
		st.lockedUntil = now.Add(lockDur)
	}
}

func (l *authRateLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.clients, ip)
}

func (s *Server) limiter() *authRateLimiter {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.authLimiter == nil {
		s.authLimiter = newAuthRateLimiter()
	}
	return s.authLimiter
}

func isTrustedProxyPeer(remoteAddr string) bool {
	if os.Getenv("ARTEX_TRUST_PROXY") != "1" {
		return false
	}
	host := strings.TrimSpace(remoteAddr)
	if h, _, err := net.SplitHostPort(host); err == nil && h != "" {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	rawCIDRs := strings.TrimSpace(os.Getenv("ARTEX_TRUSTED_PROXY_CIDRS"))
	if rawCIDRs == "" {
		return ip.IsLoopback() || ip.IsPrivate()
	}
	for _, entry := range strings.Split(rawCIDRs, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if _, cidr, err := net.ParseCIDR(entry); err == nil && cidr.Contains(ip) {
			return true
		}
		if pip := net.ParseIP(entry); pip != nil && pip.Equal(ip) {
			return true
		}
	}
	return false
}

func clientIP(r *http.Request) string {
	if isTrustedProxyPeer(r.RemoteAddr) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if first, _, _ := strings.Cut(xff, ","); strings.TrimSpace(first) != "" {
				return strings.TrimSpace(first)
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

func isHTTPSRequest(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if isTrustedProxyPeer(r.RemoteAddr) {
		return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
	}
	return false
}

func setAuthCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name:     "artex_session",
		Value:    token,
		Path:     "/",
		MaxAge:   int(jwtTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPSRequest(r),
	})
}

func clearAuthCookie(w http.ResponseWriter, r *http.Request) {
	for _, name := range []string{"artex_session", "artex_token"} {
		http.SetCookie(w, &http.Cookie{
			Name:     name,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
			Secure:   isHTTPSRequest(r),
		})
	}
}

func randomHexToken(nbytes int) (string, error) {
	b := make([]byte, nbytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// initAuthSecurity bootstraps admin credentials from ARTEX_ADMIN_PASSWORD if provided,
// or prepares a one-time CSPRNG setup token required by /api/auth/init when uninitialized.
func (s *Server) initAuthSecurity() {
	if s.jwtKey != nil {
		config.RegisterSecret(string(s.jwtKey))
	}
	if s.m == nil || s.m.pg == nil {
		return
	}
	// Always hydrate tokenVer and revokedJTIs from PG on every restart, even if already initialized.
	s.loadTokenVersion()
	existing, _, err := s.m.pg.GetSetting(authPassKey)
	if err != nil {
		return
	}
	if existing != "" {
		return
	}

	if envPW := strings.TrimSpace(os.Getenv("ARTEX_ADMIN_PASSWORD")); envPW != "" {
		config.RegisterSecret(envPW)
		if msg := validatePassword(envPW); msg != "" {
			log.Printf("[auth] ARTEX_ADMIN_PASSWORD 不符合要求 (%s)，改为启用一次性 Setup Token", msg)
		} else if hash, err := bcrypt.GenerateFromPassword([]byte(envPW), bcrypt.DefaultCost); err == nil {
			if inserted, ierr := s.m.pg.InsertSettingIfAbsent(authPassKey, string(hash)); ierr == nil && inserted {
				log.Printf("[auth] 管理员密码已由环境变量 ARTEX_ADMIN_PASSWORD 安全初始化")
				return
			}
		}
	}

	tok := strings.TrimSpace(os.Getenv("ARTEX_SETUP_TOKEN"))
	if tok == "" {
		tok, _ = randomHexToken(16)
	}
	if tok != "" {
		config.RegisterSecret(tok)
		s.authMu.Lock()
		s.setupToken = tok
		s.authMu.Unlock()
		tokPath := filepath.Join(config.SecretDir(), "setup.token")
		if err := os.WriteFile(tokPath, []byte(tok+"\n"), 0o600); err == nil {
			_ = os.Chmod(tokPath, 0o600)
			log.Printf("[auth] 首次初始化管理员密码需提供一次性 Setup Token（已保存至受限文件 %s）", tokPath)
		} else {
			log.Printf("[auth] 无法写入受限 Setup Token 文件 %s (%v)；请检查权限或通过 ARTEX_SETUP_TOKEN 提供一次性 Setup Token", tokPath, err)
		}
	}
	s.loadTokenVersion()
}

func (s *Server) currentSetupToken() string {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	return s.setupToken
}

func (s *Server) clearSetupToken() {
	s.authMu.Lock()
	defer s.authMu.Unlock()
	s.setupToken = ""
}

func isSSERequestPath(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	p := r.URL.Path
	return strings.HasSuffix(p, "/events") || strings.HasSuffix(p, "/stream") || strings.HasSuffix(p, "/computer/ws") || strings.HasSuffix(p, "/android-lab/ws")
}

func (s *Server) consumeSSETicket(ticket string) bool {
	if ticket == "" {
		return false
	}
	now := time.Now()
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if s.sseTickets == nil {
		return false
	}
	for k, exp := range s.sseTickets {
		if now.After(exp) {
			delete(s.sseTickets, k)
		}
	}
	exp, ok := s.sseTickets[ticket]
	if !ok {
		return false
	}
	delete(s.sseTickets, ticket) // strictly single-use
	return !now.After(exp)
}

// errDataSourceUnavailable 是密码相关读操作失败时统一的回复。这些 handler 绝不能
// 把"读不到"当成"没有设置"：authInit 曾因此在数据库报错时放行，让未认证请求覆盖
// 掉已有的管理员密码。
const errDataSourceUnavailable = "数据源暂时不可用，请稍后重试"

// validatePassword 返回空串表示通过，否则返回可直接展示给用户的中文原因。
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("密码长度至少 %d 位", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("密码长度不能超过 %d 字节", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// an isolated secret directory (e.g. config.SecretDir(), never inside dataDir).
// Legacy installs kept jwt.key in dataDir or BaseDir; if found there and not yet
// at keyDir, it is migrated (preserving active sessions), restricted to 0600, and
// the old copy is removed.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		return nil, fmt.Errorf("create secret dir: %w", err)
	}
	_ = os.Chmod(keyDir, 0o700)
	path := filepath.Join(keyDir, jwtKeyFilename)

	// One-time migration out of legacy locations (dataDir or executable dir).
	var legacyPaths []string
	if dataDir != "" {
		legacyPaths = append(legacyPaths, filepath.Join(dataDir, jwtKeyFilename))
	}
	if wd, err := os.Getwd(); err == nil {
		legacyPaths = append(legacyPaths, filepath.Join(wd, jwtKeyFilename))
	}
	if exe, err := os.Executable(); err == nil {
		legacyPaths = append(legacyPaths, filepath.Join(filepath.Dir(exe), jwtKeyFilename))
	}
	for _, legacy := range legacyPaths {
		if legacy == "" || filepath.Clean(legacy) == filepath.Clean(path) {
			continue
		}
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil && len(strings.TrimSpace(string(data))) >= 32 {
				if werr := os.WriteFile(path, []byte(strings.TrimSpace(string(data))), 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key 已从 %s 迁移到隔离密钥目录 %s", legacy, path)
					break
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		_ = os.Chmod(path, 0o600)
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] 新 JWT key 已写入 %s", path)
	return buf, nil
}

type authClaims struct {
	Ver int64 `json:"ver,omitempty"`
	jwt.RegisteredClaims
}

// signJWT issues a 7-day HS256 token for user ARTEX.
func signJWT(key []byte) (string, error) {
	return signVersionedJWT(key, 0)
}

func signVersionedJWT(key []byte, ver int64) (string, error) {
	jti, _ := randomHexToken(16)
	return jwt.NewWithClaims(jwt.SigningMethodHS256, authClaims{
		Ver: ver,
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   "ARTEX",
			ID:        jti,
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}).SignedString(key)
}

func parseJWTClaims(tokenStr string, key []byte) (*authClaims, bool) {
	var claims authClaims
	t, err := jwt.ParseWithClaims(tokenStr, &claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
	if err != nil || !t.Valid {
		return nil, false
	}
	return &claims, true
}

func (s *Server) currentTokenVersion() int64 {
	return s.tokenVer.Load()
}

func (s *Server) loadTokenVersion() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if raw, ok, err := s.m.pg.GetSetting(authRevokedJTIsKey); err == nil && ok && strings.TrimSpace(raw) != "" {
		var saved map[string]time.Time
		if json.Unmarshal([]byte(raw), &saved) == nil && len(saved) > 0 {
			now := time.Now()
			s.authMu.Lock()
			if s.revokedJTIs == nil {
				s.revokedJTIs = map[string]time.Time{}
			}
			for jti, exp := range saved {
				if jti != "" && now.Before(exp) {
					s.revokedJTIs[jti] = exp
				}
			}
			s.authMu.Unlock()
		}
	}
	v, ok, err := s.m.pg.GetSetting(authTokenVerKey)
	if err == nil && ok {
		if n, perr := strconv.ParseInt(strings.TrimSpace(v), 10, 64); perr == nil && n > 0 {
			s.tokenVer.Store(n)
			return
		}
	}
	if s.tokenVer.Load() == 0 {
		s.tokenVer.Store(1)
		_ = s.m.pg.SetSetting(authTokenVerKey, "1")
	}
}

func (s *Server) bumpTokenVersion() int64 {
	if s.tokenVer.Load() == 0 {
		s.loadTokenVersion()
	}
	next := s.tokenVer.Add(1)
	s.authMu.Lock()
	clear(s.sseTickets)
	s.authMu.Unlock()
	if s.m != nil && s.m.pg != nil {
		_ = s.m.pg.SetSetting(authTokenVerKey, strconv.FormatInt(next, 10))
	}
	return next
}

func (s *Server) revokeJWT(claims *authClaims) {
	if claims == nil || claims.ID == "" {
		return
	}
	exp := time.Now().Add(jwtTTL)
	if claims.ExpiresAt != nil {
		exp = claims.ExpiresAt.Time
	}
	now := time.Now()
	s.authMu.Lock()
	if s.revokedJTIs == nil {
		s.revokedJTIs = map[string]time.Time{}
	}
	for k, e := range s.revokedJTIs {
		if now.After(e) {
			delete(s.revokedJTIs, k)
		}
	}
	for len(s.revokedJTIs) >= maxRevokedJTIs {
		var oldestKey string
		var oldestExp time.Time
		for k, e := range s.revokedJTIs {
			if oldestKey == "" || e.Before(oldestExp) {
				oldestKey, oldestExp = k, e
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.revokedJTIs, oldestKey)
	}
	s.revokedJTIs[claims.ID] = exp
	var encodedRevoked string
	if b, merr := json.Marshal(s.revokedJTIs); merr == nil {
		encodedRevoked = string(b)
	}
	s.authMu.Unlock()
	if encodedRevoked != "" && s.m != nil && s.m.pg != nil {
		_ = s.m.pg.SetSetting(authRevokedJTIsKey, encodedRevoked)
	}
}

func (s *Server) verifySessionJWT(tokenStr string) bool {
	claims, ok := parseJWTClaims(tokenStr, s.jwtKey)
	if !ok {
		return false
	}
	curVer := s.currentTokenVersion()
	if curVer > 0 && claims.Ver != curVer {
		return false
	}
	if claims.ID != "" {
		now := time.Now()
		s.authMu.Lock()
		if exp, rev := s.revokedJTIs[claims.ID]; rev {
			if now.Before(exp) {
				s.authMu.Unlock()
				return false
			}
			delete(s.revokedJTIs, claims.ID)
		}
		s.authMu.Unlock()
	}
	return true
}

// extractToken reads the JWT from Authorization: Bearer header or HttpOnly artex_token cookie.
// Raw ?token= query strings are intentionally no longer accepted to prevent JWT leakage in logs/URLs.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	for _, name := range []string{"artex_session", "artex_token"} {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			return c.Value
		}
	}
	return ""
}

func maxUploadBodyBytes() int64 {
	if v := config.Snapshot().Config.Server.MaxUploadBytes; v > 0 {
		return v
	}
	return maxWorkspaceUpload
}

func hasAuthCookie(r *http.Request) bool {
	for _, name := range []string{"artex_session", "artex_token"} {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			return true
		}
	}
	return false
}

// requireAuth wraps h with JWT validation (or single-use SSE ticket on SSE GET streams)
// and enforces a default request-body size limit on standard JSON API endpoints.
// /api/auth/* and /api/health are exempt (auth/* enforces its own checks where needed).
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if r.Body != nil && r.Method != http.MethodGet && r.Method != http.MethodHead {
			if strings.HasSuffix(p, "/upload") || strings.Contains(p, "/restore") || strings.Contains(p, "/import") {
				r.Body = http.MaxBytesReader(w, r.Body, maxUploadBodyBytes())
			} else {
				r.Body = http.MaxBytesReader(w, r.Body, maxDefaultAPIJSON)
			}
		}
		// Enforce CSRF Origin / Sec-Fetch-Site validation on browser unsafe methods BEFORE auth-route bypass
		// so /api/auth/logout, /api/auth/logout-all, /api/auth/change-password, /api/auth/sse-ticket are protected.
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") &&
			r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
			if sfs == "cross-site" || sfs == "same-site" {
				writeErr(w, 403, "CSRF verification failed: "+sfs+" request blocked")
				return
			}
			orig := strings.TrimSpace(r.Header.Get("Origin"))
			if orig != "" {
				if ou, err := url.Parse(orig); err != nil || !strings.EqualFold(ou.Host, r.Host) {
					writeErr(w, 403, "CSRF verification failed: origin host mismatch")
					return
				}
			} else if sfs != "same-origin" && hasAuthCookie(r) {
				writeErr(w, 403, "CSRF verification failed: missing Origin header")
				return
			}
		}
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		if isSSERequestPath(r) {
			if ticket := r.URL.Query().Get("ticket"); ticket != "" {
				if s.consumeSSETicket(ticket) {
					h.ServeHTTP(w, r)
					return
				}
				guard.RecordSecurityEvent("auth", "warn", fmt.Sprintf("invalid/expired SSE ticket path=%s ip=%s", p, clientIP(r)))
				writeErr(w, 401, "SSE ticket 无效或已过期")
				return
			}
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "未授权")
			return
		}
		if !s.verifySessionJWT(tok) {
			writeErr(w, 401, "token 无效或已过期")
			return
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{
		"initialized":          hash != "",
		"setup_token_required": hash == "" && s.currentSetupToken() != "",
	})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set or setup_token invalid.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if ok, retry := s.limiter().allow(ip, time.Now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		guard.RecordSecurityEvent("auth", "warn", fmt.Sprintf("rate limited auth/init ip=%s", ip))
		writeErr(w, 429, "初始化尝试过于频繁，请稍后重试")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "密码已设置")
		return
	}
	var req struct {
		Password   string `json:"password"`
		SetupToken string `json:"setup_token"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "密码不能为空")
		return
	}
	if wantTok := s.currentSetupToken(); wantTok != "" {
		gotTok := strings.TrimSpace(r.Header.Get("X-Setup-Token"))
		if gotTok == "" {
			gotTok = strings.TrimSpace(req.SetupToken)
		}
		if subtle.ConstantTimeCompare([]byte(gotTok), []byte(wantTok)) != 1 {
			s.limiter().recordFailure(ip, time.Now())
			guard.RecordSecurityEvent("auth", "high", fmt.Sprintf("rejected /api/auth/init with invalid setup_token ip=%s", ip))
			writeErr(w, 403, "Setup Token 无效或缺失，请查看服务端启动输出")
			return
		}
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	// 用 INSERT ... ON CONFLICT DO NOTHING 而不是 upsert：上面那次 GetSetting 只是
	// 快速失败路径，真正"仅首次可设"的保证落在主键约束上。bcrypt 要跑几十毫秒，
	// 这期间别的请求完全可能先把密码设好，而读检查本身也可能因故障而失效。
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "密码已设置")
		return
	}
	s.clearSetupToken()
	s.limiter().reset(ip)
	if s.tokenVer.Load() == 0 {
		s.tokenVer.Store(1)
	}
	tok, err := signVersionedJWT(s.jwtKey, s.currentTokenVersion())
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	setAuthCookie(w, r, tok)
	guard.RecordSecurityEvent("auth", "info", fmt.Sprintf("admin password initialized ip=%s", ip))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if ok, retry := s.limiter().allow(ip, time.Now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeErr(w, 429, "尝试过于频繁，请稍后重试")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !s.verifySessionJWT(extractToken(r)) {
		writeErr(w, 401, "未授权")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "新密码不能为空")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		s.limiter().recordFailure(ip, time.Now())
		guard.RecordSecurityEvent("auth", "warn", fmt.Sprintf("failed change-password attempt ip=%s", ip))
		writeErr(w, 401, "当前密码错误")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "密码加密失败")
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeErr(w, 500, "保存失败: "+err.Error())
		return
	}
	newVer := s.bumpTokenVersion()
	newTok, _ := signVersionedJWT(s.jwtKey, newVer)
	if newTok != "" {
		setAuthCookie(w, r, newTok)
	}
	s.limiter().reset(ip)
	guard.RecordSecurityEvent("auth", "info", fmt.Sprintf("admin password rotated & prior sessions revoked ip=%s", ip))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/login — validates username/password with sliding-window rate limiting and issues JWT + HttpOnly cookie.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if ok, retry := s.limiter().allow(ip, time.Now()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		guard.RecordSecurityEvent("auth", "high", fmt.Sprintf("login brute-force lockout triggered ip=%s retry_s=%d", ip, retry))
		writeErr(w, 429, "登录失败次数过多，请稍后重试")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "请求格式错误")
		return
	}
	if req.Username != "ARTEX" {
		s.limiter().recordFailure(ip, time.Now())
		guard.RecordSecurityEvent("auth", "warn", fmt.Sprintf("failed login bad username ip=%s", ip))
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "密码未初始化，请先设置密码")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		s.limiter().recordFailure(ip, time.Now())
		guard.RecordSecurityEvent("auth", "warn", fmt.Sprintf("failed login bad password ip=%s", ip))
		writeErr(w, 401, "用户名或密码错误")
		return
	}
	s.limiter().reset(ip)
	if s.tokenVer.Load() == 0 {
		s.loadTokenVersion()
	}
	tok, err := signVersionedJWT(s.jwtKey, s.currentTokenVersion())
	if err != nil {
		writeErr(w, 500, "token 生成失败")
		return
	}
	setAuthCookie(w, r, tok)
	guard.RecordSecurityEvent("auth", "info", fmt.Sprintf("successful login ip=%s", ip))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/logout clears the HttpOnly session cookie and revokes the caller JWT's JTI.
func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	if tok := extractToken(r); tok != "" {
		if claims, ok := parseJWTClaims(tok, s.jwtKey); ok {
			s.revokeJWT(claims)
		}
	}
	clearAuthCookie(w, r)
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/logout-all increments token_version to revoke every active JWT globally.
func (s *Server) authLogoutAll(w http.ResponseWriter, r *http.Request) {
	if !s.verifySessionJWT(extractToken(r)) {
		writeErr(w, 401, "未授权")
		return
	}
	s.bumpTokenVersion()
	clearAuthCookie(w, r)
	guard.RecordSecurityEvent("auth", "info", fmt.Sprintf("all sessions revoked ip=%s", clientIP(r)))
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/auth/session reports whether the caller holds a valid authenticated session
// without exposing the underlying HttpOnly JWT credential to JavaScript.
func (s *Server) authSession(w http.ResponseWriter, r *http.Request) {
	if !s.verifySessionJWT(extractToken(r)) {
		writeJSON(w, 401, map[string]any{"authenticated": false})
		return
	}
	writeJSON(w, 200, map[string]any{"authenticated": true, "user": "ARTEX", "version": BuildVersion})
}

// POST /api/auth/sse-ticket mints a short-lived, 30s-TTL opaque ticket for EventSource
// streams so the 7-day JWT never needs to appear in query strings.
func (s *Server) authSSETicket(w http.ResponseWriter, r *http.Request) {
	if !s.verifySessionJWT(extractToken(r)) {
		writeErr(w, 401, "未授权")
		return
	}
	ticket, err := randomHexToken(24)
	if err != nil {
		writeErr(w, 500, "生成 SSE ticket 失败")
		return
	}
	now := time.Now()
	s.authMu.Lock()
	if s.sseTickets == nil {
		s.sseTickets = map[string]time.Time{}
	}
	for k, exp := range s.sseTickets {
		if now.After(exp) {
			delete(s.sseTickets, k)
		}
	}
	for len(s.sseTickets) >= maxPendingSSETicket {
		var oldestKey string
		var oldestExp time.Time
		for k, exp := range s.sseTickets {
			if oldestKey == "" || exp.Before(oldestExp) {
				oldestKey, oldestExp = k, exp
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.sseTickets, oldestKey)
	}
	s.sseTickets[ticket] = now.Add(sseTicketTTL)
	s.authMu.Unlock()
	writeJSON(w, 200, map[string]any{"ticket": ticket, "expires_in": int(sseTicketTTL.Seconds())})
}
