// Package protocol implements the native C2 wire format for script implants
// (PowerShell / Python): HMAC-authenticated registration plus AES-256-GCM
// envelopes for poll/result traffic.
//
// 设计边界：
//   - 不做证书固定；脚本植入体通常无法可靠校验证书，机密性由每会话密钥提供。
//   - 重放防护：注册用时间窗 + nonce；会话流量用单调 seq + 时间窗（比 nonce
//     集合便宜，脚本侧也好实现）。
//   - 所有长度都有上限，调用方必须先限流再解密。
package protocol

import (
	"container/heap"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/Autumn-27/artex/config"
	"golang.org/x/crypto/hkdf"
)

const (
	// DefaultMaxClockSkew 是注册/会话时间戳默认允许的偏差。
	DefaultMaxClockSkew = 5 * time.Minute
	// DefaultMaxBody 是默认的请求体上限（明文或信封）。
	DefaultMaxBody int64 = 1 << 20
	// SessionKeyLen 是 AES-256 密钥长度。
	SessionKeyLen = 32
)

// Config configures clock-skew bounds and maximum envelope body limits.
type Config struct {
	MaxClockSkew time.Duration
	MaxBody      int64
}

// ConfigFromRuntime returns protocol limits derived from config.Snapshot().Config.C2,
// falling back to DefaultMaxClockSkew and DefaultMaxBody when unset.
func ConfigFromRuntime() Config {
	cfg := config.Snapshot().Config.C2
	maxBody := DefaultMaxBody
	if cfg.MaxOutputBytes > 0 {
		// Base64 expansion (~4/3) plus AES-GCM overhead and JSON envelope metadata.
		needed := int64(cfg.MaxOutputBytes)*4/3 + (64 << 10)
		if needed > maxBody {
			maxBody = needed
		}
	}
	return Config{
		MaxClockSkew: DefaultMaxClockSkew,
		MaxBody:      maxBody,
	}
}

// Normalized returns c with unset/non-positive fields filled from ConfigFromRuntime().
func (c Config) Normalized() Config {
	def := ConfigFromRuntime()
	if c.MaxClockSkew <= 0 {
		c.MaxClockSkew = def.MaxClockSkew
	}
	if c.MaxBody <= 0 {
		c.MaxBody = def.MaxBody
	}
	return c
}

var (
	ErrReplay     = errors.New("c2: replay detected")
	ErrClockSkew  = errors.New("c2: timestamp outside allowed skew")
	ErrBadAuth    = errors.New("c2: authentication failed")
	ErrBadPayload = errors.New("c2: malformed envelope")
)

// DeriveSessionKey returns the AES-256 key for one payload+session pair. The
// bootstrap secret never travels; both sides derive independently.
func DeriveSessionKey(secret []byte, listenerToken, sessionID string) ([]byte, error) {
	if len(secret) == 0 || listenerToken == "" || sessionID == "" {
		return nil, errors.New("c2: derive key: empty input")
	}
	r := hkdf.New(sha256.New, secret, []byte(listenerToken), []byte("c2-session-v1:"+sessionID))
	key := make([]byte, SessionKeyLen)
	if _, err := io.ReadFull(r, key); err != nil {
		return nil, err
	}
	return key, nil
}

// Sign returns hex(HMAC-SHA256(secret, body)). Used for the register request so
// the plaintext bootstrap secret is never sent.
func Sign(secret, body []byte) string {
	m := hmac.New(sha256.New, secret)
	_, _ = m.Write(body)
	return hex.EncodeToString(m.Sum(nil))
}

// VerifySign checks a hex HMAC in constant time.
func VerifySign(secret, body []byte, sig string) bool {
	got, err := hex.DecodeString(strings.TrimSpace(sig))
	if err != nil {
		return false
	}
	m := hmac.New(sha256.New, secret)
	_, _ = m.Write(body)
	return hmac.Equal(got, m.Sum(nil))
}

// Seal encrypts plaintext with AES-256-GCM and returns base64(nonce||ciphertext).
func Seal(key, plaintext []byte) (string, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(out), nil
}

// Open decrypts a value produced by Seal.
func Open(key []byte, encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, ErrBadPayload
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(raw) < gcm.NonceSize()+gcm.Overhead() {
		return nil, ErrBadPayload
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	pt, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, ErrBadAuth
	}
	return pt, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	if len(key) != SessionKeyLen {
		return nil, fmt.Errorf("c2: key must be %d bytes", SessionKeyLen)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// CheckTS rejects timestamps outside the runtime configured MaxClockSkew.
func CheckTS(ts int64) error {
	return CheckTSWithSkew(ts, ConfigFromRuntime().MaxClockSkew)
}

// CheckTSWithSkew rejects timestamps outside maxSkew.
func CheckTSWithSkew(ts int64, maxSkew time.Duration) error {
	if maxSkew <= 0 {
		maxSkew = DefaultMaxClockSkew
	}
	d := time.Since(time.Unix(ts, 0))
	if d < 0 {
		d = -d
	}
	if d > maxSkew {
		return ErrClockSkew
	}
	return nil
}

type nonceEntry struct {
	nonce string
	exp   int64
}

type nonceMinHeap []nonceEntry

func (h nonceMinHeap) Len() int           { return len(h) }
func (h nonceMinHeap) Less(i, j int) bool { return h[i].exp < h[j].exp }
func (h nonceMinHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *nonceMinHeap) Push(x any)        { *h = append(*h, x.(nonceEntry)) }
func (h *nonceMinHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	old[n-1] = nonceEntry{}
	*h = old[:n-1]
	return item
}

// ReplayGuard tracks registration nonces and per-session sequence numbers.
// It is in-memory and intentionally conservative: a process restart accepts a
// fresh window, which is acceptable for short-lived script implants.
type ReplayGuard struct {
	cfg       Config
	nonces    map[string]int64 // nonce -> expires unix
	nonceHeap nonceMinHeap     // min-heap ordered by earliest expiration
	seqs      map[string]int64 // session id -> last seq
}

// NewReplayGuard constructs a ReplayGuard using ConfigFromRuntime().
func NewReplayGuard() *ReplayGuard {
	return NewReplayGuardWithConfig(ConfigFromRuntime())
}

// NewReplayGuardWithConfig constructs a ReplayGuard with explicit Config bounds.
func NewReplayGuardWithConfig(cfg Config) *ReplayGuard {
	return &ReplayGuard{
		cfg:    cfg.Normalized(),
		nonces: map[string]int64{},
		seqs:   map[string]int64{},
	}
}

// Config returns the normalized protocol limits applied by this ReplayGuard.
func (g *ReplayGuard) Config() Config {
	return g.cfg
}

// CheckTS rejects timestamps outside this guard's configured MaxClockSkew.
func (g *ReplayGuard) CheckTS(ts int64) error {
	return CheckTSWithSkew(ts, g.cfg.MaxClockSkew)
}

// UseNonce records a registration nonce until ts+skew, rejecting duplicates.
// Expired nonces are evicted incrementally via a min-heap in O(1) amortized time.
func (g *ReplayGuard) UseNonce(nonce string, ts int64) error {
	return g.useNonceAt(nonce, ts, time.Now().Unix())
}

func (g *ReplayGuard) useNonceAt(nonce string, ts, now int64) error {
	if nonce == "" {
		return ErrBadPayload
	}
	for len(g.nonceHeap) > 0 && g.nonceHeap[0].exp < now {
		e := heap.Pop(&g.nonceHeap).(nonceEntry)
		if curExp, ok := g.nonces[e.nonce]; ok && curExp == e.exp {
			delete(g.nonces, e.nonce)
		}
	}
	if _, ok := g.nonces[nonce]; ok {
		return ErrReplay
	}
	skewSec := int64(g.cfg.MaxClockSkew / time.Second)
	if skewSec <= 0 {
		skewSec = 1
	}
	exp := ts + skewSec
	if exp < now {
		return nil
	}
	g.nonces[nonce] = exp
	heap.Push(&g.nonceHeap, nonceEntry{nonce: nonce, exp: exp})
	return nil
}

// NextSeq requires a strictly increasing sequence per session.
func (g *ReplayGuard) NextSeq(sessionID string, seq int64) error {
	if seq <= g.seqs[sessionID] {
		return ErrReplay
	}
	g.seqs[sessionID] = seq
	return nil
}

// ForgetSession drops a session's sequence cursor. Callers must keep the guard's
// external lock discipline; the native manager already serializes guard access
// with its own mutex. Without this, seqs grows for every session ever registered
// even after the session key is discarded.
func (g *ReplayGuard) ForgetSession(sessionID string) {
	delete(g.seqs, sessionID)
}
