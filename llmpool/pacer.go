package llmpool

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"iter"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
)

const pacerShardCount = 64

// PacerConfig controls adaptive LLM request smoothing and rate-limit anti-ban protection.
type PacerConfig struct {
	Enabled           bool
	MaxConcurrent     int
	MinIntervalMs     int
	RateCooldownSec   int
	JitterPct         int
	SingleFlightProbe bool
	StealthOff        bool
}

type paceWaiter struct {
	ch chan struct{}
}

type profilePaceState struct {
	inFlight      int
	aimdLimit     int
	consecutiveOK int
	nextSlotAt    time.Time
	backoffUntil  time.Time
	lastRateAt    time.Time
	spacedMs      int
	waiters       []*paceWaiter
}

type pacerShard struct {
	mu       sync.Mutex
	profiles map[int64]*profilePaceState
	_        [40]byte // pad to reduce false sharing across adjacent shards
}

// Pacer coordinates concurrent LLM callers per profileID using 64 striped shards
// and FIFO per-waiter wakeups so high-worker runs smooth RPM, enforce Retry-After
// backoff, and perform AIMD slowdown on 429/529 bursts without lock contention or
// thundering-herd wakeups.
type Pacer struct {
	cfgPtr atomic.Pointer[PacerConfig]
	shards [pacerShardCount]pacerShard
}

// NewPacer constructs a thread-safe 64-shard Pacer with the initial PacerConfig.
func NewPacer(cfg PacerConfig) *Pacer {
	p := &Pacer{}
	norm := normalizePacerCfg(cfg)
	p.cfgPtr.Store(&norm)
	return p
}

func normalizePacerCfg(c PacerConfig) PacerConfig {
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = 4
	}
	if c.MinIntervalMs < 0 {
		c.MinIntervalMs = 0
	}
	if c.RateCooldownSec <= 0 {
		c.RateCooldownSec = 30
	}
	if c.JitterPct < 0 {
		c.JitterPct = 0
	} else if c.JitterPct > 100 {
		c.JitterPct = 100
	}
	return c
}

func (p *Pacer) shard(profileID int64) *pacerShard {
	return &p.shards[uint64(profileID)&63]
}

// SetConfig live-updates the PacerConfig across all existing wrapped providers.
func (p *Pacer) SetConfig(cfg PacerConfig) {
	if p == nil {
		return
	}
	norm := normalizePacerCfg(cfg)
	p.cfgPtr.Store(&norm)
	for i := range p.shards {
		sh := &p.shards[i]
		sh.mu.Lock()
		for _, st := range sh.profiles {
			if st.aimdLimit > norm.MaxConcurrent || st.aimdLimit <= 0 {
				st.aimdLimit = norm.MaxConcurrent
			}
			if norm.MinIntervalMs == 0 || st.spacedMs < norm.MinIntervalMs {
				st.spacedMs = norm.MinIntervalMs
			}
			st.notifyHeadLocked()
		}
		sh.mu.Unlock()
	}
}

// Config returns a copy of the active PacerConfig.
func (p *Pacer) Config() PacerConfig {
	if p == nil {
		return PacerConfig{}
	}
	if ptr := p.cfgPtr.Load(); ptr != nil {
		return *ptr
	}
	return PacerConfig{}
}

func (st *profilePaceState) notifyHeadLocked() {
	if len(st.waiters) == 0 {
		return
	}
	select {
	case st.waiters[0].ch <- struct{}{}:
	default:
	}
}

func (st *profilePaceState) removeWaiterLocked(w *paceWaiter) bool {
	for i, cur := range st.waiters {
		if cur == w {
			copy(st.waiters[i:], st.waiters[i+1:])
			st.waiters[len(st.waiters)-1] = nil
			st.waiters = st.waiters[:len(st.waiters)-1]
			return i == 0
		}
	}
	return false
}

func (sh *pacerShard) stateLocked(profileID int64, cfg PacerConfig) *profilePaceState {
	if sh.profiles == nil {
		sh.profiles = make(map[int64]*profilePaceState)
	}
	st := sh.profiles[profileID]
	if st == nil {
		st = &profilePaceState{
			aimdLimit: cfg.MaxConcurrent,
			spacedMs:  cfg.MinIntervalMs,
		}
		sh.profiles[profileID] = st
	}
	return st
}

func cryptoRandUnit() float64 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0.5
	}
	return float64(binary.LittleEndian.Uint32(b[:])) / float64(^uint32(0))
}

func effectiveLimit(st *profilePaceState, cfg PacerConfig) int {
	limit := st.aimdLimit
	if limit <= 0 || limit > cfg.MaxConcurrent {
		limit = cfg.MaxConcurrent
	}
	return limit
}

func advanceNextSlotLocked(st *profilePaceState, cfg PacerConfig, now time.Time) {
	baseMs := st.spacedMs
	if cfg.MinIntervalMs > baseMs {
		baseMs = cfg.MinIntervalMs
	}
	if baseMs <= 0 {
		return
	}
	jFrac := 0.0
	if cfg.JitterPct > 0 {
		jFrac = (cryptoRandUnit()*2.0 - 1.0) * (float64(cfg.JitterPct) / 100.0)
	}
	ms := float64(baseMs) * (1.0 + jFrac)
	if ms > 0 {
		st.nextSlotAt = now.Add(time.Duration(ms * float64(time.Millisecond)))
	}
}

func (p *Pacer) releaseFunc(profileID int64) func() {
	var once sync.Once
	return func() {
		once.Do(func() { p.releaseSlot(profileID) })
	}
}

// Acquire blocks in FIFO order until profileID has an available AIMD concurrency slot,
// respects any active backoff window, and enforces configurable inter-request spacing.
// When disabled (or StealthOff with !Enabled), returns immediately via a lock-free fast path.
func (p *Pacer) Acquire(ctx context.Context, profileID int64) (release func(), err error) {
	if p == nil {
		return func() {}, nil
	}
	cfg := p.Config()
	if !cfg.Enabled {
		return func() {}, nil
	}

	sh := p.shard(profileID)
	sh.mu.Lock()
	cfg = p.Config()
	if !cfg.Enabled {
		sh.mu.Unlock()
		return func() {}, nil
	}
	st := sh.stateLocked(profileID, cfg)
	now := time.Now()
	limit := effectiveLimit(st, cfg)

	// Fast path: no queued waiters, no active backoff, concurrency available, and spacing clear.
	if len(st.waiters) == 0 &&
		(st.backoffUntil.IsZero() || !now.Before(st.backoffUntil)) &&
		st.inFlight < limit &&
		(st.nextSlotAt.IsZero() || !now.Before(st.nextSlotAt)) {
		st.inFlight++
		advanceNextSlotLocked(st, cfg, now)
		sh.mu.Unlock()
		return p.releaseFunc(profileID), nil
	}

	w := &paceWaiter{ch: make(chan struct{}, 1)}
	st.waiters = append(st.waiters, w)

	for {
		cfg = p.Config()
		if !cfg.Enabled {
			st.removeWaiterLocked(w)
			st.notifyHeadLocked()
			sh.mu.Unlock()
			return func() {}, nil
		}
		limit = effectiveLimit(st, cfg)
		now = time.Now()
		var waitDur time.Duration

		if len(st.waiters) > 0 && st.waiters[0] == w {
			if !st.backoffUntil.IsZero() && now.Before(st.backoffUntil) {
				waitDur = st.backoffUntil.Sub(now)
			} else if st.inFlight < limit {
				if !st.nextSlotAt.IsZero() && now.Before(st.nextSlotAt) {
					waitDur = st.nextSlotAt.Sub(now)
				} else {
					st.inFlight++
					advanceNextSlotLocked(st, cfg, now)
					st.removeWaiterLocked(w)
					if st.inFlight < limit {
						st.notifyHeadLocked()
					}
					sh.mu.Unlock()
					return p.releaseFunc(profileID), nil
				}
			}
		}

		// Clear any already-pending signal before parking so we don't spin spuriously.
		select {
		case <-w.ch:
		default:
		}
		sh.mu.Unlock()

		var wokeBySignal bool
		if waitDur > 0 {
			if waitDur > 30*time.Second {
				waitDur = 30 * time.Second
			}
			timer := time.NewTimer(waitDur)
			select {
			case <-ctx.Done():
				timer.Stop()
				sh.mu.Lock()
				wasHead := st.removeWaiterLocked(w)
				select {
				case <-w.ch:
					wokeBySignal = true
				default:
				}
				if wasHead || wokeBySignal {
					st.notifyHeadLocked()
				}
				sh.mu.Unlock()
				return nil, ctx.Err()
			case <-w.ch:
				timer.Stop()
			case <-timer.C:
			}
		} else {
			select {
			case <-ctx.Done():
				sh.mu.Lock()
				wasHead := st.removeWaiterLocked(w)
				select {
				case <-w.ch:
					wokeBySignal = true
				default:
				}
				if wasHead || wokeBySignal {
					st.notifyHeadLocked()
				}
				sh.mu.Unlock()
				return nil, ctx.Err()
			case <-w.ch:
			}
		}

		sh.mu.Lock()
	}
}

func (p *Pacer) releaseSlot(profileID int64) {
	if p == nil {
		return
	}
	sh := p.shard(profileID)
	sh.mu.Lock()
	if st := sh.profiles[profileID]; st != nil && st.inFlight > 0 {
		st.inFlight--
		st.notifyHeadLocked()
	}
	sh.mu.Unlock()
}

// OnSuccess gradually restores AIMD concurrency & spacing after consecutive clean calls.
func (p *Pacer) OnSuccess(profileID int64) {
	if p == nil {
		return
	}
	cfg := p.Config()
	if !cfg.Enabled {
		return
	}
	sh := p.shard(profileID)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	cfg = p.Config()
	if !cfg.Enabled {
		return
	}
	st := sh.stateLocked(profileID, cfg)
	st.consecutiveOK++
	if st.consecutiveOK >= 4 {
		st.consecutiveOK = 0
		if st.aimdLimit < cfg.MaxConcurrent {
			st.aimdLimit++
		}
		if st.spacedMs > cfg.MinIntervalMs {
			st.spacedMs = max(cfg.MinIntervalMs, st.spacedMs/2)
		}
		st.notifyHeadLocked()
	}
}

// OnError inspects upstream provider errors and applies AIMD slowdown + cooldown on 429/529 bursts.
func (p *Pacer) OnError(profileID int64, err error) {
	if p == nil || err == nil {
		return
	}
	if !isRateOrOverloadErr(err) {
		return
	}
	cfg := p.Config()
	if !cfg.Enabled {
		return
	}
	sh := p.shard(profileID)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	cfg = p.Config()
	if !cfg.Enabled {
		return
	}
	st := sh.stateLocked(profileID, cfg)
	st.consecutiveOK = 0
	if st.aimdLimit > 1 {
		st.aimdLimit = max(1, st.aimdLimit/2)
	}
	nextSpace := max(cfg.MinIntervalMs, 500)
	if st.spacedMs > 0 {
		nextSpace = min(15000, max(nextSpace, st.spacedMs*2))
	}
	st.spacedMs = nextSpace

	cool := time.Duration(cfg.RateCooldownSec) * time.Second
	if hint := ParseRetryAfterFromError(err); hint > cool {
		cool = hint
	}
	if cool > 5*time.Minute {
		cool = 5 * time.Minute
	}
	// Apply 10-25% positive jitter so parallel processes do not resume on the exact millisecond.
	jitterMult := 1.0 + 0.10 + 0.15*cryptoRandUnit()
	until := time.Now().Add(time.Duration(float64(cool) * jitterMult))
	if until.After(st.backoffUntil) {
		st.backoffUntil = until
	}
	st.lastRateAt = time.Now()
	st.notifyHeadLocked()
}

// BackoffUntil returns the earliest future rate-limit backoff deadline for profileID (or zero).
func (p *Pacer) BackoffUntil(profileID int64) time.Time {
	if p == nil {
		return time.Time{}
	}
	sh := p.shard(profileID)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if st := sh.profiles[profileID]; st != nil && time.Now().Before(st.backoffUntil) {
		return st.backoffUntil
	}
	return time.Time{}
}

// EarliestBackoff returns the soonest active rate backoff across all paced profiles.
func (p *Pacer) EarliestBackoff() time.Time {
	if p == nil {
		return time.Time{}
	}
	now := time.Now()
	var earliest time.Time
	for i := range p.shards {
		sh := &p.shards[i]
		sh.mu.Lock()
		for _, st := range sh.profiles {
			if st == nil || !now.Before(st.backoffUntil) {
				continue
			}
			if earliest.IsZero() || st.backoffUntil.Before(earliest) {
				earliest = st.backoffUntil
			}
		}
		sh.mu.Unlock()
	}
	return earliest
}

var (
	reRetryAfterSec     = regexp.MustCompile(`(?i)(?:retry[-_ ]after|try again in|retry in|wait)\D{0,12}(\d+(?:\.\d+)?)\s*(?:s|sec|secs|second|seconds)\b`)
	reRetryAfterMs      = regexp.MustCompile(`(?i)(?:retry[-_ ]after|try again in|retry in|wait)\D{0,12}(\d+)\s*(?:ms|millisecond|milliseconds)\b`)
	reRetryAfterMin     = regexp.MustCompile(`(?i)(?:retry[-_ ]after|try again in|retry in|wait)\D{0,12}(\d+(?:\.\d+)?)\s*(?:m|min|mins|minute|minutes)\b`)
	reRetryAfterBareSec = regexp.MustCompile(`(?i)retry[-_ ]after\s*[:=]\s*(\d+)\b`)
)

// ParseRetryAfterFromError extracts explicit wait hints from provider error strings.
func ParseRetryAfterFromError(err error) time.Duration {
	if err == nil {
		return 0
	}
	return parseRetryAfterText(err.Error())
}

func parseRetryAfterText(msg string) time.Duration {
	if msg == "" {
		return 0
	}
	if m := reRetryAfterMs.FindStringSubmatch(msg); len(m) == 2 {
		if n, perr := strconv.Atoi(m[1]); perr == nil && n > 0 {
			return time.Duration(n) * time.Millisecond
		}
	}
	if m := reRetryAfterSec.FindStringSubmatch(msg); len(m) == 2 {
		if f, perr := strconv.ParseFloat(m[1], 64); perr == nil && f > 0 {
			return time.Duration(f * float64(time.Second))
		}
	}
	if m := reRetryAfterMin.FindStringSubmatch(msg); len(m) == 2 {
		if f, perr := strconv.ParseFloat(m[1], 64); perr == nil && f > 0 {
			return time.Duration(f * float64(time.Minute))
		}
	}
	if m := reRetryAfterBareSec.FindStringSubmatch(msg); len(m) == 2 {
		if n, perr := strconv.Atoi(m[1]); perr == nil && n > 0 {
			return time.Duration(n) * time.Second
		}
	}
	return 0
}

func isRateOrOverloadErr(err error) bool {
	if err == nil {
		return false
	}
	return isRateOrOverloadText(err.Error())
}

func isRateOrOverloadText(msg string) bool {
	code := statusFromText(msg)
	if code == 429 || code == 529 {
		return true
	}
	low := strings.ToLower(msg)
	return strings.Contains(low, "rate limit") ||
		strings.Contains(low, "rate_limit") ||
		strings.Contains(low, "too many requests") ||
		strings.Contains(low, "overloaded") ||
		strings.Contains(low, "requests per min") ||
		strings.Contains(low, "tokens per min")
}

// WrapWithPacer wraps inner llm.Provider so Stream and Complete coordinate through pacer.
func WrapWithPacer(pacer *Pacer, profileID int64, inner llm.Provider) llm.Provider {
	if pacer == nil || inner == nil {
		return inner
	}
	return &pacedProvider{
		pacer:     pacer,
		profileID: profileID,
		inner:     inner,
	}
}

type pacedProvider struct {
	pacer     *Pacer
	profileID int64
	inner     llm.Provider
}

func (p *pacedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		rel, err := p.pacer.Acquire(ctx, p.profileID)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		defer rel()

		sawErr := false
		sawEvent := false
		earlyExit := false
		for ev, sErr := range p.inner.Stream(ctx, req) {
			if sErr != nil {
				sawErr = true
				p.pacer.OnError(p.profileID, sErr)
			} else {
				sawEvent = true
			}
			if !yield(ev, sErr) {
				earlyExit = true
				return
			}
			if sErr != nil {
				return
			}
		}
		if !sawErr && !earlyExit && sawEvent && ctx.Err() == nil {
			p.pacer.OnSuccess(p.profileID)
		}
	}
}

func (p *pacedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	rel, err := p.pacer.Acquire(ctx, p.profileID)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	defer rel()

	msg, sr, usage, err := p.inner.Complete(ctx, req)
	if err != nil {
		p.pacer.OnError(p.profileID, err)
		return msg, sr, usage, err
	}
	p.pacer.OnSuccess(p.profileID)
	return msg, sr, usage, nil
}
