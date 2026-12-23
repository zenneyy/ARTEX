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
	"time"

	"github.com/Autumn-27/norma/llm"
)

// PacerConfig controls adaptive LLM request smoothing and rate-limit anti-ban protection.
type PacerConfig struct {
	Enabled           bool
	MaxConcurrent     int
	MinIntervalMs     int
	RateCooldownSec   int
	JitterPct         int
	SingleFlightProbe bool
}

type profilePaceState struct {
	inFlight       int
	aimdLimit      int
	consecutiveOK  int
	nextSlotAt     time.Time
	backoffUntil   time.Time
	lastRateAt     time.Time
	spacedMs       int
	waitCh         chan struct{}
}

// Pacer coordinates concurrent LLM callers per profileID so Unlimited/high-worker
// engagements smooth RPM, enforce Retry-After backoff, and perform AIMD slowdown
// on 429/529 bursts instead of hammering upstream provider APIs into account bans.
type Pacer struct {
	mu       sync.Mutex
	cfg      PacerConfig
	profiles map[int64]*profilePaceState
}

// NewPacer constructs a thread-safe Pacer with the initial PacerConfig.
func NewPacer(cfg PacerConfig) *Pacer {
	return &Pacer{
		cfg:      normalizePacerCfg(cfg),
		profiles: make(map[int64]*profilePaceState),
	}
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

// SetConfig live-updates the PacerConfig across all existing wrapped providers.
func (p *Pacer) SetConfig(cfg PacerConfig) {
	if p == nil {
		return
	}
	norm := normalizePacerCfg(cfg)
	p.mu.Lock()
	p.cfg = norm
	for _, st := range p.profiles {
		if st.aimdLimit > norm.MaxConcurrent || st.aimdLimit <= 0 {
			st.aimdLimit = norm.MaxConcurrent
		}
		if norm.MinIntervalMs == 0 || st.spacedMs < norm.MinIntervalMs {
			st.spacedMs = norm.MinIntervalMs
		}
		st.notifyLocked()
	}
	p.mu.Unlock()
}

// Config returns a copy of the active PacerConfig.
func (p *Pacer) Config() PacerConfig {
	if p == nil {
		return PacerConfig{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.cfg
}

func (st *profilePaceState) notifyLocked() {
	if st.waitCh != nil {
		close(st.waitCh)
		st.waitCh = nil
	}
}

func (p *Pacer) stateLocked(profileID int64, cfg PacerConfig) *profilePaceState {
	st := p.profiles[profileID]
	if st == nil {
		st = &profilePaceState{
			aimdLimit: cfg.MaxConcurrent,
			spacedMs:  cfg.MinIntervalMs,
		}
		p.profiles[profileID] = st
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

// Acquire blocks until profileID has an available AIMD concurrency slot, respects any
// active backoff window, and enforces jittered inter-request spacing.
func (p *Pacer) Acquire(ctx context.Context, profileID int64) (release func(), err error) {
	if p == nil {
		return func() {}, nil
	}
	for {
		p.mu.Lock()
		cfg := p.cfg
		if !cfg.Enabled {
			p.mu.Unlock()
			return func() {}, nil
		}
		st := p.stateLocked(profileID, cfg)
		limit := st.aimdLimit
		if limit <= 0 || limit > cfg.MaxConcurrent {
			limit = cfg.MaxConcurrent
		}
		now := time.Now()
		var waitDur time.Duration
		if !st.backoffUntil.IsZero() && now.Before(st.backoffUntil) {
			waitDur = time.Until(st.backoffUntil)
		} else if st.inFlight < limit {
			if !st.nextSlotAt.IsZero() && now.Before(st.nextSlotAt) {
				waitDur = time.Until(st.nextSlotAt)
			} else {
				// Reserve concurrency slot and advance next paced start timestamp with randomized jitter.
				st.inFlight++
				baseMs := st.spacedMs
				if cfg.MinIntervalMs > baseMs {
					baseMs = cfg.MinIntervalMs
				}
				if baseMs > 0 {
					jFrac := 0.0
					if cfg.JitterPct > 0 {
						jFrac = (cryptoRandUnit()*2.0 - 1.0) * (float64(cfg.JitterPct) / 100.0)
					}
					ms := float64(baseMs) * (1.0 + jFrac)
					if ms < 50 {
						ms = 50
					}
					st.nextSlotAt = now.Add(time.Duration(ms) * time.Millisecond)
				}
				p.mu.Unlock()
				var once sync.Once
				return func() {
					once.Do(func() { p.releaseSlot(profileID) })
				}, nil
			}
		}
		ch := st.waitCh
		if ch == nil {
			ch = make(chan struct{})
			st.waitCh = ch
		}
		p.mu.Unlock()

		if waitDur > 0 {
			if waitDur > 30*time.Second {
				waitDur = 30 * time.Second
			}
			timer := time.NewTimer(waitDur)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-ch:
				timer.Stop()
			case <-timer.C:
			}
		} else {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-ch:
			}
		}
	}
}

func (p *Pacer) releaseSlot(profileID int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	if st := p.profiles[profileID]; st != nil && st.inFlight > 0 {
		st.inFlight--
		st.notifyLocked()
	}
	p.mu.Unlock()
}

// OnSuccess gradually restores AIMD concurrency & spacing after consecutive clean calls.
func (p *Pacer) OnSuccess(profileID int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg := p.cfg
	if !cfg.Enabled {
		return
	}
	st := p.stateLocked(profileID, cfg)
	st.consecutiveOK++
	if st.consecutiveOK >= 4 {
		st.consecutiveOK = 0
		if st.aimdLimit < cfg.MaxConcurrent {
			st.aimdLimit++
		}
		if st.spacedMs > cfg.MinIntervalMs {
			st.spacedMs = max(cfg.MinIntervalMs, st.spacedMs/2)
		}
		st.notifyLocked()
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
	p.mu.Lock()
	defer p.mu.Unlock()
	cfg := p.cfg
	if !cfg.Enabled {
		return
	}
	st := p.stateLocked(profileID, cfg)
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
	jitterMult := 1.0 + 0.15*cryptoRandUnit()
	until := time.Now().Add(time.Duration(float64(cool) * jitterMult))
	if until.After(st.backoffUntil) {
		st.backoffUntil = until
	}
	st.lastRateAt = time.Now()
	st.notifyLocked()
}

// BackoffUntil returns the earliest future rate-limit backoff deadline for profileID (or zero).
func (p *Pacer) BackoffUntil(profileID int64) time.Time {
	if p == nil {
		return time.Time{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if st := p.profiles[profileID]; st != nil && time.Now().Before(st.backoffUntil) {
		return st.backoffUntil
	}
	return time.Time{}
}

// EarliestBackoff returns the soonest active rate backoff across all paced profiles.
func (p *Pacer) EarliestBackoff() time.Time {
	if p == nil {
		return time.Time{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	var earliest time.Time
	for _, st := range p.profiles {
		if st == nil || !now.Before(st.backoffUntil) {
			continue
		}
		if earliest.IsZero() || st.backoffUntil.Before(earliest) {
			earliest = st.backoffUntil
		}
	}
	return earliest
}

var (
	reRetryAfterSec = regexp.MustCompile(`(?i)(?:retry[-_ ]after|try again in|retry in|wait)\D{0,12}(\d+(?:\.\d+)?)\s*(?:s|sec|secs|second|seconds)\b`)
	reRetryAfterMs  = regexp.MustCompile(`(?i)(?:retry[-_ ]after|try again in|retry in|wait)\D{0,12}(\d+)\s*(?:ms|millisecond|milliseconds)\b`)
	reRetryAfterMin = regexp.MustCompile(`(?i)(?:retry[-_ ]after|try again in|retry in|wait)\D{0,12}(\d+(?:\.\d+)?)\s*(?:m|min|mins|minute|minutes)\b`)
)

// ParseRetryAfterFromError extracts explicit wait hints from provider error strings.
func ParseRetryAfterFromError(err error) time.Duration {
	if err == nil {
		return 0
	}
	msg := err.Error()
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
	return 0
}

func isRateOrOverloadErr(err error) bool {
	if err == nil {
		return false
	}
	code := statusOf(err)
	if code == 429 || code == 529 {
		return true
	}
	low := strings.ToLower(err.Error())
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
		for ev, sErr := range p.inner.Stream(ctx, req) {
			if sErr != nil {
				sawErr = true
				p.pacer.OnError(p.profileID, sErr)
			}
			if !yield(ev, sErr) {
				return
			}
			if sErr != nil {
				return
			}
		}
		if !sawErr {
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
