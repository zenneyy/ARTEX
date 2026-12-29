// Package llmpool implements LLM failover ("轮询"): a Provider decorator that
// walks an ordered chain of LLM profiles and moves to the next one when the
// current one can't serve the request — out of credit, revoked key, rate-limited
// past the SDK's own retries, or down.
//
// The chain is built by the server from llm_profiles (active profile first, then
// by priority), so the whole process shares ONE chain and ONE circuit-breaker
// registry: when a task discovers a profile is out of credit, every other task
// skips it immediately.
package llmpool

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const healthShardCount = 64

// ErrorClass identifies the failure category driving adaptive breaker thresholds
// and cooling-off ladders.
type ErrorClass int

const (
	ErrClassUnknown ErrorClass = iota
	ErrClassHard               // 401/402/403/404: deterministic auth, billing, or missing model
	ErrClassRateLimit          // 429/529 or explicit rate-limit/overload message
	ErrClassServer             // 500/502/503/504 upstream errors
	ErrClassNetwork            // transport reset, DNS, EOF, timeout (no HTTP status)
)

// Adaptive per-error-class backoff ladders.
var (
	backoffHard      = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute}
	backoffRateLimit = []time.Duration{time.Minute, 3 * time.Minute, 10 * time.Minute, 20 * time.Minute}
	backoffServer    = []time.Duration{30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute}
	backoffNetwork   = []time.Duration{15 * time.Second, time.Minute, 5 * time.Minute, 15 * time.Minute}
)

const (
	minRateCooldown = time.Second
	maxRateCooldown = 30 * time.Minute
	tripDecayWindow = 2 * time.Hour
)

// ProfilePolicy overrides global breaker knobs for a single profileID.
type ProfilePolicy struct {
	SoftTrip int           // 0 = adaptive default, <0 = never soft-trip, >0 = fixed consecutive threshold
	Cooldown time.Duration // 0 = adaptive ladder, >0 = fixed cooldown (still respects longer Retry-After on 429)
}

// State is one profile's circuit-breaker state.
type State struct {
	Fails     int       // consecutive failures; reset by a success
	Trips     int       // total trips, indexes the backoff ladder
	OpenUntil time.Time // zero / past = closed (usable)
	LastError string
	LastAt    time.Time
}

// Open reports whether the breaker is currently open (profile should be skipped).
func (s State) Open() bool { return time.Now().Before(s.OpenUntil) }

// softTripAfter is the DEFAULT number of consecutive TRANSIENT failures (429 /
// 5xx / network) that trip the breaker on a clean profile. Deterministic failures
// (no credit, bad key) trip on the first regardless. Overridable globally via
// Registry.SetPolicy or per profile via Registry.SetProfilePolicy.
const softTripAfter = 3

type healthShard struct {
	mu              sync.Mutex
	m               map[int64]*State
	probingHalfOpen map[int64]bool
	_               [40]byte // pad to avoid false sharing across adjacent shards
}

// Registry holds the circuit-breaker state of every profile, keyed by profile id
// across 64 striped shards (`uint64(id) & 63`). It is process-wide and outlives
// any single Pool instance.
type Registry struct {
	shards [healthShardCount]healthShard

	// persist / forget mirror state to the DB so a cooling-off window survives a
	// restart. Both may be nil (no DB); both are called off the shard lock.
	persist func(id int64, st State)
	forget  func(id int64)

	softTrip          atomic.Int64
	cooldownNs        atomic.Int64
	singleFlightProbe atomic.Bool

	policyMu        sync.RWMutex
	profilePolicies map[int64]ProfilePolicy
}

func (r *Registry) shard(id int64) *healthShard {
	return &r.shards[uint64(id)&63]
}

// SetPolicy overrides the breaker's two global knobs. softTrip: how many consecutive
// transient failures trip it (0 = adaptive default starting at softTripAfter;
// negative = transient failures never trip it, leaving only deterministic ones).
// cooldown: a fixed cooling-off window (0 = adaptive per-class ladder). Safe to call
// at any time.
func (r *Registry) SetPolicy(softTrip int, cooldown time.Duration) {
	if r == nil {
		return
	}
	r.softTrip.Store(int64(softTrip))
	r.cooldownNs.Store(int64(cooldown))
}

// SetProfilePolicy configures per-profile overrides for softTrip and cooldown.
func (r *Registry) SetProfilePolicy(id int64, softTrip int, cooldown time.Duration) {
	if r == nil {
		return
	}
	r.policyMu.Lock()
	if r.profilePolicies == nil {
		r.profilePolicies = make(map[int64]ProfilePolicy)
	}
	r.profilePolicies[id] = ProfilePolicy{SoftTrip: softTrip, Cooldown: cooldown}
	r.policyMu.Unlock()
}

// ClearProfilePolicy removes any per-profile override so global/adaptive policy applies.
func (r *Registry) ClearProfilePolicy(id int64) {
	if r == nil {
		return
	}
	r.policyMu.Lock()
	delete(r.profilePolicies, id)
	r.policyMu.Unlock()
}

func (r *Registry) effectivePolicy(id int64) (softTrip int, cooldown time.Duration) {
	softTrip = int(r.softTrip.Load())
	cooldown = time.Duration(r.cooldownNs.Load())
	r.policyMu.RLock()
	if pp, ok := r.profilePolicies[id]; ok {
		if pp.SoftTrip != 0 {
			softTrip = pp.SoftTrip
		}
		if pp.Cooldown > 0 {
			cooldown = pp.Cooldown
		}
	}
	r.policyMu.RUnlock()
	return softTrip, cooldown
}

// classifyError determines the error class and optional Retry-After hint from errMsg.
func classifyError(errMsg string, hard bool) (ErrorClass, time.Duration) {
	retryAfter := parseRetryAfterText(errMsg)
	code := statusFromText(errMsg)
	switch {
	case code == 401 || code == 402 || code == 403 || code == 404:
		return ErrClassHard, 0
	case code == 429 || code == 529:
		return ErrClassRateLimit, retryAfter
	case code >= 500:
		return ErrClassServer, retryAfter
	}

	low := strings.ToLower(errMsg)
	if isRateOrOverloadText(errMsg) {
		return ErrClassRateLimit, retryAfter
	}
	if strings.Contains(low, "no credit") || strings.Contains(low, "invalid key") ||
		strings.Contains(low, "unauthorized") || strings.Contains(low, "forbidden") ||
		strings.Contains(low, "quota exceeded") || strings.Contains(low, "insufficient") {
		return ErrClassHard, 0
	}
	if strings.Contains(low, "timeout") || strings.Contains(low, "connection reset") ||
		strings.Contains(low, "eof") || strings.Contains(low, "dial tcp") ||
		strings.Contains(low, "no such host") || strings.Contains(low, "broken pipe") ||
		strings.Contains(low, "tls") || strings.Contains(low, "connection refused") {
		return ErrClassNetwork, 0
	}
	if hard {
		return ErrClassHard, 0
	}
	return ErrClassUnknown, retryAfter
}

// tripAfter computes the adaptive consecutive-transient-failure threshold for profile id.
func (r *Registry) tripAfter(id int64, priorTrips int, cls ErrorClass) int {
	configured, _ := r.effectivePolicy(id)
	if configured < 0 {
		return 0
	}
	if configured > 0 {
		return configured
	}
	// Adaptive per error class and profile failure history.
	switch cls {
	case ErrClassRateLimit:
		if priorTrips >= 3 {
			return 1
		}
		if priorTrips >= 1 {
			return 2
		}
		return softTripAfter
	case ErrClassServer:
		if priorTrips >= 2 {
			return 2
		}
		return softTripAfter
	case ErrClassNetwork:
		if priorTrips >= 2 {
			return 2
		}
		return softTripAfter
	default:
		return softTripAfter
	}
}

func ladderStep(ladder []time.Duration, trips int) time.Duration {
	idx := trips - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(ladder) {
		idx = len(ladder) - 1
	}
	return ladder[idx]
}

// coolFor computes the adaptive cooling-off duration for the trips-th trip (1-based).
func (r *Registry) coolFor(id int64, trips int, cls ErrorClass, retryAfter time.Duration) time.Duration {
	_, configured := r.effectivePolicy(id)
	if configured > 0 {
		if cls == ErrClassRateLimit && retryAfter > configured {
			if retryAfter > maxRateCooldown {
				return maxRateCooldown
			}
			return retryAfter
		}
		return configured
	}

	switch cls {
	case ErrClassRateLimit:
		if retryAfter > 0 {
			d := retryAfter
			if d < minRateCooldown {
				d = minRateCooldown
			}
			if trips > 1 {
				mult := min(1<<min(trips-1, 2), 4)
				d *= time.Duration(mult)
			}
			if d > maxRateCooldown {
				d = maxRateCooldown
			}
			return d
		}
		return ladderStep(backoffRateLimit, trips)
	case ErrClassServer:
		return ladderStep(backoffServer, trips)
	case ErrClassNetwork:
		return ladderStep(backoffNetwork, trips)
	default:
		return ladderStep(backoffHard, trips)
	}
}

// SetSingleFlightProbe enables or disables single-flight half-open probing on cooling profiles.
func (r *Registry) SetSingleFlightProbe(on bool) {
	if r == nil {
		return
	}
	r.singleFlightProbe.Store(on)
}

// AcquireHalfOpenProbe coordinates last-resort probes across concurrent workers when a
// breaker is cooling down: at most one caller probes the recovering profile at a time
// when SingleFlightProbe is active.
func (r *Registry) AcquireHalfOpenProbe(id int64) (release func(), ok bool) {
	if r == nil {
		return func() {}, true
	}
	if !r.singleFlightProbe.Load() {
		return func() {}, true
	}
	sh := r.shard(id)
	sh.mu.Lock()
	if !r.singleFlightProbe.Load() {
		sh.mu.Unlock()
		return func() {}, true
	}
	if sh.probingHalfOpen == nil {
		sh.probingHalfOpen = make(map[int64]bool)
	}
	if sh.probingHalfOpen[id] {
		sh.mu.Unlock()
		return nil, false
	}
	sh.probingHalfOpen[id] = true
	sh.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			sh.mu.Lock()
			delete(sh.probingHalfOpen, id)
			sh.mu.Unlock()
		})
	}, true
}

// NewRegistry builds an empty 64-shard registry. persist/forget may be nil.
func NewRegistry(persist func(id int64, st State), forget func(id int64)) *Registry {
	return &Registry{
		persist: persist,
		forget:  forget,
	}
}

// Restore seeds state loaded from the DB at startup (bypasses persistence).
func (r *Registry) Restore(id int64, st State) {
	if r == nil {
		return
	}
	sh := r.shard(id)
	sh.mu.Lock()
	if sh.m == nil {
		sh.m = make(map[int64]*State)
	}
	cp := st
	sh.m[id] = &cp
	sh.mu.Unlock()
}

// Get returns a copy of one profile's state.
func (r *Registry) Get(id int64) State {
	if r == nil {
		return State{}
	}
	sh := r.shard(id)
	sh.mu.Lock()
	st := sh.m[id]
	var out State
	if st != nil {
		out = *st
	}
	sh.mu.Unlock()
	return out
}

// IsOpen reports whether a profile is in its cooling-off window.
func (r *Registry) IsOpen(id int64) bool { return r.Get(id).Open() }

// Pass records a successful call: clears the failure counters so a profile that
// recovers is fully trusted again (and drops the persisted row).
func (r *Registry) Pass(id int64) {
	if r == nil {
		return
	}
	sh := r.shard(id)
	sh.mu.Lock()
	st := sh.m[id]
	if st == nil || (st.Fails == 0 && st.Trips == 0 && st.OpenUntil.IsZero()) {
		sh.mu.Unlock()
		return // already clean — nothing to write
	}
	delete(sh.m, id)
	forget := r.forget
	sh.mu.Unlock()
	if forget != nil {
		forget(id)
	}
}

// Trip records a failed call. hard=true marks a deterministic failure (no credit,
// invalid key, missing model) which opens the breaker immediately; hard=false is a
// transient one (429 / 5xx / network) that uses the adaptive threshold and ladder.
// Returns true when this call is what opened the breaker, so the caller can log it once.
func (r *Registry) Trip(id int64, errMsg string, hard bool) (tripped bool) {
	return r.tripInternal(id, errMsg, hard, 0)
}

// TripError records a failed call using the full error (extracting any Retry-After
// hint before storing the trimmed error message).
func (r *Registry) TripError(id int64, err error, hard bool) bool {
	if err == nil {
		return false
	}
	return r.tripInternal(id, trimErr(err), hard, ParseRetryAfterFromError(err))
}

func (r *Registry) tripInternal(id int64, errMsg string, hard bool, extraRetryAfter time.Duration) (tripped bool) {
	if r == nil {
		return false
	}
	cls, parsedRetryAfter := classifyError(errMsg, hard)
	retryAfter := parsedRetryAfter
	if extraRetryAfter > retryAfter {
		retryAfter = extraRetryAfter
		if cls == ErrClassUnknown {
			cls = ErrClassRateLimit
		}
	}

	now := time.Now()
	sh := r.shard(id)
	sh.mu.Lock()
	if sh.m == nil {
		sh.m = make(map[int64]*State)
	}
	st := sh.m[id]
	if st == nil {
		st = &State{}
		sh.m[id] = st
	}
	if st.Trips > 0 && !st.LastAt.IsZero() && now.Sub(st.LastAt) > tripDecayWindow && !now.Before(st.OpenUntil) {
		st.Trips /= 2
	}
	st.Fails++
	st.LastError = errMsg
	st.LastAt = now
	softTrip := r.tripAfter(id, st.Trips, cls)
	if hard || (softTrip > 0 && st.Fails >= softTrip) {
		st.Trips++
		st.OpenUntil = now.Add(r.coolFor(id, st.Trips, cls, retryAfter))
		st.Fails = 0 // counted into this trip; start fresh for the half-open probe
		tripped = true
	}
	snap := *st
	persist := r.persist
	sh.mu.Unlock()
	if persist != nil {
		persist(id, snap)
	}
	return tripped
}

// Reset clears one profile's state — the UI's "立即恢复" action.
func (r *Registry) Reset(id int64) {
	if r == nil {
		return
	}
	sh := r.shard(id)
	sh.mu.Lock()
	delete(sh.m, id)
	delete(sh.probingHalfOpen, id)
	forget := r.forget
	sh.mu.Unlock()
	if forget != nil {
		forget(id)
	}
}

// Snapshot returns a copy of all tracked state, for the status API.
func (r *Registry) Snapshot() map[int64]State {
	if r == nil {
		return map[int64]State{}
	}
	out := make(map[int64]State)
	for i := range r.shards {
		sh := &r.shards[i]
		sh.mu.Lock()
		for id, st := range sh.m {
			if st != nil {
				out[id] = *st
			}
		}
		sh.mu.Unlock()
	}
	return out
}

// EarliestOpenUntil returns the earliest future OpenUntil timestamp among open circuit
// breakers in the registry, or zero time.Time when no open breakers remain.
func (r *Registry) EarliestOpenUntil() time.Time {
	if r == nil {
		return time.Time{}
	}
	now := time.Now()
	var earliest time.Time
	for i := range r.shards {
		sh := &r.shards[i]
		sh.mu.Lock()
		for _, st := range sh.m {
			if st == nil || !now.Before(st.OpenUntil) {
				continue
			}
			if earliest.IsZero() || st.OpenUntil.Before(earliest) {
				earliest = st.OpenUntil
			}
		}
		sh.mu.Unlock()
	}
	return earliest
}
