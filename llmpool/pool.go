package llmpool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
)

// Member is one LLM profile in the chain, already built into a provider (wrapped
// with the recorder by the caller, so a failed attempt is still recorded under
// its own profile name).
type Member struct {
	ID       int64  // llm_profiles.id
	Name     string // profile name, for logs / UI
	Model    string
	Format   string // "anthropic" | "openai"
	Priority int    // the profile's configured priority (display only)
	Active   bool   // is_default (display only)
	// Rank is the ordering key the caller assigned: higher goes first, and members
	// sharing a Rank take turns leading (load-spreading across duplicate keys).
	// The caller encodes "active profile heads the chain" as a Rank above every
	// user-settable priority, so this type needs no policy of its own.
	Rank int
	// WindowTokens is the profile's context window in tokens. A member whose
	// window can't hold the request is skipped rather than made to fail on it.
	WindowTokens int
	Prov         llm.Provider
}

// RankActive is the Rank the caller gives the chain head (the active profile, or
// an explicitly bound one) so it always outranks any configured priority.
const RankActive = int(^uint(0)>>1) - 1

// ErrExhausted is returned when every member of the chain failed.
var ErrExhausted = errors.New("LLM 轮询：所有配置均不可用")

// DefaultFailover400Substrings are the HTTP 400 body substrings that justify failing
// over to another profile/model (context length, missing model, incompatible thinking
// params, or upstream content_filter/policy/safety blocks).
var DefaultFailover400Substrings = []string{
	"context_length",
	"maximum context length",
	"too many tokens",
	"model_not_found",
	"does not exist",
	"reasoning_effort",
	"thinking",
	"content_filter",
	"content filter",
	"policy",
	"safety",
}

// PoolConfig tunes speculative TTFT hedging and HTTP 400 failover matching.
type PoolConfig struct {
	// HedgeDelay, when > 0, dispatches a speculative request to the next non-open
	// backup member if the active member has not yielded an event (or completed)
	// within HedgeDelay. The first member to emit an event wins and cancels the other.
	HedgeDelay time.Duration
	// Failover400Substrings specifies HTTP 400 body substrings that trigger failover.
	// By default these are merged with DefaultFailover400Substrings unless ReplaceDefault400 is true.
	Failover400Substrings []string
	// ReplaceDefault400 uses Failover400Substrings exclusively when true.
	ReplaceDefault400 bool
}

type poolConfigState struct {
	cfg            PoolConfig
	substrings400  []string
}

// Pool is an llm.Provider that fails over across an ordered chain of members.
// It is safe for concurrent use: members are immutable after construction and
// all mutable state lives in the shared Registry.
type Pool struct {
	members []*Member // in chain order (active first, then priority DESC)
	health  *Registry
	rr      atomic.Uint64 // rotates the starting point within an equal-priority group
	cfgPtr  atomic.Pointer[poolConfigState]
}

// New builds a Pool over members (already in chain order). Returns nil when the
// chain is empty. A single-member chain is still a valid Pool — it just behaves
// exactly like the bare provider.
func New(members []*Member, health *Registry) *Pool {
	return NewWithConfig(members, health, PoolConfig{})
}

// NewWithConfig builds a Pool with explicit hedging and 400 failover settings.
func NewWithConfig(members []*Member, health *Registry, cfg PoolConfig) *Pool {
	if len(members) == 0 {
		return nil
	}
	if health == nil {
		health = NewRegistry(nil, nil)
	}
	p := &Pool{members: members, health: health}
	p.SetConfig(cfg)
	return p
}

func normalize400Substrings(custom []string, replace bool) []string {
	seen := make(map[string]struct{}, len(DefaultFailover400Substrings)+len(custom))
	out := make([]string, 0, len(DefaultFailover400Substrings)+len(custom))
	add := func(list []string) {
		for _, s := range list {
			low := strings.ToLower(strings.TrimSpace(s))
			if low == "" {
				continue
			}
			if _, ok := seen[low]; ok {
				continue
			}
			seen[low] = struct{}{}
			out = append(out, low)
		}
	}
	if !replace {
		add(DefaultFailover400Substrings)
	}
	add(custom)
	return out
}

// SetConfig live-updates the pool's hedging and HTTP 400 failover rules.
func (p *Pool) SetConfig(cfg PoolConfig) {
	if p == nil {
		return
	}
	if cfg.HedgeDelay < 0 {
		cfg.HedgeDelay = 0
	}
	st := &poolConfigState{
		cfg:           cfg,
		substrings400: normalize400Substrings(cfg.Failover400Substrings, cfg.ReplaceDefault400),
	}
	p.cfgPtr.Store(st)
}

// Config returns the active PoolConfig.
func (p *Pool) Config() PoolConfig {
	if p == nil {
		return PoolConfig{}
	}
	if st := p.cfgPtr.Load(); st != nil {
		return st.cfg
	}
	return PoolConfig{}
}

// SetHedgeDelay updates the TTFT stall threshold for speculative backup dispatch.
func (p *Pool) SetHedgeDelay(d time.Duration) {
	if p == nil {
		return
	}
	cfg := p.Config()
	cfg.HedgeDelay = d
	p.SetConfig(cfg)
}

// SetFailover400Substrings configures HTTP 400 failover matching substrings.
func (p *Pool) SetFailover400Substrings(substrings []string, replaceDefault bool) {
	if p == nil {
		return
	}
	cfg := p.Config()
	cfg.Failover400Substrings = append([]string(nil), substrings...)
	cfg.ReplaceDefault400 = replaceDefault
	p.SetConfig(cfg)
}

func (p *Pool) configState() *poolConfigState {
	if p == nil {
		return nil
	}
	return p.cfgPtr.Load()
}

// Members returns the chain in order (read-only).
func (p *Pool) Members() []*Member { return p.members }

// Head returns the first member of the chain.
func (p *Pool) Head() *Member { return p.members[0] }

// EarliestOpenUntil returns the earliest future cooldown expiry across this pool's members.
func (p *Pool) EarliestOpenUntil() time.Time {
	if p == nil || p.health == nil {
		return time.Time{}
	}
	return p.health.EarliestOpenUntil()
}

func (p *Pool) recordFailure(m *Member, wasAlreadyOpen bool, failed error) {
	if !wasAlreadyOpen {
		hard := isHardFailure(failed)
		if p.health.TripError(m.ID, failed, hard) {
			log.Printf("[llmpool] 配置 %q(%s) 已熔断：%s", m.Name, m.Model, trimErr(failed))
		}
	}
}

func (p *Pool) logFailover(from, to *Member, err error) {
	log.Printf("[llmpool] LLM 故障转移：%q(%s) → %q(%s)，原因：%s",
		from.Name, from.Model, to.Name, to.Model, trimErr(err))
}

func (p *Pool) shouldFailover(ctx context.Context, err error) bool {
	subs := DefaultFailover400Substrings
	if st := p.configState(); st != nil {
		subs = st.substrings400
	}
	return shouldFailoverWithSubstrings(ctx, err, subs)
}

type streamItem struct {
	ev  llm.StreamEvent
	err error
	ok  bool
}

type activeStreamAttempt struct {
	idx     int
	member  *Member
	wasOpen bool
	cancel  context.CancelFunc
	ch      chan streamItem
	done    bool
}

func (p *Pool) startStreamAttempt(ctx context.Context, req llm.CompletionRequest, idx int, m *Member, lastErr *error) *activeStreamAttempt {
	wasOpen := p.health.IsOpen(m.ID)
	var probeRelease func()
	if wasOpen {
		rel, ok := p.health.AcquireHalfOpenProbe(m.ID)
		if !ok {
			if *lastErr == nil {
				st := p.health.Get(m.ID)
				*lastErr = fmt.Errorf("profile %s cooling until %s (%s)", m.Name, st.OpenUntil.Format(time.RFC3339), st.LastError)
			}
			return nil
		}
		probeRelease = rel
	}

	cCtx, cCancel := context.WithCancel(ctx)
	ch := make(chan streamItem, 8)
	go func() {
		defer close(ch)
		if probeRelease != nil {
			defer probeRelease()
		}
		for ev, err := range m.Prov.Stream(cCtx, req) {
			select {
			case ch <- streamItem{ev: ev, err: err, ok: true}:
			case <-cCtx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()

	return &activeStreamAttempt{
		idx:     idx,
		member:  m,
		wasOpen: wasOpen,
		cancel:  cCancel,
		ch:      ch,
	}
}

func (p *Pool) nextNonOpenBackup(order []*Member, tried []bool, after int) int {
	for k := after + 1; k < len(order); k++ {
		if tried[k] {
			continue
		}
		if !p.health.IsOpen(order[k].ID) {
			return k
		}
	}
	return -1
}

// Stream implements llm.Provider with failover and optional speculative TTFT hedging.
//
// The one hard rule: a member may only be abandoned BEFORE it has yielded any
// event. Once text or a tool_use has reached the caller, re-sending the same
// request to another model would duplicate output and corrupt the conversation
// history — so a mid-stream failure is surfaced as-is and left to the agent
// harness's resume logic.
func (p *Pool) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	order := p.order(req)
	cfg := p.Config()
	if cfg.HedgeDelay <= 0 {
		return p.streamSequential(ctx, req, order)
	}
	return p.streamHedged(ctx, req, order, cfg.HedgeDelay)
}

func (p *Pool) streamSequential(ctx context.Context, req llm.CompletionRequest, order []*Member) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		var lastErr error
		for i, m := range order {
			wasAlreadyOpen := p.health.IsOpen(m.ID)
			var probeRelease func()
			if wasAlreadyOpen {
				rel, ok := p.health.AcquireHalfOpenProbe(m.ID)
				if !ok {
					if lastErr == nil {
						st := p.health.Get(m.ID)
						lastErr = fmt.Errorf("profile %s cooling until %s (%s)", m.Name, st.OpenUntil.Format(time.RFC3339), st.LastError)
					}
					continue
				}
				probeRelease = rel
			}
			emitted := false
			var failed error
			for ev, err := range m.Prov.Stream(ctx, req) {
				if err != nil && !emitted && p.shouldFailover(ctx, err) {
					failed = err
					break // safe window: nothing reached the caller yet
				}
				emitted = true
				if !yield(ev, err) {
					if probeRelease != nil {
						probeRelease()
					}
					return // caller stopped consuming (cancel / early exit)
				}
				if err != nil {
					if probeRelease != nil {
						probeRelease()
					}
					return // terminal error already handed to the caller
				}
			}
			if probeRelease != nil {
				probeRelease()
			}
			if failed == nil {
				p.health.Pass(m.ID)
				return
			}
			lastErr = failed
			p.recordFailure(m, wasAlreadyOpen, failed)
			if i+1 < len(order) {
				p.logFailover(m, order[i+1], failed)
			}
		}
		if lastErr == nil {
			lastErr = ErrExhausted
		}
		log.Printf("[llmpool] 轮询链已耗尽(%d 个配置全部失败)，最后错误：%s", len(order), trimErr(lastErr))
		yield(llm.StreamEvent{}, fmt.Errorf("%w：%v", ErrExhausted, lastErr))
	}
}

func (p *Pool) streamHedged(ctx context.Context, req llm.CompletionRequest, order []*Member, hedgeDelay time.Duration) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		var lastErr error
		tried := make([]bool, len(order))

		drainWinner := func(win *activeStreamAttempt, firstEv llm.StreamEvent) {
			defer win.cancel()
			if !yield(firstEv, nil) {
				return
			}
			for item := range win.ch {
				if !item.ok {
					break
				}
				if !yield(item.ev, item.err) {
					return
				}
				if item.err != nil {
					return
				}
			}
			p.health.Pass(win.member.ID)
		}

		for i := 0; i < len(order); i++ {
			if tried[i] {
				continue
			}
			tried[i] = true
			primary := p.startStreamAttempt(ctx, req, i, order[i], &lastErr)
			if primary == nil {
				continue
			}

			var backup *activeStreamAttempt
			cleanup := func() {
				if primary != nil {
					primary.cancel()
				}
				if backup != nil {
					backup.cancel()
				}
			}

			backupIdx := p.nextNonOpenBackup(order, tried, i)
			var hedgeTimer *time.Timer
			var hedgeCh <-chan time.Time
			if backupIdx >= 0 {
				hedgeTimer = time.NewTimer(hedgeDelay)
				hedgeCh = hedgeTimer.C
			}

			for primary != nil {
				var bCh <-chan streamItem
				if backup != nil {
					bCh = backup.ch
				}

				select {
				case item, chOpen := <-primary.ch:
					if !chOpen || !item.ok {
						// Clean 0-event completion.
						if hedgeTimer != nil {
							hedgeTimer.Stop()
						}
						if backup != nil {
							backup.cancel()
						}
						primary.cancel()
						p.health.Pass(primary.member.ID)
						return
					}
					if item.err != nil {
						primary.cancel()
						primary.done = true
						if !p.shouldFailover(ctx, item.err) {
							if hedgeTimer != nil {
								hedgeTimer.Stop()
							}
							if backup != nil {
								backup.cancel()
							}
							yield(item.ev, item.err)
							return
						}
						lastErr = item.err
						p.recordFailure(primary.member, primary.wasOpen, item.err)
						if backup != nil && !backup.done {
							p.logFailover(primary.member, backup.member, item.err)
							primary = backup
							backup = nil
							backupIdx = p.nextNonOpenBackup(order, tried, i)
							if backupIdx >= 0 && hedgeTimer == nil {
								hedgeTimer = time.NewTimer(hedgeDelay)
								hedgeCh = hedgeTimer.C
							}
							continue
						}
						if i+1 < len(order) {
							p.logFailover(primary.member, order[i+1], item.err)
						}
						if hedgeTimer != nil {
							hedgeTimer.Stop()
						}
						primary = nil
						break
					}
					// Primary emitted first real event -> primary wins!
					if hedgeTimer != nil {
						hedgeTimer.Stop()
					}
					if backup != nil {
						backup.cancel()
					}
					drainWinner(primary, item.ev)
					return

				case item, chOpen := <-bCh:
					if !chOpen || !item.ok {
						if hedgeTimer != nil {
							hedgeTimer.Stop()
						}
						primary.cancel()
						backup.cancel()
						p.health.Pass(backup.member.ID)
						return
					}
					if item.err != nil {
						backup.cancel()
						backup.done = true
						if !p.shouldFailover(ctx, item.err) {
							if hedgeTimer != nil {
								hedgeTimer.Stop()
							}
							primary.cancel()
							yield(item.ev, item.err)
							return
						}
						lastErr = item.err
						p.recordFailure(backup.member, backup.wasOpen, item.err)
						backup = nil
						// Offer another hedge timer if another non-open backup exists.
						backupIdx = p.nextNonOpenBackup(order, tried, i)
						if backupIdx >= 0 {
							if hedgeTimer != nil {
								hedgeTimer.Stop()
							}
							hedgeTimer = time.NewTimer(hedgeDelay)
							hedgeCh = hedgeTimer.C
						}
						continue
					}
					// Backup emitted first real event -> backup wins!
					if hedgeTimer != nil {
						hedgeTimer.Stop()
					}
					log.Printf("[llmpool] TTFT 超时(%s)，投机备份 %q(%s) 抢先响应，取消主配置 %q(%s)",
						hedgeDelay, backup.member.Name, backup.member.Model, primary.member.Name, primary.member.Model)
					primary.cancel()
					drainWinner(backup, item.ev)
					return

				case <-hedgeCh:
					hedgeTimer = nil
					hedgeCh = nil
					for backupIdx >= 0 && backup == nil {
						if !tried[backupIdx] {
							tried[backupIdx] = true
							backup = p.startStreamAttempt(ctx, req, backupIdx, order[backupIdx], &lastErr)
						}
						if backup == nil {
							backupIdx = p.nextNonOpenBackup(order, tried, i)
						}
					}

				case <-ctx.Done():
					if hedgeTimer != nil {
						hedgeTimer.Stop()
					}
					cleanup()
					yield(llm.StreamEvent{}, ctx.Err())
					return
				}
			}
		}

		if lastErr == nil {
			lastErr = ErrExhausted
		}
		log.Printf("[llmpool] 轮询链已耗尽(%d 个配置全部失败)，最后错误：%s", len(order), trimErr(lastErr))
		yield(llm.StreamEvent{}, fmt.Errorf("%w：%v", ErrExhausted, lastErr))
	}
}

type completeResult struct {
	msg   llm.Message
	sr    string
	usage llm.Usage
	err   error
}

type activeCompleteAttempt struct {
	member  *Member
	wasOpen bool
	cancel  context.CancelFunc
	ch      chan completeResult
	done    bool
}

func (p *Pool) startCompleteAttempt(ctx context.Context, req llm.CompletionRequest, m *Member, lastErr *error) *activeCompleteAttempt {
	wasOpen := p.health.IsOpen(m.ID)
	var probeRelease func()
	if wasOpen {
		rel, ok := p.health.AcquireHalfOpenProbe(m.ID)
		if !ok {
			if *lastErr == nil {
				st := p.health.Get(m.ID)
				*lastErr = fmt.Errorf("profile %s cooling until %s (%s)", m.Name, st.OpenUntil.Format(time.RFC3339), st.LastError)
			}
			return nil
		}
		probeRelease = rel
	}
	cCtx, cCancel := context.WithCancel(ctx)
	ch := make(chan completeResult, 1)
	go func() {
		if probeRelease != nil {
			defer probeRelease()
		}
		msg, sr, usage, err := m.Prov.Complete(cCtx, req)
		ch <- completeResult{msg: msg, sr: sr, usage: usage, err: err}
	}()
	return &activeCompleteAttempt{
		member:  m,
		wasOpen: wasOpen,
		cancel:  cCancel,
		ch:      ch,
	}
}

// Complete implements llm.Provider with failover for non-streaming calls and optional
// speculative hedging when HedgeDelay > 0.
func (p *Pool) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	order := p.order(req)
	cfg := p.Config()
	if cfg.HedgeDelay <= 0 {
		return p.completeSequential(ctx, req, order)
	}
	return p.completeHedged(ctx, req, order, cfg.HedgeDelay)
}

func (p *Pool) completeSequential(ctx context.Context, req llm.CompletionRequest, order []*Member) (llm.Message, string, llm.Usage, error) {
	var lastErr error
	for i, m := range order {
		wasAlreadyOpen := p.health.IsOpen(m.ID)
		var probeRelease func()
		if wasAlreadyOpen {
			rel, ok := p.health.AcquireHalfOpenProbe(m.ID)
			if !ok {
				if lastErr == nil {
					st := p.health.Get(m.ID)
					lastErr = fmt.Errorf("profile %s cooling until %s (%s)", m.Name, st.OpenUntil.Format(time.RFC3339), st.LastError)
				}
				continue
			}
			probeRelease = rel
		}
		msg, sr, usage, err := m.Prov.Complete(ctx, req)
		if probeRelease != nil {
			probeRelease()
		}
		if err == nil {
			p.health.Pass(m.ID)
			return msg, sr, usage, nil
		}
		if !p.shouldFailover(ctx, err) {
			// Non-failover error (e.g. ctx cancel, deterministic 4xx): surface as-is
			// without clearing or tripping breaker health.
			return llm.Message{}, "", llm.Usage{}, err
		}
		lastErr = err
		p.recordFailure(m, wasAlreadyOpen, err)
		if i+1 < len(order) {
			p.logFailover(m, order[i+1], err)
		}
	}
	if lastErr == nil {
		lastErr = ErrExhausted
	}
	log.Printf("[llmpool] 轮询链已耗尽(%d 个配置全部失败)，最后错误：%s", len(order), trimErr(lastErr))
	return llm.Message{}, "", llm.Usage{}, fmt.Errorf("%w：%v", ErrExhausted, lastErr)
}

func (p *Pool) completeHedged(ctx context.Context, req llm.CompletionRequest, order []*Member, hedgeDelay time.Duration) (llm.Message, string, llm.Usage, error) {
	var lastErr error
	tried := make([]bool, len(order))

	for i := 0; i < len(order); i++ {
		if tried[i] {
			continue
		}
		tried[i] = true
		primary := p.startCompleteAttempt(ctx, req, order[i], &lastErr)
		if primary == nil {
			continue
		}

		var backup *activeCompleteAttempt
		backupIdx := p.nextNonOpenBackup(order, tried, i)
		var hedgeTimer *time.Timer
		var hedgeCh <-chan time.Time
		if backupIdx >= 0 {
			hedgeTimer = time.NewTimer(hedgeDelay)
			hedgeCh = hedgeTimer.C
		}

		for primary != nil {
			var bCh <-chan completeResult
			if backup != nil {
				bCh = backup.ch
			}

			select {
			case res := <-primary.ch:
				if res.err == nil {
					if hedgeTimer != nil {
						hedgeTimer.Stop()
					}
					if backup != nil {
						backup.cancel()
					}
					primary.cancel()
					p.health.Pass(primary.member.ID)
					return res.msg, res.sr, res.usage, nil
				}
				primary.cancel()
				primary.done = true
				if !p.shouldFailover(ctx, res.err) {
					if hedgeTimer != nil {
						hedgeTimer.Stop()
					}
					if backup != nil {
						backup.cancel()
					}
					return llm.Message{}, "", llm.Usage{}, res.err
				}
				lastErr = res.err
				p.recordFailure(primary.member, primary.wasOpen, res.err)
				if backup != nil && !backup.done {
					p.logFailover(primary.member, backup.member, res.err)
					primary = backup
					backup = nil
					continue
				}
				if i+1 < len(order) {
					p.logFailover(primary.member, order[i+1], res.err)
				}
				if hedgeTimer != nil {
					hedgeTimer.Stop()
				}
				primary = nil

			case res := <-bCh:
				if res.err == nil {
					if hedgeTimer != nil {
						hedgeTimer.Stop()
					}
					primary.cancel()
					backup.cancel()
					p.health.Pass(backup.member.ID)
					return res.msg, res.sr, res.usage, nil
				}
				backup.cancel()
				backup.done = true
				if !p.shouldFailover(ctx, res.err) {
					if hedgeTimer != nil {
						hedgeTimer.Stop()
					}
					primary.cancel()
					return llm.Message{}, "", llm.Usage{}, res.err
				}
				lastErr = res.err
				p.recordFailure(backup.member, backup.wasOpen, res.err)
				backup = nil
				backupIdx = p.nextNonOpenBackup(order, tried, i)
				if backupIdx >= 0 {
					if hedgeTimer != nil {
						hedgeTimer.Stop()
					}
					hedgeTimer = time.NewTimer(hedgeDelay)
					hedgeCh = hedgeTimer.C
				}

			case <-hedgeCh:
				hedgeTimer = nil
				hedgeCh = nil
				for backupIdx >= 0 && backup == nil {
					if !tried[backupIdx] {
						tried[backupIdx] = true
						backup = p.startCompleteAttempt(ctx, req, order[backupIdx], &lastErr)
					}
					if backup == nil {
						backupIdx = p.nextNonOpenBackup(order, tried, i)
					}
				}

			case <-ctx.Done():
				if hedgeTimer != nil {
					hedgeTimer.Stop()
				}
				if primary != nil {
					primary.cancel()
				}
				if backup != nil {
					backup.cancel()
				}
				return llm.Message{}, "", llm.Usage{}, ctx.Err()
			}
		}
	}

	if lastErr == nil {
		lastErr = ErrExhausted
	}
	log.Printf("[llmpool] 轮询链已耗尽(%d 个配置全部失败)，最后错误：%s", len(order), trimErr(lastErr))
	return llm.Message{}, "", llm.Usage{}, fmt.Errorf("%w：%v", ErrExhausted, lastErr)
}

// order picks the members to try, in order: skip those in a cooling-off window
// and those whose context window can't hold this request, then rotate within each
// equal-priority group so same-priority profiles share the load. When every
// breaker is open, returns all window-fitting members (rotated by rank) for
// multi-profile half-open fallback rather than pinning only members[:1].
func (p *Pool) order(req llm.CompletionRequest) []*Member {
	est := estimateTokens(req)
	var open []*Member
	var fitAll []*Member
	for _, m := range p.members {
		if m.WindowTokens > 0 && est > m.WindowTokens {
			continue // would 400 on length — not a useful failover target
		}
		fitAll = append(fitAll, m)
		if !p.health.IsOpen(m.ID) {
			open = append(open, m)
		}
	}
	n := p.rr.Add(1) - 1
	if len(open) > 0 {
		return rotateGroups(open, n)
	}
	if len(fitAll) > 0 {
		return rotateGroups(fitAll, n)
	}
	return rotateGroups(p.members, n)
}

// rotateGroups rotates each run of equal-ranked members by n, so profiles sharing
// a priority take turns going first (free load-spreading across duplicate keys).
// The chain head has its own Rank and always stays at the front.
func rotateGroups(in []*Member, n uint64) []*Member {
	out := make([]*Member, 0, len(in))
	for i := 0; i < len(in); {
		j := i + 1
		for j < len(in) && in[j].Rank == in[i].Rank {
			j++
		}
		g := in[i:j]
		if len(g) > 1 {
			off := int(n % uint64(len(g)))
			for k := range g {
				out = append(out, g[(k+off)%len(g)])
			}
		} else {
			out = append(out, g...)
		}
		i = j
	}
	return out
}

// statusRe pulls the HTTP status out of the SDK's error text, which is formatted
// as "<prefix>: status <code>: <body>" (norma/llm/retry.go). The SDK exposes no
// typed error, so the string is what we have.
var statusRe = regexp.MustCompile(`status (\d{3})`)

func statusFromText(msg string) int {
	m := statusRe.FindStringSubmatch(msg)
	if m == nil {
		return 0
	}
	code, _ := strconv.Atoi(m[1])
	return code
}

// statusOf returns the HTTP status carried by err, or 0 if it isn't one.
func statusOf(err error) int {
	if err == nil {
		return 0
	}
	return statusFromText(err.Error())
}

// shouldFailover reports whether err justifies trying the next profile using the
// default HTTP 400 failover substrings.
func shouldFailover(ctx context.Context, err error) bool {
	return shouldFailoverWithSubstrings(ctx, err, DefaultFailover400Substrings)
}

func shouldFailoverWithSubstrings(ctx context.Context, err error, substrings400 []string) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	switch code := statusOf(err); {
	case code == 0:
		return true // no status → transport-level failure (reset / DNS / timeout)
	case code == 400:
		msg := strings.ToLower(err.Error())
		for _, sub := range substrings400 {
			if sub != "" && strings.Contains(msg, sub) {
				return true
			}
		}
		return false // malformed generic 400 fails identically everywhere
	case code == 401, code == 402, code == 403, code == 404, code == 408, code == 413, code == 422, code == 429:
		return true
	case code >= 500:
		return true
	}
	return false
}

// isHardFailure reports whether the failure is deterministic (the profile will
// keep failing until a human fixes it) rather than transient. Hard failures open
// the breaker on the first occurrence.
func isHardFailure(err error) bool {
	switch statusOf(err) {
	case 401, 402, 403, 404:
		return true
	}
	return false
}

// trimErr shortens an error for logs/UI in a UTF-8 rune-safe way.
func trimErr(err error) string {
	if err == nil {
		return ""
	}
	s := strings.TrimSpace(strings.ReplaceAll(err.Error(), "\n", " "))
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	const maxRunes = 300
	if len(s) <= maxRunes {
		return s
	}
	count := 0
	for i := range s {
		if count == maxRunes {
			return s[:i] + "…"
		}
		count++
	}
	return s
}

const toolSchemaCacheShards = 64
const toolSchemaCacheShardCap = 64

type toolSchemaCacheKey struct {
	ptr     uintptr
	mapLen  int
	name    string
	descLen int
}

type toolSchemaCacheShard struct {
	mu      sync.RWMutex
	entries map[toolSchemaCacheKey]int
}

var schemaLenCache [toolSchemaCacheShards]toolSchemaCacheShard

func cachedToolSchemaBytes(t llm.ToolSchema) int {
	base := len(t.Name) + len(t.Description)
	if len(t.InputSchema) == 0 {
		return base
	}
	ptr := reflect.ValueOf(t.InputSchema).Pointer()
	key := toolSchemaCacheKey{
		ptr:     ptr,
		mapLen:  len(t.InputSchema),
		name:    t.Name,
		descLen: len(t.Description),
	}
	sh := &schemaLenCache[uint64(ptr)&63]
	sh.mu.RLock()
	if sh.entries != nil {
		if n, ok := sh.entries[key]; ok {
			sh.mu.RUnlock()
			return base + n
		}
	}
	sh.mu.RUnlock()

	var schemaBytes int
	if raw, err := json.Marshal(t.InputSchema); err == nil {
		schemaBytes = len(raw)
	} else {
		schemaBytes = len(t.InputSchema) * 120
	}

	sh.mu.Lock()
	if sh.entries == nil {
		sh.entries = make(map[toolSchemaCacheKey]int, 16)
	} else if len(sh.entries) >= toolSchemaCacheShardCap {
		clear(sh.entries)
	}
	sh.entries[key] = schemaBytes
	sh.mu.Unlock()

	return base + schemaBytes
}

// estimateTokens roughly sizes a request (input chars/3.5 + MaxTokens output
// budget) so members whose context window clearly can't hold it are skipped.
// Tool schema serialized byte lengths are cached across turns to avoid repeated
// JSON marshaling on the hot path.
func estimateTokens(req llm.CompletionRequest) int {
	n := 0
	for _, s := range req.System {
		n += len(s)
	}
	for _, m := range req.Messages {
		n += blocksLen(m.Content)
	}
	for _, t := range req.Tools {
		n += cachedToolSchemaBytes(t)
	}
	est := n * 2 / 7 // ≈ len/3.5
	if req.MaxTokens > 0 {
		est += req.MaxTokens
	}
	return est
}

func blocksLen(bs []llm.ContentBlock) int {
	n := 0
	for _, b := range bs {
		n += len(b.Text) + len(b.Thinking) + len(b.Input) + len(b.Name)
		if len(b.Content) > 0 {
			n += blocksLen(b.Content)
		}
	}
	return n
}
