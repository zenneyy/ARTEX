package agent

// cold-digest §4/§5/§7: the Compactor ties the pure algorithms (coldgraph.go)
// to the store (db/digest.go) and the LLM. It runs in two modes:
//
//	maintain — cheap, synchronous, once per planner round: bump round_no,
//	           recompute hot/cold, stamp/clear cold_since_round (§2.3). This is
//	           the bookkeeping the planner does anyway; it never calls the LLM.
//	minor/major — background, off the planner hot path (§7): group cold nodes
//	           and compress each ≥2 block into a digest via the LLM. minor folds
//	           only the not-yet-covered cold set (tiered append); major re-derives
//	           the whole grouping from source and merges fragments (§5.1/§5.2),
//	           reusing bodies whose signature is unchanged (§5.3).
//
// Concurrency: one compaction per task at a time (mutex), ≥cooldown between runs,
// and a commit-time liveness recheck drops any member that revived while the body
// was being generated so a digest never covers a hot node.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
)

// CompactorConfig configures cold-node compaction debounce and trigger thresholds.
// Zero or negative fields inherit the §7 defaults (R=6, K=2, N=20, M=8).
type CompactorConfig struct {
	R int `json:"r"` // debounce rounds before a cold node becomes eligible (default 6)
	K int `json:"k"` // min block size to fold (default 2)
	N int `json:"n"` // minor compaction trigger: uncovered eligible-cold nodes >= N (default 20)
	M int `json:"m"` // major compaction trigger: active digests >= M (default 8)
}

// DefaultCompactorConfig returns the canonical §7 compaction thresholds.
func DefaultCompactorConfig() CompactorConfig {
	return CompactorConfig{R: 6, K: 2, N: 20, M: 8}
}

func (cfg CompactorConfig) normalize() CompactorConfig {
	def := DefaultCompactorConfig()
	if cfg.R <= 0 {
		cfg.R = def.R
	}
	if cfg.K < 2 {
		cfg.K = def.K
	}
	if cfg.N <= 0 {
		cfg.N = def.N
	}
	if cfg.M <= 0 {
		cfg.M = def.M
	}
	return cfg
}

// CompactorConfigForCapability derives compaction thresholds from a CapabilityProfile,
// preserving defaults (R=6, K=2, N=20, M=8) when unconfigured or Level < 16 and scaling
// cleanly for Level >= 16 / FiniteMax / Unlimited tasks.
func CompactorConfigForCapability(p db.CapabilityProfile) CompactorConfig {
	if !p.Resolved && p.Level <= 0 && !p.IsUnlimited {
		return DefaultCompactorConfig()
	}
	if p.IsUnlimited || p.Level >= db.CapabilityLevelUnlimited {
		return CompactorConfig{R: 14, K: 2, N: 64, M: 20}
	}
	switch {
	case p.Level >= db.CapabilityLevelFiniteMax:
		return CompactorConfig{R: 12, K: 2, N: 48, M: 16}
	case p.Level >= 18:
		return CompactorConfig{R: 10, K: 2, N: 36, M: 12}
	case p.Level >= 16:
		return CompactorConfig{R: 8, K: 2, N: 28, M: 10}
	default:
		return DefaultCompactorConfig()
	}
}

// Compactor performs background cold-node compaction for many explorations.
type Compactor struct {
	prov       llm.Provider
	model      string
	params     coldParams
	n, m       int  // minor / major thresholds (§7 N=20, M=8)
	explicit   bool // true when SetConfig / SetCapabilityProfile was explicitly applied
	capFn      func(taskID int64) db.CapabilityProfile
	cooldown   time.Duration // min gap between compactions per task (§7 60s)
	maxDur     time.Duration // hard cap on one background compaction
	maxTokens  int
	maxMembers int
	dynCfgFn   func() (maxTokens, timeoutSeconds, maxMembers int)

	mu      sync.Mutex
	running map[int64]bool
	lastRun map[int64]time.Time
}

// NewCompactor builds a compactor. prov/model are used for the §4 body LLM call
// (same model the agent runs on, per §4). A nil Compactor is a safe no-op.
func NewCompactor(prov llm.Provider, model string) *Compactor {
	def := DefaultCompactorConfig()
	return &Compactor{
		prov:       prov,
		model:      model,
		params:     coldParams{R: def.R, K: def.K},
		n:          def.N,
		m:          def.M,
		cooldown:   60 * time.Second,
		maxDur:     20 * time.Minute,
		maxTokens:  32768,
		maxMembers: 9,
		running:    map[int64]bool{},
		lastRun:    map[int64]time.Time{},
	}
}

// SetConfig sets explicit (R, K, N, M) thresholds on the compactor.
func (c *Compactor) SetConfig(cfg CompactorConfig) *Compactor {
	if c == nil {
		return nil
	}
	norm := cfg.normalize()
	c.mu.Lock()
	c.params = coldParams{R: norm.R, K: norm.K}
	c.n = norm.N
	c.m = norm.M
	c.explicit = true
	c.mu.Unlock()
	return c
}

// SetCapabilityProfile configures compaction thresholds from a static CapabilityProfile.
func (c *Compactor) SetCapabilityProfile(p db.CapabilityProfile) *Compactor {
	return c.SetConfig(CompactorConfigForCapability(p))
}

// SetCapabilityResolver wires a dynamic per-task CapabilityProfile resolver.
func (c *Compactor) SetCapabilityResolver(fn func(taskID int64) db.CapabilityProfile) *Compactor {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	c.capFn = fn
	c.mu.Unlock()
	return c
}

// EffectiveConfig returns the resolved CompactorConfig for ts (thread-safe).
func (c *Compactor) EffectiveConfig(ts *db.ExplorationStore) CompactorConfig {
	if c == nil {
		return DefaultCompactorConfig()
	}
	c.mu.Lock()
	base := CompactorConfig{R: c.params.R, K: c.params.K, N: c.n, M: c.m}.normalize()
	explicit := c.explicit
	capFn := c.capFn
	c.mu.Unlock()

	if explicit {
		return base
	}
	var taskID int64
	if ts != nil && ts.DB() != nil {
		if tid, err := ts.TaskID(); err == nil && tid > 0 {
			taskID = tid
		}
	}
	if capFn != nil {
		return CompactorConfigForCapability(capFn(taskID))
	}
	if taskID > 0 {
		return CompactorConfigForCapability(EffectiveCapabilityProfile(taskID))
	}
	return base
}

// SetDynamicConfig wires a live resolver returning (maxTokens, timeoutSeconds, maxMembers).
func (c *Compactor) SetDynamicConfig(fn func() (maxTokens, timeoutSeconds, maxMembers int)) *Compactor {
	if c != nil {
		c.dynCfgFn = fn
	}
	return c
}

func (c *Compactor) effectiveLimits() (maxTokens int, dur time.Duration, maxMembers int) {
	maxTokens = c.maxTokens
	if maxTokens <= 0 {
		maxTokens = 32768
	}
	dur = c.maxDur
	if dur <= 0 {
		dur = 20 * time.Minute
	}
	if rc := RuntimeConfigSnapshot(); rc != nil && rc.TimeoutScale > 0 && rc.TimeoutScale != 1.0 {
		dur = time.Duration(float64(dur) * rc.TimeoutScale)
		if dur < time.Minute {
			dur = time.Minute
		}
	}
	maxMembers = c.maxMembers
	if c != nil && c.dynCfgFn != nil {
		t, ts, mm := c.dynCfgFn()
		if t > 0 {
			maxTokens = t
		}
		if ts > 0 {
			dur = time.Duration(ts) * time.Second
		}
		if mm > 0 {
			maxMembers = mm
		}
	}
	return maxTokens, dur, maxMembers
}

// OnPlannerRound is the single entry the planner calls each wake-up. It bumps the
// round, maintains the cold stamps synchronously, then (if a threshold is hit and
// no compaction is running / cooling down) launches a background compaction that
// outlives this planner round.
func (c *Compactor) OnPlannerRound(ctx context.Context, ts *db.ExplorationStore) {
	if c == nil || c.prov == nil || ts == nil {
		return
	}
	cfg := c.EffectiveConfig(ts)
	round, uncompressed, activeDigests, err := c.maintainWithConfig(ts, cfg)
	if err != nil {
		log.Printf("[compaction] maintain exp=%d: %v", ts.ID(), err)
		return
	}
	needMinor := uncompressed >= cfg.N
	needMajor := activeDigests >= cfg.M
	if !needMinor && !needMajor {
		return
	}
	if !c.tryStart(ts.ID()) {
		return // already running, or within cooldown —派生态最终一致，下轮再压
	}
	go func(runCfg CompactorConfig) {
		defer c.finish(ts.ID())
		_, dur, _ := c.effectiveLimits()
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), dur)
		defer cancel()
		// 压缩是裸 provider 调用（compress 里直接 prov.Complete），不经过 agentcore
		// 的会话循环，所以 ctx 上没有 session id；按 session-id 头做提示缓存/粘性
		// 路由的网关（opencode zen 缺 x-opencode-session 直接 400）就收不到该头。
		// 这里补一个按探索稳定的 id：同一探索的所有压缩请求共享它，既能带上头，
		// 也让 llmrec 能把这次调用的 token 归因回该探索（此前记不到）。
		bg = transcript.WithSessionID(bg, fmt.Sprintf("exp%d-compactor", ts.ID()))
		if needMajor {
			c.majorWithConfig(bg, ts, runCfg)
		} else {
			c.minorWithConfig(bg, ts, runCfg)
		}
	}(cfg)
	_ = round
}

// maintain bumps round_no, recomputes hot/cold over the whole graph, and applies
// the cold_since_round stamp/clear ops (§2.3). Returns the new round plus the
// counts that drive the trigger: how many eligible-cold nodes are not yet covered
// (minor) and how many active digests exist (major).
func (c *Compactor) maintain(ts *db.ExplorationStore) (round int64, uncompressed, activeDigests int, err error) {
	return c.maintainWithConfig(ts, c.EffectiveConfig(ts))
}

func (c *Compactor) maintainWithConfig(ts *db.ExplorationStore, cfg CompactorConfig) (round int64, uncompressed, activeDigests int, err error) {
	params := coldParams{R: cfg.R, K: cfg.K}.normalize()
	round, err = ts.BumpRound()
	if err != nil {
		return
	}
	g, _, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	hot := g.hotSet()
	structCold := g.structuralCold(hot)
	ops := computeStampOps(structCold, stamps, round)
	if err = ts.ApplyStampOps(toDBStampOps(ops)); err != nil {
		return
	}
	applyStampsInPlace(stamps, ops)
	elig := g.eligibleCold(structCold, stamps, round, params)
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed++
		}
	}
	ad, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	activeDigests = len(ad)
	return
}

// minor folds the not-yet-covered eligible-cold set into new digest segments
// (tiered append, §5). Existing digests are untouched.
func (c *Compactor) minor(ctx context.Context, ts *db.ExplorationStore) {
	c.minorWithConfig(ctx, ts, c.EffectiveConfig(ts))
}

func (c *Compactor) minorWithConfig(ctx context.Context, ts *db.ExplorationStore, cfg CompactorConfig) {
	params := coldParams{R: cfg.R, K: cfg.K}.normalize()
	round, err := ts.RoundNo()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, params)
	uncompressed := map[int64]bool{}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed[id] = true
		}
	}
	blocks := g.group(uncompressed, params)
	if len(blocks) == 0 {
		return // this batch has no ≥2 connected/shared-parent block — nothing to fold (§7)
	}
	for _, b := range blocks {
		c.foldBlockWithParams(ctx, ts, g, b, nodeByID, cvers, c.generationFor(b, nil), params)
	}
	// A minor may have pushed the segment count over M → merge in the same run.
	if ad, e := ts.ActiveDigests(); e == nil && len(ad) >= cfg.M {
		c.majorWithConfig(ctx, ts, cfg)
	}
}

// major re-derives the whole grouping from source over ALL eligible-cold nodes
// (§5.1 回源重压), then reconciles against the active digests by signature:
// unchanged blocks keep their digest (no LLM), stale digests are superseded, and
// new/changed blocks are compressed afresh. This is where tiered fragments of one
// direction merge and where "later became connected" blocks unify (§5.2).
func (c *Compactor) major(ctx context.Context, ts *db.ExplorationStore) {
	c.majorWithConfig(ctx, ts, c.EffectiveConfig(ts))
}

func (c *Compactor) majorWithConfig(ctx context.Context, ts *db.ExplorationStore, cfg CompactorConfig) {
	params := coldParams{R: cfg.R, K: cfg.K}.normalize()
	round, err := ts.RoundNo()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	active, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, params)
	blocks := g.group(elig, params)

	bySig := map[string]*db.Node{}
	for _, d := range active {
		sig, _ := digestSigGen(d)
		bySig[sig] = d
	}
	desired := map[string]bool{}
	var toCreate []block
	for _, b := range blocks {
		sig := blockSignature(b, cvers)
		desired[sig] = true
		if _, ok := bySig[sig]; ok {
			continue // unchanged → reuse the existing digest, skip LLM (§5.3)
		}
		toCreate = append(toCreate, b)
	}
	// Supersede stale digests FIRST (atomic drop of their covers edges) so a member
	// is never covered by both an old and a new digest (§5.1 one-member-one-digest).
	var stale []int64
	for _, d := range active {
		sig, _ := digestSigGen(d)
		if !desired[sig] {
			stale = append(stale, d.ID)
		}
	}
	if err := ts.SupersedeDigests(stale); err != nil {
		log.Printf("[compaction] supersede exp=%d: %v", ts.ID(), err)
	}
	for _, b := range toCreate {
		c.foldBlockWithParams(ctx, ts, g, b, nodeByID, cvers, c.generationFor(b, active), params)
	}
}

// foldBlock compresses one block (splitting blocks exceeding compaction_max_members into balanced chunks)
// and writes its digest — with a commit-time liveness recheck (§ concurrency).
func (c *Compactor) foldBlock(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int) {
	c.foldBlockWithParams(ctx, ts, g, b, nodeByID, cvers, generation, c.params.normalize())
}

func (c *Compactor) foldBlockWithParams(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int, params coldParams) {
	_, _, maxMembers := c.effectiveLimits()
	chunks := splitBlockByMaxMembers(b, maxMembers, params.K)
	for _, chunk := range chunks {
		c.foldSingleBlockWithParams(ctx, ts, g, chunk, nodeByID, cvers, generation, params)
	}
}

func splitBlockByMaxMembers(b block, maxMembers, minK int) []block {
	if maxMembers <= 0 || len(b.Members) <= maxMembers {
		return []block{b}
	}
	if minK < 2 {
		minK = 2
	}
	if maxMembers < minK {
		maxMembers = minK
	}
	var out []block
	for i := 0; i < len(b.Members); i += maxMembers {
		end := i + maxMembers
		if end > len(b.Members) {
			end = len(b.Members)
		}
		if len(b.Members)-end > 0 && len(b.Members)-end < minK {
			// Balance tail so the last chunk also satisfies >= K without singletons.
			end = len(b.Members) - minK
			if end <= i {
				end = len(b.Members)
			}
		}
		sub := make([]int64, end-i)
		copy(sub, b.Members[i:end])
		out = append(out, block{Members: sub, Anchors: b.Anchors})
		i = end - maxMembers // loop increment adds maxMembers -> next index is end
	}
	return out
}

func (c *Compactor) foldSingleBlock(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int) {
	c.foldSingleBlockWithParams(ctx, ts, g, b, nodeByID, cvers, generation, c.params.normalize())
}

func (c *Compactor) foldSingleBlockWithParams(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int, params coldParams) {
	body, err := c.compress(ctx, g, b, nodeByID)
	if err != nil {
		log.Printf("[compaction] compress exp=%d block=%v: %v", ts.ID(), b.Members, err)
		return
	}
	// Re-read fresh liveness state via targeted SQL ANY($1) check (falling back to
	// loadColdGraph only when DB is nil) and drop any member that revived while compressing.
	members, ok := filterStillColdMembers(ts, b.Members)
	if !ok {
		return
	}
	if len(members) < params.K {
		return // block revived out from under us — leave those nodes hot, don't fold
	}
	final := block{Members: members, Anchors: b.Anchors}
	payload := digestPayload(body, final, nodeByID, generation, blockSignature(final, cvers))
	if _, err := ts.AddDigest(payload, members); err != nil {
		log.Printf("[compaction] add digest exp=%d: %v", ts.ID(), err)
	}
}

// generationFor computes a digest's重摘代次 (§1): 1 for a fresh fold; for a major
// merge, max(generation) over the active digests that overlap this block's
// members, +1.
func (c *Compactor) generationFor(b block, active []*db.Node) int {
	if len(active) == 0 {
		return 1
	}
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	best := 0
	for _, d := range active {
		_, gen := digestSigGen(d)
		for _, m := range digestMemberIDs(d) {
			if memberSet[m] {
				if gen > best {
					best = gen
				}
				break
			}
		}
	}
	return best + 1
}

// tryStart acquires the per-task compaction lock, honoring the cooldown.
func (c *Compactor) tryStart(expID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[expID] {
		return false
	}
	if t, ok := c.lastRun[expID]; ok && time.Since(t) < c.cooldown {
		return false
	}
	c.running[expID] = true
	return true
}

func (c *Compactor) finish(expID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running[expID] = false
	c.lastRun[expID] = time.Now()
}

// --- helpers: db ↔ coldgraph ---

// loadColdGraph reads the exploration's nodes + edges and builds the cold-graph
// view plus an id→node index (for summaries/payload during compression).
func loadColdGraph(ts *db.ExplorationStore) (*coldGraph, map[int64]*db.Node, error) {
	// Compaction must see the WHOLE graph, not the default row caps — pass a very
	// high limit so the LIMIT clause is effectively unbounded for real task sizes.
	const allRows = 1 << 30
	nodes, err := ts.Nodes(allRows)
	if err != nil {
		return nil, nil, err
	}
	edges, err := ts.Edges(allRows)
	if err != nil {
		return nil, nil, err
	}
	cgNodes := make([]cgNode, 0, len(nodes))
	byID := make(map[int64]*db.Node, len(nodes))
	for _, n := range nodes {
		cgNodes = append(cgNodes, cgNode{ID: n.ID, Kind: n.Kind, State: n.State})
		byID[n.ID] = n
	}
	cgEdges := make([]cgEdge, 0, len(edges))
	for _, e := range edges {
		cgEdges = append(cgEdges, cgEdge{From: e.From, Rel: e.Rel, To: e.To})
	}
	return newColdGraph(cgNodes, cgEdges), byID, nil
}

func toDBStampOps(ops []stampOp) []db.StampOp {
	out := make([]db.StampOp, len(ops))
	for i, o := range ops {
		out[i] = db.StampOp{ID: o.ID, Set: o.Set, Round: o.Round}
	}
	return out
}

// applyStampsInPlace folds the just-applied ops into the in-memory stamp map so
// eligibility can be computed immediately without a re-read.
func applyStampsInPlace(stamps map[int64]*int64, ops []stampOp) {
	for _, o := range ops {
		if o.Set {
			r := o.Round
			stamps[o.ID] = &r
		} else {
			stamps[o.ID] = nil
		}
	}
}

// --- helpers: digest payload ---

// digestPayload builds the digest node payload (cold-digest §1): the body, the
// member ids split by kind (restore cache; source of truth is the covers edges),
// the anchor ids, the generation, and the change-detection signature.
func digestPayload(body string, b block, nodeByID map[int64]*db.Node, generation int, signature string) map[string]any {
	var facts, intents []int64
	for _, m := range b.Members {
		if n := nodeByID[m]; n != nil && n.Kind == db.KindIntent {
			intents = append(intents, m)
		} else {
			facts = append(facts, m)
		}
	}
	return map[string]any{
		"body":       body,
		"member_ids": map[string]any{"facts": facts, "intents": intents},
		"anchor_ids": b.Anchors,
		"generation": generation,
		"signature":  signature,
	}
}

func digestSigGen(n *db.Node) (string, int) {
	var p struct {
		Signature  string `json:"signature"`
		Generation int    `json:"generation"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Signature, p.Generation
}

func digestMemberIDs(n *db.Node) []int64 {
	var p struct {
		MemberIDs struct {
			Facts   []int64 `json:"facts"`
			Intents []int64 `json:"intents"`
		} `json:"member_ids"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return append(append([]int64{}, p.MemberIDs.Facts...), p.MemberIDs.Intents...)
}

// --- helpers: compression input + LLM (§4) ---

// filterStillColdMembers verifies member liveness right before committing a digest.
// Uses targeted ANY($2) SQL queries when ts.DB() is available, and falls back to
// loadColdGraph when DB is nil (e.g. unit/offline stores).
func filterStillColdMembers(ts *db.ExplorationStore, memberIDs []int64) ([]int64, bool) {
	if ts == nil || len(memberIDs) == 0 {
		return nil, false
	}
	sqlDB := ts.DB()
	if sqlDB == nil {
		fresh, _, err := loadColdGraph(ts)
		if err != nil {
			return nil, false
		}
		freshHot := fresh.hotSet()
		members := make([]int64, 0, len(memberIDs))
		for _, mID := range memberIDs {
			if !freshHot[mID] {
				members = append(members, mID)
			}
		}
		return members, true
	}

	states, err := ts.NodeStates(memberIDs)
	if err != nil {
		return nil, false
	}
	hot := make(map[int64]bool, len(memberIDs))
	for _, id := range memberIDs {
		st, exists := states[id]
		if !exists {
			hot[id] = true
			continue
		}
		switch st {
		case "open", "running", "paused":
			// Only live intents are hot by self-state; facts have state="confirmed" etc.
			// We also query live_anc/live_direct below to catch live intents or newly linked children.
		}
	}

	rows, qerr := sqlDB.Query(`
WITH RECURSIVE live_anc(id) AS (
	SELECT id FROM exploration_nodes
	WHERE exploration_id=$1 AND kind='intent' AND state IN ('open','running','paused')
	UNION
	SELECT e.src_id FROM exploration_edges e
	JOIN live_anc a ON e.dst_id = a.id
	WHERE e.exploration_id=$1 AND e.rel <> $3
),
live_direct(id) AS (
	SELECT e.dst_id FROM exploration_edges e
	JOIN exploration_nodes n ON n.id = e.src_id AND n.exploration_id = e.exploration_id
	WHERE e.exploration_id=$1 AND n.kind='intent' AND n.state IN ('open','running','paused')
	  AND e.rel <> $3 AND e.dst_id = ANY($2)
)
SELECT id FROM live_anc WHERE id = ANY($2)
UNION
SELECT id FROM live_direct`, ts.ID(), memberIDs, db.RelCovers)
	if qerr != nil {
		// Fallback to full graph check on SQL incompatibility.
		fresh, _, ferr := loadColdGraph(ts)
		if ferr != nil {
			return nil, false
		}
		freshHot := fresh.hotSet()
		members := make([]int64, 0, len(memberIDs))
		for _, mID := range memberIDs {
			if !freshHot[mID] {
				members = append(members, mID)
			}
		}
		return members, true
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		if scanErr := rows.Scan(&id); scanErr != nil {
			return nil, false
		}
		hot[id] = true
	}
	if rows.Err() != nil {
		return nil, false
	}

	members := make([]int64, 0, len(memberIDs))
	for _, mID := range memberIDs {
		if !hot[mID] {
			members = append(members, mID)
		}
	}
	return members, true
}

func parseNodeCompressionFields(n *db.Node) (summary, confidence, meta string) {
	if n == nil || len(n.Payload) == 0 {
		return "", "", ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) != nil || p == nil {
		return "", "", ""
	}
	if s, ok := p["summary"].(string); ok {
		summary = s
	} else if t, ok := p["text"].(string); ok {
		summary = t
	}
	if c, ok := p["confidence"].(string); ok {
		confidence = c
	}
	var parts []string
	for _, k := range []string{"url", "target", "endpoint", "method", "param", "vulnclass", "vuln_class", "severity", "dimension", "specialist", "waf_bypass", "oast_token"} {
		if v, ok := p[k].(string); ok && strings.TrimSpace(v) != "" {
			parts = append(parts, fmt.Sprintf("%s=%s", k, strings.TrimSpace(v)))
		}
	}
	if aids, ok := p["asset_ids"].([]any); ok && len(aids) > 0 {
		parts = append(parts, fmt.Sprintf("asset_ids=%v", aids))
	}
	return summary, confidence, strings.Join(parts, ", ")
}

func nodeSummary(n *db.Node) string {
	s, _, _ := parseNodeCompressionFields(n)
	return s
}

func nodeConfidence(n *db.Node) string {
	_, c, _ := parseNodeCompressionFields(n)
	return c
}

func nodeStructuredMeta(n *db.Node) string {
	_, _, m := parseNodeCompressionFields(n)
	return m
}

// buildCompressionInput renders the connected sub-graph for the §4 prompt:
// member nodes (summary + id + kind + state + confidence), the internal blood
// edges among members, and — for a §3.1 shared-parent group — the anchor parents
// as context ("共同父 #p"), which are NOT members.
func buildCompressionInput(g *coldGraph, b block, nodeByID map[int64]*db.Node) string {
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	var sb strings.Builder
	sb.WriteString("【成员节点（要压缩的）】：\n")
	for _, m := range b.Members {
		n := nodeByID[m]
		kind := "fact"
		if n != nil && n.Kind == db.KindIntent {
			kind = "intent"
		}
		state := ""
		if n != nil {
			state = n.State
		}
		summary, conf, meta := parseNodeCompressionFields(n)
		line := fmt.Sprintf("- #%d [%s/%s] %s", m, kind, state, summary)
		if conf != "" {
			line += fmt.Sprintf(" (confidence=%s)", conf)
		}
		if meta != "" {
			line += " {" + meta + "}"
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	// internal edges among members
	var edgeLines []string
	for _, m := range b.Members {
		for _, to := range g.children[m] {
			if memberSet[to] {
				edgeLines = append(edgeLines, fmt.Sprintf("- #%d 产出/派生→ #%d", m, to))
			}
		}
	}
	if len(edgeLines) > 0 {
		sb.WriteString("\n【成员之间的血缘边（父→子）】：\n")
		sort.Strings(edgeLines)
		sb.WriteString(strings.Join(edgeLines, "\n"))
		sb.WriteByte('\n')
	}
	if len(b.Anchors) > 0 {
		sb.WriteString("\n【共同父 / 上下文锚（不是成员，只用于理解这些结果从哪个意图探出）】：\n")
		for _, a := range b.Anchors {
			n := nodeByID[a]
			state := ""
			if n != nil {
				state = n.State
			}
			fmt.Fprintf(&sb, "- #%d [%s] %s\n", a, state, nodeSummary(n))
		}
	}
	return sb.String()
}

// compress runs the §4 body LLM call on one block. Uses the same model the agent
// runs on; thinking disabled (a pure summarization step).
func (c *Compactor) compress(ctx context.Context, g *coldGraph, b block, nodeByID map[int64]*db.Node) (string, error) {
	maxTokens, _, _ := c.effectiveLimits()
	if maxTokens <= 0 {
		maxTokens = 32768
	}
	req := llm.CompletionRequest{
		System:    []string{compressionSystemPrompt},
		Messages:  []llm.Message{llm.UserText(buildCompressionInput(g, b, nodeByID))},
		MaxTokens: maxTokens,
		Thinking:  "disabled",
	}
	msg, _, _, err := c.prov.Complete(ctx, req)
	if err != nil {
		return "", err
	}
	body := strings.TrimSpace(msg.Text())
	if body == "" {
		return "", fmt.Errorf("empty body from model")
	}
	return body, nil
}

// compressionSystemPrompt is the §4 body prompt.
const compressionSystemPrompt = `你在压缩一组【彼此关联】的探索节点，产出一段综合结论(body)，供规划者快速掌握"这一片已经探明了什么"。

输入是一个连通子图：
- 节点：每条是一个意图或事实的 summary（一句话），带 id、类型(intent/fact)、state、confidence(若有)及结构化上下文。
- 关系：节点之间的血缘边（A 派生自 B / A 产出 B），说明它们如何串联。
- 若节点间没有直接血缘边、但同属一个上游意图（会另给出该上游意图作为"共同父 #p"），则按"这个意图（#p）探到了什么"来综合它们——共同父只是上下文锚、不是要压缩的成员。

据此写一段 body：
1. 综合、不罗列：顺着关系把因果串起来（哪个事实催生哪个意图、哪条意图产出了哪个结论），讲成"这一片探索得出了什么"，不要把每条 summary 抄一遍。
2. 保留区分度：彼此不同的结论分别说清，别揉成一句笼统的话。
3. **高价值攻击弹药与绕过状态零丢失（硬要求）**：若输入中出现以下要素，**必须逐字保留完整关键值**，绝不允许抽象概括掉：
   - 凭据 / Cookie / JWT / Session Token / API Key 与对应权限角色；
   - 已验证有效的 WAF 绕过分隔符、请求头、Content-Type 与编码组合（WinningBypasses）；
   - 已证实可注入或越权的参数名、HTTP 方法、精确路径与端点；
   - OAST / Collaborator 回连令牌与触发域名；
   - 部分利用原语（partial primitives）及其尚未满足的前置条件。
4. 保留证据强度：带 confidence 的结论标出 observed / inferred；inferred 的否定/存疑结论要点明它只是推断、可复核，别写成定论。
5. 带上 id：每条结论后标注来源节点 id（如"…（#12,#28）"），让规划者能按 id 还原原节点。
6. 正向陈述、只写输入里有的：不脑补、不引入输入中没有的判断。
7. 长度随内容自适应：结论少就短，多且互不相同、或含上述高价值弹药/绕过细节时必须写够——整体仍应紧凑凝练。

只输出 body 正文本身。`
