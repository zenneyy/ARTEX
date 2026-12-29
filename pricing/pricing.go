// Package pricing provides extensible capability/cost-tier and dynamic pricing
// metadata lookup for LLM usage estimation.
//
// Estimates are indicative reference prices (USD per 1M tokens) for relative
// cost attribution across tasks and profiles rather than billing invoices.
package pricing

import (
	"sort"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/llmpresets"
)

// CostTier classifies a model into a normalized cost band.
type CostTier string

const (
	TierFree     CostTier = "free"
	TierEconomy  CostTier = "economy"
	TierStandard CostTier = "standard"
	TierPremium  CostTier = "premium"
	TierFlagship CostTier = "flagship"
)

// TierRate defines the default USD per 1M input/output token rates for a tier.
type TierRate struct {
	Tier        CostTier `json:"tier"`
	In          float64  `json:"in"`
	Out         float64  `json:"out"`
	Description string   `json:"description,omitempty"`
}

// ModelPrice describes token pricing and classification metadata for a model or prefix.
type ModelPrice struct {
	Prefix     string   `json:"prefix"`
	In         float64  `json:"in"`  // USD / 1M input tokens
	Out        float64  `json:"out"` // USD / 1M output tokens
	Tier       CostTier `json:"tier,omitempty"`
	Capability string   `json:"capability,omitempty"`
	Exact      bool     `json:"exact,omitempty"`
	Source     string   `json:"source,omitempty"`
}

// PriceEstimate contains the computed USD cost along with tier/source attribution.
type PriceEstimate struct {
	USD        float64  `json:"usd"`
	Known      bool     `json:"known"`
	InRate     float64  `json:"in_rate"`
	OutRate    float64  `json:"out_rate"`
	Tier       CostTier `json:"tier,omitempty"`
	Capability string   `json:"capability,omitempty"`
	Source     string   `json:"source,omitempty"`
}

// DynamicLookupFunc resolves live pricing metadata for a normalized lowercase model ID.
type DynamicLookupFunc func(model string) (ModelPrice, bool)

// Registry stores tiers, exact/pattern model pricing, and dynamic metadata resolvers.
type Registry struct {
	mu          sync.RWMutex
	tiers      map[CostTier]TierRate
	capTiers   map[string]CostTier
	exact      map[string]ModelPrice
	exactBare  map[string]ModelPrice
	patterns   []ModelPrice
	dynamicFns []DynamicLookupFunc
}

// NewRegistry creates an empty pricing registry preloaded with standard cost tiers.
func NewRegistry() *Registry {
	r := &Registry{
		tiers:     make(map[CostTier]TierRate, 8),
		capTiers:  make(map[string]CostTier, 8),
		exact:     make(map[string]ModelPrice, 32),
		exactBare: make(map[string]ModelPrice, 16),
	}
	for _, tr := range defaultTierRates() {
		r.tiers[tr.Tier] = tr
	}
	return r
}

// NewDefaultRegistry returns a registry seeded with built-in model families,
// cost tiers, and the llmpresets runtime metadata cost resolver.
func NewDefaultRegistry() *Registry {
	r := NewRegistry()
	r.RegisterCapabilityTier("reasoning-flagship", TierFlagship)
	r.RegisterCapabilityTier("reasoning-premium", TierPremium)
	r.RegisterCapabilityTier("reasoning", TierStandard)
	r.RegisterCapabilityTier("vision", TierPremium)
	r.RegisterCapabilityTier("fast", TierEconomy)
	r.RegisterCapabilityTier("open", TierEconomy)
	r.RegisterCapabilityTier("free", TierFree)
	r.Register(defaultModelPrices()...)
	r.AddDynamicLookup(lookupFromPresetsMeta)
	return r
}

func defaultTierRates() []TierRate {
	return []TierRate{
		{Tier: TierFree, In: 0, Out: 0, Description: "Free / zero-cost channel"},
		{Tier: TierEconomy, In: 0.25, Out: 1.0, Description: "High-throughput economy & flash tier"},
		{Tier: TierStandard, In: 1.25, Out: 5.0, Description: "General-purpose & standard reasoning tier"},
		{Tier: TierPremium, In: 3.0, Out: 15.0, Description: "Premium multimodal & coding tier"},
		{Tier: TierFlagship, In: 15.0, Out: 75.0, Description: "Frontier flagship reasoning tier"},
	}
}

func defaultModelPrices() []ModelPrice {
	return []ModelPrice{
		{Prefix: "free", In: 0, Out: 0, Tier: TierFree, Capability: "free", Source: "builtin"},
		{Prefix: "claude-opus", In: 15, Out: 75, Tier: TierFlagship, Capability: "reasoning", Source: "builtin"},
		{Prefix: "claude-sonnet", In: 3, Out: 15, Tier: TierPremium, Capability: "reasoning", Source: "builtin"},
		{Prefix: "claude-haiku", In: 0.8, Out: 4, Tier: TierStandard, Capability: "fast", Source: "builtin"},
		{Prefix: "gpt-4o-mini", In: 0.15, Out: 0.6, Tier: TierEconomy, Capability: "fast", Source: "builtin"},
		{Prefix: "gpt-4o", In: 2.5, Out: 10, Tier: TierPremium, Capability: "vision", Source: "builtin"},
		{Prefix: "gpt-4.1-mini", In: 0.4, Out: 1.6, Tier: TierEconomy, Capability: "fast", Source: "builtin"},
		{Prefix: "gpt-4.1-nano", In: 0.1, Out: 0.4, Tier: TierEconomy, Capability: "fast", Source: "builtin"},
		{Prefix: "gpt-4.1", In: 2, Out: 8, Tier: TierStandard, Capability: "general", Source: "builtin"},
		{Prefix: "gpt-5-mini", In: 0.25, Out: 2, Tier: TierEconomy, Capability: "reasoning", Source: "builtin"},
		{Prefix: "gpt-5", In: 1.25, Out: 10, Tier: TierStandard, Capability: "reasoning", Source: "builtin"},
		{Prefix: "o1", In: 15, Out: 60, Tier: TierFlagship, Capability: "reasoning", Source: "builtin"},
		{Prefix: "o3-mini", In: 1.1, Out: 4.4, Tier: TierStandard, Capability: "reasoning", Source: "builtin"},
		{Prefix: "o3", In: 2, Out: 8, Tier: TierStandard, Capability: "reasoning", Source: "builtin"},
		{Prefix: "o4-mini", In: 1.1, Out: 4.4, Tier: TierStandard, Capability: "reasoning", Source: "builtin"},
		{Prefix: "gemini-2.5-pro", In: 1.25, Out: 10, Tier: TierStandard, Capability: "reasoning", Source: "builtin"},
		{Prefix: "gemini-2.5-flash", In: 0.3, Out: 2.5, Tier: TierEconomy, Capability: "fast", Source: "builtin"},
		{Prefix: "gemini-3-pro", In: 1.25, Out: 10, Tier: TierStandard, Capability: "reasoning", Source: "builtin"},
		{Prefix: "gemini-3-flash", In: 0.3, Out: 2.5, Tier: TierEconomy, Capability: "fast", Source: "builtin"},
		{Prefix: "grok-4", In: 3, Out: 15, Tier: TierPremium, Capability: "reasoning", Source: "builtin"},
		{Prefix: "deepseek", In: 0.27, Out: 1.1, Tier: TierEconomy, Capability: "reasoning", Source: "builtin"},
		{Prefix: "glm", In: 0.6, Out: 2, Tier: TierEconomy, Capability: "reasoning", Source: "builtin"},
		{Prefix: "qwen", In: 0.4, Out: 1.2, Tier: TierEconomy, Capability: "general", Source: "builtin"},
		{Prefix: "kimi", In: 0.6, Out: 2.5, Tier: TierEconomy, Capability: "reasoning", Source: "builtin"},
		{Prefix: "minimax", In: 0.3, Out: 1.2, Tier: TierEconomy, Capability: "reasoning", Source: "builtin"},
		{Prefix: "mistral-large", In: 2, Out: 6, Tier: TierStandard, Capability: "general", Source: "builtin"},
		{Prefix: "sonar-pro", In: 3, Out: 15, Tier: TierPremium, Capability: "search", Source: "builtin"},
		{Prefix: "sonar", In: 1, Out: 1, Tier: TierStandard, Capability: "search", Source: "builtin"},
		{Prefix: "nemotron", In: 0, Out: 0, Tier: TierFree, Capability: "free", Source: "builtin"},
		{Prefix: "llama", In: 0.2, Out: 0.6, Tier: TierEconomy, Capability: "open", Source: "builtin"},
		{Prefix: "gpt-oss", In: 0.2, Out: 0.6, Tier: TierEconomy, Capability: "open", Source: "builtin"},
	}
}

func lookupFromPresetsMeta(model string) (ModelPrice, bool) {
	meta, src := llmpresets.LookupMeta(model)
	if src == llmpresets.SourceNone || (meta.InputCost <= 0 && meta.OutputCost <= 0) {
		return ModelPrice{}, false
	}
	capTag := "general"
	if meta.Reasoning {
		capTag = "reasoning"
	} else if meta.Vision {
		capTag = "vision"
	}
	return ModelPrice{
		Prefix:     model,
		In:         meta.InputCost,
		Out:        meta.OutputCost,
		Tier:       classifyTier(meta.InputCost, meta.OutputCost),
		Capability: capTag,
		Exact:      true,
		Source:     "modelsdev",
	}, true
}

func classifyTier(in, out float64) CostTier {
	if in <= 0 && out <= 0 {
		return TierFree
	}
	switch {
	case out >= 40 || in >= 10:
		return TierFlagship
	case out >= 12 || in >= 2.5:
		return TierPremium
	case out >= 3 || in >= 0.8:
		return TierStandard
	default:
		return TierEconomy
	}
}

// RegisterTier adds or updates the default token rates for a cost tier.
func (r *Registry) RegisterTier(tier CostTier, in, out float64, desc string) {
	key := CostTier(strings.ToLower(strings.TrimSpace(string(tier))))
	if key == "" {
		return
	}
	r.mu.Lock()
	r.tiers[key] = TierRate{Tier: key, In: in, Out: out, Description: desc}
	r.mu.Unlock()
}

// RegisterCapabilityTier binds a capability label to a default cost tier.
func (r *Registry) RegisterCapabilityTier(capability string, tier CostTier) {
	c := strings.ToLower(strings.TrimSpace(capability))
	t := CostTier(strings.ToLower(strings.TrimSpace(string(tier))))
	if c == "" || t == "" {
		return
	}
	r.mu.Lock()
	r.capTiers[c] = t
	r.mu.Unlock()
}

// Register adds or updates model pricing entries. If In and Out are both 0 and
// Tier (or Capability mapped to a tier) is non-free, rates resolve from the tier table.
func (r *Registry) Register(prices ...ModelPrice) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range prices {
		norm := strings.ToLower(strings.TrimSpace(p.Prefix))
		if norm == "" {
			continue
		}
		p.Prefix = norm
		p.Tier = CostTier(strings.ToLower(strings.TrimSpace(string(p.Tier))))
		p.Capability = strings.ToLower(strings.TrimSpace(p.Capability))
		if p.Tier == "" && p.Capability != "" {
			if mapped, ok := r.capTiers[p.Capability]; ok {
				p.Tier = mapped
			}
		}
		if p.In == 0 && p.Out == 0 && p.Tier != "" && p.Tier != TierFree {
			if tr, ok := r.tiers[p.Tier]; ok {
				p.In = tr.In
				p.Out = tr.Out
			}
		}
		if p.Tier == "" {
			p.Tier = classifyTier(p.In, p.Out)
		}
		if p.Source == "" {
			p.Source = "dynamic"
		}
		if p.Exact {
			r.exact[norm] = p
			if slash := strings.LastIndex(norm, "/"); slash >= 0 && slash+1 < len(norm) {
				r.exactBare[norm[slash+1:]] = p
			}
			continue
		}
		replaced := false
		for i := range r.patterns {
			if r.patterns[i].Prefix == norm {
				r.patterns[i] = p
				replaced = true
				break
			}
		}
		if !replaced {
			r.patterns = append(r.patterns, p)
		}
	}
}

// SetDynamicLookup replaces all dynamic metadata resolvers with fn (nil clears them).
func (r *Registry) SetDynamicLookup(fn DynamicLookupFunc) {
	r.mu.Lock()
	if fn == nil {
		r.dynamicFns = nil
	} else {
		r.dynamicFns = []DynamicLookupFunc{fn}
	}
	r.mu.Unlock()
}

// AddDynamicLookup appends a dynamic metadata resolver (latest added takes precedence).
func (r *Registry) AddDynamicLookup(fn DynamicLookupFunc) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.dynamicFns = append(r.dynamicFns, fn)
	r.mu.Unlock()
}

func isFreeModelTag(m string) bool {
	return m == "free" ||
		strings.HasSuffix(m, ":free") ||
		strings.HasSuffix(m, "-free") ||
		strings.Contains(m, ":free")
}

// Lookup resolves pricing metadata for model.
// Precedence: free tag -> exact override -> dynamic resolvers (latest first) ->
// longest matching prefix/pattern.
func (r *Registry) Lookup(model string) (ModelPrice, bool) {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return ModelPrice{}, false
	}
	if isFreeModelTag(m) {
		return ModelPrice{
			Prefix:     "free",
			In:         0,
			Out:        0,
			Tier:       TierFree,
			Capability: "free",
			Source:     "tier",
		}, true
	}

	r.mu.RLock()
	if p, ok := r.exact[m]; ok {
		r.mu.RUnlock()
		return r.resolveTierRates(p), true
	}
	if slash := strings.LastIndex(m, "/"); slash >= 0 && slash+1 < len(m) {
		if p, ok := r.exact[m[slash+1:]]; ok {
			r.mu.RUnlock()
			return r.resolveTierRates(p), true
		}
	}
	if p, ok := r.exactBare[m]; ok {
		r.mu.RUnlock()
		return r.resolveTierRates(p), true
	}
	dyn := make([]DynamicLookupFunc, len(r.dynamicFns))
	copy(dyn, r.dynamicFns)
	patterns := make([]ModelPrice, len(r.patterns))
	copy(patterns, r.patterns)
	r.mu.RUnlock()

	for i := len(dyn) - 1; i >= 0; i-- {
		if p, ok := dyn[i](m); ok {
			if p.Tier == "" {
				p.Tier = classifyTier(p.In, p.Out)
			}
			if p.Source == "" {
				p.Source = "dynamic"
			}
			return r.resolveTierRates(p), true
		}
	}

	var best ModelPrice
	bestScore := -1
	for _, p := range patterns {
		if !strings.Contains(m, p.Prefix) {
			continue
		}
		// Prefer exact prefix match / longer specific pattern over short family name.
		score := len(p.Prefix) * 2
		if strings.HasPrefix(m, p.Prefix) {
			score++
		}
		if score > bestScore {
			best = p
			bestScore = score
		}
	}
	if bestScore >= 0 {
		return r.resolveTierRates(best), true
	}
	return ModelPrice{}, false
}

func (r *Registry) resolveTierRates(p ModelPrice) ModelPrice {
	if p.In == 0 && p.Out == 0 && p.Tier != "" && p.Tier != TierFree {
		r.mu.RLock()
		tr, ok := r.tiers[p.Tier]
		r.mu.RUnlock()
		if ok {
			p.In = tr.In
			p.Out = tr.Out
		}
	}
	return p
}

// Estimate computes the estimated USD cost for inTok input and outTok output tokens.
func (r *Registry) Estimate(model string, inTok, outTok int64) (float64, bool) {
	est := r.EstimateDetails(model, inTok, outTok)
	return est.USD, est.Known
}

// EstimateDetails computes the estimated USD cost with tier/capability/source metadata.
func (r *Registry) EstimateDetails(model string, inTok, outTok int64) PriceEstimate {
	if inTok < 0 {
		inTok = 0
	}
	if outTok < 0 {
		outTok = 0
	}
	p, ok := r.Lookup(model)
	if !ok {
		return PriceEstimate{}
	}
	usd := (float64(inTok)*p.In + float64(outTok)*p.Out) / 1e6
	return PriceEstimate{
		USD:        usd,
		Known:      true,
		InRate:     p.In,
		OutRate:    p.Out,
		Tier:       p.Tier,
		Capability: p.Capability,
		Source:     p.Source,
	}
}

// Table returns a snapshot of all registered model prices (exact entries first,
// followed by pattern entries).
func (r *Registry) Table() []ModelPrice {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]ModelPrice, 0, len(r.exact)+len(r.patterns))
	exactKeys := make([]string, 0, len(r.exact))
	for k := range r.exact {
		exactKeys = append(exactKeys, k)
	}
	sort.Strings(exactKeys)
	for _, k := range exactKeys {
		out = append(out, r.exact[k])
	}
	out = append(out, r.patterns...)
	return out
}

// Tiers returns a sorted snapshot of registered cost tiers.
func (r *Registry) Tiers() []TierRate {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]TierRate, 0, len(r.tiers))
	for _, tr := range r.tiers {
		out = append(out, tr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].In < out[j].In })
	return out
}

var defaultRegistry = NewDefaultRegistry()

// DefaultRegistry returns the process-wide default pricing registry.
func DefaultRegistry() *Registry { return defaultRegistry }

// Register adds or updates model pricing entries in the default registry.
func Register(prices ...ModelPrice) { defaultRegistry.Register(prices...) }

// RegisterTier adds or updates a cost tier rate in the default registry.
func RegisterTier(tier CostTier, in, out float64, desc string) {
	defaultRegistry.RegisterTier(tier, in, out, desc)
}

// SetDynamicLookup sets a dynamic pricing resolver on the default registry.
func SetDynamicLookup(fn DynamicLookupFunc) { defaultRegistry.SetDynamicLookup(fn) }

// Lookup resolves pricing metadata for model from the default registry.
func Lookup(model string) (ModelPrice, bool) { return defaultRegistry.Lookup(model) }

// Estimate returns the estimated USD cost for model using the default registry.
// known=false means the model has no known pricing metadata.
func Estimate(model string, inTok, outTok int64) (usd float64, known bool) {
	return defaultRegistry.Estimate(model, inTok, outTok)
}

// EstimateDetails returns full cost and tier/source attribution for model.
func EstimateDetails(model string, inTok, outTok int64) PriceEstimate {
	return defaultRegistry.EstimateDetails(model, inTok, outTok)
}

// Table returns a snapshot of the default registry's price entries.
func Table() []ModelPrice { return defaultRegistry.Table() }

// Tiers returns a snapshot of the default registry's cost tiers.
func Tiers() []TierRate { return defaultRegistry.Tiers() }
