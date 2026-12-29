package pricing

import (
	"sync"
	"testing"
)

func TestEstimate(t *testing.T) {
	cases := []struct {
		model   string
		in, out int64
		want    float64
		known   bool
	}{
		{"claude-sonnet-4", 1_000_000, 1_000_000, 18, true},
		{"gpt-5.1", 1_000_000, 1_000_000, 11.25, true},
		{"gpt-4o-mini", 1_000_000, 1_000_000, 0.75, true},
		{"gpt-4o", 1_000_000, 1_000_000, 12.5, true},
		{"some-model:free", 1_000_000, 1_000_000, 0, true},
		{"longcat-2.5-preview-free", 1_000_000, 1_000_000, 0, true},
		{"unknown-model", 1_000_000, 1_000_000, 0, false},
		{"claude-sonnet-4", -100, -50, 0, true},
	}
	for _, c := range cases {
		got, known := Estimate(c.model, c.in, c.out)
		if known != c.known || (known && got != c.want) {
			t.Errorf("Estimate(%s) = %v/%v, want %v/%v", c.model, got, known, c.want, c.known)
		}
	}
}

func TestRegistryTierAndDynamicLookup(t *testing.T) {
	r := NewDefaultRegistry()

	// Tier-backed registration inherits rates from CostTier when In/Out are 0.
	r.Register(ModelPrice{Prefix: "custom-pro", Tier: TierPremium, Capability: "reasoning", Exact: true})
	est := r.EstimateDetails("custom-pro", 1_000_000, 1_000_000)
	if !est.Known || est.USD != 18.0 || est.Tier != TierPremium {
		t.Fatalf("unexpected tier-backed estimate: %+v", est)
	}

	// Custom tier rate override propagates to tier-backed entries.
	r.RegisterTier("custom-tier", 4.0, 12.0, "Custom tier")
	r.Register(ModelPrice{Prefix: "vendor/special-x", Tier: "custom-tier", Exact: true})
	if usd, ok := r.Estimate("special-x", 500_000, 500_000); !ok || usd != 8.0 {
		t.Fatalf("expected stripped vendor/ exact match 8.0, got %v/%v", usd, ok)
	}

	// Dynamic lookup overrides pattern fallback while free tag remains zero-cost.
	r.AddDynamicLookup(func(model string) (ModelPrice, bool) {
		if model == "deepseek-v5-live" {
			return ModelPrice{Prefix: model, In: 0.5, Out: 1.5, Capability: "reasoning", Source: "live-api"}, true
		}
		return ModelPrice{}, false
	})
	live := r.EstimateDetails("deepseek-v5-live", 1_000_000, 1_000_000)
	if !live.Known || live.USD != 2.0 || live.Source != "live-api" {
		t.Fatalf("expected dynamic lookup override, got %+v", live)
	}
	if usd, ok := r.Estimate("deepseek-v5-live:free", 1_000_000, 1_000_000); !ok || usd != 0 {
		t.Fatalf("free tag must stay zero-cost, got %v/%v", usd, ok)
	}
}

func TestRegistryConcurrency(t *testing.T) {
	r := NewDefaultRegistry()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				if j%10 == 0 {
					r.Register(ModelPrice{Prefix: "conc-model", In: 1, Out: 2, Exact: true})
				}
				_, _ = r.Estimate("claude-sonnet-4", 1000, 500)
				_, _ = r.Estimate("conc-model", 1000, 500)
				_ = r.Table()
				_ = r.Tiers()
			}
		}(i)
	}
	wg.Wait()
}
