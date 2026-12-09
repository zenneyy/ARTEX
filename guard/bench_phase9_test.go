package guard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

func BenchmarkGuardPreToolUse_Allow(b *testing.B) {
	ws := b.TempDir()
	runDir := b.TempDir()
	pp := DefaultTaskPathPolicy(ws, runDir, "", "/var/lib/artex-secrets", "")
	ctx := WithPathPolicy(context.Background(), pp)
	g := NewWithDefaultScope(nil)
	in := json.RawMessage(`{"file_path":"` + runDir + `/target.c"}`)
	ev := hook.Event{ToolName: "Read", Input: in}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if res := g.preToolUse(ctx, ev); res.Decision != "" {
			b.Fatalf("unexpected block: %v", res)
		}
	}
}

func BenchmarkScopeEngine_CheckURL(b *testing.B) {
	se := NewScopeEngine(ScopePolicy{
		Name:               "Bench",
		AllowUnlistedHosts: true,
		BlockedCIDRs:       DefaultBlockedCIDRs(),
	})
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := se.CheckTarget(ctx, "https://example.com/api/v1/users"); err != nil {
			b.Fatalf("unexpected block: %v", err)
		}
	}
}
