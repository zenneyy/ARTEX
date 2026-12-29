package sandbox

import (
	"context"
	"testing"
)

func BenchmarkCheckHostPortSSRF_Public(b *testing.B) {
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := CheckHostPortSSRF(ctx, "93.184.216.34", 443, false, 8787, 5432); err != nil {
			b.Fatalf("unexpected ssrf block: %v", err)
		}
	}
}

func BenchmarkParseCanonicalSSRFIP_Obfuscated(b *testing.B) {
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if ip := parseCanonicalSSRFIP("0x7f000001"); ip == nil {
			b.Fatal("parseCanonicalSSRFIP returned nil")
		}
	}
}

func BenchmarkScrubEnvironment(b *testing.B) {
	env := []string{
		"PATH=/usr/local/bin:/usr/bin",
		"ANTHROPIC_API_KEY=sk-ant-secret",
		"ARTEX_PG_DSN=postgres://artex:secret@postgres:5432/artex",
		"HOME=/tmp",
		"LANG=C.UTF-8",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ScrubEnvironment(env)
	}
}

func BenchmarkScrubEnvironment_NoExtra(b *testing.B) {
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = ScrubEnvironment(nil)
	}
}
