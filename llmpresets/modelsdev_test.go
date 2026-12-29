package llmpresets

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseModelsDev_VisionAndCostAndProxy(t *testing.T) {
	SetModelsDevProxy("http://127.0.0.1:8888")
	defer SetModelsDevProxy("")
	fetchClientMu.RLock()
	hasTransport := fetchClient != nil && fetchClient.Transport != nil
	fetchClientMu.RUnlock()
	if !hasTransport {
		t.Fatal("expected SetModelsDevProxy to rebuild fetchClient with Transport")
	}

	sample := []byte(`{
		"providers": {
			"anthropic": {
				"models": {
					"claude-sonnet-4": {
						"limit": {"context": 200000, "output": 16000},
						"reasoning": true,
						"cost": {"input": 3.0, "output": 15.0},
						"modalities": {"input": ["text", "image"], "output": ["text"]}
					},
					"text-only-small": {
						"limit": {"context": 32000, "output": 4000},
						"reasoning": false,
						"cost": {"input": 0.2, "output": 0.8},
						"modalities": {"input": ["text"], "output": ["text"]}
					}
				}
			}
		}
	}`)
	parsed := parseModelsDev(sample)
	m, ok := parsed["claude-sonnet-4"]
	if !ok {
		t.Fatal("missing claude-sonnet-4 entry")
	}
	if m.ContextK != 200 || m.MaxOutput != 16 || !m.Reasoning || !m.Vision || m.InputCost != 3.0 || m.OutputCost != 15.0 {
		t.Fatalf("unexpected parsed metadata: %+v", m)
	}
	tm, ok := parsed["text-only-small"]
	if !ok || tm.Vision || tm.InputCost != 0.2 {
		t.Fatalf("unexpected text-only metadata: %+v (ok=%v)", tm, ok)
	}
}

func TestModelsDevConfigurableTimeoutLimitAndTTL(t *testing.T) {
	orig := GetModelsDevConfig()
	defer ConfigureModelsDev(orig)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"providers":{"p":{"models":{"m-cfg":{"limit":{"context":128000,"output":16000},"reasoning":true,"cost":{"input":1.5,"output":6.0}}}}}}`))
	}))
	defer srv.Close()

	ConfigureModelsDev(ModelsDevConfig{
		EndpointURL:  srv.URL,
		Timeout:      5 * time.Second,
		MaxBodyBytes: 1024,
		CacheTTL:     2 * time.Hour,
	})
	gotCfg := GetModelsDevConfig()
	if gotCfg.Timeout != 5*time.Second || gotCfg.MaxBodyBytes != 1024 || gotCfg.CacheTTL != 2*time.Hour {
		t.Fatalf("unexpected models.dev config: %+v", gotCfg)
	}
	body, err := fetchModelsDev()
	if err != nil {
		t.Fatalf("fetchModelsDev failed: %v", err)
	}
	if len(parseModelsDev(body)) != 1 {
		t.Fatalf("expected 1 parsed model")
	}

	// Oversized response must fail against configured MaxBodyBytes.
	SetModelsDevMaxBodyBytes(16)
	if _, err := fetchModelsDev(); err == nil || !strings.Contains(err.Error(), "16") {
		t.Fatalf("expected body limit error, got %v", err)
	}

	// Cache TTL configuration: fresh within TTL skips refresh, expired triggers load from server.
	SetModelsDevMaxBodyBytes(4096)
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "llm-meta-cache.json")
	snap := map[string]any{
		"updated_at": time.Now().UTC().Add(-90 * time.Minute),
		"models": map[string]MetaEntry{
			"cached-old": {ContextK: 64},
		},
	}
	raw, _ := json.Marshal(snap)
	if err := os.WriteFile(cachePath, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	SetMetaCacheTTL(2 * time.Hour)
	InitCache(dir)
	if e, src := LookupMeta("cached-old"); src != SourceMeta || e.ContextK != 64 {
		t.Fatalf("expected fresh cache hit under 2h TTL, got %+v / %s", e, src)
	}

	// Reset runtimeMeta cleanly.
	metaMu.Lock()
	runtimeMeta = nil
	metaMu.Unlock()
}
