package llmpresets

import "testing"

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
