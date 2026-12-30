package enrich

import (
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestEnrichOnEnrichedCallbackCapturesTechsAndEndpoints(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`fetch("/api/v1/users"); fetch("/graphql");`))
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"openapi":"3.0.0","paths":{"/api/v1/orders":{"post":{}}}}`))
		default:
			w.Header().Set("Server", "nginx/1.24.0")
			w.Header().Set("X-Powered-By", "Express/4.18.2")
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><head><meta name="generator" content="WordPress 6.4.2"></head><body><script src="/app.js"></script><a href="/openapi.json">spec</a></body></html>`))
		}
	}))
	defer srv.Close()

	eng := New(nil, nil, 1)
	defer eng.Close()
	eng.SetGate(func(rawURL string) bool { return true })

	var mu sync.Mutex
	var events []EnrichedEvent
	eng.SetOnEnriched(func(ev EnrichedEvent) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	})

	if err := eng.doHTTPWithGateErr(42, srv.URL+"/", nil); err != nil {
		t.Fatalf("doHTTPWithGateErr failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(events) != 1 {
		t.Fatalf("expected 1 EnrichedEvent, got %d", len(events))
	}
	ev := events[0]
	if ev.AssetID != 42 || ev.URL != srv.URL+"/" {
		t.Fatalf("unexpected event identity: %+v", ev)
	}
	wantTechs := map[string]bool{"nginx/1.24.0": false, "Express/4.18.2": false, "WordPress 6.4.2": false}
	for _, tech := range ev.Technologies {
		if _, ok := wantTechs[tech]; ok {
			wantTechs[tech] = true
		}
	}
	for k, seen := range wantTechs {
		if !seen {
			t.Errorf("missing expected technology %q in %v", k, ev.Technologies)
		}
	}
	wantPaths := map[string]bool{
		"GET " + srv.URL + "/app.js":         false,
		"GET " + srv.URL + "/api/v1/users":   false,
		"POST " + srv.URL + "/api/v1/orders": false,
	}
	for _, ep := range ev.Endpoints {
		k := ep.Method + " " + ep.URL
		if _, ok := wantPaths[k]; ok {
			wantPaths[k] = true
		}
	}
	for k, seen := range wantPaths {
		if !seen {
			t.Errorf("missing expected endpoint %q in %+v", k, ev.Endpoints)
		}
	}
}
