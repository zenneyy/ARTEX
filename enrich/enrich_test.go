package enrich

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestEnrichGateBlocksDisallowedTargetsAndAllowsAuthorizedHTTP(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_PRIVATE_LAB", "")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Server", "nginx/1.24.0")
		_, _ = w.Write([]byte("<html><title>Test Portal</title></html>"))
	}))
	defer srv.Close()

	eng := New(nil, nil, 1)
	defer eng.Close()

	// Without custom gate & without ARTEX_ALLOW_PRIVATE_LAB, loopback httptest must be blocked by SSRF gate
	eng.doHTTP(1, srv.URL)
	if hits.Load() != 0 {
		t.Fatalf("expected SSRF default gate to block loopback target, got %d hits", hits.Load())
	}

	// Custom gate can selectively deny unauthorized paths and allow explicit authorized targets
	eng.SetGate(func(rawURL string) bool {
		return rawURL == srv.URL+"/allowed"
	})
	eng.doHTTP(2, srv.URL+"/denied")
	if hits.Load() != 0 {
		t.Fatalf("expected custom SetGate to deny /denied, got %d hits", hits.Load())
	}
	eng.doHTTP(3, srv.URL+"/allowed")
	if hits.Load() != 1 {
		t.Fatalf("expected custom SetGate to allow /allowed and probe once, got %d hits", hits.Load())
	}
}
