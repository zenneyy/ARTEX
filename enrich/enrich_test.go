package enrich

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
)

func TestEnrichGateBlocksDisallowedTargetsAndAllowsAuthorizedHTTP(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_PRIVATE_LAB", "")
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "")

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

func TestEnrichConfigWiringAndSetVerifyTLS(t *testing.T) {
	orig := config.Snapshot().Config.Enrich
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.Enrich = orig
		})
	})

	verifyFalse := false
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.Enrich = config.EnrichConfig{
			VerifyTLS:      &verifyFalse,
			Workers:        3,
			CooldownTTLSec: 45,
			TimeoutSec:     7,
		}
	})

	eng := New(nil, nil, 0)
	defer eng.Close()

	if eng.cool.ttl != 45*time.Second {
		t.Fatalf("expected cooldown ttl 45s, got %v", eng.cool.ttl)
	}
	if eng.timeout != 7*time.Second {
		t.Fatalf("expected timeout 7s, got %v", eng.timeout)
	}
	tr, ok := eng.client.Transport.(*http.Transport)
	if !ok || tr.DisableKeepAlives {
		t.Fatalf("expected keep-alive *http.Transport, got %+v", eng.client.Transport)
	}

	// Verify SetVerifyTLS toggles TLS certificate verification against a self-signed TLS server.
	var tlsHits atomic.Int32
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsHits.Add(1)
		_, _ = w.Write([]byte("<html><title>TLS</title></html>"))
	}))
	defer ts.Close()

	eng.SetGate(func(rawURL string) bool { return true })
	eng.doHTTP(10, ts.URL)
	if tlsHits.Load() != 1 {
		t.Fatalf("expected insecure TLS probe to succeed, got %d hits", tlsHits.Load())
	}

	eng.SetVerifyTLS(true)
	eng.doHTTP(11, ts.URL)
	if tlsHits.Load() != 1 {
		t.Fatalf("expected strict VerifyTLS=true to reject self-signed cert, got %d hits", tlsHits.Load())
	}
	_ = tls.VersionTLS12
}

func TestEnrichSSRFPolicyAndDialContext(t *testing.T) {
	t.Setenv("ARTEX_ALLOW_PRIVATE_LAB", "")
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "")
	config.ReloadSnapshot()
	t.Cleanup(func() { config.ReloadSnapshot() })

	blockedIPs := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.5",
		"192.168.1.10",
		"100.64.0.1",      // CGNAT
		"0.1.2.3",         // 0.0.0.0/8
		"169.254.169.254", // cloud IMDS
		"100.100.100.200", // Alibaba IMDS
		"fd00:ec2::254",   // AWS IMDSv6
	}
	for _, ipStr := range blockedIPs {
		ip := net.ParseIP(ipStr)
		if !isDisallowedIP(ip) {
			t.Fatalf("expected %s to be disallowed in public-only mode", ipStr)
		}
	}
	if isDisallowedIP(net.ParseIP("93.184.216.34")) {
		t.Fatal("public IP must be allowed")
	}

	// isSafePublicURL must NOT perform OS DNS lookups when gate == nil (no DNS leak on invalid hostnames).
	if !isSafePublicURL("https://nonexistent.invalid/test") {
		t.Fatal("expected hostname without literal private IP to pass pre-check without direct OS DNS lookup")
	}
	if isSafePublicURL("https://metadata.google.internal/computeMetadata/v1/") {
		t.Fatal("expected metadata.google.internal blocked")
	}

	// DialContext blocks CGNAT / loopback / 0.0.0.0/8 at dial time when not authorized.
	dial := ssrfDialContext(2 * time.Second)
	for _, addr := range []string{"100.64.0.1:80", "0.1.2.3:80", "127.0.0.1:80"} {
		if _, err := dial(context.Background(), "tcp", addr); err == nil || !strings.Contains(err.Error(), "SSRF") {
			t.Fatalf("expected dial to %s blocked by SSRF, got err=%v", addr, err)
		}
	}

	// When AllowInternalTargets is enabled, private lab IPs are allowed while cloud IMDS stays blocked.
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	config.ReloadSnapshot()
	if !allowInternalTargets() {
		t.Fatal("expected allowInternalTargets() == true")
	}
	if isDisallowedIPForPolicy(net.ParseIP("100.64.0.1"), true) {
		t.Fatal("expected private/CGNAT IP permitted under AllowInternalTargets")
	}
	if !isDisallowedIPForPolicy(net.ParseIP("169.254.169.254"), true) {
		t.Fatal("expected cloud IMDS IP still blocked even under AllowInternalTargets")
	}
}

func TestEnrichArtifactParsersAndMetaGenerator(t *testing.T) {
	if g := extractMetaGenerator([]byte(`<meta name="generator" content="WordPress 6.4.2">`)); g != "WordPress 6.4.2" {
		t.Fatalf("meta generator (name first) = %q", g)
	}
	if g := extractMetaGenerator([]byte(`<meta content="Drupal 10" name="generator">`)); g != "Drupal 10" {
		t.Fatalf("meta generator (content first) = %q", g)
	}

	paths, sitemaps := parseRobotsTxt([]byte("User-agent: *\nDisallow: /admin/*\nAllow: /api/v1/health\nSitemap: https://example.com/sitemap.xml\n"))
	if len(paths) != 2 || paths[0] != "/admin/" || paths[1] != "/api/v1/health" {
		t.Fatalf("robots paths = %v", paths)
	}
	if len(sitemaps) != 1 || sitemaps[0] != "https://example.com/sitemap.xml" {
		t.Fatalf("robots sitemaps = %v", sitemaps)
	}

	locs := parseSitemapXML([]byte(`<urlset><url><loc>https://example.com/login</loc></url></urlset>`))
	if len(locs) != 1 || locs[0] != "https://example.com/login" {
		t.Fatalf("sitemap locs = %v", locs)
	}

	baseU, _ := url.Parse("https://example.com")
	eps := extractOpenAPIEndpoints(baseU, []byte(`{"openapi":"3.0.0","paths":{"/api/users":{"get":{},"post":{}}}}`))
	if len(eps) != 2 {
		t.Fatalf("expected 2 OpenAPI endpoints, got %+v", eps)
	}
}

func TestEnrichCooldownTTLEvictionAndCloseDrainsWorkers(t *testing.T) {
	c := newCooldownCache(30*time.Millisecond, 4)
	if !c.acquire("k1") {
		t.Fatal("first acquire should succeed")
	}
	if c.acquire("k1") {
		t.Fatal("second acquire within TTL should be skipped")
	}
	c.release("k1")
	if !c.acquire("k1") {
		t.Fatal("acquire after release should succeed")
	}

	// Fill past maxEntries and verify eviction bounds map size.
	for i := 0; i < 10; i++ {
		c.acquire("key-" + string(rune('a'+i)))
	}
	c.mu.Lock()
	n := len(c.entries)
	c.mu.Unlock()
	if n > 4 {
		t.Fatalf("expected cooldownCache bounded at 4, got %d", n)
	}

	// Concurrent worker + Close() WaitGroup drain test under -race:
	// verify Close() blocks until an active worker inside gate/probe finishes.
	var inFlight atomic.Int32
	workerStarted := make(chan struct{})
	allowWorkerExit := make(chan struct{})
	var startOnce sync.Once

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><title>OK</title></html>"))
	}))
	defer srv.Close()

	eng := New(nil, nil, 2)
	eng.SetGate(func(rawURL string) bool {
		inFlight.Add(1)
		defer inFlight.Add(-1)
		startOnce.Do(func() {
			close(workerStarted)
			<-allowWorkerExit
		})
		return true
	})

	eng.ProbeSite(1, srv.URL)
	<-workerStarted

	closeDone := make(chan struct{})
	go func() {
		eng.Close()
		close(closeDone)
	}()

	select {
	case <-closeDone:
		t.Fatal("Close() returned before active worker exited")
	case <-time.After(30 * time.Millisecond):
	}
	close(allowWorkerExit)
	<-closeDone
	if inFlight.Load() != 0 {
		t.Fatalf("expected all active workers exited after Close(), inFlight=%d", inFlight.Load())
	}
}
