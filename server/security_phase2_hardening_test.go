package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestPhase2_TokenVersionAndLogoutRevocation(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{
		jwtKey:     key,
		m:          &Manager{dir: t.TempDir()},
		sseTickets: map[string]time.Time{},
	}
	s.tokenVer.Store(1)

	tok1, err := signVersionedJWT(key, s.currentTokenVersion())
	if err != nil {
		t.Fatal(err)
	}
	if !s.verifySessionJWT(tok1) {
		t.Fatalf("expected valid session JWT to verify")
	}

	// Single-session logout must immediately revoke tok1 via JTI
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/auth/logout", nil)
	logoutReq.Header.Set("Authorization", "Bearer "+tok1)
	s.authLogout(httptest.NewRecorder(), logoutReq)
	if s.verifySessionJWT(tok1) {
		t.Fatalf("expected logged-out JTI token to be rejected")
	}

	// Token version bump (e.g., password rotation / logout-all) must invalidate previous version tokens
	tok2, _ := signVersionedJWT(key, s.currentTokenVersion())
	if !s.verifySessionJWT(tok2) {
		t.Fatalf("expected fresh v1 token to verify before bump")
	}
	s.bumpTokenVersion()
	if s.verifySessionJWT(tok2) {
		t.Fatalf("expected v1 token to fail after token_version bump to 2")
	}
	tok3, _ := signVersionedJWT(key, s.currentTokenVersion())
	if !s.verifySessionJWT(tok3) {
		t.Fatalf("expected new v2 token to verify")
	}
}

func TestPhase2_RateLimiterPreservesActiveLockouts_And_BoundedSSETickets(t *testing.T) {
	lim := newAuthRateLimiter()
	now := time.Now()
	victimIP := "198.51.100.42"
	for i := 0; i < 5; i++ {
		lim.recordFailure(victimIP, now)
	}
	if ok, _ := lim.allow(victimIP, now); ok {
		t.Fatalf("expected victimIP locked out before flood")
	}
	// Flood > 4096 distinct IPs to test eviction preserves locked victimIP
	for i := 0; i < 4200; i++ {
		lim.recordFailure(fmt.Sprintf("203.0.113.%d", i), now.Add(time.Millisecond))
	}
	if ok, _ := lim.allow(victimIP, now.Add(2*time.Second)); ok {
		t.Fatalf("expected active lockout on %s to survive flood eviction", victimIP)
	}

	// Test SSE ticket cap stays strictly bounded at maxPendingSSETicket
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{
		jwtKey:     key,
		sseTickets: map[string]time.Time{},
	}
	s.tokenVer.Store(1)
	tok, _ := signVersionedJWT(key, 1)
	for i := 0; i < maxPendingSSETicket+50; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/auth/sse-ticket", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		s.authSSETicket(httptest.NewRecorder(), req)
	}
	s.authMu.Lock()
	count := len(s.sseTickets)
	s.authMu.Unlock()
	if count > maxPendingSSETicket {
		t.Fatalf("expected sseTickets bounded <= %d, got %d", maxPendingSSETicket, count)
	}
}

func TestPhase2_HealthVersionRedaction_And_OversizedJSONCap(t *testing.T) {
	BuildVersion = "v9.9.9-secret"
	defer func() { BuildVersion = "dev" }()

	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{jwtKey: key, sseTickets: map[string]time.Time{}}
	s.tokenVer.Store(1)

	// Unauthenticated /api/health must omit build version
	wUnauth := httptest.NewRecorder()
	s.health(wUnauth, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	var unauthBody map[string]any
	_ = json.Unmarshal(wUnauth.Body.Bytes(), &unauthBody)
	if _, leaked := unauthBody["version"]; leaked {
		t.Fatalf("expected unauthenticated /api/health to omit version, got: %v", unauthBody)
	}

	// Authenticated /api/health retains version
	tok, _ := signVersionedJWT(key, 1)
	reqAuth := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	reqAuth.Header.Set("Authorization", "Bearer "+tok)
	wAuth := httptest.NewRecorder()
	s.health(wAuth, reqAuth)
	var authBody map[string]any
	_ = json.Unmarshal(wAuth.Body.Bytes(), &authBody)
	if authBody["version"] != "v9.9.9-secret" {
		t.Fatalf("expected authenticated /api/health to expose version, got: %v", authBody)
	}

	// Oversized JSON body > maxDefaultAPIJSON rejected by decode
	huge := strings.NewReader(`{"data":"` + strings.Repeat("A", maxDefaultAPIJSON+1024) + `"}`)
	reqHuge := httptest.NewRequest(http.MethodPost, "/api/any", huge)
	var dst map[string]any
	if err := decode(reqHuge, &dst); err == nil {
		t.Fatalf("expected decode() to reject oversized JSON body cleanly")
	}
}
