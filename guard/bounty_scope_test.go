package guard

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestBountyScopeGovernor_ValidateTarget(t *testing.T) {
	policy := BountyScopePolicy{
		ProgramName:        "TargetBugBounty",
		InScopeDomains:     []string{"*.target.com", "target.com"},
		InScopeCIDRs:       []string{"203.0.113.0/24"},
		InScopePorts:       []int{80, 443, 8443},
		OutOfScopeDomains:  []string{"payment.target.com", "auth.target.com"},
		OutOfScopePatterns: []string{`.*-internal\.target\.com`},
		DisallowPrivateIPs: true,
		MaxRequestsPerSec:  20.0,
		EnforceRateLimit:   true,
	}

	gov, err := NewBountyScopeGovernor(policy)
	if err != nil {
		t.Fatalf("Failed to initialize governor: %v", err)
	}

	tests := []struct {
		target   string
		expected bool
	}{
		{"https://api.target.com/v1/users", true},
		{"https://target.com/about", true},
		{"https://payment.target.com/checkout", false},
		{"https://auth.target.com/oauth/token", false},
		{"https://dev-internal.target.com/admin", false},
		{"https://evil.com/phish", false},
		{"https://203.0.113.50:443/api", true},
		{"https://203.0.113.50:9000/api", false}, // port 9000 not in allowed ports
		{"http://10.0.0.1:80/admin", false},      // private IP blocked
		{"http://169.254.169.254/latest", false}, // metadata link-local blocked
	}

	for _, tc := range tests {
		ok, reason := gov.ValidateTarget(tc.target)
		if ok != tc.expected {
			t.Errorf("ValidateTarget(%q) = %v (reason: %s), expected %v", tc.target, ok, reason, tc.expected)
		}
	}

	if len(gov.AuditLog()) != len(tests) {
		t.Errorf("Expected %d audit entries, got %d", len(tests), len(gov.AuditLog()))
	}
}

func TestBountyScopeGovernor_DialTimeEnforcement(t *testing.T) {
	// Start local test server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("ok"))
	}))
	defer ts.Close()

	// Policy that blocks private IPs (127.0.0.1 is private)
	strictPolicy := BountyScopePolicy{
		ProgramName:        "StrictCloudPolicy",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: true,
	}
	gov, _ := NewBountyScopeGovernor(strictPolicy)
	client := gov.NewScopedHTTPClient()

	// Attempting to dial 127.0.0.1 must fail at dial-time
	_, err := client.Get(ts.URL)
	if err == nil {
		t.Fatalf("Expected dial-time RoE violation when accessing 127.0.0.1 with DisallowPrivateIPs=true, but request succeeded")
	}

	// Permissive policy allowing private IPs
	permissivePolicy := BountyScopePolicy{
		ProgramName:        "InternalAuditPolicy",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: false,
	}
	govPermissive, _ := NewBountyScopeGovernor(permissivePolicy)
	clientPermissive := govPermissive.NewScopedHTTPClient()

	resp, err := clientPermissive.Get(ts.URL)
	if err != nil {
		t.Fatalf("Expected connection to succeed under permissive policy, got err: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("Expected 200 OK, got %d", resp.StatusCode)
	}
}

func TestBountyScopeGovernor_RateLimiter(t *testing.T) {
	policy := BountyScopePolicy{
		ProgramName:       "RateLimitTest",
		MaxRequestsPerSec: 10.0,
		EnforceRateLimit:  true,
	}
	gov, _ := NewBountyScopeGovernor(policy)

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// NewTokenBucket(10, 20) pre-fills 20 burst tokens; dispatching 23 tokens must drain
	// burst and enforce >= 200ms refill delay across the 3 trailing tokens at 10 RPS.
	start := time.Now()
	for i := 0; i < 23; i++ {
		if err := gov.WaitRateLimit(ctx); err != nil {
			t.Fatalf("WaitRateLimit failed on iteration %d: %v", i, err)
		}
	}
	duration := time.Since(start)
	if duration < 200*time.Millisecond {
		t.Fatalf("rate limiter failed to pace past burst (23 tokens at 10 RPS / burst 20): elapsed=%v", duration)
	}
}

func TestCheckIPScope(t *testing.T) {
	_, inCidr, _ := net.ParseCIDR("203.0.113.0/24")
	gov := &BountyScopeGovernor{
		policy: BountyScopePolicy{
			DisallowPrivateIPs: true,
		},
		inScopeCIDRs: []*net.IPNet{inCidr},
	}

	// 10.0.0.1 -> private
	if err := gov.CheckIPScope(net.ParseIP("10.0.0.1")); err == nil {
		t.Errorf("Expected error for 10.0.0.1, got nil")
	}

	// 169.254.169.254 -> private
	if err := gov.CheckIPScope(net.ParseIP("169.254.169.254")); err == nil {
		t.Errorf("Expected error for 169.254.169.254, got nil")
	}

	// 203.0.113.10 -> in CIDR
	if err := gov.CheckIPScope(net.ParseIP("203.0.113.10")); err != nil {
		t.Errorf("Expected 203.0.113.10 to be allowed, got: %v", err)
	}

	// 8.8.8.8 -> not in CIDR
	if err := gov.CheckIPScope(net.ParseIP("8.8.8.8")); err == nil {
		t.Errorf("Expected error for 8.8.8.8 (not in CIDR), got nil")
	}
}

func TestBountyScopeGovernorUnlimitedRPSAndStrictDNSCIDR(t *testing.T) {
	// 1. MaxRequestsPerSec <= 0 must be unlimited (not silently clamped to 10 RPS).
	gov, err := NewBountyScopeGovernor(BountyScopePolicy{
		ProgramName:       "UnlimitedLab",
		MaxRequestsPerSec: 0,
		EnforceRateLimit:  true,
		InScopeDomains:    []string{"*.lab.local"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if gov.rateLimiter != nil {
		t.Fatal("expected nil rateLimiter when MaxRequestsPerSec <= 0")
	}
	for i := 0; i < 100; i++ {
		if err := gov.WaitRateLimit(context.Background()); err != nil {
			t.Fatalf("unexpected WaitRateLimit error in unlimited mode: %v", err)
		}
	}

	// 2. StrictDNS with empty InScopeDomains checks resolved A records against InScopeCIDRs.
	resolver := newMockDNSResolver(t, map[string][4]byte{
		"in-cidr.lab":  {203, 0, 113, 42},
		"out-cidr.lab": {198, 51, 100, 9},
	})
	govDNS, err := NewBountyScopeGovernor(BountyScopePolicy{
		ProgramName:  "StrictDNSCIDR",
		InScopeCIDRs: []string{"203.0.113.0/24"},
		StrictDNS:    true,
	})
	if err != nil {
		t.Fatal(err)
	}
	govDNS.mu.Lock()
	govDNS.resolver = resolver
	govDNS.mu.Unlock()

	if ok, reason := govDNS.ValidateTarget("https://in-cidr.lab/api"); !ok {
		t.Fatalf("expected resolved 203.0.113.42 to pass StrictDNS CIDR check, got: %s", reason)
	}
	if ok, _ := govDNS.ValidateTarget("https://out-cidr.lab/api"); ok {
		t.Fatal("expected resolved 198.51.100.9 outside InScopeCIDRs to be blocked under StrictDNS")
	}

	// 3. Target TLS defaults to InsecureSkipVerify=true (offensive default), opt-out supported.
	cli := gov.NewScopedHTTPClient()
	if tr, ok := cli.Transport.(*http.Transport); !ok || tr.TLSClientConfig == nil || !tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected offensive default InsecureSkipVerify=true")
	}
	verifyTLS := false
	_ = gov.SetPolicy(BountyScopePolicy{
		ProgramName:          "VerifiedTargetTLS",
		InScopeDomains:       []string{"*.lab.local"},
		AllowUnsafeTargetTLS: &verifyTLS,
	})
	cliStrict := gov.NewScopedHTTPClient()
	if tr := cliStrict.Transport.(*http.Transport); tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("expected AllowUnsafeTargetTLS=false to disable InsecureSkipVerify")
	}

	// 4. Bounded audit ring buffer wraps cleanly at 1000 without panic or slice drift.
	for i := 0; i < 1205; i++ {
		_, _ = gov.ValidateTarget("https://app.lab.local/item")
	}
	if got := len(gov.AuditLog()); got != maxBountyAuditEntries {
		t.Fatalf("expected circular audit buffer capped at %d, got %d", maxBountyAuditEntries, got)
	}
}
