package guard

import (
	"context"
	"encoding/json"
	"net"
	"testing"

	"github.com/Autumn-27/norma/hook"
)

func parseCIDRMust(c string) *net.IPNet {
	_, ipnet, err := net.ParseCIDR(c)
	if err != nil {
		panic(err)
	}
	return ipnet
}

func TestNormalizeIP(t *testing.T) {
	tests := []struct {
		input    string
		expected string
	}{
		{"127.0.0.1", "127.0.0.1"},
		{"192.168.1.1", "192.168.1.1"},
		{"0x7f000001", "127.0.0.1"},        // DWORD hex
		{"2130706433", "127.0.0.1"},        // DWORD decimal
		{"0177.0.0.1", "127.0.0.1"},        // Octal dotted
		{"0x7f.0x0.0x0.0x1", "127.0.0.1"},  // Hex dotted
		{"::1", "::1"},                     // IPv6
		{"169.254.169.254", "169.254.169.254"},
		{"0xa9fe0001", "169.254.0.1"},      // Link local hex
	}

	for _, tt := range tests {
		ip := NormalizeIP(tt.input)
		if ip == nil {
			t.Fatalf("NormalizeIP(%q) returned nil, expected %s", tt.input, tt.expected)
		}
		if ip.String() != tt.expected {
			t.Errorf("NormalizeIP(%q) = %s; want %s", tt.input, ip.String(), tt.expected)
		}
	}
}

func TestScopeEngine_DirectIP_And_CIDR(t *testing.T) {
	policy := ScopePolicy{
		Name: "TestScope",
		AllowedCIDRs: []*net.IPNet{
			parseCIDRMust("10.0.0.0/8"),
			parseCIDRMust("192.168.1.0/24"),
		},
		BlockedCIDRs: DefaultBlockedCIDRs(),
	}

	engine := NewScopeEngine(policy)
	ctx := context.Background()

	// In scope
	if err := engine.CheckTarget(ctx, "10.1.2.3"); err != nil {
		t.Errorf("Expected 10.1.2.3 to be allowed, got error: %v", err)
	}
	if err := engine.CheckTarget(ctx, "192.168.1.50"); err != nil {
		t.Errorf("Expected 192.168.1.50 to be allowed, got error: %v", err)
	}

	// Out of scope IP
	if err := engine.CheckTarget(ctx, "8.8.8.8"); err == nil {
		t.Errorf("Expected 8.8.8.8 to be rejected (out of scope)")
	}

	// Explicit blocked CIDR: Cloud metadata
	if err := engine.CheckTarget(ctx, "169.254.169.254"); err == nil {
		t.Errorf("Expected 169.254.169.254 (metadata) to be blocked")
	}

	// Obfuscated metadata bypass attempt: 0xa9fea9fe
	if err := engine.CheckTarget(ctx, "0xa9fea9fe"); err == nil {
		t.Errorf("Expected hex DWORD metadata 0xa9fea9fe to be blocked")
	}
}

func TestScopeEngine_DomainMatching(t *testing.T) {
	policy := ScopePolicy{
		Name: "DomainScope",
		AllowedDomains: []string{
			"target.local",
			"*.corp.local",
		},
		StrictDNS: false, // Don't require DNS lookup for offline test
	}

	engine := NewScopeEngine(policy)
	ctx := context.Background()

	// Exact domain match
	if err := engine.CheckTarget(ctx, "target.local"); err != nil {
		t.Errorf("target.local should be allowed: %v", err)
	}
	if err := engine.CheckTarget(ctx, "http://target.local/admin"); err != nil {
		t.Errorf("http://target.local/admin should be allowed: %v", err)
	}

	// Wildcard subdomain match
	if err := engine.CheckTarget(ctx, "api.corp.local"); err != nil {
		t.Errorf("api.corp.local should be allowed: %v", err)
	}
	if err := engine.CheckTarget(ctx, "dev.api.corp.local"); err != nil {
		t.Errorf("nested subdomain dev.api.corp.local should be allowed: %v", err)
	}

	// Unauthorized domain
	if err := engine.CheckTarget(ctx, "evil.com"); err == nil {
		t.Errorf("evil.com should be rejected")
	}
	if err := engine.CheckTarget(ctx, "target.local.attacker.com"); err == nil {
		t.Errorf("target.local.attacker.com should be rejected")
	}
}

func TestExtractTargets_FromCommandLine(t *testing.T) {
	cmd := "curl -s -X POST https://api.corp.local:8443/v1/auth -d 'user=admin' && nmap -sV -p 80,443 10.0.0.5"
	targets := ExtractFromCommandLine(cmd)

	foundHost := false
	foundIP := false

	for _, tg := range targets {
		if tg.Host == "api.corp.local" && tg.Port == 8443 {
			foundHost = true
		}
		if tg.Host == "10.0.0.5" {
			foundIP = true
		}
	}

	if !foundHost {
		t.Errorf("ExtractFromCommandLine failed to find api.corp.local:8443 in command: %s", cmd)
	}
	if !foundIP {
		t.Errorf("ExtractFromCommandLine failed to find 10.0.0.5 in command: %s", cmd)
	}
}

func TestGuard_PreToolUse_ScopeInterception(t *testing.T) {
	policy := ScopePolicy{
		Name: "StrictGuardScope",
		AllowedCIDRs: []*net.IPNet{
			parseCIDRMust("10.10.10.0/24"),
		},
		AllowedDomains: []string{
			"authorized.target",
		},
		StrictDNS: false,
	}

	se := NewScopeEngine(policy)
	g := NewWithScope(nil, se)

	ctx := context.Background()

	// 1. In-scope tool call -> should be allowed
	allowedIn, _ := json.Marshal(map[string]string{
		"command": "curl http://authorized.target/index.html",
	})
	resAllowed := g.preToolUse(ctx, hook.Event{
		ToolName: "Bash",
		Input:    allowedIn,
	})
	if resAllowed.Decision == "block" {
		t.Errorf("Expected in-scope target to be allowed, but blocked: %s", resAllowed.Message)
	}

	// 2. Out-of-scope domain -> must be blocked
	blockedDomainIn, _ := json.Marshal(map[string]string{
		"command": "curl http://unauthorized-evil.com/leak",
	})
	resBlockedDomain := g.preToolUse(ctx, hook.Event{
		ToolName: "Bash",
		Input:    blockedDomainIn,
	})
	if resBlockedDomain.Decision != "block" {
		t.Errorf("Expected out-of-scope domain to be blocked by Guard!")
	}

	// 3. Out-of-scope IP -> must be blocked
	blockedIPIn, _ := json.Marshal(map[string]string{
		"command": "nmap 192.168.1.1",
	})
	resBlockedIP := g.preToolUse(ctx, hook.Event{
		ToolName: "Bash",
		Input:    blockedIPIn,
	})
	if resBlockedIP.Decision != "block" {
		t.Errorf("Expected out-of-scope IP to be blocked by Guard!")
	}

	// 4. Metadata SSRF attempt -> must be blocked
	metadataIn, _ := json.Marshal(map[string]string{
		"command": "curl http://169.254.169.254/latest/meta-data/",
	})
	resMetadata := g.preToolUse(ctx, hook.Event{
		ToolName: "Bash",
		Input:    metadataIn,
	})
	if resMetadata.Decision != "block" {
		t.Errorf("Expected cloud metadata IP to be blocked by Guard!")
	}
}
