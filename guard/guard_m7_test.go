package guard

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustParseCIDRs(t *testing.T, cidrs ...string) []*net.IPNet {
	t.Helper()
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		_, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatalf("ParseCIDR(%q): %v", c, err)
		}
		out = append(out, ipnet)
	}
	return out
}

func newMockDNSResolver(t *testing.T, hosts map[string][4]byte) *net.Resolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			req := buf[:n]
			// Parse single QNAME from offset 12
			idx := 12
			var labels []string
			for idx < len(req) {
				l := int(req[idx])
				idx++
				if l == 0 || idx+l > len(req) {
					break
				}
				labels = append(labels, string(req[idx:idx+l]))
				idx += l
			}
			qend := idx + 4
			if qend > len(req) {
				continue
			}
			qtype := uint16(req[idx])<<8 | uint16(req[idx+1])
			qname := strings.ToLower(strings.Join(labels, "."))
			resp := make([]byte, 0, n+16)
			resp = append(resp, req[0], req[1], 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
			resp = append(resp, req[12:qend]...)
			if ip4, ok := hosts[qname]; ok && qtype == 1 {
				resp[7] = 1 // ANCOUNT = 1
				resp = append(resp,
					0xc0, 0x0c, // pointer to QNAME at offset 12
					0x00, 0x01, // TYPE A
					0x00, 0x01, // CLASS IN
					0x00, 0x00, 0x00, 0x1e, // TTL 30
					0x00, 0x04, // RDLENGTH 4
					ip4[0], ip4[1], ip4[2], ip4[3],
				)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()
	addr := pc.LocalAddr().String()
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", addr)
		},
	}
}

func TestStrictDNSWithEmptyAllowedCIDRsEnforcesDomainAllowlist(t *testing.T) {
	ctx := context.Background()
	resolver := newMockDNSResolver(t, map[string][4]byte{
		"evil.attacker.org":   {93, 184, 216, 34},
		"app.example.com":     {93, 184, 216, 34},
		"cidr-only.invalid":   {203, 0, 113, 5},
		"not-in-cidr.invalid": {198, 51, 100, 5},
	})
	policy := ScopePolicy{
		AllowedDomains: []string{"*.example.com"},
		BlockedCIDRs:   mustParseCIDRs(t, "10.0.0.0/8", "127.0.0.0/8"),
		StrictDNS:      true,
		AllowedCIDRs:   nil, // empty AllowedCIDRs must still enforce AllowedDomains under StrictDNS
	}
	eng := NewScopeEngine(policy)
	eng.resolver = resolver

	// Negative control: unrelated public domain must be blocked even when StrictDNS is enabled.
	if err := eng.CheckTarget(ctx, "evil.attacker.org"); err == nil {
		t.Fatalf("expected evil.attacker.org to be rejected under StrictDNS with empty AllowedCIDRs")
	}

	// Positive control: allowlisted domain with public IP passes.
	if err := eng.CheckTarget(ctx, "app.example.com"); err != nil {
		t.Fatalf("expected app.example.com to pass scope check, got %v", err)
	}

	// Non-empty AllowedCIDRs still authorizes matching CIDR IP cleanly.
	policyCIDR := policy
	policyCIDR.AllowedCIDRs = mustParseCIDRs(t, "203.0.113.0/24")
	eng.SetPolicy(policyCIDR)
	if err := eng.CheckTarget(ctx, "cidr-only.invalid"); err != nil {
		t.Fatalf("expected matching AllowedCIDR under StrictDNS to pass, got %v", err)
	}
	if err := eng.CheckTarget(ctx, "not-in-cidr.invalid"); err == nil {
		t.Fatalf("expected non-matching IP & non-matching domain under StrictDNS to fail")
	}
}

func TestPathPolicyValidateToolCallAndPOSIXDenylistSegmentMatching(t *testing.T) {
	ws := t.TempDir()
	runDir := filepath.Join(ws, "tasks", "1")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	pp := DefaultTaskPathPolicy(ws, runDir, "", "/var/lib/artex-secrets", "")

	// Positive control: workspace file literally named "shadow" inside runDir must NOT be blocked by "/etc/shadow".
	okPayload, _ := json.Marshal(map[string]any{"repo_path": filepath.Join(runDir, "shadow")})
	if reason, blocked := pp.ValidateToolCall("patch_semantic_diff", okPayload); blocked {
		t.Fatalf("workspace file named shadow should not match /etc/shadow: %s", reason)
	}

	// Negative control: secret directory and /etc/shadow MUST be blocked.
	badPayload, _ := json.Marshal(map[string]any{"repo_path": "/var/lib/artex-secrets"})
	if _, blocked := pp.ValidateToolCall("patch_semantic_diff", badPayload); !blocked {
		t.Fatalf("expected /var/lib/artex-secrets to be blocked on patch_semantic_diff")
	}
	badOutPayload, _ := json.Marshal(map[string]any{"out_json": "/etc/shadow"})
	if _, blocked := pp.ValidateToolCall("patch_semantic_diff", badOutPayload); !blocked {
		t.Fatalf("expected /etc/shadow out_json write to be blocked on patch_semantic_diff")
	}
}
