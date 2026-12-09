package opsec

import "testing"

func TestIdentityProfileRotationPreservesDefaultAndHeaders(t *testing.T) {
	p0 := ActiveProfileForTarget(99, "example.com")
	if p0.UserAgent != DefaultUserAgent {
		t.Fatalf("expected default profile UA=%q, got %q", DefaultUserAgent, p0.UserAgent)
	}
	p1 := RotateTargetProfile(99, "example.com")
	if p1.ID == p0.ID || p1.UserAgent == p0.UserAgent {
		t.Fatalf("expected rotated profile to differ from default (%s)", p0.ID)
	}
	hdrs := BrowserHeadersForProfile(p1)
	if hdrs.Get("User-Agent") != p1.UserAgent {
		t.Fatalf("expected header UA=%q, got %q", p1.UserAgent, hdrs.Get("User-Agent"))
	}
	tlsCfg := TLSConfigForProfile(p1, true)
	if !tlsCfg.InsecureSkipVerify || len(tlsCfg.CipherSuites) == 0 || len(tlsCfg.NextProtos) == 0 {
		t.Fatalf("unexpected TLSConfigForProfile: %+v", tlsCfg)
	}
}
