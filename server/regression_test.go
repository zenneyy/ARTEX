package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/config"
)

func TestParseRawHTTPRequest(t *testing.T) {
	raw := "POST /api/x?y=1 HTTP/1.1\r\nHost: example.com\r\nCookie: a=b\r\nContent-Type: application/json\r\n\r\n{\"k\":1}"
	method, target, headers, body := parseRawHTTPRequest(raw)
	if method != "POST" || target != "/api/x?y=1" {
		t.Fatalf("line = %s %s", method, target)
	}
	if headers.Get("Host") != "example.com" || headers.Get("Cookie") != "a=b" {
		t.Fatalf("headers = %+v", headers)
	}
	if strings.TrimSpace(body) != `{"k":1}` {
		t.Fatalf("body = %q", body)
	}
}

func TestSafeReplayMethod(t *testing.T) {
	for _, m := range []string{"GET", "HEAD", "", "OPTIONS"} {
		if !safeReplayMethod(m) {
			t.Errorf("%q should be safe", m)
		}
	}
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if safeReplayMethod(m) {
			t.Errorf("%q must require allow_write", m)
		}
	}
}

func TestRegressionReplaySSRFBlocked(t *testing.T) {
	prev := config.Snapshot().InternalTargets
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.InternalTargets = prev
		})
	})
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.InternalTargets = false
	})

	s := &Server{}
	_, _, err := s.replayRawRequest(context.Background(), "http://127.0.0.1:8080/admin", "GET /admin HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n")
	if err == nil || !strings.Contains(err.Error(), "SSRF") {
		t.Fatalf("expected SSRF error replaying private target with AllowInternalTargets=false, got %v", err)
	}
}
