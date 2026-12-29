package native

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
)

func TestParseListenerConfigAndRuntimeFallback(t *testing.T) {
	prev := config.Snapshot().Config.C2
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.C2 = prev
		})
	})
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.C2 = config.C2Config{
			DefaultPollSeconds:     12,
			DefaultJitterPct:       15,
			SessionIdleTTLMin:      20,
			MaxSessions:            250,
			MaxOutputBytes:         1 << 20,
			TasksPerPoll:           9,
			AutoApproveLabSessions: true,
		}
	})

	def := ParseListenerConfig(nil)
	if def.PollSeconds != 12 || def.JitterPct != 15 || def.EffectiveIdleTTL() != 20*time.Minute ||
		def.MaxSessions != 250 || def.MaxOutputBytes != 1<<20 || def.TasksPerPoll != 9 || !def.AutoApprove() {
		t.Fatalf("unexpected defaults from config.C2: %+v", def)
	}

	raw := json.RawMessage(`{
		"PollSeconds": 30,
		"JitterPct": 40,
		"SessionIdleTTL": 90,
		"MaxSessions": 50,
		"MaxOutputBytes": 262144,
		"TasksPerPoll": 3,
		"ProxyURL": "socks5h://127.0.0.1:1080",
		"InsecureTLS": true,
		"AutoApproveLabSessions": false,
		"RegisterURI": "/api/reg",
		"PollURI": "/api/poll",
		"ResultURI": "/api/res",
		"SignHeader": "X-Custom-Sign",
		"SessionCookie": "sid_cookie",
		"EnvelopeField": "payload",
		"Headers": {"User-Agent": "Mozilla/5.0"}
	}`)
	ov := ParseListenerConfig(raw)
	if ov.PollSeconds != 30 || ov.JitterPct != 40 || ov.EffectiveIdleTTL() != 90*time.Second ||
		ov.MaxSessions != 50 || ov.MaxOutputBytes != 262144 || ov.TasksPerPoll != 3 ||
		ov.ProxyURL != "socks5h://127.0.0.1:1080" || !ov.InsecureTLS || ov.AutoApprove() ||
		ov.RegisterURI != "/api/reg" || ov.PollURI != "/api/poll" || ov.ResultURI != "/api/res" ||
		ov.SignHeader != "X-Custom-Sign" || ov.SessionCookie != "sid_cookie" || ov.EnvelopeField != "payload" ||
		ov.Headers["User-Agent"] != "Mozilla/5.0" {
		t.Fatalf("unexpected overridden ListenerConfig: %+v", ov)
	}
}

func TestTruncateUTF8BytesAndStatusValidation(t *testing.T) {
	// "你好世界" is 12 bytes (3 bytes each). Cutting at 7 bytes must back off to 6 bytes.
	out, truncated := truncateUTF8Bytes("你好世界", 7)
	if !truncated || out != "你好" || !utf8.ValidString(out) {
		t.Fatalf("unexpected utf8 truncation: out=%q truncated=%v", out, truncated)
	}
	if out2, trunc2 := truncateUTF8Bytes("abc", 10); trunc2 || out2 != "abc" {
		t.Fatalf("unexpected no-op truncation: out=%q trunc=%v", out2, trunc2)
	}

	cases := []struct {
		in   string
		want string
		ok   bool
	}{
		{"", "done", true},
		{"done", "done", true},
		{"DONE", "done", true},
		{"failed", "failed", true},
		{"error", "failed", true},
		{"pending", "", false},
		{"running", "", false},
		{"bogus", "", false},
	}
	for _, tc := range cases {
		got, ok := normalizeResultStatus(tc.in)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("normalizeResultStatus(%q) = (%q, %v), want (%q, %v)", tc.in, got, ok, tc.want, tc.ok)
		}
	}
}

func TestApproveSessionEnforcesIdleTTL(t *testing.T) {
	m := New(nil, nil)
	m.sessions["expired-sid"] = &sessionState{
		DBID:       42,
		ListenerID: 1,
		Key:        make([]byte, 32),
		LastSeen:   time.Now().Add(-5 * time.Minute),
		IdleTTL:    time.Minute,
		approved:   false,
	}
	err := m.ApproveSession(t.Context(), 42)
	if err == nil || !strings.Contains(err.Error(), "TTL") {
		t.Fatalf("expected TTL error for expired pending session, got %v", err)
	}
	m.mu.Lock()
	_, stillPresent := m.sessions["expired-sid"]
	m.mu.Unlock()
	if stillPresent {
		t.Fatal("expired session should be evicted from memory on ApproveSession")
	}
}

func TestBuildListenerTLSConfigAndEnvelopeHelpers(t *testing.T) {
	// Partial PEM pair must error.
	if _, err := buildListenerTLSConfig(&db.C2Listener{Kind: "https"}, ListenerConfig{TLSCertPEM: "only-cert"}); err == nil {
		t.Fatal("expected error when only TLSCertPEM is set")
	}
	// Auto-generated ephemeral self-signed cert for kind=="https".
	tlsCfg, err := buildListenerTLSConfig(&db.C2Listener{
		Kind:     "https",
		BindHost: "127.0.0.1",
		BaseURL:  "https://127.0.0.1:8443",
	}, ListenerConfig{})
	if err != nil || tlsCfg == nil || len(tlsCfg.Certificates) != 1 || tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected valid ephemeral TLS config, got cfg=%+v err=%v", tlsCfg, err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/poll?sid=query-sid", nil)
	req.AddCookie(&http.Cookie{Name: "c2_sid", Value: "cookie-sid"})
	if got := extractSID(req, ListenerConfig{SessionCookie: "c2_sid"}); got != "cookie-sid" {
		t.Fatalf("expected cookie sid, got %q", got)
	}
	if got := extractSID(req, ListenerConfig{}); got != "query-sid" {
		t.Fatalf("expected query sid, got %q", got)
	}

	sealed, ok := extractEnvelopeField([]byte(`{"blob":"abc123"}`), "blob")
	if !ok || sealed != "abc123" {
		t.Fatalf("expected custom envelope field, got %q ok=%v", sealed, ok)
	}
}
