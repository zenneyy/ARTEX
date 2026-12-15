package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestP0P2_MCPConfigSecurityAndAuthCSRF(t *testing.T) {
	ctx := context.Background()

	// 1. validateMCPServerConfig blocks dangerous stdio env & flags
	for _, tc := range []struct {
		name string
		srv  db.MCPServer
	}{
		{
			name: "ld_preload_env",
			srv:  db.MCPServer{Transport: "stdio", Command: "python3", Args: json.RawMessage(`["-m","http.server"]`), Env: json.RawMessage(`{"LD_PRELOAD":"/tmp/evil.so"}`)},
		},
		{
			name: "node_options_env",
			srv:  db.MCPServer{Transport: "stdio", Command: "npx", Args: json.RawMessage(`["-y","@playwright/mcp"]`), Env: json.RawMessage(`{"NODE_OPTIONS":"--require /tmp/evil.js"}`)},
		},
		{
			name: "node_require_flag",
			srv:  db.MCPServer{Transport: "stdio", Command: "node", Args: json.RawMessage(`["--require","/tmp/evil.js","server.js"]`)},
		},
		{
			name: "docker_host_net",
			srv:  db.MCPServer{Transport: "stdio", Command: "docker", Args: json.RawMessage(`["run","--net=host","alpine"]`)},
		},
	} {
		if err := validateMCPServerConfig(ctx, &tc.srv, ""); err == nil {
			t.Fatalf("%s: expected validateMCPServerConfig to block dangerous MCP config", tc.name)
		}
	}

	okMCP := db.MCPServer{Transport: "stdio", Command: "npx", Args: json.RawMessage(`["-y","@playwright/mcp"]`)}
	if err := validateMCPServerConfig(ctx, &okMCP, ""); err != nil {
		t.Fatalf("expected valid npx MCP config to pass, got: %v", err)
	}

	// 2. CSRF protection runs BEFORE /api/auth/ exemption (blocks cross-site POST /api/auth/logout and /sse-ticket)
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	s := &Server{
		m:          m,
		jwtKey:     []byte("0123456789abcdef0123456789abcdef"),
		listenAddr: "127.0.0.1:8787",
	}
	s.tokenVer.Store(1)
	handler := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, ep := range []string{"/api/auth/logout", "/api/auth/sse-ticket"} {
		req := httptest.NewRequest(http.MethodPost, ep, strings.NewReader(`{}`))
		req.Host = "127.0.0.1:8787"
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		req.AddCookie(&http.Cookie{Name: "artex_session", Value: "dummy"})
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: expected 403 CSRF rejection for cross-site browser POST, got %d (%s)", ep, rec.Code, rec.Body.String())
		}
	}
}
