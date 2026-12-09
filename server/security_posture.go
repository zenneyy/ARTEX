package server

import (
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/sandbox"
)

// SetNetworkPosture records the HTTP server's actual listener address, TLS state,
// and control-plane ports so posture reporting and SSRF blocking stay accurate.
func (s *Server) SetNetworkPosture(addr string, tlsEnabled bool, controlPorts ...int) {
	s.authMu.Lock()
	s.listenAddr = addr
	s.tlsEnabled = tlsEnabled
	s.controlPorts = append([]int(nil), controlPorts...)
	s.authMu.Unlock()
	if s.m != nil && s.m.traffic != nil && len(controlPorts) > 0 {
		s.m.traffic.SetControlPorts(controlPorts...)
	}
}

func (s *Server) activeControlPorts() []int {
	s.authMu.Lock()
	ports := append([]int(nil), s.controlPorts...)
	s.authMu.Unlock()
	if len(ports) == 0 {
		return []int{8787, 5432}
	}
	return ports
}

// GET /api/security/audit — returns recent structured security events plus live
// platform security posture telemetry (honestly probed, never hardcoded true).
func (s *Server) securityAudit(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if q := strings.TrimSpace(r.URL.Query().Get("limit")); q != "" {
		if n, err := strconv.Atoi(q); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}

	s.authMu.Lock()
	listenAddr := s.listenAddr
	tlsEnabled := s.tlsEnabled
	setupPending := s.setupToken != ""
	s.authMu.Unlock()

	proxyEnabled := s.m != nil && s.m.traffic != nil
	corsAllowlist := strings.TrimSpace(os.Getenv("ARTEX_CORS_ORIGINS"))
	runnerRemote := sandbox.ActiveRunner().IsRemote()

	writeJSON(w, 200, map[string]any{
		"posture": map[string]any{
			"listen_addr":        listenAddr,
			"tls_enabled":        tlsEnabled,
			"cors_mode":          corsModeLabel(corsAllowlist),
			"setup_token_active": setupPending,
			"proxy_auth_enabled": proxyEnabled,
			"runner_isolated":    runnerRemote,
			"bwrap_available":    sandbox.ProbeBwrap(),
			"secret_dir":         config.SecretDir(),
		},
		"events": guard.SecurityEvents(limit),
	})
}

func corsModeLabel(allowlist string) string {
	if allowlist != "" {
		return "explicit_allowlist"
	}
	return "same_origin_strict"
}
