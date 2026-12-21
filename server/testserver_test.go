package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// newTestServer builds a Server and registers Shutdown with the test cleanup stack.
func newTestServer(t *testing.T, ctx context.Context, m *Manager, skillDir, dataDir, keyDir string) *Server {
	t.Helper()
	s := New(ctx, m, skillDir, dataDir, keyDir)
	t.Cleanup(func() {
		s.Shutdown()
		agent.SetToolResolve(nil)
		agent.ToolAugment = nil
		agent.SetAndroidLabConfigResolver(nil)
	})
	return s
}

// signTestJWT issues a token aligned with the server's active token version.
func signTestJWT(s *Server) (string, error) {
	return signVersionedJWT(s.currentJWTKey(), s.currentTokenVersion())
}
