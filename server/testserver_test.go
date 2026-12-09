package server

import (
	"context"
	"testing"
)

// newTestServer builds a Server and registers Shutdown with the test cleanup stack.
func newTestServer(t *testing.T, ctx context.Context, m *Manager, skillDir, dataDir, keyDir string) *Server {
	t.Helper()
	s := New(ctx, m, skillDir, dataDir, keyDir)
	t.Cleanup(s.Shutdown)
	return s
}

// signTestJWT issues a token aligned with the server's active token version.
func signTestJWT(s *Server) (string, error) {
	return signVersionedJWT(s.currentJWTKey(), s.currentTokenVersion())
}
