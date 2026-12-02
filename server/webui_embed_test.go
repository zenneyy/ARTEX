//go:build embedui

package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestWebUIEmbed_ServesExportedRoutes verifies that binaries compiled with `-tags embedui`
// bundle the static Next.js export and serve core UI routes without 404s.
func TestWebUIEmbed_ServesExportedRoutes(t *testing.T) {
	s := &Server{}
	h := s.webuiHandler()

	routes := []string{
		"/",
		"/function/tasks/detail/",
		"/function/playwright/",
	}
	for _, route := range routes {
		req := httptest.NewRequest(http.MethodGet, route, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("route %s returned HTTP %d (body len %d)", route, rec.Code, rec.Body.Len())
		}
		body := rec.Body.String()
		if !strings.Contains(body, "<html") && !strings.Contains(body, "__next") {
			t.Fatalf("route %s did not return Next.js HTML payload (prefix: %q)", route, body[:min(len(body), 120)])
		}
	}
}
