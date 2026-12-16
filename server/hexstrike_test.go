package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHexStrikeStatusEndpoint(t *testing.T) {
	mockMCP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	}))
	defer mockMCP.Close()

	s := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/api/hexstrike/status?probe=1&url="+mockMCP.URL+"/health", nil)
	rec := httptest.NewRecorder()
	s.hexstrikeStatus(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d: %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if body["status"] != "ready" {
		t.Errorf("expected ready status, got %v", body["status"])
	}
	if _, ok := body["available"].([]any); !ok {
		t.Errorf("expected available to be JSON array, got %T (%v)", body["available"], body["available"])
	}
	if _, ok := body["missing"].([]any); !ok {
		t.Errorf("expected missing to be JSON array, got %T (%v)", body["missing"], body["missing"])
	}
	probe, _ := body["server_probe"].(map[string]any)
	if reach, _ := probe["reachable"].(bool); !reach {
		t.Errorf("expected loopback probe reachable=true, got %+v", probe)
	}

	// Non-loopback probe URL must be rejected by loopback_only_policy
	req2 := httptest.NewRequest(http.MethodGet, "/api/hexstrike/status?probe=1&url=http://169.254.169.254/latest", nil)
	rec2 := httptest.NewRecorder()
	s.hexstrikeStatus(rec2, req2)
	var body2 map[string]any
	_ = json.Unmarshal(rec2.Body.Bytes(), &body2)
	probe2, _ := body2["server_probe"].(map[string]any)
	if errMsg, _ := probe2["error"].(string); errMsg != "loopback_only_policy" {
		t.Errorf("expected loopback_only_policy error, got %+v", probe2)
	}
}
