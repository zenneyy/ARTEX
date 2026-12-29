package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestVulnIntelAPI_DefaultsAndValidation(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("manager unavailable (%v) - skipping", err)
	}
	s := &Server{m: m}

	// Empty DB / uninitialized store returns clean 503 on read-only lookup endpoints and 400 on missing query params when initialized
	rec := httptest.NewRecorder()
	s.vulnintelRecent(rec, httptest.NewRequest(http.MethodGet, "/api/vulnintel/recent", nil))
	if m.pg == nil {
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("expected 503 without pg, got %d", rec.Code)
		}
		return
	}

	cfg := s.vulnintelConfigForWrite()
	if !cfg.PocEnabled || !cfg.EPSSEnabled || !cfg.FastLaneEnabled || cfg.FastLaneMinutes != 30 || cfg.FastLaneWindowDays != 7 {
		t.Fatalf("unexpected vulnintel defaults: %+v", cfg)
	}

	saveRec := httptest.NewRecorder()
	saveReq := httptest.NewRequest(http.MethodPut, "/api/vulnintel/config", strings.NewReader(`{"fast_lane_enabled":false,"fast_lane_interval_minutes":15,"fast_lane_window_days":10}`))
	s.vulnintelSaveConfig(saveRec, saveReq)
	if saveRec.Code != http.StatusOK {
		t.Fatalf("save config status=%d body=%s", saveRec.Code, saveRec.Body.String())
	}
	cfg2 := s.vulnintelConfigForWrite()
	if cfg2.FastLaneEnabled || cfg2.FastLaneMinutes != 15 || cfg2.FastLaneWindowDays != 10 {
		t.Fatalf("fast-lane config did not persist: %+v", cfg2)
	}

	// Restore defaults cleanly so shared PG test DB stays clean
	recReset := httptest.NewRecorder()
	s.vulnintelSaveConfig(recReset, httptest.NewRequest(http.MethodPut, "/api/vulnintel/config", strings.NewReader(`{"fast_lane_enabled":true,"fast_lane_interval_minutes":30,"fast_lane_window_days":7}`)))

	searchRec := httptest.NewRecorder()
	s.vulnintelSearch(searchRec, httptest.NewRequest(http.MethodGet, "/api/vulnintel/search", nil))
	if m.vulnintel == nil && searchRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when vulnintel nil, got %d", searchRec.Code)
	}
	if m.vulnintel != nil && searchRec.Code != http.StatusBadRequest {
		var out map[string]any
		_ = json.Unmarshal(searchRec.Body.Bytes(), &out)
		t.Fatalf("expected 400 for empty product, got %d (%v)", searchRec.Code, out)
	}
}

func TestVulnIntelMaskingPreservesSecrets(t *testing.T) {
	if !isMaskedSecretInput("****") || !isMaskedSecretInput("••••••••abcd") {
		t.Fatal("expected **** and ••••••••abcd recognized as masked secrets")
	}
	if isMaskedSecretInput("ghp_real_token_12345") {
		t.Fatal("did not expect real token treated as masked")
	}
	if !isMaskedProxyInput("http://***@127.0.0.1:8888") {
		t.Fatal("expected http://***@127.0.0.1:8888 recognized as masked proxy")
	}
	if isMaskedProxyInput("http://user:pass@127.0.0.1:8888") {
		t.Fatal("did not expect real proxy creds treated as masked")
	}
}
