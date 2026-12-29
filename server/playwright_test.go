package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
)

func TestSanitizePWProfileName(t *testing.T) {
	valid := []string{"target-admin", "prod_v1.2", "staging.json"}
	for _, v := range valid {
		clean, ok := sanitizePWProfileName(v)
		if !ok || clean == "" || strings.Contains(clean, "..") {
			t.Errorf("expected %q to sanitize cleanly, got (%q, %v)", v, clean, ok)
		}
	}

	invalid := []string{"", "../etc/passwd", "a/b", `a\b`, ".json", "bad name"}
	for _, iv := range invalid {
		if _, ok := sanitizePWProfileName(iv); ok {
			t.Errorf("expected %q to be rejected", iv)
		}
	}
}

func TestPlaywrightStateHandlers_ImportListInspectDelete(t *testing.T) {
	tmpDir := t.TempDir()
	oldWd, _ := os.Getwd()
	_ = os.Chdir(tmpDir)
	t.Cleanup(func() { _ = os.Chdir(oldWd) })

	s := &Server{
		m:        &Manager{dir: tmpDir},
		skillDir: filepath.Join(oldWd, "skills"),
	}

	// 1. Reject traversal
	reqBad := httptest.NewRequest(http.MethodPost, "/api/playwright/states", strings.NewReader(`{
		"name": "../escape",
		"url": "https://app.target.local",
		"cookie_header": "sid=123"
	}`))
	recBad := httptest.NewRecorder()
	s.pwImportState(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on traversal name, got %d (%s)", recBad.Code, recBad.Body.String())
	}

	// 2. Import raw Cookie header with JWT value
	jwtSample := "eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyIjoiYWRtaW4ifQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	impBody, _ := json.Marshal(map[string]any{
		"name":          "target-admin",
		"url":           "https://app.target.local/dashboard",
		"cookie_header": "session=" + jwtSample + "; csrf=tok99",
	})
	reqImp := httptest.NewRequest(http.MethodPost, "/api/playwright/states", bytes.NewReader(impBody))
	recImp := httptest.NewRecorder()
	s.pwImportState(recImp, reqImp)
	if recImp.Code != http.StatusOK {
		t.Fatalf("expected 200 on valid cookie import, got %d (%s)", recImp.Code, recImp.Body.String())
	}

	var impResp struct {
		OK    bool             `json:"ok"`
		State pwSavedStateMeta `json:"state"`
	}
	if err := json.Unmarshal(recImp.Body.Bytes(), &impResp); err != nil {
		t.Fatalf("unmarshal import response: %v", err)
	}
	if !impResp.OK || impResp.State.CookieCount != 2 || len(impResp.State.JWTs) != 1 {
		t.Fatalf("unexpected imported state meta: %+v", impResp)
	}
	if !strings.Contains(impResp.State.CookieHeader, "csrf=tok99") {
		t.Errorf("cookie header missing csrf=tok99: %q", impResp.State.CookieHeader)
	}

	// Verify mirrored into .artex_build/auth_states/
	mirrored := filepath.Join(tmpDir, ".artex_build", "auth_states", "target-admin.json")
	if _, err := os.Stat(mirrored); err != nil {
		t.Errorf("expected mirrored auth state at %s: %v", mirrored, err)
	}

	// 3. List sessions & saved states
	reqList := httptest.NewRequest(http.MethodGet, "/api/playwright/sessions", nil)
	recList := httptest.NewRecorder()
	s.pwListSessions(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200 on list, got %d", recList.Code)
	}
	var listResp struct {
		Sessions    []*pwSession       `json:"sessions"`
		SavedStates []pwSavedStateMeta `json:"saved_states"`
	}
	_ = json.Unmarshal(recList.Body.Bytes(), &listResp)
	if len(listResp.SavedStates) != 1 || listResp.SavedStates[0].Name != "target-admin" {
		t.Fatalf("unexpected saved states list: %+v", listResp.SavedStates)
	}

	// 4. Inspect single saved state
	reqGet := httptest.NewRequest(http.MethodGet, "/api/playwright/states/target-admin", nil)
	reqGet.SetPathValue("name", "target-admin")
	recGet := httptest.NewRecorder()
	s.pwGetState(recGet, reqGet)
	if recGet.Code != http.StatusOK || !strings.Contains(recGet.Body.String(), "tok99") {
		t.Fatalf("unexpected pwGetState response: %d %s", recGet.Code, recGet.Body.String())
	}

	// 5. Delete saved state
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/playwright/states/target-admin", nil)
	reqDel.SetPathValue("name", "target-admin")
	recDel := httptest.NewRecorder()
	s.pwDeleteState(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete, got %d", recDel.Code)
	}
	if _, err := os.Stat(mirrored); !os.IsNotExist(err) {
		t.Errorf("expected mirrored state file to be removed on delete")
	}
}

func TestSummarizeStorageStateFile(t *testing.T) {
	tmpDir := t.TempDir()
	fp := filepath.Join(tmpDir, "sso.json")
	payload := `{
		"cookies": [{"name": "auth", "value": "val1", "domain": ".portal.local", "path": "/"}],
		"origins": [{"origin": "https://portal.local", "localStorage": [{"name": "token", "value": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}]}]
	}`
	if err := os.WriteFile(fp, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	meta := summarizeStorageStateFile("sso", fp, "playwright_sessions/sso.json", time.Now())
	if meta.CookieCount != 1 || meta.OriginCount != 1 || len(meta.JWTs) != 1 {
		t.Fatalf("unexpected summary: %+v", meta)
	}
	if len(meta.Domains) != 1 || meta.Domains[0] != "portal.local" {
		t.Errorf("unexpected deduplicated domains: %+v", meta.Domains)
	}
}

func TestPWActionLogAndMasking(t *testing.T) {
	sess := &pwSession{ID: "pw-test1", Name: "login"}
	s := &Server{m: &Manager{dir: t.TempDir()}}
	s.pwManager().sessions[sess.ID] = sess

	detailType := formatPWActionDetail(map[string]any{"cmd": "type", "text": "SuperSecretPass123!"})
	if strings.Contains(detailType, "SuperSecretPass123!") || detailType != "[typed 19 chars]" {
		t.Fatalf("expected password masking on type action, got %q", detailType)
	}

	sess.mu.Lock()
	for i := 0; i < maxPWActions+15; i++ {
		sess.recordActionLocked("click", "click (10, 20)", "https://target.local/login", 12*time.Millisecond, true, "")
	}
	sess.mu.Unlock()

	dto := sess.dto()
	if len(dto.Actions) != maxPWActions {
		t.Fatalf("expected ring buffer cap %d, got %d", maxPWActions, len(dto.Actions))
	}
	if dto.Actions[0].Seq != 16 || dto.Actions[len(dto.Actions)-1].Seq != maxPWActions+15 {
		t.Errorf("unexpected action sequence bounds: first=%d last=%d", dto.Actions[0].Seq, dto.Actions[len(dto.Actions)-1].Seq)
	}

	reqClr := httptest.NewRequest(http.MethodDelete, "/api/playwright/sessions/pw-test1/actions", nil)
	reqClr.SetPathValue("id", sess.ID)
	recClr := httptest.NewRecorder()
	s.pwClearActions(recClr, reqClr)
	if recClr.Code != http.StatusOK {
		t.Fatalf("expected 200 clearing actions, got %d", recClr.Code)
	}
	if len(sess.dto().Actions) != 0 {
		t.Errorf("expected 0 actions after clear, got %d", len(sess.dto().Actions))
	}
}

func TestPWAllowInternalTargetsConfig(t *testing.T) {
	prev := config.Snapshot().InternalTargets
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.InternalTargets = prev
		})
	})
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "")
	t.Setenv("ARTEX_ALLOW_PRIVATE_LAB", "")

	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.InternalTargets = false
	})
	if pwAllowInternalTargets() {
		t.Fatal("expected pwAllowInternalTargets=false when config and env are off")
	}

	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.InternalTargets = true
	})
	if !pwAllowInternalTargets() {
		t.Fatal("expected pwAllowInternalTargets=true when config AllowInternalTargets is true")
	}
}
