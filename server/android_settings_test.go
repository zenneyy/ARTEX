package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestAndroidLabAPI_SettingsEventsPlaybookAndPlayStoreBootstrap(t *testing.T) {
	// 1. Verify Play Store URL parsing in ScanCrossDomainSurfaceHints (works without PG)
	plan := ScanCrossDomainSurfaceHints(
		"Audit the official app https://play.google.com/store/apps/details?id=at.gv.wien.app and API https://api.wien.gv.at/openapi.json",
		"",
	)
	foundPlay := false
	for _, m := range plan.MobileTargets {
		if m.Package == "at.gv.wien.app" && m.Source == "task_playstore_url" {
			foundPlay = true
			break
		}
	}
	if !foundPlay {
		t.Fatalf("expected Play Store URL to produce task_playstore_url MobileTarget, got %+v", plan.MobileTargets)
	}

	// 2. Verify WS ticket auth helper accepts /android-lab/ws endpoints
	reqWS1 := httptest.NewRequest(http.MethodGet, "/api/android-lab/ws", nil)
	reqWS2 := httptest.NewRequest(http.MethodGet, "/api/tasks/7/android-lab/ws", nil)
	if !isSSERequestPath(reqWS1) || !isSSERequestPath(reqWS2) {
		t.Fatal("expected /android-lab/ws endpoints to be recognized by isSSERequestPath for ticket auth")
	}

	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	skillDir := filepath.Join("..", "skills")
	if st, statErr := os.Stat(skillDir); statErr != nil || !st.IsDir() {
		skillDir = tempDir(t)
	}
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, skillDir, td, td)

	mgrTask, err := s.m.CreateTask("Android Lab API 测试", "Test https://play.google.com/store/apps/details?id=com.example.mobile", nil, 0, 0)
	if err != nil {
		t.Skipf("create task skipped (%v)", err)
	}
	taskID, err := strconv.ParseInt(mgrTask.ID, 10, 64)
	if err != nil {
		t.Fatalf("parse created task id %q: %v", mgrTask.ID, err)
	}
	t.Cleanup(func() {
		_ = s.m.pg.SetBool(settingAndroidLabEnabled, false)
		_ = s.m.pg.DeleteTask(taskID)
	})

	tok, err := signTestJWT(s)
	if err != nil {
		t.Fatal(err)
	}

	do := func(method, path string, body any) (int, map[string]any, string) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out, rec.Body.String()
	}

	// 3. PUT & GET /api/settings/android-lab
	code, _, raw := do(http.MethodPut, "/api/settings/android-lab", map[string]any{
		"proxy_mode": "invalid_mode",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid proxy_mode, got %d %s", code, raw)
	}
	code, _, raw = do(http.MethodPut, "/api/settings/android-lab", map[string]any{
		"snapshot_name": "../bad;rm",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid snapshot_name, got %d %s", code, raw)
	}

	code, saved, raw := do(http.MethodPut, "/api/settings/android-lab", map[string]any{
		"enabled":              true,
		"adb_socket":           "tcp:host.docker.internal:5037",
		"serial":               "emulator-5554",
		"frida_addr":           "host.docker.internal:27042",
		"frida_port":           27042,
		"proxy_mode":           "artex",
		"snapshot_name":        "clean_rooted_base",
		"allow_device_install": true,
	})
	if code != http.StatusOK {
		t.Fatalf("PUT /api/settings/android-lab failed: %d %s", code, raw)
	}
	cfgMap, _ := saved["config"].(map[string]any)
	if cfgMap["enabled"] != true || cfgMap["serial"] != "emulator-5554" {
		t.Fatalf("unexpected saved android-lab config: %v", saved)
	}

	// 4. Publish live event -> verify /api/android-lab/events and /api/tasks/{id}/android-lab/playbook
	agent.PublishAndroidLiveEvent(agent.AndroidLiveEvent{
		TaskID:       taskID,
		Kind:         "action_event",
		Phase:        "Triage",
		Title:        "Fingerprinted com.example.mobile",
		What:         "Detected Flutter + arm64-v8a libraries.",
		WhyLearnNote: "Flutter uses bundled BoringSSL in libflutter.so instead of Java TrustManager.",
		CWE:          "CWE-295",
		Command:      "adb shell pm path com.example.mobile",
		Status:       "success",
		Package:      "com.example.mobile",
	})

	code, evRes, raw := do(http.MethodGet, fmt.Sprintf("/api/android-lab/events?task_id=%d", taskID), nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/android-lab/events failed: %d %s", code, raw)
	}
	if evs, _ := evRes["events"].([]any); len(evs) == 0 {
		t.Fatalf("expected >= 1 live android event, got %v", evRes)
	}

	code, _, pbMD := do(http.MethodGet, fmt.Sprintf("/api/tasks/%d/android-lab/playbook", taskID), nil)
	if code != http.StatusOK || !strings.Contains(pbMD, "Fingerprinted com.example.mobile") || !strings.Contains(pbMD, "CWE-295") {
		t.Fatalf("unexpected playbook export: code=%d body=%s", code, pbMD)
	}

	// 5. Verify GET /api/tasks/{id}/crs includes android_lab block
	code, crsOut, raw := do(http.MethodGet, fmt.Sprintf("/api/tasks/%d/crs", taskID), nil)
	if code != http.StatusOK {
		t.Fatalf("GET /api/tasks/%d/crs failed: %d %s", taskID, code, raw)
	}
	if alMap, ok := crsOut["android_lab"].(map[string]any); !ok || alMap["serial"] != "emulator-5554" {
		t.Fatalf("expected android_lab config in CRS overview, got %v", crsOut["android_lab"])
	}
}
