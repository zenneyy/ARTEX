package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"image"
	"image/jpeg"
	"io"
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

	// 6. Verify validation & physical-device snapshot guardrails on discover / pair / sync / snapshot
	code, _, raw = do(http.MethodPost, "/api/settings/android-lab/pair", map[string]any{
		"pair_addr": "badaddr;rm",
		"code":      "123456",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid pair_addr, got %d %s", code, raw)
	}
	code, _, raw = do(http.MethodPut, "/api/settings/android-lab", map[string]any{
		"device_mode": "physical_wifi",
		"device_kind": "physical",
		"serial":      "192.168.1.50:5555",
		"wifi_addr":   "192.168.1.50:5555",
	})
	if code != http.StatusOK {
		t.Fatalf("PUT physical_wifi config failed: %d %s", code, raw)
	}
	code, _, raw = do(http.MethodPost, "/api/settings/android-lab/snapshot", map[string]any{
		"action": "load",
		"name":   "clean_rooted_base",
	})
	if code != http.StatusBadRequest {
		t.Fatalf("expected 400 when attempting emulator snapshot on physical device, got %d %s", code, raw)
	}
	code, snapListOut, raw := do(http.MethodPost, "/api/settings/android-lab/snapshot", map[string]any{
		"action": "list",
	})
	if code != http.StatusOK || snapListOut["snapshots_supported"] != false {
		t.Fatalf("expected snapshots_supported=false on physical list, got %d %s", code, raw)
	}
}

func TestAndroidLab_ParseADBDevicesAndSyncWithMockBinaries(t *testing.T) {
	parsed := parseADBDevicesLong(strings.Join([]string{
		"List of devices attached",
		"emulator-5554          device product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64xa transport_id:1",
		"192.168.1.77:5555      device product:panther model:Pixel_7 device:panther transport_id:2",
		"2A141FDH200123         device usb:1-2 product:panther model:Pixel_7 device:panther transport_id:3",
	}, "\n"), "tcp:host.docker.internal:5037")
	if len(parsed) != 3 {
		t.Fatalf("expected 3 parsed devices, got %d (%+v)", len(parsed), parsed)
	}
	if !parsed[0].IsEmulator || parsed[0].DeviceKind != "avd" {
		t.Fatalf("expected emulator-5554 as avd, got %+v", parsed[0])
	}
	if parsed[1].IsEmulator || parsed[1].Transport != "tcp" || parsed[1].DeviceKind != "physical" {
		t.Fatalf("expected Wi-Fi device as physical tcp, got %+v", parsed[1])
	}
	if parsed[2].IsEmulator || parsed[2].Transport != "usb" || parsed[2].DeviceKind != "physical" {
		t.Fatalf("expected USB device as physical usb, got %+v", parsed[2])
	}

	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	// Stage fake adb & frida-ps scripts in temp PATH to exercise full discover -> pair -> sync flow.
	binDir := tempDir(t)
	fakeADB := filepath.Join(binDir, "adb")
	fakeFrida := filepath.Join(binDir, "frida-ps")
	adbScript := `#!/usr/bin/env bash
set -e
args="$*"
case "$args" in
  *"devices -l"*)
    printf "List of devices attached\n192.168.1.77:5555 device product:panther model:Pixel_7 device:panther transport_id:2\n"
    ;;
  *"get-state"*)
    printf "device\n"
    ;;
  *"pair "*)
    printf "Successfully paired to 192.168.1.77:37123\n"
    ;;
  *"connect "*)
    printf "connected to 192.168.1.77:5555\n"
    ;;
  *"getprop ro.product.model"*)
    printf "Pixel 7\n"
    ;;
  *"getprop ro.build.version.sdk"*)
    printf "34\n"
    ;;
  *"getprop ro.build.version.release"*)
    printf "14\n"
    ;;
  *"getprop ro.product.cpu.abilist"*)
    printf "arm64-v8a,armeabi-v7a,armeabi\n"
    ;;
  *"getprop ro.kernel.qemu"*)
    printf "\n"
    ;;
  *"su -c id"*)
    printf "uid=0(root) gid=0(root) groups=0(root)\n"
    ;;
  *"pm path com.android.vending"*)
    printf "package:/product/priv-app/Phonesky/Phonesky.apk\n"
    ;;
  *"cacerts"*)
    printf "128\n"
    ;;
  *)
    exit 0
    ;;
esac
`
	fridaScript := `#!/usr/bin/env bash
printf " PID  Name\n1234  com.example.target\n"
`
	if err := os.WriteFile(fakeADB, []byte(adbScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeFrida, []byte(fridaScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_DISABLE_BWRAP", "1")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)
	t.Cleanup(func() {
		_ = s.m.pg.SetBool(settingAndroidLabEnabled, false)
		_ = s.m.pg.SetSetting(settingAndroidLabDeviceMode, "auto")
		_ = s.m.pg.SetSetting(settingAndroidLabDeviceKind, "")
		_ = s.m.pg.SetSetting(settingAndroidLabSerial, "")
		_ = s.m.pg.SetSetting(settingAndroidLabWifiAddr, "")
		_ = s.m.pg.SetSetting(settingAndroidLabADBSocket, "")
		_ = s.m.pg.SetSetting(settingAndroidLabFridaAddr, "")
	})

	tok, err := signTestJWT(s)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) (int, map[string]any, string) {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out, rec.Body.String()
	}

	code, syncRes, raw := do(http.MethodPost, "/api/settings/android-lab/sync", map[string]any{
		"device_mode": "physical_wifi",
		"wifi_addr":   "192.168.1.77:5555",
		"proxy_mode":  "artex",
	})
	if code != http.StatusOK || syncRes["ok"] != true {
		t.Fatalf("syncAndroidLab failed: %d %s", code, raw)
	}
	cfgMap, _ := syncRes["config"].(map[string]any)
	probeMap, _ := syncRes["probe"].(map[string]any)
	if cfgMap["device_kind"] != "physical" || cfgMap["serial"] != "192.168.1.77:5555" || cfgMap["frida_addr"] != "192.168.1.77:27042" {
		t.Fatalf("unexpected synced physical config: %+v", cfgMap)
	}
	if probeMap["root_ok"] != true || probeMap["frida_ok"] != true || probeMap["snapshots_supported"] != false {
		t.Fatalf("unexpected synced physical probe: %+v", probeMap)
	}
}

func TestAndroidLab_SyncModeSwitchBetweenAVDUSBAndWifi(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })

	binDir := tempDir(t)
	fakeADB := filepath.Join(binDir, "adb")
	fakeFrida := filepath.Join(binDir, "frida-ps")
	adbScript := `#!/usr/bin/env bash
set -e
args="$*"
case "$args" in
  *"devices -l"*)
    printf "List of devices attached\nemulator-5554          device product:sdk_gphone64_x86_64 model:sdk_gphone64_x86_64 device:emu64xa transport_id:1\n2A141FDH200123         device usb:1-2 product:panther model:Pixel_7 device:panther transport_id:2\n192.168.1.77:5555      device product:panther model:Pixel_7_WiFi device:panther transport_id:3\n"
    ;;
  *"get-state"*)
    printf "device\n"
    ;;
  *"connect "*)
    printf "connected to 192.168.1.77:5555\n"
    ;;
  *"-s emulator-5554 shell getprop ro.kernel.qemu"*)
    printf "1\n"
    ;;
  *"getprop ro.kernel.qemu"*)
    printf "\n"
    ;;
  *"getprop ro.product.model"*)
    printf "TestDevice\n"
    ;;
  *"getprop ro.build.version.sdk"*)
    printf "34\n"
    ;;
  *"getprop ro.build.version.release"*)
    printf "14\n"
    ;;
  *"getprop ro.product.cpu.abilist"*)
    printf "arm64-v8a\n"
    ;;
  *"su -c id"*)
    printf "uid=0(root)\n"
    ;;
  *"pm path com.android.vending"*)
    printf "package:/product/priv-app/Phonesky/Phonesky.apk\n"
    ;;
  *"cacerts"*)
    printf "100\n"
    ;;
  *"emu avd snapshot list"*)
    printf "1 clean_rooted_base 100M\n"
    ;;
  *)
    exit 0
    ;;
esac
`
	fridaScript := "#!/usr/bin/env bash\nprintf \" PID  Name\\n101  system_server\\n\"\n"
	if err := os.WriteFile(fakeADB, []byte(adbScript), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fakeFrida, []byte(fridaScript), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ARTEX_DISABLE_BWRAP", "1")
	t.Setenv("PATH", binDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)
	t.Cleanup(func() {
		_ = s.m.pg.SetBool(settingAndroidLabEnabled, false)
		_ = s.m.pg.SetSetting(settingAndroidLabDeviceMode, "auto")
		_ = s.m.pg.SetSetting(settingAndroidLabDeviceKind, "")
		_ = s.m.pg.SetSetting(settingAndroidLabSerial, "")
		_ = s.m.pg.SetSetting(settingAndroidLabWifiAddr, "")
		_ = s.m.pg.SetSetting(settingAndroidLabADBSocket, "")
		_ = s.m.pg.SetSetting(settingAndroidLabFridaAddr, "")
	})
	tok, err := signTestJWT(s)
	if err != nil {
		t.Fatal(err)
	}
	postSync := func(body map[string]any) (map[string]any, map[string]any) {
		b, _ := json.Marshal(body)
		req := httptest.NewRequest(http.MethodPost, "/api/settings/android-lab/sync", bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		if rec.Code != http.StatusOK || out["ok"] != true {
			t.Fatalf("sync %+v failed: %d %s", body, rec.Code, rec.Body.String())
		}
		return out["config"].(map[string]any), out["probe"].(map[string]any)
	}

	// 1. AVD mode picks emulator-5554
	cfg, probe := postSync(map[string]any{"device_mode": "avd"})
	if cfg["serial"] != "emulator-5554" || cfg["device_kind"] != "avd" || probe["snapshots_supported"] != true {
		t.Fatalf("avd sync mismatch: cfg=%+v probe=%+v", cfg, probe)
	}

	// 2. Switching to physical_usb with stale serial/frida_addr ignores stale emulator-5554 and picks USB phone
	cfg, probe = postSync(map[string]any{
		"device_mode": "physical_usb",
		"serial":      "emulator-5554",
		"frida_addr":  "",
	})
	if cfg["serial"] != "2A141FDH200123" || cfg["device_kind"] != "physical" || cfg["frida_addr"] != "127.0.0.1:27042" || probe["snapshots_supported"] != false {
		t.Fatalf("physical_usb switch mismatch: cfg=%+v probe=%+v", cfg, probe)
	}

	// 3. Switching to physical_wifi connects Wi-Fi phone and sets phone IP Frida target
	cfg, probe = postSync(map[string]any{
		"device_mode": "physical_wifi",
		"wifi_addr":   "192.168.1.77:5555",
	})
	if cfg["serial"] != "192.168.1.77:5555" || cfg["device_kind"] != "physical" || cfg["frida_addr"] != "192.168.1.77:27042" || probe["snapshots_supported"] != false {
		t.Fatalf("physical_wifi switch mismatch: cfg=%+v probe=%+v", cfg, probe)
	}

	// 4. Switching back to avd replaces stale phone Frida IP with AVD Frida target cleanly
	cfg, probe = postSync(map[string]any{"device_mode": "avd"})
	if cfg["serial"] != "emulator-5554" || cfg["device_kind"] != "avd" || cfg["frida_addr"] != "127.0.0.1:27042" || probe["snapshots_supported"] != true {
		t.Fatalf("switch back to avd mismatch: cfg=%+v probe=%+v", cfg, probe)
	}
}

func TestTargetArtifactsBlock_SeedQueuesAndExtensionBrowserMatrix(t *testing.T) {
	artifacts := []createTaskTargetArtifactReq{
		{
			Kind: "web",
			URL:  "https://app.example.com",
		},
		{
			Kind:            "android",
			URL:             "https://play.google.com/store/apps/details?id=com.example.hybrid",
			Path:            "/tmp/hybrid.apk",
			InstallToDevice: true,
		},
		{
			Kind:           "extension",
			URL:            "https://chromewebstore.google.com/detail/demo/abcdefghijklmnopabcdefghijklmnop",
			Path:           "/tmp/demo.crx",
			BrowserEngines: []string{"chromium", "firefox"},
		},
	}

	block := formatTargetArtifactsBlock(artifacts)
	for _, want := range []string{
		"【结构化目标产物",
		"[Web/API] url=https://app.example.com",
		"[Android]",
		"apk_path=/tmp/hybrid.apk",
		"auto_install=true",
		"[BrowserExtension]",
		"source=/tmp/demo.crx",
		"engines=chromium,firefox",
	} {
		if !strings.Contains(block, want) {
			t.Errorf("formatTargetArtifactsBlock missing %q in:\n%s", want, block)
		}
	}

	// Verify seedTaskTargetArtifacts populates CRSRuntime queues cleanly even without PG.
	s := &Server{m: &Manager{}}
	const tid int64 = 776655
	s.seedTaskTargetArtifacts(tid, artifacts)
	rt := agent.GetTaskCRSRuntime(tid, nil)
	summary := rt.ReconQueuesSummary()
	if summary["pending_endpoints"] < 1 || summary["pending_mobile_targets"] < 1 || summary["pending_extension_targets"] < 1 {
		t.Fatalf("expected all 3 planes seeded into CRSRuntime, got %+v", summary)
	}
	mobs := rt.PeekMobileTargets()
	if len(mobs) == 0 || mobs[0].Package != "com.example.hybrid" {
		t.Fatalf("expected Play Store package extracted into CRSMobileTarget, got %+v", mobs)
	}

	// Verify extensionBrowsersMatrix handler returns valid JSON matrix.
	t.Setenv("ARTEX_DISABLE_BWRAP", "1")
	req := httptest.NewRequest(http.MethodGet, "/api/tools/extension-browsers", nil)
	rec := httptest.NewRecorder()
	s.extensionBrowsersMatrix(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("extensionBrowsersMatrix status=%d body=%s", rec.Code, rec.Body.String())
	}
	var mat map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &mat); err != nil {
		t.Fatalf("invalid JSON from extensionBrowsersMatrix: %v body=%s", err, rec.Body.String())
	}
	if _, ok := mat["engines"]; !ok {
		t.Fatalf("expected engines field in extensionBrowsersMatrix response: %+v", mat)
	}
}

func TestAndroidLabPutSettingsAtomicValidation(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	s := &Server{m: m}
	_ = m.pg.SetBool(settingAndroidLabEnabled, false)

	body := `{"enabled":true,"proxy_url":"javascript:alert(1)"}`
	req := httptest.NewRequest(http.MethodPut, "/api/settings/android-lab", strings.NewReader(body))
	rec := httptest.NewRecorder()
	s.putAndroidLabSettings(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid proxy_url, got %d %s", rec.Code, rec.Body.String())
	}
	if m.pg.GetBool(settingAndroidLabEnabled, false) {
		t.Fatal("putAndroidLabSettings must not partially persist enabled=true when later validation fails")
	}
}

func TestAndroidLiveScreenStreamHelpers(t *testing.T) {
	if got := parseAndroidRefreshHz("mDisplayInfo=DisplayDeviceInfo{720 x 1600, modeId 1, renderFrameRate 60.000004, supportedModes}"); got != 60 {
		t.Fatalf("expected 60Hz, got %d", got)
	}
	if got := parseAndroidRefreshHz("fps=120.0"); got != 120 {
		t.Fatalf("expected 120Hz, got %d", got)
	}
	if got := parseAndroidRefreshHz("unrelated output"); got != 60 {
		t.Fatalf("expected default 60Hz fallback, got %d", got)
	}

	// Build two back-to-back real JPEG frames, inserting an APP0 segment containing a decoy 0xFF 0xD9 inside the first frame.
	makeJPEG := func(w, h int) []byte {
		img := image.NewRGBA(image.Rect(0, 0, w, h))
		img.Pix[0], img.Pix[1], img.Pix[2], img.Pix[3] = 200, 40, 20, 255
		var b bytes.Buffer
		if err := jpeg.Encode(&b, img, &jpeg.Options{Quality: 75}); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	f1 := makeJPEG(64, 64)
	decoyApp := []byte{0xFF, 0xE1, 0x00, 0x06, 0x01, 0x02, 0xFF, 0xD9}
	f1WithDecoy := append(append([]byte(nil), f1[:2]...), decoyApp...)
	f1WithDecoy = append(f1WithDecoy, f1[2:]...)
	f2 := makeJPEG(48, 48)

	var stream bytes.Buffer
	stream.Write([]byte("junk-prefix"))
	stream.Write(f1WithDecoy)
	stream.Write(f2)

	br := bufio.NewReader(&stream)
	got1, err := readNextJPEGFrame(br)
	if err != nil || !bytes.Equal(got1, f1WithDecoy) {
		t.Fatalf("first JPEG mismatch: err=%v len=%d want=%d", err, len(got1), len(f1WithDecoy))
	}
	got2, err := readNextJPEGFrame(br)
	if err != nil || !bytes.Equal(got2, f2) {
		t.Fatalf("second JPEG mismatch: err=%v len=%d want=%d", err, len(got2), len(f2))
	}
	if _, err := readNextJPEGFrame(br); err != io.EOF {
		t.Fatalf("expected io.EOF after second frame, got %v", err)
	}

	// Verify raw screencap header parsing + scaled JPEG encoding.
	w, h := 1080, 240
	raw := make([]byte, 16+w*h*4)
	binary.LittleEndian.PutUint32(raw[0:4], uint32(w))
	binary.LittleEndian.PutUint32(raw[4:8], uint32(h))
	binary.LittleEndian.PutUint32(raw[8:12], 1)
	rw, rh, hdrLen, pixBytes, ok := parseRawScreencapHeader(raw)
	if !ok || rw != w || rh != h || hdrLen != 16 || pixBytes != w*h*4 {
		t.Fatalf("unexpected raw header parse: rw=%d rh=%d hdr=%d pix=%d ok=%v", rw, rh, hdrLen, pixBytes, ok)
	}
	jpg, err := encodeRawScreencapToJPEG(raw[hdrLen:hdrLen+pixBytes], rw, rh, streamScaledMaxWidth, 75)
	if err != nil {
		t.Fatalf("encodeRawScreencapToJPEG err=%v", err)
	}
	cfg, err := jpeg.DecodeConfig(bytes.NewReader(jpg))
	if err != nil || cfg.Width != streamScaledMaxWidth {
		t.Fatalf("expected scaled width %d JPEG, got cfg=%+v err=%v", streamScaledMaxWidth, cfg, err)
	}
}
