package agent

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func buildSyntheticCRX3(t *testing.T, dst string) {
	t.Helper()
	var zbuf bytes.Buffer
	zw := zip.NewWriter(&zbuf)
	files := map[string]string{
		"manifest.json": `{
  "manifest_version": 3,
  "name": "ArtexSyntheticExt",
  "version": "2.4.1",
  "permissions": ["cookies", "tabs", "nativeMessaging", "storage"],
  "host_permissions": ["<all_urls>"],
  "background": {"service_worker": "bg.js"},
  "content_scripts": [{"matches": ["<all_urls>"], "js": ["content.js"]}],
  "externally_connectable": {"matches": ["https://*.acme-target.test/*"]},
  "web_accessible_resources": [{"resources": ["bridge.html", "*.js"], "matches": ["<all_urls>"]}]
}`,
		"content.js": `window.addEventListener("message", (ev) => {
  document.body.innerHTML = ev.data.html;
  chrome.runtime.sendMessage({action: "proxy", url: ev.data.url});
});`,
		"bg.js": `chrome.runtime.onMessageExternal.addListener((msg, sender, sendResponse) => {
  fetch("https://api.acme-target.test/v1/ext-sync", {method: "POST", body: JSON.stringify(msg)});
  chrome.runtime.connectNative("com.example.helper");
  eval(msg.code);
});`,
		"vendor/lodash.min.js": `/*! lodash 4.17.15 */ function noop(){}`,
	}
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}

	// Wrap ZIP inside a valid CRX3 header ("Cr24" + version 3 + header len + dummy protobuf header)
	var crx bytes.Buffer
	crx.WriteString("Cr24")
	_ = binary.Write(&crx, binary.LittleEndian, uint32(3))
	hdr := []byte{0x0a, 0x04, 0xde, 0xad, 0xbe, 0xef}
	_ = binary.Write(&crx, binary.LittleEndian, uint32(len(hdr)))
	crx.Write(hdr)
	crx.Write(zbuf.Bytes())

	if err := os.WriteFile(dst, crx.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func buildSyntheticXAPK(t *testing.T) []byte {
	t.Helper()
	makeMiniAPK := func(label string) []byte {
		var b bytes.Buffer
		w := zip.NewWriter(&b)
		f, err := w.Create("AndroidManifest.xml")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.Write([]byte("MINI_APK_" + label))
		_ = w.Close()
		return b.Bytes()
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for name, data := range map[string][]byte{
		"manifest.json":        []byte(`{"package_name":"com.example.splitapp","version_name":"1.0.0"}`),
		"base.apk":             makeMiniAPK("base"),
		"config.arm64_v8a.apk": makeMiniAPK("arm64"),
		"config.x86.apk":       makeMiniAPK("x86"),
	} {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestExtensionTools_AcquireAuditDualGraphAndBrowserMatrix(t *testing.T) {
	t.Setenv("ARTEX_DISABLE_BWRAP", "1")
	tmpDir := t.TempDir()
	crxPath := filepath.Join(tmpDir, "synthetic.crx")
	buildSyntheticCRX3(t, crxPath)

	const taskID int64 = 994411
	ts := NewToolSet(nil, "worker_extension")
	ts.SetTaskID(taskID)
	ts.runDir = tmpDir

	// 1. Dynamic browser matrix probe (zero hardcoded failures even if some browsers are absent)
	matRes, err := ts.extBrowserMatrix().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("ext_browser_matrix error: %v", err)
	}
	matFlat := matRes.Flatten()
	if !strings.Contains(matFlat, "available_engines") || !strings.Contains(matFlat, "chromium") {
		t.Fatalf("unexpected ext_browser_matrix output: %s", matFlat)
	}

	// 2. Acquire & static audit synthetic CRX3 -> verify Dual Graph seeding (CRS queues + primitives)
	args, _ := json.Marshal(map[string]any{
		"source":  crxPath,
		"out_dir": filepath.Join(tmpDir, "unpacked"),
	})
	auditRes, err := ts.extAcquireAndAudit().Call(context.Background(), args, nil)
	if err != nil {
		t.Fatalf("ext_acquire_and_audit error: %v", err)
	}
	flat := auditRes.Flatten()
	for _, want := range []string{"ArtexSyntheticExt", "nativeMessaging", "com.example.helper", "api.acme-target.test/v1/ext-sync", "lodash"} {
		if !strings.Contains(flat, want) {
			t.Errorf("ext_acquire_and_audit output missing %q: %s", want, flat)
		}
	}

	rt := GetTaskCRSRuntime(taskID, nil)
	exts := rt.PeekExtensionTargets()
	if len(exts) == 0 || exts[0].Name != "ArtexSyntheticExt" || exts[0].ManifestVer != 3 {
		t.Fatalf("expected ArtexSyntheticExt MV3 in CRSRuntime, got %+v", exts)
	}
	eps := rt.SnapshotEndpoints()
	foundBackend := false
	for _, ep := range eps {
		if strings.Contains(ep.URL, "api.acme-target.test/v1/ext-sync") {
			foundBackend = true
			break
		}
	}
	if !foundBackend {
		t.Fatalf("expected extension backend endpoint seeded into CRSRuntime, got %+v", eps)
	}
	prims := ts.PrimitiveGraph().List()
	if len(prims) == 0 {
		t.Fatalf("expected BROWSER_EXTENSION primitives persisted in PrimitiveGraph")
	}

	// Verify OODA routes pending_extension_targets -> RoleExtensionAuditor, and MarkExtensionTargetAudited
	// drains pending_extension_targets while keeping unpacked Path available for Computer Use.
	oodaDec := NewOODALoopEngine().EvaluateForTaskWithPatchState(taskID, BlackboardSnapshot{TaskID: taskID}, 0, 0, 0, 0)
	if oodaDec.TargetSpecialist != RoleExtensionAuditor || oodaDec.BreakthroughAction != "pivot_to_browser_extension_audit" {
		t.Fatalf("expected OODA to route queued extension to RoleExtensionAuditor, got %+v", oodaDec)
	}
	if marked := rt.MarkExtensionTargetAudited(exts[0].Path); marked != 1 {
		t.Fatalf("expected MarkExtensionTargetAudited=1, got %d", marked)
	}
	if sum := rt.ReconQueuesSummary(); sum["pending_extension_targets"] != 0 {
		t.Fatalf("expected pending_extension_targets=0 after audit, got %+v", sum)
	}
	if still := rt.PeekExtensionTargets(); len(still) == 0 || still[0].Path == "" {
		t.Fatalf("expected PeekExtensionTargets to retain unpacked dir for Computer Use after audit, got %+v", still)
	}

	// 3. Direct APK/XAPK URL download_and_prepare via local httptest server
	xapkBytes := buildSyntheticXAPK(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(xapkBytes)
	}))
	defer srv.Close()

	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	dlArgs, _ := json.Marshal(map[string]any{
		"action":      "download_and_prepare",
		"apk_url":     srv.URL + "/target-bundle.xapk",
		"install_apk": false,
	})
	// First confirm RoE blocks loopback downloads when AllowPrivateLab is false.
	blockedRes, blockedErr := ts.mobileDeviceManage().Call(context.Background(), dlArgs, nil)
	if blockedErr != nil || !strings.Contains(blockedRes.Flatten(), "范围安全拦截") {
		t.Fatalf("expected RoE block for loopback apk_url without AllowPrivateLab, err=%v out=%s", blockedErr, blockedRes.Flatten())
	}

	// Now authorize local lab on the task BountyGovernor and verify download + split XAPK extraction + CRS queue.
	_ = getOrInitTaskBountyGovernor(taskID).SetPolicy(guard.BountyScopePolicy{
		AllowPrivateLab:    true,
		DisallowPrivateIPs: false,
	})
	dlRes, err := ts.mobileDeviceManage().Call(context.Background(), dlArgs, nil)
	if err != nil {
		t.Fatalf("mobile_device_manage(download_and_prepare) error: %v", err)
	}
	dlFlat := dlRes.Flatten()
	if !strings.Contains(dlFlat, "base.apk") || !strings.Contains(dlFlat, "downloaded_path") {
		t.Fatalf("unexpected download_and_prepare output: %s", dlFlat)
	}
	mobs := rt.PeekMobileTargets()
	if len(mobs) == 0 {
		t.Fatalf("expected downloaded APK queued into CRSRuntime mobile targets")
	}
}

func TestExtensionAndMobileHelpers_ProxyConfinementAndDeepLinks(t *testing.T) {
	merged := mergeLoopbackNoProxyEnv([]string{"HTTP_PROXY=http://127.0.0.1:8080", "NO_PROXY=corp.local"})
	joined := strings.Join(merged, "\n")
	for _, want := range []string{"NO_PROXY=corp.local,127.0.0.1,localhost,::1", "no_proxy=corp.local,127.0.0.1,localhost,::1"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in merged env, got: %s", want, joined)
		}
	}

	if runtime.GOOS == "windows" {
		if got := normalizeCrossOSPath("/mnt/c/Users/test"); got != `C:\Users\test` {
			t.Fatalf("normalizeCrossOSPath = %q, want C:\\Users\\test", got)
		}
	} else {
		if got := normalizeCrossOSPath(`C:\Users\test`); got != "/mnt/c/Users/test" {
			t.Fatalf("normalizeCrossOSPath = %q, want /mnt/c/Users/test", got)
		}
	}

	tmp := t.TempDir()
	ctx := guard.WithPathPolicy(context.Background(), guard.DefaultTaskPathPolicy(tmp, tmp, "", "", ""))
	ts := NewToolSet(nil, "ext-confinement-test")
	ts.SetRunDir(tmp)

	res, err := ts.extAcquireAndAudit().Call(ctx, json.RawMessage(`{"source":"/etc/passwd"}`), nil)
	if err != nil || !strings.Contains(res.Flatten(), "路径安全拦截") {
		t.Fatalf("expected PathPolicy confinement block on ext_acquire_and_audit, err=%v out=%s", err, res.Flatten())
	}
	resProbe, err := ts.extDynamicProbe().Call(ctx, json.RawMessage(`{"ext_dir":"../outside","mode":"probe_surfaces"}`), nil)
	if err != nil || !strings.Contains(resProbe.Flatten(), "路径安全拦截") {
		t.Fatalf("expected PathPolicy confinement block on ext_dynamic_probe, err=%v out=%s", err, resProbe.Flatten())
	}

	ts.SetProgramProfile(&db.ProgramProfile{DryRun: true})
	resDry, err := ts.extCraftIPCFuzz().Call(ctx, json.RawMessage(`{"ext_dir":"."}`), nil)
	if err != nil || !strings.Contains(resDry.Flatten(), "Dry-Run") {
		t.Fatalf("expected dry-run block on ext_craft_ipc_fuzz, err=%v out=%s", err, resDry.Flatten())
	}

	links := extractAPKDeepLinks(map[string]any{
		"intent_pocs": []any{`adb shell am start -W -a android.intent.action.VIEW -d 'myapp://open/profile'`},
		"exported_components": []any{
			map[string]any{"kind": "activity", "uri": "customscheme://auth/callback"},
		},
	})
	if len(links) != 2 || links[0] != "customscheme://auth/callback" && links[1] != "customscheme://auth/callback" {
		t.Fatalf("expected extracted deep links from intent_pocs & exported_components, got: %v", links)
	}
}
