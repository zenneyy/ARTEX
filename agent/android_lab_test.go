package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

func TestAndroidLab_ConfigPlayStoreAndLiveBus(t *testing.T) {
	t.Cleanup(func() { SetAndroidLabConfigResolver(nil) })

	SetAndroidLabConfigResolver(func() AndroidLabConfig {
		return AndroidLabConfig{
			Enabled:            true,
			ADBSocket:          "tcp:host.docker.internal:5037",
			Serial:             "emulator-5554",
			FridaAddr:          "host.docker.internal:27042",
			FridaPort:          27042,
			ProxyMode:          "artex",
			SnapshotName:       "clean_rooted_base",
			AllowDeviceInstall: true,
		}
	})

	cfg := CurrentAndroidLabConfig()
	if !cfg.Enabled || cfg.SnapshotName != "clean_rooted_base" {
		t.Fatalf("unexpected resolved AndroidLabConfig: %+v", cfg)
	}
	envJoined := strings.Join(AndroidLabExecEnv(cfg), ";")
	if !strings.Contains(envJoined, "ADB_SERVER_SOCKET=tcp:host.docker.internal:5037") ||
		!strings.Contains(envJoined, "ANDROID_SERIAL=emulator-5554") ||
		!strings.Contains(envJoined, "ARTEX_ANDROID_FRIDA_ADDR=host.docker.internal:27042") {
		t.Fatalf("missing expected ADB/Frida env propagation: %s", envJoined)
	}

	if !IsConfiguredLabFridaAddr("host.docker.internal:27042") {
		t.Fatal("configured Lab Frida address must be recognized as Lab endpoint")
	}
	if !IsConfiguredLabFridaAddr("127.0.0.1:27042") {
		t.Fatal("loopback Frida address must be recognized as Lab endpoint")
	}
	if IsConfiguredLabFridaAddr("203.0.113.55:27042") {
		t.Fatal("arbitrary external IP must NOT be treated as configured Lab Frida endpoint")
	}

	// Verify physical Wi-Fi phone IP in WifiAddr/Serial is treated as authorized Lab Frida endpoint.
	SetAndroidLabConfigResolver(func() AndroidLabConfig {
		return AndroidLabConfig{
			Enabled:    true,
			DeviceMode: "physical_wifi",
			DeviceKind: "physical",
			Serial:     "192.168.1.50:5555",
			WifiAddr:   "192.168.1.50:5555",
			FridaPort:  27042,
		}
	})
	if !IsConfiguredLabFridaAddr("192.168.1.50:27042") {
		t.Fatal("configured physical Wi-Fi device IP must be recognized as Lab Frida endpoint")
	}
	physEnv := strings.Join(AndroidLabExecEnv(CurrentAndroidLabConfig()), ";")
	if !strings.Contains(physEnv, "ARTEX_ANDROID_DEVICE_MODE=physical_wifi") ||
		!strings.Contains(physEnv, "ARTEX_ANDROID_DEVICE_KIND=physical") ||
		!strings.Contains(physEnv, "ARTEX_ANDROID_WIFI_ADDR=192.168.1.50:5555") {
		t.Fatalf("missing physical device env vars: %s", physEnv)
	}
	SetAndroidLabConfigResolver(func() AndroidLabConfig {
		return AndroidLabConfig{
			Enabled:            true,
			DeviceMode:         "avd",
			ADBSocket:          "tcp:host.docker.internal:5037",
			Serial:             "emulator-5554",
			FridaAddr:          "host.docker.internal:27042",
			FridaPort:          27042,
			ProxyMode:          "artex",
			SnapshotName:       "clean_rooted_base",
			AllowDeviceInstall: true,
		}
	})
	cfg = CurrentAndroidLabConfig()

	if pkg := ExtractPlayStorePackageID("https://play.google.com/store/apps/details?id=com.vienna.citizen&hl=en"); pkg != "com.vienna.citizen" {
		t.Fatalf("expected Play Store package com.vienna.citizen, got %q", pkg)
	}
	if pkg := ExtractPlayStorePackageID("market://details?id=org.demo.app_v2"); pkg != "org.demo.app_v2" {
		t.Fatalf("expected market:// package org.demo.app_v2, got %q", pkg)
	}
	if pkg := ExtractPlayStorePackageID("https://play.google.com/store/apps/details?id=../bad;rm"); pkg != "" {
		t.Fatalf("expected malicious package id to be rejected, got %q", pkg)
	}

	pAddr, pPort := ResolveAndroidProxyTarget(cfg)
	if pAddr != "127.0.0.1:8788" || pPort != 8788 {
		t.Fatalf("expected default artex proxy 127.0.0.1:8788, got %s:%d", pAddr, pPort)
	}

	// Verify AndroidLiveBus pub/sub + surface snapshot + Markdown Playbook generation
	tid := int64(99401)
	ch, unsub := SubscribeAndroidLive(tid)
	defer unsub()

	RecordAndroidSurfaceSnapshot(tid, AndroidSurfaceSnapshot{
		Package:     "com.vienna.citizen",
		VersionName: "3.2.1",
		Framework:   "flutter",
		ExportedComponents: []map[string]any{
			{"kind": "activity", "name": ".DeepLinkActivity"},
		},
		DeepLinks: []string{"wien://open"},
	})
	PublishAndroidLiveEvent(AndroidLiveEvent{
		TaskID:        tid,
		Kind:          "action_event",
		Phase:         "IPC/DeepLink",
		Title:         "Audited exported DeepLinkActivity",
		What:          "Invoked .DeepLinkActivity externally via am start.",
		WhyLearnNote:  "Exported activities without signature permission expose internal screens.",
		CWE:           "CWE-926",
		Command:       "adb shell am start -W -n com.vienna.citizen/.DeepLinkActivity",
		Status:        "vuln_signal",
		OutputSnippet: "Status: ok",
		Package:       "com.vienna.citizen",
	})

	select {
	case ev := <-ch:
		if ev.TaskID != tid {
			t.Fatalf("expected subscribed event for task %d, got %+v", tid, ev)
		}
	default:
		t.Fatal("expected immediate event delivery to subscriber channel")
	}

	md := RenderAndroidStudyPlaybook(tid)
	if !strings.Contains(md, "com.vienna.citizen") || !strings.Contains(md, "CWE-926") || !strings.Contains(md, "adb shell am start") {
		t.Fatalf("unexpected Markdown study playbook:\n%s", md)
	}
}

func TestAndroidLab_MobileToolsModeGates(t *testing.T) {
	ctx := context.Background()
	t.Cleanup(func() { SetAndroidLabConfigResolver(nil) })

	SetAndroidLabConfigResolver(func() AndroidLabConfig {
		return AndroidLabConfig{
			Enabled:            true,
			Serial:             "emulator-5554",
			FridaAddr:          "host.docker.internal:27042",
			AllowDeviceInstall: false,
		}
	})

	tsDry := NewToolSet(nil, t.TempDir())
	tsDry.SetTaskID(99402)
	tsDry.SetProgramProfile(&db.ProgramProfile{DryRun: true})

	res, err := tsDry.mobileDeviceManage().Call(ctx, json.RawMessage(`{"action":"snapshot_load"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "dry-run") {
		t.Fatalf("expected dry_run block on mobile_device_manage snapshot_load, got err=%v out=%q", err, res.Flatten())
	}

	res, err = tsDry.mobileDynamicCrawlAndFuzz().Call(ctx, json.RawMessage(`{"package":"com.demo.app"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "dry-run") {
		t.Fatalf("expected dry_run block on mobile_dynamic_crawl_and_fuzz, got err=%v out=%q", err, res.Flatten())
	}

	tsNon := NewToolSet(nil, t.TempDir())
	tsNon.SetTaskID(99403)
	tsNon.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeNonDestructive})

	res, err = tsNon.mobileDeviceManage().Call(ctx, json.RawMessage(`{"action":"prepare_apk","apk_path":"app.apk"}`), nil)
	if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "allow_device_install") {
		t.Fatalf("expected allow_device_install block when disabled, got err=%v out=%q", err, res.Flatten())
	}
}

func TestAndroidLabWave2AFixes(t *testing.T) {
	t.Cleanup(func() { SetAndroidLabConfigResolver(nil) })

	// 1. Custom IPv6 & missing port formatting
	if addr, port := ResolveAndroidProxyTarget(AndroidLabConfig{ProxyMode: "custom", ProxyURL: "::1"}); addr != "[::1]:8080" || port != 8080 {
		t.Fatalf("expected [::1]:8080, got %s:%d", addr, port)
	}
	if addr, port := ResolveAndroidProxyTarget(AndroidLabConfig{ProxyMode: "custom", ProxyURL: "http://[::1]:8443"}); addr != "[::1]:8443" || port != 8443 {
		t.Fatalf("expected [::1]:8443, got %s:%d", addr, port)
	}
	if addr, port := ResolveAndroidProxyTarget(AndroidLabConfig{ProxyMode: "custom", ProxyURL: "10.0.0.5"}); addr != "10.0.0.5:8080" || port != 8080 {
		t.Fatalf("expected 10.0.0.5:8080, got %s:%d", addr, port)
	}

	// 2. IPv6 lab Frida address recognition
	SetAndroidLabConfigResolver(func() AndroidLabConfig {
		return AndroidLabConfig{Enabled: true, FridaAddr: "[::1]:27042"}
	})
	if !IsConfiguredLabFridaAddr("[::1]:27042") {
		t.Fatal("expected IPv6 loopback Frida address to be recognized")
	}

	// 3. UTF-8 rune-safe OutputSnippet truncation & isolated surface snapshot clones
	ev := PublishAndroidLiveEvent(AndroidLiveEvent{
		TaskID:        99409,
		Title:         "UTF8 test",
		OutputSnippet: strings.Repeat("汉", 1600), // 4800 bytes
	})
	if !utf8.ValidString(ev.OutputSnippet) {
		t.Fatalf("OutputSnippet became invalid UTF-8 after truncation")
	}
	RecordAndroidSurfaceSnapshot(99409, AndroidSurfaceSnapshot{
		Package:   "com.test.utf8",
		DeepLinks: []string{"app://one"},
	})
	snap := GetAndroidSurfaceSnapshot(99409)
	snap.DeepLinks[0] = "mutated://bad"
	snap2 := GetAndroidSurfaceSnapshot(99409)
	if snap2 == nil || len(snap2.DeepLinks) != 1 || snap2.DeepLinks[0] != "app://one" {
		t.Fatalf("GetAndroidSurfaceSnapshot must return deep copy, got %+v", snap2)
	}

	// 4. Env overrides (ARTEX_ANDROID_FRIDA_ADDR / ARTEX_ANDROID_SERIAL) honored when DB config is empty.
	SetAndroidLabConfigResolver(func() AndroidLabConfig {
		return AndroidLabConfig{} // DB config never saved
	})
	t.Setenv("ARTEX_ANDROID_FRIDA_ADDR", "10.20.30.40:27042")
	t.Setenv("ARTEX_ANDROID_SERIAL", "emulator-5556")
	envCfg := CurrentAndroidLabConfig()
	if !envCfg.Enabled || envCfg.FridaAddr != "10.20.30.40:27042" || envCfg.Serial != "emulator-5556" {
		t.Fatalf("expected env overrides to enable AndroidLabConfig when DB config is empty, got %+v", envCfg)
	}
	if !IsConfiguredLabFridaAddr("10.20.30.40:27042") {
		t.Fatal("expected env-configured ARTEX_ANDROID_FRIDA_ADDR to be recognized by IsConfiguredLabFridaAddr")
	}
}
