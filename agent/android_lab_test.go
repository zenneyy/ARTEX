package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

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
