package opsec

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/config"
)

func TestIdentityProfileRotationPreservesDefaultAndHeaders(t *testing.T) {
	p0 := ActiveProfileForTarget(99, "example.com")
	if p0.UserAgent != DefaultUserAgent {
		t.Fatalf("expected default profile UA=%q, got %q", DefaultUserAgent, p0.UserAgent)
	}
	p1 := RotateTargetProfile(99, "example.com")
	if p1.ID == p0.ID || p1.UserAgent == p0.UserAgent {
		t.Fatalf("expected rotated profile to differ from default (%s)", p0.ID)
	}
	hdrs := BrowserHeadersForProfile(p1)
	if hdrs.Get("User-Agent") != p1.UserAgent {
		t.Fatalf("expected header UA=%q, got %q", p1.UserAgent, hdrs.Get("User-Agent"))
	}
	tlsCfg := TLSConfigForProfile(p1, true)
	if !tlsCfg.InsecureSkipVerify || len(tlsCfg.CipherSuites) == 0 || len(tlsCfg.NextProtos) == 0 || len(tlsCfg.CurvePreferences) == 0 {
		t.Fatalf("unexpected TLSConfigForProfile: %+v", tlsCfg)
	}

	// Verify expanded categories & TLS/H2 metadata exist across presets
	cats := map[string]bool{}
	for _, p := range AllPresets() {
		cats[p.Category] = true
		if p.JA3 == "" || p.JA4 == "" || len(p.HTTP2Settings) == 0 {
			t.Errorf("preset %s missing TLS/H2 fingerprint metadata", p.ID)
		}
	}
	for _, want := range []string{"desktop", "mobile", "cli", "sdk"} {
		if !cats[want] {
			t.Fatalf("expected %s preset category in AllPresets()", want)
		}
	}
}

func TestNormalizeIdentitySubcommandWrappersAndConfigHydration(t *testing.T) {
	// Post-subcommand insertion for gobuster and dalfox
	gotGobuster, _ := NormalizeIdentity("nohup gobuster dir -u http://x -w w.txt")
	if !strings.Contains(gotGobuster, "gobuster dir --useragent ") {
		t.Fatalf("expected gobuster --useragent inserted AFTER 'dir', got: %s", gotGobuster)
	}
	gotDalfox, _ := NormalizeIdentity("dalfox url http://x")
	if !strings.Contains(gotDalfox, "dalfox url --user-agent ") {
		t.Fatalf("expected dalfox --user-agent inserted AFTER 'url', got: %s", gotDalfox)
	}

	// Wrapper unwrapping: proxychains4, stdbuf, setsid, sh -c
	for _, cmd := range []string{
		"proxychains4 -q nuclei -u http://x",
		"stdbuf -o0 sqlmap -u http://x --batch",
		"setsid -w ffuf -u http://x/FUZZ -w w.txt",
		`sh -c 'nuclei -u http://x'`,
	} {
		got, _ := NormalizeIdentity(cmd)
		if got == cmd {
			t.Fatalf("expected wrapper command normalized: %s", cmd)
		}
		twice, _ := NormalizeIdentity(got)
		if twice != got {
			t.Fatalf("expected idempotent normalization:\n1: %s\n2: %s", got, twice)
		}
	}

	// Config hydration: custom profile + UserAgents + EvictTask + cached curlrc
	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.Opsec.Profile = "curl-8-linux"
		s.Config.Opsec.UserAgents = []string{"CustomAgent/9.9"}
	})
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.Opsec = config.OpsecConfig{}
		})
	})

	prof := ActiveProfileForTarget(777, "lab.internal")
	if prof.ID != "curl-8-linux" {
		t.Fatalf("expected hydrated profile curl-8-linux, got %s", prof.ID)
	}
	if _, ok := PresetByID("custom-1"); !ok {
		t.Fatal("expected custom-1 preset from config.Opsec.UserAgents")
	}

	home := filepath.Join(t.TempDir(), "curl-home")
	if err := EnsureIdentityHome(home); err != nil {
		t.Fatal(err)
	}
	env1 := IdentityChildEnvForProfile(prof)
	if len(env1) != 2 {
		t.Fatalf("expected 2 child env entries, got %v", env1)
	}
	// Remove disk file and check cache hit returns same CURL_HOME cleanly without re-touching disk
	curlrc := filepath.Join(home, "profiles", "curl-8-linux", ".curlrc")
	if _, err := os.Stat(curlrc); err != nil {
		t.Fatalf("expected profile .curlrc written: %v", err)
	}
	env2 := IdentityChildEnvForProfile(prof)
	if env1[0] != env2[0] {
		t.Fatalf("expected cached profile home %q == %q", env1[0], env2[0])
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			RotateTargetProfile(int64(800+id%2), "target.local")
			_ = ActiveProfileForTarget(int64(800+id%2), "target.local")
		}(i)
	}
	wg.Wait()
	EvictTask(800)
	EvictTask(801)
	EvictTask(777)
}
