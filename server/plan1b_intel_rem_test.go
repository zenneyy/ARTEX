package server

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/enrich"
	"github.com/Autumn-27/artex/guard"
)

func TestPlan1B_HandleEnrichedEventForwardsToCRSRuntime(t *testing.T) {
	const tid int64 = 994411
	agent.CloseTaskCRSRuntime(tid)
	rt := agent.GetTaskCRSRuntime(tid, nil)
	defer agent.CloseTaskCRSRuntime(tid)

	se := guard.NewScopeEngine(guard.ScopePolicy{
		Name:           "test-scope",
		AllowedDomains: []string{"app.example.test"},
	})
	g := guard.New()
	g.SetScopeEngine(se)

	otherSe := guard.NewScopeEngine(guard.ScopePolicy{
		Name:           "other-scope",
		AllowedDomains: []string{"other.example.test"},
	})
	otherG := guard.New()
	otherG.SetScopeEngine(otherSe)
	const otherTid int64 = 994412
	agent.CloseTaskCRSRuntime(otherTid)
	otherRT := agent.GetTaskCRSRuntime(otherTid, nil)
	defer agent.CloseTaskCRSRuntime(otherTid)

	m := &Manager{
		tasks: map[string]*Task{
			"994411": {ID: "994411", Guard: g},
			"994412": {ID: "994412", Guard: otherG},
		},
	}
	m.handleEnrichedEvent(enrich.EnrichedEvent{
		AssetID:      77,
		URL:          "https://app.example.test/",
		Host:         "app.example.test",
		Technologies: []string{"nginx/1.24.0"},
		Endpoints: []enrich.EnrichedEndpoint{
			{URL: "https://app.example.test/api/v1/users", Method: http.MethodGet},
		},
	})

	techs := rt.PeekTechFingerprints()
	if len(techs) != 1 || techs[0].Tech != "nginx" || techs[0].Version != "1.24.0" {
		t.Fatalf("expected nginx/1.24.0 recorded on matching task CRSRuntime, got %+v", techs)
	}
	eps := rt.SnapshotEndpoints()
	if len(eps) != 1 || eps[0].URL != "https://app.example.test/api/v1/users" {
		t.Fatalf("expected endpoint queued on matching task CRSRuntime, got %+v", eps)
	}
	if len(otherRT.PeekTechFingerprints()) != 0 || len(otherRT.SnapshotEndpoints()) != 0 {
		t.Fatalf("expected out-of-scope task CRSRuntime untouched")
	}
}

func TestPlan1B_PatchWatchPollersLocalGitSourcemapContainerAndHelm(t *testing.T) {
	t.Cleanup(func() { config.ReloadSnapshot() })
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")
	config.ReloadSnapshot()

	s := &Server{}
	ctx := context.Background()

	// 1. JS Sourcemap poller
	var jsSrv *httptest.Server
	jsSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.js":
			_, _ = w.Write([]byte("console.log('app');\n//# sourceMappingURL=/app.js.map\n"))
		case "/app.js.map":
			_, _ = w.Write([]byte(`{"version":3,"sources":["src/auth.ts"],"sourcesContent":["export function auth() { return true; }"]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer jsSrv.Close()

	ver, dig, man, err := s.pollJSSourcemapWatch(ctx, jsSrv.URL+"/app.js", "", "", "", false, false)
	if err != nil || ver == "" || dig == "" {
		t.Fatalf("pollJSSourcemapWatch failed: ver=%q dig=%q err=%v", ver, dig, err)
	}
	if prev, _ := man["preview"].(string); !strings.Contains(prev, "export function auth()") {
		t.Fatalf("expected sourcemap sourcesContent in preview, got %+v", man)
	}

	// 2. Container digest poller (including Bearer WWW-Authenticate exchange)
	var regSrv *httptest.Server
	regSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "demo_tok_123"})
		case "/v2/demo/app/manifests/v1":
			if r.Header.Get("Authorization") != "Bearer demo_tok_123" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+regSrv.URL+`/token",service="reg",scope="repository:demo/app:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Docker-Content-Digest", "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
			_, _ = w.Write([]byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer regSrv.Close()

	cVer, cDig, _, cErr := s.pollContainerDigestWatch(ctx, regSrv.URL+"/v2/demo/app/manifests/v1", "", "", "", "", false, false)
	if cErr != nil || !strings.HasPrefix(cDig, "sha256:01234567") || cVer == "" {
		t.Fatalf("pollContainerDigestWatch failed: ver=%q dig=%q err=%v", cVer, cDig, cErr)
	}

	// 3. Local iac_helm directory poller
	helmDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(helmDir, "values.yaml"), []byte("replicaCount: 2\nrbac: true\n"), 0o644)
	pp := guard.DefaultTaskPathPolicy(helmDir, helmDir, "", "", "")
	helmCtx := guard.WithPathPolicy(ctx, pp)
	hVer, hDig, hMan, hErr := s.pollIaCHelmOrK8sWatch(helmCtx, "iac_helm", &db.PatchWatchSource{}, helmDir, "", "", "", false, false)
	if hErr != nil || hVer == "" || hDig == "" {
		t.Fatalf("pollIaCHelmOrK8sWatch failed: ver=%q dig=%q err=%v", hVer, hDig, hErr)
	}
	if prev, _ := hMan["preview"].(string); !strings.Contains(prev, "replicaCount: 2") {
		t.Fatalf("expected values.yaml in helm preview, got %+v", hMan)
	}

	// 4. Local git repository poller (if git is installed)
	if _, gPathErr := exec.LookPath("git"); gPathErr == nil {
		repoDir := t.TempDir()
		runGit := func(args ...string) string {
			cmd := exec.Command("git", append([]string{"-C", repoDir}, args...)...)
			out, e := cmd.CombinedOutput()
			if e != nil {
				t.Fatalf("git %v failed: %v (%s)", args, e, string(out))
			}
			return strings.TrimSpace(string(out))
		}
		runGit("init")
		runGit("config", "user.email", "test@example.invalid")
		runGit("config", "user.name", "Test")
		_ = os.WriteFile(filepath.Join(repoDir, "app.py"), []byte("def f(): return 1\n"), 0o644)
		runGit("add", "app.py")
		runGit("commit", "-m", "init")
		c1 := runGit("rev-parse", "HEAD")
		_ = os.WriteFile(filepath.Join(repoDir, "app.py"), []byte("def f(): return 2\n"), 0o644)
		runGit("add", "app.py")
		runGit("commit", "-m", "v2")

		gitPP := guard.DefaultTaskPathPolicy(repoDir, repoDir, "", "", "")
		gitCtx := guard.WithPathPolicy(ctx, gitPP)
		gVer, gDig, gDiff, _, gErr := s.pollLocalGitWatch(gitCtx, nil, &db.PatchWatchSource{CurrentVersion: c1}, repoDir)
		if gErr != nil || gVer == "" || gDig == "" || !strings.Contains(gDiff, "-def f(): return 1") || !strings.Contains(gDiff, "+def f(): return 2") {
			t.Fatalf("pollLocalGitWatch failed: ver=%q dig=%q diff=%q err=%v", gVer, gDig, gDiff, gErr)
		}
	}

	// 5. Local APK directory & HTTP extension archive pollers
	apkDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(apkDir, "AndroidManifest.xml"), []byte(`<manifest package="com.demo.app" android:versionName="1.2.3"><application android:allowBackup="true"/></manifest>`), 0o644)
	_ = os.MkdirAll(filepath.Join(apkDir, "lib", "arm64-v8a"), 0o755)
	_ = os.WriteFile(filepath.Join(apkDir, "lib", "arm64-v8a", "libnative.so"), []byte("ELF"), 0o644)
	apkPP := guard.DefaultTaskPathPolicy(apkDir, apkDir, "", "", "")
	apkCtx := guard.WithPathPolicy(ctx, apkPP)
	aVer, aDig, aMan, aErr := s.pollAPKWatch(apkCtx, apkDir, "", "", "", false, false)
	if aErr != nil || aVer != "1.2.3" || aDig == "" {
		t.Fatalf("pollAPKWatch failed: ver=%q dig=%q err=%v", aVer, aDig, aErr)
	}
	if prev, _ := aMan["preview"].(string); !strings.Contains(prev, "android:allowBackup=\"true\"") || !strings.Contains(prev, "libnative.so") {
		t.Fatalf("expected AndroidManifest + native lib inventory in apk preview, got %+v", aMan)
	}

	var crxBuf bytes.Buffer
	crxBuf.WriteString("Cr24\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")
	zw := zip.NewWriter(&crxBuf)
	mw, _ := zw.Create("manifest.json")
	_, _ = mw.Write([]byte(`{"manifest_version":3,"name":"DemoExt","version":"2.5.0"}`))
	sw, _ := zw.Create("background.js")
	_, _ = sw.Write([]byte(`chrome.runtime.onMessage.addListener(() => {});`))
	_ = zw.Close()

	extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(crxBuf.Bytes())
	}))
	defer extSrv.Close()
	eVer, eDig, eMan, eErr := s.pollBrowserExtensionWatch(ctx, extSrv.URL+"/demo.crx", "", "", "", false, false)
	if eErr != nil || eVer != "2.5.0" || eDig == "" {
		t.Fatalf("pollBrowserExtensionWatch failed: ver=%q dig=%q err=%v", eVer, eDig, eErr)
	}
	if prev, _ := eMan["preview"].(string); !strings.Contains(prev, `"DemoExt"`) || !strings.Contains(prev, "background.js") {
		t.Fatalf("expected manifest.json + script inventory in extension preview, got %+v", eMan)
	}
}
