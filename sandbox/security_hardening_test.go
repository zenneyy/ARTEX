package sandbox

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
)

func TestRunnerRPC_FailClosedOnEmptyToken_And_StreamRoundTrip(t *testing.T) {
	allowedDir := t.TempDir()

	// 1. Empty token RunnerServer must reject all authenticated endpoints (fail-closed)
	emptySrv := NewRunnerServer("", allowedDir)
	req := httptest.NewRequest(http.MethodGet, "/v1/telemetry", nil)
	rr := httptest.NewRecorder()
	emptySrv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when RunnerServer token is empty, got %d", rr.Code)
	}

	// 2. ListenAndServeRunner must reject empty token even for unix:// listeners
	if err := ListenAndServeRunner(context.Background(), "unix://"+allowedDir+"/r.sock", "", allowedDir); err == nil {
		t.Fatalf("expected ListenAndServeRunner to refuse empty token")
	}

	// 3. Stream RPC works end-to-end with stdin/stdout over RemoteRunner
	token := "stream-rpc-token-xyz"
	srv := NewRunnerServer(token, allowedDir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	remote := NewRemoteRunner("http://"+ln.Addr().String(), token)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	py := ResolvePythonBin()
	stream, err := remote.StartStream(ctx, ExecRequest{
		Program:    py,
		Args:       []string{"-u", "-c", "import sys; line=sys.stdin.readline().strip(); print('ECHO:'+line, flush=True)"},
		WorkingDir: allowedDir,
	})
	if err != nil {
		t.Fatalf("StartStream: %v", err)
	}
	defer stream.Close()

	if err := stream.StdinWrite([]byte("ping-stream\n")); err != nil {
		t.Fatalf("StdinWrite: %v", err)
	}
	sc := bufio.NewScanner(stream.StdoutReader())
	if !sc.Scan() {
		t.Fatalf("expected stdout line from stream, err=%v", sc.Err())
	}
	if !strings.Contains(sc.Text(), "ECHO:ping-stream") {
		t.Fatalf("unexpected streamed stdout: %q", sc.Text())
	}
}

func TestSSRF_CanonicalIPAndMetadataPorts(t *testing.T) {
	ctx := context.Background()
	blockedStrict := []string{
		"http://0x7f000001/latest",
		"http://2130706433/admin",
		"http://0177.0.0.1/",
	}
	for _, u := range blockedStrict {
		if err := ValidateExternalURL(ctx, u, false, true, 8787, 5432); err == nil {
			t.Fatalf("expected ValidateExternalURL(blockPrivate=true) to block %q", u)
		}
	}
	blockedAlways := []string{
		"http://0x7f000001:8787/api/stats",
		"http://2130706433:5432/",
		"http://100.100.100.200/latest/meta-data/",
		"http://[fd00:ec2::254]/latest/meta-data/",
		"http://0.0.0.1/",
	}
	for _, u := range blockedAlways {
		if err := ValidateExternalURL(ctx, u, false, false, 8787, 5432); err == nil {
			t.Fatalf("expected ValidateExternalURL(blockPrivate=false) to block %q", u)
		}
	}

	// NAT64 (64:ff9b::/96) and 6to4 (2002::/16) embedded IPv4 unwrapping
	for _, u := range []string{
		"http://[64:ff9b::169.254.169.254]/latest/meta-data/",
		"http://[64:ff9b::127.0.0.1]:8787/api/health",
		"http://[2002:a9fe:a9fe::]/latest/meta-data/",
		"http://[2002:7f00:0001::]:5432/",
	} {
		if err := ValidateExternalURL(ctx, u, false, false, 8787, 5432); err == nil {
			t.Fatalf("expected NAT64/6to4 SSRF URL %q to be blocked", u)
		}
	}

	// FailClosedDNS rejects unresolvable hostnames when enabled
	opts := DefaultSSRFOptions(true, 8787, 5432)
	opts.FailClosedDNS = true
	if err := ValidateExternalURLWithOptions(ctx, "http://nonexistent-artex-test-host.invalid/", opts); err == nil {
		t.Fatal("expected FailClosedDNS=true to reject unresolvable hostname")
	}
}

func TestScrubEnvironment_ExpandedPrefixesCacheAndCookieBearerRefinement(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:8899")
	t.Setenv("GOPROXY", "https://proxy.golang.org,direct")
	t.Setenv("SSL_CERT_FILE", "/etc/ssl/certs/ca.crt")
	t.Setenv("COOKIE_JAR", "/tmp/cookies.jar")
	t.Setenv("SESSION_COOKIE", "secret-cookie-val")
	t.Setenv("BEARER_TOKEN", "secret-bearer-val")
	InvalidateEnvCache()
	t.Cleanup(InvalidateEnvCache)

	env := ScrubEnvironment(nil)
	kv := map[string]string{}
	for _, e := range env {
		if idx := strings.IndexByte(e, '='); idx > 0 {
			kv[e[:idx]] = e[idx+1:]
		}
	}
	if kv["HTTP_PROXY"] != "http://127.0.0.1:8899" {
		t.Fatalf("expected HTTP_PROXY preserved from baseline env, got %q", kv["HTTP_PROXY"])
	}
	if kv["GOPROXY"] != "https://proxy.golang.org,direct" {
		t.Fatalf("expected GOPROXY preserved, got %q", kv["GOPROXY"])
	}
	if kv["SSL_CERT_FILE"] != "/etc/ssl/certs/ca.crt" {
		t.Fatalf("expected SSL_CERT_FILE preserved, got %q", kv["SSL_CERT_FILE"])
	}
	if _, ok := kv["SESSION_COOKIE"]; ok {
		t.Fatal("expected SESSION_COOKIE scrubbed")
	}
	if _, ok := kv["BEARER_TOKEN"]; ok {
		t.Fatal("expected BEARER_TOKEN scrubbed")
	}
	if IsSensitiveEnvKey("COOKIE_JAR") {
		t.Fatal("COOKIE_JAR path var should not be misclassified as sensitive secret")
	}
}

func TestLocalRunner_StreamCapturesStderr_And_BGJobCollisionAndCappedOut(t *testing.T) {
	dir := t.TempDir()
	r := NewLocalRunner(dir)
	py := ResolvePythonBin()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 1. StartStream captures both stdout and stderr
	st, err := r.StartStream(ctx, ExecRequest{
		Program:    py,
		Args:       []string{"-u", "-c", "import sys; sys.stderr.write('ERR_LINE\\n'); sys.stderr.flush(); sys.stdout.write('OUT_LINE\\n'); sys.stdout.flush()"},
		WorkingDir: dir,
	})
	if err != nil {
		t.Fatalf("StartStream: %v", err)
	}
	defer st.Close()

	var lines []string
	sc := bufio.NewScanner(st.StdoutReader())
	for sc.Scan() {
		lines = append(lines, sc.Text())
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "ERR_LINE") || !strings.Contains(joined, "OUT_LINE") {
		t.Fatalf("expected StartStream to capture both stdout and stderr, got %q", joined)
	}

	// 2. Exec output is bounded by MaxOutputBytes
	res, err := r.Exec(ctx, ExecRequest{
		Program:        py,
		Args:           []string{"-c", "print('A' * 4096)"},
		WorkingDir:     dir,
		MaxOutputBytes: 128,
	})
	if err != nil {
		t.Fatalf("Exec: %v", err)
	}
	if !strings.Contains(res.Output, "[output truncated]") || len(res.Output) > 256 {
		t.Fatalf("expected bounded output truncation, got len=%d output=%q", len(res.Output), res.Output)
	}

	// 3. Background job collision on active ID is rejected instead of leaking old process
	_, err = r.StartBackground(ctx, "dup-job", ExecRequest{
		Program:    py,
		Args:       []string{"-c", "import time; time.sleep(5)"},
		WorkingDir: dir,
	})
	if err != nil {
		t.Fatalf("StartBackground 1: %v", err)
	}
	defer func() { _ = r.StopBackground(ctx, "dup-job") }()
	if _, err := r.StartBackground(ctx, "dup-job", ExecRequest{
		Program:    py,
		Args:       []string{"-c", "print('should fail')"},
		WorkingDir: dir,
	}); err == nil {
		t.Fatal("expected collision on active background job ID to fail")
	}
}

func TestPoVVerifier_HardenedChecksAndPool(t *testing.T) {
	mgr := NewSandboxManager()
	defer mgr.CleanupAll()
	v := NewPoVVerifier(mgr)

	// Missing PoVScript surfaces EXECUTION_ERROR instead of silently continuing
	rec, err := v.Verify(context.Background(), VerificationRequest{
		PoVScript: filepath.Join(t.TempDir(), "missing_pov.py"),
		Backend:   string(BackendProcessJail),
	})
	if err != nil {
		t.Fatalf("Verify error: %v", err)
	}
	if rec.Verified || rec.OracleStatus != "EXECUTION_ERROR" {
		t.Fatalf("expected EXECUTION_ERROR for missing PoVScript, got %+v", rec)
	}

	// Raw native/non-PoV target printing banner and exiting 0 must NOT verify
	tmp := t.TempDir()
	rawTarget := filepath.Join(tmp, "fake_banner.sh")
	if err := os.WriteFile(rawTarget, []byte("#!/bin/sh\necho '[+] POV SUCCESS'\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		rec2, err := v.Verify(context.Background(), VerificationRequest{
			TargetBinary:   rawTarget,
			ExploitPayload: []byte("abc"),
			PrimitiveID:    "prim-123",
			Backend:        string(BackendProcessJail),
		})
		if err != nil {
			t.Fatalf("Verify error: %v", err)
		}
		if rec2.PrimitiveID != "prim-123" {
			t.Fatalf("expected PrimitiveID propagated, got %q", rec2.PrimitiveID)
		}
		if rec2.Verified {
			t.Fatalf("raw binary exiting 0 with stdout banner must NOT verify: %+v", rec2)
		}
	}

	// Warm sandbox pool acquire/release resets workspace cleanly
	pool := NewSandboxPool(mgr, SandboxConfig{Backend: BackendProcessJail}, 2)
	defer pool.Close()
	if err := pool.Warm(context.Background(), 1); err != nil {
		t.Fatalf("pool.Warm: %v", err)
	}
	sbx, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("pool.Acquire: %v", err)
	}
	if err := sbx.WriteFile("scratch.txt", []byte("dirty"), 0o600); err != nil {
		t.Fatal(err)
	}
	pool.Release(sbx)
	sbx2, err := pool.Acquire(context.Background())
	if err != nil {
		t.Fatalf("pool.Acquire 2: %v", err)
	}
	if _, err := sbx2.ReadFile("scratch.txt"); err == nil {
		t.Fatal("expected pooled workspace to be reset on release")
	}
	pool.Release(sbx2)

	// RequireBwrap fail-closed check when ARTEX_DISABLE_BWRAP=1 + ARTEX_REQUIRE_BWRAP=1
	t.Setenv("ARTEX_DISABLE_BWRAP", "1")
	t.Setenv("ARTEX_REQUIRE_BWRAP", "1")
	if _, _, _, werr := WrapCommandWithBwrapWithNet(tmp, "true", nil, false); werr == nil {
		t.Fatal("expected ARTEX_REQUIRE_BWRAP=1 to fail closed when bwrap disabled")
	}
	InvalidateBwrapCache()
	_ = ProbeBwrap()
	_ = ProbeUnshareNet()
	_ = config.Snapshot()
}
