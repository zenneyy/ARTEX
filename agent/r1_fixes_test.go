package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestRank1_CLIRunAdaptedAllowlistAndProxyEnv(t *testing.T) {
	ts := NewToolSet(nil, "cli-test")
	ts.SetEgressProxy("http://127.0.0.1:8080", "/tmp/ca.pem")
	tool := ts.cliRunAdapted()

	// Disallowed binary must be rejected immediately
	badIn, _ := json.Marshal(map[string]any{
		"tool":   "bash",
		"target": "https://example.com",
	})
	badRes, err := tool.Call(context.Background(), badIn, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(badRes.Flatten(), "不支持或未授权的工具") {
		t.Fatalf("expected allowlist rejection, got: %s", badRes.Flatten())
	}

	// Shell metacharacters / injection flags in extra_args must be rejected
	injIn, _ := json.Marshal(map[string]any{
		"tool":       "nuclei",
		"target":     "https://example.com",
		"extra_args": []string{"-tags", "cve;id"},
	})
	injRes, err := tool.Call(context.Background(), injIn, nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(injRes.Flatten(), "参数安全拦截") {
		t.Fatalf("expected extra_args injection rejection, got: %s", injRes.Flatten())
	}

	env := strings.Join(ts.buildCLIProxyEnv(), "\n")
	if !strings.Contains(env, "HTTPS_PROXY=http://127.0.0.1:8080") || !strings.Contains(env, "SSL_CERT_FILE=/tmp/ca.pem") {
		t.Fatalf("expected proxy & CA env propagation, got:\n%s", env)
	}
}

func TestRank1_ReviewEvidenceForTaskHMACAndProxyExactPort(t *testing.T) {
	const taskID int64 = 99811
	var storedHex string
	SetMarkerKeyVaultHooks(
		func(tid int64) string {
			if tid == taskID {
				return storedHex
			}
			return ""
		},
		func(tid int64, hexKey string) {
			if tid == taskID {
				storedHex = hexKey
			}
		},
	)
	t.Cleanup(func() { SetMarkerKeyVaultHooks(nil, nil) })

	marker := MintValidationMarker(taskID, "validate")
	if storedHex == "" {
		t.Fatalf("expected marker key save hook to persist key into Vault")
	}

	// Checkpoint JSON must NOT store plaintext marker_hmac_key
	rt := NewCRSRuntime(taskID, nil)
	defer CloseTaskCRSRuntime(taskID)
	rt.SetWorkRoot(t.TempDir())
	cp := rt.snapshotCheckpoint()
	if cp.MarkerHMACKey != "" {
		t.Fatalf("CRSCheckpoint must not persist plaintext marker_hmac_key on disk, got len=%d", len(cp.MarkerHMACKey))
	}

	// Valid HMAC marker passes ReviewEvidenceForTask; tampered/forged marker fails
	goodRev := ReviewEvidenceForTask(taskID, "high", "SQLi", "GET https://example.com/item?id=1\nHTTP/1.1 200 OK\n"+marker)
	forgedRev := ReviewEvidenceForTask(taskID, "high", "SQLi", "GET https://example.com/item?id=1\nHTTP/1.1 200 OK\nvalidate:deadbeef:000000000000:pass")
	checkOK := func(r EvidenceReview) bool {
		for _, c := range r.Checks {
			if c.ID == "machine_verify" {
				return c.OK
			}
		}
		return false
	}
	if !checkOK(goodRev) {
		t.Fatalf("expected signed HMAC marker to pass machine_verify")
	}
	if checkOK(forgedRev) {
		t.Fatalf("forged HMAC marker must NOT pass machine_verify")
	}

	// Exact proxyHostPort check: dialing proxy host on a DIFFERENT port (non-proxy port) must fail strict IP RoE
	sshSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("should-never-reach"))
	}))
	defer sshSrv.Close()

	gov := getOrInitTaskBountyGovernor(taskID)
	_ = gov.SetPolicy(guard.BountyScopePolicy{
		ProgramName:        "ExactProxyPortCheck",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: true,
		AllowPrivateLab:    false,
	})
	t.Cleanup(func() { CleanupTaskBountyGovernor(taskID) })

	ts := NewToolSet(nil, "proxy-port-check")
	ts.SetTaskID(taskID)
	ts.SetEgressProxy("http://127.0.0.1:65530", "")
	client, err := ts.buildHTTPClient(nil, false, true, 2*time.Second)
	if err != nil {
		t.Fatalf("buildHTTPClient failed: %v", err)
	}
	// Dialing sshSrv.URL (127.0.0.1:<ephemeral>) directly bypasses proxy or even without proxy,
	// Test transport directly with proxyHostPort differing from server port
	tr := buildTaskSessionTransport(taskID, "http://127.0.0.1:65530")
	directReq, _ := http.NewRequest("GET", sshSrv.URL, nil)
	if resp, derr := (&http.Client{Transport: tr, Timeout: 2 * time.Second}).Do(directReq); derr == nil {
		resp.Body.Close()
		t.Fatalf("expected non-proxy port on 127.0.0.1 to be blocked by exact proxyHostPort check")
	}
	_ = client
}

func TestRank1_ProgramEnvScopeImmutabilityFailClosedTransportAndPrimitiveClass(t *testing.T) {
	ts := NewToolSet(nil, "r1-program-env")
	ts.SetTaskID(99812)
	t.Cleanup(func() { CleanupTaskBountyGovernor(99812) })
	ts.SetProgramProfile(&db.ProgramProfile{
		AllowedHosts: []string{"api.example.com", "*.example.com"},
		DeniedHosts:  []string{"billing.example.com"},
		DryRun:       true,
		RPS:          2.5,
	})
	envJoined := strings.Join(ts.pythonExecEnv(), "\n")
	for _, want := range []string{
		"ARTEX_PROGRAM_ALLOWED_HOSTS=api.example.com,*.example.com",
		"ARTEX_PROGRAM_DENIED_HOSTS=billing.example.com",
		"ARTEX_PROGRAM_DRY_RUN=1",
		"ARTEX_PROGRAM_MAX_RPS=2.5",
	} {
		if !strings.Contains(envJoined, want) {
			t.Fatalf("expected pythonExecEnv to contain %q, got:\n%s", want, envJoined)
		}
	}

	// LLM tool call must NOT weaken DisallowPrivateIPs=true or activate AllowPrivateLab=true
	_, _ = ts.bountySetScopePolicy().Call(context.Background(), json.RawMessage(`{
		"program_name": "AttemptBypass",
		"in_scope_domains": ["*"],
		"allow_private_lab": true,
		"disallow_private_ips": false
	}`), nil)
	pol, _ := GetTaskBountySnapshot(99812)
	if pol.AllowPrivateLab || !pol.DisallowPrivateIPs {
		t.Fatalf("bounty_set_scope_policy must ignore LLM private-lab lowering: %+v", pol)
	}

	// Malformed proxy URL must produce a fail-closed Transport, NEVER falling back to open net.Dialer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("unreachable"))
	}))
	defer srv.Close()
	failTr := buildTaskSessionTransport(99812, "://invalid-proxy-scheme")
	req, _ := http.NewRequest("GET", srv.URL, nil)
	if resp, err := (&http.Client{Transport: failTr, Timeout: 2 * time.Second}).Do(req); err == nil {
		resp.Body.Close()
		t.Fatalf("expected buildTaskSessionTransport with invalid proxy URL to fail closed")
	}

	// Forged :pass marker must NOT trigger DispatchVariantIntents even when VariantIntentsEnabled
	prevVarFn := VariantIntentsEnabledFn
	prevInfoFn := FindingAssetInfoFn
	prevSimFn := SimilarEndpointsFn
	VariantIntentsEnabledFn = func() bool { return true }
	FindingAssetInfoFn = func(int64) (string, int64, []string, string, int64, bool) {
		return "example.com", 42, []string{"go"}, "https://example.com/a", 10, true
	}
	SimilarEndpointsFn = func(int64, string, int64, int64, int) ([]db.Asset, error) {
		return []db.Asset{{ID: 11, URL: "https://example.com/b"}}, nil
	}
	t.Cleanup(func() {
		VariantIntentsEnabledFn = prevVarFn
		FindingAssetInfoFn = prevInfoFn
		SimilarEndpointsFn = prevSimFn
	})
	if n, _ := DispatchVariantIntents(ts, "sqli", "high", "validate:deadbeef:000000000000:pass", 1, 1, []int64{10}); n != 0 {
		t.Fatalf("forged marker dispatched %d variant intents", n)
	}

	// PrimitiveClass hybrid normalization check
	if ClassXSS != PrimitiveClass("XSS") {
		t.Fatalf("expected ClassXSS == XSS, got %q", ClassXSS)
	}
	if got := normalizePrimitiveClass("USE_AFTER_FREE_HAZARD"); got != ClassMemoryCorruption {
		t.Fatalf("expected USE_AFTER_FREE_HAZARD -> MEMORY_CORRUPTION, got %q", got)
	}
	if got := normalizePrimitiveClass("DOM_XSS"); got != ClassXSS {
		t.Fatalf("expected DOM_XSS -> XSS, got %q", got)
	}
	if got := normalizePrimitiveClass("SQLI_UNION"); got != ClassArbitraryRead {
		t.Fatalf("expected SQLI_UNION -> ARBITRARY_READ, got %q", got)
	}
}
