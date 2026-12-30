package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestProxyEnvEmptyIsNil(t *testing.T) {
	if env := proxyEnv("", ""); env != nil {
		t.Fatalf("proxyEnv(\"\", \"\") = %v, want nil (direct)", env)
	}
}

func TestProxyEnvSetsAllProxyForSocks5(t *testing.T) {
	// Capture-off egress path: a socks5 proxy, no MITM CA. ALL_PROXY must be set
	// (curl reads socks5 only from there), and no CA vars should appear.
	env := proxyEnv("socks5://10.0.0.1:1080", "")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"HTTP_PROXY=", "HTTPS_PROXY=", "ALL_PROXY=", "all_proxy="} {
		if !has(want) {
			t.Errorf("proxyEnv missing %s: %v", want, env)
		}
	}
	if has("SSL_CERT_FILE=") || has("CURL_CA_BUNDLE=") {
		t.Errorf("proxyEnv without CA must not inject CA vars: %v", env)
	}
}

func TestProxyEnvInjectsCAWhenRecording(t *testing.T) {
	env := proxyEnv("http://127.0.0.1:8788", "/data/ca.pem")
	has := func(prefix string) bool {
		for _, e := range env {
			if strings.HasPrefix(e, prefix) {
				return true
			}
		}
		return false
	}
	for _, want := range []string{"SSL_CERT_FILE=", "CURL_CA_BUNDLE=", "REQUESTS_CA_BUNDLE=", "NODE_EXTRA_CA_CERTS="} {
		if !has(want) {
			t.Errorf("proxyEnv with CA missing %s: %v", want, env)
		}
	}
}

func TestResolveProxyAllowEndpointsCachedAndSocks5h(t *testing.T) {
	u, hp, allowed, err := resolveProxyAllowEndpoints("socks5h://127.0.0.1:1081")
	if err != nil {
		t.Fatalf("resolveProxyAllowEndpoints failed: %v", err)
	}
	if u.Scheme != "socks5h" || hp != "127.0.0.1:1081" || !allowed["127.0.0.1:1081"] {
		t.Fatalf("unexpected resolved socks5h endpoints: u=%v hp=%q allowed=%v", u, hp, allowed)
	}
	if !proxyAllowsAddr("socks5h://127.0.0.1:1081", "127.0.0.1:1081") {
		t.Fatal("expected proxyAllowsAddr cache hit to return true")
	}
	// Mutating returned map must not pollute cache.
	allowed["127.0.0.1:1081"] = false
	if !proxyAllowsAddr("socks5h://127.0.0.1:1081", "127.0.0.1:1081") {
		t.Fatal("caller mutation leaked into proxyAllowCache")
	}
}

func TestBuildHTTPClientCheckRedirectHonorsExploitationModeDryRun(t *testing.T) {
	const taskID int64 = 99871
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "redirect-dryrun-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)
	ts.SetProgramProfile(&db.ProgramProfile{ExploitationMode: db.ExploitationModeDryRun})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			w.Header().Set("Location", "/target")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	cli, err := ts.buildHTTPClient(nil, true, true, 5*time.Second)
	if err != nil {
		t.Fatalf("buildHTTPClient: %v", err)
	}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL+"/start", nil)
	if _, err := cli.Do(req); err == nil || !strings.Contains(err.Error(), "dry-run") {
		t.Fatalf("expected CheckRedirect to block 307 POST in ExploitationModeDryRun, got err=%v", err)
	}
}

func TestPythonExecEnvForHost_InjectsProxyCAAuthStateAndIngestsTelemetry(t *testing.T) {
	const taskID int64 = 99872
	RegisterTaskCapability(taskID, db.CapabilityLevelUnlimited, db.StealthBalanced)
	SetTaskPlaywrightProfile(taskID, "/tmp/pw_state_99872.json")
	t.Cleanup(func() {
		SetTaskPlaywrightProfile(taskID, "")
		CleanupTaskTargetGuards(taskID)
		RegisterTaskCapability(taskID, 0, "")
	})

	ts := NewToolSet(nil, "py-env-test")
	ts.SetTaskID(taskID)
	ts.SetEgressProxy("http://127.0.0.1:8788", "/tmp/egress_ca.pem")

	env := ts.pythonExecEnvForHost("api.example.com")
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"HTTP_PROXY=http://127.0.0.1:8788",
		"HTTPS_PROXY=http://127.0.0.1:8788",
		"SSL_CERT_FILE=/tmp/egress_ca.pem",
		"REQUESTS_CA_BUNDLE=/tmp/egress_ca.pem",
		"ARTEX_AUTH_STORAGE_STATE=/tmp/pw_state_99872.json",
		"ARTEX_TASK_ID=99872",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("pythonExecEnvForHost missing %q in:\n%s", want, joined)
		}
	}

	telePath := filepath.Join(t.TempDir(), "guard_tele.jsonl")
	payload := `{"host":"lock.example.com","url":"https://lock.example.com/login","status_code":403,"lockout":true,"body":"Account locked"}` + "\n"
	if err := os.WriteFile(telePath, []byte(payload), 0644); err != nil {
		t.Fatal(err)
	}
	ingestPythonGuardTelemetry(taskID, telePath)
	if !IsHostAuthLocked(taskID, "https://lock.example.com/login") {
		t.Fatal("expected ingestPythonGuardTelemetry lockout event to update RecordTargetGuardSignal / IsHostAuthLocked")
	}
}
