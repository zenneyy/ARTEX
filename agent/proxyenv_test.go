package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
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
