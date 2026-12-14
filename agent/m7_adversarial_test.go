package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent/validators"
)

func TestSOAPXXEPrologLiftingAndSchemaValidation(t *testing.T) {
	tpl := `<?xml version="1.0" encoding="utf-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><GetItem><name>artex_soap</name></GetItem></soapenv:Body></soapenv:Envelope>`
	xxeVal := `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>&xxe;`
	body, ct := serializeAPIFuzzBodyWithSpec(map[string]any{"name": xxeVal}, "text/xml", http.MethodPost, tpl, nil)
	if ct != "text/xml" {
		t.Fatalf("unexpected content-type: %s", ct)
	}
	out := string(body)
	dtIdx := strings.Index(out, "<!DOCTYPE foo")
	envIdx := strings.Index(out, "<soapenv:Envelope")
	if dtIdx < 0 || envIdx < 0 || dtIdx > envIdx {
		t.Fatalf("expected DOCTYPE lifted into prolog before <soapenv:Envelope>, got:\n%s", out)
	}
	if !strings.Contains(out, "<name>&xxe;</name>") {
		t.Fatalf("expected <name>&xxe;</name> in SOAP body, got:\n%s", out)
	}
}

func TestExecuteWebSocketProbeAvoidsDoubleAuthWhenSlotHeld(t *testing.T) {
	var authCalls atomic.Int32
	sess := &managedAPIFuzzSession{
		taskID: 9001,
		authFn: func(ctx context.Context, method, fullURL string) (bool, func(), string) {
			authCalls.Add(1)
			return false, func() {}, "blocked_once"
		},
	}
	m := NewAPIFuzzManager()
	// Already holding slot -> executeWebSocketProbe should NOT call sess.authFn a second time.
	heldCtx := WithProgramSlotHeld(context.Background())
	_ = m.executeWebSocketProbe(heldCtx, sess, apiBrainProbe{ProbeID: "p1"}, "http://127.0.0.1:1/ws", nil, func(msg string) map[string]any {
		return map[string]any{"error": msg}
	})
	if authCalls.Load() != 0 {
		t.Fatalf("expected 0 duplicate authFn calls when WithProgramSlotHeld is active, got %d", authCalls.Load())
	}

	// Without slot held -> authFn is enforced once.
	_ = m.executeWebSocketProbe(context.Background(), sess, apiBrainProbe{ProbeID: "p2"}, "https://example.com/ws", nil, func(msg string) map[string]any {
		return map[string]any{"error": msg}
	})
	if authCalls.Load() != 1 {
		t.Fatalf("expected 1 authFn call when slot not held, got %d", authCalls.Load())
	}
}

func TestGenericInvariant429RetryAndEchoSuppression(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/echo" {
			// Negative control: echoes back request param value unconditionally (must fail echo filter)
			_, _ = w.Write([]byte("echo: " + r.URL.RawQuery))
			return
		}
		if r.URL.Path == "/flaky" {
			n := hits.Add(1)
			if n == 2 { // 1st is baseline (200), 2nd is first probe -> 429, 3rd retries -> 200 diff
				w.Header().Set("Retry-After", "0")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			if n >= 3 {
				_, _ = w.Write([]byte("SECRET_ADMIN_GRANTED"))
				return
			}
			_, _ = w.Write([]byte("normal user"))
		}
	}))
	defer srv.Close()

	// Positive control with 429 retry
	res := runGenericInvariantDiff(
		context.Background(), srv.Client(),
		srv.URL+"/flaky", http.MethodPost, nil, "promote=true",
		srv.URL+"/flaky", nil, "",
		200, "SECRET_ADMIN_GRANTED", "", "", 0, "tok_m7",
		validators.TargetSpec{RateRetryLimit: 2, BackoffMaxMs: 50},
	)
	if res.Verdict != validators.VerdictPass || !res.RateLimited {
		t.Fatalf("expected VerdictPass + RateLimited=true after 429 retry, got verdict=%s rate=%v note=%s", res.Verdict, res.RateLimited, res.Note)
	}

	// Negative control: reflected baseline must fail
	resFP := runGenericInvariantDiff(
		context.Background(), srv.Client(),
		srv.URL+"/echo?q=MARKER_123", http.MethodGet, nil, "",
		srv.URL+"/echo?q=MARKER_123", nil, "",
		0, "MARKER_123", "", "", 0, "tok_fp",
	)
	if resFP.Verdict == validators.VerdictPass {
		t.Fatalf("expected non-divergent baseline reflection to be rejected, got Pass")
	}
}

func TestExtractEndpointMethodsFromFileIncludesDiscoveredRoutes(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "manifest.json")
	content := `{"discovered_routes":[{"url":"https://app.example.com/spa/admin","method":"GET"},{"route":"https://app.example.com/spa/profile"}]}`
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	specs, err := extractEndpointMethodsFromFile(tmp)
	if err != nil {
		t.Fatalf("extractEndpointMethodsFromFile: %v", err)
	}
	if len(specs) != 2 {
		t.Fatalf("expected 2 discovered_routes extracted, got %d: %+v", len(specs), specs)
	}
}

func TestScannersParseHostAndHTTPProbeIngest(t *testing.T) {
	nmapXML := `<nmaprun><host><address addr="10.20.30.40" addrtype="ipv4"/><hostnames><hostname name="api.example.com"/></hostnames><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" product="nginx" version="1.24.0"/></port></ports></host></nmaprun>`
	svcs := parseNmapXMLServices([]byte(nmapXML))
	if len(svcs) != 1 || svcs[0]["host"] != "api.example.com" || svcs[0]["port"] != 443 {
		t.Fatalf("unexpected nmap services parse: %+v", svcs)
	}

	rustOut := "Host: 192.0.2.10 ()\tPorts: 80/open/tcp//http///, 8443/open/tcp//https-alt///"
	rs := parseRustscanGreppable(rustOut)
	if len(rs) != 2 || rs[0]["host"] != "192.0.2.10" || rs[1]["port"] != 8443 {
		t.Fatalf("unexpected rustscan parse: %+v", rs)
	}

	massOut := `[{"ip":"198.51.100.7","ports":[{"port":6379,"proto":"tcp","status":"open","service":{"name":"redis","banner":"Redis 7.0"}}]}]`
	ms := parseMasscanJSON(massOut)
	if len(ms) != 1 || ms[0]["host"] != "198.51.100.7" || ms[0]["port"] != 6379 {
		t.Fatalf("unexpected masscan parse: %+v", ms)
	}

	ts := NewToolSet(nil, "worker")
	probeJSONL := "{\"url\":\"https://app.example.com/health\",\"status\":200,\"bytes\":128,\"server\":\"nginx/1.25.1\",\"title\":\"OK\"}\n"
	sum, err := ts.processCLIScanOutput(context.Background(), "http_probe", probeJSONL, 0)
	if err != nil {
		t.Fatalf("http_probe ingest failed: %v", err)
	}
	if sum["tool"] != "http_probe" {
		t.Fatalf("expected tool=http_probe, got %+v", sum)
	}
}

func TestBurpConnectivityFilterDoesNotTripOnValidationError(t *testing.T) {
	if isBurpConnectivityFailure("invalid input: target_url is out of scope", map[string]any{"status": "error"}) {
		t.Fatalf("argument/scope error must NOT trigger Burp circuit breaker")
	}
	if !isBurpConnectivityFailure("dial tcp 127.0.0.1:9876: connection refused", nil) {
		t.Fatalf("connection refused MUST trigger Burp circuit breaker")
	}
	// Ensure time import is used cleanly if needed
	_ = time.Millisecond
}
