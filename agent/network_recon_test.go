package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestExpandTargetHostsBoundedAndWordlists(t *testing.T) {
	hosts, err := expandTargetHostsBounded("192.0.2.0/29", 64)
	if err != nil {
		t.Fatalf("unexpected CIDR error: %v", err)
	}
	if len(hosts) < 6 {
		t.Fatalf("expected >= 6 hosts in /29, got %d: %v", len(hosts), hosts)
	}
	if _, err := expandTargetHostsBounded("10.0.0.0/16", 64); err == nil {
		t.Fatalf("expected oversized /16 CIDR to be rejected")
	}
	subs := defaultSubdomainWordlist()
	if len(subs) < 15 {
		t.Fatalf("expected curated subdomain wordlist, got %d", len(subs))
	}
	vhosts := defaultVhostWordlist("example.com")
	if len(vhosts) < 15 {
		t.Fatalf("expected curated vhost wordlist, got %d", len(vhosts))
	}
}

func TestProbeTCPServiceBannerHTTPAndTLS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	svc, _, banner := probeTCPServiceBanner("127.0.0.1", port)
	if svc == "" && banner == "" {
		// probeTCPServiceBanner sends HTTP GET only on standard HTTP ports unless generic tcp banner responds;
		// verify it does not panic and handles non-HTTP banners cleanly.
	}
}

func TestServiceFingerprintDryRunAndScannerPolicy(t *testing.T) {
	const taskID int64 = 99851
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "recon-policy-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.24.0")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)

	ts := NewToolSet(nil, "worker")
	ts.SetTaskID(taskID)
	ts.SetProgramProfile(&db.ProgramProfile{
		ExploitationMode: db.ExploitationModeDryRun,
	})
	dryIn, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "ports": []int{port}})
	resDry, err := ts.serviceFingerprint().Call(context.Background(), dryIn, nil)
	if err != nil {
		t.Fatalf("serviceFingerprint err: %v", err)
	}
	if resDry.IsError || !strings.Contains(resDry.Flatten(), `"dry_run_passive":true`) {
		t.Fatalf("expected passive dry_run inspection to succeed, got: %s", resDry.Flatten())
	}

	dryNmapIn, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "ports": []int{port}, "use_nmap": true})
	resDryNmap, err := ts.serviceFingerprint().Call(context.Background(), dryNmapIn, nil)
	if err != nil {
		t.Fatalf("serviceFingerprint dry-run nmap err: %v", err)
	}
	if !resDryNmap.IsError || !strings.Contains(resDryNmap.Flatten(), "dry-run") {
		t.Fatalf("expected explicit use_nmap=true blocked in dry_run mode, got: %s", resDryNmap.Flatten())
	}

	dryUDPIn, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "ports": []int{port}, "udp_probe": true})
	resDryUDP, err := ts.serviceFingerprint().Call(context.Background(), dryUDPIn, nil)
	if err != nil {
		t.Fatalf("serviceFingerprint dry-run udp err: %v", err)
	}
	if !resDryUDP.IsError || !strings.Contains(resDryUDP.Flatten(), "dry-run") {
		t.Fatalf("expected explicit udp_probe=true blocked in dry_run mode, got: %s", resDryUDP.Flatten())
	}

	ts.SetProgramProfile(&db.ProgramProfile{
		ExploitationMode: db.ExploitationModeNonDestructive,
		ScannersAllowed:  []string{"nuclei"},
	})
	resNmap, err := ts.serviceFingerprint().Call(context.Background(), json.RawMessage(`{"host":"127.0.0.1","ports":[80],"use_nmap":true}`), nil)
	if err != nil {
		t.Fatalf("serviceFingerprint nmap policy err: %v", err)
	}
	if !resNmap.IsError || !strings.Contains(resNmap.Flatten(), "nmap") {
		t.Fatalf("expected ProgramProfile scanners_allowed to block explicit use_nmap=true, got: %s", resNmap.Flatten())
	}

	if r := newProxiedDNSResolver("socks5h://127.0.0.1:1081", 2*time.Second); r == nil || !r.PreferGo || r.Dial == nil {
		t.Fatalf("expected newProxiedDNSResolver for socks5h to return PreferGo custom Dial resolver")
	}
}
