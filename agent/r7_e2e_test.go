package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/guard"
)

func TestR7_BlackboardMultiPairSynthesisNoPin(t *testing.T) {
	taskID := int64(99702)
	defer CloseTaskCRSRuntime(taskID)

	pg := NewPrimitiveGraph()
	pg.Register(Primitive{
		Class:      ClassInfoLeak,
		Name:       "InfoLeak-Alpha (ASLR)",
		Confidence: "verified",
		Yields:     []Capability{{Type: "BASE_ADDRESS", Key: "LIBC_BASE", Value: "0x7f1000"}},
	})
	pg.Register(Primitive{
		Class:      ClassInfoLeak,
		Name:       "InfoLeak-Beta (API Token)",
		Confidence: "verified",
		Yields:     []Capability{{Type: "CREDENTIAL", Key: "ADMIN_JWT", Value: "eyJ..."}},
	})
	pg.Register(Primitive{
		Class:      ClassMemoryCorruption,
		Name:       "MemCorrupt-One",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "BASE_ADDRESS", Key: "LIBC_BASE"}},
	})
	pg.Register(Primitive{
		Class:      ClassMemoryCorruption,
		Name:       "MemCorrupt-Two",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "BASE_ADDRESS", Key: "LIBC_BASE"}},
	})
	pg.Register(Primitive{
		Class:      ClassSSRFPivot,
		Name:       "SSRF-Internal-Pivot",
		Confidence: "verified",
		Yields:     []Capability{{Type: "CREDENTIAL", Key: "CLOUD_TOKEN", Value: "tok"}},
	})
	pg.Register(Primitive{
		Class:      ClassAuthBypass,
		Name:       "AuthBypass-Beta-Token",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "CREDENTIAL", Key: "ADMIN_JWT"}},
	})
	pg.Register(Primitive{
		Class:      ClassAuthBypass,
		Name:       "AuthBypass-Cloud-IAM",
		Confidence: "verified",
		Requires:   []Requirement{{Type: "CREDENTIAL", Key: "CLOUD_TOKEN"}},
	})

	tb := GetTaskBlackboard(taskID)
	snap := tb.ComputeSnapshot(pg)

	goals := map[string]bool{}
	for _, ch := range snap.ReadyChains {
		if ch.TotalSteps >= 2 {
			goals[ch.GoalPrimitive.Name] = true
		}
	}
	for _, want := range []string{"MemCorrupt-One", "MemCorrupt-Two", "AuthBypass-Beta-Token", "AuthBypass-Cloud-IAM"} {
		if !goals[want] {
			t.Fatalf("expected non-pinned multi-step ReadyChain for %q, got goals=%v", want, goals)
		}
	}
}

func TestR7_HarvestReconArtifactsAndScopedClient(t *testing.T) {
	taskID := int64(99703)
	defer CloseTaskCRSRuntime(taskID)

	rt := GetTaskCRSRuntime(taskID, nil)
	tmp := t.TempDir()
	reconDir := filepath.Join(tmp, "api_recon_static")
	_ = os.MkdirAll(reconDir, 0o755)
	_ = os.WriteFile(filepath.Join(reconDir, "api_static.txt"), []byte("/api/v2/admin/audit\nhttps://app.example.local/api/v2/export\n"), 0o644)
	_ = os.WriteFile(filepath.Join(reconDir, "route_map.json"), []byte(`{"ADMIN_AUDIT":{"link":"/admin/audit-logs"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(reconDir, "permissions_tree.json"), []byte(`{"entries":{"BILLING_EXPORT":{"code":"BILLING_EXPORT","url":"/billing/export"}}}`), 0o644)

	rt.QueueEndpoint(CRSSeedEndpoint{Method: "GET", URL: "https://app.example.local/", Source: "seed"})
	scopeFn := func(raw string) bool {
		u, err := url.Parse(raw)
		return err == nil && u.Hostname() == "app.example.local"
	}
	addedEP, _, _ := rt.HarvestReconArtifacts(tmp, scopeFn)
	if addedEP < 4 {
		t.Fatalf("expected at least 4 harvested endpoints from api_static/route_map/permissions_tree, got %d", addedEP)
	}

	// Verify NewTaskScopedHTTPClient enforces dial-time scope / private-IP guard.
	gov := getOrInitTaskBountyGovernor(taskID)
	if err := gov.SetPolicy(guard.BountyScopePolicy{
		InScopeDomains:     []string{"93.184.216.34"},
		AllowPrivateLab:    false,
		DisallowPrivateIPs: true,
	}); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}
	cli, err := NewTaskScopedHTTPClient(taskID, 3*time.Second, "", false)
	if err != nil {
		t.Fatalf("NewTaskScopedHTTPClient: %v", err)
	}
	if _, gErr := cli.Get("http://127.0.0.1:9/"); gErr == nil || !strings.Contains(gErr.Error(), "dial-time RoE") {
		t.Fatalf("expected dial-time RoE block on loopback when AllowPrivateLab=false, got %v", gErr)
	}
}

func TestR7_APIReconHarvestStaticLiveLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><script src="/static/app.js"></script><a href="/about">About</a></body></html>`))
		case "/static/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte(`fetch("/api/v2/users"); fetch("/api/v2/admin/secrets");`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	u, _ := url.Parse(srv.URL)
	srvPort, _ := strconv.Atoi(u.Port())
	taskID := int64(99704)
	defer CloseTaskCRSRuntime(taskID)

	gov := getOrInitTaskBountyGovernor(taskID)
	if err := gov.SetPolicy(guard.BountyScopePolicy{
		InScopeDomains:     []string{u.Hostname(), "127.0.0.1"},
		InScopePorts:       []int{srvPort},
		AllowPrivateLab:    true,
		DisallowPrivateIPs: false,
	}); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}

	ts := NewToolSet(nil, "")
	ts.SetTaskID(taskID)
	ts.SetRunDir(t.TempDir())

	rawIn, _ := json.Marshal(map[string]any{
		"url": srv.URL + "/",
	})
	res, err := ts.apiReconHarvestStatic().Call(context.Background(), rawIn, nil)
	if err != nil {
		t.Fatalf("apiReconHarvestStatic transport error: %v", err)
	}
	flat := res.Flatten()
	if !strings.Contains(flat, "api_static.txt") {
		t.Fatalf("expected api_static.txt artifact count in output, got: %s", flat)
	}
	rt := ts.CRSRuntime()
	if rt == nil || len(rt.SnapshotEndpoints()) < 1 {
		t.Fatalf("expected CRSRuntime to have queued endpoints from harvest_static.py, got count=%d", func() int {
			if rt == nil {
				return 0
			}
			return len(rt.SnapshotEndpoints())
		}())
	}
}
