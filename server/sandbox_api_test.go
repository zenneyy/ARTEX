package server

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

func TestSandboxAPI_StatusAndVerify_TwoContainerMode(t *testing.T) {
	workDir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(workDir, "tasks"), 0o770)

	prev := sandbox.ActiveRunner()
	t.Cleanup(func() { sandbox.SetActiveRunner(prev) })

	// Spin up an isolated RunnerServer mimicking artex-runner
	token := "sandbox-api-test-token"
	rsrv := sandbox.NewRunnerServer(token, workDir, os.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	httpSrv := &http.Server{Handler: rsrv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	sandbox.SetActiveRunner(sandbox.NewRemoteRunner("http://"+ln.Addr().String(), token))

	s := &Server{
		m:            &Manager{dir: workDir},
		skillDir:     t.TempDir(),
		listenAddr:   "127.0.0.1:8787",
		tlsEnabled:   false,
		controlPorts: []int{8787, 5432},
	}

	// 1. GET /api/sandbox/status returns both artex (Control) and artex-runner (Execution)
	wStatus := httptest.NewRecorder()
	s.sandboxStatus(wStatus, httptest.NewRequest("GET", "/api/sandbox/status", nil))
	if wStatus.Code != 200 {
		t.Fatalf("sandboxStatus HTTP %d: %s", wStatus.Code, wStatus.Body.String())
	}
	var statusResp struct {
		Mode    string `json:"mode"`
		Summary struct {
			ContainersTotal   int `json:"containers_total"`
			ContainersHealthy int `json:"containers_healthy"`
		} `json:"summary"`
		Containers []sandboxContainerDTO `json:"containers"`
	}
	if err := json.Unmarshal(wStatus.Body.Bytes(), &statusResp); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if statusResp.Mode != "two-container" || statusResp.Summary.ContainersTotal != 2 || statusResp.Summary.ContainersHealthy != 2 {
		t.Fatalf("unexpected two-container summary: %+v", statusResp)
	}
	if len(statusResp.Containers) != 2 || statusResp.Containers[0].Name != "artex" || statusResp.Containers[1].Name != "artex-runner" {
		t.Fatalf("unexpected containers rows: %+v", statusResp.Containers)
	}

	// 2. POST /api/sandbox/verify executes live probes
	wVerify := httptest.NewRecorder()
	s.sandboxVerify(wVerify, httptest.NewRequest("POST", "/api/sandbox/verify", nil))
	if wVerify.Code != 200 {
		t.Fatalf("sandboxVerify HTTP %d: %s", wVerify.Code, wVerify.Body.String())
	}
	var rep sandboxVerifyReport
	if err := json.Unmarshal(wVerify.Body.Bytes(), &rep); err != nil {
		t.Fatalf("decode verify report: %v", err)
	}
	if len(rep.Checks) < 6 {
		t.Fatalf("expected >= 6 verification checks, got %d", len(rep.Checks))
	}

	// Specifically verify connectivity, env scrub, and guard checks passed
	passedMap := map[string]bool{}
	for _, c := range rep.Checks {
		passedMap[c.ID] = c.Passed
	}
	for _, requiredID := range []string{"runner_connectivity", "runner_env_scrubbed", "guard_path_and_trap_floor"} {
		if !passedMap[requiredID] {
			t.Fatalf("expected verification check %q to pass; report=%+v", requiredID, rep)
		}
	}
}
