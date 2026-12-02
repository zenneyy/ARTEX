package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

func TestHardenedBashTool_LocalAndRemoteRunner(t *testing.T) {
	workDir := t.TempDir()
	t.Setenv("ARTEX_PG_DSN", "postgres://secret-user:pw@db:5432/artex")
	t.Setenv("OPENAI_API_KEY", "sk-must-not-leak")

	// Save & restore global runner around test.
	prev := sandbox.ActiveRunner()
	t.Cleanup(func() { sandbox.SetActiveRunner(prev) })

	// 1. Local runner mode with catastrophic floor + scrubbed env
	sandbox.SetActiveRunner(sandbox.NewLocalRunner(workDir))
	bashTool := NewHardenedBashTool()
	if bashTool.Name() != "Bash" {
		t.Fatalf("expected tool name Bash, got %q", bashTool.Name())
	}

	tc := &actool.ToolContext{
		WorkingDir: workDir,
		Env: []string{
			"HTTP_PROXY=http://127.0.0.1:8788",
			"OPENAI_API_KEY=bad-override",
		},
	}

	res, err := bashTool.Call(context.Background(), json.RawMessage(`{"command":"printenv ARTEX_PG_DSN OPENAI_API_KEY HTTP_PROXY || env"}`), tc)
	if err != nil {
		t.Fatalf("local hardened bash failed: %v", err)
	}
	out := res.Flatten()
	if strings.Contains(out, "postgres://secret-user") || strings.Contains(out, "sk-must-not-leak") || strings.Contains(out, "bad-override") {
		t.Fatalf("secret env leaked into HardenedBashTool local output: %q", out)
	}
	if !strings.Contains(out, "http://127.0.0.1:8788") {
		t.Fatalf("expected HTTP_PROXY preserved in HardenedBashTool, got: %q", out)
	}

	// 2. Remote runner mode over authenticated loopback TCP
	srv := sandbox.NewRunnerServer("tok-phase1", workDir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	sandbox.SetActiveRunner(sandbox.NewRemoteRunner("http://"+ln.Addr().String(), "tok-phase1"))

	rRes, err := bashTool.Call(context.Background(), json.RawMessage(`{"command":"echo REMOTE_OK && env"}`), tc)
	if err != nil {
		t.Fatalf("remote hardened bash failed: %v", err)
	}
	rOut := rRes.Flatten()
	if !strings.Contains(rOut, "REMOTE_OK") {
		t.Fatalf("expected REMOTE_OK from remote bash, got: %q", rOut)
	}
	if strings.Contains(rOut, "postgres://secret-user") || strings.Contains(rOut, "sk-must-not-leak") {
		t.Fatalf("secret env leaked into remote bash output: %q", rOut)
	}
}
