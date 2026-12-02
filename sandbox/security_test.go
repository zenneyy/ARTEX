package sandbox

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestScrubEnvironment_BlocksSecretsPreservesProxyAndGit(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://user:pass@db:5432/artex")
	t.Setenv("OPENAI_API_KEY", "sk-live-openai")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
	t.Setenv("ARTEX_SECRET_DIR", "/var/lib/artex-secrets")

	env := ScrubEnvironment([]string{
		"HTTP_PROXY=http://127.0.0.1:8788",
		"ARTEX_AUTH_STORAGE_STATE=/tmp/state.json",
		"JWT_KEY=should-be-dropped",
		"ARTEX_RUNNER_TOKEN=should-be-dropped",
	})

	kv := map[string]string{}
	for _, e := range env {
		idx := strings.IndexByte(e, '=')
		if idx > 0 {
			kv[e[:idx]] = e[idx+1:]
		}
	}

	for _, forbidden := range []string{"ARTEX_PG_DSN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ARTEX_SECRET_DIR", "JWT_KEY", "ARTEX_RUNNER_TOKEN"} {
		if _, ok := kv[forbidden]; ok {
			t.Fatalf("expected %s scrubbed from env, got present", forbidden)
		}
	}
	if kv["HTTP_PROXY"] != "http://127.0.0.1:8788" {
		t.Fatalf("expected HTTP_PROXY preserved, got %q", kv["HTTP_PROXY"])
	}
	if kv["ARTEX_AUTH_STORAGE_STATE"] != "/tmp/state.json" {
		t.Fatalf("expected ARTEX_AUTH_STORAGE_STATE preserved, got %q", kv["ARTEX_AUTH_STORAGE_STATE"])
	}
	if kv["GIT_CONFIG_KEY_0"] != "core.hooksPath" || kv["GIT_CONFIG_VALUE_0"] != "/dev/null" {
		t.Fatalf("expected SafeGitEnv hooks lock, got %+v", kv)
	}
}

func TestProcessJailSandbox_RejectsSiblingAndSymlinkEscape(t *testing.T) {
	parent := t.TempDir()
	jailDir := filepath.Join(parent, "jail_1")
	siblingDir := filepath.Join(parent, "jail_10")
	if err := os.MkdirAll(jailDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(siblingDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideFile := filepath.Join(siblingDir, "secret.txt")
	if err := os.WriteFile(outsideFile, []byte("top-secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	sbx := &ProcessJailSandbox{id: "jail_test", workDir: jailDir}
	if err := sbx.WriteFile("../jail_10/evil.txt", []byte("x"), 0o644); err == nil {
		t.Fatalf("expected sibling prefix traversal ../jail_10 to be rejected")
	}
	if _, err := sbx.ReadFile("../jail_10/secret.txt"); err == nil {
		t.Fatalf("expected sibling prefix read traversal ../jail_10 to be rejected")
	}

	linkPath := filepath.Join(jailDir, "escape_link")
	if err := os.Symlink(outsideFile, linkPath); err == nil {
		if _, rerr := sbx.ReadFile("escape_link"); rerr == nil {
			t.Fatalf("expected symlink escape to be rejected")
		}
		if werr := sbx.WriteFile("escape_link", []byte("pwn"), 0o644); werr == nil {
			t.Fatalf("expected symlink write escape to be rejected")
		}
	}
}

func TestRunnerRPC_AuthAndConfinement(t *testing.T) {
	allowedDir := t.TempDir()
	outsideDir := t.TempDir()
	token := "phase1-test-bearer-token-123"

	t.Setenv("ARTEX_PG_DSN", "postgres://user:pw@host:5432/db")
	t.Setenv("OPENAI_API_KEY", "sk-runner-test-leak-check")

	srv := NewRunnerServer(token, allowedDir)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	httpSrv := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = httpSrv.Serve(ln) }()
	defer httpSrv.Close()

	baseURL := "http://" + ln.Addr().String()

	// 1. Unauthorized client must fail 401
	unauth := NewRemoteRunner(baseURL, "wrong-token")
	if _, err := unauth.Exec(context.Background(), ExecRequest{ShellCommand: "echo hi", WorkingDir: allowedDir}); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 on wrong runner token, got %v", err)
	}

	// 2. Authorized client attempting working_dir outside allowedDir must fail 400
	client := NewRemoteRunner(baseURL, token)
	if _, err := client.Exec(context.Background(), ExecRequest{ShellCommand: "echo hi", WorkingDir: outsideDir}); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("expected 400 confinement error for %s, got %v", outsideDir, err)
	}

	// 3. Valid execution inside allowedDir runs cleanly and has zero leaked secrets
	cmdStr := "echo PG=$ARTEX_PG_DSN OAI=$OPENAI_API_KEY OK=yes"
	if runtime.GOOS == "windows" {
		cmdStr = "echo PG=%ARTEX_PG_DSN% OAI=%OPENAI_API_KEY% OK=yes"
	}
	res, err := client.Exec(context.Background(), ExecRequest{
		ShellCommand: cmdStr,
		WorkingDir:   allowedDir,
		Timeout:      10 * time.Second,
	})
	if err != nil {
		t.Fatalf("valid remote exec failed: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Output, "OK=yes") {
		t.Fatalf("unexpected remote exec output: %+v", res)
	}
	if strings.Contains(res.Output, "postgres://") || strings.Contains(res.Output, "sk-runner-test-leak-check") {
		t.Fatalf("secret leaked into remote runner child env: %q", res.Output)
	}
}

func TestProbeBwrap_And_LocalExecRespectsDisableFlag(t *testing.T) {
	workDir := t.TempDir()

	// WrapCommandWithBwrap respects ARTEX_DISABLE_BWRAP=1
	t.Setenv("ARTEX_DISABLE_BWRAP", "1")
	prog, args, wrapped := WrapCommandWithBwrap(workDir, "sh", []string{"-c", "echo ok"})
	if wrapped || prog != "sh" || len(args) != 2 {
		t.Fatalf("expected ARTEX_DISABLE_BWRAP=1 to bypass wrapping, got wrapped=%v prog=%q args=%v", wrapped, prog, args)
	}

	// ProbeBwrap executes cleanly (returns bool honestly based on kernel/bwrap availability)
	supported := ProbeBwrap()
	t.Logf("ProbeBwrap() = %v on %s", supported, runtime.GOOS)

	// LocalRunner executes cleanly regardless of whether kernel allows unprivileged bwrap
	t.Setenv("ARTEX_DISABLE_BWRAP", "")
	res, err := (&LocalRunner{}).Exec(context.Background(), ExecRequest{
		ShellCommand: "echo runner-bwrap-check",
		WorkingDir:   workDir,
		Timeout:      10 * time.Second,
	})
	if err != nil {
		t.Fatalf("LocalRunner failed: %v", err)
	}
	if res.ExitCode != 0 || !strings.Contains(res.Output, "runner-bwrap-check") {
		t.Fatalf("unexpected LocalRunner result: %+v", res)
	}
}
