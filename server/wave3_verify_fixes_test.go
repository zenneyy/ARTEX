package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestWave3EnsureSchemaForKindHTTPAllowsEmptyObject(t *testing.T) {
	m := ensureSchemaForKind("http", json.RawMessage(`{}`))
	if m["type"] != "object" {
		t.Fatalf("expected type=object, got %v", m["type"])
	}
	props, ok := m["properties"].(map[string]any)
	if !ok || len(props) != 0 {
		t.Fatalf("expected empty properties map for empty http schema, got %v", m["properties"])
	}
	if !isValidOptionalSchema(json.RawMessage(`{}`)) || !isValidOptionalSchema(nil) {
		t.Fatal("empty schema should pass isValidOptionalSchema")
	}
	if isValidOptionalSchema(json.RawMessage(`{bad`)) {
		t.Fatal("malformed JSON schema must be rejected")
	}
}

func TestWave3StaticURLForPrecheckCatchesTemplatedLoopback(t *testing.T) {
	cand, ok := staticURLForPrecheck("http://127.0.0.1:8787/{path}?k={v}")
	if !ok || cand != "http://127.0.0.1:8787/placeholder?k=placeholder" {
		t.Fatalf("expected static loopback precheck URL, got (%q, %v)", cand, ok)
	}
	if err := validateCustomToolSpec(context.Background(), "http", json.RawMessage(`{"url":"http://127.0.0.1:8787/{path}"}`), 8787); err == nil {
		t.Fatal("expected control-port loopback templated URL to be rejected at save time")
	}
	if _, ok := staticURLForPrecheck("https://{host}/{path}"); ok {
		t.Fatal("templated host must defer validation to runtime")
	}
}

func TestWave3ValidMaxTokensFieldAndSaveProfile(t *testing.T) {
	for _, valid := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens", "num_predict"} {
		if !isValidMaxTokensField(valid) {
			t.Fatalf("expected valid max_tokens_field %q", valid)
		}
	}
	for _, bad := range []string{"", "1bad", "bad-name", "bad;sql", strings.Repeat("a", 65)} {
		if isValidMaxTokensField(bad) {
			t.Fatalf("expected invalid max_tokens_field %q to be rejected", bad)
		}
	}
}

func TestWave3C2RelayHostKeyPinning(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	fp := ssh.FingerprintSHA256(sshPub)
	sum := sha256.Sum256(sshPub.Marshal())
	hexFP := hex.EncodeToString(sum[:])

	for _, candidate := range []string{fp, hexFP, "sha256:" + hexFP} {
		cb, err := resolveRelayHostKeyCallback(c2RelayCfg{HostKeyFP: candidate})
		if err != nil {
			t.Fatalf("resolveRelayHostKeyCallback(%q): %v", candidate, err)
		}
		if err := cb("relay:22", nil, sshPub); err != nil {
			t.Fatalf("expected matching fingerprint %q to succeed: %v", candidate, err)
		}
	}

	// Wrong key must fail.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	otherSSHPub, _ := ssh.NewPublicKey(otherPub)
	cb, _ := resolveRelayHostKeyCallback(c2RelayCfg{HostKeyFP: fp})
	if err := cb("relay:22", nil, otherSSHPub); err == nil {
		t.Fatal("expected mismatched host key to fail verification")
	}

	// Empty config without opt-in and without known_hosts must fail closed.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())
	if _, err := resolveRelayHostKeyCallback(c2RelayCfg{}); err == nil {
		t.Fatal("expected missing host key pinning config to fail closed")
	}
	if _, err := resolveRelayHostKeyCallback(c2RelayCfg{InsecureHostKey: true}); err != nil {
		t.Fatalf("expected explicit insecure_host_key opt-in to succeed: %v", err)
	}
}

func TestWave3LooksLikeIP(t *testing.T) {
	if !looksLikeIP("127.0.0.1") || !looksLikeIP("[::1]") || !looksLikeIP("2001:db8::1") {
		t.Fatal("expected valid IPv4/IPv6 to be recognized")
	}
	if looksLikeIP("999.999.999.999") || looksLikeIP("256.1.1.1") || looksLikeIP("example.com") {
		t.Fatal("expected out-of-range octet or hostname to return false")
	}
}

func TestWave3NormalizeProxyHostPortAndWalkSkillFiles(t *testing.T) {
	if got := normalizeProxyHostPort("http://127.0.0.1:7897"); got != "127.0.0.1:7897" {
		t.Fatalf("normalizeProxyHostPort = %q", got)
	}
	if got := normalizeProxyHostPort("socks5://127.0.0.1"); got != "127.0.0.1:1080" {
		t.Fatalf("normalizeProxyHostPort socks5 default = %q", got)
	}

	dir := t.TempDir()
	_ = os.MkdirAll(filepath.Join(dir, "scripts", "__pycache__"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: s\n---\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "scripts", "run.py"), []byte("print(1)\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "scripts", "bad.pyc"), []byte("x"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "scripts", "__pycache__", "run.cpython-312.pyc"), []byte("x"), 0o644)

	files, err := walkSkillFiles(dir)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(files, ",")
	if strings.Contains(joined, "__pycache__") || strings.Contains(joined, ".pyc") {
		t.Fatalf("expected __pycache__ and .pyc to be filtered, got %v", files)
	}
	if !strings.Contains(joined, "SKILL.md") || !strings.Contains(joined, "run.py") {
		t.Fatalf("expected valid files in walkSkillFiles, got %v", files)
	}
}

func TestWave3SSRFSafeDialContextForAllowsTrustedProxyLoopback(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			_ = c.Close()
		}
	}()

	addr := ln.Addr().String()
	// Untrusted dialer must block loopback.
	untrusted := ssrfSafeDialContextFor()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if conn, derr := untrusted(ctx, "tcp", addr); derr == nil {
		_ = conn.Close()
		t.Fatal("expected loopback dial without trusted proxy to be blocked")
	}

	// Explicit global_proxy whitelist must allow dialing that proxy address.
	trusted := ssrfSafeDialContextFor("http://" + addr)
	conn, derr := trusted(ctx, "tcp", addr)
	if derr != nil {
		t.Fatalf("expected trusted proxy %s to be allowed: %v", addr, derr)
	}
	_ = conn.Close()
}

