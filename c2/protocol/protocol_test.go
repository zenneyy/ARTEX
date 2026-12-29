package protocol

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/Autumn-27/artex/config"
)

func TestSessionKeyDeterministicAndBound(t *testing.T) {
	secret := []byte("bootstrap-secret-32-bytes-long!!!")
	k1, err := DeriveSessionKey(secret, "lt", "sess-1")
	if err != nil {
		t.Fatal(err)
	}
	k2, _ := DeriveSessionKey(secret, "lt", "sess-1")
	if !bytes.Equal(k1, k2) {
		t.Fatal("same inputs must derive the same key")
	}
	k3, _ := DeriveSessionKey(secret, "lt", "sess-2")
	if bytes.Equal(k1, k3) {
		t.Fatal("different session must derive a different key")
	}
	if len(k1) != SessionKeyLen {
		t.Fatalf("key length %d", len(k1))
	}
}

func TestSealOpenAndTamper(t *testing.T) {
	key, _ := DeriveSessionKey([]byte("secret"), "lt", "s1")
	enc, err := Seal(key, []byte(`{"ts":1,"seq":1}`))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := Open(key, enc)
	if err != nil || string(pt) != `{"ts":1,"seq":1}` {
		t.Fatalf("open: %v %q", err, pt)
	}
	// 篡改密文必须失败，且不能返回部分明文。
	raw := []byte(enc)
	raw[len(raw)/2] ^= 0xff
	if _, err := Open(key, string(raw)); err == nil {
		t.Fatal("tampered ciphertext must fail")
	}
	other, _ := DeriveSessionKey([]byte("secret"), "lt", "s2")
	if _, err := Open(other, enc); err == nil {
		t.Fatal("wrong session key must fail")
	}
}

func TestSignVerify(t *testing.T) {
	body := []byte(`{"payload_token":"abc","ts":123}`)
	sig := Sign([]byte("sec"), body)
	if !VerifySign([]byte("sec"), body, sig) {
		t.Fatal("valid signature rejected")
	}
	if VerifySign([]byte("sec"), append(body, 'x'), sig) {
		t.Fatal("signature must bind the exact body")
	}
	if VerifySign([]byte("other"), body, sig) {
		t.Fatal("wrong secret accepted")
	}
}

func TestClockAndReplay(t *testing.T) {
	if err := CheckTS(time.Now().Unix()); err != nil {
		t.Fatal(err)
	}
	if err := CheckTS(time.Now().Add(-10 * time.Minute).Unix()); err == nil {
		t.Fatal("old timestamp accepted")
	}
	g := NewReplayGuard()
	ts := time.Now().Unix()
	if err := g.UseNonce("n1", ts); err != nil {
		t.Fatal(err)
	}
	if err := g.UseNonce("n1", ts); err != ErrReplay {
		t.Fatalf("nonce replay: %v", err)
	}
	if err := g.NextSeq("s", 2); err != nil {
		t.Fatal(err)
	}
	if err := g.NextSeq("s", 2); err != ErrReplay {
		t.Fatalf("seq replay: %v", err)
	}
	if err := g.NextSeq("s", 3); err != nil {
		t.Fatal(err)
	}
}

// 会话密钥被丢弃后，重放游标也要能回收；否则 seqs 随注册次数无限增长。
func TestForgetSessionDropsSequenceCursor(t *testing.T) {
	g := NewReplayGuard()
	if err := g.NextSeq("sid-1", 5); err != nil {
		t.Fatal(err)
	}
	g.ForgetSession("sid-1")
	if err := g.NextSeq("sid-1", 1); err != nil {
		t.Fatalf("after ForgetSession a new session must start from seq 1: %v", err)
	}
	g.ForgetSession("missing")
}

func TestConfigFromRuntimeAndGuardOverrides(t *testing.T) {
	prev := config.Snapshot().Config.C2
	t.Cleanup(func() {
		config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
			s.Config.C2 = prev
		})
	})

	config.UpdateSnapshot(func(s *config.RuntimeSnapshot) {
		s.Config.C2.MaxOutputBytes = 4 << 20
	})
	cfg := ConfigFromRuntime()
	if cfg.MaxBody <= DefaultMaxBody {
		t.Fatalf("expected MaxBody > DefaultMaxBody when MaxOutputBytes=4MiB, got %d", cfg.MaxBody)
	}
	if cfg.MaxClockSkew != DefaultMaxClockSkew {
		t.Fatalf("expected MaxClockSkew=%v, got %v", DefaultMaxClockSkew, cfg.MaxClockSkew)
	}

	custom := NewReplayGuardWithConfig(Config{MaxClockSkew: 30 * time.Second, MaxBody: 2 << 20})
	if custom.Config().MaxBody != 2<<20 || custom.Config().MaxClockSkew != 30*time.Second {
		t.Fatalf("unexpected custom guard config: %+v", custom.Config())
	}
	if err := custom.CheckTS(time.Now().Add(-45 * time.Second).Unix()); err != ErrClockSkew {
		t.Fatalf("expected ErrClockSkew for 45s old timestamp with 30s skew, got %v", err)
	}
}

func TestNonceMinHeapIncrementalExpiry(t *testing.T) {
	g := NewReplayGuardWithConfig(Config{MaxClockSkew: 10 * time.Second})
	// Insert 1000 nonces expiring at t=100..110 (ts=90..100 + 10s skew)
	for i := 0; i < 1000; i++ {
		ts := int64(90 + (i % 10))
		if err := g.useNonceAt(fmt.Sprintf("n-%d", i), ts, 100); err != nil {
			t.Fatalf("insert %d: %v", i, err)
		}
	}
	if len(g.nonces) != 1000 || len(g.nonceHeap) != 1000 {
		t.Fatalf("expected 1000 tracked nonces, got map=%d heap=%d", len(g.nonces), len(g.nonceHeap))
	}
	// Duplicate before expiry must still reject.
	if err := g.useNonceAt("n-0", 95, 100); err != ErrReplay {
		t.Fatalf("expected ErrReplay before expiry, got %v", err)
	}
	// Advance time to 105: entries with ts < 95 (exp < 105) must be evicted incrementally.
	if err := g.useNonceAt("fresh-1", 105, 105); err != nil {
		t.Fatalf("fresh insert failed: %v", err)
	}
	if _, stillThere := g.nonces["n-0"]; stillThere {
		t.Fatal("expired nonce n-0 should have been evicted")
	}
	if _, stillLive := g.nonces["n-9"]; !stillLive {
		t.Fatal("unexpired nonce n-9 should still be retained")
	}
	// Advance past all earlier nonces: all 1000 should be gone.
	if err := g.useNonceAt("fresh-2", 200, 200); err != nil {
		t.Fatalf("fresh-2 failed: %v", err)
	}
	if len(g.nonces) != 1 || len(g.nonceHeap) != 1 {
		t.Fatalf("expected only fresh-2 left, got map=%d heap=%d", len(g.nonces), len(g.nonceHeap))
	}
}
