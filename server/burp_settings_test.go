package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vault"
)

func TestBurpSettings_TestChannelsAndUpstreamCA(t *testing.T) {
	// Mock Burp REST (:1337) & Proxy (:8080) TCP listeners
	restSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-API-Key") != "burp-test-secret-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"version":"2026.1"}`))
	}))
	defer restSrv.Close()

	// Mock HTTPS CA cert PEM
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "PortSwigger CA"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	dir := t.TempDir()
	caPath, err := applyUpstreamBurpCA(nil, nil, dir, caPEM)
	if err != nil || !strings.HasSuffix(caPath, burpUpstreamCAFilename) {
		t.Fatalf("applyUpstreamBurpCA failed: path=%q err=%v", caPath, err)
	}

	s := &Server{}
	body, _ := json.Marshal(map[string]any{
		"rest_url":  restSrv.URL,
		"proxy_url": restSrv.URL,
		"mcp_url":   "http://169.254.169.254:9876/sse",
		"api_key":   "burp-test-secret-123",
	})
	req := httptest.NewRequest(http.MethodPost, "/api/settings/burp/test", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.testBurpSettings(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("unexpected HTTP %d: %s", w.Code, w.Body.String())
	}
	var out struct {
		OK       bool `json:"ok"`
		Channels map[string]struct {
			OK     bool   `json:"ok"`
			Status int    `json:"status"`
			Detail string `json:"detail"`
		} `json:"channels"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.Channels["rest_api"].OK || out.Channels["rest_api"].Status != http.StatusOK {
		t.Fatalf("expected rest_api probe OK with X-API-Key, got: %+v", out.Channels["rest_api"])
	}
	if !out.Channels["proxy"].OK {
		t.Fatalf("expected proxy TCP probe OK, got: %+v", out.Channels["proxy"])
	}
	if out.Channels["official_mcp"].OK || !strings.Contains(strings.ToLower(out.Channels["official_mcp"].Detail), "link-local") && !strings.Contains(strings.ToLower(out.Channels["official_mcp"].Detail), "ssrf") && !strings.Contains(out.Channels["official_mcp"].Detail, "169.254.169.254") {
		t.Fatalf("expected official_mcp metadata target to be SSRF-blocked, got: %+v", out.Channels["official_mcp"])
	}

	// Vault-sealed burp_api_key roundtrip if Postgres available
	dsn := db.ResolvePGDSN()
	if dsn == "" {
		t.Skipf("ARTEX_PG_DSN unset — skipping PG Vault burp_api_key test")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	_, err = vault.Open(dir, dir, pg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.RegisterSecretCipher(nil, nil) })

	srv := &Server{m: &Manager{pg: pg, dir: dir}}
	srv.initBurpSettings()
	t.Cleanup(func() {
		agent.SetBurpConfigResolver(nil)
		_ = pg.SetSetting(settingBurpAPIKey, "")
	})
	putBody, _ := json.Marshal(map[string]any{
		"enabled":  true,
		"host":     "127.0.0.1",
		"api_key":  "vault-burp-live-secret-999",
		"rest_url": restSrv.URL,
	})
	pw := httptest.NewRecorder()
	srv.putBurpSettings(pw, httptest.NewRequest(http.MethodPut, "/api/settings/burp", bytes.NewReader(putBody)))
	if pw.Code != http.StatusOK {
		t.Fatalf("putBurpSettings HTTP %d: %s", pw.Code, pw.Body.String())
	}
	rawStored, _, _ := pg.GetSettingRaw(settingBurpAPIKey)
	if strings.Contains(rawStored, "vault-burp-live-secret") || !strings.HasPrefix(rawStored, "vault:v1:") {
		t.Fatalf("expected vault:v1 sealed burp_api_key, got %q", rawStored)
	}
	plainStored, _, decErr := pg.GetSetting(settingBurpAPIKey)
	if decErr != nil || plainStored != "vault-burp-live-secret-999" {
		t.Fatalf("expected GetSetting transparent unseal, got %q err=%v", plainStored, decErr)
	}
	resolved := agent.ResolveBurpConfig()
	if resolved.APIKey != "vault-burp-live-secret-999" || !resolved.Enabled {
		t.Fatalf("unexpected ResolveBurpConfig: %+v", resolved)
	}
	// Preserve masked placeholder on update
	putMasked, _ := json.Marshal(map[string]any{"host": "127.0.0.1", "api_key": "****-999"})
	pw2 := httptest.NewRecorder()
	srv.putBurpSettings(pw2, httptest.NewRequest(http.MethodPut, "/api/settings/burp", bytes.NewReader(putMasked)))
	if pw2.Code != http.StatusOK || agent.ResolveBurpConfig().APIKey != "vault-burp-live-secret-999" {
		t.Fatalf("masked placeholder overwrote stored key: %s", pw2.Body.String())
	}
	_ = context.Background()
}
