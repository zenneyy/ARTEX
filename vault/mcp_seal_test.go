package vault

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestVaultSecretCipherRegistrationAndMCPEnvSealing(t *testing.T) {
	dir := t.TempDir()
	v, err := Open(dir, dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.RegisterSecretCipher(nil, nil) })

	secret := "sk-super-secret-api-token-987654"
	sealed, err := db.SealSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	if sealed == secret || !strings.HasPrefix(sealed, "vault:v1:") {
		t.Fatalf("expected sealed vault:v1 prefix, got %q", sealed)
	}
	opened, migrated, err := db.OpenSecret(sealed)
	if err != nil || migrated || opened != secret {
		t.Fatalf("OpenSecret(sealed) = (%q, migrated=%v, err=%v), want (%q, false, nil)", opened, migrated, err, secret)
	}
	plainOpened, wasPlain, err := db.OpenSecret("legacy-plaintext-secret")
	if err != nil || !wasPlain || plainOpened != "legacy-plaintext-secret" {
		t.Fatalf("OpenSecret(plaintext) = (%q, %v, %v)", plainOpened, wasPlain, err)
	}

	maskedEnv := db.MaskEnvJSON(json.RawMessage(`{"FOFA_KEY":"secret123456","EMPTY":""}`))
	var envMap map[string]string
	if err := json.Unmarshal(maskedEnv, &envMap); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(envMap["FOFA_KEY"], "****") || strings.Contains(envMap["FOFA_KEY"], "secret") {
		t.Fatalf("expected masked FOFA_KEY, got %q", envMap["FOFA_KEY"])
	}
	if _, err := v.decrypt([]byte("not-valid")); err == nil {
		t.Fatal("sanity check decrypt")
	}

	dsn := db.ResolvePGDSN()
	if dsn == "" {
		return
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })

	// Verify SaveMCP encrypts env on write, preserves masked placeholders, and decrypts on ListMCP.
	name := "vault-test-mcp-" + t.Name()
	name = strings.ReplaceAll(name, "/", "_")
	_, _ = pg.ExecContext(context.Background(), `DELETE FROM mcp_servers WHERE name = $1`, name)
	m := &db.MCPServer{
		Name:      name,
		Transport: "http",
		URL:       "http://127.0.0.1:9988/mcp",
		Env:       json.RawMessage(`{"Authorization":"Bearer real-secret-token-xyz","X-Org":"org-42"}`),
	}
	id, err := pg.SaveMCP(m)
	if err != nil {
		t.Fatal(err)
	}
	m.ID = id
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM mcp_servers WHERE id = $1`, id)
	})

	var rawEnv string
	if err := pg.QueryRowContext(context.Background(), `SELECT env::text FROM mcp_servers WHERE id = $1`, m.ID).Scan(&rawEnv); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawEnv, "real-secret-token-xyz") || !strings.Contains(rawEnv, "vault:v1:") {
		t.Fatalf("expected sealed env in DB, got %s", rawEnv)
	}

	// Simulate UI re-saving masked value for Authorization alongside an updated X-Org.
	m2 := &db.MCPServer{
		ID:        m.ID,
		Name:      name,
		Transport: "http",
		URL:       "http://127.0.0.1:9988/mcp",
		Env:       json.RawMessage(`{"Authorization":"****-xyz","X-Org":"org-99"}`),
	}
	if _, err := pg.SaveMCP(m2); err != nil {
		t.Fatal(err)
	}

	list, err := pg.ListMCP()
	if err != nil {
		t.Fatal(err)
	}
	var found *db.MCPServer
	for _, item := range list {
		if item.ID == m.ID {
			found = item
			break
		}
	}
	if found == nil {
		t.Fatalf("saved MCP %d not returned by ListMCP", m.ID)
	}
	var gotEnv map[string]string
	if err := json.Unmarshal(found.Env, &gotEnv); err != nil {
		t.Fatal(err)
	}
	if gotEnv["Authorization"] != "Bearer real-secret-token-xyz" {
		t.Fatalf("expected preserved decrypted Authorization, got %q", gotEnv["Authorization"])
	}
	if gotEnv["X-Org"] != "org-99" {
		t.Fatalf("expected updated X-Org=org-99, got %q", gotEnv["X-Org"])
	}
}
