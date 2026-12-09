package db

import (
	"testing"

	"github.com/Autumn-27/artex/config"
)

func TestRegisterProfileSecretsRedactsAPIKey(t *testing.T) {
	secret := "sk-artex-test-9f8e7d6c5b4a3210-secret"
	p := LLMProfile{
		ID:     42,
		Name:   "test-profile",
		APIKey: secret + "\nsk-artex-secondary-token-123456",
	}
	registerProfileSecrets(&p)

	msg := "request failed with key=" + secret + " and secondary=sk-artex-secondary-token-123456"
	redacted := config.RedactSecrets(msg)
	if redacted == msg {
		t.Fatalf("expected profile secrets to be redacted, got %q", redacted)
	}
	for _, tok := range []string{secret, "sk-artex-secondary-token-123456"} {
		if containsSubstr(redacted, tok) {
			t.Fatalf("redacted output still contains raw secret %q: %q", tok, redacted)
		}
	}
}

func containsSubstr(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
