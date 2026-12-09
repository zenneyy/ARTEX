package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPhase8_AdversarialHealthAndBodyCap(t *testing.T) {
	srv := &Server{}

	// 1. Unauthenticated /api/health must not disclose BuildVersion
	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	srv.health(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on health, got %d", rec.Code)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("health JSON: %v", err)
	}
	if _, hasVer := body["version"]; hasVer {
		t.Fatalf("unauthenticated /api/health leaked version field: %v", body)
	}

	// 2. Global API JSON decode enforces 4 MiB body ceiling
	oversized := bytes.Repeat([]byte("A"), maxDefaultAPIJSON+1024)
	payload := append([]byte(`{"data":"`), oversized...)
	payload = append(payload, []byte(`"}`)...)
	reqBig := httptest.NewRequest(http.MethodPost, "/api/auth/login", bytes.NewReader(payload))
	var dst map[string]string
	if err := decode(reqBig, &dst); err == nil {
		t.Fatalf("expected oversized body (>4 MiB) decode rejection")
	}
}

func TestPhase8_AdversarialSSRFAndProxyValidation(t *testing.T) {
	badProxies := []string{
		"http://169.254.169.254:8080",
		"http://100.100.100.200:8080",
		"http://127.0.0.1:5432",
		"http://127.0.0.1:8787",
		"file:///etc/passwd",
		"http://127.0.0.1:8080\r\nX-Injected: evil",
	}
	for _, p := range badProxies {
		if err := validateProxyURL(context.Background(), p, 8787, 5432); err == nil {
			t.Fatalf("expected adversarial proxy %q to be rejected", p)
		}
	}
	if err := validateProxyURL(context.Background(), "http://127.0.0.1:8080", 8787, 5432); err != nil {
		t.Fatalf("expected Burp loopback proxy port 8080 to be allowed when blockPrivate=false, got: %v", err)
	}
}
