package server

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/payload"
)

func seedTempServerPATTTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	docPath := filepath.Join(dir, "XSS Injection", "README.md")
	wlPath := filepath.Join(dir, "XSS Injection", "Intruders", "xss_waf.txt")
	if err := os.MkdirAll(filepath.Dir(wlPath), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(docPath, []byte("# XSS\n\n## Details Trigger\n<details open ontoggle=confirm(1)>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(wlPath, []byte("<details open ontoggle=confirm(1)>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	payload.InvalidatePATTIndex(dir)
	return dir
}

func TestPATTHTTPHandlersAndSkillsMetadata(t *testing.T) {
	pattDir := seedTempServerPATTTree(t)
	s := &Server{
		m:        &Manager{pattDir: pattDir},
		skillDir: filepath.Join("..", "skills"),
	}

	// 1. PATT status
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/payloads/patt/status", nil)
	s.pattStatus(rec, req)
	if rec.Code != 200 {
		t.Fatalf("pattStatus HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var stOut struct {
		Available     bool `json:"available"`
		CategoryCount int  `json:"category_count"`
		WordlistCount int  `json:"wordlist_count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &stOut); err != nil {
		t.Fatal(err)
	}
	if !stOut.Available || stOut.CategoryCount != 1 || stOut.WordlistCount != 1 {
		t.Fatalf("unexpected PATT status: %+v", stOut)
	}

	// 2. PATT categories
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/payloads/patt/categories", nil)
	s.pattCategories(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "XSS Injection") {
		t.Fatalf("pattCategories failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 3. PATT search
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/payloads/patt/search?q=ontoggle", nil)
	s.pattSearch(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Details Trigger") {
		t.Fatalf("pattSearch failed (%d): %s", rec.Code, rec.Body.String())
	}

	// 4. PATT file window + path traversal rejection
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/payloads/patt/file?path=XSS%20Injection/README.md&start=1&lines=10", nil)
	s.pattFile(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "Details Trigger") {
		t.Fatalf("pattFile failed (%d): %s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/payloads/patt/file?path=../../etc/passwd", nil)
	s.pattFile(rec, req)
	if rec.Code != 400 {
		t.Fatalf("expected 400 on path traversal, got %d: %s", rec.Code, rec.Body.String())
	}

	// 5. Shipped skills list metadata (tags, ref_count, kb_pack_count)
	rec = httptest.NewRecorder()
	req = httptest.NewRequest("GET", "/api/skills", nil)
	s.fsListSkills(rec, req)
	if rec.Code != 200 {
		t.Fatalf("fsListSkills HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var skOut struct {
		Skills []skillFileNode `json:"skills"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &skOut); err != nil {
		t.Fatal(err)
	}
	foundPATT := false
	for _, sk := range skOut.Skills {
		if sk.Name == "payload-craft-and-waf-bypass" {
			foundPATT = true
			if sk.RefCount < 3 {
				t.Errorf("expected >=3 reference docs on %s, got %d", sk.Name, sk.RefCount)
			}
			if sk.Tags == nil || len(sk.Tags.CWE) == 0 {
				t.Errorf("expected parsed CWE tags on %s", sk.Name)
			}
		}
		if sk.Name == "payloads-all-the-things" && sk.KBPackCount != 1 {
			t.Errorf("expected kb_pack_count=1 on payloads-all-the-things, got %d", sk.KBPackCount)
		}
	}
	if !foundPATT {
		t.Fatalf("payload-craft-and-waf-bypass missing from fsListSkills")
	}
}
