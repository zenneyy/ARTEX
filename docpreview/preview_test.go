package docpreview

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestKindFor(t *testing.T) {
	cases := map[string]string{
		"a.docx": "document", "a.DOC": "document", "a.odt": "document", "a.rtf": "document",
		"a.xlsx": "spreadsheet", "a.xls": "spreadsheet", "a.csv": "spreadsheet", "a.ods": "spreadsheet",
		"a.pptx": "presentation", "a.ppt": "presentation", "a.odp": "presentation",
		"a.pdf": "pdf",
		"a.png": "", "a.txt": "", "a.json": "",
	}
	for name, want := range cases {
		if got := KindFor(name); got != want {
			t.Fatalf("KindFor(%q)=%q want %q", name, got, want)
		}
		if Supports(name) != (want != "") {
			t.Fatalf("Supports(%q) mismatch", name)
		}
	}
}

func TestGenerateRejectsUnsupportedAndMissing(t *testing.T) {
	if _, err := Generate(t.Context(), "/no/such/file.png", t.TempDir(), 3); err == nil {
		t.Fatal("missing file must error")
	}
	if _, err := Generate(t.Context(), "/no/such/file.txt", t.TempDir(), 3); err == nil {
		t.Fatal("unsupported file must error before touching deps")
	}
}

func TestGenerateRespectsCanceledContext(t *testing.T) {
	dir := t.TempDir()
	pdf := filepath.Join(dir, "sample.pdf")
	if err := os.WriteFile(pdf, []byte("%PDF-1.4\n%%EOF\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Generate(ctx, pdf, filepath.Join(dir, "out"), 1); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

func TestBinLookupCacheAvoidsRepeatedWalksAndSupportsInvalidate(t *testing.T) {
	var calls atomic.Int32
	c := &binLookupCache{
		lookupFn: func() (string, error) {
			n := calls.Add(1)
			if n == 1 {
				return "/usr/bin/soffice", nil
			}
			return "/usr/local/bin/soffice", nil
		},
	}
	p1, err := c.get()
	if err != nil || p1 != "/usr/bin/soffice" {
		t.Fatalf("first lookup got (%q, %v)", p1, err)
	}
	p2, err := c.get()
	if err != nil || p2 != "/usr/bin/soffice" || calls.Load() != 1 {
		t.Fatalf("expected cached hit with 1 lookup call, got (%q, %v) calls=%d", p2, err, calls.Load())
	}
	c.invalidate()
	p3, err := c.get()
	if err != nil || p3 != "/usr/local/bin/soffice" || calls.Load() != 2 {
		t.Fatalf("expected fresh lookup after invalidate, got (%q, %v) calls=%d", p3, err, calls.Load())
	}
}

func TestConfinedRegularFileRejectsSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	inside := filepath.Join(base, "inside")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(inside, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	regular := filepath.Join(inside, "page-1.jpg")
	if err := os.WriteFile(regular, []byte("jpg"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !confinedRegularFile(inside, regular) {
		t.Fatal("expected confined regular file to pass")
	}
	secret := filepath.Join(outside, "secret.pdf")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(inside, "escape.pdf")
	if err := os.Symlink(secret, link); err == nil {
		if confinedRegularFile(inside, link) {
			t.Fatal("expected symlink escaping inside dir to be rejected")
		}
	}
}
