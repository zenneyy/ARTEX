package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadDSNQuotingAndEnvPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	raw := `{"database":{"host":"db.local","port":5432,"user":"u'ser","password":"p a\\s's","dbname":"artex db","sslmode":"require"}}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("POJUN_PG_DSN", "")
	dsn, err := loadDSN(cfgPath)
	if err != nil {
		t.Fatalf("loadDSN failed: %v", err)
	}
	if !strings.Contains(dsn, `password='p a\\s\'s'`) || !strings.Contains(dsn, `dbname='artex db'`) {
		t.Fatalf("libpq quoting missing/broken: %q", dsn)
	}

	t.Setenv("POJUN_PG_DSN", "postgres://pojun/db")
	if got, err := loadDSN(filepath.Join(dir, "missing.json")); err != nil || got != "postgres://pojun/db" {
		t.Fatalf("POJUN_PG_DSN fallback failed: got=%q err=%v", got, err)
	}

	t.Setenv("ARTEX_PG_DSN", "postgres://artex/db")
	if got, err := loadDSN(filepath.Join(dir, "missing.json")); err != nil || got != "postgres://artex/db" {
		t.Fatalf("ARTEX_PG_DSN precedence failed: got=%q err=%v", got, err)
	}
}

func TestKindByExtAndCopyArtifactStream(t *testing.T) {
	cases := map[string][2]string{
		"a.pdf":  {"document", "application/pdf"},
		"b.docx": {"document", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"},
		"c.xlsx": {"spreadsheet", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"},
		"d.pptx": {"presentation", "application/vnd.openxmlformats-officedocument.presentationml.presentation"},
		"e.png":  {"image", "image/png"},
	}
	for name, want := range cases {
		k, m := kindByExt(name)
		if k != want[0] || m != want[1] {
			t.Fatalf("kindByExt(%q) = (%q, %q), want (%q, %q)", name, k, m, want[0], want[1])
		}
	}

	dir := t.TempDir()
	src := filepath.Join(dir, "src.bin")
	dst := filepath.Join(dir, "dst.bin")
	payload := strings.Repeat("ARTEX_STREAM_CHUNK_", 1024)
	if err := os.WriteFile(src, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := copyArtifactStream(src, dst); err != nil {
		t.Fatalf("copyArtifactStream failed: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil || string(got) != payload {
		t.Fatalf("streamed file mismatch: err=%v len=%d", err, len(got))
	}
}
