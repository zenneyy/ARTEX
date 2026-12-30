package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestPostgresDSNPrecedence(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	os.WriteFile(cfgPath, []byte(`{"database":{"host":"10.1.2.3","port":6000,"user":"u","password":"p","dbname":"d","sslmode":"require"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)

	// no env DSN → built from config file fields
	t.Setenv("ARTEX_PG_DSN", "")
	got, _, err := PostgresDSN()
	want := "postgres://u:p@10.1.2.3:6000/d?sslmode=require"
	if err != nil || got != want {
		t.Fatalf("from file: got %q err %v want %q", got, err, want)
	}

	// env wins over config file
	t.Setenv("ARTEX_PG_DSN", "postgres://envwins/x")
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://envwins/x" {
		t.Fatalf("env should win, got %q err %v", got, err)
	}

	// no env, no file → error (no built-in default)
	t.Setenv("ARTEX_PG_DSN", "")
	t.Setenv("ARTEX_CONFIG", filepath.Join(dir, "nope.json"))
	if got, _, err := PostgresDSN(); err == nil {
		t.Fatalf("missing config should error, got %q", got)
	}

	// full dsn in config file is used verbatim
	os.WriteFile(cfgPath, []byte(`{"database":{"dsn":"postgres://full/dsn"}}`), 0o644)
	t.Setenv("ARTEX_CONFIG", cfgPath)
	if got, _, err := PostgresDSN(); err != nil || got != "postgres://full/dsn" {
		t.Fatalf("file dsn verbatim, got %q err %v", got, err)
	}
}

func TestSecretDirAndScrubProcessSecrets(t *testing.T) {
	secRoot := filepath.Join(t.TempDir(), "secrets")
	t.Setenv("ARTEX_SECRET_DIR", secRoot)
	got := SecretDir()
	if got != secRoot {
		t.Fatalf("SecretDir() = %q, want %q", got, secRoot)
	}
	info, err := os.Stat(got)
	if err != nil {
		t.Fatalf("stat SecretDir: %v", err)
	}
	if !info.IsDir() {
		t.Fatalf("SecretDir is not a directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o700 {
		t.Fatalf("SecretDir perms = %o, want 0700", info.Mode().Perm())
	}

	t.Setenv("ARTEX_PG_DSN", "postgres://secret/db")
	t.Setenv("OPENAI_API_KEY", "sk-secret-key")
	t.Setenv("ANTHROPIC_API_KEY", "sk-ant-secret")
	t.Setenv("ARTEX_RUNNER_TOKEN", "runner-secret")
	t.Setenv("POSTGRES_PASSWORD", "pg-secret")

	ScrubProcessSecrets()

	for _, k := range []string{"ARTEX_PG_DSN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ARTEX_RUNNER_TOKEN", "POSTGRES_PASSWORD"} {
		if v, exists := os.LookupEnv(k); exists || v != "" {
			t.Fatalf("expected %s to be scrubbed from process env, still got %q (exists=%v)", k, v, exists)
		}
	}
}

func TestRuntimeSnapshotTypedSubsectionsAndConcurrentUpdate(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	raw := `{
		"database": {"dsn": "postgres://u:secret@127.0.0.1:5432/artex", "max_open_conns": 96},
		"skip_default_domain_blocks": true,
		"strict_taxonomy": false,
		"internal_targets": true,
		"skill_dir": "/opt/custom-skills",
		"data_dir": "/opt/custom-data",
		"secret_dir": "/opt/custom-secrets",
		"agent": {"allow_unsandboxed_bash": true, "default_capability_level": 22},
		"guard": {"deserial_trap_mode": "audit", "allow_imds": true, "allow_cgnat": true},
		"c2": {"default_poll_seconds": 3, "auto_approve_lab_sessions": true}
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	t.Setenv("ARTEX_SKILL_DIR", "")
	t.Setenv("ARTEX_DATA_DIR", "")
	t.Setenv("ARTEX_SECRET_DIR", "")

	snap := ReloadSnapshot()
	if !snap.LoadedFromDisk {
		t.Fatalf("expected LoadedFromDisk=true")
	}
	if snap.Config.DB.MaxOpenConns != 96 || snap.Config.Database.MaxOpenConns != 96 {
		t.Fatalf("unexpected MaxOpenConns: db=%d database=%d", snap.Config.DB.MaxOpenConns, snap.Config.Database.MaxOpenConns)
	}
	if !snap.SkipDefaultDomainBlocks || !snap.Config.Guard.SkipDefaultDomainBlocks {
		t.Fatalf("expected SkipDefaultDomainBlocks propagated to Guard")
	}
	if !AllowInternalTargets() {
		t.Fatalf("expected AllowInternalTargets()=true from config")
	}
	if snap.SkillDir != "/opt/custom-skills" || snap.DataDir != "/opt/custom-data" || snap.SecretDir != "/opt/custom-secrets" {
		t.Fatalf("unexpected dirs: skill=%q data=%q secret=%q", snap.SkillDir, snap.DataDir, snap.SecretDir)
	}
	if snap.Config.Agent.DefaultCapabilityLevel != 22 || snap.Config.Guard.DeserialTrapMode != "audit" || !snap.Config.C2.AutoApproveLabSessions {
		t.Fatalf("typed subsections not decoded properly: %+v", snap.Config)
	}

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = Snapshot().Config.DB.MaxOpenConns
				_ = AllowInternalTargets()
				if idx%2 == 0 {
					UpdateSnapshot(func(s *RuntimeSnapshot) {
						s.Config.DB.MaxOpenConns = 64 + j
					})
				}
			}
		}(i)
	}
	wg.Wait()
	_ = ReloadSnapshot()
}

func TestRedactAndExtendedSecretScrubbing(t *testing.T) {
	t.Setenv("DATABASE_URL", "postgres://user:dburlsecret@127.0.0.1:5432/db")
	t.Setenv("PGPASSWORD", "pgpass-secret-123")
	t.Setenv("OPENROUTER_API_KEY", "sk-or-v1-abcdef1234567890")
	t.Setenv("GEMINI_API_KEY", "AIzaSy"+"D12345678901234567890123456789012")
	t.Setenv("FOFA_KEY", "fofa-secret-9999")
	ScrubProcessSecrets()
	for _, k := range []string{"DATABASE_URL", "PGPASSWORD", "OPENROUTER_API_KEY", "GEMINI_API_KEY", "FOFA_KEY"} {
		if _, exists := os.LookupEnv(k); exists {
			t.Fatalf("expected %s unset", k)
		}
	}

	urlRedacted := Redact("postgres://artex:topsecret@db.internal:5432/artex?sslmode=disable")
	if strings.Contains(urlRedacted, "topsecret") || (!strings.Contains(urlRedacted, "****") && !strings.Contains(urlRedacted, "%2A%2A%2A%2A")) {
		t.Fatalf("URL Redact failed: %q", urlRedacted)
	}
	libpqRedacted := Redact("host=127.0.0.1 port=5432 user=artex password='my secret pw' dbname=artex")
	if strings.Contains(libpqRedacted, "my secret pw") || !strings.Contains(libpqRedacted, "password=****") {
		t.Fatalf("libpq Redact failed: %q", libpqRedacted)
	}

	samples := []string{
		"host=localhost password=hunter2 dbname=artex",
		"token=sk-or-v1-deadbeef12345678",
		"token=xai-deadbeef12345678",
		"token=gsk_deadbeef1234567890",
		"token=nvapi-deadbeef1234567890",
		"fofa=fofa-secret-9999",
	}
	for _, s := range samples {
		got := RedactSecrets(s)
		if got == s {
			t.Fatalf("RedactSecrets did not mask %q", s)
		}
	}
}

func TestProgramProfileConfigUnsetVsExplicitZero(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	raw := `{
		"program_profile": {
			"program_max_scope": 0,
			"program_max_rps": 500
		}
	}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("ARTEX_CONFIG", cfgPath)
	snap := ReloadSnapshot()
	pp := snap.Config.ProgramProfile
	if pp.ProgramMaxScope == nil || *pp.ProgramMaxScope != 0 {
		t.Fatalf("expected ProgramMaxScope=&0 (explicit unlimited), got %v", pp.ProgramMaxScope)
	}
	if pp.ProgramMaxExcluded != nil || pp.ProgramMaxConcurrent != nil {
		t.Fatalf("expected omitted fields to stay nil (unset), got excl=%v conc=%v", pp.ProgramMaxExcluded, pp.ProgramMaxConcurrent)
	}
	if pp.ProgramMaxRPS == nil || *pp.ProgramMaxRPS != 500 {
		t.Fatalf("expected ProgramMaxRPS=&500, got %v", pp.ProgramMaxRPS)
	}
	_ = ReloadSnapshot()
}
