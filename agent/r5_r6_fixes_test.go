package agent

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestR5R6_ToolCatalogAndSpecialistParity(t *testing.T) {
	ts := NewToolSet(nil, "r5-r6-parity")
	workerMap := make(map[string]bool)
	for _, tool := range ts.WorkerTools() {
		workerMap[tool.Name()] = true
	}
	for _, name := range []string{
		"web_audit_jwt",
		"web_audit_protocol",
		"forge_synthesize_exploit_layout",
	} {
		if !workerMap[name] {
			t.Errorf("WorkerTools() missing %s", name)
		}
	}

	checkSpec := func(role SpecialistRole, want ...string) {
		t.Helper()
		m := make(map[string]bool)
		for _, tool := range ts.SpecialistTools(role) {
			m[tool.Name()] = true
		}
		for _, name := range want {
			if !m[name] {
				t.Errorf("SpecialistTools(%s) missing %s", role, name)
			}
		}
	}

	checkSpec(RoleRecon, "web_audit_jwt", "web_audit_protocol")
	checkSpec(RoleExploitArchitect, "web_audit_jwt", "web_audit_protocol", "forge_synthesize_exploit_layout")
	checkSpec(RoleDebuggerTriage, "forge_synthesize_exploit_layout")
}

func TestResolvePGDSNPrecedence(t *testing.T) {
	t.Setenv("ARTEX_PG_DSN", "postgres://artex:pw@127.0.0.1:5432/artex")
	t.Setenv("POJUN_PG_DSN", "postgres://pojun:pw@127.0.0.1:5432/pojun")
	if got := db.ResolvePGDSN(); got != "postgres://artex:pw@127.0.0.1:5432/artex" {
		t.Fatalf("ARTEX_PG_DSN should win, got %q", got)
	}

	t.Setenv("ARTEX_PG_DSN", "")
	if got := db.ResolvePGDSN(); got != "postgres://pojun:pw@127.0.0.1:5432/pojun" {
		t.Fatalf("POJUN_PG_DSN fallback failed, got %q", got)
	}
}
