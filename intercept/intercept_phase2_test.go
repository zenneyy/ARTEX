package intercept

import "testing"

func TestPhase2_DefaultEnabledTools_And_CustomWildcard(t *testing.T) {
	ic := &Interceptor{
		enabledTools: map[string]bool{},
	}
	for _, tool := range defaultEnabledTools {
		ic.enabledTools[tool] = true
	}

	expected := []string{
		"Bash", "Read", "WebFetch", "job_start",
		"poc_scaffold", "build_ingest_project", "build_compile_instrumented",
		"web_rscan", "web_crawl_spa", "custom_billing_probe", "custom_scan",
	}
	for _, name := range expected {
		if !ic.IsToolEnabled(name) {
			t.Fatalf("expected tool %q to be enabled in default intercept coverage", name)
		}
	}
	if ic.IsToolEnabled("unlisted_random_tool") {
		t.Fatalf("unexpected unlisted tool matched")
	}
}
