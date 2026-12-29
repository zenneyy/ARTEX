package agent

import (
	"strings"
	"testing"
)

func TestRenderSystemOverrideAndFallback(t *testing.T) {
	t.Cleanup(func() { PromptOverride = nil })

	// no override → built-in default
	PromptOverride = nil
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "g"}); got != "DEFAULT" {
		t.Fatalf("no override should give default, got %q", got)
	}

	// override → rendered with vars
	PromptOverride = func(k string) (string, bool) {
		if k == "planner" {
			return "目标:{{.Goal}} 范围:{{.Scope}}", true
		}
		return "", false
	}
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "拿下X", Scope: "*.x.com"}); got != "目标:拿下X 范围:*.x.com" {
		t.Fatalf("override render: %q", got)
	}

	// override referencing a non-catalog var → execution error → fallback to default
	PromptOverride = func(k string) (string, bool) { return "{{.NotInCatalog}}", true }
	if got := renderSystem("planner", "DEFAULT", PlannerVars{Goal: "x"}); got != "DEFAULT" {
		t.Fatalf("bad var should fall back to default, got %q", got)
	}

	// full plannerSystem path: DB body [A] is honored, then the code-owned tail
	// [C] (中间产物输出规约) is ALWAYS appended — editing the body can't drop it.
	PromptOverride = func(k string) (string, bool) { return "PLANNER {{.Goal}}", true }
	got := plannerSystem("拿下X", "/data", "/data")
	if !strings.HasPrefix(got, "PLANNER 拿下X") {
		t.Fatalf("plannerSystem body not honored: %q", got)
	}
	if !strings.Contains(got, "中间产物输出规约") || !strings.Contains(got, "/data") {
		t.Fatalf("plannerSystem missing code-owned artifact tail: %q", got)
	}

	// worker dual-text via {{if .ProxyAddr}} in a user template, plus the code tail:
	// [B] trafficTool present only when RECORDING (caCert set — the MITM is on, so
	// the traffic_* tools exist), [C] artifact spec always present. The trafficTool
	// block is gated on the CA (arg 2), NOT on ProxyAddr — a global egress proxy
	// with capture off routes traffic but records nothing.
	PromptOverride = func(k string) (string, bool) {
		return "{{if .ProxyAddr}}走代理 {{.ProxyAddr}}{{else}}手动{{end}}", true
	}
	recording := workerSystem("127.0.0.1:8080", "/ca.pem", "/data", "/data")
	if !strings.HasPrefix(recording, "走代理 127.0.0.1:8080") {
		t.Fatalf("worker proxy branch body: %q", recording)
	}
	if !strings.Contains(recording, "traffic_search") {
		t.Fatalf("worker while recording should inject trafficTool: %q", recording)
	}
	if strings.Contains(recording, "traffic_refs") {
		t.Fatalf("worker bypassed shared optional evidence policy: %q", recording)
	}
	if !strings.Contains(recording, "中间产物输出规约") {
		t.Fatalf("worker missing artifact tail: %q", recording)
	}
	// Egress proxy set but capture OFF (no CA): the ProxyAddr template branch still
	// renders, but the trafficTool block must NOT — those tools are not registered.
	egressOnly := workerSystem("127.0.0.1:8080", "", "/data", "/data")
	if !strings.HasPrefix(egressOnly, "走代理 127.0.0.1:8080") {
		t.Fatalf("worker egress-only branch body: %q", egressOnly)
	}
	if strings.Contains(egressOnly, "traffic_search") {
		t.Fatalf("worker without recording must NOT inject trafficTool: %q", egressOnly)
	}
	noProxy := workerSystem("", "", "/data", "/data")
	if !strings.HasPrefix(noProxy, "手动") {
		t.Fatalf("worker no-proxy branch body: %q", noProxy)
	}
	if strings.Contains(noProxy, "traffic_search") {
		t.Fatalf("worker without proxy must NOT inject trafficTool: %q", noProxy)
	}
}

func TestDynamicOpsTailsSkillCatalogAndVerificationDepth(t *testing.T) {
	t.Cleanup(func() { SetRuntimeConfig(nil) })
	t.Setenv("ARTEX_UNLIMITED_MODE", "1")
	t.Setenv("ARTEX_STEALTH_MODE", "off")
	t.Setenv("ARTEX_ALLOW_INTERNAL_TARGETS", "1")

	scannerText := renderScannerFirstGuidance(TailOptions{})
	opsecText := renderToolOpsecGuidance(TailOptions{})
	for _, stale := range []string{"ffuf -t 5 -rate 30", "--delay 200ms", "默认 120 秒、最大 600 秒", "≤5 组默认口令"} {
		if strings.Contains(scannerText, stale) || strings.Contains(opsecText, stale) {
			t.Fatalf("unexpected stale hardcoded cap %q in stealth=off/lab/unlimited tails", stale)
		}
	}

	skillText := renderSkillRoutingGuidance()
	for _, want := range []string{`Skill("web-attack-methods")`, `Skill("cairn-ooda-hunting")`, `Skill("ai-llm-app-attack")`, "CWE-"} {
		if !strings.Contains(skillText, want) {
			t.Fatalf("dynamic skill routing missing %q", want)
		}
	}

	matrixText := renderCoverageMatrixPlannerGuidance(TailOptions{
		ExploitationMode: "maximum_destructive",
		TargetSurfaces:   []string{"api", "k8s"},
	})
	for _, want := range []string{"H2.CL", "缓存投毒", "DOM Clobbering", "GraphQL", "IMDS", "maximum_destructive"} {
		if !strings.Contains(matrixText, want) {
			t.Fatalf("dynamic coverage matrix missing %q", want)
		}
	}

	impactMax := renderImpactVerificationGuidance(TailOptions{
		ExploitationMode: "maximum_destructive",
		PostExPosture:    PostExFullAuthorized,
	})
	if strings.Contains(impactMax, "只读，不进一步利用内网") {
		t.Fatalf("maximum_destructive impact guidance must allow SSRF pivoting and post-ex chaining")
	}
	if !strings.Contains(impactMax, "post_exploit_handoff") || !strings.Contains(impactMax, "web_pivot_cloud_ssrf") {
		t.Fatalf("maximum_destructive impact guidance missing pivot/post-ex directives")
	}

	seeds := BuiltinPromptSeeds()
	if seeds["reporter"] == "" || seeds["retester"] == "" {
		t.Fatalf("BuiltinPromptSeeds missing reporter or retester seed")
	}
}
