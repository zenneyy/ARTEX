package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestBypassAndPayloadCrafterRegistrationAndSync(t *testing.T) {
	specs := AllSpecialists()
	for _, role := range []SpecialistRole{RoleBypassSpecialist, RolePayloadCrafter} {
		sp, ok := specs[role]
		if !ok {
			t.Fatalf("missing specialist %s in AllSpecialists()", role)
		}
		if len(sp.Keywords) == 0 || sp.DefaultTmpl == "" {
			t.Errorf("specialist %s missing keywords or template", role)
		}
	}

	seeds := BuiltinPromptSeeds()
	for _, key := range []string{"worker_bypass", "worker_payload_crafter"} {
		if strings.TrimSpace(seeds[key]) == "" {
			t.Errorf("BuiltinPromptSeeds missing %q", key)
		}
	}

	// Verify Planner default prompt + add_intent advertise both new specialists cleanly.
	if !strings.Contains(plannerDefaultTmpl, "bypass_specialist") || !strings.Contains(plannerDefaultTmpl, "payload_crafter") {
		t.Errorf("plannerDefaultTmpl must reference both bypass_specialist and payload_crafter")
	}

	ts := NewToolSet(nil, "test-bypass")
	addSchema, _ := json.Marshal(ts.addIntent().InputSchema())
	if !strings.Contains(string(addSchema), "bypass_specialist") || !strings.Contains(string(addSchema), "payload_crafter") {
		t.Errorf("add_intent specialist enum description missing new specialists")
	}

	for _, ak := range []string{"worker_bypass", "worker_payload_crafter"} {
		if _, ok := SpecialistToolKeys()[ak]; !ok {
			t.Errorf("SpecialistToolKeys missing %s", ak)
		}
	}
}

func TestResolveSpecialistBypassAndCrafter(t *testing.T) {
	cases := []struct {
		payload string
		want    SpecialistRole
	}{
		{`{"specialist":"bypass_specialist","summary":"test"}`, RoleBypassSpecialist},
		{`{"specialist":"payload_crafter","summary":"test"}`, RolePayloadCrafter},
		{`{"summary":"Isolate WAF 403 blocking script/onerror and test DOM clobbering CSP bypass"}`, RoleBypassSpecialist},
		{`{"summary":"Bypass Android OkHttp SSL pinning and root detection via Frida hooks"}`, RoleBypassSpecialist},
		{`{"summary":"Craft context-tuned SSTI polyglot and double_url encoding payload chain"}`, RolePayloadCrafter},
	}
	for _, tc := range cases {
		got := ResolveSpecialist(&db.Node{Payload: json.RawMessage(tc.payload)})
		if got != tc.want {
			t.Errorf("ResolveSpecialist(%s) = %s, want %s", tc.payload, got, tc.want)
		}
	}
}

func TestBypassProbeOracleLiveWAFAndAdaptiveCraftIntegration(t *testing.T) {
	// Simulates a gateway WAF blocking <script> and onerror= with 403 while passing <details ontoggle> with 200 reflected.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		val := r.URL.Query().Get("coverImageURL")
		if val == "" && r.Method == http.MethodPost {
			_ = r.ParseForm()
			val = r.FormValue("coverImageURL")
		}
		low := strings.ToLower(val)
		if strings.Contains(low, "<script") || strings.Contains(low, "onerror=") || strings.Contains(low, "onload=") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`<h1>Zugriff verweigert</h1>`))
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Security-Policy", "script-src 'self' 'unsafe-inline'")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`<div style="background-image: url(` + val + `);"></div>`))
	}))
	defer srv.Close()

	const taskID int64 = 99812
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:     "bypass-crafter-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "worker_bypass")
	ts.taskID = taskID

	oracleIn, _ := json.Marshal(map[string]any{
		"url":        srv.URL + "/entry_cover_image_caption.jsp",
		"param_name": "coverImageURL",
		"domain":     "web",
		"vuln_class": "xss",
	})
	res, err := ts.bypassProbeOracle().Call(context.Background(), oracleIn, nil)
	if err != nil {
		t.Fatalf("bypass_probe_oracle Call err: %v", err)
	}
	out := res.Flatten()
	if !strings.Contains(out, `"bypass_discovered":true`) || !strings.Contains(out, `event_handler:ontoggle_alt`) {
		t.Fatalf("expected bypass_probe_oracle to isolate ontoggle bypass, got:\n%s", out)
	}

	// Verify TaskBlackboard recorded WinningBypass so payload_craft_adaptive inherits it!
	craftIn, _ := json.Marshal(map[string]any{
		"domain":          "web",
		"vuln_class":      "xss",
		"target_url":      srv.URL,
		"reflection_body": `<div style="background-image: url(CANARY123);"></div>`,
		"marker":          "CANARY123",
		"csp_header":      "script-src 'self' 'unsafe-inline'",
		"encoders":        []string{"json_unicode"},
	})
	cRes, err := ts.payloadCraftAdaptive().Call(context.Background(), craftIn, nil)
	if err != nil {
		t.Fatalf("payload_craft_adaptive Call err: %v", err)
	}
	cOut := cRes.Flatten()
	if !strings.Contains(cOut, `"host_bypasses_used":[`) || !strings.Contains(cOut, `details open ontoggle`) {
		t.Fatalf("expected payload_craft_adaptive to inherit WinningBypass + synthesize ontoggle vectors, got:\n%s", cOut)
	}

	// Verify OODA routes WAF/CSP/Mobile blocks -> RoleBypassSpecialist and SQL/Schema rejects -> RolePayloadCrafter.
	eng := NewOODALoopEngine()
	for _, cls := range []FailureClass{FailWAFBlock, FailCSPOrSinkBlocked, FailMobileHookBlocked} {
		dec := eng.EvaluateForTaskWithPatchState(taskID, BlackboardSnapshot{
			Stagnation:     StagnationTelemetry{IsPlateaued: true, ConsecutiveStagnantRounds: 3, StagnationScore: 1.0},
			RecentFailures: []FailureClassification{{Class: cls}},
		}, 0, 0, 0, 0)
		if dec.TargetSpecialist != RoleBypassSpecialist {
			t.Errorf("OODA failure %s expected RoleBypassSpecialist, got %s", cls, dec.TargetSpecialist)
		}
	}
	decSyntax := eng.EvaluateForTaskWithPatchState(taskID, BlackboardSnapshot{
		Stagnation:     StagnationTelemetry{IsPlateaued: true, ConsecutiveStagnantRounds: 3, StagnationScore: 1.0},
		RecentFailures: []FailureClassification{{Class: FailSQLOrTemplateSyntax}},
	}, 0, 0, 0, 0)
	if decSyntax.TargetSpecialist != RolePayloadCrafter {
		t.Errorf("OODA failure FailSQLOrTemplateSyntax expected RolePayloadCrafter, got %s", decSyntax.TargetSpecialist)
	}
}

func TestPayloadCraftAdaptiveIndependentWinningBypassesAndNegativeMemory(t *testing.T) {
	const taskID int64 = 99813
	tb := GetTaskBlackboard(taskID)
	defer func() {
		globalBlackboardRegistry.mu.Lock()
		delete(globalBlackboardRegistry.tasks, taskID)
		globalBlackboardRegistry.mu.Unlock()
	}()

	// Record TWO distinct winning bypasses with different encodings + one suppressed blocked token.
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:            "app.test.local",
		WAFVendor:       "cloudflare",
		EndpointPattern: "/search",
		ToolName:        "bypass_probe_oracle:win1",
		Class:           FailWAFBlock,
		Success:         true,
		Technique:       "encoding:post_json_esc",
		Encoding:        "json_unicode",
		ContentType:     "application/json",
	})
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:            "app.test.local",
		WAFVendor:       "cloudflare",
		EndpointPattern: "/search",
		ToolName:        "bypass_probe_oracle:win2",
		Class:           FailWAFBlock,
		Success:         true,
		Technique:       "encoding:dbl_url_tag",
		Encoding:        "double_url",
		HeaderTrick:     "X-HTTP-Method-Override: PUT",
	})
	tb.RecordAttemptOutcome(AttemptOutcome{
		Host:            "app.test.local",
		WAFVendor:       "cloudflare",
		EndpointPattern: "/search",
		ToolName:        "bypass_probe_oracle",
		Class:           FailWAFBlock,
		Success:         false,
		Technique:       "blocked_token:<script>",
	})

	ts := NewToolSet(nil, "worker_payload_crafter")
	ts.SetTaskID(taskID)

	craftIn, _ := json.Marshal(map[string]any{
		"domain":     "web",
		"vuln_class": "xss",
		"target_url": "https://app.test.local/search",
		"context":    "html_text",
		"limit":      12,
	})
	res, err := ts.payloadCraftAdaptive().Call(context.Background(), craftIn, nil)
	if err != nil {
		t.Fatalf("payload_craft_adaptive err: %v", err)
	}
	out := res.Flatten()
	// CRITICAL invariant: never corrupt separate winning bypasses into json_unicode->double_url!
	if strings.Contains(out, "json_unicode->double_url") || strings.Contains(out, "double_url->json_unicode") {
		t.Fatalf("separate WinningBypasses were stacked into a corrupted chain:\n%s", out)
	}
	if !strings.Contains(out, `"encoder_used":"json_unicode"`) || !strings.Contains(out, `"encoder_used":"double_url"`) {
		t.Fatalf("expected independent json_unicode and double_url crafted variants, got:\n%s", out)
	}
	// Verify constraints_met is emitted cleanly
	if !strings.Contains(out, `"constraints_met":true`) {
		t.Fatalf("expected constraints_met:true on crafted variants, got:\n%s", out)
	}

	// Verify bypass_probe_oracle Wave 2 + negative memory telemetry writeback
	var probeHits int
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probeHits++
		q := strings.ToLower(r.URL.Query().Get("q"))
		if strings.Contains(q, "<script") || strings.Contains(q, "onerror=") || strings.Contains(q, "ontoggle=") || strings.Contains(q, "onfocus=") || strings.Contains(q, "onbegin=") {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("Access Denied"))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<div>" + r.URL.Query().Get("q") + "</div>"))
	}))
	defer srv2.Close()

	const taskID2 int64 = 99814
	if _, err := SetTaskBountyPolicy(taskID2, guard.BountyScopePolicy{
		ProgramName:     "wave2-lab",
		InScopeDomains:  []string{"127.0.0.1", "localhost"},
		AllowPrivateLab: true,
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID2)

	ts2 := NewToolSet(nil, "worker_bypass")
	ts2.SetTaskID(taskID2)
	oraIn, _ := json.Marshal(map[string]any{
		"url":        srv2.URL + "/item",
		"param_name": "q",
		"domain":     "web",
		"vuln_class": "xss",
	})
	oRes, err := ts2.bypassProbeOracle().Call(context.Background(), oraIn, nil)
	if err != nil {
		t.Fatalf("bypass_probe_oracle Wave 2 err: %v", err)
	}
	oOut := oRes.Flatten()
	if !strings.Contains(oOut, `"bypass_discovered":true`) {
		t.Fatalf("expected Wave 2 / transport bypass discovered, got:\n%s", oOut)
	}
	intel := GetTaskBlackboard(taskID2).QueryHostIntelligence("127.0.0.1", srv2.URL+"/item")
	if len(intel.SuppressedVectors) == 0 {
		t.Fatalf("expected blocked tokens to populate SuppressedVectors on TaskBlackboard")
	}
	if len(intel.WinningBypasses) == 0 {
		t.Fatalf("expected WinningBypasses recorded on TaskBlackboard")
	}
}

func TestTruncateOracleSnippetUTF8AndBypassRecordScope(t *testing.T) {
	prevCfg := RuntimeConfigSnapshot()
	SetRuntimeConfig(&RuntimeConfig{MaxFieldBytes: 10})
	defer SetRuntimeConfig(prevCfg)

	s := truncateOracleSnippet("测试边界字符串数据", 360)
	if !utf8.ValidString(s) {
		t.Fatalf("truncateOracleSnippet produced invalid UTF-8: %q", s)
	}

	const taskID int64 = 99815
	if _, err := SetTaskBountyPolicy(taskID, guard.BountyScopePolicy{
		ProgramName:    "bypass-scope-test",
		InScopeDomains: []string{"allowed.example.com"},
	}); err != nil {
		t.Fatalf("SetTaskBountyPolicy: %v", err)
	}
	defer CleanupTaskBountyGovernor(taskID)

	ts := NewToolSet(nil, "worker_bypass")
	ts.SetTaskID(taskID)

	badIn, _ := json.Marshal(map[string]any{
		"target_url": "https://evil.example.org/login",
		"technique":  "header_override",
	})
	badRes, err := ts.bypassRecordWinning().Call(context.Background(), badIn, nil)
	if err != nil {
		t.Fatalf("bypassRecordWinning err: %v", err)
	}
	if !badRes.IsError || !strings.Contains(badRes.Flatten(), "范围安全拦截") {
		t.Fatalf("expected out-of-scope target in bypass_record_winning to be blocked, got: %s", badRes.Flatten())
	}
}
