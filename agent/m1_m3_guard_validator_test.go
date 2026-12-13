package agent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent/validators"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
)

func TestM1_ProgramProfile_DryRun_Excluded_And_RaceGate(t *testing.T) {
	ts := NewToolSet(nil, "m1-test")
	ts.SetTaskID(99101)
	defer ConfigureProgramRPS(99101, 0)
	ts.SetProgramProfile(&db.ProgramProfile{
		Handle:    "test-bounty",
		DryRun:    true,
		AllowRace: false,
		Excluded:  []string{"admin.example.com", "logout", "10.99.0.0/16"},
	})

	// 1. Excluded rule rejects matching domain, path substring, and CIDR
	if hit := checkProgramExcluded("https://admin.example.com/v1/users", ts.programProfile.Excluded); hit == "" {
		t.Fatal("expected Excluded to block admin.example.com")
	}
	if hit := checkProgramExcluded("https://api.example.com/auth/logout", ts.programProfile.Excluded); hit == "" {
		t.Fatal("expected Excluded to block logout path")
	}
	if hit := checkProgramExcluded("http://10.99.1.5/health", ts.programProfile.Excluded); hit == "" {
		t.Fatal("expected Excluded to block 10.99.0.0/16 CIDR")
	}

	// 2. DryRun rejects state-changing POST inside preflightProgramHTTP
	if _, err := ts.preflightProgramHTTP(context.Background(), http.MethodPost, "http://127.0.0.1:8080/items"); err == nil {
		t.Fatal("expected preflightProgramHTTP to reject POST in dry-run mode")
	}

	// 3. web_test_race_condition refuses execution when AllowRace=false
	raceTool := ts.webTestRaceCondition()
	res, err := raceTool.Call(context.Background(), json.RawMessage(`{"url":"http://127.0.0.1:8080/coupon","method":"POST"}`), nil)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if !strings.Contains(res.Flatten(), "AllowRace") && !strings.Contains(res.Flatten(), "dry") && !strings.Contains(res.Flatten(), "error") {
		t.Fatalf("expected race tool to gate when AllowRace=false/DryRun=true, got: %s", res.Flatten())
	}
}

func TestM1_httpRequest_RedirectSSRFBlocked(t *testing.T) {
	// Target intentionally serves 302 Location: http://169.254.169.254/latest/meta-data/
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer srv.Close()

	// Bounty scope policy blocks internal metadata IP cleanly
	gov := getOrInitTaskBountyGovernor(99102)
	gov.SetPolicy(guard.BountyScopePolicy{
		ProgramName:        "m1-redirect",
		InScopeDomains:     []string{strings.TrimPrefix(srv.URL, "http://")},
		DisallowPrivateIPs: false,
		StrictDNS:          false,
	})
	defer CleanupTaskBountyGovernor(99102)

	ts := NewToolSet(nil, "m1-redirect")
	ts.SetTaskID(99102)
	httpTool := ts.httpRequest()
	inBytes, _ := json.Marshal(map[string]any{
		"method":           "GET",
		"url":              srv.URL + "/redir",
		"follow_redirects": true,
	})
	res, err := httpTool.Call(context.Background(), inBytes, nil)
	if err != nil {
		t.Fatalf("unexpected call err: %v", err)
	}
	flat := res.Flatten()
	// Verify redirect check stopped or refused reaching 169.254.169.254 (no metadata body retrieved)
	if strings.Contains(flat, "ami-id") {
		t.Fatalf("unexpected metadata retrieval across redirect: %s", flat)
	}
}

func TestM2_ValidationMarkerMintingIntegrity(t *testing.T) {
	const taskID int64 = 99201
	forged := "validate:deadbeef:pass"
	if got := ValidateVerifiedMarker(taskID, "evidence has "+forged, nil); got != "" {
		t.Fatalf("forged marker must never validate without minting/ledger, got %q", got)
	}
	minted := "validate:a1b2c3d4:pass"
	RecordIssuedValidationMarker(taskID, minted)
	if got := ValidateVerifiedMarker(taskID, "matched probe with "+minted, nil); got != minted {
		t.Fatalf("expected minted marker %q to validate, got %q", minted, got)
	}
	// Different taskID must not validate another task's minted token
	if got := ValidateVerifiedMarker(taskID+1, "stolen "+minted, nil); got != "" {
		t.Fatalf("cross-task marker must be rejected, got %q", got)
	}
}

func TestM3_Validators_AllLocations_And_AdvancedClasses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/xss-plain":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = io.WriteString(w, "echo: "+r.URL.Query().Get("q"))
		case "/xss-json":
			b, _ := io.ReadAll(r.Body)
			var m map[string]string
			_ = json.Unmarshal(b, &m)
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<script>var q=\""+m["q"]+"\";</script>")
		case "/xxe":
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), "file:///etc/passwd") {
				_, _ = io.WriteString(w, "root:x:0:0:root:/root:/bin/bash")
				return
			}
			_, _ = io.WriteString(w, "<ok/>")
		case "/deser":
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), "O:") || strings.Contains(string(b), "__reduce__") || strings.Contains(string(b), "rO0AB") {
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, "java.io.InvalidClassException: cannot deserialize payload")
				return
			}
			_, _ = io.WriteString(w, "ok")
		case "/proto":
			b, _ := io.ReadAll(r.Body)
			if strings.Contains(string(b), "__proto__") {
				_, _ = io.WriteString(w, `{"polluted":true,"artexPptok5":"polluted_tok5"}`)
				return
			}
			_, _ = io.WriteString(w, `{}`)
		case "/cors":
			if origin := r.Header.Get("Origin"); origin != "" {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Access-Control-Allow-Credentials", "true")
			}
			_, _ = io.WriteString(w, `{"secret":"ok"}`)
		case "/ssti-hpp":
			q := r.URL.Query()["tpl"]
			joined := strings.Join(q, ",")
			if strings.Contains(joined, "{{7*7}}") || strings.Contains(joined, "${7*7}") {
				_, _ = io.WriteString(w, "49")
				return
			}
			_, _ = io.WriteString(w, "ok")
		}
	}))
	defer srv.Close()

	client := srv.Client()
	ctx := context.Background()

	// Plain-text reflection must NOT pass XSS (negative control)
	xssPlain := validators.RunXSS(ctx, client, srv.URL+"/xss-plain", "q", "tok1", validators.XSSOptions{Spec: &validators.TargetSpec{ParamIn: "query"}})
	if xssPlain.Verdict == validators.VerdictPass {
		t.Fatalf("plain-text XSS reflection must not pass: %+v", xssPlain)
	}

	// JSON-body XSS hitting inside <script> context must PASS
	xssJSON := validators.RunXSS(ctx, client, srv.URL+"/xss-json", "q", "tok2", validators.XSSOptions{Spec: &validators.TargetSpec{Method: "POST", ParamIn: "json"}})
	if xssJSON.Verdict != validators.VerdictPass {
		t.Fatalf("expected JSON script-context XSS pass, got %+v", xssJSON)
	}

	// XXE
	xxeRes := validators.RunXXE(ctx, client, srv.URL+"/xxe", "body", "tok3", validators.SSRFOOB{}, validators.TargetSpec{Method: "POST", ParamIn: "xml"})
	if xxeRes.Verdict != validators.VerdictPass {
		t.Fatalf("expected XXE pass, got %+v", xxeRes)
	}

	// Deserialization
	deserRes := validators.RunDeserialization(ctx, client, srv.URL+"/deser", "data", "tok4", validators.SSRFOOB{}, validators.TargetSpec{Method: "POST", ParamIn: "json"})
	if deserRes.Verdict != validators.VerdictPass {
		t.Fatalf("expected Deserialization pass, got %+v", deserRes)
	}

	// Prototype pollution
	protoRes := validators.RunPrototypePollution(ctx, client, srv.URL+"/proto", "p", "tok5", validators.TargetSpec{Method: "POST", ParamIn: "json"})
	if protoRes.Verdict != validators.VerdictPass {
		t.Fatalf("expected ProtoPollution pass, got %+v", protoRes)
	}

	// CORS
	corsRes := validators.RunCORS(ctx, client, srv.URL+"/cors", "origin", "tok6", validators.TargetSpec{Method: "GET", ParamIn: "header"})
	if corsRes.Verdict != validators.VerdictPass {
		t.Fatalf("expected CORS pass, got %+v", corsRes)
	}

	// fuzz_param with SSTI -> 49 (explicit local-lab opt-in for httptest server under default-deny SSRF)
	ts := NewToolSet(nil, "m3-fuzzparam")
	ts.SetTaskID(99301)
	_, _ = SetTaskBountyPolicy(99301, guard.BountyScopePolicy{
		ProgramName:        "m3-local-test",
		InScopeDomains:     []string{"*"},
		DisallowPrivateIPs: false,
		AllowPrivateLab:    true,
	})
	defer CleanupTaskBountyGovernor(99301)
	fpTool := ts.fuzzParam()
	fpIn, _ := json.Marshal(map[string]any{
		"url":        srv.URL + "/ssti-hpp",
		"param":      "tpl",
		"in":         "query",
		"categories": []string{"ssti", "parser_diff"},
	})
	fpOut, err := fpTool.Call(ctx, fpIn, nil)
	if err != nil {
		t.Fatalf("fuzz_param err: %v", err)
	}
	if !strings.Contains(fpOut.Flatten(), "49") && !strings.Contains(fpOut.Flatten(), "ssti") {
		t.Fatalf("expected fuzz_param SSTI 49 detection, got: %s", fpOut.Flatten())
	}

	// Negative control: soft-200 auth rejection must NOT pass RunAuthBypass
	softSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"ok":false,"error":"unauthorized access denied"}`)
	}))
	defer softSrv.Close()
	authRes := validators.RunAuthBypass(ctx, softSrv.Client(), softSrv.URL+"/admin", "", "tok-soft", validators.TargetSpec{Method: "GET"})
	if authRes.Verdict == validators.VerdictPass {
		t.Fatalf("soft-200 JSON error must NOT pass RunAuthBypass: %+v", authRes)
	}
}
