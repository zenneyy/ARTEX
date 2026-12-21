package payload

import (
	"net/http"
	"strings"
	"testing"
)

func TestTransformWebPayloadNewEncoders(t *testing.T) {
	if got := TransformWebPayload(`"><img=1>`, "json_unicode"); !strings.Contains(got, `\u003cimg\u003d1\u003e`) {
		t.Fatalf("unexpected json_unicode output: %q", got)
	}
	if got := TransformWebPayload("ab", "js_unicode"); got != `\u0061\u0062` {
		t.Fatalf("unexpected js_unicode output: %q", got)
	}
	if got := TransformWebPayload("UNION SELECT 1", "sql_versioned"); !strings.Contains(got, "/*!50000UNION*//**/") {
		t.Fatalf("unexpected sql_versioned output: %q", got)
	}
	if got := TransformWebPayload("/etc/passwd", "overlong_utf8"); got != "%c0%afetc%c0%afpasswd" {
		t.Fatalf("unexpected overlong_utf8 output: %q", got)
	}
	bom := TransformWebPayload("<a/>", "utf16be_bom")
	if len(bom) != 2+2*4 || bom[0] != 0xFE || bom[1] != 0xFF {
		t.Fatalf("unexpected utf16be_bom header/len: %x", bom)
	}
}

func TestSynthesizeAdaptivePayloadsAllDomains(t *testing.T) {
	domains := []struct {
		cls string
		ctx string
		sub string
	}{
		{"xss", "css_style", "ontoggle"},
		{"graphql", "graphql", "__schema"},
		{"jwt", "jwt", "eyJhbGciOiJub25l"},
		{"grpc", "grpc", "grpc-metadata"},
		{"smuggling", "raw_http", "Transfer-Encoding"},
		{"cloud_metadata", "cloud", "169.254.169.254"},
		{"k8s_rbac", "k8s", "SelfSubjectAccessReview"},
		{"cicd", "yaml", "pull_request_target"},
		{"firebase_baas", "baas", "shallow=true"},
		{"android_intent", "adb", "am start"},
		{"android_provider", "adb", "content query"},
		{"android_webview", "webview", "file:///"},
		{"android_frida", "frida", "TrustManagerImpl"},
	}
	for _, tc := range domains {
		cands := SynthesizeAdaptivePayloads(AdaptiveSpec{
			VulnClass:   tc.cls,
			Context:     tc.ctx,
			WAFVendor:   "generic",
			TargetHost:  "target.example",
			CallbackURL: "https://oast.example/cb",
		})
		if len(cands) == 0 {
			t.Fatalf("expected candidates for %s/%s", tc.cls, tc.ctx)
		}
		joined := ""
		for _, c := range cands {
			joined += c.Payload + "\n"
		}
		if !strings.Contains(joined, tc.sub) {
			t.Errorf("%s expected substring %q in payloads, got:\n%s", tc.cls, tc.sub, joined)
		}
	}
}

func TestAnalyzeBypassResponsesIsolatesBlockedKeywords(t *testing.T) {
	probes := BuildDifferentialProbeSet("web", "xss", "1", "n1")
	if len(probes) < 8 {
		t.Fatalf("expected >=8 XSS differential probes, got %d", len(probes))
	}

	var results []ProbeResult
	var base ProbeResult
	for _, p := range probes {
		pr := ProbeResult{Probe: p}
		switch p.TokenTested {
		case "<script>", "onerror=":
			pr.StatusCode = http.StatusForbidden
			pr.BlockedByWAF = true
			pr.WAFVendor = "revproxy_gw"
			pr.BodySnippet = "Zugriff verweigert"
		default:
			pr.StatusCode = http.StatusOK
			pr.ReflectedRaw = true
			pr.ReflectedHTML = true
		}
		if p.Layer == "baseline" {
			base = pr
		}
		results = append(results, pr)
	}

	rep := AnalyzeBypassResponses("web", "xss", base, results, "script-src 'self' 'unsafe-inline'")
	if !rep.BypassDiscovered {
		t.Fatalf("expected BypassDiscovered=true when <details ontoggle> passes with 200")
	}
	if rep.DetectedWAF != "revproxy_gw" {
		t.Fatalf("expected DetectedWAF=revproxy_gw, got %q", rep.DetectedWAF)
	}
	if len(rep.BlockedTokens) != 2 {
		t.Fatalf("expected 2 blocked tokens (<script>, onerror=), got %v", rep.BlockedTokens)
	}
	if len(rep.RecommendedPayloads) == 0 {
		t.Fatalf("expected synthesized adaptive payloads in report")
	}
}
