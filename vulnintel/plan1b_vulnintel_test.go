package vulnintel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestProductRangeAliasesNormalization(t *testing.T) {
	cases := []struct {
		input string
		want  []string
	}{
		{"apache", []string{"http_server", "httpd", "apache-httpd"}},
		{"httpd", []string{"http_server", "apache"}},
		{"IIS", []string{"internet_information_services", "microsoft-iis"}},
		{"spring-boot", []string{"spring_boot", "springboot"}},
		{"postgres", []string{"postgresql", "postgres"}},
		{"node.js", []string{"nodejs", "node"}},
	}
	for _, tc := range cases {
		aliases := productRangeAliases(tc.input)
		set := map[string]bool{}
		for _, a := range aliases {
			set[a] = true
		}
		for _, w := range tc.want {
			if !set[w] {
				t.Errorf("productRangeAliases(%q) missing %q in %v", tc.input, w, aliases)
			}
		}
	}
}

func TestOSVClientFetchAndGhsaVersionAffected(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/vulns/CVE-2024-9999" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "GHSA-aaaa-bbbb-cccc",
			"aliases": ["CVE-2024-9999"],
			"summary": "Prototype pollution in demo-pkg",
			"affected": [{
				"package": {"ecosystem": "npm", "name": "demo-pkg"},
				"ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.5"}]}]
			}],
			"references": [{"url": "https://github.com/org/demo-pkg/commit/deadbeef"}]
		}`))
	}))
	defer srv.Close()

	allowDirect := true
	cli, err := NewOSVClientWithConfig("", Config{OSVURL: srv.URL, AllowDirectFallback: &allowDirect})
	if err != nil {
		t.Fatalf("NewOSVClientWithConfig failed: %v", err)
	}
	f, err := cli.FetchOSVVuln(context.Background(), "CVE-2024-9999")
	if err != nil || f == nil {
		t.Fatalf("FetchOSVVuln failed: f=%+v err=%v", f, err)
	}
	if f.ID != "CVE-2024-9999" || len(f.Packages) != 1 {
		t.Fatalf("unexpected OSV finding: %+v", f)
	}
	affVuln := GhsaVersionAffected(f.Packages[0], "1.2.0")
	if !affVuln.Affected {
		t.Fatalf("expected 1.2.0 affected, got %+v", affVuln)
	}
	affFixed := GhsaVersionAffected(f.Packages[0], "1.2.5")
	if affFixed.Affected {
		t.Fatalf("expected 1.2.5 unaffected, got %+v", affFixed)
	}
}
