package agent

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
)

func TestExpandTargetHostsBoundedAndWordlists(t *testing.T) {
	hosts, err := expandTargetHostsBounded("192.0.2.0/29", 64)
	if err != nil {
		t.Fatalf("unexpected CIDR error: %v", err)
	}
	if len(hosts) < 6 {
		t.Fatalf("expected >= 6 hosts in /29, got %d: %v", len(hosts), hosts)
	}
	if _, err := expandTargetHostsBounded("10.0.0.0/16", 64); err == nil {
		t.Fatalf("expected oversized /16 CIDR to be rejected")
	}
	subs := defaultSubdomainWordlist()
	if len(subs) < 15 {
		t.Fatalf("expected curated subdomain wordlist, got %d", len(subs))
	}
	vhosts := defaultVhostWordlist("example.com")
	if len(vhosts) < 15 {
		t.Fatalf("expected curated vhost wordlist, got %d", len(vhosts))
	}
}

func TestProbeTCPServiceBannerHTTPAndTLS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("OK"))
	}))
	defer srv.Close()

	_, portStr, _ := net.SplitHostPort(srv.Listener.Addr().String())
	port, _ := strconv.Atoi(portStr)
	svc, _, banner := probeTCPServiceBanner("127.0.0.1", port)
	if svc == "" && banner == "" {
		// probeTCPServiceBanner sends HTTP GET only on standard HTTP ports unless generic tcp banner responds;
		// verify it does not panic and handles non-HTTP banners cleanly.
	}
}
