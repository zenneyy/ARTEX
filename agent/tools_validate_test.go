package agent

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/listener"
)

func TestBuildValidatorOOB_ListenerFallback(t *testing.T) {
	prevOAST := getOAST()
	prevListener := listenerMgr
	prevResolver := connectBackFn
	t.Cleanup(func() {
		SetOAST(prevOAST)
		listenerMgr = prevListener
		connectBackFn = prevResolver
	})

	SetOAST(nil)
	mgr := listener.NewManager()
	listenerMgr = mgr
	connectBackFn = func(port int) ConnectBack {
		return ConnectBack{Mode: "direct", LHOST: "127.0.0.1", LPORT: port, Via: "test-loopback"}
	}

	ts := &ToolSet{}
	token := "valtok991"
	oob, cleanup := ts.buildValidatorOOB("ssrf-val-"+token, token, 3)
	if cleanup == nil {
		t.Fatal("expected cleanup func for ephemeral listener fallback")
	}
	defer cleanup()
	if oob.Base == "" || oob.WaitOOB == nil {
		t.Fatalf("expected non-empty listener Base and WaitOOB, got %+v", oob)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, oob.Base+"/"+token, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	go func() {
		resp, reqErr := (&http.Client{Timeout: time.Second}).Do(req)
		if reqErr == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()

	if !oob.WaitOOB(token, 2*time.Second) {
		t.Fatalf("expected listener fallback WaitOOB to observe HTTP token %q at %s", token, oob.Base)
	}
}

func TestClassifyBuiltInValidatorRunner_NonEnglishAndCachePoisoning(t *testing.T) {
	cases := []struct {
		vulnClass string
		want      string
	}{
		{"SQL注入", "sqli"},
		{"反射型XSS", "xss"},
		{"服务端请求伪造", "ssrf"},
		{"cache_poisoning", "cache_poisoning"},
		{"缓存投毒", "cache_poisoning"},
	}
	for _, tc := range cases {
		if got := classifyBuiltInValidatorRunner(strings.ToLower(tc.vulnClass), tc.vulnClass); got != tc.want {
			t.Errorf("classifyBuiltInValidatorRunner(%q) = %q, want %q", tc.vulnClass, got, tc.want)
		}
	}
}
