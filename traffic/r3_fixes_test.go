package traffic

import (
	"net/http"
	"testing"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
)

func TestClassifyProxyResponseHealthGeneric403And406DriveRotation(t *testing.T) {
	bad403, rot403, vendor403 := classifyProxyResponseHealth(&mproxy.Response{
		StatusCode: http.StatusForbidden,
		Header:     http.Header{"Server": {"nginx"}},
		Body:       []byte("<html><title>403 Forbidden</title></html>"),
	})
	if !bad403 || !rot403 || vendor403 != "http_403" {
		t.Fatalf("generic 403 got bad=%v rot=%v vendor=%q", bad403, rot403, vendor403)
	}

	bad406, rot406, vendor406 := classifyProxyResponseHealth(&mproxy.Response{
		StatusCode: http.StatusNotAcceptable,
		Body:       []byte("Not Acceptable"),
	})
	if !bad406 || !rot406 || vendor406 != "http_406" {
		t.Fatalf("generic 406 got bad=%v rot=%v vendor=%q", bad406, rot406, vendor406)
	}

	badAuth, rotAuth, _ := classifyProxyResponseHealth(&mproxy.Response{
		StatusCode: http.StatusForbidden,
		Body:       []byte(`{"error":"invalid_token","message":"token expired"}`),
	})
	if badAuth || rotAuth {
		t.Fatalf("app auth 403 should not rotate egress, got bad=%v rot=%v", badAuth, rotAuth)
	}
}
