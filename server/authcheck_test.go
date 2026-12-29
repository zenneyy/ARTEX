package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestTOTPCode 用 RFC 6238 SHA1 测试向量钉住实现（密钥 "12345678901234567890"
// 的 Base32 形式；T=59s 时 8 位码 94287082 → 6 位取后 6 位 287082）。
func TestTOTPCode(t *testing.T) {
	code, err := totpCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	if code != "287082" {
		t.Fatalf("totp=%s want 287082", code)
	}
	padded, err := totpCode("MFRGGZDFMZTWQ===", time.Unix(59, 0))
	if err != nil {
		t.Fatalf("padded totpCode failed: %v", err)
	}
	padded2, ok := generateTOTPCode("MFRGGZDFMZTWQ===", time.Unix(59, 0))
	if !ok || padded2 == "" || len(padded2) != 6 || len(padded) != 6 || padded != padded2 {
		t.Fatalf("generateTOTPCode padded failed: (%q, %v) vs totpCode=%q", padded2, ok, padded)
	}
	if _, err := totpCode("not-base32!!!", time.Now()); err == nil {
		t.Fatal("invalid base32 must error")
	}
}

// TestRunAuthCheck 用本地 httptest 验证三种登录形态与成功判定，并确认结果
// 不回显密码（日志/详情都没有）。目标站点不需要真实网络。
func TestRunAuthCheck(t *testing.T) {
	var gotUser, gotPass, gotTOTP string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stringsHasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			_ = r.ParseForm()
			gotUser, gotPass, gotTOTP = r.PostForm.Get("user"), r.PostForm.Get("pass"), r.PostForm.Get("totp")
		} else {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotUser, gotPass, gotTOTP = body["user"], body["pass"], body["totp"]
		}
		if gotUser == "alice" && gotPass == "s3cret" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"token":"ok-token"}`))
			return
		}
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"bad credentials"}`))
	}))
	defer srv.Close()

	base := &db.TaskAuthConfig{
		Enabled: true, LoginURL: srv.URL + "/login", Method: "POST",
		ContentType: "json", UsernameField: "user", PasswordField: "pass",
		Username: "alice", Password: "s3cret", SuccessContains: "token",
	}
	res := runAuthCheck(base, "", "")
	if !res.OK || res.StatusCode != 200 {
		t.Fatalf("json login should pass: %+v", res)
	}
	if gotTOTP != "" {
		t.Fatal("totp must not be sent when unconfigured")
	}

	// 失败凭据：401 + 缺 token → 不通过，且详情不含密码。
	bad := *base
	bad.Password = "wrong-pass"
	res = runAuthCheck(&bad, "", "")
	if res.OK {
		t.Fatalf("bad credentials must fail: %+v", res)
	}
	if stringsContains(res.Detail, "wrong-pass") {
		t.Fatal("detail leaked password")
	}

	// form 形态
	form := *base
	form.ContentType = "form"
	res = runAuthCheck(&form, "", "")
	if !res.OK || gotUser != "alice" || gotPass != "s3cret" {
		t.Fatalf("form login should pass: %+v user=%s pass=%s", res, gotUser, gotPass)
	}

	// 未启用：明确说明而不是误判成功。
	off := db.TaskAuthConfig{}
	if res := runAuthCheck(&off, "", ""); res.OK {
		t.Fatal("disabled config must not report ok")
	}
}

// TestRunAuthCheckUsesProxy 确认登录自检走平台出口代理，而不是从本机真实 IP
// 直连目标：命中代理返回的响应才算数，目标服务器不应收到请求。
func TestRunAuthCheckUsesProxy(t *testing.T) {
	var directHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits++
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"token":"direct"}`))
	}))
	defer target.Close()

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"token":"proxied"}`))
	}))
	defer proxy.Close()

	cfg := &db.TaskAuthConfig{
		Enabled: true, LoginURL: target.URL + "/login", Method: "POST",
		ContentType: "json", UsernameField: "user", PasswordField: "pass",
		Username: "alice", Password: "s3cret", SuccessContains: "token",
	}
	// host:port 形态：Manager.ProxyAddr 的两种写法都要能用（见
	// TestProxyTransportAcceptsBothSpellings）。
	res := runAuthCheck(cfg, strings.TrimPrefix(proxy.URL, "http://"), "")
	if !res.OK {
		t.Fatalf("proxy login should pass: %+v", res)
	}
	if directHits != 0 {
		t.Fatalf("auth check dialed the target directly %d time(s)", directHits)
	}
}

func stringsHasPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }
func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// #24：basic/bearer/cookie 三种 Token 模式也要走同一套自检。
func TestRunAuthCheckTokenModes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") == "Bearer tok":
			w.WriteHeader(http.StatusOK)
		case r.Header.Get("Authorization") == "Basic dXNlcjpwYXNz":
			w.WriteHeader(http.StatusOK)
		case r.Header.Get("Cookie") == "session=ok":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	cases := []*db.TaskAuthConfig{
		{Enabled: true, LoginURL: srv.URL, Method: "GET", AuthMode: "bearer", Token: "tok"},
		{Enabled: true, LoginURL: srv.URL, Method: "GET", AuthMode: "basic", Username: "user", Password: "pass"},
		{Enabled: true, LoginURL: srv.URL, Method: "GET", AuthMode: "cookie", Token: "session=ok"},
	}
	for _, cfg := range cases {
		res := runAuthCheck(cfg, "", "")
		if !res.OK {
			t.Fatalf("mode %s failed: %+v", cfg.AuthMode, res)
		}
	}
}

func TestRunAuthCheckPortalFormPreflightAnd200Rejection(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			if r.Method == http.MethodGet {
				http.SetCookie(w, &http.Cookie{Name: "pre_sid", Value: "init-1", Path: "/"})
				_, _ = w.Write([]byte(`<form method="post" action="/login">
					<input type="hidden" name="stdportal_PreventTsCreation" value="ok"/>
					<input type="text" name="auth_uid"/>
					<input type="password" name="auth_pwd"/>
					<button type="submit" name="Senden" value="Anmelden">Anmelden</button>
				</form>`))
				return
			}
			_ = r.ParseForm()
			cPre, err := r.Cookie("pre_sid")
			if err != nil || cPre.Value != "init-1" ||
				r.PostForm.Get("stdportal_PreventTsCreation") != "ok" ||
				r.PostForm.Get("Senden") != "Anmelden" ||
				r.PostForm.Get("auth_uid") != "alice" ||
				r.PostForm.Get("auth_pwd") != "good" {
				w.Header().Set("X-Stdportal-Error", "AUTHENTICATION_REQUIRED")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<form method="post"><input type="password" name="auth_pwd"/></form>`))
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "auth_sid", Value: "session-ok", Path: "/"})
			http.Redirect(w, r, "/home", http.StatusFound)
		case "/home":
			cAuth, err := r.Cookie("auth_sid")
			if err != nil || cAuth.Value != "session-ok" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("Logged in dashboard"))
		}
	}))
	defer srv.Close()

	good := &db.TaskAuthConfig{
		Enabled: true, LoginURL: srv.URL + "/login", Method: "POST",
		ContentType: "form", AuthMode: "form",
		UsernameField: "auth_uid", PasswordField: "auth_pwd",
		Username: "alice", Password: "good",
	}
	resGood := runAuthCheck(good, "", "")
	if !resGood.OK || resGood.StatusCode != http.StatusOK {
		t.Fatalf("expected portal form preflight login to succeed, got %+v", resGood)
	}

	bad := *good
	bad.Password = "wrong"
	resBad := runAuthCheck(&bad, "", "")
	if resBad.OK {
		t.Fatalf("expected HTTP 200 re-rendered login form to fail instead of false-passing: %+v", resBad)
	}
}
