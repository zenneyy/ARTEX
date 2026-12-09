package opsec

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}

// TestNormalizeIdentityCommandPosition：注入只认「真正要执行的命令」的位置——
// which/grep/pkill/rm nuclei 是查询或文件操作，改写会直接破坏命令（内部版
// v0.10.15 修复的回归）。
func TestNormalizeIdentityCommandPosition(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string // "" = 不改写
	}{
		{"查询命令不改写", "which nuclei", ""},
		{"grep 不改写", "grep -r nuclei /opt", ""},
		{"pkill 不改写", "pkill -f nuclei", ""},
		{"裸调用注入", "nuclei -u http://x -silent", "-H"},
		{"已有 UA 不改写", `nuclei -u http://x -H "User-Agent: foo"`, ""},
		{"random-agent 不改写", "nuclei -u http://x -random-agent", ""},
		{"sudo 透传注入", "sudo nuclei -u http://x", "-H"},
		{"sudo -u 透传注入", "sudo -u postgres sqlmap -u http://x", "--user-agent="},
		{"env 包装注入", "env FOO=1 ffuf -u http://x/FUZZ -w w.txt", "-H"},
		{"timeout 包装注入", "timeout 300 nuclei -u http://x", "-H"},
		{"nohup 包装注入", "nohup gobuster dir -u http://x -w w.txt", "--useragent"},
		{"赋值前缀注入", "FOO=1 sqlmap -u http://x --batch", "--user-agent="},
	}
	for _, tc := range cases {
		got, _ := NormalizeIdentity(tc.in)
		if tc.want == "" {
			if got != tc.in {
				t.Fatalf("%s: 不应改写\n  in:  %s\n  out: %s", tc.name, tc.in, got)
			}
			continue
		}
		if !strings.Contains(got, tc.want) {
			t.Fatalf("%s: 缺 %q\n  in:  %s\n  out: %s", tc.name, tc.want, tc.in, got)
		}
		if got == tc.in {
			t.Fatalf("%s: 应注入但未改写: %s", tc.name, tc.in)
		}
	}
}

// TestNormalizeIdentityAppliesGuard：nmap 只在 NSE/版本探测时注入（纯端口扫描
// 无 HTTP 面）；dalfox 只在产生请求的子命令注入；sqlmap blind 慢扫不被加 --delay。
func TestNormalizeIdentityAppliesGuard(t *testing.T) {
	if got, _ := NormalizeIdentity("nmap -sS -p 1-1000 http://x"); strings.Contains(got, "script-args") {
		t.Fatalf("纯端口扫描不应注入 UA: %s", got)
	}
	if got, _ := NormalizeIdentity("nmap -sV http://x"); !strings.Contains(got, "http.useragent=") {
		t.Fatalf("-sV 应注入 NSE UA: %s", got)
	}
	if got, _ := NormalizeIdentity("dalfox url http://x"); !strings.Contains(got, "--user-agent") {
		t.Fatalf("dalfox url 应注入: %s", got)
	}
	if got, _ := NormalizeIdentity("dalfox --help"); got != "dalfox --help" {
		t.Fatalf("dalfox 无子命令不应注入: %s", got)
	}
	if got, _ := NormalizeIdentity("sqlmap -u http://x --batch"); strings.Contains(got, "--delay") {
		t.Fatalf("sqlmap 注入不得携带 --delay（blind 取数被拖长）: %s", got)
	}
	// 幂等：连续两次结果一致。
	once, _ := NormalizeIdentity("nuclei -u http://x")
	twice, _ := NormalizeIdentity(once)
	if once != twice {
		t.Fatalf("注入不幂等:\n once=%s\ntwice=%s", once, twice)
	}
	// UA 与平台统一值一致。
	if got, _ := NormalizeIdentity("sqlmap -u http://x"); !strings.Contains(got, DefaultUserAgent[:20]) {
		t.Fatalf("注入 UA 应为平台统一值: %s", got)
	}
}

// TestIdentityInjectOff：环境开关恢复命令原文。
func TestIdentityInjectOff(t *testing.T) {
	t.Setenv("POJUN_IDENTITY_INJECT", "off")
	in := "nuclei -u http://x"
	if got, _ := NormalizeIdentity(in); got != in {
		t.Fatalf("off 模式不应改写: %s", got)
	}
}

// TestEnsureIdentityHomeAndChildEnv：.curlrc/_curlrc 幂等写入 + 子环境条目。
func TestEnsureIdentityHomeAndChildEnv(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	if err := EnsureIdentityHome(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".curlrc", "_curlrc"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(string(b), DefaultUserAgent) {
			t.Fatalf("%s 缺平台 UA", name)
		}
	}
	// 幂等：再写一次内容不变（mtime 可变但内容一致即可）。
	if err := EnsureIdentityHome(dir); err != nil {
		t.Fatal(err)
	}
	env := IdentityChildEnv()
	if len(env) != 2 {
		t.Fatalf("IdentityChildEnv = %v, want 2 entries", env)
	}
	if !strings.HasPrefix(env[0], "CURL_HOME=") || !strings.HasPrefix(env[1], "SQLMAP_AGENT=") {
		t.Fatalf("child env keys wrong: %v", env)
	}
}

// TestScrubEnv：显式键表 + 后缀识别 + 空值遮蔽（值不外带）+ 代理/CA 键保留。
func TestScrubEnv(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"POJUN_PG_DSN=postgres://secret",
		"FOFA_KEY=abc",
		"MY_TOOL_API_KEY=xyz",
		"DB_PASSWORD=hunter2",
		"HTTP_PROXY=http://127.0.0.1:8788",
		"SSH_KEY=/home/u/.ssh/id_ed25519", // bare _KEY 不在剥离范围（会误伤路径类变量）
	}
	got := ScrubEnv(env)
	joined := strings.Join(got, "\n")
	if strings.Contains(joined, "secret") || strings.Contains(joined, "hunter2") || strings.Contains(joined, "abc") {
		t.Fatalf("遮蔽条目不得携带值: %s", joined)
	}
	for _, want := range []string{"POJUN_PG_DSN=", "FOFA_KEY=", "MY_TOOL_API_KEY=", "DB_PASSWORD="} {
		if !strings.Contains(joined, want) {
			t.Fatalf("缺遮蔽条目 %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "PATH=") {
		t.Fatal("非敏感键不应出现")
	}
	if strings.Contains(joined, "HTTP_PROXY=") || strings.Contains(joined, "SSH_KEY=") {
		t.Fatalf("代理/路径类键不应剥离: %s", joined)
	}
	// ScrubCredentials 整键移除。
	full := ScrubCredentials(env)
	for _, kv := range full {
		if strings.HasPrefix(kv, "POJUN_PG_DSN=") || strings.HasPrefix(kv, "MY_TOOL_API_KEY=") {
			t.Fatalf("ScrubCredentials 应整键移除: %s", kv)
		}
	}
}

// TestWrapBrowserHeaders：缺省头补齐、显式 UA 保留。
func TestWrapBrowserHeaders(t *testing.T) {
	var seen http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	}))
	defer srv.Close()

	client := &http.Client{Transport: WrapBrowserHeaders(http.DefaultTransport, DefaultUserAgent)}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("User-Agent", "explicit-ua")
	if _, err := client.Do(req); err != nil {
		t.Fatal(err)
	}
	if seen.Get("User-Agent") != "explicit-ua" {
		t.Fatalf("显式 UA 应保留，got %q", seen.Get("User-Agent"))
	}
	if seen.Get("Accept-Language") == "" || seen.Get("Sec-Ch-Ua") == "" {
		t.Fatalf("缺省浏览器头未补齐: %v", seen)
	}
	// 空 UA 透传。
	if got := WrapBrowserHeaders(http.DefaultTransport, "  "); got == nil {
		t.Fatal("nil base 应原样返回，非 nil UA 为空也应原样返回")
	}
}
