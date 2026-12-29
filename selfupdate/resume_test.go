package selfupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testCtx 放行任意 URL 的校验器：单测用 httptest 的 127.0.0.1 地址，
// 官方白名单会拒绝它们——镜像下载链路的 URL 校验器挂在 ctx 上（checkURLCtx），
// 这里挂同款放行器以驱动 httptest 服务端。
func testCtx() context.Context {
	return withChecker(context.Background(), func(*url.URL) error { return nil })
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestMain(m *testing.M) {
	// 缩短时序参数：退避毫秒级、空闲看门狗毫秒级，测试不真等 3s。
	retryBaseDelay = 20 * time.Millisecond
	retryMaxDelay = 50 * time.Millisecond
	idleReadTimeout = 800 * time.Millisecond
	os.Exit(m.Run())
}

func shaHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// brokenServer 先返回 n 字节后掐断连接，模拟弱网断流；下一次请求（可带 Range）
// 正常补完。返回 (URL, 收到的 Range 头的槽)。
func brokenServer(t *testing.T, content []byte, cutAt int) (*httptest.Server, *atomic.Value) {
	t.Helper()
	var rangeSeen atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rv := r.Header.Get("Range")
		rangeSeen.Store(rv)
		if rv == "" {
			// 第一次：全量请求，写 cutAt 字节后掐断。
			w.Header().Set("Content-Type", "application/zip")
			flusher, _ := w.(http.Flusher)
			if _, err := w.Write(content[:cutAt]); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			panic(http.ErrAbortHandler) // 连接复位 → 客户端 unexpected EOF
		}
		// 续传请求：按 Range 起点补 206。解析失败就全量 200。
		start := int64(0)
		if _, err := fmt.Sscanf(rv, "bytes=%d-", &start); err != nil || start < 0 || int(start) > len(content) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(content)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(content)-1, len(content)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(content[start:])
	}))
	t.Cleanup(srv.Close)
	return srv, &rangeSeen
}

// TestDownloadResumesFromPartial 验证核心诉求（issue #104）：断流后重试从断点
// 续传，最终 SHA256 与整包一致，且第二次请求带了 Range 头。
func TestDownloadResumesFromPartial(t *testing.T) {
	content := bytes.Repeat([]byte("pojun-resume-test-"), 3000) // ~51KB
	cutAt := len(content) / 3
	srv, rangeSeen := brokenServer(t, content, cutAt)

	dir := t.TempDir()
	dst := filepath.Join(dir, "asset.zip.part")
	if err := os.WriteFile(dst, content[:cutAt], 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, dst, int64(len(content)),
		func(Phase, int, string) {}, "asset.zip")
	if err != nil {
		t.Fatalf("downloadResilient: %v", err)
	}
	if got != shaHex(content) {
		t.Fatalf("sha mismatch: got %s want %s", got, shaHex(content))
	}
	if rv, _ := rangeSeen.Load().(string); !strings.HasPrefix(rv, "bytes=") {
		t.Fatalf("second request missing Range header, got %q", rv)
	}
	if st, err := os.Stat(dst); err != nil || st.Size() != int64(len(content)) {
		t.Fatalf("dst size=%v err=%v, want %d", st, err, len(content))
	}
}

// TestDownloadKeepsPartialOnFailure 验证重试耗尽后 .part 保留（下次升级续传起点）。
func TestDownloadKeepsPartialOnFailure(t *testing.T) {
	// 服务端永远在全量响应中途掐断：先 Flush 让响应头与首段字节真正到达客户端
	// （否则连接在 Do 阶段就复位，本地连临时文件都不会创建）。
	content := bytes.Repeat([]byte("x"), 4096)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(content[:100])
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	dst := filepath.Join(dir, "asset.zip.part")
	_, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, dst, int64(len(content)),
		func(Phase, int, string) {}, "asset.zip")
	if err == nil {
		t.Fatal("expected error after retries exhausted")
	}
	st, statErr := os.Stat(dst)
	if statErr != nil || st.Size() == 0 {
		t.Fatalf("partial file must survive for resume, size=%v err=%v", st, statErr)
	}
}

// TestDownload416WithCompletePart 验证断点恰好等于期望大小时，416 直接走本地校验。
func TestDownload416WithCompletePart(t *testing.T) {
	content := []byte("complete-content")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	dst := filepath.Join(dir, "asset.zip.part")
	if err := os.WriteFile(dst, content, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, dst, int64(len(content)),
		func(Phase, int, string) {}, "asset.zip")
	if err != nil {
		t.Fatalf("416 short-circuit: %v", err)
	}
	if got != shaHex(content) {
		t.Fatalf("sha mismatch via 416 path")
	}
}

// TestDownloadRetriesOn5xx 验证 5xx 触发重试并在恢复后成功。
func TestDownloadRetriesOn5xx(t *testing.T) {
	content := []byte("hello-after-5xx")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(content)
	}))
	t.Cleanup(srv.Close)

	got, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, filepath.Join(t.TempDir(), "a.part"), int64(len(content)),
		func(Phase, int, string) {}, "a.zip")
	if err != nil {
		t.Fatalf("expected success on 3rd attempt: %v", err)
	}
	if got != shaHex(content) || calls.Load() != 3 {
		t.Fatalf("calls=%d sha-ok=%v", calls.Load(), got == shaHex(content))
	}
}

// TestDownloadNoRetryOn404 验证确定性 4xx 不浪费时间重试。
func TestDownloadNoRetryOn404(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	_, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, filepath.Join(t.TempDir(), "a.part"), 10,
		func(Phase, int, string) {}, "a.zip")
	if err == nil {
		t.Fatal("expected error")
	}
	if calls.Load() != 1 {
		t.Fatalf("404 must not retry, got %d calls", calls.Load())
	}
}

// TestDownloadRotatesCandidates 验证候选轮换：第一个候选持续断流，第二个候选补齐。
func TestDownloadRotatesCandidates(t *testing.T) {
	content := []byte("content-from-second-candidate")
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(content)
	}))
	t.Cleanup(good.Close)
	bad, _ := brokenServer(t, content, len(content)+10) // 永远在 EOF 前掐断

	// bad 在前：第一轮尝试失败后轮换到 good。
	got, err := downloadResilient(testCtx(), bad.Client(),
		[]string{bad.URL, good.URL}, filepath.Join(t.TempDir(), "a.part"), int64(len(content)),
		func(Phase, int, string) {}, "a.zip")
	if err != nil {
		t.Fatalf("candidate rotation failed: %v", err)
	}
	if got != shaHex(content) {
		t.Fatalf("sha mismatch after rotation")
	}
}

// TestMirrorWrapAndEmbedded 验证镜像 URL 拼装与内嵌地址剥离。
func TestMirrorWrapAndEmbedded(t *testing.T) {
	const official = "https://github.com/zenneyy/ARTEX/releases/download/v1/x.zip"
	wrapped, err := mirrorWrap("https://gh-proxy.com", official)
	if err != nil {
		t.Fatal(err)
	}
	want := "https://gh-proxy.com/" + official
	if wrapped != want {
		t.Fatalf("wrapped=%s want %s", wrapped, want)
	}
	mu, err := mirrorWrapParse(want)
	if err != nil {
		t.Fatal(err)
	}
	emb, err := embeddedGitHubURL(mu)
	if err != nil {
		t.Fatalf("embeddedGitHubURL: %v", err)
	}
	if emb.String() != official {
		t.Fatalf("embedded=%s want %s", emb.String(), official)
	}
	// 借道非法目标必须被拒。
	evil, _ := mirrorWrapParse("https://gh-proxy.com/https://evil.com/payload")
	if _, err := embeddedGitHubURL(evil); err == nil {
		t.Fatal("embedded non-GitHub URL must be rejected")
	}
}

func mirrorWrapParse(raw string) (*url.URL, error) {
	return url.Parse(raw)
}

// TestMirrorCheckerAllowsEmbeddedRejectsForeign 验证镜像校验器的放行/拒绝边界。
func TestMirrorCheckerAllowsEmbeddedRejectsForeign(t *testing.T) {
	mirror, _ := url.Parse("https://gh-proxy.com")
	chk := mirrorChecker(mirror)
	// 官方域名直通。
	if err := chk(mustURL(t, "https://github.com/zenneyy/ARTEX/releases/download/v1/x.zip")); err != nil {
		t.Fatalf("official URL must pass: %v", err)
	}
	// 镜像 + 内嵌官方地址放行。
	if err := chk(mustURL(t, "https://gh-proxy.com/https://github.com/zenneyy/ARTEX/releases/download/v1/x.zip")); err != nil {
		t.Fatalf("mirror with embedded official URL must pass: %v", err)
	}
	// 镜像 + 内嵌非法目标拒绝（SSRF 借道）。
	if err := chk(mustURL(t, "https://gh-proxy.com/https://evil.com/payload")); err == nil {
		t.Fatal("mirror with embedded foreign URL must be rejected")
	}
	// 其他域名拒绝。
	if err := chk(mustURL(t, "https://evil.com/x")); err == nil {
		t.Fatal("foreign host must be rejected")
	}
}

// TestAssetURLCandidatesHealthyMirrorFirst 验证探测健康的镜像排到官方源前面，
// 探测失败的镜像排在官方源后面。
func TestAssetURLCandidatesHealthyMirrorFirst(t *testing.T) {
	// mirrorWrap 只接受 https:// 前缀，镜像候选用 TLS 测试服务端；
	// 客户端跳过证书校验（测试两个不同自签证书的服务端）。
	alive := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(alive.Close)
	dead := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(dead.Close)

	const official = "https://github.com/zenneyy/ARTEX/releases/download/v1/x.zip"
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	urls := assetURLCandidates(testCtx(), client,
		[]string{alive.URL, dead.URL},
		Asset{Name: "x.zip", URL: official, Size: 1},
	)
	if len(urls) != 3 {
		t.Fatalf("want 3 candidates (official + 2 mirrors), got %d: %v", len(urls), urls)
	}
	if urls[0] != alive.URL+"/"+official {
		t.Fatalf("healthy mirror must be first, got %s", urls[0])
	}
	if urls[1] != official {
		t.Fatalf("official must follow unhealthy mirror, got %s", urls[1])
	}
	if urls[2] != dead.URL+"/"+official {
		t.Fatalf("unhealthy mirror must be last, got %s", urls[2])
	}
}

// TestGetWithRetryRetriesNetworkError 验证小文件 GET 的网络类重试。
func TestGetWithRetryRetriesNetworkError(t *testing.T) {
	var calls atomic.Int32
	content := []byte("sums")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(content)
	}))
	t.Cleanup(srv.Close)
	body, err := getWithRetry(testCtx(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("getWithRetry: %v", err)
	}
	defer body.Close()
	buf, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !bytes.Equal(buf, content) {
		t.Fatalf("body=%q want %q", buf, content)
	}
}

// TestFetchReleaseRetriesOn5xx 验证 Release API 查询的轻量重试。
func TestFetchReleaseRetriesOn5xx(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9","assets":[]}`))
	}))
	t.Cleanup(srv.Close)

	// fetchRelease 的 checkURL 只放行 api.github.com —— 通过 ctx 挂镜像校验器
	// 不可行（那也要求内嵌 github）。直接构造一个官方 URL 指向 httptest 不可行，
	// 所以这里绕过白名单：用 httptest URL + 自定义 ctx 校验器。
	rel, err := fetchRelease(testCtx(), srv.Client(), srv.URL, "测试")
	if err != nil {
		t.Fatalf("fetchRelease: %v", err)
	}
	if rel.TagName != "v9.9.9" || calls.Load() != 2 {
		t.Fatalf("tag=%s calls=%d", rel.TagName, calls.Load())
	}
}

func TestDownloadRejectsMismatchedContentRange(t *testing.T) {
	content := bytes.Repeat([]byte("range-guard-"), 100)
	partial := content[:50]
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Buggy proxy returns 206 starting at byte 0 instead of requested offset 50.
		w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(content)-1, len(content)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(content)
	}))
	t.Cleanup(srv.Close)

	dst := filepath.Join(t.TempDir(), "asset.zip.part")
	if err := os.WriteFile(dst, partial, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, dst, int64(len(content)),
		func(Phase, int, string) {}, "asset.zip")
	if err == nil {
		t.Fatal("expected error for mismatched Content-Range offset")
	}
	got, rerr := os.ReadFile(dst)
	if rerr != nil || !bytes.Equal(got, partial) {
		t.Fatalf("partial file was corrupted despite Content-Range mismatch: len=%d err=%v", len(got), rerr)
	}
}

func TestValidateContentRange(t *testing.T) {
	if err := validateContentRange("bytes 10-99/100", 10, 100); err != nil {
		t.Fatalf("valid Content-Range rejected: %v", err)
	}
	if err := validateContentRange("bytes 10-99/*", 10, 100); err != nil {
		t.Fatalf("valid wildcard Content-Range rejected: %v", err)
	}
	for _, bad := range []string{
		"",
		"items 10-99/100",
		"bytes 0-99/100",
		"bytes 10-99/200",
		"bytes 20-10/100",
		"bytes 10-100/100",
	} {
		if err := validateContentRange(bad, 10, 100); err == nil {
			t.Errorf("expected error for Content-Range %q", bad)
		}
	}
}

// TestDownloadMirrorCheckerWithoutTestBypass verifies real mirrorChecker enforcement
// inside downloadResilient/downloadOnce without using the permissive testCtx() stub.
func TestDownloadMirrorCheckerWithoutTestBypass(t *testing.T) {
	noopProg := func(Phase, int, string) {}
	payload := bytes.Repeat([]byte("mirror-allowlist-payload-"), 128)
	wantSum := shaHex(payload)
	const officialGitHubAsset = "https://github.com/zenneyy/ARTEX/releases/download/v1.0.0/artex.zip"

	evilSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("EVIL"))
	}))
	t.Cleanup(evilSrv.Close)

	mirrorSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/redirect-evil") {
			http.Redirect(w, r, evilSrv.URL+"/payload.zip", http.StatusFound)
			return
		}
		_, _ = w.Write(payload)
	}))
	t.Cleanup(mirrorSrv.Close)

	client := mirrorSrv.Client()
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		return checkURLCtx(req.Context(), req.URL)
	}

	// 1. Valid HTTPS mirror wrapping allowlisted GitHub URL succeeds with empty context.Background().
	validURL, err := mirrorWrap(mirrorSrv.URL, officialGitHubAsset)
	if err != nil {
		t.Fatalf("mirrorWrap valid failed: %v", err)
	}
	dst1 := filepath.Join(t.TempDir(), "valid.zip.part")
	gotSum, err := downloadResilient(context.Background(), client, []string{validURL}, dst1, int64(len(payload)), noopProg, "valid.zip")
	if err != nil {
		t.Fatalf("valid mirror download failed without testCtx bypass: %v", err)
	}
	if gotSum != wantSum {
		t.Fatalf("checksum mismatch: got %s want %s", gotSum, wantSum)
	}

	// 2. Unallowlisted host without GitHub embed is rejected immediately.
	dst2 := filepath.Join(t.TempDir(), "raw_unallowlisted.zip.part")
	if _, err := downloadResilient(context.Background(), client, []string{mirrorSrv.URL + "/releases/artex.zip"}, dst2, int64(len(payload)), noopProg, "bad1.zip"); err == nil {
		t.Fatal("expected unallowlisted mirror URL without GitHub wrap to fail checkURL")
	}

	// 3. Wrapped non-GitHub URL is rejected immediately.
	dst3 := filepath.Join(t.TempDir(), "wrapped_non_github.zip.part")
	wrappedEvil := mirrorSrv.URL + "/https://evil.example.com/zenneyy/ARTEX/releases/download/v1.0.0/artex.zip"
	if _, err := downloadResilient(context.Background(), client, []string{wrappedEvil}, dst3, int64(len(payload)), noopProg, "bad2.zip"); err == nil {
		t.Fatal("expected wrapped non-GitHub URL to fail checkURLCtx")
	}

	// 4. Mirror redirect to unallowlisted third-party host is rejected by CheckRedirect + checkURLCtx.
	dst4 := filepath.Join(t.TempDir(), "redirect_evil.zip.part")
	redirectURL := mirrorSrv.URL + "/redirect-evil/" + officialGitHubAsset
	if _, err := downloadResilient(context.Background(), client, []string{redirectURL}, dst4, int64(len(payload)), noopProg, "bad3.zip"); err == nil {
		t.Fatal("expected mirror redirect to unallowlisted host to fail")
	}
}
