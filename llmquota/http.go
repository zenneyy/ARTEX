package llmquota

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

const (
	maxBodyBytes = 1 << 20
	queryTimeout = 12 * time.Second
)

// Error 是可直接展示给用户的查询错误；Kind 供前端/测试分类，Message 已脱敏。
type Error struct {
	Kind    string `json:"kind"` // auth|no_plan|shape|network|timeout|http|config
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

func errOf(kind, msg string) error { return &Error{Kind: kind, Message: msg} }

// testEndpointOverride 只给单元测试用：把任意模板的请求指向本地 httptest。
// 生产路径永远走各适配器里的真实端点常量。
var (
	testEndpointOverride string
	allowPrivateForTest  atomic.Bool
)

// SetAllowPrivateForTest permits dialing loopback/private httptest targets in cross-package tests
// and returns the previous setting for t.Cleanup restoration.
func SetAllowPrivateForTest(allow bool) bool {
	return allowPrivateForTest.Swap(allow)
}

// getJSON 发一次 GET 并解析 JSON 对象。2xx 之外的响应不回传 body，
// 只把状态码留给调用方分类（body 可能含账号/密钥片段）。
func getJSON(ctx context.Context, rawURL string, headers map[string]string, proxy string) (int, map[string]any, error) {
	if testEndpointOverride != "" {
		rawURL = testEndpointOverride
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, queryTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, errOf("config", "额度查询地址无效")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	client, err := buildClient(proxy)
	if err != nil {
		return 0, nil, errOf("config", err.Error())
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") {
			return 0, nil, errOf("timeout", "额度查询超时")
		}
		return 0, nil, errOf("network", "网络不可达，额度没查到")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return 0, nil, errOf("network", "读取额度响应失败")
	}
	if len(body) > maxBodyBytes {
		return 0, nil, errOf("shape", "额度响应过大")
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return 0, nil, errOf("shape", "额度响应不是预期的 JSON 对象")
	}
	return 0, out, nil
}

// buildClient 只把代理作用于这次额度请求；不读取环境变量（与 LLM 出站策略一致：
// 用户没配代理就直连，避免服务器 *_PROXY 意外改道）。
func buildClient(proxy string) (*http.Client, error) {
	tr := &http.Transport{}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	}
	blockPrivate := strings.TrimSpace(testEndpointOverride) == "" && !allowPrivateForTest.Load()
	tr.DialContext = sandbox.SSRFProtectedDialContext(blockPrivate)
	tr.Proxy = nil
	if p := strings.TrimSpace(proxy); p != "" {
		u, err := url.Parse(p)
		if err != nil || u.Host == "" {
			return nil, errors.New("额度查询代理地址无效")
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "socks5":
		default:
			return nil, errors.New("额度查询代理协议无效（仅支持 http/https/socks5）")
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   queryTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// 不跟随重定向：Bearer 头不能被带到别的 host。
			return http.ErrUseLastResponse
		},
	}, nil
}

func statusError(status int) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return errOf("auth", "凭据无效或没有该套餐权限")
	case http.StatusNotFound:
		return errOf("no_plan", "该账号没有可查询的套餐额度")
	case http.StatusTooManyRequests:
		return errOf("http", "额度查询被限流，稍后重试")
	default:
		if status >= 500 {
			return errOf("http", "供应商暂时不可用（HTTP "+strconv.Itoa(status)+"）")
		}
		return errOf("http", "额度查询失败（HTTP "+strconv.Itoa(status)+"）")
	}
}

// 以下取值辅助函数刻意宽松：端点多为未文档化，字段类型在 float/string 间漂移。

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func arr(v any) []any {
	a, _ := v.([]any)
	return a
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	}
	return 0, false
}

func numField(m map[string]any, key string) (float64, bool) { return num(m[key]) }

func strField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func ptr(f float64) *float64 { return &f }

// parseTime accepts RFC3339, unix seconds, or millisecond timestamps.
func parseTime(v any) *time.Time {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return nil
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, s); err == nil {
				u := t.UTC()
				return &u
			}
		}
		return nil
	case json.Number:
		i, err := x.Int64()
		if err != nil {
			f, ferr := x.Float64()
			if ferr != nil {
				return nil
			}
			i = int64(f)
		}
		return fromUnix(i)
	case float64:
		return fromUnix(int64(x))
	}
	return nil
}

func fromUnix(v int64) *time.Time {
	if v <= 0 {
		return nil
	}
	if v > 1e12 { // 毫秒
		v /= 1000
	}
	t := time.Unix(v, 0).UTC()
	return &t
}

func timeField(m map[string]any, key string) *time.Time { return parseTime(m[key]) }
