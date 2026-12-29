package llmpresets

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

// models.dev api.json: provider id -> { models: { model id -> entry } }.
type modelsDevFile struct {
	Providers map[string]struct {
		Models map[string]struct {
			Limit struct {
				Context int `json:"context"`
				Output  int `json:"output"`
			} `json:"limit"`
			Reasoning  bool `json:"reasoning"`
			Cost       struct {
				Input  float64 `json:"input"`
				Output float64 `json:"output"`
			} `json:"cost"`
			Modalities struct {
				Input  []string `json:"input"`
				Output []string `json:"output"`
			} `json:"modalities"`
		} `json:"models"`
	} `json:"providers"`
}

const (
	DefaultModelsDevURL          = "https://models.dev/api.json"
	DefaultModelsDevTimeout      = 60 * time.Second
	DefaultModelsDevMaxBodyBytes = 32 << 20
)

// ModelsDevConfig controls HTTP fetching and cache freshness for models.dev metadata.
type ModelsDevConfig struct {
	EndpointURL  string
	ProxyURL     string
	Timeout      time.Duration
	MaxBodyBytes int64
	CacheTTL     time.Duration
}

var (
	fetchClientMu sync.RWMutex
	modelsDevCfg  = ModelsDevConfig{
		EndpointURL:  DefaultModelsDevURL,
		Timeout:      DefaultModelsDevTimeout,
		MaxBodyBytes: DefaultModelsDevMaxBodyBytes,
		CacheTTL:     DefaultMetaCacheTTL,
	}
	fetchClient = buildModelsDevClient(modelsDevCfg)
)

func normalizeModelsDevConfig(cfg ModelsDevConfig) ModelsDevConfig {
	if strings.TrimSpace(cfg.EndpointURL) == "" {
		cfg.EndpointURL = DefaultModelsDevURL
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = DefaultModelsDevTimeout
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultModelsDevMaxBodyBytes
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = DefaultMetaCacheTTL
	}
	return cfg
}

func buildModelsDevClient(cfg ModelsDevConfig) *http.Client {
	cfg = normalizeModelsDevConfig(cfg)
	tr := &http.Transport{
		DialContext: sandbox.SSRFProtectedDialContext(false),
	}
	if raw := strings.TrimSpace(cfg.ProxyURL); raw != "" {
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		if pu, err := url.Parse(raw); err == nil && pu.Host != "" {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{
		Timeout:   cfg.Timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || !strings.EqualFold(req.URL.Scheme, "https") {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// ConfigureModelsDev updates HTTP timeout, body size limit, cache TTL, proxy, and endpoint URL.
// Zero/empty fields fall back to their package defaults.
func ConfigureModelsDev(cfg ModelsDevConfig) {
	cfg = normalizeModelsDevConfig(cfg)
	cli := buildModelsDevClient(cfg)
	fetchClientMu.Lock()
	modelsDevCfg = cfg
	fetchClient = cli
	fetchClientMu.Unlock()
	SetMetaCacheTTL(cfg.CacheTTL)
}

// GetModelsDevConfig returns a snapshot of the active models.dev fetch configuration.
func GetModelsDevConfig() ModelsDevConfig {
	fetchClientMu.RLock()
	cfg := modelsDevCfg
	fetchClientMu.RUnlock()
	cfg.CacheTTL = currentMetaCacheTTL()
	return cfg
}

// SetModelsDevTimeout updates the HTTP client timeout for models.dev requests.
func SetModelsDevTimeout(timeout time.Duration) {
	fetchClientMu.Lock()
	cfg := modelsDevCfg
	cfg.Timeout = timeout
	cfg = normalizeModelsDevConfig(cfg)
	modelsDevCfg = cfg
	fetchClient = buildModelsDevClient(cfg)
	fetchClientMu.Unlock()
}

// SetModelsDevMaxBodyBytes updates the maximum response body size read from models.dev.
func SetModelsDevMaxBodyBytes(limit int64) {
	fetchClientMu.Lock()
	cfg := modelsDevCfg
	cfg.MaxBodyBytes = limit
	modelsDevCfg = normalizeModelsDevConfig(cfg)
	fetchClientMu.Unlock()
}

// SetModelsDevProxy configures the outbound proxy used for fetching models.dev metadata.
func SetModelsDevProxy(proxyURL string) {
	fetchClientMu.Lock()
	cfg := modelsDevCfg
	cfg.ProxyURL = proxyURL
	cfg = normalizeModelsDevConfig(cfg)
	cli := buildModelsDevClient(cfg)
	modelsDevCfg = cfg
	fetchClient = cli
	fetchClientMu.Unlock()
}

// fetchModelsDev fetches https://models.dev/api.json; returns an error on failure so callers fall back cleanly.
func fetchModelsDev() ([]byte, error) {
	fetchClientMu.RLock()
	cli := fetchClient
	endpoint := modelsDevCfg.EndpointURL
	maxBytes := modelsDevCfg.MaxBodyBytes
	fetchClientMu.RUnlock()
	if strings.TrimSpace(endpoint) == "" {
		endpoint = DefaultModelsDevURL
	}
	if maxBytes <= 0 {
		maxBytes = DefaultModelsDevMaxBodyBytes
	}
	resp, err := cli.Get(endpoint)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errHTTPStatus(resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > maxBytes {
		return nil, &httpBodyLimitError{limit: maxBytes}
	}
	return body, nil
}

func parseModelsDev(body []byte) map[string]MetaEntry {
	var file modelsDevFile
	if err := json.Unmarshal(body, &file); err != nil {
		return nil
	}
	out := make(map[string]MetaEntry, 512)
	for _, prov := range file.Providers {
		for id, m := range prov.Models {
			if id == "" || m.Limit.Context <= 0 {
				continue
			}
			hasVision := false
			for _, mod := range m.Modalities.Input {
				if strings.EqualFold(strings.TrimSpace(mod), "image") {
					hasVision = true
					break
				}
			}
			e := MetaEntry{
				ContextK:   m.Limit.Context / 1000,
				MaxOutput:  m.Limit.Output / 1000,
				Reasoning:  m.Reasoning,
				Vision:     hasVision,
				InputCost:  m.Cost.Input,
				OutputCost: m.Cost.Output,
			}
			if e.ContextK <= 0 {
				e.ContextK = 1 // 极小窗口（<1000）也标记为已知，避免当未知处理
			}
			lid := strings.ToLower(id)
			if _, exists := out[lid]; !exists || e.ContextK > out[lid].ContextK {
				out[lid] = e
			}
		}
	}
	return out
}

type httpStatusError struct{ code int }

func (e *httpStatusError) Error() string { return "models.dev 返回 HTTP " + strconv.Itoa(e.code) }

func errHTTPStatus(code int) error { return &httpStatusError{code: code} }

type httpBodyLimitError struct{ limit int64 }

func (e *httpBodyLimitError) Error() string {
	return "models.dev 响应体超过限制 (" + strconv.FormatInt(e.limit, 10) + " bytes)"
}
