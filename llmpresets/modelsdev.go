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

var (
	fetchClientMu sync.RWMutex
	fetchClient   = buildModelsDevClient("")
)

func buildModelsDevClient(proxyURL string) *http.Client {
	tr := &http.Transport{
		DialContext: sandbox.SSRFProtectedDialContext(false),
	}
	if raw := strings.TrimSpace(proxyURL); raw != "" {
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		if pu, err := url.Parse(raw); err == nil && pu.Host != "" {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{
		Timeout:   60 * time.Second,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || !strings.EqualFold(req.URL.Scheme, "https") {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

// SetModelsDevProxy configures the outbound proxy used for fetching models.dev metadata.
func SetModelsDevProxy(proxyURL string) {
	cli := buildModelsDevClient(proxyURL)
	fetchClientMu.Lock()
	fetchClient = cli
	fetchClientMu.Unlock()
}

// fetchModelsDev fetches https://models.dev/api.json; returns an error on failure so callers fall back cleanly.
func fetchModelsDev() ([]byte, error) {
	fetchClientMu.RLock()
	cli := fetchClient
	fetchClientMu.RUnlock()
	resp, err := cli.Get("https://models.dev/api.json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errHTTPStatus(resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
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
