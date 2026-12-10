package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func strReader(s string) *strings.Reader { return strings.NewReader(s) }

// 厂商知识层三端点（v0.4.91 配置重构）：预设清单 / 元数据推断 / 连通分诊。

func TestLLMPresetsEndpoint(t *testing.T) {
	s := &Server{}
	w := httptest.NewRecorder()
	s.llmPresets(w, httptest.NewRequest(http.MethodGet, "/api/llm/presets", nil))
	if w.Code != 200 {
		t.Fatalf("status=%d", w.Code)
	}
	var out struct {
		Presets []struct {
			ID     string `json:"id"`
			Format string `json:"format"`
		} `json:"presets"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Presets) != 32 {
		t.Fatalf("presets=%d，期望 32", len(out.Presets))
	}
	ids := map[string]bool{}
	for _, p := range out.Presets {
		ids[p.ID] = true
	}
	for _, want := range []string{"opencode-zen", "opencode-go", "openai", "anthropic", "siliconflow", "custom-relay"} {
		if !ids[want] {
			t.Fatalf("缺预设 %s", want)
		}
	}
}

func TestLLMModelMetaEndpoint(t *testing.T) {
	s := &Server{}
	get := func(model string) map[string]any {
		w := httptest.NewRecorder()
		s.llmModelMeta(w, httptest.NewRequest(http.MethodGet, "/api/llm/model-meta?model="+model, nil))
		if w.Code != 200 {
			t.Fatalf("status=%d", w.Code)
		}
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if r := get("deepseek-v4.1-flash"); r["source"] != "meta" || r["context_k"].(float64) != 1024 {
		t.Fatalf("meta 推断不符: %v", r)
	}
	if r := get("claude-opus-4-8-20261101"); r["source"] != "meta" || r["context_k"].(float64) != 200 {
		t.Fatalf("日期后缀前缀推断不符: %v", r)
	}
	if r := get("totally-unknown"); r["source"] != "none" || r["context_k"].(float64) != 0 {
		t.Fatalf("未知模型应 none/0: %v", r)
	}
}

func TestLLMCheckClassification(t *testing.T) {
	s := &Server{}
	check := func(url string) map[string]any {
		body := `{"provider":"openai","base_url":"` + url + `","api_key":"sk-test"}`
		w := httptest.NewRecorder()
		s.llmCheck(w, httptest.NewRequest(http.MethodPost, "/api/llm/check", strReader(body)))
		if w.Code != 200 {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}

	// 401 → key_invalid
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(401)
	}))
	defer srv.Close()
	if r := check(srv.URL + "/v1"); r["status_class"] != "key_invalid" {
		t.Fatalf("401 应 key_invalid: %v", r)
	}

	// 404 → path_or_format
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
	}))
	defer srv2.Close()
	if r := check(srv2.URL + "/v1"); r["status_class"] != "path_or_format" {
		t.Fatalf("404 应 path_or_format: %v", r)
	}

	// 200 有模型 → ok + models
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"m-a"},{"id":"m-b"}]}`))
	}))
	defer srv3.Close()
	r := check(srv3.URL + "/v1")
	if r["status_class"] != "ok" {
		t.Fatalf("200 应 ok: %v", r)
	}
	models, _ := r["models"].([]any)
	if len(models) != 2 {
		t.Fatalf("models 应 2 项: %v", r)
	}

	// 200 空列表 → empty_list
	srv4 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[]}`))
	}))
	defer srv4.Close()
	if r := check(srv4.URL + "/v1"); r["status_class"] != "empty_list" {
		t.Fatalf("200 空应 empty_list: %v", r)
	}

	// 网络不通 → network（关掉的端口）
	if r := check("http://127.0.0.1:1/v1"); r["status_class"] != "network" {
		t.Fatalf("网络错误应 network: %v", r)
	}

	// 缺 key → missing_key
	w := httptest.NewRecorder()
	s.llmCheck(w, httptest.NewRequest(http.MethodPost, "/api/llm/check", strReader(`{"provider":"openai"}`)))
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["status_class"] != "missing_key" {
		t.Fatalf("缺 key 应 missing_key: %v", out)
	}
}

func TestParseProviderModelsPayloadContextAndVision(t *testing.T) {
	raw := []byte(`{
		"data": [
			{
				"id": "deepseek/deepseek-v4.1-flash",
				"context_length": 1048576,
				"architecture": {"input_modalities": ["text", "image"], "modality": "text+image->text"},
				"top_provider": {"max_completion_tokens": 65536},
				"supported_parameters": ["reasoning"]
			},
			{
				"id": "llama-3.3-70b",
				"max_model_len": 131072,
				"input_modalities": ["text"],
				"vision": false
			}
		]
	}`)
	models, info, err := parseProviderModelsPayload(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(models) != 2 {
		t.Fatalf("models=%v", models)
	}
	m1 := info["deepseek/deepseek-v4.1-flash"]
	if m1.ContextK != 1024 || m1.MaxOutputK != 64 || m1.Vision == nil || !*m1.Vision || m1.Reasoning == nil || !*m1.Reasoning {
		t.Fatalf("unexpected m1 meta: %+v", m1)
	}
	m2 := info["llama-3.3-70b"]
	if m2.ContextK != 128 || m2.Vision == nil || *m2.Vision {
		t.Fatalf("unexpected m2 meta: %+v", m2)
	}
}

func TestExtractContextLimitTokens(t *testing.T) {
	cases := []struct {
		msg  string
		want int
		ok   bool
	}{
		{"This model's maximum context length is 131072 tokens. However, your messages resulted in 2150000 tokens.", 131072, true},
		{"prompt is too long: 2150000 tokens > 200000 maximum", 200000, true},
		{"input length and max_tokens exceed context limit: 2150000 + 1 > 1048576", 1048576, true},
		{"The input token count exceeds the maximum of 2,097,152", 2097152, true},
		{"invalid api key", 0, false},
	}
	for _, tc := range cases {
		got, ok := extractContextLimitTokens(tc.msg)
		if ok != tc.ok || got != tc.want {
			t.Fatalf("msg=%q got=(%d,%v) want=(%d,%v)", tc.msg, got, ok, tc.want, tc.ok)
		}
	}
}

func TestLLMContextProbeEndpoint(t *testing.T) {
	s := &Server{}
	// Case 1: advertised in /models API -> zero inference ping needed
	srvModels := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"deepseek-v4.1-flash","context_length":1048576,"capabilities":{"vision":true}}]}`))
	}))
	defer srvModels.Close()
	w := httptest.NewRecorder()
	body := `{"provider":"openai","model":"deepseek-v4.1-flash","base_url":"` + srvModels.URL + `/v1","api_key":"sk-test"}`
	s.llmContextProbe(w, httptest.NewRequest(http.MethodPost, "/api/llm/context-probe", strReader(body)))
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true || out["context_k"].(float64) != 1024 || out["source"] != "models_api" {
		t.Fatalf("models_api context probe unexpected: %v", out)
	}

	// Case 2: /models omits context_length -> falls back to overflow ping error parsing
	srvNoMeta := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"data":[{"id":"deepseek-chat"}]}`))
	}))
	defer srvNoMeta.Close()
	prevCall := llmContextProbeCall
	defer func() { llmContextProbeCall = prevCall }()
	llmContextProbeCall = func(_ context.Context, _ agent.Config, promptText string) error {
		if len(promptText) < 100000 {
			t.Fatalf("expected large overflow probe text, got len=%d", len(promptText))
		}
		return fmt.Errorf("HTTP 400: This model's maximum context length is 131072 tokens")
	}
	w2 := httptest.NewRecorder()
	body2 := `{"provider":"openai","model":"deepseek-chat","base_url":"` + srvNoMeta.URL + `/v1","api_key":"sk-test"}`
	s.llmContextProbe(w2, httptest.NewRequest(http.MethodPost, "/api/llm/context-probe", strReader(body2)))
	var out2 map[string]any
	_ = json.Unmarshal(w2.Body.Bytes(), &out2)
	if out2["ok"] != true || out2["context_k"].(float64) != 128 || out2["source"] != "endpoint_ping" {
		t.Fatalf("endpoint_ping context probe unexpected: %v", out2)
	}
}

func TestLLMVisionProbeInlineBeforeSave(t *testing.T) {
	s := &Server{}
	srvOK := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"red"},"finish_reason":"stop"}]}`))
	}))
	defer srvOK.Close()

	w := httptest.NewRecorder()
	body := `{"provider":"openai","model":"custom-mm","base_url":"` + srvOK.URL + `/v1","api_key":"sk-test"}`
	s.llmVisionProbe(w, httptest.NewRequest(http.MethodPost, "/api/llm/vision-probe", strReader(body)))
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	if out["ok"] != true {
		t.Fatalf("inline vision probe should succeed before saving: %v", out)
	}

	srvReject := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":{"message":"model does not support image_url input"}}`))
	}))
	defer srvReject.Close()

	w2 := httptest.NewRecorder()
	body2 := `{"provider":"openai","model":"text-only","base_url":"` + srvReject.URL + `/v1","api_key":"sk-test"}`
	s.llmVisionProbe(w2, httptest.NewRequest(http.MethodPost, "/api/llm/vision-probe", strReader(body2)))
	var out2 map[string]any
	_ = json.Unmarshal(w2.Body.Bytes(), &out2)
	if out2["ok"] != false || out2["unsupported"] != true {
		t.Fatalf("inline vision reject should mark unsupported=true: %v", out2)
	}
}

func TestLLMThinkingProbeEndpoint(t *testing.T) {
	s := &Server{}

	// Case 1: Inline <think> / wire reasoning_tokens -> ok: true
	srvThink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"<think>17*23 = 391</think>\n391"},"finish_reason":"stop"}],"usage":{"prompt_tokens":12,"completion_tokens":20,"completion_tokens_details":{"reasoning_tokens":14}}}`))
	}))
	defer srvThink.Close()

	w1 := httptest.NewRecorder()
	b1 := `{"provider":"openai","model":"deepseek-r1","base_url":"` + srvThink.URL + `/v1","api_key":"sk-test","thinking_type":"enabled","reasoning_effort":"max"}`
	s.llmThinkingProbe(w1, httptest.NewRequest(http.MethodPost, "/api/llm/thinking-probe", strReader(b1)))
	var out1 agent.ThinkingProbeOutcome
	if err := json.Unmarshal(w1.Body.Bytes(), &out1); err != nil {
		t.Fatal(err)
	}
	if !out1.OK || out1.ReasoningTokens != 14 {
		t.Fatalf("expected verified thinking probe with reasoning_tokens=14, got: %+v", out1)
	}

	// Case 2: Plain completion with no thinking -> ok: false, thinking_mode: "none"
	srvPlain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"391"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`))
	}))
	defer srvPlain.Close()

	w2 := httptest.NewRecorder()
	b2 := `{"provider":"openai","model":"plain-model","base_url":"` + srvPlain.URL + `/v1","api_key":"sk-test","thinking_type":"disabled"}`
	s.llmThinkingProbe(w2, httptest.NewRequest(http.MethodPost, "/api/llm/thinking-probe", strReader(b2)))
	var out2 agent.ThinkingProbeOutcome
	_ = json.Unmarshal(w2.Body.Bytes(), &out2)
	if out2.OK || out2.ThinkingMode != "none" || out2.Reply != "391" {
		t.Fatalf("expected thinking off verdict, got: %+v", out2)
	}

	// Case 3: Upstream rejects reasoning_effort -> param_rejected: true (no silent fallback masking)
	srvReject := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error":{"message":"unsupported_parameter: reasoning_effort is not supported"}}`))
	}))
	defer srvReject.Close()

	w3 := httptest.NewRecorder()
	b3 := `{"provider":"openai","model":"no-think","base_url":"` + srvReject.URL + `/v1","api_key":"sk-test","reasoning_effort":"max"}`
	s.llmThinkingProbe(w3, httptest.NewRequest(http.MethodPost, "/api/llm/thinking-probe", strReader(b3)))
	var out3 agent.ThinkingProbeOutcome
	_ = json.Unmarshal(w3.Body.Bytes(), &out3)
	if out3.OK || !out3.ParamRejected {
		t.Fatalf("expected param_rejected=true, got: %+v", out3)
	}
}
