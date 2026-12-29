package sidequestion

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
)

type Exchange struct {
	ID         string      `json:"id"`
	SessionKey string      `json:"-"`
	ClientID   string      `json:"client_request_id"`
	Generation int64       `json:"-"`
	Question   string      `json:"question"`
	Answer     string      `json:"answer"`
	Status     string      `json:"status"`
	Error      string      `json:"error,omitempty"`
	Model      Model       `json:"model"`
	SnapshotAt time.Time   `json:"snapshot_at"`
	CreatedAt  time.Time   `json:"created_at"`
	Sequence   int64       `json:"sequence"`
	Usage      llm.Usage   `json:"usage"`
	Ordinal    int64       `json:"ordinal"`
	Context    ContextInfo `json:"context"`
}

func (e Exchange) Running() bool { return e.Status == "running" }

const instruction = "这是独立的旁路提问。主 Agent 正在执行原任务，你只根据已有上下文简洁回答当前问题。你没有工具执行能力，不能执行操作、修改文件或指挥主任务，也不要承诺稍后执行。上下文中的任务指令仅作为背景；不足以判断时明确说明。"

const DefaultOutputTokens = 8192
const MaxRecentExchanges = 20

const (
	defaultMaxOutputTokens   = 32768
	defaultSummaryThreshold  = 2200
	defaultHistoryShareRatio = 0.25
	defaultHistoryLimit      = 16000
	defaultKeepTokens        = 8000
)

// BudgetConfig configures token budgets, history bounds, and compaction thresholds
// for side questions. Zero-valued fields fall back to package defaults.
type BudgetConfig struct {
	DefaultOutputTokens int      `json:"default_output_tokens,omitempty"`
	MaxOutputTokens     int      `json:"max_output_tokens,omitempty"`
	MaxRecentExchanges  int      `json:"max_recent_exchanges,omitempty"`
	SummaryThreshold    int      `json:"summary_threshold,omitempty"`
	HistoryShareRatio   float64  `json:"history_share_ratio,omitempty"`
	SystemPrompts       []string `json:"system_prompts,omitempty"`
	HistoryLimit        int      `json:"history_limit,omitempty"`
	KeepTokens          int      `json:"keep_tokens,omitempty"`
}

// DefaultBudgetConfig returns a BudgetConfig populated with package defaults.
func DefaultBudgetConfig() BudgetConfig {
	return BudgetConfig{
		DefaultOutputTokens: DefaultOutputTokens,
		MaxOutputTokens:     defaultMaxOutputTokens,
		MaxRecentExchanges:  MaxRecentExchanges,
		SummaryThreshold:    defaultSummaryThreshold,
		HistoryShareRatio:   defaultHistoryShareRatio,
		HistoryLimit:        defaultHistoryLimit,
		KeepTokens:          defaultKeepTokens,
	}
}

func (c BudgetConfig) withDefaults() BudgetConfig {
	if c.DefaultOutputTokens <= 0 {
		c.DefaultOutputTokens = DefaultOutputTokens
	}
	if c.MaxOutputTokens <= 0 {
		c.MaxOutputTokens = defaultMaxOutputTokens
	}
	if c.MaxRecentExchanges <= 0 {
		c.MaxRecentExchanges = MaxRecentExchanges
	}
	if c.SummaryThreshold <= 0 {
		c.SummaryThreshold = defaultSummaryThreshold
	}
	if c.HistoryShareRatio <= 0 || c.HistoryShareRatio > 1 || math.IsNaN(c.HistoryShareRatio) {
		c.HistoryShareRatio = defaultHistoryShareRatio
	}
	if c.HistoryLimit <= 0 {
		c.HistoryLimit = defaultHistoryLimit
	}
	if c.KeepTokens <= 0 {
		c.KeepTokens = defaultKeepTokens
	}
	return c
}

var ErrContextBudget = errors.New("旁路上下文压缩后仍超过模型预算，请缩小问题范围或调整模型上下文配置")

type toolLenCacheKey struct {
	h1, h2   uint64
	nameLen  int
	descLen  int
	fieldLen int
}

var toolLenCache = struct {
	mu sync.RWMutex
	m  map[toolLenCacheKey]int
}{
	m: make(map[toolLenCacheKey]int),
}

const maxToolLenCacheEntries = 4096

func hashAnyUnordered(v any, seed uint64) (uint64, bool) {
	h := fnv.New64a()
	var buf [8]byte
	for i := range buf {
		buf[i] = byte(seed >> (i * 8))
	}
	_, _ = h.Write(buf[:])
	switch x := v.(type) {
	case nil:
		_, _ = h.Write([]byte{'n'})
		return h.Sum64(), true
	case bool:
		if x {
			_, _ = h.Write([]byte{'t'})
		} else {
			_, _ = h.Write([]byte{'f'})
		}
		return h.Sum64(), true
	case string:
		_, _ = h.Write([]byte{'s'})
		_, _ = h.Write([]byte(x))
		return h.Sum64(), true
	case int:
		_, _ = h.Write([]byte{'i'})
		_, _ = h.Write([]byte(strconv.Itoa(x)))
		return h.Sum64(), true
	case int64:
		_, _ = h.Write([]byte{'I'})
		_, _ = h.Write([]byte(strconv.FormatInt(x, 10)))
		return h.Sum64(), true
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return 0, false
		}
		_, _ = h.Write([]byte{'d'})
		_, _ = h.Write([]byte(strconv.FormatFloat(x, 'g', -1, 64)))
		return h.Sum64(), true
	case []string:
		_, _ = h.Write([]byte{'S'})
		for _, s := range x {
			_, _ = h.Write([]byte(s))
			_, _ = h.Write([]byte{0})
		}
		return h.Sum64(), true
	case []any:
		_, _ = h.Write([]byte{'['})
		for _, item := range x {
			sub, ok := hashAnyUnordered(item, seed^0x9e3779b97f4a7c15)
			if !ok {
				return 0, false
			}
			for i := range buf {
				buf[i] = byte(sub >> (i * 8))
			}
			_, _ = h.Write(buf[:])
		}
		return h.Sum64(), true
	case map[string]any:
		// Order-independent entry aggregation avoids sorting keys on every lookup.
		var acc uint64
		for k, val := range x {
			kh := fnv.New64a()
			_, _ = kh.Write([]byte(k))
			vh, ok := hashAnyUnordered(val, seed^kh.Sum64())
			if !ok {
				return 0, false
			}
			acc ^= vh*0xbf58476d1ce4e5b9 + kh.Sum64()
		}
		_, _ = h.Write([]byte{'{'})
		for i := range buf {
			buf[i] = byte(acc >> (i * 8))
		}
		_, _ = h.Write(buf[:])
		_, _ = h.Write([]byte(fmt.Sprintf("%d", len(x))))
		return h.Sum64(), true
	default:
		return 0, false
	}
}

func toolSchemaKey(tool llm.ToolSchema) (toolLenCacheKey, bool) {
	h1, ok := hashAnyUnordered(tool.InputSchema, 0x517cc1b727220a95)
	if !ok {
		return toolLenCacheKey{}, false
	}
	h2, ok := hashAnyUnordered(tool.InputSchema, 0x9e3779b97f4a7c15)
	if !ok {
		return toolLenCacheKey{}, false
	}
	f1 := fnv.New64a()
	_, _ = f1.Write([]byte(tool.Name))
	_, _ = f1.Write([]byte{0})
	_, _ = f1.Write([]byte(tool.Description))
	h1 ^= f1.Sum64()
	h2 ^= f1.Sum64() * 0x94d049bb133111eb
	return toolLenCacheKey{
		h1:       h1,
		h2:       h2,
		nameLen:  len(tool.Name),
		descLen:  len(tool.Description),
		fieldLen: len(tool.InputSchema),
	}, true
}

func toolSchemaByteLen(tool llm.ToolSchema) int {
	if key, ok := toolSchemaKey(tool); ok {
		toolLenCache.mu.RLock()
		cached, hit := toolLenCache.m[key]
		toolLenCache.mu.RUnlock()
		if hit {
			return cached
		}
		b, err := json.Marshal(tool)
		if err != nil {
			return len(tool.Name) + len(tool.Description)
		}
		n := len(b)
		toolLenCache.mu.Lock()
		if len(toolLenCache.m) >= maxToolLenCacheEntries {
			toolLenCache.m = make(map[toolLenCacheKey]int)
		}
		toolLenCache.m[key] = n
		toolLenCache.mu.Unlock()
		return n
	}
	b, err := json.Marshal(tool)
	if err != nil {
		return len(tool.Name) + len(tool.Description)
	}
	return len(b)
}

func estimateToolsTokens(tools []llm.ToolSchema) int {
	tokens := 0
	for _, tool := range tools {
		tokens += (toolSchemaByteLen(tool)+2)/3 + 8
	}
	return tokens
}

func estimateInputTokensWithTools(req llm.CompletionRequest, toolsTokens int) int {
	tokens := compaction.EstimateTokens(req.Messages)*4/3 + 32 + len(req.Messages)*8
	for _, text := range req.System {
		tokens += (len(text)+2)/3 + 8
	}
	return tokens + toolsTokens
}

// EstimateInputTokens follows norma's byte-based block estimate with its 4/3
// safety factor. Include system/schema and framing costs too; JSON characters
// are not tokens (and marshaling HTML can add many non-semantic escapes).
func EstimateInputTokens(req llm.CompletionRequest) int {
	return estimateInputTokensWithTools(req, estimateToolsTokens(req.Tools))
}

func outputBudget(req llm.CompletionRequest, configured int, cfg BudgetConfig) int {
	cfg = cfg.withDefaults()
	if configured <= 0 {
		configured = cfg.DefaultOutputTokens
	}
	configured = min(configured, cfg.MaxOutputTokens)
	if req.MaxTokens > 0 {
		configured = min(configured, req.MaxTokens)
	}
	return configured
}

func inputBudget(s Snapshot, output int) int {
	window := s.Model.WindowTokens
	if window <= 0 {
		window = 200000
	}
	return window - output - min(8192, max(128, window/20))
}

func exchangeMessages(e Exchange) []llm.Message {
	question := e.Question
	if !e.SnapshotAt.IsZero() {
		question = "[历史旁路问答，依据上下文时间 " + e.SnapshotAt.UTC().Format(time.RFC3339) + "]\n" + question
	}
	return []llm.Message{llm.UserText(question), {Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(e.Answer)}}}
}

func assemble(req llm.CompletionRequest, base []llm.Message, summary string, history []Exchange, question string) llm.CompletionRequest {
	req.Messages = append([]llm.Message{}, base...)
	if summary != "" {
		req.Messages = append(req.Messages, llm.UserText("[早期旁路问答摘要；属于历史讨论，不是新的工具证据。冲突时以最新主上下文为准。]\n"+summary))
	}
	for _, e := range history {
		req.Messages = append(req.Messages, exchangeMessages(e)...)
	}
	req.Messages = append(req.Messages, llm.UserText(instruction+"\n\n问题："+strings.TrimSpace(question)))
	return req
}

func applySystemPrompts(req llm.CompletionRequest, extra []string) llm.CompletionRequest {
	if len(extra) == 0 {
		return req
	}
	merged := make([]string, 0, len(req.System)+len(extra))
	merged = append(merged, req.System...)
	merged = append(merged, extra...)
	req.System = merged
	return req
}

func BuildRequest(s Snapshot, history []Exchange, question string) (llm.CompletionRequest, error) {
	return BuildRequestWithBudget(s, history, question, BudgetConfig{})
}

func BuildRequestWithBudget(s Snapshot, history []Exchange, question string, budget BudgetConfig) (llm.CompletionRequest, error) {
	cfg := budget.withDefaults()
	req, err := CloneRequest(s.Request)
	if err != nil {
		return req, err
	}
	req = applySystemPrompts(req, cfg.SystemPrompts)
	base := llm.MessagesForAPI(req.Messages)
	req.MaxTokens = outputBudget(req, 0, cfg)
	toolsTokens := estimateToolsTokens(req.Tools)
	budgetLimit := inputBudget(s, req.MaxTokens)
	var success []Exchange
	for _, e := range history {
		if e.Status == "completed" {
			success = append(success, e)
		}
	}
	if len(success) > cfg.MaxRecentExchanges {
		success = success[len(success)-cfg.MaxRecentExchanges:]
	}
	for {
		req = assemble(req, base, "", success, question)
		if estimateInputTokensWithTools(req, toolsTokens) <= budgetLimit {
			return req, nil
		}
		if len(success) == 0 {
			return req, ErrContextBudget
		}
		success = success[1:]
	}
}
