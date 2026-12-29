package agent

// 知识库工具：kb_search / kb_get / kb_mark_used。
//
// 与 vulnintel 工具同一形态——库是全局共享的，走包级注入（server 启动时
// SetKBStore 一次）；nil = 工具不可用，返回可读的空结果/错误而不是 panic
// （工具表允许把任意 domain 工具绑到没有任务上下文的 agent 上）。
//
// kb_* 的输出不在 trustedToolOutputs 白名单里：知识条目是历史实战沉淀，
// 其中的命令/正文仍按「目标/外部数据」处理，由统一的不可信边界包裹。这正是
// 「知识是平台数据，但命令必须按目标环境验证」的落地方式。

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/Autumn-27/artex/db"
)

// KBStore 是知识库的最小接口（由 *db.KBStore 实现）。抽成接口便于测试替身。
type KBStore interface {
	Search(q db.KBSearchQuery) ([]*db.KBSearchHit, error)
	Get(id int64) (*db.KBEntry, error)
	MarkUsed(id int64) error
}

// KBLearnedWriter is an optional extension implemented by *db.KBStore for
// persisting learned techniques without breaking read-only KBStore mocks.
type KBLearnedWriter interface {
	UpsertLearned(in db.KBEntryInput) (*db.KBEntry, bool, error)
}

var kbStore KBStore

// SetKBStore wires the shared knowledge base; nil disables the tools.
func SetKBStore(s KBStore) { kbStore = s }

const kbUnavailable = "知识库未启用：服务端没有初始化知识库存储"

// KBTechniqueInput carries a distilled technique (WAF bypass, auth chain, or verified finding)
// queued asynchronously into KB v2 via RecordKBTechniqueAsync.
type KBTechniqueInput struct {
	Title       string
	Description string
	Detail      string
	Commands    []string
	Tags        []string
	Layer       string
	Confidence  string
	Source      string
	Product     string
	Products    []string
	VulnClass   string
	VulnClasses []string
	Platforms   []string
	CVEIDs      []string
	TaskID      int64
	FindingID   int64
	CreatedBy   string
}

type kbAsyncItem struct {
	writer KBLearnedWriter
	entry  db.KBEntryInput
	done   chan struct{}
}

const (
	kbAsyncQueueCap = 256
	kbDedupCacheCap = 4096
)

var (
	kbAsyncOnce sync.Once
	kbAsyncCh   chan kbAsyncItem

	kbDedupMu    sync.Mutex
	kbDedupSet   = make(map[string]struct{})
	kbDedupOrder []string
)

func initKBAsyncWorker() {
	kbAsyncCh = make(chan kbAsyncItem, kbAsyncQueueCap)
	go func() {
		for item := range kbAsyncCh {
			if item.writer != nil {
				if _, _, err := item.writer.UpsertLearned(item.entry); err != nil {
					log.Printf("[kb] async distill upsert: %v", err)
				}
			}
			if item.done != nil {
				close(item.done)
			}
		}
	}()
}

func truncateKBRunes(s string, maxRunes int) string {
	s = strings.TrimSpace(s)
	if maxRunes <= 0 || s == "" {
		return ""
	}
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes])
}

func computeKBTechniqueHash(title, desc, detail string, commands []string) string {
	norm := func(s string) string {
		return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(s)), " "))
	}
	var b strings.Builder
	b.WriteString(norm(title))
	b.WriteByte('\n')
	b.WriteString(norm(desc))
	b.WriteByte('\n')
	b.WriteString(norm(detail))
	for _, c := range commands {
		nc := norm(c)
		if nc != "" {
			b.WriteByte('\n')
			b.WriteString(nc)
		}
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:16])
}

func claimKBDedupKey(key string) bool {
	kbDedupMu.Lock()
	defer kbDedupMu.Unlock()
	if _, exists := kbDedupSet[key]; exists {
		return false
	}
	if len(kbDedupOrder) >= kbDedupCacheCap {
		evict := kbDedupOrder[0]
		kbDedupOrder = kbDedupOrder[1:]
		delete(kbDedupSet, evict)
	}
	kbDedupSet[key] = struct{}{}
	kbDedupOrder = append(kbDedupOrder, key)
	return true
}

func resetKBDedupForTest() {
	kbDedupMu.Lock()
	kbDedupSet = make(map[string]struct{})
	kbDedupOrder = nil
	kbDedupMu.Unlock()
}

func prepareKBTechniqueEntry(in KBTechniqueInput) (db.KBEntryInput, string, bool) {
	title := truncateKBRunes(strings.Join(strings.Fields(in.Title), " "), db.MaxKBTitleRunes)
	detail := truncateKBRunes(in.Detail, db.MaxKBDetailRunes)
	if title == "" || detail == "" {
		return db.KBEntryInput{}, "", false
	}
	desc := truncateKBRunes(in.Description, db.MaxKBDescriptionRunes)

	vc := strings.TrimSpace(db.NormalizeVulnClass(in.VulnClass))
	if vc == "" && len(in.VulnClasses) > 0 {
		vc = strings.TrimSpace(db.NormalizeVulnClass(in.VulnClasses[0]))
	}
	vcKey := strings.ToLower(vc)
	if vcKey == "" {
		vcKey = "general"
	}

	prod := strings.TrimSpace(in.Product)
	if prod == "" && len(in.Products) > 0 {
		prod = strings.TrimSpace(in.Products[0])
	}
	prodKey := strings.ToLower(prod)
	if prodKey == "" {
		prodKey = "generic"
	}

	cmds := make([]string, 0, min(len(in.Commands), db.MaxKBCommands))
	for _, c := range in.Commands {
		c = truncateKBRunes(c, db.MaxKBCommandRunes)
		if c != "" {
			cmds = append(cmds, c)
			if len(cmds) >= db.MaxKBCommands {
				break
			}
		}
	}

	tags := make([]string, 0, min(len(in.Tags), db.MaxKBTags))
	seenTag := make(map[string]bool, len(in.Tags))
	for _, tg := range in.Tags {
		tg = strings.ToLower(truncateKBRunes(tg, db.MaxKBTagRunes))
		if tg != "" && !seenTag[tg] {
			seenTag[tg] = true
			tags = append(tags, tg)
			if len(tags) >= db.MaxKBTags {
				break
			}
		}
	}

	products := make([]string, 0, len(in.Products)+1)
	if prod != "" {
		products = append(products, prod)
	}
	products = append(products, in.Products...)

	vulnClasses := make([]string, 0, len(in.VulnClasses)+1)
	if vc != "" {
		vulnClasses = append(vulnClasses, vc)
	}
	vulnClasses = append(vulnClasses, in.VulnClasses...)

	layer := strings.TrimSpace(in.Layer)
	if !db.ValidKBLayer(layer) {
		if vc != "" {
			layer = db.KBLayerWeakness
		} else {
			layer = db.KBLayerGeneral
		}
	}
	conf := strings.TrimSpace(in.Confidence)
	if !db.ValidKBConfidence(conf) {
		conf = db.KBConfidenceObserved
	}

	var taskPtr, findingPtr *int64
	if in.TaskID > 0 {
		v := in.TaskID
		taskPtr = &v
	}
	if in.FindingID > 0 {
		v := in.FindingID
		findingPtr = &v
	}

	techHash := computeKBTechniqueHash(title, desc, detail, cmds)
	dedupKey := vcKey + "|" + prodKey + "|" + techHash

	entry := db.KBEntryInput{
		Title:       title,
		Description: desc,
		Detail:      detail,
		Commands:    cmds,
		Tags:        tags,
		Layer:       layer,
		Origin:      db.KBOriginLearned,
		Confidence:  conf,
		Source:      strings.TrimSpace(in.Source),
		TaskID:      taskPtr,
		FindingID:   findingPtr,
		CreatedBy:   strings.TrimSpace(in.CreatedBy),
		Products:    products,
		VulnClasses: vulnClasses,
		Platforms:   in.Platforms,
		CVEIDs:      in.CVEIDs,
	}
	return entry, dedupKey, true
}

// RecordKBTechniqueAsync non-blockingly distills a novel bypass, auth chain, or
// verified exploitation technique into KB v2, deduped by (vuln_class, product, technique_hash).
// Adds zero DB latency to hot paths (report_finding / bypass_record_winning).
func RecordKBTechniqueAsync(in KBTechniqueInput) (queued bool, dedupKey string) {
	writer, ok := kbStore.(KBLearnedWriter)
	if !ok || writer == nil {
		return false, ""
	}
	entry, key, valid := prepareKBTechniqueEntry(in)
	if !valid {
		return false, ""
	}
	if !claimKBDedupKey(key) {
		return false, key
	}
	kbAsyncOnce.Do(initKBAsyncWorker)
	select {
	case kbAsyncCh <- kbAsyncItem{writer: writer, entry: entry}:
		return true, key
	default:
		return false, key
	}
}

func flushKBAsyncForTest(ctx context.Context) error {
	kbAsyncOnce.Do(initKBAsyncWorker)
	done := make(chan struct{})
	select {
	case kbAsyncCh <- kbAsyncItem{done: done}:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// kbSearch 检索知识库。只回摘要（title/description/tags），正文用 kb_get 取，
// 避免一次检索就把上下文撑满。
func (t *ToolSet) kbSearch() actool.CoreTool {
	return readTool(
		"kb_search",
		"检索内部知识库（实战沉淀的方法/打法/组件经验，跨任务共享）。"+
			"**动手前先查**：遇到不熟悉的组件、WAF 拦截、提权路径、取证要求时，先搜一下有没有现成打法，比现场瞎试便宜得多。"+
			"默认只返回已采纳（approved）的条目；想看刚导入、还没人审的草稿，传 include_drafts=true。"+
			"返回摘要，需要具体命令与正文时用 kb_get 按 id 取。",
		obj(map[string]any{
			"q":              str("检索词（中文按二元组匹配，英文按词匹配），如「thinkphp rce」「nacos 未授权」「云元数据 取证」"),
			"tags":           map[string]any{"type": "array", "items": str("标签"), "description": "按标签收窄（AND 语义），如 [\"web\",\"waf\"]"},
			"layers":         map[string]any{"type": "array", "items": str("分层"), "description": "按知识分层收窄：general/object/infra/weakness/evidence"},
			"limit":          intp("返回条数（默认 8，最大 30）"),
			"include_drafts": map[string]any{"type": "boolean", "description": "是否包含待审草稿（默认 false）"},
			"mode":           str("检索模式（可选）：auto（默认，v2 失败回退 legacy）/ v2 / legacy"),
			"products":       map[string]any{"type": "array", "items": str("产品名"), "description": "按产品收窄（AND 语义），如 [\"spring\"]"},
			"vuln_classes":   map[string]any{"type": "array", "items": str("漏洞类"), "description": "按漏洞类收窄，如 [\"sqli\"]"},
			"cve_ids":        map[string]any{"type": "array", "items": str("CVE"), "description": "按 CVE 收窄，如 [\"cve-2022-22947\"]"},
			"min_quality":    map[string]any{"type": "number", "description": "最低质量分（0..1，默认 0=不过滤）"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if kbStore == nil {
				// 明确空结果，而不是让模型以为「查了但没有」或自己编造。
				return jsonResult(map[string]any{
					"count":   0,
					"enabled": false,
					"note":    kbUnavailable + "。不要编造知识条目，按现有证据继续。",
				})
			}
			var a struct {
				Q             string   `json:"q"`
				Tags          []string `json:"tags"`
				Layers        []string `json:"layers"`
				Limit         int      `json:"limit"`
				IncludeDrafts bool     `json:"include_drafts"`
				Mode          string   `json:"mode"`
				Products      []string `json:"products"`
				VulnClasses   []string `json:"vuln_classes"`
				CVEIDs        []string `json:"cve_ids"`
				MinQuality    float64  `json:"min_quality"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败"), nil
			}
			if strings.TrimSpace(a.Q) == "" && len(a.Tags) == 0 && len(a.Products) == 0 &&
				len(a.VulnClasses) == 0 && len(a.CVEIDs) == 0 {
				return actool.Errorf("q 或 tags/products/vuln_classes/cve_ids 至少给一个"), nil
			}
			// 检索日志要能归因到具体任务/agent。优先用 ToolSet 注入的 worker/taskID，
			// 测试或非任务会话再回退到 RunInfo；两者都缺时由 store 落 "unknown"。
			ri := RunInfoFrom(ctx)
			taskID := t.taskID
			if taskID == 0 {
				taskID = ri.TaskID
			}
			actor := t.worker
			if actor == "" {
				actor = ri.Kind
			}
			hits, err := kbStore.Search(db.KBSearchQuery{
				Query:        a.Q,
				Tags:         a.Tags,
				Layers:       a.Layers,
				Limit:        a.Limit,
				IncludeDraft: a.IncludeDrafts,
				Mode:         a.Mode,
				Products:     a.Products,
				VulnClasses:  a.VulnClasses,
				CVEIDs:       a.CVEIDs,
				MinQuality:   a.MinQuality,
				Actor:        actor,
				TaskID:       taskID,
			})
			if err != nil {
				return kbToolError("检索知识库", err)
			}
			if len(hits) == 0 {
				return jsonResult(map[string]any{
					"count": 0,
					"note":  "知识库无命中。换个说法（同义词/组件英文名）再试；确实没有的话，按自己的判断做，并把可复现结论沉淀到报告。",
				})
			}
			type brief struct {
				ID          int64    `json:"id"`
				Title       string   `json:"title"`
				Description string   `json:"description"`
				Tags        []string `json:"tags"`
				Layer       string   `json:"layer"`
				Status      string   `json:"status"`
				Score       float64  `json:"score"`
				Quality     float64  `json:"quality,omitempty"`
				Source      string   `json:"source,omitempty"`
				Snippet     string   `json:"snippet,omitempty"`
				Channels    []string `json:"channels,omitempty"`
			}
			out := make([]brief, 0, len(hits))
			for _, h := range hits {
				out = append(out, brief{
					ID: h.ID, Title: h.Title, Description: h.Description,
					Tags: h.Tags, Layer: h.Layer, Status: h.Status, Score: h.Score,
					Quality: h.QualityScore, Source: h.Source, Snippet: h.Snippet,
					Channels: h.Channels,
				})
			}
			return jsonResult(map[string]any{
				"count":   len(out),
				"entries": out,
				"note":    "需要具体命令/正文时用 kb_get(id)；用了某条打法后调 kb_mark_used(id) 给它记一次采纳。知识条目来自历史实战，命令需按当前目标验证后再放大。",
			})
		},
	)
}

// kbGet 取一条知识的全文（含 commands）。
func (t *ToolSet) kbGet() actool.CoreTool {
	return readTool(
		"kb_get",
		"取知识库某条目的全文：详细方法、可复现命令、验证方法与边界。先用 kb_search 拿到 id。",
		obj(map[string]any{
			"id": idp("知识条目 id（kb_search 返回的 id）"),
		}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if kbStore == nil {
				return actool.Errorf("kb_get 未启用: " + kbUnavailable), nil
			}
			var a struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败"), nil
			}
			if a.ID <= 0 {
				return actool.Errorf("id 必须是正整数"), nil
			}
			e, err := kbStore.Get(a.ID)
			if err != nil {
				return kbToolError("取知识条目", err)
			}
			return jsonResult(map[string]any{
				"id":           e.ID,
				"title":        e.Title,
				"description":  e.Description,
				"detail":       e.Detail,
				"commands":     e.Commands,
				"tags":         e.Tags,
				"layer":        e.Layer,
				"status":       e.Status,
				"confidence":   e.Confidence,
				"source":       e.Source,
				"license":      e.License,
				"products":     e.Products,
				"vuln_classes": e.VulnClasses,
				"platforms":    e.Platforms,
				"cve_ids":      e.CVEIDs,
				"uses":         e.Uses,
				"note":         "知识库内容来自历史实战，可能与本目标环境不同：先小范围验证再放大，不要照抄命令无脑执行。",
			})
		},
	)
}

// kbMarkUsed 给一条知识记一次采纳（影响排序与质量判断）。
func (t *ToolSet) kbMarkUsed() actool.CoreTool {
	return writeTool(
		"kb_mark_used",
		"记录「这条知识确实有用」：按 kb_search 给的 id 调用一次。用于让有用的经验排到前面。",
		obj(map[string]any{
			"id": idp("知识条目 id"),
		}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if kbStore == nil {
				return actool.Errorf("kb_mark_used 未启用: " + kbUnavailable), nil
			}
			var a struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败"), nil
			}
			if a.ID <= 0 {
				return actool.Errorf("id 必须是正整数"), nil
			}
			if err := kbStore.MarkUsed(a.ID); err != nil {
				return kbToolError("记录采纳", err)
			}
			return actool.Text(fmt.Sprintf("kb entry %d marked used", a.ID)), nil
		},
	)
}

// kbRecord non-blockingly queues a newly discovered bypass, auth chain, or
// verified exploitation technique for async distillation into KB v2.
func (t *ToolSet) kbRecord() actool.CoreTool {
	return writeTool(
		"kb_record",
		"将新发现的 WAF 绕过、多跳认证链、组件特征或零日利用技巧异步沉淀入内部知识库（非阻塞、按漏洞类+产品+技术指纹自动去重，不拖慢探测热路径）。"+
			"只记录已实证有效的关键方法/命令与约束条件，避免写入无根据猜测。",
		obj(map[string]any{
			"title":        str("技巧标题（简洁可检索，如「Cloudflare 双重 URL 编码绕过 SQLi 拦截」）"),
			"detail":       str("完整技巧正文：触发条件、绕过原理、验证方法与边界"),
			"description":  str("可选：一句话摘要"),
			"commands":     map[string]any{"type": "array", "items": str("命令或可复现 payload"), "description": "可复现命令/payload 列表"},
			"tags":         map[string]any{"type": "array", "items": str("标签"), "description": "检索标签，如 [\"waf\",\"cloudflare\",\"sqli\"]"},
			"layer":        str("可选：知识分层 general|object|infra|weakness|evidence（默认按 vuln_class 归入 weakness）"),
			"confidence":   str("可选：observed|inferred（默认 observed）"),
			"product":      str("可选：关联产品/WAF/组件名，如 cloudflare / spring / shiro"),
			"products":     map[string]any{"type": "array", "items": str("产品名"), "description": "关联产品列表"},
			"vuln_class":   str("可选：主要漏洞类别，如 sqli / xss / auth_bypass / rce"),
			"vuln_classes": map[string]any{"type": "array", "items": str("漏洞类"), "description": "漏洞类别列表"},
			"platforms":    map[string]any{"type": "array", "items": str("平台"), "description": "适用平台/技术栈，如 [\"linux\",\"java\"]"},
			"cve_ids":      map[string]any{"type": "array", "items": str("CVE"), "description": "关联 CVE 编号列表"},
			"source":       str("可选：来源说明（默认 kb_record）"),
			"finding_id":   idp("可选：关联的已确认漏洞 finding_id"),
		}, "title", "detail"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if kbStore == nil {
				return jsonResult(map[string]any{
					"queued":  false,
					"enabled": false,
					"note":    kbUnavailable + "。已跳过知识库写入。",
				})
			}
			if _, ok := kbStore.(KBLearnedWriter); !ok {
				return actool.Errorf("kb_record 未启用：当前知识库存储不支持写入"), nil
			}
			var a struct {
				Title       string   `json:"title"`
				Detail      string   `json:"detail"`
				Description string   `json:"description"`
				Commands    []string `json:"commands"`
				Tags        []string `json:"tags"`
				Layer       string   `json:"layer"`
				Confidence  string   `json:"confidence"`
				Product     string   `json:"product"`
				Products    []string `json:"products"`
				VulnClass   string   `json:"vuln_class"`
				VulnClasses []string `json:"vuln_classes"`
				Platforms   []string `json:"platforms"`
				CVEIDs      []string `json:"cve_ids"`
				Source      string   `json:"source"`
				FindingID   int64    `json:"finding_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("参数解析失败"), nil
			}
			if strings.TrimSpace(a.Title) == "" || strings.TrimSpace(a.Detail) == "" {
				return actool.Errorf("title 和 detail 必填"), nil
			}
			if l := strings.TrimSpace(a.Layer); l != "" && !db.ValidKBLayer(l) {
				return actool.Errorf(fmt.Sprintf("不支持的 layer %q；仅允许 general|object|infra|weakness|evidence", a.Layer)), nil
			}
			if c := strings.TrimSpace(a.Confidence); c != "" && !db.ValidKBConfidence(c) {
				return actool.Errorf(fmt.Sprintf("不支持的 confidence %q；仅允许 observed|inferred", a.Confidence)), nil
			}
			ri := RunInfoFrom(ctx)
			taskID := t.taskID
			if taskID == 0 {
				taskID = ri.TaskID
			}
			actor := t.worker
			if actor == "" {
				actor = ri.Kind
			}
			src := strings.TrimSpace(a.Source)
			if src == "" {
				src = "kb_record"
			}
			queued, dedupKey := RecordKBTechniqueAsync(KBTechniqueInput{
				Title:       a.Title,
				Description: a.Description,
				Detail:      a.Detail,
				Commands:    a.Commands,
				Tags:        a.Tags,
				Layer:       a.Layer,
				Confidence:  a.Confidence,
				Source:      src,
				Product:     a.Product,
				Products:    a.Products,
				VulnClass:   a.VulnClass,
				VulnClasses: a.VulnClasses,
				Platforms:   a.Platforms,
				CVEIDs:      a.CVEIDs,
				TaskID:      taskID,
				FindingID:   a.FindingID,
				CreatedBy:   actor,
			})
			return jsonResult(map[string]any{
				"queued":    queued,
				"deduped":   !queued && dedupKey != "",
				"dedup_key": dedupKey,
				"status": func() string {
					if queued {
						return "queued_async"
					}
					return "deduped_or_dropped"
				}(),
			})
		},
	)
}

// kbToolError 把 DB 错误转成脱敏的工具回执：驱动/表结构细节只进服务端日志，
// 不进入模型上下文或前端响应。
func kbToolError(action string, err error) (actool.Result, error) {
	switch {
	case errors.Is(err, db.ErrKBEntryNotFound):
		return actool.Errorf("知识条目不存在（可能已被删除）"), nil
	case errors.Is(err, db.ErrKBEntryInvalid):
		return actool.Errorf(action + "失败：请求参数不合法"), nil
	}
	log.Printf("[kb] %s: %v", action, err)
	return actool.Errorf(action + "失败（服务端已记录原因）"), nil
}
