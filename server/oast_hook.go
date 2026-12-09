package server

import (
	"container/list"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/agent"
	pgdb "github.com/Autumn-27/artex/db"
)

const oastTokenLocksCap = 4096

type oastTokenLockEntry struct {
	token string
	mu    sync.Mutex
	elem  *list.Element
}

var oastTokenLockPool = struct {
	mu    sync.Mutex
	order *list.List
	items map[string]*oastTokenLockEntry
}{
	order: list.New(),
	items: make(map[string]*oastTokenLockEntry),
}

func lockOASTToken(token string) func() {
	if token == "" {
		return func() {}
	}
	oastTokenLockPool.mu.Lock()
	ent, ok := oastTokenLockPool.items[token]
	if ok {
		oastTokenLockPool.order.MoveToFront(ent.elem)
	} else {
		ent = &oastTokenLockEntry{token: token}
		ent.elem = oastTokenLockPool.order.PushFront(ent)
		oastTokenLockPool.items[token] = ent
		for len(oastTokenLockPool.items) > oastTokenLocksCap {
			back := oastTokenLockPool.order.Back()
			if back == nil {
				break
			}
			evicted := back.Value.(*oastTokenLockEntry)
			oastTokenLockPool.order.Remove(back)
			delete(oastTokenLockPool.items, evicted.token)
		}
	}
	oastTokenLockPool.mu.Unlock()
	ent.mu.Lock()
	return ent.mu.Unlock
}

type oastEscalationJob struct {
	task     *Task
	ps       *pgdb.PrimitiveStore
	it       pgdb.OASTInteraction
	label    string
	fid      int64
	summary  string
	evidence string
}

var (
	oastEscOnce  sync.Once
	oastEscQueue chan oastEscalationJob
)

func enqueueOASTEscalation(job oastEscalationJob) {
	oastEscOnce.Do(func() {
		oastEscQueue = make(chan oastEscalationJob, 128)
		for i := 0; i < 4; i++ {
			go func() {
				for j := range oastEscQueue {
					escalateOASTCallbackToTaskWithLabel(j.task, j.ps, j.it, j.label, j.fid, j.summary, j.evidence)
				}
			}()
		}
	})
	select {
	case oastEscQueue <- job:
	default:
		// Bounded backpressure fallback if worker pool is saturated
		escalateOASTCallbackToTaskWithLabel(job.task, job.ps, job.it, job.label, job.fid, job.summary, job.evidence)
	}
}

// oastFindingDraft 是 port_oast 的回调命中钩子：回调落库后自动生成一条 Pojun
// 发现草稿（findings 表，status=pending），并在首轮回调时并发安全地升级为
// KindFact + Primitive + crs_oast_callback 唤醒通知。
func (m *Manager) oastFindingDraft(it pgdb.OASTInteraction) (int64, error) {
	unlock := lockOASTToken(it.Token)
	defer unlock()

	// 已有草稿 → 复用（幂等，单飞锁保护并发 DNS/HTTP 突发包不重复建原语）。
	if existing, err := m.pg.OASTFirstFindingID(it.Token); err != nil {
		return 0, err
	} else if existing > 0 {
		return existing, nil
	}
	if it.TaskID <= 0 {
		return 0, nil
	}

	// 命中规则：路径回调 /t/<token> 或主机名回调 <token>.zone。
	rule := "路径回调 /t/" + it.Token
	if it.Host != "" && strings.HasPrefix(it.Host, it.Token+".") {
		rule = "主机名回调 " + it.Host
	}
	received := it.Received
	if received.IsZero() {
		received = time.Now()
	}
	proto := strings.ToUpper(strings.TrimSpace(it.Proto))
	if proto == "" {
		proto = "HTTP"
	}
	summary := fmt.Sprintf("带外回调命中 [%s]：token %s 于 %s 收到来自 %s 的 %s 请求",
		proto, it.Token, received.Format(time.RFC3339), it.Peer, it.Method)
	evidence := fmt.Sprintf("protocol: %s\n"+
		"token: %s\n"+
		"回调时间: %s\n"+
		"来源 IP: %s\n"+
		"命中规则: %s\n"+
		"方法: %s\n"+
		"Host: %s\n"+
		"Path: %s\n"+
		"User-Agent: %s\n"+
		"Body(截断预览):\n%s",
		proto, it.Token, received.Format(time.RFC3339), it.Peer, rule,
		it.Method, it.Host, it.Path, it.UserAgent, truncateFindingBody(it.Body))
	fid, err := m.pg.AddFinding(it.TaskID, 0, "其他", "OAST 带外回调命中", "low",
		summary, evidence, "oast", nil)
	if err != nil {
		return 0, err
	}

	tokLabel := ""
	if tokRec, ok, lErr := m.pg.LookupOASTToken(it.Token); lErr == nil && ok {
		tokLabel = tokRec.Label
	}
	if t, ok := m.Task(fmt.Sprint(it.TaskID)); ok && t != nil {
		enqueueOASTEscalation(oastEscalationJob{
			task:     t,
			ps:       m.PrimitiveStore(),
			it:       it,
			label:    tokLabel,
			fid:      fid,
			summary:  summary,
			evidence: evidence,
		})
	}
	return fid, nil
}

func classifyOASTInteraction(it pgdb.OASTInteraction) (agent.PrimitiveClass, agent.Capability) {
	return classifyOASTInteractionWithLabel(it, "")
}

// classifyOASTInteractionWithLabel prioritizes server-minted token label metadata over attacker-controlled
// callback path/header strings so inbound requests cannot spoof a low SSRF canary into ClassCodeExecution.
func classifyOASTInteractionWithLabel(it pgdb.OASTInteraction, mintedLabel string) (agent.PrimitiveClass, agent.Capability) {
	lbl := strings.ToLower(strings.TrimSpace(mintedLabel))
	if lbl != "" {
		switch {
		case strings.Contains(lbl, "rce") || strings.Contains(lbl, "cmd") || strings.Contains(lbl, "exec") ||
			strings.Contains(lbl, "jndi") || strings.Contains(lbl, "ssti"):
			return agent.ClassCodeExecution, agent.Capability{Type: "OOB_EXECUTION", Key: "RCE_OAST", Value: it.Token}
		case strings.Contains(lbl, "xss") || strings.Contains(lbl, "cors") || strings.Contains(lbl, "cookie") ||
			strings.Contains(lbl, "auth") || strings.Contains(lbl, "session"):
			return agent.ClassAuthBypass, agent.Capability{Type: "OOB_AUTH_EXFIL", Key: "SESSION_OAST", Value: it.Token}
		case strings.Contains(lbl, "xxe"):
			return agent.ClassArbitraryRead, agent.Capability{Type: "OOB_XXE", Key: "XXE_OAST", Value: it.Token}
		case strings.Contains(lbl, "sqli"):
			return agent.ClassSSRFPivot, agent.Capability{Type: "OOB_SQLI", Key: "SQLI_OAST", Value: it.Token}
		default:
			return agent.ClassSSRFPivot, agent.Capability{Type: "OOB_CALLBACK", Key: "SSRF_OAST", Value: it.Token}
		}
	}
	// Protocol-aware OAST classification before falling back to generic HTTP callback
	protoLow := strings.ToLower(strings.TrimSpace(it.Proto))
	switch protoLow {
	case "ldap", "rmi":
		return agent.ClassCodeExecution, agent.Capability{Type: "OOB_EXECUTION", Key: strings.ToUpper(protoLow) + "_JNDI_OAST", Value: it.Token}
	case "smb":
		return agent.ClassCredentialReuse, agent.Capability{Type: "OOB_CREDENTIAL", Key: "SMB_NTLM_UNC", Value: it.Token}
	case "dns":
		return agent.ClassSSRFPivot, agent.Capability{Type: "OOB_DNS", Key: "DNS_OAST", Value: it.Token}
	case "smtp":
		return agent.ClassSSRFPivot, agent.Capability{Type: "OOB_SMTP", Key: "SMTP_OAST", Value: it.Token}
	}
	// Unlabeled/external HTTP callbacks without a server-minted token label must NEVER auto-promote
	// to RCE or AuthBypass based on attacker-controlled HTTP paths/User-Agent/body strings.
	return agent.ClassSSRFPivot, agent.Capability{Type: "OOB_CALLBACK", Key: "SSRF_OAST", Value: it.Token}
}

func escalateOASTCallbackToTask(t *Task, ps *pgdb.PrimitiveStore, it pgdb.OASTInteraction, findingID int64, summary, evidence string) {
	escalateOASTCallbackToTaskWithLabel(t, ps, it, "", findingID, summary, evidence)
}

func escalateOASTCallbackToTaskWithLabel(t *Task, ps *pgdb.PrimitiveStore, it pgdb.OASTInteraction, mintedLabel string, findingID int64, summary, evidence string) {
	if t == nil || it.TaskID <= 0 {
		return
	}
	var factID int64
	if t.Store != nil {
		payload := map[string]any{
			"summary":    summary,
			"detail":     evidence,
			"evidence":   fmt.Sprintf("token=%s peer=%s method=%s path=%s", it.Token, it.Peer, it.Method, it.Path),
			"confidence": "verified",
			"token":      it.Token,
			"finding_id": findingID,
			"source":     "oast",
		}
		if id, err := t.Store.AddNode(pgdb.KindFact, payload, 5, "confirmed", "oast", nil); err == nil && id > 0 {
			factID = id
			if originID, err := t.Store.OriginFactID(); err == nil && originID > 0 {
				_ = t.Store.Link(originID, pgdb.RelSpawns, id)
			}
		}
	}

	rt := agent.GetTaskCRSRuntime(it.TaskID, ps)
	if rt != nil && rt.PG != nil {
		pClass, yield := classifyOASTInteractionWithLabel(it, mintedLabel)
		rt.PG.Register(agent.Primitive{
			Class:      pClass,
			Name:       fmt.Sprintf("OAST Callback [%s] (%s %s)", it.Token, it.Method, it.Path),
			Confidence: "verified",
			SourceNode: factID,
			Yields:     []agent.Capability{yield},
			Context: map[string]any{
				"proto":       strings.ToLower(strings.TrimSpace(it.Proto)),
				"token":       it.Token,
				"peer":        it.Peer,
				"method":      it.Method,
				"host":        it.Host,
				"path":        it.Path,
				"user_agent":  it.UserAgent,
				"finding_id":  findingID,
				"fact_id":     factID,
				"source_tool": "oast_callback",
			},
		})
		rt.EmitEvent("crs_oast_callback", it.Token, summary)
	}
	t.NotifyFinding(0, summary)
}

// truncateFindingBody 控制草稿 evidence 里正文预览的长度（完整正文在
// oast_interactions，可用 token 反查）。
func truncateFindingBody(s string) string {
	const max = 2048
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n…(截断，完整正文见 oast_interactions)"
}
