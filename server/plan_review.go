package server

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// 规划纠偏（S2 下放自内部版 plan_review.go）：任务详情抽屉在同一个 task 绑定会话里
// 与 planreview agent 对话，只调整既有计划（优先级/暂停恢复/纠偏终止/新方向提案），
// 不直接执行目标操作。规划者仍是唯一意图写者。

const planReviewAgentKey = "planreview"
const planReviewOrigin = "plan_review"

// planReviewSnapshot is the compact plan state the drawer shows above the chat.
// It is intentionally small: the conversation agent reads the full graph with its
// own tools, this is only enough for the human to see what they are correcting.
type planReviewSnapshot struct {
	TaskID  int64            `json:"task_id"`
	Goal    string           `json:"goal,omitempty"`
	Goals   []map[string]any `json:"goals"`
	Intents []map[string]any `json:"intents"`
}

func (s *Server) planReviewState(taskID int64, t *Task) planReviewSnapshot {
	snap := planReviewSnapshot{TaskID: taskID, Goal: t.Goal, Goals: []map[string]any{}, Intents: []map[string]any{}}
	if t.Store == nil {
		return snap
	}
	if goals, err := t.Store.ListByKind(db.KindGoal, 100); err == nil {
		for _, n := range goals {
			var p map[string]any
			_ = json.Unmarshal(n.Payload, &p)
			text, _ := p["text"].(string)
			snap.Goals = append(snap.Goals, map[string]any{
				"id": n.ID, "text": text, "state": n.State, "priority": n.Priority,
			})
		}
	}
	if intents, _, err := t.Store.NodesPage(db.NodeFilter{
		Kinds:  []string{db.KindIntent},
		States: []string{"open", "running", "paused"},
	}, 1, 100); err == nil {
		for _, n := range intents {
			var p map[string]any
			_ = json.Unmarshal(n.Payload, &p)
			summary, _ := p["summary"].(string)
			snap.Intents = append(snap.Intents, map[string]any{
				"id": n.ID, "summary": summary, "state": n.State,
				"priority": n.Priority, "origin": n.Origin,
			})
		}
	}
	return snap
}

// planReviewGet handles GET /api/tasks/{id}/plan-review: reuse the task's
// plan-review thread if present, otherwise create it. Idempotent so refresh and
// two browser tabs never fork the conversation.
func (s *Server) planReviewGet(w http.ResponseWriter, r *http.Request) {
	s.planReviewEnsure(w, r, false)
}

// planReviewCreate handles POST /api/tasks/{id}/plan-review — same as GET but
// explicit, used by the drawer's "开始纠偏" action.
func (s *Server) planReviewCreate(w http.ResponseWriter, r *http.Request) {
	s.planReviewEnsure(w, r, true)
}

func (s *Server) planReviewEnsure(w http.ResponseWriter, r *http.Request, create bool) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "任务不存在或未加载")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, http.StatusConflict, "任务正在删除，无法开启规划纠偏")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "任务 ID 非法")
		return
	}
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "数据库未就绪")
		return
	}
	c, err := s.m.pg.FindTaskConversation(taskID, planReviewAgentKey, planReviewOrigin)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if create && isTerminalStatus(t.lifecycleSnapshot().Status) {
		writeErr(w, http.StatusConflict, "任务已结束，不能再开启规划纠偏；如需继续请先恢复任务")
		return
	}
	if c == nil && create {
		if s.resolveChatAgent(&db.Conversation{AgentKey: planReviewAgentKey}) == nil {
			writeErr(w, http.StatusServiceUnavailable, s.chatUnavailableReason())
			return
		}
		c, err = s.m.pg.CreateTaskConversation(planReviewAgentKey, "规划纠偏 · "+firstLine(t.Goal, 40), nil, taskID, planReviewOrigin)
		if err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	out := map[string]any{
		"conversation": c,
		"snapshot":     s.planReviewState(taskID, t),
	}
	if c != nil {
		s.chatMu.Lock()
		out["busy"] = s.chatBusy[s.convBusyKey(c.ID)]
		s.chatMu.Unlock()
	}
	writeJSON(w, http.StatusOK, out)
}
