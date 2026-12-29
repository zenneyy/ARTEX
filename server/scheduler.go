package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Each fire enqueues a NEW conversation on the agent's per-agent trigger queue
// (StartTriggeredRun): fires for the same agent run one at a time in FIFO order,
// distinct agents still run concurrently. State is persisted (per-trigger last_fire
// + finding watermark + fired-goal set) so a restart resumes without double-firing.
// Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s      *Server
	pg     *db.DB
	tick   time.Duration
	wakeCh chan struct{}
}

const (
	schedKeyLastFinding    = "last_finding_id"    // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"        // JSON array of goal node ids already fired
	schedKeyGoalFloor      = "fired_goals_floor"  // monotonic goal node id floor below which all met goals are already accounted for
	schedKeyLastTimeout    = "last_timeout_id"    // watermark: max task id fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"   // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id" // watermark: max task id fired for task create
)

var (
	schedBusMu    sync.RWMutex
	schedByServer = map[*Server]*Scheduler{}
	schedAll      = map[*Scheduler]struct{}{}
)

func newScheduler(s *Server) *Scheduler {
	var pg *db.DB
	if s != nil && s.m != nil {
		pg = s.m.pg
	}
	return &Scheduler{s: s, pg: pg, tick: 5 * time.Second, wakeCh: make(chan struct{}, 1)}
}

// Wakeup triggers an immediate non-blocking scheduler pass alongside the periodic sweep.
func (sc *Scheduler) Wakeup() {
	if sc == nil || sc.wakeCh == nil {
		return
	}
	select {
	case sc.wakeCh <- struct{}{}:
	default:
	}
}

// WakeupScheduler sends an immediate non-blocking wakeup signal to this server's
// running P3 trigger scheduler (used by OAST, patch_watch, and engine recovery hooks).
func (s *Server) WakeupScheduler() {
	if s == nil {
		NotifySchedulerWakeup()
		return
	}
	schedBusMu.RLock()
	sc := schedByServer[s]
	schedBusMu.RUnlock()
	if sc != nil {
		sc.Wakeup()
		return
	}
	NotifySchedulerWakeup()
}

// NotifySchedulerWakeup sends a non-blocking wakeup signal to all active in-process schedulers.
func NotifySchedulerWakeup() {
	schedBusMu.RLock()
	defer schedBusMu.RUnlock()
	for sc := range schedAll {
		sc.Wakeup()
	}
}

// Run loops until ctx is done, ticking the scheduler or waking immediately on event bus signals.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	if sc.wakeCh == nil {
		sc.wakeCh = make(chan struct{}, 1)
	}
	schedBusMu.Lock()
	schedAll[sc] = struct{}{}
	if sc.s != nil {
		schedByServer[sc.s] = sc
	}
	schedBusMu.Unlock()
	if sc.s != nil && sc.s.engine != nil {
		sc.s.engine.SetSchedulerWakeup(sc.Wakeup)
	}
	defer func() {
		schedBusMu.Lock()
		delete(schedAll, sc)
		if sc.s != nil && schedByServer[sc.s] == sc {
			delete(schedByServer, sc.s)
		}
		schedBusMu.Unlock()
	}()

	sc.init()
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if sc.s != nil {
				sc.s.reconcileConcurrency() // 并发上限:有空位就把排队任务补位启动
			}
			sc.step()
		case <-sc.wakeCh:
			if sc.s != nil {
				sc.s.reconcileConcurrency()
			}
			sc.step()
		}
	}
}

// init seeds the watermarks on first run so pre-existing findings/goals don't all
// fire at once — only events created AFTER the scheduler first starts count.
func (sc *Scheduler) init() {
	if sc.mustState(schedKeyLastFinding) == "" {
		var maxID int64
		if evs, err := sc.pg.NewFindingsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyFiredGoals) == "" {
		set := map[int64]bool{}
		if evs, err := sc.allMetGoalsAfter(0); err == nil {
			for _, e := range evs {
				set[e.NodeID] = true
			}
		}
		sc.saveFiredGoalSet(set)
	}
	if sc.mustState(schedKeyGoalFloor) == "" {
		_ = sc.pg.SetSchedState(schedKeyGoalFloor, "0")
	}
	if sc.mustState(schedKeyLastTimeout) == "" {
		var maxID int64
		if evs, err := sc.pg.TimedOutTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastTimeout, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastToolCall) == "" {
		var maxID int64
		if evs, err := sc.pg.NewToolCallsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastTaskCreate) == "" {
		var maxID int64
		if evs, err := sc.pg.NewTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
	}
}

func (sc *Scheduler) step() {
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		return
	}
	if len(triggers) > 0 {
		sc.fireIntervals(triggers)
	}
	// Always advance event watermarks even when no triggers are enabled so
	// enabling a trigger later never replays the historical backlog.
	sc.fireFindings(triggers)
	sc.fireGoals(triggers)
	sc.fireTaskTimeouts(triggers)
	sc.fireToolCalls(triggers)
	sc.fireTaskCreates(triggers)
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		_ = sc.pg.TouchTriggerFire(tr.ID)
		ctx := "\n\n【本次为定时触发】" + now.Format(" 2006-01-02 15:04:05 MST")
		sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("定时触发 · %s", now.Format("15:04")), tr.IntervalMessage+ctx, 0, false, "", "")
	}
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastFinding), 10, 64)
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务发现 finding 触发】\n发现: [%s/%s] %s",
			e.VulnClass, e.Severity, e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("finding 触发 · task#%d", e.TaskID), tr.FindingMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	floor, _ := strconv.ParseInt(sc.mustState(schedKeyGoalFloor), 10, 64)
	events, err := sc.allMetGoalsAfter(floor)
	if err != nil || len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	fired := sc.firedGoalSet()
	changed := false
	for _, e := range events {
		if fired[e.NodeID] {
			continue
		}
		fired[e.NodeID] = true
		changed = true
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务完成目标触发】\n达成目标: %s", e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("目标触发 · task#%d", e.TaskID), tr.GoalMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	if changed {
		sc.saveFiredGoalSet(fired)
	}
}

func (sc *Scheduler) allMetGoalsAfter(afterID int64) ([]db.TaskEvent, error) {
	const pageSize = 500
	var out []db.TaskEvent
	cursor := afterID
	for {
		page, err := sc.pg.MetGoalsPage(cursor, pageSize)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < pageSize {
			break
		}
		nextCursor := page[len(page)-1].NodeID
		if nextCursor <= cursor {
			break
		}
		cursor = nextCursor
	}
	return out, nil
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout' above the persisted watermark (task id → no double-fire).
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTimeout), 10, 64)
	events, err := sc.pg.TimedOutTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务超时触发】"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("超时触发 · task#%d", e.TaskID), tr.TaskTimeoutMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTimeout, strconv.FormatInt(maxID, 10))
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTaskCreate), 10, 64)
	events, err := sc.pg.NewTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务创建触发】"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("任务创建触发 · task#%d", e.TaskID), tr.TaskCreateMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastToolCall), 10, 64)
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		// A failed or quarantined finding write should not spend Reporter credits.
		// Quarantined findings remain visible in the Findings table (status=ignored)
		// for manual inspection/promotion.
		if e.Tool == "report_finding" && (e.ToolIsErr || isQuarantinedFindingOutput(e.ToolOutput)) {
			continue
		}
		errTag := ""
		if e.ToolIsErr {
			errTag = "[error] "
		}
		langDirective := ""
		if strings.EqualFold(e.Tool, "report_finding") {
			lang := db.ReportLangZH
			platformLabel := "internal / default"
			strictTax := false
			if pp, found, perr := sc.pg.GetTaskProgramProfile(strconv.FormatInt(e.TaskID, 10)); perr == nil && found && pp != nil {
				lang = pp.EffectiveReportLanguage()
				if strings.TrimSpace(pp.Platform) != "" {
					platformLabel = pp.Platform
				}
				strictTax = pp.StrictTaxonomy
			}
			if lang == db.ReportLangEN {
				langDirective = fmt.Sprintf(
					"\n[Reporting Directive] Required Output Language: English (en) | Platform: %s | StrictTaxonomy: %v | "+
						"Write the clean 8-section body starting directly at `## Executive Summary` (NO scorecard table, NO internal markers `povverify:`/`root_cause_key`, NO raw evidence dump). "+
						"Pass platform/triage fields (title, taxonomy_entry, vulnerable_part, cvss_vector, cwe_id, metric_rationale, target_endpoint, http_method, parameter, preconditions, report_lang=\"en\") cleanly as parameters of update_finding_report.",
					platformLabel, strictTax)
			} else {
				langDirective = fmt.Sprintf(
					"\n[报告语言指令] 要求输出语言: 中文 (zh) | 目标平台: %s | StrictTaxonomy: %v | "+
						"正文必须严格以 `## 漏洞概述` 开头的 8 节通用结构输出（正文禁止包含评分卡表、内部验证标记、root_cause_key 字样或原始证据大段堆砌）；"+
						"平台字段与 CVSS/VRT 元数据请通过 update_finding_report 结构化参数传递（含 report_lang=\"zh\"）。",
					platformLabel, strictTax)
			}
		}
		msgCtx := fmt.Sprintf("\n\n【本次由工具调用触发】%s\n工具: %s\n入参: %s\n返回: %s%s",
			langDirective, e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500))
		for _, tr := range want {
			if !containsFold(tr.ToolNames, e.Tool) {
				continue
			}
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("工具触发 · %s · task#%d", e.Tool, e.TaskID), tr.ToolCallMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
}

// isQuarantinedFindingOutput reports whether a report_finding tool result JSON
// indicates the finding was quarantined (CVSS 0.0 / out-of-band severity),
// so the scheduler skips firing the expensive Reporter agent.
func isQuarantinedFindingOutput(out string) bool {
	idx := strings.IndexByte(out, '{')
	if idx < 0 {
		return false
	}
	var payload struct {
		Quarantined bool `json:"quarantined"`
	}
	if err := json.Unmarshal([]byte(out[idx:]), &payload); err != nil {
		return false
	}
	return payload.Quarantined
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(已截断,共 %d 字)", len(r))
}

func (sc *Scheduler) mustState(key string) string {
	v, _ := sc.pg.GetSchedState(key)
	return v
}

func (sc *Scheduler) firedGoalSet() map[int64]bool {
	out := map[int64]bool{}
	raw := sc.mustState(schedKeyFiredGoals)
	if raw == "" {
		return out
	}
	var ids []int64
	if json.Unmarshal([]byte(raw), &ids) == nil {
		for _, id := range ids {
			out[id] = true
		}
	}
	return out
}

func (sc *Scheduler) saveFiredGoalSet(set map[int64]bool) {
	if len(set) > 4096 {
		var minOpen int64
		if err := sc.pg.QueryRow(`SELECT COALESCE(MIN(id), 0) FROM exploration_nodes WHERE kind='goal' AND state='open'`).Scan(&minOpen); err == nil {
			var maxID int64
			for id := range set {
				if id > maxID {
					maxID = id
				}
			}
			safeFloor := maxID
			if minOpen > 0 {
				safeFloor = minOpen - 1
			}
			curFloor, _ := strconv.ParseInt(sc.mustState(schedKeyGoalFloor), 10, 64)
			if safeFloor > curFloor {
				if err := sc.pg.SetSchedState(schedKeyGoalFloor, strconv.FormatInt(safeFloor, 10)); err == nil {
					for id := range set {
						if id <= safeFloor {
							delete(set, id)
						}
					}
				}
			}
		}
	}
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	b, _ := json.Marshal(ids)
	if err := sc.pg.SetSchedState(schedKeyFiredGoals, string(b)); err != nil {
		log.Printf("[scheduler] save fired goals failed: %v", err)
	}
}
