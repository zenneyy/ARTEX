package server

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// autopilot 目标续杯（v0.6.7）。
//
// 现网问题（2026-11-07 任务 #5）：8 条目标被 planner 逐个 prove_goal 后，
// goal_met 触发 settle，任务 2 小时就 done——虽然还有 47 个范围内资产没测、
// 4 条 high 漏洞只做到「验证存在」没有取数/影响证明。自主推进的本意是
// 「一直打到没得打」，而不是「把这批固定目标打完就收」。
//
// 续杯规则（全部满足才续）：
//  1. 任务开着 autopilot，且 `autopilot_extend_waves`（默认 3，0=关闭）没用完；
//  2. deadline 还没到（留 5 分钟余量）；
//  3. 确有活可干：范围内还有未测资产，或已登记 high/critical 漏洞。
//
// 续杯动作：自动追加 1–2 条下一层目标（覆盖未测资产 / 高危利用链与影响证明），
// 挂到任务根下并唤醒 planner；本轮不取消在跑 worker、不 settle。
const (
	settingAutopilotExtendWaves  = "autopilot_extend_waves"
	defaultAutopilotExtendWaves  = 10
	autopilotExtendDeadlineGrace = 60 * time.Second
)

func resolveAutopilotExtendWaves(pg *db.DB, t *Task, taskID int64) (waves int, unlimited bool, enabled bool) {
	if pg == nil {
		return defaultAutopilotExtendWaves, false, true
	}
	relentless := autopilotRelentlessFromPG(pg)
	capProf := agent.EffectiveCapabilityProfile(taskID)
	if capProf.IsUnlimited {
		return 0, true, true
	}
	n, ok := settingInt(pg, settingAutopilotExtendWaves)
	if !ok {
		if relentless {
			if t != nil && t.TimeoutSeconds == 0 {
				return 0, true, true
			}
			return 25, false, true
		}
		return defaultAutopilotExtendWaves, false, true
	}
	if n < 0 {
		return 0, false, false
	}
	if n == 0 {
		if relentless {
			return 0, true, true
		}
		return 0, false, false
	}
	if relentless && t != nil && t.TimeoutSeconds == 0 {
		return n, true, true
	}
	return n, false, true
}

func (e *Engine) maybeExtendAutopilot(t *Task) bool {
	if t == nil || !t.AutopilotEnabled() || e.m == nil || e.m.pg == nil {
		return false
	}
	pg := e.m.pg
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	waves, unlimited, enabled := resolveAutopilotExtendWaves(pg, t, taskID)
	if !enabled {
		return false
	}
	waveKey := fmt.Sprintf("autopilot_wave_%d", taskID)
	used, _ := settingInt(pg, waveKey)
	if !unlimited && used >= waves {
		return false
	}
	if dl := t.lifecycleSnapshot().DeadlineAt; dl > 0 && time.Now().Add(autopilotExtendDeadlineGrace).Unix() >= dl {
		return false
	}

	untested := 0
	var matrix *agent.CoverageMatrix
	if e.m.assets != nil {
		matrix = agent.CoverageMatrixForTask(e.m.assets, t.Store, taskID)
		if matrix != nil {
			untested = matrix.UntestedAssets
		} else if _, total, err := e.m.assets.ListUntestedAssetsWithSources(taskID, "", 1, 0); err == nil {
			untested = total
		}
	}
	var highFindings, mediumFindings, activePrimitives int
	if err := pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1 AND severity IN ('critical','high')`, taskID).Scan(&highFindings); err != nil {
		log.Printf("[autopilot] task %d 查询高危漏洞计数失败: %v", taskID, err)
		return false
	}
	if err := pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1 AND severity = 'medium'`, taskID).Scan(&mediumFindings); err != nil {
		log.Printf("[autopilot] task %d 查询中危漏洞计数失败: %v", taskID, err)
		return false
	}
	if err := pg.QueryRow(`SELECT count(*) FROM task_primitives WHERE task_id=$1 AND state != 'mitigated'`, taskID).Scan(&activePrimitives); err != nil {
		log.Printf("[autopilot] task %d 查询活跃原语计数失败: %v", taskID, err)
		return false
	}

	hasCRSWork := false
	readyChains := 0
	incompleteChains := 0
	if rt := agent.PeekTaskCRSRuntime(taskID); rt != nil {
		hasCRSWork = rt.HasPendingWork()
		if rt.PG != nil {
			snap := agent.GetTaskBlackboard(taskID).ComputeSnapshot(rt.PG)
			readyChains = len(snap.ReadyChains)
			incompleteChains = len(snap.IncompleteChains)
		}
	}
	if untested == 0 && highFindings == 0 && mediumFindings == 0 && activePrimitives == 0 && !hasCRSWork && readyChains == 0 && incompleteChains == 0 {
		return false
	}

	var facts, findings, assets int
	if err := pg.QueryRow(`SELECT
	  (SELECT count(*) FROM exploration_nodes WHERE kind='fact' AND exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1)),
	  (SELECT count(*) FROM findings WHERE task_id=$1),
	  (SELECT count(*) FROM task_asset_links WHERE task_id=$1)`, taskID).Scan(&facts, &findings, &assets); err != nil {
		log.Printf("[autopilot] task %d 查询进度指纹失败: %v", taskID, err)
		return false
	}
	markKey := fmt.Sprintf("autopilot_ext_mark_%d", taskID)
	mark := fmt.Sprintf("f%d|n%d|a%d|p%d|c%d|i%d", facts, findings, assets, activePrimitives, readyChains, incompleteChains)
	// Progress stall gate only fires when no untested assets, CRS daemons, ready chains, or active primitives exist.
	if used > 0 && untested == 0 && !hasCRSWork && readyChains == 0 && activePrimitives == 0 && incompleteChains == 0 {
		if prev, prevOK, prevErr := pg.GetSetting(markKey); prevErr == nil && prevOK && prev == mark {
			return false
		}
	}
	if err := pg.SetSetting(markKey, mark); err != nil {
		log.Printf("[autopilot] task %d 保存续杯进度指纹失败: %v", taskID, err)
	}

	// 续杯阶梯：每次续杯推进一层，避免反复加同一条「高危利用链」目标后又被判完成。
	ladder := []string{
		"对已登记的高危/严重漏洞与就绪利用链完成武器化与影响面证明：不破坏业务的前提下做取数/权限提升/横向可达性验证，每条补一份 L3/L4 影响证明",
		"把已撕开的数据面打到最大：对已证明可达的接口做分页/时间窗/导出全量取证（只读、限速、逐批落盘并登记哈希）",
		"同族扩散与源码/补丁差分审计：将已验证机理扩散到同集群/同框架资产，并利用 patch_diff / CPG 过程间分析挖掘不完全修复衍生 0-Day",
		"未覆盖面清零：对范围内仍未测试的资产按覆盖矩阵（认证越权/注入/RCE/SSRF/上传/解析差异/内存并发）逐类补测",
		"深挖已确认入口的下一层：持续运行 Binary/API FuzzBrain、Driller angr 分支求解与单包竞态（AllowRace 允许时）直至穷尽",
	}
	stage := ladder[len(ladder)-1]
	if used < len(ladder) {
		stage = ladder[used]
	}
	// v0.4.100：续到「未覆盖面清零」这一波时，用覆盖率矩阵点名最该补的格子，
	// 不再只给一句模板话。
	if used == 3 && matrix != nil && len(matrix.TopGaps) > 0 {
		g := matrix.TopGaps[0]
		samples := strings.Join(g.Samples, "、")
		if samples == "" {
			samples = "见 list_untested_assets"
		}
		stage = fmt.Sprintf("未覆盖面清零：优先补 %s 类资产的【%s】（%d 个未测，样本：%s）；用对应打法逐资产验证，不适用的用 fact 说明。",
			g.AssetType, agent.DimensionLabel(g.Dimension), g.Untested, samples)
	}
	txt := fmt.Sprintf("%s（续杯第 %d 波：已登记高危 %d 条、未测资产 %d 个）", stage, used+1, highFindings, untested)
	texts := []string{txt}

	of, _ := t.Store.OriginFactID()
	added := 0
	for _, txt := range texts {
		id, err := t.Store.AddGoal(map[string]any{"text": txt}, "autopilot")
		if err != nil {
			log.Printf("[autopilot] task %d 续杯目标写入失败: %v", taskID, err)
			continue
		}
		if of > 0 && id > 0 {
			_ = t.Store.Link(of, db.RelSpawns, id)
		}
		added++
	}
	if added == 0 {
		return false
	}
	if err := pg.SetSetting(waveKey, fmt.Sprintf("%d", used+1)); err != nil {
		log.Printf("[autopilot] task %d 更新续杯波次失败: %v", taskID, err)
	}
	waveLimitLabel := strconv.Itoa(waves)
	if unlimited {
		waveLimitLabel = "unlimited"
	}
	if err := pg.InsertAutopilotEvent(t.ID, "extend_goals",
		fmt.Sprintf("目标达成后续杯第 %d/%s 波：未测资产 %d，高危漏洞 %d，追加 %d 条下一层目标",
			used+1, waveLimitLabel, untested, highFindings, added)); err != nil {
		log.Printf("[autopilot] task %d 写入续杯事件失败: %v", taskID, err)
	}
	t.NotifyGoal(texts)
	log.Printf("[autopilot] task %d 目标达成 → 续杯第 %d/%s 波（未测资产 %d，高危 %d，新增目标 %d 条）",
		taskID, used+1, waveLimitLabel, untested, highFindings, added)
	return true
}

// autopilotRelentlessFromPG 读「不达目的不罢休」开关（默认开）。
// 开：worker 不设单轮墙钟预算、不挂无增量收场、不注入意图 token 预算提醒；
// autopilot 的 auto_rounds 收尾也被抑制，goal_met 时只要还有活就自动续杯。
func autopilotRelentlessFromPG(pg interface {
	GetSetting(string) (string, bool, error)
}) bool {
	if pg == nil {
		return true
	}
	v, ok, err := pg.GetSetting("autopilot_relentless")
	if err != nil || !ok {
		return true
	}
	return v != "false" && v != "0"
}

// autopilotIntentMaxHoursFromPG 读单意图兜底墙钟（小时，默认 0=不限）。
// relentless 取消了所有“没进展”闸门；需要限时的任务可在设置里显式配置。
func autopilotIntentMaxHoursFromPG(pg interface {
	GetSetting(string) (string, bool, error)
}) int {
	if pg == nil {
		return 0
	}
	v, ok, err := pg.GetSetting("autopilot_intent_max_hours")
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return 0
	}
	if n > 24 {
		return 24
	}
	return n
}

// autopilotExtendWavesFromPG 读续杯波次上限（默认 10，0=关闭/不限由 relentless 决定）。
func autopilotExtendWavesFromPG(pg *db.DB) int {
	if pg == nil {
		return defaultAutopilotExtendWaves
	}
	if n, ok := settingInt(pg, settingAutopilotExtendWaves); ok {
		if n <= 0 {
			return 0
		}
		return n
	}
	return defaultAutopilotExtendWaves
}

// cleanupAutopilotTaskSettings removes per-task autopilot_wave_* and autopilot_ext_mark_*
// settings keys when a task is permanently deleted.
func cleanupAutopilotTaskSettings(pg *db.DB, taskID string) {
	if pg == nil {
		return
	}
	tid, err := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64)
	if err != nil || tid <= 0 {
		return
	}
	waveKey := fmt.Sprintf("autopilot_wave_%d", tid)
	markKey := fmt.Sprintf("autopilot_ext_mark_%d", tid)
	if _, err := pg.Exec(`DELETE FROM settings WHERE key IN ($1, $2)`, waveKey, markKey); err != nil {
		log.Printf("[autopilot] task %d 清理 settings (%s/%s) 失败: %v", tid, waveKey, markKey, err)
	}
}

// autopilotExtendWave 读当前已用波次（供管理面/调试）。
func (e *Engine) autopilotExtendWave(taskID int64) int {
	n, _ := settingInt(e.m.pg, fmt.Sprintf("autopilot_wave_%d", taskID))
	return n
}
