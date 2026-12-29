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

// 覆盖矩阵缺口提醒（v0.4.100 重写）。
//
// 旧实现（v0.4.63）用 6 类关键词正则扫意图文本，和 planner prompt 的 10 类清单、
// graph_overview 的“被 fact 碰过的资产占比”是三套互不一致的口径。现在统一到
// agent.CoverageMatrix（asset × dimension）：引擎只在矩阵里挑“未测数量最多、
// 价值最高”的 1–2 个格子提醒，点名资产样本与维度打法。
//
// 每格每任务 6 小时内只提醒一次；任务意图太少（<5）时不提醒。
const (
	coverageNudgeThrottle = 6 * time.Hour
	defaultMaxCovNudges   = 2
)

func coverageNudgeConfigFromPG(pg *db.DB) (enabled bool, minIntents int, throttle time.Duration, maxPerRound int) {
	enabled = true
	minIntents = 5
	throttle = coverageNudgeThrottle
	maxPerRound = defaultMaxCovNudges
	if pg == nil {
		return
	}
	enabled = pg.GetBool("coverage_nudge_enabled", true)
	if n, ok := settingInt(pg, "coverage_nudge_min_intents"); ok && n >= 0 {
		minIntents = n
	}
	if n, ok := settingInt(pg, "coverage_nudge_throttle_minutes"); ok {
		if n <= 0 {
			throttle = 0
		} else {
			throttle = time.Duration(n) * time.Minute
		}
	}
	if n, ok := settingInt(pg, "coverage_nudge_max_per_round"); ok {
		maxPerRound = n // <= 0 means unlimited per round
	}
	return
}

func (e *Engine) nudgeCoverageGaps(t *Task) {
	if e.m == nil || e.m.pg == nil || t == nil || t.Store == nil || e.m.assets == nil {
		return
	}
	enabled, minIntents, throttle, maxPerRound := coverageNudgeConfigFromPG(e.m.pg)
	if !enabled {
		return
	}
	intentCount, err := t.Store.CountByKind(db.KindIntent)
	if err != nil || intentCount < minIntents {
		// 意图太少（刚开局/测试场景）时先不谈覆盖缺口。
		return
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	if tid <= 0 {
		return
	}
	m := agent.CoverageMatrixForTask(e.m.assets, t.Store, tid)
	if m == nil || m.Assets == 0 {
		return
	}
	nudged := 0
	for _, gap := range m.TopGaps {
		if maxPerRound > 0 && nudged >= maxPerRound {
			break
		}
		if gap.Untested < 2 || gap.Dimension == "" || gap.Dimension == "other" {
			continue
		}
		settingKey := fmt.Sprintf("coverage_nudge_%s_%s_%s", t.ID, gap.Dimension, gap.AssetType)
		if throttle > 0 {
			if v, ok, gErr := e.m.pg.GetSetting(settingKey); gErr == nil && ok {
				tsUnix, prevAssets := parseNudgeStamp(v)
				assetDoubled := prevAssets > 0 && m.Assets >= 2*prevAssets
				if tsUnix > 0 && time.Since(time.Unix(tsUnix, 0)) < throttle && !assetDoubled {
					continue
				}
			}
		}
		samples := strings.Join(gap.Samples, "、")
		if samples == "" {
			samples = "（用 list_untested_assets 查看样本）"
		}
		msg := fmt.Sprintf("覆盖矩阵缺口：%s 类资产有 %d 个尚未测试【%s】。建议对 %s 派 1 条该类意图——%s "+
			"summary 写清目标 endpoint、工具与判据；若该类对本目标明确不适用，派一条极小确认意图或用 fact 说明不适用，不要静默跳过。",
			gap.AssetType, gap.Untested, agent.DimensionLabel(gap.Dimension), samples, agent.DimensionTip(gap.Dimension))
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "coverage_gap", Detail: msg})
		t.trigMu.Unlock()
		if err := e.m.pg.SetSetting(settingKey, formatNudgeStamp(time.Now().Unix(), m.Assets)); err != nil {
			log.Printf("[coverage] task %s 记录提醒时间戳失败: %v", t.ID, err)
		}
		log.Printf("[coverage] task %s 缺口提醒：%s×%s 未测 %d (assets=%d)", t.ID, gap.AssetType, gap.Dimension, gap.Untested, m.Assets)
		nudged++
	}
	if nudged > 0 {
		t.Notify()
	}
}

func parseNudgeStamp(v string) (ts int64, assets int) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, 0
	}
	if idx := strings.IndexByte(v, ':'); idx > 0 {
		ts, _ = strconv.ParseInt(v[:idx], 10, 64)
		assets, _ = strconv.Atoi(v[idx+1:])
		return ts, assets
	}
	ts, _ = strconv.ParseInt(v, 10, 64)
	return ts, 0
}

func formatNudgeStamp(ts int64, assets int) string {
	return strconv.FormatInt(ts, 10) + ":" + strconv.Itoa(assets)
}
