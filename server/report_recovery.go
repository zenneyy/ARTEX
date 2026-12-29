package server

import (
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"
)

// 补写空报告（v0.4.63：启动扫描 + 常驻巡检）。
//
// 现网两次踩到：reporter 正在写报告时后端重启（一键更新/部署），会话被中断，
// finding 的报告留空——任务 #5 的 finding#24 就是这样（日志「运行被中断：后端进程
// 正在关闭；停在模型输出阶段」）。触发式 reporter 只在 report_finding 那一刻排队，
// 重启后没有任何人记得这个漏洞还缺报告；运行中 reporter 崩溃/模型空回答同样会留空。
//
// 启动 45 秒后先扫一遍，之后每 15 分钟一轮；「报告为空且任务未删除、创建超过 20 分钟」
// 的 finding 逐个用新会话重新唤起 reporter；同一个 finding 按指数退避（1/2/4/8h）
// 唤起、最多 reportRecoverMaxTries 次（settings 里记次数与上次时间），避免重启风暴
// 刷屏；超限后停止自动重试并告警一次（v0.4.63）。

// reportRecoverMaxTries 是单个 finding 自动补写的尝试上限。
const (
	reportRecoverMaxTries  = 6
	reportRecoverBatchSize = 20
	reportRecoverMaxPages  = 50
)

func (s *Server) recoverEmptyFindingReports() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	// 等引擎恢复任务、调度器就绪，别和启动抢资源；Shutdown 取消 ctx 时立刻退出。
	select {
	case <-s.ctx.Done():
		return
	case <-time.After(45 * time.Second):
	}
	for {
		s.recoverEmptyReportsOnce()
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(15 * time.Minute):
			// 常驻巡检：不只启动时补——reporter 可能运行中崩溃、模型空回答、用户删了报告，
			// 15 分钟一轮兜底（同一 finding 1 小时内不重复唤起）。
		}
	}
}

func (s *Server) recoverEmptyReportsOnce() {
	type item struct {
		findingID int64
		// nodeID 可能是 NULL：探索节点被删时 findings.node_id 会被置空（ON DELETE SET NULL）。
		// 这类漏洞照样要补报告，只是唤起时不带节点 ID。
		nodeID    sql.NullInt64
		taskID    int64
		severity  string
		name      string
		createdAt time.Time
	}

	candidates := 0
	triggered := 0
	var cursorTime *time.Time
	var cursorID int64

	for page := 0; page < reportRecoverMaxPages && triggered < reportRecoverBatchSize; page++ {
		if s.ctx != nil && s.ctx.Err() != nil {
			return
		}
		var (
			rows *sql.Rows
			err  error
		)
		if cursorTime == nil {
			rows, err = s.m.pg.Query(`
SELECT f.id, f.node_id, f.severity, left(f.name, 80), f.task_id, f.created_at
FROM findings f JOIN tasks t ON t.id = f.task_id
WHERE length(f.report) = 0 AND t.deleted_at IS NULL AND t.archived_at IS NULL
  AND COALESCE(f.status, 'pending') NOT IN ('ignored', 'false_positive', 'duplicate')
  AND f.created_at > now() - interval '7 days'
  -- 只补「确实断掉」的：20 分钟内的新漏洞，触发式 reporter 可能正在写，别重复唤起
  AND f.created_at < now() - interval '20 minutes'
  AND NOT EXISTS (
    SELECT 1 FROM settings st
    WHERE st.key = 'report_recover_tries_' || f.id::text
      AND st.value ~ '^[0-9]+$'
      AND st.value::int > $1
  )
ORDER BY f.created_at DESC, f.id DESC LIMIT $2`, reportRecoverMaxTries, reportRecoverBatchSize)
		} else {
			rows, err = s.m.pg.Query(`
SELECT f.id, f.node_id, f.severity, left(f.name, 80), f.task_id, f.created_at
FROM findings f JOIN tasks t ON t.id = f.task_id
WHERE length(f.report) = 0 AND t.deleted_at IS NULL AND t.archived_at IS NULL
  AND COALESCE(f.status, 'pending') NOT IN ('ignored', 'false_positive', 'duplicate')
  AND f.created_at > now() - interval '7 days'
  AND f.created_at < now() - interval '20 minutes'
  AND (f.created_at, f.id) < ($1, $2)
  AND NOT EXISTS (
    SELECT 1 FROM settings st
    WHERE st.key = 'report_recover_tries_' || f.id::text
      AND st.value ~ '^[0-9]+$'
      AND st.value::int > $3
  )
ORDER BY f.created_at DESC, f.id DESC LIMIT $4`, *cursorTime, cursorID, reportRecoverMaxTries, reportRecoverBatchSize)
		}
		if err != nil {
			log.Printf("[reporter] 补写空报告：查询失败: %v", err)
			return
		}
		var items []item
		for rows.Next() {
			var it item
			if err := rows.Scan(&it.findingID, &it.nodeID, &it.severity, &it.name, &it.taskID, &it.createdAt); err != nil {
				log.Printf("[reporter] 补写空报告：扫描行失败: %v", err)
				continue
			}
			items = append(items, it)
		}
		if rerr := rows.Err(); rerr != nil {
			log.Printf("[reporter] 补写空报告：遍历结果失败: %v", rerr)
		}
		_ = rows.Close()
		if len(items) == 0 {
			break
		}
		candidates += len(items)
		last := items[len(items)-1]
		t := last.createdAt
		cursorTime = &t
		cursorID = last.findingID

		for _, it := range items {
			if triggered >= reportRecoverBatchSize {
				break
			}
			nodeID := it.nodeID.Int64
			key := fmt.Sprintf("report_recover_%d", it.findingID)
			triesKey := fmt.Sprintf("report_recover_tries_%d", it.findingID)
			tries := 0
			if v, ok, _ := s.m.pg.GetSetting(triesKey); ok {
				tries, _ = strconv.Atoi(v)
			}
			// v0.4.63：尝试上限 + 指数退避。现网实测（finding#143）：坏 LLM 配置期间
			// 每小时被拉起一次、连续 ~20 次全是白烧 token，模型修好后自己就补上了。
			// 6 次上限 + 1/2/4/8h 退避；超限后停止自动补写并告警一次，交人工。
			if tries >= reportRecoverMaxTries {
				if tries == reportRecoverMaxTries {
					log.Printf("[reporter] finding #%d 自动补写已达 %d 次上限，停止自动重试（报告仍为空，请人工检查模型配置或手动补写）", it.findingID, tries)
					_ = s.m.pg.SetSetting(triesKey, strconv.Itoa(tries+1)) // 只告警一次，之后 SQL 层直接过滤
				}
				continue
			}
			backoff := time.Hour << uint(min(tries, 3)) // 1h → 2h → 4h → 8h 封顶
			if v, ok, _ := s.m.pg.GetSetting(key); ok {
				if ts, err := strconv.ParseInt(v, 10, 64); err == nil && time.Since(time.Unix(ts, 0)) < backoff {
					continue
				}
			}
			_ = s.m.pg.SetSetting(key, strconv.FormatInt(time.Now().Unix(), 10))
			_ = s.m.pg.SetSetting(triesKey, strconv.Itoa(tries+1))
			where := fmt.Sprintf("finding #%d", it.findingID)
			if nodeID > 0 {
				where = fmt.Sprintf("finding #%d，探索节点 %d", it.findingID, nodeID)
			}
			lang := "zh"
			platformLabel := "default"
			if pp, found, perr := s.m.pg.GetTaskProgramProfile(strconv.FormatInt(it.taskID, 10)); perr == nil && found && pp != nil {
				lang = pp.EffectiveReportLanguage()
				if strings.TrimSpace(pp.Platform) != "" {
					platformLabel = pp.Platform
				}
			}
			var msg string
			if lang == "en" {
				msg = fmt.Sprintf("[Report Recovery] Finding %s (%s) still has an empty report due to an earlier interruption. "+
					"Inspect evidence via get_finding_traffic and task trace, then call update_finding_report(finding_id=%d, report=<clean 8-section English Markdown starting at ## Executive Summary>, report_lang=\"en\") for platform=%s. "+
					"Do NOT include any scorecard table, internal markers (povverify:/root_cause_key), or retest boilerplate in the Markdown body.",
					it.severity, where, it.findingID, platformLabel)
			} else {
				msg = fmt.Sprintf("【报告补写】漏洞 %s（%s）的报告仍为空——上次撰写被中断（后端重启/会话崩溃）。"+
					"请通过 get_finding_traffic 核对已有证据与流量，调用 update_finding_report(finding_id=%d, report=<从 ## 漏洞概述 开始的 8 节干净中文 Markdown>, report_lang=\"zh\") 写完（目标平台=%s）；"+
					"正文禁止包含评分卡表、内部标记或复测记录模板。",
					it.severity, where, it.findingID, platformLabel)
			}
			triggered++
			log.Printf("[reporter] 补写空报告：finding #%d（node %d）", it.findingID, nodeID)
			// 公开版 StartTriggeredRun 无 findingNodeID 参数：finding 锚定已写在 message 里
			// （update_finding_report 只认 finding_id），触发式 reporter 按 finding_id 撰写即可。
			s.StartTriggeredRun("reporter", fmt.Sprintf("报告补写 · finding#%d", it.findingID), msg, it.taskID, false, "", "")
		}
		if len(items) < reportRecoverBatchSize {
			break
		}
	}
	if candidates > 0 {
		log.Printf("[reporter] 空报告巡检：候选 %d 条，本次唤起 %d 条", candidates, triggered)
	}
}
