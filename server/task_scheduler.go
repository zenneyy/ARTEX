package server

// 峰谷价调度与重启自动恢复（#99）。
//
// 两个功能共用一个调度 goroutine：
//   1. peak_valley_enabled=true 时，在高峰时段自动暂停所有非用户暂停的运行中/待启动
//      任务（写 peak_hold=true），退出高峰时自动恢复（清 peak_hold）。
//   2. auto_resume_on_restart=true 时，服务启动后自动恢复之前处于 running
//      状态的任务；关闭时在重启后将其保持暂停直到人工恢复。

import (
	"context"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

const (
	peakValleyTickInterval   = 5 * time.Minute
	settingPeakValleyEnabled = "peak_valley_enabled"
	settingPeakStart         = "peak_start"
	settingPeakEnd           = "peak_end"
	settingPeakTimezone      = "peak_timezone"
	settingAutoResumeRestart = "auto_resume_on_restart"
)

// peakValleySettings holds the current peak-valley configuration.
type peakValleySettings struct {
	Enabled  bool
	Start    string // "HH:MM"
	End      string // "HH:MM"
	Timezone string // Canonical UTC/offset/IANA name or "Local"; default "UTC"
}

func (s *Server) loadPeakValleySettings() peakValleySettings {
	out := peakValleySettings{
		Enabled:  false,
		Start:    "22:00",
		End:      "06:00",
		Timezone: "UTC",
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out
	}
	out.Enabled = s.m.pg.GetBool(settingPeakValleyEnabled, false)
	if v, ok, _ := s.m.pg.GetSetting(settingPeakStart); ok && strings.TrimSpace(v) != "" {
		if norm, err := normalizeHHMM(v); err == nil {
			out.Start = norm
		} else {
			out.Start = strings.TrimSpace(v)
		}
	}
	if v, ok, _ := s.m.pg.GetSetting(settingPeakEnd); ok && strings.TrimSpace(v) != "" {
		if norm, err := normalizeHHMM(v); err == nil {
			out.End = norm
		} else {
			out.End = strings.TrimSpace(v)
		}
	}
	if v, ok, _ := s.m.pg.GetSetting(settingPeakTimezone); ok && strings.TrimSpace(v) != "" {
		if canon, _, err := db.ResolveTimezone(v); err == nil && canon != "" {
			out.Timezone = canon
		} else {
			out.Timezone = strings.TrimSpace(v)
		}
	}
	return out
}

// autoResumeRestart reports whether running tasks should be auto-resumed on
// restart. Default true (autonomous operation is the platform's core value).
func (s *Server) autoResumeRestart() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return true
	}
	return s.m.pg.GetBool(settingAutoResumeRestart, true)
}

// parseHHMM parses "HH:MM" into hours and minutes.
func parseHHMM(s string) (int, int, error) {
	s = strings.TrimSpace(s)
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 || len(parts[0]) == 0 || len(parts[0]) > 2 || len(parts[1]) != 2 {
		return 0, 0, fmt.Errorf("invalid time format %q (want HH:MM)", s)
	}
	h, err := strconv.Atoi(parts[0])
	if err != nil || h < 0 || h > 23 {
		return 0, 0, fmt.Errorf("invalid hour in %q", s)
	}
	m, err := strconv.Atoi(parts[1])
	if err != nil || m < 0 || m > 59 {
		return 0, 0, fmt.Errorf("invalid minute in %q", s)
	}
	return h, m, nil
}

func normalizeHHMM(s string) (string, error) {
	h, m, err := parseHHMM(s)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%02d:%02d", h, m), nil
}

// resolvePeakLocation resolves cfg.Timezone via db.ResolveTimezone, falling back to time.UTC.
func resolvePeakLocation(tz string) (string, *time.Location) {
	canon, loc, err := db.ResolveTimezone(tz)
	if err != nil || loc == nil {
		return "UTC", time.UTC
	}
	if canon == "" {
		return "UTC", time.UTC
	}
	return canon, loc
}

// isPeakNowAt evaluates whether instant now falls inside [start, end) in cfg's timezone.
func isPeakNowAt(cfg peakValleySettings, now time.Time) bool {
	if !cfg.Enabled {
		return false
	}
	sh, sm, err := parseHHMM(cfg.Start)
	if err != nil {
		return false
	}
	eh, em, err := parseHHMM(cfg.End)
	if err != nil {
		return false
	}
	_, loc := resolvePeakLocation(cfg.Timezone)
	localNow := now.In(loc)
	curMin := localNow.Hour()*60 + localNow.Minute()
	startMin := sh*60 + sm
	endMin := eh*60 + em
	if startMin == endMin {
		return false
	}
	if startMin < endMin {
		return curMin >= startMin && curMin < endMin
	}
	return curMin >= startMin || curMin < endMin
}

// isPeakNow returns true when the current time in the configured timezone falls
// within the peak window [start, end). Handles cross-midnight windows.
func isPeakNow(cfg peakValleySettings) bool {
	return isPeakNowAt(cfg, time.Now())
}

func (s *Server) isPeakWindowActive() bool {
	return isPeakNow(s.loadPeakValleySettings())
}

// startPeakValleyScheduler runs a background goroutine that checks the peak
// window and pauses/resumes tasks accordingly. It executes an initial pass
// synchronously before returning so peak holds (or stale hold releases) are
// active immediately at boot before concurrency reconciliation starts.
func (s *Server) startPeakValleyScheduler(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.peakValleyTick()
	s.goBackground(func() {
		ticker := time.NewTicker(peakValleyTickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.peakValleyTick()
			}
		}
	})
}

func sortedTasksFIFO(tasks []*Task) []*Task {
	out := make([]*Task, 0, len(tasks))
	for _, t := range tasks {
		if t != nil {
			out = append(out, t)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].CreatedAt != out[j].CreatedAt {
			return out[i].CreatedAt < out[j].CreatedAt
		}
		li, lErr := strconv.ParseInt(out[i].ID, 10, 64)
		ri, rErr := strconv.ParseInt(out[j].ID, 10, 64)
		if lErr == nil && rErr == nil && li != ri {
			return li < ri
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// peakValleyTick runs one scheduling pass.
func (s *Server) peakValleyTick() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	cfg := s.loadPeakValleySettings()
	if !cfg.Enabled {
		s.releaseAllPeakHolds()
		return
	}
	if isPeakNow(cfg) {
		s.applyPeakHold()
	} else {
		s.releasePeakHold()
	}
}

func (s *Server) applyPeakHold() {
	if s == nil || s.m == nil {
		return
	}
	heldAny := false
	for _, t := range sortedTasksFIFO(s.m.List()) {
		if s.engine != nil && s.engine.IsDeleting(t.ID) {
			continue
		}
		lc := t.lifecycleSnapshot()
		if isTerminalStatus(lc.Status) || lc.Paused || lc.PeakHold {
			continue
		}
		if lc.Status != "running" && lc.Status != "created" && !lc.Queued {
			continue
		}
		if err := s.m.SetTaskPeakHold(t.ID, true); err != nil {
			log.Printf("[peak-valley] task %s peak_hold 写入失败: %v", t.ID, err)
			continue
		}
		heldAny = true
		if s.engine != nil {
			s.engine.Pause(t.ID, agent.AbortPausedByPeakHold)
		}
		log.Printf("[peak-valley] task %s 已因高峰价暂停", t.ID)
	}
	if heldAny && s.engine != nil {
		s.reconcileConcurrency()
	}
}

func (s *Server) releasePeakHoldWithReason(reason string) {
	if s == nil || s.m == nil {
		return
	}
	releasedAny := false
	for _, t := range sortedTasksFIFO(s.m.List()) {
		if s.engine != nil && s.engine.IsDeleting(t.ID) {
			continue
		}
		lc := t.lifecycleSnapshot()
		if !lc.PeakHold {
			continue
		}
		if err := s.m.SetTaskPeakHold(t.ID, false); err != nil {
			log.Printf("[peak-valley] task %s peak_hold 释放失败: %v", t.ID, err)
			continue
		}
		releasedAny = true
		if !lc.Paused && !lc.Queued && !isTerminalStatus(lc.Status) && s.engine != nil {
			mode := s.resumeAdmissionMode(t)
			if _, err := s.admitTask(t, mode); err != nil {
				log.Printf("[peak-valley] task %s %s 恢复准入失败: %v", t.ID, reason, err)
			} else {
				log.Printf("[peak-valley] task %s %s", t.ID, reason)
			}
		}
	}
	if releasedAny && s.engine != nil {
		s.reconcileConcurrency()
	}
}

func (s *Server) releasePeakHold() {
	s.releasePeakHoldWithReason("已因高峰价结束恢复")
}

func (s *Server) releaseAllPeakHolds() {
	s.releasePeakHoldWithReason("功能已关闭，释放 peak_hold 并恢复")
}

// applyPeakHoldToNewTask marks a newly created task with peak_hold if the
// current time is in the peak window.
func (s *Server) applyPeakHoldToNewTask(taskID string) {
	if s == nil || s.m == nil {
		return
	}
	cfg := s.loadPeakValleySettings()
	if !cfg.Enabled || !isPeakNow(cfg) {
		return
	}
	if err := s.m.SetTaskPeakHold(taskID, true); err != nil {
		log.Printf("[peak-valley] 新任务 %s peak_hold 写入失败: %v", taskID, err)
		return
	}
	if s.engine != nil {
		s.engine.Pause(taskID, agent.AbortPausedByPeakHold)
	}
	log.Printf("[peak-valley] 新任务 %s 在高峰期创建，已标记 peak_hold 并暂停执行", taskID)
}

// autoResumeRunningTasks resumes tasks that were running before the server
// went down (or pauses them when auto_resume_on_restart=false).
func (s *Server) autoResumeRunningTasks() {
	if s == nil || s.m == nil {
		return
	}
	if !s.autoResumeRestart() {
		log.Printf("[engine] auto_resume_on_restart=false，跳过运行中任务自动恢复")
		return
	}
	if s.isPeakWindowActive() {
		s.applyPeakHold()
		return
	}
	resumed := 0
	for _, t := range sortedTasksFIFO(s.m.List()) {
		if s.engine != nil && s.engine.IsDeleting(t.ID) {
			continue
		}
		lc := t.lifecycleSnapshot()
		if lc.Status != "running" || lc.Paused || lc.PeakHold || lc.Queued {
			continue
		}
		if s.engine != nil {
			queued, err := s.admitTask(t, s.resumeAdmissionMode(t))
			if err != nil {
				log.Printf("[engine] task %s 重启后准入失败: %v", t.ID, err)
				continue
			}
			if queued {
				log.Printf("[engine] task %s 重启后进入并发排队", t.ID)
				continue
			}
		}
		resumed++
		log.Printf("[engine] task %s 重启后自动恢复", t.ID)
	}
	if resumed > 0 {
		log.Printf("[engine] 共恢复 %d 个运行中任务", resumed)
	}
}

// peakSettingStr reads a string setting with a default fallback.
func (s *Server) peakSettingStr(key, def string) string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return def
	}
	if v, ok, _ := s.m.pg.GetSetting(key); ok && v != "" {
		return v
	}
	return def
}

// peakValleyHoldBlocks reports whether the task should be paused due to
// user pause or peak-valley hold.
func peakValleyHoldBlocks(paused, peakHold bool) bool {
	return paused || peakHold
}
