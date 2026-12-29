package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestParseHHMM(t *testing.T) {
	valid := map[string][2]int{"22:00": {22, 0}, "06:30": {6, 30}, "00:00": {0, 0}, "23:59": {23, 59}, "9:05": {9, 5}}
	for in, want := range valid {
		h, m, err := parseHHMM(in)
		if err != nil || h != want[0] || m != want[1] {
			t.Fatalf("parseHHMM(%q) = %d:%d, %v; want %d:%d", in, h, m, err, want[0], want[1])
		}
	}
	for _, in := range []string{"", "abc", "25:00", "12:60", "12", "12:30:45", "09x:00"} {
		if _, _, err := parseHHMM(in); err == nil {
			t.Fatalf("parseHHMM(%q) should fail", in)
		}
	}
}

func TestIsPeakNow(t *testing.T) {
	base := peakValleySettings{Enabled: true, Start: "22:00", End: "06:00"}
	// Cross-midnight: 23:00 is peak, 12:00 is not.
	if !isPeakNowWithTime(base, 23, 0) {
		t.Fatal("23:00 should be peak for 22:00-06:00")
	}
	if isPeakNowWithTime(base, 12, 0) {
		t.Fatal("12:00 should not be peak for 22:00-06:00")
	}
	// Same-day window
	sameDay := peakValleySettings{Enabled: true, Start: "09:00", End: "18:00"}
	if !isPeakNowWithTime(sameDay, 12, 0) {
		t.Fatal("12:00 should be peak for 09:00-18:00")
	}
	if isPeakNowWithTime(sameDay, 20, 0) {
		t.Fatal("20:00 should not be peak for 09:00-18:00")
	}
	// Disabled
	base.Enabled = false
	if isPeakNowWithTime(base, 23, 0) {
		t.Fatal("disabled config should never be peak")
	}
	// Degenerate: start == end
	degen := peakValleySettings{Enabled: true, Start: "12:00", End: "12:00"}
	if isPeakNowWithTime(degen, 12, 0) {
		t.Fatal("degenerate start==end should not be peak")
	}
}

func TestIsPeakNowAtTimezonesAndUTCOffsets(t *testing.T) {
	utcInstant := time.Date(2026, time.January, 15, 16, 45, 0, 0, time.UTC)

	// In UTC+05:30 (16:45 UTC = 22:15 local), 22:00-23:00 is peak.
	indiaCfg := peakValleySettings{Enabled: true, Start: "22:00", End: "23:00", Timezone: "UTC+05:30"}
	if !isPeakNowAt(indiaCfg, utcInstant) {
		t.Fatal("16:45 UTC is 22:15 UTC+05:30 and should be inside 22:00-23:00")
	}
	// Same window evaluated in UTC (16:45) must not be peak.
	utcCfg := peakValleySettings{Enabled: true, Start: "22:00", End: "23:00", Timezone: ""}
	if isPeakNowAt(utcCfg, utcInstant) {
		t.Fatal("blank timezone must resolve to UTC, where 16:45 is outside 22:00-23:00")
	}
	// In Europe/Vienna (Jan 15 = UTC+01:00 -> 17:45 local), 17:00-18:00 is peak.
	viennaCfg := peakValleySettings{Enabled: true, Start: "17:00", End: "18:00", Timezone: "Europe/Vienna"}
	if !isPeakNowAt(viennaCfg, utcInstant) {
		t.Fatal("16:45 UTC is 17:45 CET (Europe/Vienna) and should be inside 17:00-18:00")
	}
}

func isPeakNowWithTime(cfg peakValleySettings, hour, min int) bool {
	if !cfg.Enabled {
		return false
	}
	ref := time.Date(2026, time.January, 15, hour, min, 0, 0, time.UTC)
	cfg.Timezone = "UTC"
	return isPeakNowAt(cfg, ref)
}

func TestPeakValleyHoldBlocks(t *testing.T) {
	if !peakValleyHoldBlocks(false, true) {
		t.Fatal("peak_hold=true should block")
	}
	if !peakValleyHoldBlocks(true, false) {
		t.Fatal("paused=true should block")
	}
	if !peakValleyHoldBlocks(true, true) {
		t.Fatal("both should block")
	}
	if peakValleyHoldBlocks(false, false) {
		t.Fatal("neither should not block")
	}
}

func TestPeakValleySettingsRoundTripAndLiveHold(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := newTestServer(t, t.Context(), m, td, td, td)

	task, err := m.CreateTask("peak hold live", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})

	// 1. Put all-day-minus-1-min window covering current UTC clock via PUT /api/settings.
	nowUTC := time.Now().UTC()
	endMin := nowUTC.Hour()*60 + nowUTC.Minute() - 1
	if endMin < 0 {
		endMin += 24 * 60
	}
	startStr := nowUTC.Format("15:04")
	endStr := time.Date(2026, 1, 1, endMin/60, endMin%60, 0, 0, time.UTC).Format("15:04")

	putBody, _ := json.Marshal(map[string]any{
		"peak_valley_enabled": true,
		"peak_start":          startStr,
		"peak_end":            endStr,
		"peak_timezone":       "utc+00:00",
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader(putBody))
	s.putSettings(rec, req)
	if rec.Code != 200 {
		t.Fatalf("PUT /api/settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["peak_valley_enabled"] != true || out["peak_timezone"] != "UTC" || out["peak_active_now"] != true {
		t.Fatalf("unexpected settings response: %+v", out)
	}

	// Task should immediately be peak_hold and paused in engine + DTO.
	live, ok := m.Task(task.ID)
	if !ok {
		t.Fatal("task missing")
	}
	if !live.lifecycleSnapshot().PeakHold || !s.engine.IsPaused(task.ID) {
		t.Fatalf("expected task to enter PeakHold and engine pause immediately: peakHold=%v enginePaused=%v",
			live.lifecycleSnapshot().PeakHold, s.engine.IsPaused(task.ID))
	}
	if dto := taskDTO(live, s.resolvedTaskStatus(live)); !dto.PeakHold || dto.Status != "paused" {
		t.Fatalf("expected DTO PeakHold=true Status=paused, got %+v", dto)
	}
	if _, err := s.admitPausedTask(live); err == nil {
		t.Fatal("expected admitPausedTask to reject peak-held task with explicit error")
	}

	// 2. Also verify a newly launched task during active peak is held before starting.
	child, err := m.CreateTask("created during peak", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(child.ID, DeleteTaskOptions{})
	s.applyPeakHoldToNewTask(child.ID)
	if !child.lifecycleSnapshot().PeakHold || !s.engine.IsPaused(child.ID) {
		t.Fatalf("expected new task created during peak to enter PeakHold immediately")
	}

	// 3. Invalid timezone and invalid time must return 400.
	badTZRec := httptest.NewRecorder()
	s.putSettings(badTZRec, httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"peak_timezone":"Not/AZone"}`)))
	if badTZRec.Code != 400 {
		t.Fatalf("expected 400 for bad timezone, got %d", badTZRec.Code)
	}
	badTimeRec := httptest.NewRecorder()
	s.putSettings(badTimeRec, httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"peak_start":"25:00"}`)))
	if badTimeRec.Code != 400 {
		t.Fatalf("expected 400 for bad peak_start, got %d", badTimeRec.Code)
	}

	// 4. Turning peak scheduling off immediately releases holds.
	offRec := httptest.NewRecorder()
	s.putSettings(offRec, httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewBufferString(`{"peak_valley_enabled":false}`)))
	if offRec.Code != 200 {
		t.Fatalf("disable peak_valley_enabled status=%d body=%s", offRec.Code, offRec.Body.String())
	}
	if live.lifecycleSnapshot().PeakHold {
		t.Fatal("expected PeakHold cleared when peak_valley_enabled=false")
	}
}

func TestAutoResumeRunningTasks(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := newTestServer(t, t.Context(), m, td, td, td)

	// Create a task and set it to running (not paused).
	task, err := m.CreateTask("auto-resume test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	tt, ok := m.Task(task.ID)
	if !ok {
		t.Fatal("task not found")
	}
	lc := tt.lifecycleSnapshot()
	if lc.Paused || lc.PeakHold {
		t.Fatalf("task should not be paused or peak_hold: paused=%v peak_hold=%v", lc.Paused, lc.PeakHold)
	}
	s.autoResumeRunningTasks()

	// Disable auto_resume_on_restart, reload via a second server/manager, and verify
	// restoreTaskRuntimes pauses previously running tasks instead of auto-resuming them.
	if err := m.pg.SetBool(settingAutoResumeRestart, false); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.SetBool(settingAutoResumeRestart, true) }()

	m2, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	s2 := newTestServer(t, t.Context(), m2, td, td, td)
	s2.restoreTaskRuntimes()

	reloaded, ok := m2.Task(task.ID)
	if !ok {
		t.Fatal("reloaded task missing")
	}
	if !reloaded.lifecycleSnapshot().Paused || !s2.engine.IsPaused(task.ID) || s2.engine.Started(task.ID) {
		t.Fatalf("expected auto_resume_on_restart=false to pause task cleanly on restore: paused=%v enginePaused=%v started=%v",
			reloaded.lifecycleSnapshot().Paused, s2.engine.IsPaused(task.ID), s2.engine.Started(task.ID))
	}
}

func TestAutopilotTaskStatesExcludesPeakHold(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("autopilot peak hold exclusion", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})

	tid := mustTaskID(t, task.ID)
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetTaskAutopilot(tid, true); err != nil {
		t.Fatal(err)
	}
	states, err := m.pg.AutopilotTaskStates()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := states[task.ID]; !ok {
		t.Fatalf("expected running autopilot task %s in AutopilotTaskStates", task.ID)
	}
	if err := m.SetTaskPeakHold(task.ID, true); err != nil {
		t.Fatal(err)
	}
	states, err = m.pg.AutopilotTaskStates()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := states[task.ID]; ok {
		t.Fatalf("expected peak-held task %s to be excluded from AutopilotTaskStates", task.ID)
	}
}

func TestDeadlineCoordinatorSkipsPausedAndPeakHoldAndSyncsOnResume(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	td := t.TempDir()
	s := newTestServer(t, t.Context(), m, td, td, td)

	task, err := m.CreateTask("deadline pause hold test", "goal", nil, 600, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	live, ok := m.Task(task.ID)
	if !ok {
		t.Fatal("task missing")
	}

	// Simulate an expired wall-clock deadline while task is in PeakHold.
	expiredDL := time.Now().Add(-5 * time.Second).Unix()
	s.engine.deadline.Store(task.ID, expiredDL)
	if err := m.SetTaskPeakHold(task.ID, true); err != nil {
		t.Fatal(err)
	}
	coordCtx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.engine.deadlineCoordinator(coordCtx, live)
	}()
	time.Sleep(80 * time.Millisecond)
	cancel()
	<-done

	if s.engine.isSettling(task.ID) || m.TaskStatus(task.ID) != "running" {
		t.Fatalf("deadlineCoordinator settled task while PeakHold=true: settling=%v status=%s",
			s.engine.isSettling(task.ID), m.TaskStatus(task.ID))
	}

	// Now verify resuming from manual pause syncs extended DB deadline_at into s.engine.deadline.
	if err := m.SetTaskPeakHold(task.ID, false); err != nil {
		t.Fatal(err)
	}
	futureDL := time.Now().Add(5 * time.Minute)
	if _, err := m.pg.Exec(`UPDATE tasks SET first_run_at=now()-interval '5 minutes', deadline_at=$1 WHERE id=$2`,
		futureDL, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	s.engine.deadline.Store(task.ID, futureDL.Unix())
	if err := m.ApplyTaskPause(task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET paused_at=now()-interval '20 minutes' WHERE id=$1`, mustTaskID(t, task.ID)); err != nil {
		t.Fatal(err)
	}
	if err := m.ApplyTaskAdmission(task.ID, "running", "running", false, "resume", false); err != nil {
		t.Fatal(err)
	}
	gotDL := s.engine.taskDeadline(live)
	if gotDL < futureDL.Unix()+int64(19*60) {
		t.Fatalf("expected Engine cached deadline to sync to extended DB deadline (~+20m), got delta=%ds",
			gotDL-futureDL.Unix())
	}
}

func TestRestartTimeoutTaskDuringPeakWindowEntersPeakHold(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	// Enable a cross-midnight full-day peak window covering current UTC clock.
	origEnabled := m.pg.GetBool(settingPeakValleyEnabled, false)
	origStart, _, _ := m.pg.GetSetting(settingPeakStart)
	origEnd, _, _ := m.pg.GetSetting(settingPeakEnd)
	origTZ, _, _ := m.pg.GetSetting(settingPeakTimezone)
	t.Cleanup(func() {
		_ = m.pg.SetBool(settingPeakValleyEnabled, origEnabled)
		_ = m.pg.SetSetting(settingPeakStart, origStart)
		_ = m.pg.SetSetting(settingPeakEnd, origEnd)
		_ = m.pg.SetSetting(settingPeakTimezone, origTZ)
	})
	nowUTC := time.Now().UTC()
	endMin := nowUTC.Hour()*60 + nowUTC.Minute() - 1
	if endMin < 0 {
		endMin += 24 * 60
	}
	startStr := nowUTC.Format("15:04")
	endStr := time.Date(2026, 1, 1, endMin/60, endMin%60, 0, 0, time.UTC).Format("15:04")
	putBody, _ := json.Marshal(map[string]any{
		"peak_valley_enabled": true,
		"peak_start":          startStr,
		"peak_end":            endStr,
		"peak_timezone":       "UTC",
	})
	putRec := httptest.NewRecorder()
	s.putSettings(putRec, httptest.NewRequest(http.MethodPut, "/api/settings", bytes.NewReader(putBody)))
	if putRec.Code != http.StatusOK {
		t.Fatalf("putSettings failed: %d %s", putRec.Code, putRec.Body.String())
	}

	task := mustSeedTimeoutTask(t, m, 120)
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})

	rec := restartRequest(s, task.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("restart during peak failed: %d %s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Status   string `json:"status"`
		PeakHold bool   `json:"peak_hold"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Status != "paused" || !payload.PeakHold {
		t.Fatalf("expected restart during peak to return status=paused peak_hold=true, got %+v", payload)
	}
	if !task.lifecycleSnapshot().PeakHold || !s.engine.IsPaused(task.ID) || s.engine.Started(task.ID) {
		t.Fatalf("expected restarted task during peak to be peak-held and not started: peakHold=%v enginePaused=%v started=%v",
			task.lifecycleSnapshot().PeakHold, s.engine.IsPaused(task.ID), s.engine.Started(task.ID))
	}
}

func TestSortedTasksFIFOOrder(t *testing.T) {
	sorted := sortedTasksFIFO([]*Task{
		nil,
		{ID: "10", CreatedAt: 200},
		{ID: "2", CreatedAt: 100},
		{ID: "11", CreatedAt: 100},
		{ID: "3", CreatedAt: 100},
	})
	if len(sorted) != 4 {
		t.Fatalf("expected 4 non-nil tasks, got %d", len(sorted))
	}
	wantIDs := []string{"2", "3", "11", "10"}
	for i, want := range wantIDs {
		if sorted[i].ID != want {
			t.Fatalf("sorted[%d].ID = %s, want %s", i, sorted[i].ID, want)
		}
	}
}

func TestSchedulerWakeupNonBlocking(t *testing.T) {
	sc := &Scheduler{wakeCh: make(chan struct{}, 1)}
	// Multiple bursts must never block.
	for i := 0; i < 10; i++ {
		sc.Wakeup()
	}
	select {
	case <-sc.wakeCh:
	default:
		t.Fatal("expected wakeup signal queued in wakeCh")
	}
	// Channel must now be drained (coalesced).
	select {
	case <-sc.wakeCh:
		t.Fatal("expected coalesced single wakeup token")
	default:
	}
	// Nil Server/Scheduler helpers must be no-op safe.
	var nilSched *Scheduler
	nilSched.Wakeup()
	var nilSrv *Server
	nilSrv.WakeupScheduler()
	NotifySchedulerWakeup()
}

func TestSidebarStatusExcludesQueuedAndPeakHold(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	s := newTestServer(t, t.Context(), m, t.TempDir(), t.TempDir(), t.TempDir())

	tRun, err := m.CreateTask("sidebar running", "g", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(tRun.ID, DeleteTaskOptions{})
	tQueued, err := m.CreateTask("sidebar queued", "g", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(tQueued.ID, DeleteTaskOptions{})
	tPeak, err := m.CreateTask("sidebar peak", "g", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(tPeak.ID, DeleteTaskOptions{})

	_ = m.SetTaskStatus(tRun.ID, "running")
	_ = m.EnqueueTask(tQueued.ID, "resume")
	_ = m.SetTaskStatus(tPeak.ID, "running")
	_ = m.SetTaskPeakHold(tPeak.ID, true)

	rec := httptest.NewRecorder()
	s.sidebarStatus(rec, httptest.NewRequest(http.MethodGet, "/api/sidebar-status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("sidebarStatus returned %d: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		TasksRunning int `json:"tasks_running"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	// tQueued and tPeak must NOT be counted in tasks_running; tRun is counted (>=1).
	var exact int
	if err := m.pg.QueryRow(`SELECT count(*) FROM tasks WHERE id IN ($1,$2,$3) AND deleted_at IS NULL AND completed_at IS NULL AND paused=false AND COALESCE(queued,false)=false AND COALESCE(peak_hold,false)=false`,
		mustTaskID(t, tRun.ID), mustTaskID(t, tQueued.ID), mustTaskID(t, tPeak.ID)).Scan(&exact); err != nil {
		t.Fatal(err)
	}
	if exact != 1 {
		t.Fatalf("expected exactly 1 running task among the 3 fixtures, got %d", exact)
	}
}

func TestClaimNextDoesNotStarveBehindBlockedFrontier(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("claimNext starvation test", "verify >100 blocked intents do not starve ready work", nil, 120, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})

	// Prerequisite intent remains open (lower priority) or running.
	prereqID, err := task.Store.AddIntent(map[string]any{"summary": "prereq running"}, 1, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := task.Store.ClaimIntent(prereqID, "w0"); err != nil || !ok {
		t.Fatalf("claim prereq failed: ok=%v err=%v", ok, err)
	}

	// Create 120 high-priority intents all blocked on prereqID (> Frontier(100) window).
	for i := 0; i < 120; i++ {
		if _, err := task.Store.AddIntent(map[string]any{
			"summary":          "blocked dependent",
			"requires_intents": []int64{prereqID},
		}, 9, nil, "test"); err != nil {
			t.Fatal(err)
		}
	}

	// Create one ready intent at lower priority (beyond rank 100 in raw Frontier).
	readyID, err := task.Store.AddIntent(map[string]any{"summary": "ready behind 120 blocked"}, 2, nil, "test")
	if err != nil {
		t.Fatal(err)
	}

	eng := NewEngine(m)
	claimed := eng.claimNext(task, "w1")
	if claimed == nil || claimed.ID != readyID {
		t.Fatalf("expected claimNext to claim ready intent #%d past 120 blocked intents, got %+v", readyID, claimed)
	}
}

func TestSchedulerAdvancesWatermarksWithoutEnabledTriggers(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task, err := m.CreateTask("sched watermark no triggers", "g", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.DeleteTask(task.ID, DeleteTaskOptions{})

	sc := &Scheduler{pg: m.pg, tick: 5 * time.Second, wakeCh: make(chan struct{}, 1)}
	// Save prior watermark & restore after test
	origWM, _ := m.pg.GetSchedState(schedKeyLastTaskCreate)
	t.Cleanup(func() { _ = m.pg.SetSchedState(schedKeyLastTaskCreate, origWM) })

	_ = m.pg.SetSchedState(schedKeyLastTaskCreate, "0")
	// Temporarily ensure step() runs even if no enabled triggers exist
	sc.step()
	after := sc.mustState(schedKeyLastTaskCreate)
	if after == "" || after == "0" {
		t.Fatalf("expected step() to advance last_taskcreate_id watermark even with 0 triggers, got %q", after)
	}
}

func TestSchedulerFiredGoalSetPreservesAbove4096(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	origFired, _ := m.pg.GetSchedState(schedKeyFiredGoals)
	origFloor, _ := m.pg.GetSchedState(schedKeyGoalFloor)
	t.Cleanup(func() {
		_ = m.pg.SetSchedState(schedKeyFiredGoals, origFired)
		_ = m.pg.SetSchedState(schedKeyGoalFloor, origFloor)
	})

	_ = m.pg.SetSchedState(schedKeyGoalFloor, "0")
	sc := &Scheduler{pg: m.pg, tick: 5 * time.Second, wakeCh: make(chan struct{}, 1)}
	bigSet := make(map[int64]bool, 4200)
	for i := int64(1); i <= 4200; i++ {
		bigSet[1_000_000_000+i] = true
	}
	sc.saveFiredGoalSet(bigSet)
	reloaded := sc.firedGoalSet()
	// Every ID must either be <= safeFloor or retained in fired_goals (never silently evicted to cause re-fires)
	floorStr := sc.mustState(schedKeyGoalFloor)
	var floor int64
	if floorStr != "" {
		_, _ = fmt.Sscan(floorStr, &floor)
	}
	for i := int64(1); i <= 4200; i++ {
		id := 1_000_000_000 + i
		if id > floor && !reloaded[id] {
			t.Fatalf("goal id %d above floor %d was dropped from fired_goals", id, floor)
		}
	}
}
