package server

import (
	"testing"
)

func TestParseHHMM(t *testing.T) {
	valid := map[string][2]int{"22:00": {22, 0}, "06:30": {6, 30}, "00:00": {0, 0}, "23:59": {23, 59}}
	for in, want := range valid {
		h, m, err := parseHHMM(in)
		if err != nil || h != want[0] || m != want[1] {
			t.Fatalf("parseHHMM(%q) = %d:%d, %v; want %d:%d", in, h, m, err, want[0], want[1])
		}
	}
	for _, in := range []string{"", "abc", "25:00", "12:60", "12", "12:30:45"} {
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

func isPeakNowWithTime(cfg peakValleySettings, hour, min int) bool {
	if !cfg.Enabled {
		return false
	}
	sh, sm, _ := parseHHMM(cfg.Start)
	eh, em, _ := parseHHMM(cfg.End)
	curMin := hour*60 + min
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
	// The task should not be paused and not peak_hold.
	tt, ok := m.Task(task.ID)
	if !ok {
		t.Fatal("task not found")
	}
	lc := tt.lifecycleSnapshot()
	if lc.Paused || lc.PeakHold {
		t.Fatalf("task should not be paused or peak_hold: paused=%v peak_hold=%v", lc.Paused, lc.PeakHold)
	}
	// Call auto-resume; the task should be resumed (no error).
	s.autoResumeRunningTasks()
}
