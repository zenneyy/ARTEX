package db

import (
	"testing"
	"time"
)

// v0.9.90 backport: pausing must accumulate paused_total_seconds; the minute
// budget subtracts it so a long pause does not consume the task's runtime budget.
func TestSetPausedAccumulatesPausedSeconds(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	task, err := d.CreateTask("pause budget", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	if err := d.SetPaused(task.ID, false); err != nil {
		t.Fatal(err)
	}
	var secs int64
	if err := d.QueryRow(`SELECT paused_total_seconds FROM tasks WHERE id=$1`, task.ID).Scan(&secs); err != nil {
		t.Fatal(err)
	}
	if secs < 1 || secs > 10 {
		t.Fatalf("paused_total_seconds=%d, want 1..10", secs)
	}
}

func TestSetPeakHoldExtendsDeadlineAndRespectsPauseOverlap(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("peak hold budget", "goal", nil, 600, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	oldDeadline := time.Now().Add(5 * time.Minute)
	if _, err := d.Exec(`UPDATE tasks SET status='running', first_run_at=now()-interval '5 minutes', deadline_at=$1 WHERE id=$2`,
		oldDeadline, task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPeakHold(task.ID, true); err != nil {
		t.Fatal(err)
	}
	// Peak hold started 20 minutes ago; user manually paused 5 minutes ago -> 15m unique peak hold + 5m user pause.
	if _, err := d.Exec(`UPDATE tasks SET peak_hold_at=now()-interval '20 minutes', paused=true, paused_at=now()-interval '5 minutes' WHERE id=$1`,
		task.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.SetPeakHold(task.ID, false); err != nil {
		t.Fatal(err)
	}
	var secs int64
	var dlAfterPeak time.Time
	var hold bool
	if err := d.QueryRow(`SELECT peak_hold, paused_total_seconds, deadline_at FROM tasks WHERE id=$1`, task.ID).
		Scan(&hold, &secs, &dlAfterPeak); err != nil {
		t.Fatal(err)
	}
	if hold {
		t.Fatal("expected peak_hold=false")
	}
	if secs < 14*60 || secs > 16*60 {
		t.Fatalf("after peak release paused_total_seconds=%d, want ~900 (15m unique before paused_at)", secs)
	}
	if delta := dlAfterPeak.Sub(oldDeadline); delta < 14*time.Minute || delta > 16*time.Minute {
		t.Fatalf("deadline extended by %v on peak release, want ~15m", delta)
	}
	if err := d.SetPaused(task.ID, false); err != nil {
		t.Fatal(err)
	}
	var dlFinal time.Time
	if err := d.QueryRow(`SELECT paused_total_seconds, deadline_at FROM tasks WHERE id=$1`, task.ID).
		Scan(&secs, &dlFinal); err != nil {
		t.Fatal(err)
	}
	if secs < 19*60 || secs > 21*60 {
		t.Fatalf("final paused_total_seconds=%d, want ~1200 (20m total without overlap double-count)", secs)
	}
	if delta := dlFinal.Sub(oldDeadline); delta < 19*time.Minute || delta > 21*time.Minute {
		t.Fatalf("final deadline extended by %v, want ~20m", delta)
	}
}
