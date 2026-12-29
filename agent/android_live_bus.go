package agent

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AndroidLiveEvent represents a structured, learning-annotated real-time event emitted
// during Android AVD setup, APK static/dynamic analysis, Frida hooking, UI crawling,
// IPC fuzzing, or Play Store installation.
type AndroidLiveEvent struct {
	ID            int64          `json:"id"`
	Timestamp     int64          `json:"ts"`
	TaskID        int64          `json:"task_id"`
	Kind          string         `json:"kind"` // action_event | frida_event | logcat_line | surface_update
	Phase         string         `json:"phase"`
	Title         string         `json:"title"`
	What          string         `json:"what"`
	WhyLearnNote  string         `json:"why_learn_note,omitempty"`
	CWE           string         `json:"cwe,omitempty"`
	Command       string         `json:"command,omitempty"`
	FridaSnippet  string         `json:"frida_snippet,omitempty"`
	Status        string         `json:"status"` // info | success | blocked | vuln_signal | crash | adapted
	OutputSnippet string         `json:"output_snippet,omitempty"`
	Package       string         `json:"package,omitempty"`
	Component     string         `json:"component,omitempty"`
	TouchX        int            `json:"touch_x,omitempty"`
	TouchY        int            `json:"touch_y,omitempty"`
	FrameThumbB64 string         `json:"frame_thumb_b64,omitempty"`
	Meta          map[string]any `json:"meta,omitempty"`
}

// AndroidSurfaceSnapshot holds the latest discovered APK attack surface for the
// interactive Live Android Playground tab.
type AndroidSurfaceSnapshot struct {
	TaskID             int64            `json:"task_id"`
	Package            string           `json:"package"`
	VersionName        string           `json:"version_name,omitempty"`
	Framework          string           `json:"framework,omitempty"`
	APKPath            string           `json:"apk_path,omitempty"`
	ExportedComponents []map[string]any `json:"exported_components,omitempty"`
	DeepLinks          []string         `json:"deep_links,omitempty"`
	JNIBinaries        []map[string]any `json:"jni_binaries,omitempty"`
	StorageFiles       []string         `json:"storage_files,omitempty"`
	IntentPoCs         []string         `json:"intent_pocs,omitempty"`
	UpdatedAt          int64            `json:"updated_at"`
}

const androidLiveRingCap = 500

type androidLiveSubscriber struct {
	taskID int64 // 0 = all tasks
	ch     chan AndroidLiveEvent
}

type androidLiveBus struct {
	mu       sync.RWMutex
	seq      atomic.Int64
	events   []AndroidLiveEvent
	subs     map[int64]*androidLiveSubscriber
	subSeq   atomic.Int64
	surfaces map[int64]*AndroidSurfaceSnapshot
}

var globalAndroidLiveBus = &androidLiveBus{
	events:   make([]AndroidLiveEvent, 0, 128),
	subs:     make(map[int64]*androidLiveSubscriber),
	surfaces: make(map[int64]*AndroidSurfaceSnapshot),
}

func cloneAnyMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	cp := make(map[string]any, len(m))
	for k, v := range m {
		cp[k] = v
	}
	return cp
}

func cloneAnyMapSlice(src []map[string]any) []map[string]any {
	if src == nil {
		return nil
	}
	out := make([]map[string]any, len(src))
	for i, m := range src {
		out[i] = cloneAnyMap(m)
	}
	return out
}

func cloneAndroidSurfaceSnapshot(s *AndroidSurfaceSnapshot) *AndroidSurfaceSnapshot {
	if s == nil {
		return nil
	}
	cp := *s
	cp.ExportedComponents = cloneAnyMapSlice(s.ExportedComponents)
	if s.DeepLinks != nil {
		cp.DeepLinks = append([]string(nil), s.DeepLinks...)
	}
	cp.JNIBinaries = cloneAnyMapSlice(s.JNIBinaries)
	if s.StorageFiles != nil {
		cp.StorageFiles = append([]string(nil), s.StorageFiles...)
	}
	if s.IntentPoCs != nil {
		cp.IntentPoCs = append([]string(nil), s.IntentPoCs...)
	}
	return &cp
}

// PublishAndroidLiveEvent appends an annotated Android testing event to the ring buffer
// and fans it out non-blockingly to connected Live Console WebSocket subscribers.
func PublishAndroidLiveEvent(ev AndroidLiveEvent) AndroidLiveEvent {
	ev.ID = globalAndroidLiveBus.seq.Add(1)
	if ev.Timestamp == 0 {
		ev.Timestamp = time.Now().Unix()
	}
	if strings.TrimSpace(ev.Kind) == "" {
		ev.Kind = "action_event"
	}
	if strings.TrimSpace(ev.Status) == "" {
		ev.Status = "info"
	}
	if len(ev.OutputSnippet) > 4000 {
		ev.OutputSnippet = truncateUTF8Bytes(ev.OutputSnippet, 4000) + "\n...[truncated]"
	}
	ev.Meta = cloneAnyMap(ev.Meta)

	globalAndroidLiveBus.mu.Lock()
	if len(globalAndroidLiveBus.events) >= androidLiveRingCap {
		copy(globalAndroidLiveBus.events, globalAndroidLiveBus.events[1:])
		globalAndroidLiveBus.events[len(globalAndroidLiveBus.events)-1] = ev
	} else {
		globalAndroidLiveBus.events = append(globalAndroidLiveBus.events, ev)
	}
	targets := make([]*androidLiveSubscriber, 0, len(globalAndroidLiveBus.subs))
	for _, sub := range globalAndroidLiveBus.subs {
		if sub.taskID == 0 || ev.TaskID == 0 || sub.taskID == ev.TaskID {
			targets = append(targets, sub)
		}
	}
	globalAndroidLiveBus.mu.Unlock()

	for _, sub := range targets {
		select {
		case sub.ch <- ev:
		default:
			// Slow consumer: drop oldest queued item so live screen/timeline never blocks agent tools.
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- ev:
			default:
			}
		}
	}
	return ev
}

// ListAndroidLiveEvents returns recent AndroidLiveEvent entries filtered by optional taskID.
func ListAndroidLiveEvents(taskID int64, limit int) []AndroidLiveEvent {
	if limit <= 0 || limit > androidLiveRingCap {
		limit = 200
	}
	globalAndroidLiveBus.mu.RLock()
	defer globalAndroidLiveBus.mu.RUnlock()
	out := make([]AndroidLiveEvent, 0, min(limit, len(globalAndroidLiveBus.events)))
	for i := len(globalAndroidLiveBus.events) - 1; i >= 0 && len(out) < limit; i-- {
		ev := globalAndroidLiveBus.events[i]
		if taskID > 0 && ev.TaskID != taskID {
			continue
		}
		ev.Meta = cloneAnyMap(ev.Meta)
		out = append(out, ev)
	}
	// Reverse to chronological order
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// SubscribeAndroidLive registers a live WebSocket/stream subscriber and returns (ch, unsubscribe).
func SubscribeAndroidLive(taskID int64) (<-chan AndroidLiveEvent, func()) {
	id := globalAndroidLiveBus.subSeq.Add(1)
	sub := &androidLiveSubscriber{
		taskID: taskID,
		ch:     make(chan AndroidLiveEvent, 64),
	}
	globalAndroidLiveBus.mu.Lock()
	globalAndroidLiveBus.subs[id] = sub
	globalAndroidLiveBus.mu.Unlock()
	unsub := func() {
		globalAndroidLiveBus.mu.Lock()
		delete(globalAndroidLiveBus.subs, id)
		globalAndroidLiveBus.mu.Unlock()
	}
	return sub.ch, unsub
}

// RecordAndroidSurfaceSnapshot stores the latest parsed APK attack surface and notifies live UIs.
func RecordAndroidSurfaceSnapshot(taskID int64, snap AndroidSurfaceSnapshot) {
	snap.TaskID = taskID
	snap.UpdatedAt = time.Now().Unix()
	stored := cloneAndroidSurfaceSnapshot(&snap)
	globalAndroidLiveBus.mu.Lock()
	globalAndroidLiveBus.surfaces[taskID] = stored
	globalAndroidLiveBus.surfaces[0] = cloneAndroidSurfaceSnapshot(stored)
	globalAndroidLiveBus.mu.Unlock()

	PublishAndroidLiveEvent(AndroidLiveEvent{
		TaskID:       taskID,
		Kind:         "surface_update",
		Phase:        "Triage",
		Title:        fmt.Sprintf("Attack surface indexed for %s", stored.Package),
		What:         fmt.Sprintf("Indexed %d exported components, %d deep links, and %d native JNI libraries (%s).", len(stored.ExportedComponents), len(stored.DeepLinks), len(stored.JNIBinaries), stored.Framework),
		WhyLearnNote: "Exported Android components (Activities, Services, BroadcastReceivers, ContentProviders) and custom URI schemes without signature permissions are directly reachable by any untrusted local app or malicious web link.",
		CWE:          "CWE-926",
		Status:       "success",
		Package:      stored.Package,
	})
}

// GetAndroidSurfaceSnapshot retrieves the latest APK surface snapshot for a task (or global fallback).
func GetAndroidSurfaceSnapshot(taskID int64) *AndroidSurfaceSnapshot {
	globalAndroidLiveBus.mu.RLock()
	defer globalAndroidLiveBus.mu.RUnlock()
	if s, ok := globalAndroidLiveBus.surfaces[taskID]; ok && s != nil {
		return cloneAndroidSurfaceSnapshot(s)
	}
	if taskID > 0 {
		if s, ok := globalAndroidLiveBus.surfaces[0]; ok && s != nil && (s.TaskID == 0 || s.TaskID == taskID) {
			return cloneAndroidSurfaceSnapshot(s)
		}
	}
	return nil
}

// RenderAndroidStudyPlaybook exports the chronological live session as a self-contained
// Markdown study walkthrough explaining each Android testing step, CWE concept, command, and result.
func RenderAndroidStudyPlaybook(taskID int64) string {
	events := ListAndroidLiveEvents(taskID, 300)
	surf := GetAndroidSurfaceSnapshot(taskID)

	var b strings.Builder
	b.WriteString("# ARTEX Android Live Security Testing Playbook\n\n")
	if taskID > 0 {
		b.WriteString(fmt.Sprintf("- **Task ID:** `%d`\n", taskID))
	}
	if surf != nil && surf.Package != "" {
		b.WriteString(fmt.Sprintf("- **Target Package:** `%s` (%s)\n", surf.Package, surf.VersionName))
		if surf.Framework != "" {
			b.WriteString(fmt.Sprintf("- **Detected Framework:** `%s`\n", surf.Framework))
		}
		b.WriteString(fmt.Sprintf("- **Indexed Surface:** %d exported components · %d deep links · %d JNI libs\n", len(surf.ExportedComponents), len(surf.DeepLinks), len(surf.JNIBinaries)))
	}
	b.WriteString(fmt.Sprintf("- **Generated:** `%s`\n\n", time.Now().UTC().Format(time.RFC3339)))

	if len(events) == 0 {
		b.WriteString("_No Android live testing steps recorded for this scope yet._\n")
		return b.String()
	}

	stepNum := 0
	for _, ev := range events {
		if ev.Kind == "logcat_line" {
			continue
		}
		stepNum++
		ts := time.Unix(ev.Timestamp, 0).UTC().Format("15:04:05 UTC")
		b.WriteString(fmt.Sprintf("## Step %d — [%s] %s (`%s` · %s)\n\n", stepNum, ev.Phase, ev.Title, ev.Status, ts))
		if ev.What != "" {
			b.WriteString(fmt.Sprintf("**What was executed:** %s\n\n", ev.What))
		}
		if ev.WhyLearnNote != "" {
			cweTag := ""
			if ev.CWE != "" {
				cweTag = fmt.Sprintf(" (%s)", ev.CWE)
			}
			b.WriteString(fmt.Sprintf("**Why it works / Security concept%s:** %s\n\n", cweTag, ev.WhyLearnNote))
		}
		if ev.Command != "" {
			b.WriteString("```bash\n" + strings.TrimSpace(ev.Command) + "\n```\n\n")
		}
		if ev.FridaSnippet != "" {
			b.WriteString("```javascript\n" + strings.TrimSpace(ev.FridaSnippet) + "\n```\n\n")
		}
		if ev.OutputSnippet != "" {
			b.WriteString("<details><summary>Observed output</summary>\n\n```text\n" + strings.TrimSpace(ev.OutputSnippet) + "\n```\n\n</details>\n\n")
		}
	}
	return b.String()
}
