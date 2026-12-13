package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// TrackBurpScan registers a Burp Scanner task_id on this task's CRSRuntime
// so background polling ingests discovered issues and endpoints automatically.
func (r *CRSRuntime) TrackBurpScan(taskIDStr string) {
	if r == nil || strings.TrimSpace(taskIDStr) == "" {
		return
	}
	id := strings.TrimSpace(taskIDStr)
	r.burpMu.Lock()
	found := false
	for _, existing := range r.burpScanIDs {
		if existing == id {
			found = true
			break
		}
	}
	if !found {
		r.burpScanIDs = append(r.burpScanIDs, id)
	}
	r.burpMu.Unlock()
	r.EnsureBurpPoller()
}

// TrackBurpCollaborator registers a Burp Collaborator payload ID for periodic background OOB polling.
func (r *CRSRuntime) TrackBurpCollaborator(payloadID string) {
	if r == nil || strings.TrimSpace(payloadID) == "" {
		return
	}
	id := strings.TrimSpace(payloadID)
	r.burpMu.Lock()
	found := false
	for _, existing := range r.burpCollabIDs {
		if existing == id {
			found = true
			break
		}
	}
	if !found {
		r.burpCollabIDs = append(r.burpCollabIDs, id)
	}
	r.burpMu.Unlock()
	r.EnsureBurpPoller()
}

// EnsureBurpPoller starts the throttled background Burp Collaborator/Scanner/History poller once per task.
// Zero-overhead when Burp is disabled and no scan/collaborator IDs have been created.
func (r *CRSRuntime) EnsureBurpPoller() {
	if r == nil || r.TaskID <= 0 || r.ctx == nil {
		return
	}
	r.burpPollerOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(15 * time.Second)
			defer ticker.Stop()
			for {
				select {
				case <-r.ctx.Done():
					return
				case <-ticker.C:
					if r.paused.Load() || isBurpCircuitOpen() {
						continue
					}
					cfg := ResolveBurpConfig()
					r.burpMu.Lock()
					scans := append([]string(nil), r.burpScanIDs...)
					collabs := append([]string(nil), r.burpCollabIDs...)
					r.burpMu.Unlock()
					if !cfg.Enabled && len(scans) == 0 && len(collabs) == 0 {
						continue
					}
					pCtx, cancel := context.WithTimeout(r.ctx, 10*time.Second)
					r.pollBurpOnce(pCtx, scans, collabs)
					cancel()
				}
			}
		}()
	})
}

func (r *CRSRuntime) pollBurpOnce(ctx context.Context, scans, collabs []string) {
	ts := &ToolSet{taskID: r.TaskID, crsRuntime: r, primitiveGraph: r.PG, ps: r.PS}

	// 1. Poll tracked Collaborator payloads for blind OOB SSRF/RCE/XXE callbacks.
	for _, cid := range collabs {
		out, err := ts.callBurpMCPWithCircuit(ctx, "burp_poll_collaborator", map[string]any{"payload_id": cid}, false)
		if err != nil || len(out) == 0 {
			continue
		}
		var doc struct {
			Interactions []struct {
				Type      string `json:"type"`
				ClientIP  string `json:"client_ip"`
				Timestamp string `json:"timestamp"`
			} `json:"interactions"`
		}
		if json.Unmarshal(out, &doc) == nil && len(doc.Interactions) > 0 && r.PG != nil {
			key := "collab:" + cid
			r.burpMu.Lock()
			if r.burpSeenIssues == nil {
				r.burpSeenIssues = make(map[string]bool)
			}
			already := r.burpSeenIssues[key]
			r.burpSeenIssues[key] = true
			r.burpMu.Unlock()
			if !already {
				p := ts.persistPrimitive(0, Primitive{
					Class:      ClassSSRFPivot,
					Name:       fmt.Sprintf("Burp Collaborator OOB Hit (%s)", doc.Interactions[0].Type),
					Confidence: "verified",
					Yields: []Capability{
						{Type: "OOB_CALLBACK", Key: "COLLABORATOR_INTERACTION", Value: cid},
					},
					Context: map[string]any{
						"payload_id": cid,
						"client_ip":  doc.Interactions[0].ClientIP,
						"count":      len(doc.Interactions),
					},
				}, true)
				_ = p
				r.EmitEvent("crs_primitive_verified", cid, fmt.Sprintf("Burp Collaborator hit (%s from %s)", doc.Interactions[0].Type, doc.Interactions[0].ClientIP))
			}
		}
	}

	// 2. Poll Scanner issues for tracked scans (or empty task_id if global Burp enabled).
	scanTargets := scans
	if len(scanTargets) == 0 {
		scanTargets = []string{""}
	}
	for _, tid := range scanTargets {
		out, err := ts.callBurpMCPWithCircuit(ctx, "burp_get_scan_issues", map[string]any{"task_id": tid}, false)
		if err != nil || len(out) == 0 {
			continue
		}
		var doc struct {
			Issues []struct {
				Name       string `json:"name"`
				URL        string `json:"url"`
				Severity   string `json:"severity"`
				Confidence string `json:"confidence"`
			} `json:"issues"`
		}
		if json.Unmarshal(out, &doc) == nil {
			for _, iss := range doc.Issues {
				sev := strings.ToLower(iss.Severity)
				if sev != "high" && sev != "critical" && sev != "medium" {
					continue
				}
				key := "issue:" + iss.URL + "|" + iss.Name
				r.burpMu.Lock()
				if r.burpSeenIssues == nil {
					r.burpSeenIssues = make(map[string]bool)
				}
				seen := r.burpSeenIssues[key]
				r.burpSeenIssues[key] = true
				r.burpMu.Unlock()
				if seen || r.PG == nil {
					continue
				}
				cls := normalizePrimitiveClass(iss.Name)
				_ = ts.persistPrimitive(0, Primitive{
					Class:      cls,
					Name:       fmt.Sprintf("Burp Scanner: %s", iss.Name),
					Confidence: strings.ToLower(iss.Confidence),
					Context:    map[string]any{"url": iss.URL, "severity": iss.Severity, "burp_task_id": tid},
				}, true)
				r.EmitEvent("crs_primitive_verified", iss.URL, fmt.Sprintf("Burp Scanner [%s/%s]: %s", iss.Severity, iss.Confidence, iss.Name))
			}
		}
	}

	// 3. Incrementally harvest proxy history into CRS endpoint queue & running APIFuzz sessions
	// using a monotonic pagination cursor so multi-hour sessions never re-read only the first 40 items.
	r.burpMu.Lock()
	curOffset := r.burpHistoryOffset
	r.burpMu.Unlock()
	if out, err := ts.callBurpMCPWithCircuit(ctx, "burp_get_proxy_history", map[string]any{"limit": 40, "offset": curOffset}, false); err == nil && len(out) > 0 {
		var hist struct {
			Transactions []struct {
				URL    string `json:"url"`
				Method string `json:"method"`
			} `json:"transactions"`
		}
		if json.Unmarshal(out, &hist) == nil {
			for _, tx := range hist.Transactions {
				if strings.TrimSpace(tx.URL) == "" {
					continue
				}
				_, _, _ = ts.ingestDiscoveredEndpoint(ctx, tx.URL, tx.Method, "burp_auto_poller", nil, false, "")
			}
			if len(hist.Transactions) > 0 {
				r.burpMu.Lock()
				r.burpHistoryOffset = curOffset + len(hist.Transactions)
				r.burpMu.Unlock()
			}
		}
	}
}

var (
	burpAuthPushMu   sync.Mutex
	burpAuthLastPush = map[int64]time.Time{}
)

// pushLiveAuthToBurp forwards refreshed task headers/cookies to Burp Match-and-Replace when enabled.
func pushLiveAuthToBurp(taskID int64, hdrs map[string]string, cookies []*http.Cookie) {
	if taskID <= 0 || (len(hdrs) == 0 && len(cookies) == 0) {
		return
	}
	cfg := ResolveBurpConfig()
	if !cfg.Enabled && !cfg.AutoChain {
		return
	}
	if isBurpCircuitOpen() {
		return
	}
	burpAuthPushMu.Lock()
	last := burpAuthLastPush[taskID]
	if !last.IsZero() && time.Since(last) < 5*time.Second {
		burpAuthPushMu.Unlock()
		return
	}
	burpAuthLastPush[taskID] = time.Now()
	burpAuthPushMu.Unlock()

	ckList := make([]map[string]any, 0, len(cookies))
	for _, c := range cookies {
		if c == nil || c.Name == "" {
			continue
		}
		ckList = append(ckList, map[string]any{
			"name":   c.Name,
			"value":  c.Value,
			"domain": c.Domain,
			"path":   c.Path,
		})
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		ts := &ToolSet{taskID: taskID}
		_, _ = ts.callBurpMCPWithCircuit(ctx, "burp_project_options", map[string]any{
			"action":  "push_session_auth",
			"headers": hdrs,
			"cookies": ckList,
		}, false)
	}()
}
