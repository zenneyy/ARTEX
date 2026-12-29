package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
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
	if !found {
		_ = r.writeCheckpointLockedSafe()
	}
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
	if !found {
		_ = r.writeCheckpointLockedSafe()
	}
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
	ts := &ToolSet{taskID: r.TaskID, crsRuntime: r, primitiveGraph: r.PG, ps: r.PS, worker: "burp_poller"}
	hydrateQuickBurpToolSet(ctx, ts)
	dirty := false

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
		if json.Unmarshal(out, &doc) == nil && len(doc.Interactions) > 0 {
			key := "collab:" + cid
			r.burpMu.Lock()
			if r.burpSeenIssues == nil {
				r.burpSeenIssues = make(map[string]bool)
			}
			already := r.burpSeenIssues[key]
			r.burpSeenIssues[key] = true
			r.burpMu.Unlock()
			if !already {
				dirty = true
				if r.PG != nil || r.PS != nil {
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
				}
				if ts.ts != nil {
					_, _ = ts.ts.RecordFinding(ctx, db.RecordFindingInput{
						TaskID:        r.TaskID,
						ExplorationID: ts.ts.ID(),
						VulnClass:     "SSRF",
						Name:          fmt.Sprintf("Burp Collaborator OOB Callback (%s)", doc.Interactions[0].Type),
						Severity:      "high",
						Summary:       fmt.Sprintf("Burp Collaborator captured %d out-of-band %s interaction(s) from %s for payload %s", len(doc.Interactions), doc.Interactions[0].Type, doc.Interactions[0].ClientIP, cid),
						Evidence:      fmt.Sprintf("Burp Collaborator interaction type=%s client_ip=%s payload_id=%s count=%d", doc.Interactions[0].Type, doc.Interactions[0].ClientIP, cid, len(doc.Interactions)),
						RootCauseKey:  "burp_collab:" + cid,
						Worker:        "burp_poller",
					})
				}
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
				if strings.TrimSpace(iss.URL) != "" {
					if allowed, _ := getOrInitTaskBountyGovernor(r.TaskID).ValidateTarget(iss.URL); !allowed {
						continue
					}
				}
				key := "issue:" + iss.URL + "|" + iss.Name
				r.burpMu.Lock()
				if r.burpSeenIssues == nil {
					r.burpSeenIssues = make(map[string]bool)
				}
				seen := r.burpSeenIssues[key]
				r.burpSeenIssues[key] = true
				r.burpMu.Unlock()
				if seen {
					continue
				}
				dirty = true
				cls := normalizePrimitiveClass(iss.Name)
				confLow := strings.ToLower(strings.TrimSpace(iss.Confidence))
				isCertain := confLow == "certain" || confLow == "confirmed" || confLow == "verified"
				verifiedByRepro := isCertain
				if !verifiedByRepro && confLow == "firm" && (sev == "high" || sev == "critical") && strings.TrimSpace(iss.URL) != "" {
					vOut, vErr := ts.callBurpMCPWithCircuit(ctx, "burp_verify_issue", map[string]any{
						"issue_type": inferBurpIssueType(iss.Name),
						"url":        iss.URL,
					}, false)
					if vErr == nil && len(vOut) > 0 {
						var vDoc struct {
							Verdict string `json:"verdict"`
						}
						if json.Unmarshal(vOut, &vDoc) == nil && strings.EqualFold(vDoc.Verdict, "verified") {
							verifiedByRepro = true
						}
					}
				}
				primConf := "hypothesis"
				if verifiedByRepro {
					primConf = "verified"
				}
				prim := Primitive{
					Class:      cls,
					Name:       fmt.Sprintf("Burp Scanner: %s", iss.Name),
					Confidence: primConf,
					Context:    map[string]any{"url": iss.URL, "severity": iss.Severity, "burp_confidence": iss.Confidence, "burp_task_id": tid},
				}
				inferDefaultPrimitiveYields(&prim)
				if len(prim.Yields) == 0 {
					prim.Yields = []Capability{{Type: "VULN_SIGNAL", Key: string(cls), Value: iss.URL}}
				}
				if r.PG != nil || r.PS != nil {
					_ = ts.persistPrimitive(0, prim, true)
				}
				if ts.ts != nil && (sev == "high" || sev == "critical" || sev == "medium") && verifiedByRepro {
					_, _ = ts.ts.RecordFinding(ctx, db.RecordFindingInput{
						TaskID:        r.TaskID,
						ExplorationID: ts.ts.ID(),
						VulnClass:     string(cls),
						Name:          fmt.Sprintf("Burp Scanner: %s", iss.Name),
						Severity:      sev,
						Summary:       fmt.Sprintf("Burp Suite Pro Scanner confirmed [%s/%s] %s at %s", iss.Severity, iss.Confidence, iss.Name, iss.URL),
						Evidence:      fmt.Sprintf("Burp Scanner verified issue name=%q severity=%s confidence=%s url=%s scan_task=%s", iss.Name, iss.Severity, iss.Confidence, iss.URL, tid),
						RootCauseKey:  "burp_scan:" + iss.URL + "|" + iss.Name,
						Worker:        "burp_poller",
					})
				}
				if verifiedByRepro {
					r.EmitEvent("crs_primitive_verified", iss.URL, fmt.Sprintf("Burp Scanner [%s/%s]: %s", iss.Severity, iss.Confidence, iss.Name))
				}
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
				dirty = true
			}
		}
	}
	if dirty {
		_ = r.writeCheckpointLockedSafe()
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
		hydrateQuickBurpToolSet(ctx, ts)
		_, _ = ts.callBurpMCPWithCircuit(ctx, "burp_project_options", map[string]any{
			"action":  "push_session_auth",
			"headers": hdrs,
			"cookies": ckList,
		}, false)
	}()
}

func inferBurpIssueType(name string) string {
	low := strings.ToLower(name)
	switch {
	case strings.Contains(low, "sql"):
		return "sqli"
	case strings.Contains(low, "cross-site scripting") || strings.Contains(low, "xss"):
		return "xss"
	case strings.Contains(low, "ssrf") || strings.Contains(low, "server-side request"):
		return "ssrf"
	case strings.Contains(low, "template") || strings.Contains(low, "ssti"):
		return "ssti"
	case strings.Contains(low, "redirect"):
		return "open_redirect"
	case strings.Contains(low, "command") || strings.Contains(low, "rce"):
		return "cmdi"
	default:
		return "generic"
	}
}
