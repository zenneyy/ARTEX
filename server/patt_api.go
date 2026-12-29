package server

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/payload"
)

// PATTDir returns the configured local PayloadsAllTheThings directory.
func (m *Manager) PATTDir() string {
	if m == nil {
		return payload.DefaultPATTDir("")
	}
	if strings.TrimSpace(m.pattDir) != "" {
		return m.pattDir
	}
	return payload.DefaultPATTDir(m.dir)
}

func (m *Manager) setPATTPhase(phase string) {
	if m == nil {
		return
	}
	m.pattSyncPhase.Store(phase)
}

// PATTSyncState reports whether a full-depth clone/sync is running and its current phase.
func (m *Manager) PATTSyncState() (bool, string) {
	if m == nil {
		return false, ""
	}
	phase, _ := m.pattSyncPhase.Load().(string)
	return m.pattSyncRunning.Load(), phase
}

// SyncPATT clones or hard-resets PayloadsAllTheThings at full git history depth.
func (m *Manager) SyncPATT(ctx context.Context, proxyOverride string) (*payload.PATTStatus, error) {
	if m == nil {
		st, err := payload.EnsurePATTRepo(ctx, payload.DefaultPATTDir(""), proxyOverride)
		return st, err
	}
	if !m.pattSyncRunning.CompareAndSwap(false, true) {
		st := payload.InspectPATT(ctx, m.PATTDir())
		return &st, nil
	}
	defer func() {
		m.setPATTPhase("")
		m.pattSyncCancel.Store((context.CancelFunc)(nil))
		m.pattSyncRunning.Store(false)
	}()

	dir := m.PATTDir()
	agent.SetPATTRepoDir(dir)
	proxy := strings.TrimSpace(proxyOverride)
	if proxy == "" {
		proxy = m.maintenanceProxy()
	}
	syncCtx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	m.pattSyncCancel.Store(cancel)
	m.setPATTPhase("cloning/fetching full git history")

	st, err := payload.EnsurePATTRepo(syncCtx, dir, proxy)
	if err != nil {
		log.Printf("[patt] PayloadsAllTheThings sync failed: %v", err)
		return st, err
	}
	m.setPATTPhase("indexed")
	return st, nil
}

func (m *Manager) runPATTAutoSync() {
	if m == nil || m.lifeCtx == nil {
		return
	}
	t := time.NewTimer(15 * time.Second)
	defer t.Stop()
	select {
	case <-m.lifeCtx.Done():
		return
	case <-t.C:
	}
	_, _ = m.SyncPATT(m.lifeCtx, "")
}

func (s *Server) activePATTDir() string {
	if s.m != nil {
		return s.m.PATTDir()
	}
	return payload.DefaultPATTDir("")
}

type pattStatusResponse struct {
	payload.PATTStatus
	SyncRunning bool   `json:"sync_running"`
	SyncPhase   string `json:"sync_phase,omitempty"`
}

func (s *Server) currentPATTStatus(ctx context.Context) pattStatusResponse {
	dir := s.activePATTDir()
	st := payload.InspectPATT(ctx, dir)
	running, phase := s.m.PATTSyncState()
	return pattStatusResponse{
		PATTStatus:  st,
		SyncRunning: running,
		SyncPhase:   phase,
	}
}

func (s *Server) pattStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.currentPATTStatus(r.Context()))
}

func (s *Server) pattSync(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Proxy string `json:"proxy"`
		Wait  bool   `json:"wait"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&body)
	}
	wait := body.Wait || r.URL.Query().Get("wait") == "1" || strings.EqualFold(r.URL.Query().Get("wait"), "true")

	if running, _ := s.m.PATTSyncState(); running {
		st := s.currentPATTStatus(r.Context())
		writeJSON(w, 200, map[string]any{
			"ok":              true,
			"already_running": true,
			"status":          st,
		})
		return
	}

	if wait {
		if _, err := s.m.SyncPATT(r.Context(), body.Proxy); err != nil {
			writeJSON(w, 500, map[string]any{
				"ok":     false,
				"error":  err.Error(),
				"status": s.currentPATTStatus(r.Context()),
			})
			return
		}
		writeJSON(w, 200, map[string]any{
			"ok":     true,
			"status": s.currentPATTStatus(r.Context()),
		})
		return
	}

	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	s.goBackground(func() {
		_, _ = s.m.SyncPATT(baseCtx, body.Proxy)
	})
	st := s.currentPATTStatus(r.Context())
	st.SyncRunning = true
	if st.SyncPhase == "" {
		st.SyncPhase = "starting"
	}
	writeJSON(w, 202, map[string]any{
		"ok":      true,
		"started": true,
		"status":  st,
	})
}

func (s *Server) pattCategories(w http.ResponseWriter, r *http.Request) {
	dir := s.activePATTDir()
	st := s.currentPATTStatus(r.Context())
	if !st.Available {
		writeJSON(w, 200, map[string]any{
			"categories": []payload.PATTCategory{},
			"status":     st,
		})
		return
	}
	cats, err := payload.ListPATTCategories(dir)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"categories": cats,
		"status":     st,
	})
}

func (s *Server) pattSearch(w http.ResponseWriter, r *http.Request) {
	dir := s.activePATTDir()
	st := s.currentPATTStatus(r.Context())
	if !st.Available {
		writeJSON(w, 200, map[string]any{
			"hits":   []payload.PATTHit{},
			"count":  0,
			"status": st,
		})
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	cat := strings.TrimSpace(r.URL.Query().Get("category"))
	wlRaw := strings.TrimSpace(r.URL.Query().Get("wordlists"))
	wlOnly := wlRaw == "1" || strings.EqualFold(wlRaw, "true")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	hits, err := payload.SearchPATT(dir, q, cat, wlOnly, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"hits":   hits,
		"count":  len(hits),
		"status": st,
	})
}

func (s *Server) pattFile(w http.ResponseWriter, r *http.Request) {
	dir := s.activePATTDir()
	relPath := strings.TrimSpace(r.URL.Query().Get("path"))
	if relPath == "" {
		writeErr(w, 400, "missing path parameter")
		return
	}
	start, _ := strconv.Atoi(r.URL.Query().Get("start"))
	lines, _ := strconv.Atoi(r.URL.Query().Get("lines"))
	if start <= 0 {
		start = 1
	}
	if lines <= 0 {
		lines = 300
	}
	content, total, resolvedRel, err := payload.ReadPATTFile(dir, relPath, start, lines)
	if err != nil {
		status := 400
		if os.IsNotExist(err) || strings.Contains(err.Error(), "not found") {
			status = 404
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"rel_path":    resolvedRel,
		"abs_path":    filepath.Join(dir, filepath.FromSlash(resolvedRel)),
		"start_line":  start,
		"lines":       lines,
		"total_lines": total,
		"content":     content,
	})
}
