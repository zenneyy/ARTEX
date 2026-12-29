package sandbox

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const streamRPCControlTimeout = 15 * time.Second

var streamCopyBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 32*1024)
		return &buf
	},
}

// RemoteRunner dispatches command and background executions to an isolated
// artex-runner sidecar over an authenticated Unix domain socket or TCP endpoint.
type RemoteRunner struct {
	displayAddr string
	baseURL     string
	token       string
	client      *http.Client
}

// NewRemoteRunner configures an HTTP-over-Unix/TCP runner client.
// addr formats: "unix:///run/artex/runner.sock" or "http://artex-runner:9099".
func NewRemoteRunner(addr, token string) *RemoteRunner {
	addr = strings.TrimSpace(addr)
	token = strings.TrimSpace(token)

	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:        64,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     90 * time.Second,
	}
	baseURL := addr
	if strings.HasPrefix(addr, "unix://") {
		sockPath := strings.TrimPrefix(addr, "unix://")
		tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", sockPath)
		}
		baseURL = "http://unix"
	} else if !strings.Contains(addr, "://") {
		baseURL = "http://" + addr
	}

	return &RemoteRunner{
		displayAddr: addr,
		baseURL:     strings.TrimRight(baseURL, "/"),
		token:       token,
		client:      &http.Client{Transport: tr},
	}
}

func (r *RemoteRunner) IsRemote() bool { return true }

// Telemetry queries the remote artex-runner daemon's /v1/telemetry endpoint and
// measures actual RPC latency. On failure, Reachable stays false with Error populated.
func (r *RemoteRunner) Telemetry(ctx context.Context) (*RunnerTelemetry, error) {
	start := time.Now()
	var tel RunnerTelemetry
	err := r.doJSON(ctx, http.MethodGet, "/v1/telemetry", nil, &tel)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		return &RunnerTelemetry{
			Role:      "artex-runner",
			Endpoint:  r.displayAddr,
			Reachable: false,
			PingMs:    latency,
			Error:     err.Error(),
		}, err
	}
	tel.Endpoint = r.displayAddr
	tel.Reachable = true
	tel.PingMs = latency
	return &tel, nil
}

func (r *RemoteRunner) doJSON(ctx context.Context, method, path string, in any, out any) error {
	var bodyReader io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, r.baseURL+path, bodyReader)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return fmt.Errorf("runner request %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return fmt.Errorf("runner HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return fmt.Errorf("decode runner response: %w", err)
		}
	}
	return nil
}

func (r *RemoteRunner) Exec(ctx context.Context, req ExecRequest) (*ExecResult, error) {
	var res ExecResult
	if err := r.doJSON(ctx, http.MethodPost, "/v1/exec", req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

func (r *RemoteRunner) StartBackground(ctx context.Context, jobID string, req ExecRequest) (*BackgroundJobStatus, error) {
	payload := struct {
		JobID string      `json:"job_id"`
		Req   ExecRequest `json:"req"`
	}{JobID: jobID, Req: req}
	var st BackgroundJobStatus
	if err := r.doJSON(ctx, http.MethodPost, "/v1/bg/start", payload, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (r *RemoteRunner) StatusBackground(ctx context.Context, jobID string, tailBytes int) (*BackgroundJobStatus, error) {
	q := fmt.Sprintf("/v1/bg/%s?tail=%d", url.PathEscape(jobID), tailBytes)
	var st BackgroundJobStatus
	if err := r.doJSON(ctx, http.MethodGet, q, nil, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (r *RemoteRunner) StopBackground(ctx context.Context, jobID string) error {
	path := fmt.Sprintf("/v1/bg/%s/stop", url.PathEscape(jobID))
	return r.doJSON(ctx, http.MethodPost, path, nil, nil)
}

type remoteStreamHandle struct {
	runner *RemoteRunner
	id     string
	pid    int
	body   io.ReadCloser
}

func (h *remoteStreamHandle) ID() string { return h.id }
func (h *remoteStreamHandle) PID() int   { return h.pid }
func (h *remoteStreamHandle) StdinWrite(data []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), streamRPCControlTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		h.runner.baseURL+"/v1/stream/"+url.PathEscape(h.id)+"/stdin", bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	if h.runner.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.runner.token)
	}
	resp, err := h.runner.client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode >= 400 {
		return fmt.Errorf("runner stream stdin HTTP %d", resp.StatusCode)
	}
	return nil
}
func (h *remoteStreamHandle) StdoutReader() io.ReadCloser { return h.body }
func (h *remoteStreamHandle) Close() error {
	ctx, cancel := context.WithTimeout(context.Background(), streamRPCControlTimeout)
	_ = h.runner.doJSON(ctx, http.MethodPost, "/v1/stream/"+url.PathEscape(h.id)+"/stop", nil, nil)
	cancel()
	if h.body != nil {
		return h.body.Close()
	}
	return nil
}

func (r *RemoteRunner) StartStream(ctx context.Context, req ExecRequest) (StreamHandle, error) {
	var startResp struct {
		StreamID string `json:"stream_id"`
		PID      int    `json:"pid"`
	}
	if err := r.doJSON(ctx, http.MethodPost, "/v1/stream/start", req, &startResp); err != nil {
		return nil, err
	}
	outReq, err := http.NewRequestWithContext(ctx, http.MethodGet,
		r.baseURL+"/v1/stream/"+url.PathEscape(startResp.StreamID)+"/stdout", nil)
	if err != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), streamRPCControlTimeout)
		_ = r.doJSON(stopCtx, http.MethodPost, "/v1/stream/"+url.PathEscape(startResp.StreamID)+"/stop", nil, nil)
		cancel()
		return nil, err
	}
	if r.token != "" {
		outReq.Header.Set("Authorization", "Bearer "+r.token)
	}
	resp, err := r.client.Do(outReq)
	if err != nil {
		stopCtx, cancel := context.WithTimeout(context.Background(), streamRPCControlTimeout)
		_ = r.doJSON(stopCtx, http.MethodPost, "/v1/stream/"+url.PathEscape(startResp.StreamID)+"/stop", nil, nil)
		cancel()
		return nil, err
	}
	if resp.StatusCode >= 400 {
		resp.Body.Close()
		stopCtx, cancel := context.WithTimeout(context.Background(), streamRPCControlTimeout)
		_ = r.doJSON(stopCtx, http.MethodPost, "/v1/stream/"+url.PathEscape(startResp.StreamID)+"/stop", nil, nil)
		cancel()
		return nil, fmt.Errorf("runner stream stdout HTTP %d", resp.StatusCode)
	}
	return &remoteStreamHandle{
		runner: r,
		id:     startResp.StreamID,
		pid:    startResp.PID,
		body:   resp.Body,
	}, nil
}

// RunnerServer runs inside the unprivileged artex-runner container, enforcing bearer auth
// and path confinement while executing untrusted payloads isolated from DB/LLM/JWT secrets.
type RunnerServer struct {
	local     *LocalRunner
	token     string
	startedAt time.Time
}

// NewRunnerServer builds an isolated execution HTTP handler restricted to allowedRoots.
func NewRunnerServer(token string, allowedRoots ...string) *RunnerServer {
	return &RunnerServer{
		local:     NewLocalRunner(allowedRoots...),
		token:     strings.TrimSpace(token),
		startedAt: time.Now(),
	}
}

func (s *RunnerServer) authorized(r *http.Request) bool {
	if s.token == "" {
		return false
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(hdr, "Bearer ") {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

// Handler returns the HTTP mux for RunnerServer.
func (s *RunnerServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		writeRunnerJSON(w, http.StatusOK, map[string]any{"ok": true, "role": "artex-runner"})
	})
	mux.HandleFunc("GET /v1/telemetry", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		tel, err := s.local.Telemetry(r.Context())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		tel.Role = "artex-runner"
		if !s.startedAt.IsZero() {
			tel.UptimeSeconds = int64(time.Since(s.startedAt).Seconds())
		}
		writeRunnerJSON(w, http.StatusOK, tel)
	})
	mux.HandleFunc("POST /v1/exec", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req ExecRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := s.local.Exec(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeRunnerJSON(w, http.StatusOK, res)
	})
	mux.HandleFunc("POST /v1/bg/start", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var body struct {
			JobID string      `json:"job_id"`
			Req   ExecRequest `json:"req"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		st, err := s.local.StartBackground(r.Context(), body.JobID, body.Req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeRunnerJSON(w, http.StatusOK, st)
	})
	mux.HandleFunc("GET /v1/bg/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		id := r.PathValue("id")
		tail := 16384
		if q := r.URL.Query().Get("tail"); q != "" {
			if parsed, err := strconv.Atoi(q); err != nil || parsed <= 0 {
				tail = 16384
			} else if parsed > 1<<20 {
				tail = 1 << 20
			} else {
				tail = parsed
			}
		}
		st, err := s.local.StatusBackground(r.Context(), id, tail)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeRunnerJSON(w, http.StatusOK, st)
	})
	mux.HandleFunc("POST /v1/bg/{id}/stop", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if err := s.local.StopBackground(r.Context(), r.PathValue("id")); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		writeRunnerJSON(w, http.StatusOK, map[string]any{"stopped": true})
	})
	mux.HandleFunc("POST /v1/stream/start", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var req ExecRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		st, err := s.local.StartStream(context.Background(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeRunnerJSON(w, http.StatusOK, map[string]any{"stream_id": st.ID(), "pid": st.PID()})
	})
	mux.HandleFunc("POST /v1/stream/{id}/stdin", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		st, ok := s.local.getStream(r.PathValue("id"))
		if !ok {
			http.Error(w, "stream not found", http.StatusNotFound)
			return
		}
		data, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err := st.StdinWrite(data); err != nil {
			http.Error(w, err.Error(), http.StatusGone)
			return
		}
		writeRunnerJSON(w, http.StatusOK, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /v1/stream/{id}/stdout", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		st, ok := s.local.getStream(r.PathValue("id"))
		if !ok {
			http.Error(w, "stream not found", http.StatusNotFound)
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		if flusher != nil {
			flusher.Flush()
		}
		bufPtr := streamCopyBufPool.Get().(*[]byte)
		buf := *bufPtr
		defer streamCopyBufPool.Put(bufPtr)
		for {
			n, err := st.StdoutReader().Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					break
				}
				if flusher != nil {
					flusher.Flush()
				}
			}
			if err != nil {
				break
			}
		}
	})
	mux.HandleFunc("POST /v1/stream/{id}/stop", func(w http.ResponseWriter, r *http.Request) {
		if !s.authorized(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		st, ok := s.local.getStream(r.PathValue("id"))
		if !ok {
			writeRunnerJSON(w, http.StatusOK, map[string]any{"stopped": true})
			return
		}
		_ = st.Close()
		writeRunnerJSON(w, http.StatusOK, map[string]any{"stopped": true})
	})
	return mux
}

// ListenAndServeRunner binds either a Unix domain socket ("unix:///path") or TCP address
// and serves RunnerServer until ctx is canceled.
func ListenAndServeRunner(ctx context.Context, listenAddr, token string, allowedRoots ...string) error {
	if strings.TrimSpace(token) == "" {
		return fmt.Errorf("runner listener requires non-empty ARTEX_RUNNER_TOKEN / -token")
	}
	srv := NewRunnerServer(token, allowedRoots...)
	var ln net.Listener
	var err error
	var sockToRemove string

	if strings.HasPrefix(listenAddr, "unix://") {
		sockPath := strings.TrimPrefix(listenAddr, "unix://")
		if err := os.MkdirAll(filepath.Dir(sockPath), 0o2770); err != nil {
			return fmt.Errorf("create socket dir: %w", err)
		}
		_ = os.Remove(sockPath)
		ln, err = net.Listen("unix", sockPath)
		if err != nil {
			return err
		}
		if grp, gerr := user.LookupGroup("artex-ipc"); gerr == nil {
			if gid, perr := strconv.Atoi(grp.Gid); perr == nil {
				_ = os.Chown(sockPath, -1, gid)
			}
		}
		_ = os.Chmod(sockPath, 0o660)
		sockToRemove = sockPath
	} else {
		ln, err = net.Listen("tcp", listenAddr)
		if err != nil {
			return err
		}
	}

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		if serveErr := httpSrv.Serve(ln); serveErr != nil && serveErr != http.ErrServerClosed {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = httpSrv.Shutdown(shutCtx)
		cancel()
		if sockToRemove != "" {
			_ = os.Remove(sockToRemove)
		}
		return nil
	case err := <-errCh:
		if sockToRemove != "" {
			_ = os.Remove(sockToRemove)
		}
		return err
	}
}

func writeRunnerJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
