package sandbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
)

// SandboxManager orchestrates ephemeral sandbox lifecycles, backend detection, and warm pooling.
type SandboxManager struct {
	mu        sync.RWMutex
	sandboxes map[string]Sandbox

	backendsMu sync.RWMutex
	backends   []BackendType
	backendsAt time.Time

	poolMu sync.Mutex
	pools  map[string]*SandboxPool
}

// NewSandboxManager creates a new SandboxManager instance.
func NewSandboxManager() *SandboxManager {
	return &SandboxManager{
		sandboxes: make(map[string]Sandbox),
		pools:     make(map[string]*SandboxPool),
	}
}

// detectBackends probes the system for supported virtualization/isolation engines.
func (m *SandboxManager) detectBackends() []BackendType {
	var list []BackendType

	// 1. Probe Docker daemon, sandbox image, and container start capability.
	ctx, cancel := contextWithTimeout(4 * time.Second)
	defer cancel()
	dockerImg := defaultDockerImage("")
	dockerUser := resolveDockerUser("")
	if exec.CommandContext(ctx, "docker", "version").Run() == nil &&
		exec.CommandContext(ctx, "docker", "image", "inspect", dockerImg).Run() == nil &&
		exec.CommandContext(ctx, "docker", "run", "--rm", "--network=none", "--user", dockerUser, dockerImg, "true").Run() == nil {
		list = append(list, BackendDocker)
	}

	// 2. Probe WSL
	wslCtx, wslCancel := contextWithTimeout(2 * time.Second)
	defer wslCancel()
	if err := exec.CommandContext(wslCtx, "wsl.exe", "-l", "-q").Run(); err == nil {
		list = append(list, BackendWSL)
	}

	// 3. Process Jail is universal host fallback
	list = append(list, BackendProcessJail)

	return list
}

// RefreshBackends forces an immediate re-probe of available isolation backends.
func (m *SandboxManager) RefreshBackends() []BackendType {
	detected := m.detectBackends()
	m.backendsMu.Lock()
	m.backends = detected
	m.backendsAt = time.Now()
	m.backendsMu.Unlock()
	out := make([]BackendType, len(detected))
	copy(out, detected)
	return out
}

// AvailableBackends returns all functional isolation backends on the host,
// automatically re-probing every 30s if only ProcessJail was previously detected.
func (m *SandboxManager) AvailableBackends() []BackendType {
	m.backendsMu.RLock()
	cached := m.backends
	fetchedAt := m.backendsAt
	m.backendsMu.RUnlock()

	if len(cached) > 0 && (len(cached) > 1 || time.Since(fetchedAt) < 30*time.Second) {
		out := make([]BackendType, len(cached))
		copy(out, cached)
		return out
	}
	return m.RefreshBackends()
}

// DefaultBackend returns the highest-isolation backend available, honoring an
// explicit ARTEX_SANDBOX_BACKEND override or config.Snapshot().Config.Sandbox.PreferredBackend.
func (m *SandboxManager) DefaultBackend() BackendType {
	for _, raw := range []string{
		os.Getenv("ARTEX_SANDBOX_BACKEND"),
		config.Snapshot().Config.Sandbox.PreferredBackend,
	} {
		val := BackendType(strings.ToLower(strings.TrimSpace(raw)))
		switch val {
		case BackendDocker, BackendWSL, BackendProcessJail:
			return val
		}
	}
	available := m.AvailableBackends()
	if len(available) > 0 {
		return available[0]
	}
	return BackendProcessJail
}

// CreateSandbox provisions an ephemeral isolated sandbox instance.
func (m *SandboxManager) CreateSandbox(cfg SandboxConfig) (Sandbox, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if cfg.ID == "" {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		cfg.ID = fmt.Sprintf("sbx_%s_%d", hex.EncodeToString(b), time.Now().Unix())
	}

	if cfg.Backend == "" {
		cfg.Backend = m.DefaultBackend()
	}

	var sbx Sandbox
	var err error

	switch cfg.Backend {
	case BackendDocker:
		sbx, err = NewDockerSandbox(cfg)
	case BackendWSL:
		sbx, err = NewWSLSandbox(cfg)
	case BackendProcessJail:
		sbx, err = NewProcessJailSandbox(cfg)
	default:
		return nil, fmt.Errorf("unsupported sandbox backend: %s", cfg.Backend)
	}

	if err != nil {
		return nil, fmt.Errorf("failed to provision sandbox [%s]: %w", cfg.Backend, err)
	}

	m.sandboxes[cfg.ID] = sbx
	return sbx, nil
}

// GetSandbox retrieves an active sandbox by ID.
func (m *SandboxManager) GetSandbox(id string) (Sandbox, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	sbx, ok := m.sandboxes[id]
	return sbx, ok
}

// DestroySandbox cleans up and deallocates an active sandbox.
func (m *SandboxManager) DestroySandbox(id string) error {
	m.mu.Lock()
	sbx, ok := m.sandboxes[id]
	if ok {
		delete(m.sandboxes, id)
	}
	m.mu.Unlock()

	if !ok {
		return fmt.Errorf("sandbox %q not found", id)
	}
	return sbx.Cleanup()
}

// CleanupAll terminates and removes all tracked ephemeral sandboxes and warm pools.
func (m *SandboxManager) CleanupAll() {
	m.mu.Lock()
	all := make([]Sandbox, 0, len(m.sandboxes))
	for id, sbx := range m.sandboxes {
		all = append(all, sbx)
		delete(m.sandboxes, id)
	}
	m.mu.Unlock()

	for _, sbx := range all {
		_ = sbx.Cleanup()
	}

	m.poolMu.Lock()
	pools := make([]*SandboxPool, 0, len(m.pools))
	for k, p := range m.pools {
		pools = append(pools, p)
		delete(m.pools, k)
	}
	m.poolMu.Unlock()
	for _, p := range pools {
		p.Close()
	}
}

// ActiveCount returns the number of currently allocated sandboxes.
func (m *SandboxManager) ActiveCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sandboxes)
}

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// ─── Pre-Warmed Sandbox Pool ──────────────────────────────────────────────

// SandboxPool maintains pre-warmed persistent Docker containers or process-jail
// workspaces to eliminate cold-start latency during repeated PoC compile/fuzz loops.
type SandboxPool struct {
	mgr     *SandboxManager
	cfg     SandboxConfig
	maxSize int
	mu      sync.Mutex
	idle    []Sandbox
	closed  bool
}

// NewSandboxPool creates a pre-warmed sandbox pool bounded to maxSize idle entries.
func NewSandboxPool(mgr *SandboxManager, cfg SandboxConfig, maxSize int) *SandboxPool {
	if mgr == nil {
		mgr = NewSandboxManager()
	}
	if maxSize <= 0 {
		maxSize = 4
	}
	if cfg.Backend == "" {
		cfg.Backend = mgr.DefaultBackend()
	}
	return &SandboxPool{
		mgr:     mgr,
		cfg:     cfg,
		maxSize: maxSize,
		idle:    make([]Sandbox, 0, maxSize),
	}
}

// Warm pre-provisions up to count sandboxes (starting persistent containers for Docker).
func (p *SandboxPool) Warm(ctx context.Context, count int) error {
	if count <= 0 {
		return nil
	}
	if count > p.maxSize {
		count = p.maxSize
	}
	for i := 0; i < count; i++ {
		p.mu.Lock()
		if p.closed || len(p.idle) >= p.maxSize {
			p.mu.Unlock()
			return nil
		}
		p.mu.Unlock()

		sbx, err := p.provisionOne(ctx)
		if err != nil {
			return err
		}
		p.mu.Lock()
		if p.closed || len(p.idle) >= p.maxSize {
			p.mu.Unlock()
			_ = sbx.Cleanup()
			continue
		}
		p.idle = append(p.idle, sbx)
		p.mu.Unlock()
	}
	return nil
}

func (p *SandboxPool) provisionOne(ctx context.Context) (Sandbox, error) {
	cfg := p.cfg
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	cfg.ID = fmt.Sprintf("pool_%s_%d", hex.EncodeToString(b), time.Now().UnixNano())
	switch cfg.Backend {
	case BackendDocker:
		ds, err := NewDockerSandbox(cfg)
		if err != nil {
			return nil, err
		}
		if err := ds.StartPersistent(ctx); err != nil {
			_ = ds.Cleanup()
			return nil, err
		}
		return ds, nil
	case BackendWSL:
		return NewWSLSandbox(cfg)
	default:
		return NewProcessJailSandbox(cfg)
	}
}

// Acquire returns a pre-warmed Sandbox from the pool, provisioning one if empty.
func (p *SandboxPool) Acquire(ctx context.Context) (Sandbox, error) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil, fmt.Errorf("sandbox pool closed")
	}
	if n := len(p.idle); n > 0 {
		sbx := p.idle[n-1]
		p.idle = p.idle[:n-1]
		p.mu.Unlock()
		return sbx, nil
	}
	p.mu.Unlock()
	return p.provisionOne(ctx)
}

// Release resets the workspace and returns sbx to the pool (or cleans it up if full/closed).
func (p *SandboxPool) Release(sbx Sandbox) {
	if sbx == nil {
		return
	}
	var resetErr error
	switch v := sbx.(type) {
	case *ProcessJailSandbox:
		resetErr = v.ResetWorkspace()
	case *WSLSandbox:
		resetErr = v.jail.ResetWorkspace()
	case *DockerSandbox:
		resetErr = v.jail.ResetWorkspace()
	}
	if resetErr != nil {
		_ = sbx.Cleanup()
		return
	}

	p.mu.Lock()
	if p.closed || len(p.idle) >= p.maxSize {
		p.mu.Unlock()
		_ = sbx.Cleanup()
		return
	}
	p.idle = append(p.idle, sbx)
	p.mu.Unlock()
}

// Close destroys all idle sandboxes in the pool.
func (p *SandboxPool) Close() {
	p.mu.Lock()
	p.closed = true
	all := p.idle
	p.idle = nil
	p.mu.Unlock()
	for _, sbx := range all {
		_ = sbx.Cleanup()
	}
}

func poolKeyForConfig(cfg SandboxConfig) string {
	return fmt.Sprintf("%s|%s|%v|%v|%d|%s",
		cfg.Backend, cfg.DockerImage, cfg.AllowNetwork, cfg.AllowNetRaw, cfg.MemoryLimitBytes, cfg.DockerUser)
}

// AcquirePooled obtains a pre-warmed sandbox for cfg from SandboxManager's pool cache.
func (m *SandboxManager) AcquirePooled(ctx context.Context, cfg SandboxConfig) (Sandbox, error) {
	if cfg.Backend == "" {
		cfg.Backend = m.DefaultBackend()
	}
	key := poolKeyForConfig(cfg)
	m.poolMu.Lock()
	pool, ok := m.pools[key]
	if !ok {
		pool = NewSandboxPool(m, cfg, 4)
		m.pools[key] = pool
	}
	m.poolMu.Unlock()
	return pool.Acquire(ctx)
}

// ReleasePooled returns a sandbox acquired via AcquirePooled back to its pool.
func (m *SandboxManager) ReleasePooled(cfg SandboxConfig, sbx Sandbox) {
	if cfg.Backend == "" {
		cfg.Backend = m.DefaultBackend()
	}
	key := poolKeyForConfig(cfg)
	m.poolMu.Lock()
	pool := m.pools[key]
	m.poolMu.Unlock()
	if pool == nil {
		if sbx != nil {
			_ = sbx.Cleanup()
		}
		return
	}
	pool.Release(sbx)
}
