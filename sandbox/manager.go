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
)

// SandboxManager orchestrates ephemeral sandbox lifecycles and backend selection.
type SandboxManager struct {
	mu        sync.RWMutex
	sandboxes map[string]Sandbox

	// Cached backend availability
	cachedOnce sync.Once
	backends   []BackendType
}

// NewSandboxManager creates a new SandboxManager instance.
func NewSandboxManager() *SandboxManager {
	return &SandboxManager{
		sandboxes: make(map[string]Sandbox),
	}
}

// detectBackends probes the system for supported virtualization/isolation engines.
func (m *SandboxManager) detectBackends() []BackendType {
	var list []BackendType

	// 1. Probe Docker only if daemon is up, sandbox image exists locally, and supports non-root python3 PoVs
	ctx, cancel := contextWithTimeout(4 * time.Second)
	defer cancel()
	dockerImg := defaultDockerImage("")
	if exec.CommandContext(ctx, "docker", "version").Run() == nil &&
		exec.CommandContext(ctx, "docker", "image", "inspect", dockerImg).Run() == nil &&
		exec.CommandContext(ctx, "docker", "run", "--rm", "--network=none", "--user", "65534:65534", dockerImg, "python3", "--version").Run() == nil {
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

// AvailableBackends returns all functional isolation backends on the host.
func (m *SandboxManager) AvailableBackends() []BackendType {
	m.cachedOnce.Do(func() {
		m.backends = m.detectBackends()
	})
	return m.backends
}

// DefaultBackend returns the highest-isolation backend available, honoring an
// explicit ARTEX_SANDBOX_BACKEND override ("docker" | "wsl" | "process_jail").
func (m *SandboxManager) DefaultBackend() BackendType {
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_SANDBOX_BACKEND"))); raw != "" {
		switch BackendType(raw) {
		case BackendDocker, BackendWSL, BackendProcessJail:
			return BackendType(raw)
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
		// Use best available backend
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

// CleanupAll terminates and removes all tracked ephemeral sandboxes.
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
