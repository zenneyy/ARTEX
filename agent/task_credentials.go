package agent

import (
	"context"
	"sync"

	"github.com/Autumn-27/artex/db"
)

var (
	taskCredResolversMu sync.RWMutex
	taskCredResolvers   = map[int64]TaskCredentialResolver{}
)

// RegisterTaskCredentialResolver stores a task's credential resolver for background CRS restore flows.
func RegisterTaskCredentialResolver(taskID int64, r TaskCredentialResolver) {
	if taskID <= 0 {
		return
	}
	taskCredResolversMu.Lock()
	if r == nil {
		delete(taskCredResolvers, taskID)
	} else {
		taskCredResolvers[taskID] = r
	}
	taskCredResolversMu.Unlock()
}

// GetTaskCredentialResolver retrieves a registered credential resolver for taskID, or nil.
func GetTaskCredentialResolver(taskID int64) TaskCredentialResolver {
	if taskID <= 0 {
		return nil
	}
	taskCredResolversMu.RLock()
	r := taskCredResolvers[taskID]
	taskCredResolversMu.RUnlock()
	return r
}

// TaskCredentialResolver resolves a task's named credential pool without the
// model ever receiving the secret. The server implements it; agent tests can
// leave it nil (then only asset/explicit credentials work).
type TaskCredentialResolver interface {
	ResolveTaskCredential(ctx context.Context, taskID, credentialID int64) (*db.TaskCredential, error)
	// RecordTaskCredentialLogin applies the same 401/403 breaker semantics as the
	// asset-pool path. It returns a user-facing note on state change.
	RecordTaskCredentialLogin(ctx context.Context, taskID, credentialID int64, httpStatus int) (string, error)
}
