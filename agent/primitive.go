package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

// PrimitiveClass categorizes the operational capability of a vulnerability or finding.
type PrimitiveClass string

const (
	ClassInfoLeak         PrimitiveClass = "INFO_LEAK"         // Memory leak, secret key, config disclosure
	ClassArbitraryRead    PrimitiveClass = "ARBITRARY_READ"    // Arbitrary file read, memory dereference
	ClassArbitraryWrite   PrimitiveClass = "ARBITRARY_WRITE"   // Arbitrary file write, memory overwrite
	ClassMemoryCorruption PrimitiveClass = "MEMORY_CORRUPTION" // UAF, Buffer Overflow, Format String
	ClassSSRFPivot        PrimitiveClass = "SSRF_PIVOT"        // Internal network pivoting
	ClassAuthBypass       PrimitiveClass = "AUTH_BYPASS"       // Privilege escalation, token forgery
	ClassCodeExecution    PrimitiveClass = "CODE_EXECUTION"    // RCE, command injection, SSTI
)

// Capability is what the attacker controls or has extracted upon triggering a primitive.
type Capability struct {
	Type  string `json:"type"`  // e.g., "TOKEN", "BASE_ADDRESS", "INTERNAL_ACCESS", "FILE_READ"
	Key   string `json:"key"`   // e.g., "KASLR_SLIDE", "AWS_SECRET_KEY", "ADMIN_SESSION"
	Value string `json:"value"` // e.g., "0x7fff12340000", "AKIAIOSFODNN7EXAMPLE", "sess_xyz"
}

// Requirement represents what must be resolved before a primitive can be triggered.
type Requirement struct {
	Type string `json:"type"` // e.g., "TOKEN", "BASE_ADDRESS", "INTERNAL_ACCESS"
	Key  string `json:"key"`  // e.g., "KASLR_SLIDE", "ADMIN_SESSION"
}

// Primitive represents a structured, exploitable security finding.
type Primitive struct {
	ID         string         `json:"id"`
	Class      PrimitiveClass `json:"class"`
	Name       string         `json:"name"`
	Confidence string         `json:"confidence"` // "observed", "verified", "inferred"
	State      string         `json:"state,omitempty"`
	SourceNode int64          `json:"source_node"`
	AssetID    int64          `json:"asset_id"`
	Yields     []Capability   `json:"yields"`
	Requires   []Requirement  `json:"requires"`
	Context    map[string]any `json:"context,omitempty"`
	CreatedAt  time.Time      `json:"created_at"`
}

// ExploitChain represents an ordered chain of primitives that achieve an end-goal.
type ExploitChain struct {
	GoalPrimitive Primitive   `json:"goal_primitive"`
	Steps         []Primitive `json:"steps"`
	TotalSteps    int         `json:"total_steps"`
	Ready         bool        `json:"ready"` // True if all requirements across all steps are satisfied
}

// PrimitiveGraph manages the collection of discovered primitives and computes exploit chains.
type PrimitiveGraph struct {
	mu         sync.RWMutex
	primitives map[string]Primitive
	taskID     int64
	ps         *db.PrimitiveStore
}

// NewPrimitiveGraph initializes an empty PrimitiveGraph.
func NewPrimitiveGraph() *PrimitiveGraph {
	return &PrimitiveGraph{
		primitives: make(map[string]Primitive),
	}
}

// AttachStore attaches a PostgreSQL PrimitiveStore to automatically persist and hydrate primitives.
func (g *PrimitiveGraph) AttachStore(taskID int64, ps *db.PrimitiveStore) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.taskID = taskID
	g.ps = ps
}

// HasStore reports whether a PostgreSQL store is currently attached.
func (g *PrimitiveGraph) HasStore() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.ps != nil && g.taskID > 0
}

// HydrateFromStore loads active primitives from PostgreSQL into the graph.
func (g *PrimitiveGraph) HydrateFromStore(ctx context.Context) error {
	g.mu.RLock()
	ps := g.ps
	taskID := g.taskID
	g.mu.RUnlock()

	if ps == nil || taskID <= 0 {
		return nil
	}
	rows, err := ps.ListByTask(ctx, taskID, "")
	if err != nil {
		return err
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	for _, row := range rows {
		if row == nil {
			continue
		}
		var yields []Capability
		_ = json.Unmarshal(row.Yields, &yields)
		var reqs []Requirement
		_ = json.Unmarshal(row.Requires, &reqs)
		var ctxMap map[string]any
		_ = json.Unmarshal(row.Context, &ctxMap)

		var assetID int64
		if row.AssetID != nil {
			assetID = *row.AssetID
		}
		var sourceNode int64
		if row.SourceNodeID != nil {
			sourceNode = *row.SourceNodeID
		}

		p := Primitive{
			ID:         fmt.Sprintf("prim_%d", row.ID),
			Class:      PrimitiveClass(row.Class),
			Name:       row.Name,
			Confidence: row.Confidence,
			State:      row.State,
			SourceNode: sourceNode,
			AssetID:    assetID,
			Yields:     yields,
			Requires:   reqs,
			Context:    ctxMap,
			CreatedAt:  row.CreatedAt,
		}
		g.primitives[p.ID] = p
	}
	return nil
}

func parseDBPrimitiveID(id string) (int64, bool) {
	raw := strings.TrimPrefix(strings.TrimSpace(id), "prim_")
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// Register adds or updates a typed primitive in the graph, persisting to PostgreSQL if attached.
func (g *PrimitiveGraph) Register(p Primitive) Primitive {
	g.mu.RLock()
	ps := g.ps
	taskID := g.taskID
	var existing SnapshotList
	_ = existing
	g.mu.RUnlock()

	if p.State == "" {
		p.State = "active"
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now()
	}

	// Persist new primitives to PostgreSQL outside the mutex lock so we obtain canonical row IDs.
	var insertedDBID int64
	if ps != nil && taskID > 0 {
		if existingID, isNumeric := parseDBPrimitiveID(p.ID); isNumeric {
			insertedDBID = existingID
		} else if p.ID == "" {
			var assetPtr *int64
			if p.AssetID > 0 {
				v := p.AssetID
				assetPtr = &v
			}
			var srcPtr *int64
			if p.SourceNode > 0 {
				v := p.SourceNode
				srcPtr = &v
			}
			yieldsItems := make([]db.CapabilityItem, 0, len(p.Yields))
			for _, y := range p.Yields {
				yieldsItems = append(yieldsItems, db.CapabilityItem{Type: y.Type, Key: y.Key, Value: y.Value})
			}
			reqsItems := make([]db.CapabilityItem, 0, len(p.Requires))
			for _, r := range p.Requires {
				reqsItems = append(reqsItems, db.CapabilityItem{Type: r.Type, Key: r.Key})
			}
			if row, err := ps.Insert(context.Background(), db.InsertPrimitiveReq{
				TaskID:       taskID,
				AssetID:      assetPtr,
				SourceNodeID: srcPtr,
				Class:        string(p.Class),
				Name:         p.Name,
				Confidence:   p.Confidence,
				Yields:       yieldsItems,
				Requires:     reqsItems,
				Context:      p.Context,
			}); err == nil && row != nil {
				insertedDBID = row.ID
				p.ID = fmt.Sprintf("prim_%d", row.ID)
			}
		}
	}

	g.mu.Lock()
	if p.ID == "" {
		hashInput := fmt.Sprintf("%s:%s:%d:%d", p.Class, p.Name, p.SourceNode, p.AssetID)
		sum := sha256.Sum256([]byte(hashInput))
		p.ID = "prim_" + hex.EncodeToString(sum[:8])
	}
	g.primitives[p.ID] = p

	// Snapshot peers for capability DAG edge linking outside lock.
	var peers []Primitive
	if ps != nil && taskID > 0 && insertedDBID > 0 {
		peers = make([]Primitive, 0, len(g.primitives))
		for _, other := range g.primitives {
			if other.ID != p.ID {
				peers = append(peers, other)
			}
		}
	}
	g.mu.Unlock()

	if ps != nil && taskID > 0 && insertedDBID > 0 {
		ctx := context.Background()
		for _, peer := range peers {
			peerID, ok := parseDBPrimitiveID(peer.ID)
			if !ok {
				continue
			}
			for _, y := range p.Yields {
				for _, r := range peer.Requires {
					if strings.EqualFold(y.Type, r.Type) && strings.EqualFold(y.Key, r.Key) {
						_ = ps.LinkDAG(ctx, taskID, insertedDBID, peerID, y.Type, y.Key)
					}
				}
			}
			for _, r := range p.Requires {
				for _, y := range peer.Yields {
					if strings.EqualFold(y.Type, r.Type) && strings.EqualFold(y.Key, r.Key) {
						_ = ps.LinkDAG(ctx, taskID, peerID, insertedDBID, y.Type, y.Key)
					}
				}
			}
		}
	}

	return p
}

type SnapshotList []Primitive

// Get retrieves a primitive by ID.
func (g *PrimitiveGraph) Get(id string) (Primitive, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	p, ok := g.primitives[id]
	return p, ok
}

// UpdateConfidence updates the verification confidence of an existing primitive
// and syncs valid confidence / mitigation transitions to PostgreSQL if attached.
func (g *PrimitiveGraph) UpdateConfidence(id string, confidence string) bool {
	g.mu.Lock()
	p, ok := g.primitives[id]
	if !ok {
		g.mu.Unlock()
		return false
	}
	p.Confidence = confidence
	if strings.EqualFold(confidence, "remediated") || strings.EqualFold(confidence, "mitigated") {
		p.State = "mitigated"
	}
	g.primitives[id] = p
	ps := g.ps
	g.mu.Unlock()

	if ps != nil {
		if dbID, valid := parseDBPrimitiveID(id); valid {
			ctx := context.Background()
			if strings.EqualFold(confidence, "remediated") || strings.EqualFold(confidence, "mitigated") {
				_ = ps.UpdateState(ctx, dbID, "mitigated")
			} else {
				_ = ps.UpdateConfidence(ctx, dbID, confidence)
			}
		}
	}
	return true
}

// UpdateState updates the lifecycle state of an existing primitive ('active', 'consumed', 'superseded', 'mitigated')
// and persists it to PostgreSQL when attached.
func (g *PrimitiveGraph) UpdateState(id string, state string) bool {
	norm := db.NormalizePrimitiveState(state)
	g.mu.Lock()
	p, ok := g.primitives[id]
	if !ok {
		g.mu.Unlock()
		return false
	}
	p.State = norm
	g.primitives[id] = p
	ps := g.ps
	g.mu.Unlock()

	if ps != nil {
		if dbID, valid := parseDBPrimitiveID(id); valid {
			_ = ps.UpdateState(context.Background(), dbID, norm)
		}
	}
	return true
}

// List returns all active (non-mitigated) primitives.
func (g *PrimitiveGraph) List() []Primitive {
	g.mu.RLock()
	defer g.mu.RUnlock()

	out := make([]Primitive, 0, len(g.primitives))
	for _, p := range g.primitives {
		if strings.EqualFold(p.State, "mitigated") {
			continue
		}
		out = append(out, p)
	}
	return out
}

// AvailableCapabilities aggregates all capabilities currently satisfied by registered primitives.
func (g *PrimitiveGraph) AvailableCapabilities() map[string]Capability {
	g.mu.RLock()
	defer g.mu.RUnlock()

	caps := make(map[string]Capability)
	for _, p := range g.primitives {
		for _, y := range p.Yields {
			key := fmt.Sprintf("%s:%s", strings.ToUpper(y.Type), strings.ToUpper(y.Key))
			caps[key] = y
		}
	}
	return caps
}

// FindChains computes paths leading to any primitive of the target class (e.g. ClassCodeExecution).
func (g *PrimitiveGraph) FindChains(targetClass PrimitiveClass) []ExploitChain {
	g.mu.RLock()
	defer g.mu.RUnlock()

	availableCaps := make(map[string]Capability)
	for _, p := range g.primitives {
		for _, y := range p.Yields {
			key := fmt.Sprintf("%s:%s", strings.ToUpper(y.Type), strings.ToUpper(y.Key))
			availableCaps[key] = y
		}
	}

	var chains []ExploitChain

	// Look for goal nodes matching targetClass
	for _, goal := range g.primitives {
		if goal.Class != targetClass {
			continue
		}

		visited := make(map[string]bool)
		steps, ready := g.resolveDependencies(goal, availableCaps, visited)
		if ready {
			chains = append(chains, ExploitChain{
				GoalPrimitive: goal,
				Steps:         steps,
				TotalSteps:    len(steps),
				Ready:         true,
			})
		}
	}

	return chains
}

// resolveDependencies recursively checks if requirements of a primitive can be fulfilled.
func (g *PrimitiveGraph) resolveDependencies(p Primitive, availableCaps map[string]Capability, visited map[string]bool) ([]Primitive, bool) {
	if visited[p.ID] {
		return nil, false // Cycle detected
	}
	visited[p.ID] = true

	var prerequisiteSteps []Primitive

	// If the primitive has no prerequisites, it's immediately triggerable
	if len(p.Requires) == 0 {
		return []Primitive{p}, true
	}

	// For each requirement, find a primitive that yields it
	for _, req := range p.Requires {
		reqKey := fmt.Sprintf("%s:%s", strings.ToUpper(req.Type), strings.ToUpper(req.Key))
		if _, ok := availableCaps[reqKey]; !ok {
			return nil, false // Requirement not yet satisfied
		}

		// Find the upstream provider primitive
		for _, provider := range g.primitives {
			if provider.ID == p.ID {
				continue
			}
			for _, y := range provider.Yields {
				yKey := fmt.Sprintf("%s:%s", strings.ToUpper(y.Type), strings.ToUpper(y.Key))
				if yKey == reqKey {
					subSteps, ok := g.resolveDependencies(provider, availableCaps, visited)
					if ok {
						prerequisiteSteps = append(prerequisiteSteps, subSteps...)
					}
					break
				}
			}
		}
	}

	// Append self as the final step
	prerequisiteSteps = append(prerequisiteSteps, p)

	// Deduplicate steps preserving order
	dedup := make([]Primitive, 0, len(prerequisiteSteps))
	seen := make(map[string]bool)
	for _, step := range prerequisiteSteps {
		if !seen[step.ID] {
			seen[step.ID] = true
			dedup = append(dedup, step)
		}
	}

	return dedup, true
}
