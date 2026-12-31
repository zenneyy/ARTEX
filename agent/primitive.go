package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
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
	ClassCredentialReuse  PrimitiveClass = "CREDENTIAL_REUSE"  // Harvested keys/tokens/passwords replayed across assets
	ClassPrivEsc          PrimitiveClass = "PRIV_ESCALATION"   // Horizontal/vertical role/UID/OS privilege escalation
	ClassLateralMovement  PrimitiveClass = "LATERAL_MOVEMENT"  // Pivot across cloud/K8s/SSH/DB/internal services
	ClassXSS              PrimitiveClass = "XSS"               // Reflected, stored, or DOM-based script execution
	ClassRaceCondition    PrimitiveClass = "RACE_CONDITION"    // Concurrency/TOCTOU/limit overrun
	ClassBusinessLogic    PrimitiveClass = "BUSINESS_LOGIC"    // Workflow, state-machine, pricing, invariant violations
	ClassSmugglingDesync  PrimitiveClass = "SMUGGLING_DESYNC"  // HTTP/1.1, H2.CL, H2.TE, response-queue desync
	ClassCachePoisoning   PrimitiveClass = "CACHE_POISONING"   // Web cache poisoning or cache deception
	ClassCryptoWeakness   PrimitiveClass = "CRYPTO_WEAKNESS"   // Weak PRNG, signature forgery, oracle, padding flaws
	ClassAIInjection      PrimitiveClass = "AI_INJECTION"      // Prompt/RAG/tool-schema indirect injection
	ClassWeb3DeFi         PrimitiveClass = "WEB3_DEFI"         // Smart contract reentrancy, oracle, flash-loan invariants
	ClassDoSResource      PrimitiveClass = "DOS_RESOURCE"      // Algorithmic complexity or resource exhaustion
	ClassCustomAnomaly    PrimitiveClass = "CUSTOM_ANOMALY"    // Open-world unclassified security anomaly
)

// normalizePrimitiveClass maps free-form CPG, triage, or tool classification strings
// onto canonical PrimitiveClass values while preserving open-world UPPER_SNAKE_CASE
// identifiers (2..64 chars) so novel/zero-day classes never collapse blindly to INFO_LEAK.
func normalizePrimitiveClass(raw string) PrimitiveClass {
	u := strings.ToUpper(strings.TrimSpace(raw))
	u = strings.ReplaceAll(u, "-", "_")
	u = strings.ReplaceAll(u, " ", "_")
	switch PrimitiveClass(u) {
	case ClassInfoLeak, ClassArbitraryRead, ClassArbitraryWrite, ClassMemoryCorruption,
		ClassSSRFPivot, ClassAuthBypass, ClassCodeExecution, ClassCredentialReuse,
		ClassPrivEsc, ClassLateralMovement, ClassXSS, ClassRaceCondition, ClassBusinessLogic,
		ClassSmugglingDesync, ClassCachePoisoning, ClassCryptoWeakness, ClassAIInjection,
		ClassWeb3DeFi, ClassDoSResource, ClassCustomAnomaly:
		return PrimitiveClass(u)
	}
	switch {
	case strings.Contains(u, "XSS") || strings.Contains(u, "DOM_EXEC") || strings.Contains(u, "SCRIPT_INJECTION"):
		return ClassXSS
	case strings.Contains(u, "SSRF"):
		return ClassSSRFPivot
	case strings.Contains(u, "LATERAL"):
		return ClassLateralMovement
	case strings.Contains(u, "PRIV") || strings.Contains(u, "ESCALAT") || strings.Contains(u, "ROOT"):
		return ClassPrivEsc
	case strings.Contains(u, "CREDENTIAL") || strings.Contains(u, "SECRET") || strings.Contains(u, "PASSWORD"):
		return ClassCredentialReuse
	case strings.Contains(u, "RACE") || strings.Contains(u, "TOCTOU") || strings.Contains(u, "CONCURRENCY"):
		return ClassRaceCondition
	case strings.Contains(u, "SMUGGL") || strings.Contains(u, "DESYNC") || strings.Contains(u, "CRLF"):
		return ClassSmugglingDesync
	case strings.Contains(u, "CACHE"):
		return ClassCachePoisoning
	case strings.Contains(u, "BUSINESS") || strings.Contains(u, "PAYMENT") || strings.Contains(u, "PRICE") || strings.Contains(u, "LOGIC") || strings.Contains(u, "WORKFLOW"):
		return ClassBusinessLogic
	case strings.Contains(u, "CRYPTO") || strings.Contains(u, "CIPHER") || strings.Contains(u, "PRNG") || strings.Contains(u, "RSA") || strings.Contains(u, "SIGNATURE"):
		return ClassCryptoWeakness
	case strings.Contains(u, "LLM") || strings.Contains(u, "PROMPT") || strings.Contains(u, "RAG") || strings.Contains(u, "AI_INJECT"):
		return ClassAIInjection
	case strings.Contains(u, "REENTRAN") || strings.Contains(u, "SOLIDITY") || strings.Contains(u, "WEB3") || strings.Contains(u, "DEFI") || strings.Contains(u, "CONTRACT"):
		return ClassWeb3DeFi
	case strings.Contains(u, "AUTH") || strings.Contains(u, "IDOR") || strings.Contains(u, "BOLA") || strings.Contains(u, "BFLA") || strings.Contains(u, "JWT") || strings.Contains(u, "CSRF"):
		return ClassAuthBypass
	case strings.Contains(u, "ARB_WRITE") || strings.Contains(u, "ARBITRARY_WRITE") || strings.Contains(u, "FILE_WRITE") || strings.Contains(u, "OVERWRITE"):
		return ClassArbitraryWrite
	case strings.Contains(u, "ARB_READ") || strings.Contains(u, "ARBITRARY_READ") || strings.Contains(u, "FILE_READ") || strings.Contains(u, "SQLI") || strings.Contains(u, "XXE") || strings.Contains(u, "LFI") || strings.Contains(u, "TRAVERSAL"):
		return ClassArbitraryRead
	case strings.Contains(u, "UAF") || strings.Contains(u, "USE_AFTER_FREE") || strings.Contains(u, "MEM") || strings.Contains(u, "OVERFLOW") || strings.Contains(u, "FORMAT_STRING") || strings.Contains(u, "DOUBLE_FREE") || strings.Contains(u, "HEAP") || strings.Contains(u, "STACK") || strings.Contains(u, "CORRUPTION"):
		return ClassMemoryCorruption
	case strings.Contains(u, "CODE_EXEC") || strings.Contains(u, "RCE") || strings.Contains(u, "CMDI") || strings.Contains(u, "DESERIAL") || strings.Contains(u, "SSTI") || strings.Contains(u, "COMMAND") || strings.Contains(u, "EXEC"):
		return ClassCodeExecution
	case strings.Contains(u, "INFO") || strings.Contains(u, "LEAK") || strings.Contains(u, "DISCLOS"):
		return ClassInfoLeak
	default:
		var clean strings.Builder
		for _, r := range u {
			if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
				clean.WriteRune(r)
			}
		}
		cs := strings.Trim(clean.String(), "_")
		if len(cs) >= 2 {
			if len(cs) > 64 {
				cs = cs[:64]
			}
			return PrimitiveClass(cs)
		}
		return ClassInfoLeak
	}
}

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
	ID            string         `json:"id"`
	Class         PrimitiveClass `json:"class"`
	Name          string         `json:"name"`
	Confidence    string         `json:"confidence"` // "observed", "verified", "inferred"
	State         string         `json:"state,omitempty"`
	SourceNode    int64          `json:"source_node"`
	AssetID       int64          `json:"asset_id"`
	Inherited     bool           `json:"inherited,omitempty"`
	PrincipalTier string         `json:"principal_tier,omitempty"`
	Yields        []Capability   `json:"yields"`
	Requires      []Requirement  `json:"requires"`
	Context       map[string]any `json:"context,omitempty"`
	CreatedAt     time.Time      `json:"created_at"`
}

// PrimitiveDAGEdge represents a hydrated capability-flow edge between two primitives.
type PrimitiveDAGEdge struct {
	TaskID         int64  `json:"task_id"`
	SourceID       string `json:"source_id"`
	TargetID       string `json:"target_id"`
	CapabilityType string `json:"capability_type"`
	CapabilityKey  string `json:"capability_key"`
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
	dagEdges   map[string][]PrimitiveDAGEdge // keyed by TargetID
	taskID     int64
	ps         *db.PrimitiveStore
}

// NewPrimitiveGraph initializes an empty PrimitiveGraph.
func NewPrimitiveGraph() *PrimitiveGraph {
	return &PrimitiveGraph{
		primitives: make(map[string]Primitive),
		dagEdges:   make(map[string][]PrimitiveDAGEdge),
	}
}

// AttachStore attaches a PostgreSQL PrimitiveStore to automatically persist and hydrate primitives.
func (g *PrimitiveGraph) AttachStore(taskID int64, ps *db.PrimitiveStore) {
	g.mu.Lock()
	g.taskID = taskID
	g.ps = ps
	g.mu.Unlock()
	if taskID > 0 && ps != nil {
		GetTaskBlackboard(taskID).AttachPrimitiveStore(ps)
	}
}

// Store returns the attached PrimitiveStore, if any.
func (g *PrimitiveGraph) Store() *db.PrimitiveStore {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.ps
}

// HasStore reports whether a PostgreSQL store is currently attached.
func (g *PrimitiveGraph) HasStore() bool {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.ps != nil && g.taskID > 0
}

// PersistedEdges returns a snapshot of hydrated/persisted capability DAG edges.
func (g *PrimitiveGraph) PersistedEdges() []PrimitiveDAGEdge {
	if g == nil {
		return nil
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	var out []PrimitiveDAGEdge
	for _, list := range g.dagEdges {
		out = append(out, list...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TargetID != out[j].TargetID {
			return out[i].TargetID < out[j].TargetID
		}
		if out[i].SourceID != out[j].SourceID {
			return out[i].SourceID < out[j].SourceID
		}
		return out[i].CapabilityKey < out[j].CapabilityKey
	})
	return out
}

func normalizePrincipalTier(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	switch t {
	case "":
		return ""
	case "anonymous", "unauthenticated", "unauth", "public", "guest":
		return "anon"
	case "root":
		return "local_root"
	default:
		return t
	}
}

func derivePrimitivePrincipalTier(ctxMap map[string]any, class PrimitiveClass, name string, yields []Capability) string {
	if ctxMap != nil {
		for _, k := range []string{"principal_tier", "role", "session_role", "privilege"} {
			if raw, ok := ctxMap[k].(string); ok {
				if norm := normalizePrincipalTier(raw); norm != "" {
					return norm
				}
			}
		}
		if unauth, ok := ctxMap["unauthenticated"].(bool); ok && unauth {
			return "anon"
		}
	}
	for _, y := range yields {
		u := strings.ToUpper(strings.TrimSpace(y.Type + "_" + y.Key))
		switch {
		case strings.Contains(u, "CLOUD_IAM") || strings.Contains(u, "CLOUD_OR_CLUSTER") || strings.Contains(u, "K8S_CONTROL") || strings.Contains(u, "CLUSTER_ADMIN"):
			return "cloud_iam"
		case strings.Contains(u, "LOCAL_ROOT") || strings.Contains(u, "ROOT_ACCESS") || strings.Contains(u, "ROOT_OR_ADMIN") || strings.Contains(u, "ROOT_SHELL"):
			return "local_root"
		case strings.Contains(u, "ADMIN_SESSION") || strings.Contains(u, "ADMIN_JWT") || strings.Contains(u, "FORGED_JWT"):
			return "admin"
		case strings.Contains(u, "SERVICE_API_KEY") || strings.Contains(u, "SERVICE_AUTH"):
			return "service"
		case strings.Contains(u, "USER_B"):
			return "user_b"
		case strings.Contains(u, "USER_A") || strings.Contains(u, "SESSION_TOKEN") || strings.Contains(u, "REUSED_CREDENTIAL") || strings.Contains(u, "PRIVILEGED_SESSION"):
			return "user_a"
		}
	}
	lowName := strings.ToLower(name)
	switch class {
	case ClassPrivEsc:
		switch {
		case strings.Contains(lowName, "root") || strings.Contains(lowName, "sudo") || strings.Contains(lowName, "suid") || strings.Contains(lowName, "kernel"):
			return "local_root"
		case strings.Contains(lowName, "iam") || strings.Contains(lowName, "k8s") || strings.Contains(lowName, "cluster"):
			return "cloud_iam"
		default:
			return "admin"
		}
	case ClassLateralMovement:
		if strings.Contains(lowName, "iam") || strings.Contains(lowName, "cloud") || strings.Contains(lowName, "k8s") {
			return "cloud_iam"
		}
	case ClassCodeExecution:
		if strings.Contains(lowName, "local_root") || strings.Contains(lowName, "root shell") || strings.Contains(lowName, "root_access") {
			return "local_root"
		}
	}
	return ""
}

func (g *PrimitiveGraph) resolveDirectSourceTaskIDs(ctx context.Context, taskID int64, ps *db.PrimitiveStore) []int64 {
	if taskID <= 0 {
		return nil
	}
	oodaTaskStoresMu.RLock()
	ts := oodaTaskStores[taskID].ts
	oodaTaskStoresMu.RUnlock()
	if ts != nil {
		if sources, err := ts.DirectSourceStores(); err == nil {
			out := make([]int64, 0, len(sources))
			for _, src := range sources {
				if src.Task.TaskID > 0 {
					out = append(out, src.Task.TaskID)
					if len(out) >= db.MaxTaskSourceCount {
						break
					}
				}
			}
			return out
		}
	}
	if ps != nil {
		if ids, err := ps.DirectSourceTaskIDs(ctx, taskID); err == nil {
			return ids
		}
	}
	return nil
}

// HydrateFromStore loads active primitives (and direct source inherited primitives + DAG edges)
// from PostgreSQL into the graph, and hydrates TaskBlackboard persisted state.
func (g *PrimitiveGraph) HydrateFromStore(ctx context.Context) error {
	g.mu.RLock()
	ps := g.ps
	taskID := g.taskID
	g.mu.RUnlock()

	if ps == nil || taskID <= 0 {
		return nil
	}
	sourceIDs := g.resolveDirectSourceTaskIDs(ctx, taskID, ps)
	rows, err := ps.ListByTaskWithSources(ctx, taskID, sourceIDs)
	if err != nil {
		return err
	}
	edges, _ := ps.ListEdgesByTaskWithSources(ctx, taskID, sourceIDs)

	g.mu.Lock()
	if g.dagEdges == nil {
		g.dagEdges = make(map[string][]PrimitiveDAGEdge)
	}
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
		class := normalizePrimitiveClass(row.Class)
		inherited := row.Inherited || row.TaskID != taskID
		tier := derivePrimitivePrincipalTier(ctxMap, class, row.Name, yields)

		p := Primitive{
			ID:            fmt.Sprintf("prim_%d", row.ID),
			Class:         class,
			Name:          row.Name,
			Confidence:    row.Confidence,
			State:         row.State,
			SourceNode:    sourceNode,
			AssetID:       assetID,
			Inherited:     inherited,
			PrincipalTier: tier,
			Yields:        yields,
			Requires:      reqs,
			Context:       ctxMap,
			CreatedAt:     row.CreatedAt,
		}
		if prev, exists := g.primitives[p.ID]; exists && inherited && strings.EqualFold(prev.State, "consumed") {
			p.State = prev.State
		}
		g.primitives[p.ID] = p
	}
	edgeSeen := make(map[string]bool, len(edges))
	g.dagEdges = make(map[string][]PrimitiveDAGEdge)
	for _, e := range edges {
		srcID := fmt.Sprintf("prim_%d", e.SourcePrimID)
		dstID := fmt.Sprintf("prim_%d", e.TargetPrimID)
		capType := strings.ToUpper(strings.TrimSpace(e.CapabilityType))
		capKey := strings.ToUpper(strings.TrimSpace(e.CapabilityKey))
		k := srcID + "|" + dstID + "|" + capType + "|" + capKey
		if edgeSeen[k] {
			continue
		}
		edgeSeen[k] = true
		g.dagEdges[dstID] = append(g.dagEdges[dstID], PrimitiveDAGEdge{
			TaskID:         e.TaskID,
			SourceID:       srcID,
			TargetID:       dstID,
			CapabilityType: capType,
			CapabilityKey:  capKey,
		})
	}
	g.mu.Unlock()

	tb := GetTaskBlackboard(taskID)
	tb.AttachPrimitiveStore(ps)
	_ = tb.HydrateState(ctx)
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

func sanitizePrimitiveContext(in map[string]any) map[string]any {
	if len(in) == 0 {
		return in
	}
	maxFieldBytes := EffectiveMaxFieldBytes()
	if maxFieldBytes <= 0 {
		return in
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		if s, ok := v.(string); ok && len(s) > maxFieldBytes {
			out[k] = truncateUTF8Bytes(s, maxFieldBytes) + "...[truncated]"
		} else {
			out[k] = v
		}
	}
	return out
}

type primitiveDAGEdge struct {
	sourceID int64
	targetID int64
	capType  string
	capKey   string
}

// Register adds or updates a typed primitive in the graph, persisting to PostgreSQL if attached.
func (g *PrimitiveGraph) Register(p Primitive) Primitive {
	g.mu.RLock()
	ps := g.ps
	taskID := g.taskID
	g.mu.RUnlock()

	stateExplicit := strings.TrimSpace(p.State) != ""
	if !stateExplicit {
		p.State = "active"
	} else {
		p.State = db.NormalizePrimitiveState(p.State)
	}
	if p.CreatedAt.IsZero() {
		p.CreatedAt = time.Now()
	}
	p.Class = normalizePrimitiveClass(string(p.Class))
	p.Context = sanitizePrimitiveContext(p.Context)
	inferDefaultPrimitiveYields(&p)
	p.PrincipalTier = normalizePrincipalTier(p.PrincipalTier)
	if p.PrincipalTier == "" {
		p.PrincipalTier = derivePrimitivePrincipalTier(p.Context, p.Class, p.Name, p.Yields)
	}
	if p.PrincipalTier != "" {
		cloned := make(map[string]any, len(p.Context)+1)
		for k, v := range p.Context {
			cloned[k] = v
		}
		cloned["principal_tier"] = p.PrincipalTier
		p.Context = cloned
	}

	g.mu.RLock()
	prevExisting, hasPrevExisting := g.primitives[p.ID]
	g.mu.RUnlock()
	isInherited := p.Inherited || (hasPrevExisting && prevExisting.Inherited)
	if isInherited {
		p.Inherited = true
	}

	// Persist new or updated non-inherited primitives to PostgreSQL outside the mutex lock so we obtain canonical row IDs.
	var insertedDBID int64
	if ps != nil && taskID > 0 && !isInherited {
		if existingID, isNumeric := parseDBPrimitiveID(p.ID); isNumeric {
			insertedDBID = existingID
			if !stateExplicit {
				g.mu.RLock()
				prev, hasPrev := g.primitives[p.ID]
				g.mu.RUnlock()
				if hasPrev && (strings.EqualFold(prev.State, "consumed") || strings.EqualFold(prev.State, "mitigated") || strings.EqualFold(prev.State, "superseded")) {
					p.State = prev.State
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if p.Confidence != "" {
				_ = ps.UpdateConfidence(ctx, existingID, p.Confidence)
			}
			if stateExplicit && p.State != "" {
				_ = ps.UpdateState(ctx, existingID, p.State)
			} else if !stateExplicit {
				if row, gerr := ps.GetByID(ctx, existingID); gerr == nil && row != nil {
					if strings.TrimSpace(row.State) != "" {
						p.State = db.NormalizePrimitiveState(row.State)
					}
					if strings.TrimSpace(row.Confidence) != "" && p.Confidence == "" {
						p.Confidence = db.NormalizePrimitiveConfidence(row.Confidence)
					}
					if len(row.Context) > 0 {
						var dbCtx map[string]any
						if json.Unmarshal(row.Context, &dbCtx) == nil && len(dbCtx) > 0 {
							p.Context = sanitizePrimitiveContext(dbCtx)
						}
					}
				}
			}
			cancel()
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
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			row, err := ps.Insert(ctx, db.InsertPrimitiveReq{
				TaskID:       taskID,
				AssetID:      assetPtr,
				SourceNodeID: srcPtr,
				Class:        string(p.Class),
				Name:         p.Name,
				Confidence:   p.Confidence,
				Yields:       yieldsItems,
				Requires:     reqsItems,
				Context:      p.Context,
			})
			cancel()
			if err == nil && row != nil {
				insertedDBID = row.ID
				p.ID = fmt.Sprintf("prim_%d", row.ID)
				if strings.TrimSpace(row.State) != "" {
					p.State = db.NormalizePrimitiveState(row.State)
				}
				if strings.TrimSpace(row.Confidence) != "" {
					p.Confidence = db.NormalizePrimitiveConfidence(row.Confidence)
				}
				if len(row.Context) > 0 {
					var mergedCtx map[string]any
					if json.Unmarshal(row.Context, &mergedCtx) == nil && len(mergedCtx) > 0 {
						p.Context = sanitizePrimitiveContext(mergedCtx)
					}
				}
				if p.AssetID == 0 && row.AssetID != nil {
					p.AssetID = *row.AssetID
				}
				if p.SourceNode == 0 && row.SourceNodeID != nil {
					p.SourceNode = *row.SourceNodeID
				}
			}
		}
	}

	g.mu.Lock()
	if p.ID == "" {
		hashInput := fmt.Sprintf("%s:%s:%d:%d", p.Class, p.Name, p.SourceNode, p.AssetID)
		sum := sha256.Sum256([]byte(hashInput))
		p.ID = "prim_" + hex.EncodeToString(sum[:16])
	}
	if prev, ok := g.primitives[p.ID]; ok {
		if p.Confidence == "" {
			p.Confidence = prev.Confidence
		}
		if p.State == "active" && (strings.EqualFold(prev.State, "consumed") || strings.EqualFold(prev.State, "mitigated")) {
			p.State = prev.State
		}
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

	if ps != nil && taskID > 0 && insertedDBID > 0 && len(peers) > 0 {
		seenEdge := make(map[primitiveDAGEdge]bool)
		var edges []primitiveDAGEdge
		addEdge := func(src, dst int64, capType, capKey string) {
			e := primitiveDAGEdge{
				sourceID: src,
				targetID: dst,
				capType:  strings.ToUpper(strings.TrimSpace(capType)),
				capKey:   strings.ToUpper(strings.TrimSpace(capKey)),
			}
			if !seenEdge[e] {
				seenEdge[e] = true
				edges = append(edges, e)
			}
		}
		for _, peer := range peers {
			peerID, ok := parseDBPrimitiveID(peer.ID)
			if !ok {
				continue
			}
			for _, y := range p.Yields {
				for _, r := range peer.Requires {
					if strings.EqualFold(y.Type, r.Type) && strings.EqualFold(y.Key, r.Key) {
						addEdge(insertedDBID, peerID, y.Type, y.Key)
					}
				}
			}
			for _, r := range p.Requires {
				for _, y := range peer.Yields {
					if strings.EqualFold(y.Type, r.Type) && strings.EqualFold(y.Key, r.Key) {
						addEdge(peerID, insertedDBID, y.Type, y.Key)
					}
				}
			}
		}
		if len(edges) > 0 {
			go func(store *db.PrimitiveStore, tid int64, batch []primitiveDAGEdge) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				for _, e := range batch {
					_ = store.LinkDAG(ctx, tid, e.sourceID, e.targetID, e.capType, e.capKey)
				}
			}(ps, taskID, edges)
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
	inherited := p.Inherited
	g.mu.Unlock()

	if ps != nil && !inherited {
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
// and persists it to PostgreSQL when attached (unless the primitive is inherited from a source task).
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
	inherited := p.Inherited
	g.mu.Unlock()

	if ps != nil && !inherited {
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

// inferConditionalPrimitiveRequires attaches canonical prerequisites when explicit
// text cues match conditional scoping (post-auth/admin, internal/vpc/second-order, cache poison),
// aligned with classifyBurpIssueForGraph. Callers should only apply this to non-verified findings
// so verified findings never turn into unsatisfied IncompleteChains.
func inferConditionalPrimitiveRequires(pClass PrimitiveClass, text string) []Requirement {
	low := strings.ToLower(strings.TrimSpace(text))
	if low == "" {
		return nil
	}
	isAuthScoped := strings.Contains(low, "authenticated") ||
		strings.Contains(low, "post-auth") ||
		strings.Contains(low, "admin only") ||
		strings.Contains(low, "privileged")
	isInternalPivot := strings.Contains(low, "internal") ||
		strings.Contains(low, "vpc") ||
		strings.Contains(low, "metadata") ||
		strings.Contains(low, "second-order")

	var reqs []Requirement
	addReq := func(t, k string) {
		for _, r := range reqs {
			if strings.EqualFold(r.Type, t) && strings.EqualFold(r.Key, k) {
				return
			}
		}
		reqs = append(reqs, Requirement{Type: t, Key: k})
	}

	if strings.Contains(low, "cache poison") || pClass == ClassCachePoisoning {
		addReq("CLIENT_EXECUTION", "DOM_SCRIPT_EXECUTION")
	}
	if isInternalPivot {
		addReq("INTERNAL_ACCESS", "INTERNAL_NETWORK")
	} else if isAuthScoped {
		addReq("TOKEN", "ADMIN_SESSION")
	}
	return reqs
}

// inferDefaultPrimitiveYields attaches canonical capability outputs when a primitive omits explicit yields
// so discovered findings can compose automatically into downstream N-hop chains.
func inferDefaultPrimitiveYields(p *Primitive) {
	if p == nil || len(p.Yields) > 0 {
		return
	}
	switch p.Class {
	case ClassInfoLeak:
		p.Yields = []Capability{
			{Type: "BASE_ADDRESS", Key: "KASLR_SLIDE"},
			{Type: "SECRET", Key: "LEAKED_CREDENTIAL"},
		}
	case ClassArbitraryRead:
		p.Yields = []Capability{
			{Type: "FILE_READ", Key: "SENSITIVE_FILE"},
			{Type: "BASE_ADDRESS", Key: "MEMORY_MAP"},
		}
	case ClassSSRFPivot:
		p.Yields = []Capability{
			{Type: "INTERNAL_ACCESS", Key: "INTERNAL_NETWORK"},
		}
	case ClassAuthBypass:
		p.Yields = []Capability{
			{Type: "TOKEN", Key: "ADMIN_SESSION"},
		}
	case ClassMemoryCorruption:
		p.Yields = []Capability{
			{Type: "ARBITRARY_WRITE", Key: "MEMORY_OVERWRITE"},
		}
	case ClassArbitraryWrite:
		p.Yields = []Capability{
			{Type: "CODE_EXECUTION", Key: "CONTROL_FLOW"},
		}
	case ClassCredentialReuse:
		p.Yields = []Capability{
			{Type: "TOKEN", Key: "REUSED_CREDENTIAL"},
			{Type: "AUTH_ACCESS", Key: "PRIVILEGED_SESSION"},
		}
	case ClassPrivEsc:
		p.Yields = []Capability{
			{Type: "EXECUTION", Key: "PRIVILEGED_EXECUTION"},
			{Type: "AUTH_ACCESS", Key: "ROOT_OR_ADMIN"},
		}
	case ClassLateralMovement:
		p.Yields = []Capability{
			{Type: "INTERNAL_ACCESS", Key: "PIVOT_HOST_ACCESS"},
			{Type: "SERVICE_ACCESS", Key: "LATERAL_TARGET"},
		}
	case ClassCodeExecution:
		p.Yields = []Capability{
			{Type: "EXECUTION", Key: "REMOTE_CODE_EXECUTION"},
			{Type: "INTERNAL_ACCESS", Key: "HOST_PIVOT"},
		}
	case ClassXSS:
		p.Yields = []Capability{
			{Type: "CLIENT_EXECUTION", Key: "DOM_SCRIPT_EXECUTION"},
			{Type: "TOKEN", Key: "SESSION_HIJACK"},
		}
	case ClassRaceCondition:
		p.Yields = []Capability{
			{Type: "RACE_WINDOW", Key: "TOCTOU_CONCURRENCY"},
			{Type: "AUTH_ACCESS", Key: "INVARIANT_BYPASS"},
		}
	case ClassBusinessLogic:
		p.Yields = []Capability{
			{Type: "AUTH_ACCESS", Key: "BUSINESS_INVARIANT_BYPASS"},
			{Type: "TOKEN", Key: "WORKFLOW_SKIP"},
		}
	case ClassSmugglingDesync:
		p.Yields = []Capability{
			{Type: "HTTP_DESYNC", Key: "REQUEST_SMUGGLE"},
			{Type: "TOKEN", Key: "CAPTURED_REQUEST_CREDENTIAL"},
		}
	case ClassCachePoisoning:
		p.Yields = []Capability{
			{Type: "CACHE_POISON", Key: "POISONED_SHARED_RESPONSE"},
			{Type: "CLIENT_EXECUTION", Key: "CACHED_SCRIPT_EXECUTION"},
		}
	case ClassCryptoWeakness:
		p.Yields = []Capability{
			{Type: "SECRET", Key: "FORGEABLE_TOKEN_OR_CIPHER"},
			{Type: "TOKEN", Key: "FORGED_SESSION"},
		}
	case ClassAIInjection:
		p.Yields = []Capability{
			{Type: "TOOL_ABUSE", Key: "LLM_INDIRECT_INVOCATION"},
			{Type: "SECRET", Key: "RAG_DATA_EXFIL"},
		}
	case ClassWeb3DeFi:
		p.Yields = []Capability{
			{Type: "INVARIANT_BREACH", Key: "CONTRACT_STATE_DRAIN"},
		}
	}
	// Augment with domain-specific yields hinted by primitive name when generic class defaults ran
	lowName := strings.ToLower(p.Name)
	addUniqueYield := func(t, k string) {
		for _, existing := range p.Yields {
			if strings.EqualFold(existing.Type, t) && strings.EqualFold(existing.Key, k) {
				return
			}
		}
		p.Yields = append(p.Yields, Capability{Type: t, Key: k})
	}
	switch {
	case strings.Contains(lowName, "cors") || strings.Contains(lowName, "open redirect") || strings.Contains(lowName, "oauth"):
		addUniqueYield("TOKEN", "OAUTH_OR_CROSS_ORIGIN_TOKEN")
		addUniqueYield("AUTH_ACCESS", "SESSION_PIVOT")
	case strings.Contains(lowName, "apk") || strings.Contains(lowName, "webview") || strings.Contains(lowName, "exported") || strings.Contains(lowName, "provider") || strings.Contains(lowName, "firebase"):
		addUniqueYield("SECRET", "MOBILE_TOKEN_OR_CONFIG")
		addUniqueYield("AUTH_ACCESS", "EXPORTED_IPC_OR_BACKEND")
	case strings.Contains(lowName, "imds") || strings.Contains(lowName, "iam") || strings.Contains(lowName, "kube") || strings.Contains(lowName, "metadata"):
		addUniqueYield("SECRET", "CLOUD_IAM_CREDENTIALS")
		addUniqueYield("INTERNAL_ACCESS", "CLOUD_OR_CLUSTER_PIVOT")
	case strings.Contains(lowName, "jwt") || strings.Contains(lowName, "kid") || strings.Contains(lowName, "jwk"):
		addUniqueYield("TOKEN", "FORGED_JWT_CLAIM")
		addUniqueYield("AUTH_ACCESS", "PRIVILEGED_SESSION")
	case strings.Contains(lowName, "ssti") || strings.Contains(lowName, "deserial") || strings.Contains(lowName, "xxe"):
		addUniqueYield("INTERNAL_ACCESS", "SERVER_SIDE_FILE_OR_EXEC")
	}
}

// AvailableCapabilities aggregates all capabilities currently satisfied by active/consumed (non-mitigated) primitives.
func (g *PrimitiveGraph) AvailableCapabilities() map[string]Capability {
	g.mu.RLock()
	defer g.mu.RUnlock()

	caps := make(map[string]Capability)
	keys := make([]string, 0, len(g.primitives))
	for id := range g.primitives {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		p := g.primitives[id]
		if strings.EqualFold(p.State, "mitigated") {
			continue
		}
		for _, y := range p.Yields {
			key := fmt.Sprintf("%s:%s", strings.ToUpper(y.Type), strings.ToUpper(y.Key))
			caps[key] = y
		}
	}
	return caps
}

// AvailableCapabilityProviders maps each canonical CAP:KEY to sorted matching active/consumed providers.
func (g *PrimitiveGraph) AvailableCapabilityProviders() map[string][]Primitive {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.availableProvidersLocked()
}

func (g *PrimitiveGraph) availableProvidersLocked() map[string][]Primitive {
	providers := make(map[string][]Primitive)
	keys := make([]string, 0, len(g.primitives))
	for id := range g.primitives {
		keys = append(keys, id)
	}
	sort.Strings(keys)
	for _, id := range keys {
		p := g.primitives[id]
		if strings.EqualFold(p.State, "mitigated") {
			continue
		}
		for _, y := range p.Yields {
			key := fmt.Sprintf("%s:%s", strings.ToUpper(y.Type), strings.ToUpper(y.Key))
			providers[key] = append(providers[key], p)
		}
	}
	return providers
}

// ResolveChainDependencies resolves transitive N-hop prerequisites for goal with backtracking.
func (g *PrimitiveGraph) ResolveChainDependencies(goal Primitive) ([]Primitive, bool) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	providers := g.availableProvidersLocked()
	return g.resolveDependenciesWithProviders(goal, providers, make(map[string]bool))
}

// FindChains computes paths leading to any active primitive of the target class (e.g. ClassCodeExecution).
// Both "mitigated" and already settled "consumed" goals are skipped as top-level goals, while
// "consumed" intermediates continue supplying Yields toward downstream multi-hop chains.
func (g *PrimitiveGraph) FindChains(targetClass PrimitiveClass) []ExploitChain {
	g.mu.RLock()
	defer g.mu.RUnlock()

	providers := g.availableProvidersLocked()
	var chains []ExploitChain

	keys := make([]string, 0, len(g.primitives))
	for id := range g.primitives {
		keys = append(keys, id)
	}
	sort.Strings(keys)

	// Look for active goal nodes matching targetClass deterministically
	for _, id := range keys {
		goal := g.primitives[id]
		if goal.Class != targetClass || strings.EqualFold(goal.State, "mitigated") || strings.EqualFold(goal.State, "consumed") {
			continue
		}

		steps, ready := g.resolveDependenciesWithProviders(goal, providers, make(map[string]bool))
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

func cloneVisitedMap(src map[string]bool) map[string]bool {
	dst := make(map[string]bool, len(src)+1)
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// resolveDependencies recursively checks if requirements of a primitive can be fulfilled.
func (g *PrimitiveGraph) resolveDependencies(p Primitive, availableCaps map[string]Capability, visited map[string]bool) ([]Primitive, bool) {
	providers := make(map[string][]Primitive)
	for _, prov := range g.primitives {
		if strings.EqualFold(prov.State, "mitigated") {
			continue
		}
		for _, y := range prov.Yields {
			key := fmt.Sprintf("%s:%s", strings.ToUpper(y.Type), strings.ToUpper(y.Key))
			providers[key] = append(providers[key], prov)
		}
	}
	for k := range providers {
		sort.Slice(providers[k], func(i, j int) bool {
			return providers[k][i].ID < providers[k][j].ID
		})
	}
	return g.resolveDependenciesWithProviders(p, providers, visited)
}

func (g *PrimitiveGraph) resolveDependenciesWithProviders(p Primitive, providers map[string][]Primitive, visited map[string]bool) ([]Primitive, bool) {
	if strings.EqualFold(p.State, "mitigated") || visited[p.ID] {
		return nil, false // Mitigated or cycle detected
	}
	branchVisited := cloneVisitedMap(visited)
	branchVisited[p.ID] = true

	// If the primitive has no prerequisites, it's immediately triggerable
	if len(p.Requires) == 0 {
		return []Primitive{p}, true
	}

	var prerequisiteSteps []Primitive

	// For each requirement, backtrack across sorted providers (and persisted DAG edges) using isolated branch visited state
	for _, req := range p.Requires {
		reqKey := fmt.Sprintf("%s:%s", strings.ToUpper(req.Type), strings.ToUpper(req.Key))
		cands := providers[reqKey]
		resolved := false
		for _, provider := range cands {
			if provider.ID == p.ID {
				continue
			}
			subSteps, ok := g.resolveDependenciesWithProviders(provider, providers, branchVisited)
			if ok {
				prerequisiteSteps = append(prerequisiteSteps, subSteps...)
				resolved = true
				break
			}
		}
		if !resolved && len(g.dagEdges[p.ID]) > 0 {
			for _, edge := range g.dagEdges[p.ID] {
				if !strings.EqualFold(edge.CapabilityType, req.Type) || !strings.EqualFold(edge.CapabilityKey, req.Key) {
					continue
				}
				if provider, exists := g.primitives[edge.SourceID]; exists && provider.ID != p.ID {
					subSteps, ok := g.resolveDependenciesWithProviders(provider, providers, branchVisited)
					if ok {
						prerequisiteSteps = append(prerequisiteSteps, subSteps...)
						resolved = true
						break
					}
				}
			}
		}
		if !resolved {
			return nil, false
		}
	}

	// Append self as the final step
	prerequisiteSteps = append(prerequisiteSteps, p)

	// Deduplicate steps preserving topological order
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
