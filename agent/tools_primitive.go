package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// RecordPrimitiveInput represents the parameters passed by an agent to record a primitive.
type RecordPrimitiveInput struct {
	Class      string         `json:"class"`      // INFO_LEAK, ARBITRARY_READ, ARBITRARY_WRITE, MEMORY_CORRUPTION, SSRF_PIVOT, AUTH_BYPASS, CODE_EXECUTION
	Name       string         `json:"name"`       // e.g. "Cloud Metadata Credential Extraction"
	Confidence string         `json:"confidence"` // observed, verified, inferred
	AssetID    int64          `json:"asset_id"`
	Yields     []Capability   `json:"yields"`
	Requires   []Requirement  `json:"requires"`
	Context    map[string]any `json:"context,omitempty"`
}

// recordPrimitive creates the tool for registering typed primitives.
func (t *ToolSet) recordPrimitive() actool.CoreTool {
	return writeTool(
		"record_primitive",
		"Register a newly discovered, typed exploitation primitive (e.g. memory leak, SSRF pivot, auth bypass, RCE) into the operational exploit graph for automated chaining.",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"class": map[string]any{
					"type":        "string",
					"enum":        []any{"INFO_LEAK", "ARBITRARY_READ", "ARBITRARY_WRITE", "MEMORY_CORRUPTION", "SSRF_PIVOT", "AUTH_BYPASS", "CODE_EXECUTION"},
					"description": "Category of the operational capability.",
				},
				"name": map[string]any{
					"type":        "string",
					"description": "Descriptive title of the primitive.",
				},
				"confidence": map[string]any{
					"type":        "string",
					"enum":        []any{"observed", "verified", "inferred"},
					"description": "Verification confidence level.",
				},
				"asset_id": map[string]any{
					"type":        "integer",
					"description": "Associated asset ID.",
				},
				"yields": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"type": map[string]any{"type": "string"},
							"key":  map[string]any{"type": "string"},
							"value": map[string]any{"type": "string"},
						},
						"required": []any{"type", "key"},
					},
					"description": "Capabilities or values granted upon execution.",
				},
				"requires": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"type": map[string]any{"type": "string"},
							"key":  map[string]any{"type": "string"},
						},
						"required": []any{"type", "key"},
					},
					"description": "Prerequisites needed to weaponize this primitive.",
				},
				"context": map[string]any{
					"type":        "object",
					"description": "Arbitrary technical parameters or extraction metadata.",
				},
			},
			"required": []any{"class", "name"},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in RecordPrimitiveInput
			if err := json.Unmarshal(input, &in); err != nil {
				return jsonResult(map[string]any{"error": fmt.Sprintf("invalid input: %v", err)})
			}

			pg := t.PrimitiveGraph()
			if pg == nil {
				return jsonResult(map[string]any{"error": "primitive graph engine not initialized"})
			}

			p := Primitive{
				Class:      PrimitiveClass(in.Class),
				Name:       in.Name,
				Confidence: in.Confidence,
				SourceNode: t.ownerNode,
				AssetID:    in.AssetID,
				Yields:     in.Yields,
				Requires:   in.Requires,
				Context:    in.Context,
			}

			registered := pg.Register(p)

			// Fallback direct persistence when callers manually set t.ps without pg.AttachStore.
			if !pg.HasStore() && t.ps != nil && t.taskID > 0 {
				var assetIDPtr *int64
				if in.AssetID > 0 {
					assetIDPtr = &in.AssetID
				}
				var sourceNodePtr *int64
				if t.ownerNode > 0 {
					sourceNodePtr = &t.ownerNode
				}

				var yieldsItems []db.CapabilityItem
				for _, y := range in.Yields {
					yieldsItems = append(yieldsItems, db.CapabilityItem{Type: y.Type, Key: y.Key, Value: y.Value})
				}
				var reqsItems []db.CapabilityItem
				for _, r := range in.Requires {
					reqsItems = append(reqsItems, db.CapabilityItem{Type: r.Type, Key: r.Key})
				}

				_, _ = t.ps.Insert(ctx, db.InsertPrimitiveReq{
					TaskID:       t.taskID,
					AssetID:      assetIDPtr,
					SourceNodeID: sourceNodePtr,
					Class:        in.Class,
					Name:         in.Name,
					Confidence:   in.Confidence,
					Yields:       yieldsItems,
					Requires:     reqsItems,
					Context:      in.Context,
				})
			}

			return jsonResult(map[string]any{
				"status":    "registered",
				"primitive": registered,
			})
		},
	)
}

// resolveChains creates the tool for computing exploit paths.
func (t *ToolSet) resolveChains() actool.CoreTool {
	return readTool(
		"resolve_exploit_chains",
		"Analyze registered primitives and compute complete, multi-stage exploit chains leading to a target objective (such as CODE_EXECUTION or DATA_EXFIL).",
		map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target_class": map[string]any{
					"type":        "string",
					"enum":        []any{"CODE_EXECUTION", "AUTH_BYPASS", "ARBITRARY_WRITE", "ARBITRARY_READ"},
					"default":     "CODE_EXECUTION",
					"description": "Target objective class for the exploit chain.",
				},
			},
		},
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var in struct {
				TargetClass string `json:"target_class"`
			}
			_ = json.Unmarshal(input, &in)
			if in.TargetClass == "" {
				in.TargetClass = string(ClassCodeExecution)
			}

			pg := t.PrimitiveGraph()
			if pg == nil {
				return jsonResult(map[string]any{"error": "primitive graph engine not initialized"})
			}

			chains := pg.FindChains(PrimitiveClass(in.TargetClass))
			return jsonResult(map[string]any{
				"chains":       chains,
				"total_chains": len(chains),
			})
		},
	)
}
