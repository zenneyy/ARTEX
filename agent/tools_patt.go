package agent

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/payload"
	actool "github.com/Autumn-27/norma/tool"
)

var pattRepoDir atomic.Value // string

// SetPATTRepoDir configures the local swisskyrepo/PayloadsAllTheThings directory used by
// payload_corpus_* agent tools.
func SetPATTRepoDir(dir string) {
	clean := strings.TrimSpace(dir)
	if clean != "" {
		clean = filepath.Clean(clean)
	}
	pattRepoDir.Store(clean)
}

// PATTRepoDir resolves the active PayloadsAllTheThings checkout directory.
func PATTRepoDir() string {
	if v, ok := pattRepoDir.Load().(string); ok && strings.TrimSpace(v) != "" {
		return v
	}
	if env := strings.TrimSpace(os.Getenv("ARTEX_PATT_DIR")); env != "" {
		return filepath.Clean(env)
	}
	for _, cand := range []string{"/app/data/payloadsallthethings", filepath.Join("data", "payloadsallthethings")} {
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return cand
		}
	}
	return ""
}

func pattUnavailableResult(dir string) map[string]any {
	return map[string]any{
		"available": false,
		"dir":       dir,
		"error":     "PayloadsAllTheThings local corpus is not synced yet",
		"remedy":    "Click Sync / Update on Payload Lab (/system/payload-lab) or POST /api/payloads/patt/sync to automatically clone/connect PayloadsAllTheThings, or load Skill(\"payload-craft-and-waf-bypass\")",
	}
}

func (t *ToolSet) payloadCorpusSearch() actool.CoreTool {
	return readTool(
		"payload_corpus_search",
		"Search ARTEX's synced local swisskyrepo/PayloadsAllTheThings corpus by vulnerability class, WAF bypass technique, parser differential, or payload keywords. Prefer this before guessing payloads when filters/WAFs block probes; follow up with payload_corpus_get on interesting rel_path sections.",
		obj(map[string]any{
			"query":          str("Search keywords (e.g. 'svg xss waf', 'jinja2 ssti filter', 'gopher redis ssrf', 'jackson deserialization')"),
			"category":       str("Optional top-level topic filter substring or slug (e.g. 'XSS Injection', 'sql-injection')"),
			"wordlists_only": map[string]any{"type": "boolean", "description": "If true, match only Intruder/Intruders fuzz wordlists"},
			"limit":          intp("Maximum number of ranked hits to return (default 8, max 50)"),
		}, "query"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Query         string `json:"query"`
				Category      string `json:"category"`
				WordlistsOnly bool   `json:"wordlists_only"`
				Limit         int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			dir := PATTRepoDir()
			if dir == "" {
				return jsonResult(pattUnavailableResult(dir))
			}
			limit := a.Limit
			if limit <= 0 {
				capProf := EffectiveCapabilityProfile(t.taskID)
				if capProf.IsKnobUnlimited(capProf.PATTSearchLimit) {
					limit = math.MaxInt32
				} else if capProf.PATTSearchLimit > 0 {
					limit = capProf.PATTSearchLimit
				} else {
					limit = 8
				}
			}
			hits, err := payload.SearchPATT(dir, a.Query, a.Category, a.WordlistsOnly, limit)
			if err != nil {
				res := pattUnavailableResult(dir)
				res["error"] = err.Error()
				return jsonResult(res)
			}
			st := payload.InspectPATT(ctx, dir)
			return jsonResult(map[string]any{
				"available":      true,
				"dir":            st.Dir,
				"commit_sha":     st.CommitSHA,
				"full_history":   st.FullHistory,
				"category_count": st.CategoryCount,
				"wordlist_count": st.WordlistCount,
				"count":          len(hits),
				"hits":           hits,
			})
		},
	)
}

func (t *ToolSet) payloadCorpusGet() actool.CoreTool {
	return readTool(
		"payload_corpus_get",
		"Read a line-bounded section or wordlist slice from PayloadsAllTheThings (by rel_path returned from payload_corpus_search or payload_corpus_wordlists) without overflowing context.",
		obj(map[string]any{
			"rel_path":    str("Relative path inside PayloadsAllTheThings, e.g. 'XSS Injection/README.md'"),
			"start_line":  intp("1-based start line (default 1)"),
			"limit_lines": intp("Number of lines to read (default 200, max 1000)"),
		}, "rel_path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				RelPath    string `json:"rel_path"`
				StartLine  int    `json:"start_line"`
				LimitLines int    `json:"limit_lines"`
			}
			_ = json.Unmarshal(in, &a)
			dir := PATTRepoDir()
			if dir == "" {
				return jsonResult(pattUnavailableResult(dir))
			}
			content, totalLines, resolvedRel, err := payload.ReadPATTFile(dir, a.RelPath, a.StartLine, a.LimitLines)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			start := a.StartLine
			if start <= 0 {
				start = 1
			}
			limit := a.LimitLines
			if limit <= 0 {
				limit = 200
			}
			if limit > 1000 {
				limit = 1000
			}
			end := start + limit - 1
			if end > totalLines {
				end = totalLines
			}
			truncated := false
			if tLim := EffectiveTruncateLimit(); tLim > 0 && len(content) > tLim {
				content = truncateUTF8Bytes(content, tLim)
				truncated = true
			}
			out := map[string]any{
				"rel_path":    resolvedRel,
				"abs_path":    filepath.Join(dir, filepath.FromSlash(resolvedRel)),
				"start_line":  start,
				"end_line":    end,
				"total_lines": totalLines,
				"content":     content,
			}
			if truncated {
				out["truncated"] = true
			}
			if end < totalLines {
				out["next_hint"] = "More lines remain; call payload_corpus_get again with start_line=" + jsonInt(end+1)
			}
			return jsonResult(out)
		},
	)
}

func (t *ToolSet) payloadCorpusWordlists() actool.CoreTool {
	return readTool(
		"payload_corpus_wordlists",
		"List and search Intruder/Intruders payload wordlists in PayloadsAllTheThings (both 'Intruder/' and 'Intruders/' directories), returning resolved container paths ready for ffuf, Burp Intruder, or custom scripts.",
		obj(map[string]any{
			"category": str("Optional category filter substring or slug (e.g. 'SQL Injection', 'xss-injection')"),
			"query":    str("Optional keyword filter across filename and sample payload lines"),
			"limit":    intp("Maximum number of wordlists to return (default 15, max 50)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Category string `json:"category"`
				Query    string `json:"query"`
				Limit    int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			dir := PATTRepoDir()
			if dir == "" {
				return jsonResult(pattUnavailableResult(dir))
			}
			limit := a.Limit
			if limit <= 0 {
				capProf := EffectiveCapabilityProfile(t.taskID)
				if capProf.IsKnobUnlimited(capProf.PATTSearchLimit) {
					limit = math.MaxInt32
				} else if capProf.PATTSearchLimit > 0 {
					limit = capProf.PATTSearchLimit
				} else {
					limit = 15
				}
			}
			hits, err := payload.ListPATTWordlists(dir, a.Category, a.Query, limit)
			if err != nil {
				res := pattUnavailableResult(dir)
				res["error"] = err.Error()
				return jsonResult(res)
			}
			type wlEntry struct {
				payload.PATTHit
				AbsPath string `json:"abs_path"`
			}
			enriched := make([]wlEntry, 0, len(hits))
			for _, h := range hits {
				enriched = append(enriched, wlEntry{
					PATTHit: h,
					AbsPath: filepath.Join(dir, filepath.FromSlash(h.RelPath)),
				})
			}
			return jsonResult(map[string]any{
				"available": true,
				"dir":       dir,
				"count":     len(enriched),
				"wordlists": enriched,
			})
		},
	)
}

func jsonInt(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// PayloadCorpusTools returns the three read-only PayloadsAllTheThings search/read/wordlist tools.
func (t *ToolSet) PayloadCorpusTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.payloadCorpusSearch(),
		t.payloadCorpusGet(),
		t.payloadCorpusWordlists(),
	}
}
