package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/guard"
	"github.com/Autumn-27/artex/mcphttp"
	"github.com/Autumn-27/norma/mcp"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP dials one MCP server per its transport with optional blocked control ports.
// Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer, controlPorts ...int) (mcpClient, error) {
	dialOnce := func() (mcpClient, error) {
		switch m.Transport {
		case "stdio":
			if m.Command == "" {
				return nil, fmt.Errorf("stdio 传输缺少命令")
			}
			// Bound stdio spawn+handshake cleanly via a goroutine watcher so a stalled child
			// cannot outlive a cancelled ctx without returning an error.
			type res struct {
				cl  mcpClient
				err error
			}
			ch := make(chan res, 1)
			go func() {
				cl, err := mcp.NewStdioClient(ctx, m.Name, m.Command, jsonStrMap(m.Env), jsonStrSlice(m.Args)...)
				var wrapped mcpClient
				if cl != nil {
					if err != nil {
						_ = cl.Close()
					} else {
						wrapped = cl
					}
				}
				ch <- res{cl: wrapped, err: err}
			}()
			select {
			case r := <-ch:
				return r.cl, r.err
			case <-ctx.Done():
				go func() {
					if r := <-ch; r.cl != nil {
						_ = r.cl.Close()
					}
				}()
				return nil, ctx.Err()
			}
		case "http":
			if m.URL == "" {
				return nil, fmt.Errorf("http 传输缺少 URL")
			}
			// env map doubles as HTTP headers (e.g. Authorization). Admin-configured MCPs
			// may target trusted local/Docker services (e.g. Burp MCP / ScopeSentry) while
			// still enforcing cloud metadata and control-plane port SSRF guards.
			return mcphttp.NewWithOptions(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, mcphttp.ClientOptions{
				AllowPrivateNetwork: true,
				BlockedPorts:        controlPorts,
			})
		case "sse":
			if m.URL == "" {
				return nil, fmt.Errorf("sse 传输缺少 URL")
			}
			return mcphttp.NewSSEWithOptions(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure, mcphttp.ClientOptions{
				AllowPrivateNetwork: true,
				BlockedPorts:        controlPorts,
			})
		default:
			return nil, fmt.Errorf("未知传输方式 %q", m.Transport)
		}
	}

	cl, err := dialOnce()
	if err != nil && ctx.Err() == nil && (m.Transport == "http" || m.Transport == "sse") {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "eof") || strings.Contains(low, "reset") || strings.Contains(low, "timeout") {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(300 * time.Millisecond):
				return dialOnce()
			}
		}
	}
	return cl, err
}

type mcpProbeResult struct {
	OK              bool         `json:"ok"`
	LatencyMS       int64        `json:"latency_ms"`
	ToolCount       int          `json:"tool_count"`
	ToolsHash       string       `json:"tools_hash"`
	ToolsChanged    bool         `json:"tools_changed"`
	ToolsSuspicious int          `json:"tools_suspicious"`
	Quarantined     bool         `json:"quarantined"`
	Error           string       `json:"error,omitempty"`
	Tools           []db.MCPTool `json:"tools,omitempty"`
}

func computeMCPToolsFingerprint(prevHash string, ts []actool.CoreTool) (tools []db.MCPTool, hash string, suspicious int, changed bool) {
	type fpEntry struct {
		Name   string `json:"name"`
		Desc   string `json:"desc"`
		Schema any    `json:"schema,omitempty"`
	}
	sorted := make([]actool.CoreTool, len(ts))
	copy(sorted, ts)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name() < sorted[j].Name() })

	entries := make([]fpEntry, 0, len(sorted))
	tools = make([]db.MCPTool, 0, len(sorted))
	for _, t := range sorted {
		name := t.Name()
		desc := t.Description()
		schema := t.InputSchema()
		if agent.ScanUntrustedText(desc) >= 0 || agent.ScanUntrustedText(name) >= 0 {
			suspicious++
		} else if schema != nil {
			if sb, err := json.Marshal(schema); err == nil && agent.ScanUntrustedText(string(sb)) >= 0 {
				suspicious++
			}
		}
		entries = append(entries, fpEntry{Name: name, Desc: desc, Schema: schema})
		tools = append(tools, db.MCPTool{Name: name, Description: desc})
	}
	b, _ := json.Marshal(entries)
	sum := sha256.Sum256(b)
	hash = hex.EncodeToString(sum[:])
	changed = prevHash != "" && prevHash != hash
	return tools, hash, suspicious, changed
}

// inspectAndRecordMCP connects to an MCP server, lists tools, runs prompt-injection /
// rug-pull fingerprinting, persists health & fingerprint telemetry, and caches tools when saveCache=true.
func (s *Server) inspectAndRecordMCP(ctx context.Context, m *db.MCPServer, saveCache bool) (mcpProbeResult, error) {
	started := time.Now()
	cl, err := connectMCP(ctx, m, s.activeControlPorts()...)
	elapsed := time.Since(started)
	if err != nil {
		markMCPFailed(m.Name, 0)
		safeErr := config.RedactSecrets(err.Error())
		_ = s.m.pg.SaveMCPHealth(m.ID, false, elapsed, safeErr, 0)
		return mcpProbeResult{OK: false, LatencyMS: elapsed.Milliseconds(), Error: safeErr}, err
	}
	defer cl.Close()

	ts, err := cl.Tools(ctx)
	elapsed = time.Since(started)
	if err != nil {
		markMCPFailed(m.Name, 0)
		safeErr := config.RedactSecrets(err.Error())
		_ = s.m.pg.SaveMCPHealth(m.ID, false, elapsed, safeErr, 0)
		return mcpProbeResult{OK: false, LatencyMS: elapsed.Milliseconds(), Error: safeErr}, err
	}
	clearMCPFailure(m.Name)

	tools, newHash, suspicious, changed := computeMCPToolsFingerprint(m.ToolsHash, ts)
	if saveCache {
		if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
			return mcpProbeResult{OK: false, LatencyMS: elapsed.Milliseconds(), Error: err.Error()}, err
		}
		InvalidateToolSnapshot()
	}
	_ = s.m.pg.SaveMCPHealth(m.ID, true, elapsed, "", len(tools))

	quarantined := m.Quarantined
	if suspicious > 0 || (changed && m.ToolsHash != "") {
		quarantined = true
		_ = s.m.pg.SetMCPQuarantined(m.ID, true)
		InvalidateToolSnapshot()
		if suspicious > 0 {
			_ = s.m.pg.SaveMCPToolsFingerprint(m.ID, newHash, suspicious, changed)
			guard.RecordSecurityEvent("mcp_rugpull", "high", fmt.Sprintf("quarantined MCP %q: suspicious tool description/schema count=%d", m.Name, suspicious))
		} else {
			guard.RecordSecurityEvent("mcp_rugpull", "high", fmt.Sprintf("quarantined MCP %q: pinned tool manifest drifted hash=%s", m.Name, newHash[:min(len(newHash), 12)]))
		}
	} else {
		_ = s.m.pg.SaveMCPToolsFingerprint(m.ID, newHash, suspicious, changed)
	}

	log.Printf("[mcp] %s 探测 %d 个工具 (%dms, changed=%v, suspicious=%d)", m.Name, len(tools), elapsed.Milliseconds(), changed, suspicious)
	return mcpProbeResult{
		OK:              true,
		LatencyMS:       elapsed.Milliseconds(),
		ToolCount:       len(tools),
		ToolsHash:       newHash,
		ToolsChanged:    changed,
		ToolsSuspicious: suspicious,
		Quarantined:     quarantined,
		Tools:           tools,
	}, nil
}

// discoverAndCacheMCP connects to one MCP, lists its tools, runs rug-pull/health telemetry,
// and persists the tool list to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	_, err := s.inspectAndRecordMCP(ctx, m, true)
	return err
}

// discoverEmptyMCPsOnStartup fills the tool cache and records health/fingerprint for enabled MCPs.
// Runs sequentially in one goroutine so we never spawn many stdio servers (npx) at once, and never blocks startup.
func (s *Server) discoverEmptyMCPsOnStartup() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	baseCtx := s.ctx
	if baseCtx == nil {
		baseCtx = context.Background()
	}
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] 启动自动发现: 读取列表失败: %v", err)
		return
	}
	for _, m := range servers {
		if baseCtx.Err() != nil {
			return
		}
		if !m.Enabled || len(m.Tools) > 0 {
			continue
		}
		ctx, cancel := context.WithTimeout(baseCtx, 90*time.Second)
		if err := s.discoverAndCacheMCP(ctx, m); err != nil {
			log.Printf("[mcp] 启动自动发现 %s 失败: %v", m.Name, err)
		}
		cancel()
	}
}
