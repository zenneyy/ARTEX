// Package mcphttp contains remote Streamable HTTP and legacy SSE MCP clients.
//
// The core mcp package only speaks stdio; this adapts an HTTP/JSON-RPC MCP server
// to the same tool.CoreTool shape (mcp__server__tool) WITHOUT touching the SDK.
// It implements the MCP "Streamable HTTP" transport: JSON-RPC over HTTP POST, with
// the server free to answer either as application/json or a text/event-stream (SSE)
// carrying the response. Custom headers (e.g. Authorization) come from the MCP
// row's env map, so a bearer token is configured as {"Authorization":"Bearer …"}.
package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/sandbox"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

const (
	protocolVersion          = "2025-06-18"
	legacySSEProtocolVersion = "2024-11-05"
	defaultMaxSSEEventBytes  = 8 * 1024 * 1024
	defaultRequestTimeout    = 120 * time.Second
	defaultHealthRetries     = 3
)

// ToolName mirrors mcp.ToolName so remote tools share the mcp__server__tool scheme.
func ToolName(server, name string) string { return "mcp__" + server + "__" + name }

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message) }

// Client is a connection to one remote MCP server. New uses Streamable HTTP;
// NewSSE uses the legacy GET /sse + POST /message transport.
type Client struct {
	server           string
	url              string
	headers          map[string]string
	http             *http.Client
	postHTTP         *http.Client
	maxSSEEventBytes int
	retries          int

	mu        sync.Mutex
	nextID    int
	sessionID string

	// legacySSE is the pre-2025 MCP SSE transport used by servers such as GSL5.
	legacySSE    bool
	messageURL   string
	streamBody   io.ReadCloser
	streamCancel context.CancelFunc
	streamDone   chan struct{}
	legacyMu     sync.Mutex
	pendingMu    sync.Mutex
	pending      map[int]chan *rpcResponse
	streamErr    chan error
	protocol     string
}

func normalizeHeaders(headers map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		clean := strings.TrimSpace(key)
		if clean == "" || strings.ContainsAny(clean, "\r\n") {
			return nil, fmt.Errorf("invalid HTTP header name %q", key)
		}
		out[clean] = value
	}
	return out, nil
}

// ClientOptions configures network isolation policy, timeouts, retries, and SSE limits
// for an HTTP/SSE MCP connection.
type ClientOptions struct {
	AllowPrivateNetwork bool
	BlockedPorts        []int
	MaxSSEEventBytes    int
	RequestTimeout      time.Duration
	Retries             int
}

func resolveClientPolicy(opts ClientOptions) (blockedPorts []int, maxSSEBytes int, reqTimeout time.Duration, retries int) {
	cfgMCP := config.Snapshot().Config.MCP

	seen := map[int]bool{}
	addPort := func(p int) {
		if p > 0 && !seen[p] {
			seen[p] = true
			blockedPorts = append(blockedPorts, p)
		}
	}
	// Always keep control-plane ports 8787 and 5432 blocked alongside configured BlockedPorts.
	addPort(8787)
	addPort(5432)
	for _, p := range cfgMCP.BlockedPorts {
		addPort(p)
	}
	for _, p := range opts.BlockedPorts {
		addPort(p)
	}

	maxSSEBytes = opts.MaxSSEEventBytes
	if maxSSEBytes <= 0 {
		maxSSEBytes = cfgMCP.MaxSSEEventBytes
	}
	if maxSSEBytes <= 0 {
		maxSSEBytes = defaultMaxSSEEventBytes
	}

	reqTimeout = opts.RequestTimeout
	if reqTimeout <= 0 && cfgMCP.RequestTimeoutSec > 0 {
		reqTimeout = time.Duration(cfgMCP.RequestTimeoutSec) * time.Second
	}
	if reqTimeout <= 0 {
		reqTimeout = defaultRequestTimeout
	}

	retries = opts.Retries
	if retries <= 0 {
		retries = cfgMCP.HealthRetries
	}
	if retries <= 0 {
		retries = defaultHealthRetries
	}
	return blockedPorts, maxSSEBytes, reqTimeout, retries
}

// New connects to a remote MCP endpoint with strict external SSRF protections enabled.
func New(ctx context.Context, server, rawURL string, headers map[string]string, insecure bool) (*Client, error) {
	return NewWithOptions(ctx, server, rawURL, headers, insecure, ClientOptions{})
}

func ssrfCheckRedirect(blockPrivate bool, blockedPorts []int) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("mcp: stopped after 5 redirects")
		}
		if err := sandbox.ValidateExternalURL(req.Context(), req.URL.String(), false, blockPrivate, blockedPorts...); err != nil {
			return fmt.Errorf("blocked MCP redirect %q: %w", req.URL.String(), err)
		}
		return nil
	}
}

// NewWithOptions connects to an MCP endpoint using explicit SSRF and port-block policy.
func NewWithOptions(ctx context.Context, server, rawURL string, headers map[string]string, insecure bool, opts ClientOptions) (*Client, error) {
	blockedPorts, maxSSEBytes, reqTimeout, retries := resolveClientPolicy(opts)
	blockPrivate := !opts.AllowPrivateNetwork
	if err := sandbox.ValidateExternalURL(ctx, rawURL, false, blockPrivate, blockedPorts...); err != nil {
		return nil, fmt.Errorf("blocked MCP URL %q: %w", rawURL, err)
	}
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	respHeaderTimeout := 90 * time.Second
	if reqTimeout < respHeaderTimeout {
		respHeaderTimeout = reqTimeout
	}
	tr := &http.Transport{
		DialContext:           sandbox.SSRFProtectedDialContext(blockPrivate, blockedPorts...),
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: respHeaderTimeout,
	}
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	hc := &http.Client{
		Timeout:       reqTimeout,
		Transport:     tr,
		CheckRedirect: ssrfCheckRedirect(blockPrivate, blockedPorts),
	}
	c := &Client{
		server:           server,
		url:              rawURL,
		headers:          cleanHeaders,
		http:             hc,
		postHTTP:         hc,
		maxSSEEventBytes: maxSSEBytes,
		retries:          retries,
		protocol:         protocolVersion,
	}
	if err := c.initialize(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// NewSSE connects to the legacy MCP SSE transport with strict external SSRF protections enabled.
func NewSSE(ctx context.Context, server, sseURL string, headers map[string]string, insecure bool) (*Client, error) {
	return NewSSEWithOptions(ctx, server, sseURL, headers, insecure, ClientOptions{})
}

// NewSSEWithOptions connects to the legacy MCP SSE transport with explicit SSRF options
// and strict same-origin validation on the announced POST message endpoint.
func NewSSEWithOptions(ctx context.Context, server, sseURL string, headers map[string]string, insecure bool, opts ClientOptions) (*Client, error) {
	blockedPorts, maxSSEBytes, reqTimeout, retries := resolveClientPolicy(opts)
	blockPrivate := !opts.AllowPrivateNetwork
	if err := sandbox.ValidateExternalURL(ctx, sseURL, false, blockPrivate, blockedPorts...); err != nil {
		return nil, fmt.Errorf("blocked MCP SSE URL %q: %w", sseURL, err)
	}
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	streamTr := &http.Transport{
		DialContext:           sandbox.SSRFProtectedDialContext(blockPrivate, blockedPorts...),
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	if insecure {
		streamTr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	postTimeout := 90 * time.Second
	if reqTimeout > 0 && reqTimeout < postTimeout {
		postTimeout = reqTimeout
	}
	postTr := streamTr.Clone()
	postTr.ResponseHeaderTimeout = postTimeout
	redir := ssrfCheckRedirect(blockPrivate, blockedPorts)
	hc := &http.Client{Transport: streamTr, CheckRedirect: redir} // the SSE GET stream is long-lived.
	postHC := &http.Client{Timeout: postTimeout, Transport: postTr, CheckRedirect: redir}
	streamCtx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, sseURL, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	for k, v := range cleanHeaders {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	reader := bufio.NewReader(resp.Body)
	endpoint, err := readSSEEndpoint(reader, sseURL)
	if err != nil {
		resp.Body.Close()
		cancel()
		return nil, err
	}
	if err := sandbox.ValidateExternalURL(ctx, endpoint, false, blockPrivate, blockedPorts...); err != nil {
		resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("blocked MCP SSE message endpoint %q: %w", endpoint, err)
	}
	c := &Client{
		server:           server,
		url:              sseURL,
		headers:          cleanHeaders,
		http:             hc,
		postHTTP:         postHC,
		maxSSEEventBytes: maxSSEBytes,
		retries:          retries,
		legacySSE:        true,
		messageURL:       endpoint,
		streamBody:       resp.Body,
		streamCancel:     cancel,
		streamDone:       make(chan struct{}),
		pending:          make(map[int]chan *rpcResponse),
		streamErr:        make(chan error, 1),
		protocol:         legacySSEProtocolVersion,
	}
	go c.readLegacySSE(reader)
	if err := c.initialize(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func readSSEEndpoint(r *bufio.Reader, base string) (string, error) {
	baseURL, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("mcp sse base URL: %w", err)
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		candidate := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if candidate == "" {
			continue
		}
		u, err := url.Parse(candidate)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint URL: %w", err)
		}
		resolved := u
		if !u.IsAbs() {
			resolved = baseURL.ResolveReference(u)
		}
		if !strings.EqualFold(resolved.Scheme, baseURL.Scheme) || !strings.EqualFold(resolved.Host, baseURL.Host) {
			return "", fmt.Errorf("mcp sse cross-origin endpoint rejected: %s (base origin %s://%s)", resolved.String(), baseURL.Scheme, baseURL.Host)
		}
		return resolved.String(), nil
	}
}

func (c *Client) readLegacySSE(r *bufio.Reader) {
	defer close(c.streamDone)
	var dataBuf strings.Builder
	maxBytes := c.maxSSEEventBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxSSEEventBytes
	}
	dispatch := func(payload string) bool {
		var response rpcResponse
		if err := json.Unmarshal([]byte(payload), &response); err != nil || response.ID == 0 {
			return false
		}
		c.pendingMu.Lock()
		ch := c.pending[response.ID]
		delete(c.pending, response.ID)
		c.pendingMu.Unlock()
		if ch != nil {
			ch <- &response
		}
		return true
	}
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			if dataBuf.Len() > 0 {
				dispatch(dataBuf.String())
				dataBuf.Reset()
			}
			if !errors.Is(err, context.Canceled) {
				select {
				case c.streamErr <- err:
				default:
				}
			}
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if dataBuf.Len() > 0 {
				dispatch(dataBuf.String())
				dataBuf.Reset()
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			part := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if dataBuf.Len()+len(part)+1 > maxBytes {
				dataBuf.Reset()
				continue
			}
			if dataBuf.Len() > 0 {
				dataBuf.WriteByte('\n')
			}
			dataBuf.WriteString(part)
		}
	}
}

func (c *Client) initializeParams() map[string]any {
	version := c.protocol
	if version == "" {
		version = protocolVersion
	}
	return map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "artex", "version": "0.2"},
	}
}

func (c *Client) initialize(ctx context.Context) error {
	if _, err := c.call(ctx, "initialize", c.initializeParams()); err != nil {
		return err
	}
	return c.notify(ctx, "notifications/initialized", map[string]any{})
}

// Tools lists the server's tools and adapts them to CoreTools.
func (c *Client) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	raw, err := c.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var res struct {
		Tools []remoteTool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(res.Tools))
	for _, rt := range res.Tools {
		out = append(out, c.wrap(rt))
	}
	return out, nil
}

type remoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (c *Client) wrap(rt remoteTool) actool.CoreTool {
	schema := rt.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	full := ToolName(c.server, rt.Name)
	return actool.Build(actool.Spec{
		Name:        full,
		Description: rt.Description,
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("call MCP tool " + full + "?")
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			var args any
			if len(bytes.TrimSpace(in)) > 0 {
				if err := json.Unmarshal(in, &args); err != nil {
					return actool.Errorf("Error: invalid arguments JSON: " + err.Error()), nil
				}
			}
			raw, err := c.call(ctx, "tools/call", map[string]any{"name": rt.Name, "arguments": args})
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			var res struct {
				Content []mcpContentBlock `json:"content"`
				IsError bool              `json:"isError"`
			}
			if err := json.Unmarshal(raw, &res); err != nil {
				return actool.Errorf("Error: bad MCP response: " + err.Error()), nil
			}
			var textBuf strings.Builder
			var images []llm.ContentBlock
			for _, blk := range res.Content {
				switch strings.ToLower(strings.TrimSpace(blk.Type)) {
				case "image":
					if blk.Data != "" {
						if _, berr := base64.StdEncoding.DecodeString(blk.Data); berr == nil {
							mime := strings.TrimSpace(blk.MimeType)
							if mime == "" {
								mime = "image/png"
							}
							images = append(images, llm.ContentBlock{
								Type: llm.BlockType("image"),
								Text: "data:" + mime + ";base64," + blk.Data,
							})
							continue
						}
					}
				case "resource", "resource_link":
					uri := blk.URI
					mime := blk.MimeType
					rtxt := blk.Text
					if blk.Resource != nil {
						if uri == "" {
							uri = blk.Resource.URI
						}
						if mime == "" {
							mime = blk.Resource.MimeType
						}
						if rtxt == "" {
							rtxt = blk.Resource.Text
						}
					}
					if rtxt == "" && blk.Data != "" {
						rtxt = fmt.Sprintf("[binary %d bytes b64]", len(blk.Data))
					}
					fmt.Fprintf(&textBuf, "\n[MCP resource uri=%s mime=%s]\n%s\n", uri, mime, rtxt)
					continue
				default:
					if blk.Text != "" {
						textBuf.WriteString(blk.Text)
					} else if blk.Data != "" {
						fmt.Fprintf(&textBuf, "\n[MCP %s mime=%s bytes=%d]\n", blk.Type, blk.MimeType, len(blk.Data))
					}
				}
			}
			blocks := make([]llm.ContentBlock, 0, 1+len(images))
			text := textBuf.String()
			if text != "" || len(images) == 0 {
				blocks = append(blocks, llm.TextBlock(actool.Capture(tc, text)))
			} else {
				blocks = append(blocks, llm.TextBlock(fmt.Sprintf("[MCP image output: %d image(s)]", len(images))))
			}
			blocks = append(blocks, images...)
			return actool.Result{Content: blocks, IsError: res.IsError}, nil
		},
	})
}

type mcpContentBlock struct {
	Type     string `json:"type"`
	Text     string `json:"text"`
	Data     string `json:"data"`
	MimeType string `json:"mimeType"`
	URI      string `json:"uri"`
	Resource *struct {
		URI      string `json:"uri"`
		MimeType string `json:"mimeType"`
		Text     string `json:"text"`
		Blob     string `json:"blob"`
	} `json:"resource,omitempty"`
}

// Call invokes one tool and returns the concatenated text of its content blocks.
func (c *Client) Call(ctx context.Context, tool string, args any) (string, error) {
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": tool, "arguments": args})
	if err != nil {
		return "", err
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("bad MCP response: %w", err)
	}
	var text strings.Builder
	for _, blk := range res.Content {
		text.WriteString(blk.Text)
	}
	if res.IsError {
		return text.String(), fmt.Errorf("mcp tool %q error: %s", tool, text.String())
	}
	return text.String(), nil
}

// Close terminates the MCP session best-effort (DELETE with the session id, per the
// Streamable HTTP spec) with a bounded timeout and resets session state.
func (c *Client) Close() error {
	if c.legacySSE {
		if c.streamCancel != nil {
			c.streamCancel()
		}
		if c.streamBody != nil {
			_ = c.streamBody.Close()
		}
		select {
		case <-c.streamDone:
		case <-time.After(time.Second):
		}
		return nil
	}
	c.mu.Lock()
	sid := c.sessionID
	c.sessionID = ""
	c.mu.Unlock()
	if sid == "" {
		return nil
	}
	closeCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(closeCtx, http.MethodDelete, c.url, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Mcp-Session-Id", sid)
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if resp, err := c.http.Do(req); err == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
	}
	return nil
}

// --- JSON-RPC over Streamable HTTP ---

func isTransientMCPErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "eof") ||
		strings.Contains(msg, "connection reset") ||
		strings.Contains(msg, "broken pipe") ||
		strings.Contains(msg, "timeout") ||
		strings.Contains(msg, "http 429") ||
		strings.Contains(msg, "http 500") ||
		strings.Contains(msg, "http 502") ||
		strings.Contains(msg, "http 503") ||
		strings.Contains(msg, "http 504")
}

func isExpiredSessionMCPErr(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "http 401") || strings.Contains(msg, "http 404") || strings.Contains(msg, "session")
}

func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	maxAttempts := c.retries
	if maxAttempts <= 0 {
		maxAttempts = defaultHealthRetries
	}
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(250*(1<<(attempt-1))) * time.Millisecond
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
		}
		c.mu.Lock()
		c.nextID++
		id := c.nextID
		c.mu.Unlock()
		resp, err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params}, true)
		if err != nil {
			lastErr = err
			if !c.legacySSE && attempt < maxAttempts-1 {
				if isExpiredSessionMCPErr(err) && method != "initialize" {
					c.mu.Lock()
					hadSess := c.sessionID != ""
					c.sessionID = ""
					c.mu.Unlock()
					if hadSess {
						c.mu.Lock()
						c.nextID++
						initID := c.nextID
						c.mu.Unlock()
						_, _ = c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", ID: initID, Method: "initialize", Params: c.initializeParams()}, true)
						_ = c.notify(ctx, "notifications/initialized", map[string]any{})
						continue
					}
				}
				if isTransientMCPErr(err) {
					continue
				}
			}
			return nil, err
		}
		if resp == nil {
			return nil, fmt.Errorf("mcp: empty response for %s", method)
		}
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	}
	return nil, lastErr
}

func (c *Client) notify(ctx context.Context, method string, params any) error {
	_, err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", Method: method, Params: params}, false)
	return err
}

func (c *Client) roundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	if c.legacySSE {
		return c.legacyRoundTrip(ctx, body, expectResp)
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	version := c.protocol
	if version == "" {
		version = protocolVersion
	}
	req.Header.Set("MCP-Protocol-Version", version)
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}

	postClient := c.postHTTP
	if postClient == nil {
		postClient = c.http
	}
	resp, err := postClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if sid == "" {
		if got := resp.Header.Get("Mcp-Session-Id"); got != "" {
			c.mu.Lock()
			c.sessionID = got
			c.mu.Unlock()
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	if !expectResp {
		return nil, nil
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if strings.HasPrefix(ct, "text/event-stream") {
		return parseSSEWithLimit(resp.Body, body.ID, c.maxSSEEventBytes)
	}
	var out rpcResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("mcp: decode json response: %w", err)
	}
	return &out, nil
}

func (c *Client) legacyRoundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	c.legacyMu.Lock()
	defer c.legacyMu.Unlock()

	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var responseCh chan *rpcResponse
	if expectResp {
		responseCh = make(chan *rpcResponse, 1)
		c.pendingMu.Lock()
		c.pending[body.ID] = responseCh
		c.pendingMu.Unlock()
		defer func() {
			c.pendingMu.Lock()
			delete(c.pending, body.ID)
			c.pendingMu.Unlock()
		}()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.messageURL, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	postClient := c.postHTTP
	if postClient == nil {
		postClient = c.http
	}
	resp, err := postClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	if !expectResp {
		return nil, nil
	}
	select {
	case response := <-responseCh:
		return response, nil
	case err := <-c.streamErr:
		return nil, fmt.Errorf("mcp sse stream: %w", err)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func parseSSE(r io.Reader, wantID int) (*rpcResponse, error) {
	return parseSSEWithLimit(r, wantID, defaultMaxSSEEventBytes)
}

// parseSSEWithLimit reads an SSE stream and returns the first data frame that is a JSON-RPC
// response matching wantID (server-to-client requests/notifications are skipped).
func parseSSEWithLimit(r io.Reader, wantID int, maxEventBytes int) (*rpcResponse, error) {
	if maxEventBytes <= 0 {
		maxEventBytes = defaultMaxSSEEventBytes
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxEventBytes)
	var dataBuf strings.Builder
	flush := func() (*rpcResponse, bool) {
		if dataBuf.Len() == 0 {
			return nil, false
		}
		payload := dataBuf.String()
		dataBuf.Reset()
		var out rpcResponse
		if err := json.Unmarshal([]byte(payload), &out); err != nil {
			return nil, false
		}
		if out.ID != wantID {
			return nil, false
		}
		return &out, true
	}
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" { // event boundary
			if resp, ok := flush(); ok {
				return resp, nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			part := strings.TrimSpace(line[len("data:"):])
			if dataBuf.Len() > 0 {
				dataBuf.WriteByte('\n')
			}
			dataBuf.WriteString(part)
		}
	}
	if resp, ok := flush(); ok {
		return resp, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("mcp: no matching response in event stream")
}

func readSnippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 2048))
	return strings.TrimSpace(string(b))
}
