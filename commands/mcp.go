package commands

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sort"

	"go.laravel.com/console"
)

// MCPHandler supplies what the three MCP tools return.
type MCPHandler struct {
	Report  func(ctx context.Context) Report
	JWKS    func(ctx context.Context) ([]byte, error)
	Config  func() map[string]any
	Version string
}

// configOrder is the key order of the PHP `config` tool; other keys follow, sorted.
var configOrder = []string{"guard", "driver", "user_provider", "issuer", "audience", "algorithm", "access_ttl_minutes",
	"refresh_ttl_days", "active_kid", "jwks_enabled", "jwks_route", "mfa_enabled", "otp_enabled", "email_verification_enabled"}

const emptySchema = `{"type":"object","properties":[],"additionalProperties":false}`

// ServeMCP answers newline-delimited JSON-RPC messages from in on out until in ends. It is the PHP
// McpServer byte for byte: lines that are not JSON objects or arrays are skipped, notifications/initialized
// is not answered, and the tools are validate, jwks and config.
func ServeMCP(ctx context.Context, in io.Reader, out io.Writer, h MCPHandler) error {
	r := bufio.NewReaderSize(in, 64*1024)
	for {
		line, err := r.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			if resp := h.handleLine(ctx, line); resp != nil {
				if _, werr := out.Write(append(resp, '\n')); werr != nil {
					return werr
				}
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

func (h MCPHandler) handleLine(ctx context.Context, line []byte) []byte {
	var raw any
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return nil
	}
	if dec.More() {
		return nil // trailing data: PHP's json_decode fails on it
	}
	var msg map[string]json.RawMessage
	switch raw.(type) {
	case map[string]any:
		_ = json.Unmarshal(line, &msg)
	case []any:
		msg = map[string]json.RawMessage{} // a JSON list is a PHP array without the keys
	default:
		return nil
	}
	id := json.RawMessage("null")
	if v, ok := msg["id"]; ok {
		id = v
	}
	var method string
	if err := json.Unmarshal(msg["method"], &method); err != nil || msg["method"] == nil {
		return rpcError(id, -32600, "Invalid request: missing method.")
	}
	switch method {
	case "notifications/initialized":
		return nil
	case "initialize":
		version := h.Version
		if version == "" {
			version = "unknown"
		}
		return ordered(id, `{"protocolVersion":"2024-11-05","capabilities":{"tools":{"listChanged":false}},"serverInfo":{"name":"sp-jwt-auth","version":`+quote(version)+`}}`)
	case "ping":
		return ordered(id, `[]`)
	case "tools/list":
		return ordered(id, `{"tools":[`+
			`{"name":"validate","description":`+quote(`Validate the client sp-jwt-auth setup. Returns {"status":"ok"|"error","errors":[...],"warnings":[...]}.`)+`,"inputSchema":`+emptySchema+`},`+
			`{"name":"jwks","description":`+quote("Return the public JWKS document for token verification.")+`,"inputSchema":`+emptySchema+`},`+
			`{"name":"config","description":`+quote("Return safe (non-secret) sp-jwt-auth configuration values.")+`,"inputSchema":`+emptySchema+`}]}`)
	case "tools/call":
		return h.callTool(ctx, id, msg["params"])
	}
	return rpcError(id, -32601, "Method not found.")
}

func (h MCPHandler) callTool(ctx context.Context, id json.RawMessage, rawParams json.RawMessage) []byte {
	var params map[string]json.RawMessage
	if len(rawParams) > 0 && string(rawParams) != "null" {
		if err := json.Unmarshal(rawParams, &params); err != nil {
			var list []any
			if json.Unmarshal(rawParams, &list) != nil {
				return rpcError(id, -32602, "Invalid params: missing tool name.")
			}
		}
	}
	var name string
	if err := json.Unmarshal(params["name"], &name); err != nil || params["name"] == nil {
		return rpcError(id, -32602, "Invalid params: missing tool name.")
	}
	if args, ok := params["arguments"]; ok && string(args) != "null" {
		var obj map[string]any
		var list []any
		if json.Unmarshal(args, &obj) != nil && json.Unmarshal(args, &list) != nil {
			return rpcError(id, -32602, "Invalid params: arguments must be an object.")
		}
	}
	switch name {
	case "validate":
		rep := Report{}
		if h.Report != nil {
			rep = h.Report(ctx)
		}
		status := "ok"
		if len(rep.Errors) > 0 {
			status = "error"
		}
		text := pretty(struct {
			Status   string   `json:"status"`
			Errors   []string `json:"errors"`
			Warnings []string `json:"warnings"`
		}{status, nonNil(rep.Errors), nonNil(rep.Warnings)})
		return toolResult(id, text, status == "error")
	case "jwks":
		if h.JWKS == nil {
			return toolResult(id, "The JWKS is not available.", true)
		}
		doc, err := h.JWKS(ctx)
		if err != nil {
			return toolResult(id, "The JWKS could not be built.", true)
		}
		var buf bytes.Buffer
		if json.Indent(&buf, doc, "", "    ") != nil {
			return toolResult(id, string(doc), false)
		}
		return toolResult(id, buf.String(), false)
	case "config":
		var cfg map[string]any
		if h.Config != nil {
			cfg = h.Config()
		}
		return toolResult(id, orderedConfig(cfg), false)
	}
	return toolResult(id, fmt.Sprintf("Unknown tool [%s].", name), true)
}

// orderedConfig is the safe config as PHP's pretty JSON, in PHP's key order.
func orderedConfig(cfg map[string]any) string {
	keys := make([]string, 0, len(cfg))
	seen := map[string]bool{}
	for _, k := range configOrder {
		if _, ok := cfg[k]; ok {
			keys, seen[k] = append(keys, k), true
		}
	}
	var rest []string
	for k := range cfg {
		if !seen[k] {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	keys = append(keys, rest...)
	var b bytes.Buffer
	b.WriteString("{")
	for i, k := range keys {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(quote(k) + ":" + string(marshal(cfg[k])))
	}
	b.WriteString("}")
	var out bytes.Buffer
	if json.Indent(&out, b.Bytes(), "", "    ") != nil {
		return b.String()
	}
	return out.String()
}

// marshal is json_encode with JSON_UNESCAPED_SLASHES: <, > and & stay as they are and non-ASCII text
// becomes \uXXXX escapes (PHP's default), unlike Go's UTF-8 output.
func marshal(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
	var out bytes.Buffer
	for _, r := range string(bytes.TrimRight(b.Bytes(), "\n")) {
		switch {
		case r < 0x80:
			out.WriteRune(r)
		case r >= 0x10000:
			r -= 0x10000
			fmt.Fprintf(&out, "\\u%04x\\u%04x", 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			fmt.Fprintf(&out, "\\u%04x", r)
		}
	}
	return out.Bytes()
}

func quote(s string) string { return string(marshal(s)) }

func pretty(v any) string {
	var out bytes.Buffer
	if json.Indent(&out, marshal(v), "", "    ") != nil {
		return ""
	}
	return out.String()
}

func ordered(id json.RawMessage, result string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":` + compact(id) + `,"result":` + result + `}`)
}

func rpcError(id json.RawMessage, code int, msg string) []byte {
	return []byte(`{"jsonrpc":"2.0","id":` + compact(id) + `,"error":{"code":` + fmt.Sprint(code) + `,"message":` + quote(msg) + `}}`)
}

func toolResult(id json.RawMessage, text string, isError bool) []byte {
	return ordered(id, `{"content":[{"type":"text","text":`+quote(text)+`}],"isError":`+fmt.Sprint(isError)+`}`)
}

func compact(raw json.RawMessage) string {
	var b bytes.Buffer
	if json.Compact(&b, raw) != nil {
		return "null"
	}
	return b.String()
}

// MCP is sp-jwt-auth:mcp: the stdio Model Context Protocol server.
type MCP struct {
	Handler MCPHandler
	// Stdin is the message source; os.Stdin when nil (the console's own Input is nil off a terminal).
	Stdin io.Reader
}

func (*MCP) Name() string        { return "sp-jwt:mcp" }
func (*MCP) Aliases() []string   { return []string{"sp-jwt-auth:mcp"} }
func (*MCP) Description() string { return "Run the sp-jwt Model Context Protocol (stdio) server." }

func (m *MCP) Run(ctx context.Context, c *console.Console) error {
	in := m.Stdin
	if in == nil {
		in = os.Stdin
	}
	h := m.Handler
	if h.Version == "" {
		h.Version = buildVersion()
	}
	return ServeMCP(ctx, in, c.Stdout(), h)
}

// buildVersion is the sp-jwt-go module version of the running binary, or "unknown".
func buildVersion() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "github.com/sopheaksem9999/sp-jwt-go" && d.Version != "" {
				return d.Version
			}
		}
	}
	return "unknown"
}
