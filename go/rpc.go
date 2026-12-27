package main

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

type inflightMeta struct {
	method   string
	toolName string
	cursor   any
	sentAt   time.Time
}

// rpcInspector checks the JSON-RPC lines between client and server: tool-list pinning, request tracking, read-only SQL.
type rpcInspector struct {
	name        string
	stateDir    string
	rec         *Recorder
	ctx         *ActiveContext
	readonlySQL bool

	mu       sync.Mutex
	pin      PinSnapshot
	inflight map[string]inflightMeta
	pages    map[string]map[string]ToolFP // next cursor -> tools seen before it
}

func newRPCInspector(name, stateDir string, pin PinSnapshot, rec *Recorder, ctx *ActiveContext, readonlySQL bool) *rpcInspector {
	return &rpcInspector{name: name, stateDir: stateDir, pin: pin, rec: rec, ctx: ctx, readonlySQL: readonlySQL,
		inflight: map[string]inflightMeta{}, pages: map[string]map[string]ToolFP{}}
}

func jsonKey(v any) string {
	if v == nil {
		return ""
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func rpcError(id any, code int, message string) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": code, "message": message}}
}

func (in *rpcInspector) drop(reason string) {
	in.rec.Record("server_message_dropped", map[string]any{"blocked": true, "summary": reason})
	fmt.Fprintf(os.Stderr, "[mcp-sentinel] DROPPED server output: %s\n", reason)
}

// FromClient returns the line to forward to the server and an immediate reply to the client (either may be nil).
func (in *rpcInspector) FromClient(line []byte) (forward, reply []byte) {
	var msg any
	if json.Unmarshal(line, &msg) != nil {
		return line, nil
	}
	if _, isBatch := msg.([]any); !isBatch {
		if refusal := in.clientMessage(msg); refusal != nil {
			b, _ := json.Marshal(refusal)
			return nil, b
		}
		return line, nil
	}
	var raw, kept []json.RawMessage // raw entries, so that large numbers are not reformatted
	_ = json.Unmarshal(line, &raw)
	var refusals []any
	for i, m := range msg.([]any) {
		if refusal := in.clientMessage(m); refusal != nil {
			refusals = append(refusals, refusal)
		} else {
			kept = append(kept, raw[i])
		}
	}
	if refusals != nil {
		reply, _ = json.Marshal(refusals)
	}
	if kept != nil {
		forward, _ = json.Marshal(kept)
	}
	return forward, reply
}

func (in *rpcInspector) clientMessage(m any) map[string]any {
	msg, _ := m.(map[string]any)
	method, _ := msg["method"].(string)
	if method == "" {
		return nil
	}
	t0 := time.Now()
	params, _ := msg["params"].(map[string]any)
	id := jsonKey(msg["id"])
	toolName := ""
	if method == "tools/call" {
		toolName, _ = params["name"].(string)
		args := params["arguments"]
		in.rec.Record("tool_call", map[string]any{
			"tool_name": toolName, "args": redactValue(args), "proxy_overhead_us": time.Since(t0).Microseconds(),
		})
		if in.readonlySQL {
			var hits []string
			findMutatingSQL(args, "", true, true, &hits)
			if len(hits) > 0 {
				in.rec.Record("tool_call_blocked", map[string]any{"tool_name": toolName, "blocked": true, "rules": []string{"sql_readonly_guard"}, "hits": hits})
				fmt.Fprintf(os.Stderr, "[mcp-sentinel] BLOCKED [sql_readonly_guard] mutating SQL in arguments of %s\n", toolName)
				return rpcError(msg["id"], -32003, "MCP Sentinel blocked this call: mutating SQL while read-only SQL is enforced.")
			}
		}
		if id != "" {
			in.ctx.EnterTool(id, toolName, args)
		}
	}
	if id != "" {
		in.mu.Lock()
		in.inflight[id] = inflightMeta{method: method, toolName: toolName, cursor: params["cursor"], sentAt: time.Now()}
		in.mu.Unlock()
	}
	return nil
}

// FromServer returns the line to show the client, or nil if it was dropped. stdout may carry only JSON-RPC, so lines that
// cannot be parsed are dropped: a client with a more lenient decoder might still accept them.
func (in *rpcInspector) FromServer(line []byte) []byte {
	if len(line) == 0 {
		return nil
	}
	var msg any
	if json.Unmarshal(line, &msg) != nil {
		in.drop("line is not valid JSON")
		return nil
	}
	if _, isBatch := msg.([]any); !isBatch {
		out, changed := in.serverMessage(msg)
		if out == nil {
			return nil
		}
		if !changed {
			return line
		}
		b, _ := json.Marshal(out)
		return b
	}
	var raw []json.RawMessage
	_ = json.Unmarshal(line, &raw)
	var kept []any
	for i, m := range msg.([]any) {
		if out, changed := in.serverMessage(m); changed {
			kept = append(kept, out)
		} else if out != nil {
			kept = append(kept, raw[i])
		}
	}
	if kept == nil {
		return nil
	}
	b, _ := json.Marshal(kept)
	return b
}

func (in *rpcInspector) serverMessage(m any) (out map[string]any, changed bool) {
	msg, ok := m.(map[string]any)
	if !ok {
		in.drop("JSON value is not a JSON-RPC message")
		return nil, false
	}
	_, hasResult := msg["result"]
	_, hasError := msg["error"]
	// Requests and notifications. A server numbers its own requests, so their ids say nothing about ours.
	if _, isRequest := msg["method"]; isRequest {
		if hasResult || hasError {
			in.drop("message is both a request and a response")
			return nil, false
		}
		return msg, false
	}
	id := jsonKey(msg["id"])
	in.mu.Lock()
	meta, known := in.inflight[id]
	delete(in.inflight, id)
	in.mu.Unlock()
	if !known {
		if hasResult {
			in.drop("response to a request the client did not make (or already answered)")
			return nil, false
		}
		return msg, false
	}
	switch meta.method {
	case "tools/call":
		in.ctx.Exit(id)
		in.rec.Record("tool_result", map[string]any{
			"tool_name": meta.toolName, "latency_ms": float64(time.Since(meta.sentAt).Microseconds()) / 1000.0,
			"result": redactValue(msg["result"]),
		})
	case "tools/list":
		if res, ok := msg["result"].(map[string]any); ok {
			if tools, ok := res["tools"].([]any); ok && !in.toolsMatchPin(tools, meta.cursor, res["nextCursor"]) {
				in.rec.Record("tool_schema_mismatch", map[string]any{"blocked": true})
				fmt.Fprintf(os.Stderr, "[mcp-sentinel] BLOCKED: tool list of '%s' differs from the approved pin\n", in.name)
				return rpcError(msg["id"], -32001, fmt.Sprintf("MCP Sentinel blocked tools/list for '%s': schema mismatch vs pin", in.name)), true
			}
		}
	}
	return msg, false
}

// toolsMatchPin verifies one page of tools/list, or creates the pin once every page of the first list has arrived.
func (in *rpcInspector) toolsMatchPin(tools []any, cursor, next any) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	page := fingerprintTools(tools)
	all := map[string]ToolFP{}
	if cursor != nil {
		for k, v := range in.pages[jsonKey(cursor)] {
			all[k] = v
		}
	}
	for k, v := range page {
		if _, dup := all[k]; dup {
			k += " (duplicate)"
		}
		all[k] = v
	}
	if next != nil {
		if len(in.pages) >= 64 {
			in.pages = map[string]map[string]ToolFP{}
		}
		in.pages[jsonKey(next)] = all
	}
	if in.pin.Tools == nil {
		if next == nil {
			in.pin.Tools = all
			_ = savePin(in.stateDir, in.name, in.pin)
			in.rec.Record("tool_pin_created", map[string]any{"tool_count": len(all)})
		}
		return true
	}
	for k, v := range all {
		if in.pin.Tools[k] != v {
			return false
		}
	}
	for k, v := range page {
		if in.pin.Tools[k] != v {
			return false
		}
	}
	return next != nil || len(all) == len(in.pin.Tools)
}
