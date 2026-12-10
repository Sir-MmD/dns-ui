// Package mcp serves the Model Context Protocol over Streamable HTTP (JSON-RPC 2.0). It has no
// dependencies: a panel registers tools and the package answers initialize, ping, tools/list and
// tools/call. Authentication stays with the caller, in front of ServeHTTP.
package mcp

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

const protocolVersion = "2025-06-18"

// Tool is one call an AI client can make.
type Tool struct {
	Name        string                                                      `json:"name"`
	Title       string                                                      `json:"title,omitempty"`
	Description string                                                      `json:"description"`
	InputSchema map[string]any                                              `json:"inputSchema"`
	Call        func(ctx context.Context, args map[string]any) (any, error) `json:"-"`
}

// Server answers MCP requests. Tools must be added before it is used.
type Server struct {
	Name, Version, Instructions string
	Tools                       []Tool
}

func NewServer(name, version, instructions string) *Server {
	return &Server{Name: name, Version: version, Instructions: instructions}
}

func (s *Server) Add(t ...Tool) { s.Tools = append(s.Tools, t...) }

type request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type response struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (s *Server) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		rw.Header().Set("Allow", "POST")
		http.Error(rw, "MCP uses POST", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
	if err != nil {
		writeRPC(rw, response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "could not read the request"}})
		return
	}
	var req request
	if err := json.Unmarshal(body, &req); err != nil {
		writeRPC(rw, response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "invalid JSON"}})
		return
	}
	// notifications have no id and get no answer (202)
	if len(req.ID) == 0 {
		rw.WriteHeader(http.StatusAccepted)
		return
	}
	res := s.handle(r, req)
	res.JSONRPC = "2.0"
	res.ID = req.ID
	writeRPC(rw, res)
}

func (s *Server) handle(r *http.Request, req request) response {
	switch req.Method {
	case "initialize":
		return response{Result: map[string]any{
			"protocolVersion": protocolVersion,
			"capabilities":    map[string]any{"tools": map[string]any{"listChanged": false}},
			"serverInfo":      map[string]any{"name": s.Name, "version": s.Version},
			"instructions":    s.Instructions,
		}}
	case "ping":
		return response{Result: map[string]any{}}
	case "tools/list":
		defs := make([]Tool, 0, len(s.Tools))
		for _, t := range s.Tools {
			t.Call = nil
			defs = append(defs, t)
		}
		return response{Result: map[string]any{"tools": defs}}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil || p.Name == "" {
			return response{Error: &rpcError{-32602, "tools/call needs a tool name and its arguments"}}
		}
		t := s.tool(p.Name)
		if t == nil {
			return response{Error: &rpcError{-32602, "no such tool: " + p.Name}}
		}
		args := map[string]any{}
		if len(p.Arguments) > 0 && string(p.Arguments) != "null" {
			if err := json.Unmarshal(p.Arguments, &args); err != nil {
				return response{Error: &rpcError{-32602, "arguments must be a JSON object"}}
			}
		}
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		v, err := t.Call(ctx, args)
		if err != nil {
			return toolResult(err.Error(), true)
		}
		text, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			return toolResult(err.Error(), true)
		}
		return toolResult(string(text), false)
	default:
		return response{Error: &rpcError{-32601, "no such method: " + req.Method}}
	}
}

func (s *Server) tool(name string) *Tool {
	for i := range s.Tools {
		if s.Tools[i].Name == name {
			return &s.Tools[i]
		}
	}
	return nil
}

func toolResult(text string, isErr bool) response {
	return response{Result: map[string]any{
		"content": []map[string]string{{"type": "text", "text": text}},
		"isError": isErr,
	}}
}

func writeRPC(rw http.ResponseWriter, v response) {
	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(v)
}
