package mcp

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxRequestBodyBytes caps incoming JSON-RPC POST bodies on the MCP endpoint (64 KiB).
const (
	MaxRequestBodyBytes = 64 << 10
	maxSessions         = 1024
)

type ctxKey int

const roCtxKey ctxKey = 1

// WithReadOnly returns a context that forces read-only enforcement for this request
// (hiding mutating tools and blocking mutating calls regardless of global settings).
func WithReadOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, roCtxKey, true)
}

func isContextReadOnly(ctx context.Context) bool {
	v, _ := ctx.Value(roCtxKey).(bool)
	return v
}

type ToolFunc func(ctx context.Context, args json.RawMessage) (any, error)
type ResourceFunc func(ctx context.Context) (string, string, error)
type PromptFunc func(ctx context.Context, args map[string]string) (PromptResult, error)

type registeredTool struct {
	def      Tool
	readOnly bool
	fn       ToolFunc
}

type registeredResource struct {
	def Resource
	fn  ResourceFunc
}

type registeredPrompt struct {
	def Prompt
	fn  PromptFunc
}

// Server implements the MCP Streamable HTTP endpoint (JSON-RPC 2.0).
type Server struct {
	name     string
	version  string
	mu       sync.RWMutex
	tools    map[string]registeredTool
	res      map[string]registeredResource
	prompts  map[string]registeredPrompt
	roCheck  func() bool
	sessMu   sync.Mutex
	sessions map[string]time.Time
}

// NewServer creates an MCP server with the given implementation metadata.
func NewServer(name, version string) *Server {
	return &Server{
		name:     name,
		version:  version,
		tools:    map[string]registeredTool{},
		res:      map[string]registeredResource{},
		prompts:  map[string]registeredPrompt{},
		sessions: map[string]time.Time{},
	}
}

// SetReadOnlyCheck sets a dynamic check controlling whether mutating tools are blocked.
func (s *Server) SetReadOnlyCheck(fn func() bool) {
	s.mu.Lock()
	s.roCheck = fn
	s.mu.Unlock()
}

func (s *Server) isReadOnly() bool {
	s.mu.RLock()
	fn := s.roCheck
	s.mu.RUnlock()
	return fn != nil && fn()
}

// RegisterTool adds an MCP tool.
func (s *Server) RegisterTool(def Tool, readOnly bool, fn ToolFunc) {
	s.mu.Lock()
	if def.InputSchema == nil {
		def.InputSchema = map[string]any{"type": "object", "properties": map[string]any{}}
	}
	if def.Annotations == nil {
		def.Annotations = &ToolAnnotations{
			ReadOnlyHint:    readOnly,
			DestructiveHint: !readOnly,
		}
	}
	s.tools[def.Name] = registeredTool{def: def, readOnly: readOnly, fn: fn}
	s.mu.Unlock()
}

// RegisterResource adds a readable MCP resource.
func (s *Server) RegisterResource(def Resource, fn ResourceFunc) {
	s.mu.Lock()
	s.res[def.URI] = registeredResource{def: def, fn: fn}
	s.mu.Unlock()
}

// RegisterPrompt adds an MCP prompt template.
func (s *Server) RegisterPrompt(def Prompt, fn PromptFunc) {
	s.mu.Lock()
	s.prompts[def.Name] = registeredPrompt{def: def, fn: fn}
	s.mu.Unlock()
}

func (s *Server) newSession() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	now := time.Now()
	s.sessMu.Lock()
	for k, exp := range s.sessions {
		if now.After(exp) {
			delete(s.sessions, k)
		}
	}
	for len(s.sessions) >= maxSessions {
		var oldestKey string
		var oldestExp time.Time
		for k, exp := range s.sessions {
			if oldestKey == "" || exp.Before(oldestExp) {
				oldestKey, oldestExp = k, exp
			}
		}
		if oldestKey == "" {
			break
		}
		delete(s.sessions, oldestKey)
	}
	s.sessions[id] = now.Add(24 * time.Hour)
	s.sessMu.Unlock()
	return id
}

func (s *Server) deleteSession(id string) {
	if id == "" {
		return
	}
	s.sessMu.Lock()
	delete(s.sessions, id)
	s.sessMu.Unlock()
}

// ServeHTTP handles MCP Streamable HTTP requests (POST JSON-RPC, DELETE session).
func (s *Server) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodDelete:
		s.deleteSession(r.Header.Get("Mcp-Session-Id"))
		rw.WriteHeader(http.StatusNoContent)
		return
	case http.MethodPost:
	default:
		rw.Header().Set("Allow", "POST, DELETE")
		http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(rw, r.Body, MaxRequestBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeRPC(rw, http.StatusRequestEntityTooLarge, Response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &RPCError{Code: CodeInvalidRequest, Message: "request body too large"}})
			return
		}
		writeRPC(rw, http.StatusBadRequest, Response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &RPCError{Code: CodeParseError, Message: err.Error()}})
		return
	}
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		writeRPC(rw, http.StatusBadRequest, Response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &RPCError{Code: CodeParseError, Message: "invalid JSON"}})
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		writeRPC(rw, http.StatusBadRequest, Response{JSONRPC: "2.0", ID: id, Error: &RPCError{Code: CodeInvalidRequest, Message: "invalid JSON-RPC 2.0 request"}})
		return
	}

	isNotification := len(req.ID) == 0 || string(req.ID) == "null" || strings.HasPrefix(req.Method, "notifications/")
	if isNotification {
		rw.WriteHeader(http.StatusAccepted)
		return
	}

	resp, sessionID := s.dispatch(r.Context(), req)
	if sessionID != "" {
		rw.Header().Set("Mcp-Session-Id", sessionID)
	}
	writeRPC(rw, http.StatusOK, resp)
}

func writeRPC(rw http.ResponseWriter, status int, resp Response) {
	rw.Header().Set("Content-Type", "application/json")
	rw.Header().Set("Cache-Control", "no-store")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(resp)
}

func (s *Server) dispatch(ctx context.Context, req Request) (Response, string) {
	resp := Response{JSONRPC: "2.0", ID: req.ID}
	switch req.Method {
	case "initialize":
		sid := s.newSession()
		resp.Result = map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities": map[string]any{
				"tools":     map[string]any{},
				"resources": map[string]any{},
				"prompts":   map[string]any{},
			},
			"serverInfo": map[string]any{
				"name":    s.name,
				"version": s.version,
			},
		}
		return resp, sid

	case "ping":
		resp.Result = map[string]any{}
		return resp, ""

	case "tools/list":
		ro := s.isReadOnly() || isContextReadOnly(ctx)
		s.mu.RLock()
		list := make([]Tool, 0, len(s.tools))
		for _, t := range s.tools {
			if ro && !t.readOnly {
				continue
			}
			list = append(list, t.def)
		}
		s.mu.RUnlock()
		sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
		resp.Result = map[string]any{"tools": list}
		return resp, ""

	case "tools/call":
		var in struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &in); err != nil || in.Name == "" {
			resp.Error = &RPCError{Code: CodeInvalidParams, Message: "tool name is required"}
			return resp, ""
		}
		s.mu.RLock()
		t, ok := s.tools[in.Name]
		s.mu.RUnlock()
		if !ok {
			resp.Error = &RPCError{Code: CodeMethodNotFound, Message: "unknown tool: " + in.Name}
			return resp, ""
		}
		if !t.readOnly && (s.isReadOnly() || isContextReadOnly(ctx)) {
			resp.Result = ErrResult("MCP access is read-only; mutating tools are disabled")
			return resp, ""
		}
		args := in.Arguments
		if len(args) == 0 {
			args = json.RawMessage("{}")
		}
		out, err := t.fn(ctx, args)
		if err != nil {
			resp.Result = ErrResult(err.Error())
			return resp, ""
		}
		switch v := out.(type) {
		case ToolResult:
			resp.Result = v
		case string:
			resp.Result = TextResult(v)
		default:
			resp.Result = JSONResult(v)
		}
		return resp, ""

	case "resources/list":
		s.mu.RLock()
		list := make([]Resource, 0, len(s.res))
		for _, r := range s.res {
			list = append(list, r.def)
		}
		s.mu.RUnlock()
		sort.Slice(list, func(i, j int) bool { return list[i].URI < list[j].URI })
		resp.Result = map[string]any{"resources": list}
		return resp, ""

	case "resources/read":
		var in struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &in); err != nil || in.URI == "" {
			resp.Error = &RPCError{Code: CodeInvalidParams, Message: "resource uri is required"}
			return resp, ""
		}
		s.mu.RLock()
		r, ok := s.res[in.URI]
		s.mu.RUnlock()
		if !ok {
			resp.Error = &RPCError{Code: CodeInvalidParams, Message: "unknown resource: " + in.URI}
			return resp, ""
		}
		text, mime, err := r.fn(ctx)
		if err != nil {
			resp.Error = &RPCError{Code: CodeInternalError, Message: err.Error()}
			return resp, ""
		}
		if mime == "" {
			mime = "application/json"
		}
		resp.Result = map[string]any{
			"contents": []ResourceContents{{URI: in.URI, MimeType: mime, Text: text}},
		}
		return resp, ""

	case "prompts/list":
		s.mu.RLock()
		list := make([]Prompt, 0, len(s.prompts))
		for _, p := range s.prompts {
			list = append(list, p.def)
		}
		s.mu.RUnlock()
		sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
		resp.Result = map[string]any{"prompts": list}
		return resp, ""

	case "prompts/get":
		var in struct {
			Name      string            `json:"name"`
			Arguments map[string]string `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &in); err != nil || in.Name == "" {
			resp.Error = &RPCError{Code: CodeInvalidParams, Message: "prompt name is required"}
			return resp, ""
		}
		s.mu.RLock()
		p, ok := s.prompts[in.Name]
		s.mu.RUnlock()
		if !ok {
			resp.Error = &RPCError{Code: CodeInvalidParams, Message: "unknown prompt: " + in.Name}
			return resp, ""
		}
		res, err := p.fn(ctx, in.Arguments)
		if err != nil {
			resp.Error = &RPCError{Code: CodeInternalError, Message: err.Error()}
			return resp, ""
		}
		resp.Result = res
		return resp, ""

	default:
		resp.Error = &RPCError{Code: CodeMethodNotFound, Message: "method not found: " + req.Method}
		return resp, ""
	}
}
