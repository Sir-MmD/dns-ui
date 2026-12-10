package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func postRPC(t *testing.T, h http.Handler, body string) (*httptest.ResponseRecorder, Response) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	var out Response
	if rw.Body.Len() > 0 {
		_ = json.Unmarshal(rw.Body.Bytes(), &out)
	}
	return rw, out
}

func TestServerLifecycleToolsResourcesPrompts(t *testing.T) {
	ro := false
	srv := NewServer("dns-ui", "test")
	srv.SetReadOnlyCheck(func() bool { return ro })

	srv.RegisterTool(Tool{Name: "echo", Description: "echoes text"}, true, func(ctx context.Context, args json.RawMessage) (any, error) {
		var in struct {
			Msg string `json:"msg"`
		}
		_ = json.Unmarshal(args, &in)
		return map[string]string{"echo": in.Msg}, nil
	})
	srv.RegisterTool(Tool{Name: "mutate", Description: "writes state"}, false, func(ctx context.Context, args json.RawMessage) (any, error) {
		return "mutated", nil
	})
	srv.RegisterResource(Resource{URI: "dns-ui://status", Name: "Status"}, func(ctx context.Context) (string, string, error) {
		return `{"ok":true}`, "application/json", nil
	})
	srv.RegisterPrompt(Prompt{Name: "check", Arguments: []PromptArgument{{Name: "domain", Required: true}}}, func(ctx context.Context, args map[string]string) (PromptResult, error) {
		return PromptResult{
			Description: "check domain",
			Messages:    []PromptMessage{{Role: "user", Content: ContentBlock{Type: "text", Text: "Check " + args["domain"]}}},
		}, nil
	})

	// GET returns 405
	grw := httptest.NewRecorder()
	srv.ServeHTTP(grw, httptest.NewRequest(http.MethodGet, "/mcp", nil))
	if grw.Code != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 for GET, got %d", grw.Code)
	}

	// Invalid JSON returns 400
	badRW, badResp := postRPC(t, srv, `{broken`)
	if badRW.Code != http.StatusBadRequest || badResp.Error == nil || badResp.Error.Code != CodeParseError {
		t.Fatalf("expected parse error 400, got %d %+v", badRW.Code, badResp.Error)
	}

	// Initialize sets Mcp-Session-Id
	rw, resp := postRPC(t, srv, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`)
	if rw.Code != 200 || resp.Error != nil {
		t.Fatalf("initialize failed: %d %+v", rw.Code, resp.Error)
	}
	sid := rw.Header().Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatal("expected Mcp-Session-Id header")
	}

	// Notification returns 202
	nrw, _ := postRPC(t, srv, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if nrw.Code != http.StatusAccepted {
		t.Fatalf("expected 202 for notification, got %d", nrw.Code)
	}

	// Ping
	_, pr := postRPC(t, srv, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	if pr.Error != nil {
		t.Fatalf("ping failed: %+v", pr.Error)
	}

	// tools/list
	_, tlr := postRPC(t, srv, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	b, _ := json.Marshal(tlr.Result)
	if !strings.Contains(string(b), `"echo"`) || !strings.Contains(string(b), `"mutate"`) {
		t.Fatalf("tools/list missing expected tools: %s", b)
	}

	// tools/call read-only tool
	_, cr := postRPC(t, srv, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo","arguments":{"msg":"hello"}}}`)
	cb, _ := json.Marshal(cr.Result)
	if !strings.Contains(string(cb), "hello") {
		t.Fatalf("unexpected echo result: %s", cb)
	}

	// tools/call mutating allowed when ro=false
	_, mr := postRPC(t, srv, `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"mutate"}}`)
	mb, _ := json.Marshal(mr.Result)
	if !strings.Contains(string(mb), "mutated") {
		t.Fatalf("expected mutated, got %s", mb)
	}

	// Read-only mode blocks mutating tool
	ro = true
	_, mr2 := postRPC(t, srv, `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"mutate"}}`)
	var tr ToolResult
	mb2, _ := json.Marshal(mr2.Result)
	_ = json.Unmarshal(mb2, &tr)
	if !tr.IsError {
		t.Fatalf("expected IsError=true in read-only mode, got %s", mb2)
	}

	// Unknown tool
	_, ur := postRPC(t, srv, `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"missing"}}`)
	if ur.Error == nil || ur.Error.Code != CodeMethodNotFound {
		t.Fatalf("expected method not found, got %+v", ur.Error)
	}

	// Resources
	_, rlr := postRPC(t, srv, `{"jsonrpc":"2.0","id":8,"method":"resources/list"}`)
	if rb, _ := json.Marshal(rlr.Result); !strings.Contains(string(rb), "dns-ui://status") {
		t.Fatalf("missing resource in list: %s", rb)
	}
	_, rrr := postRPC(t, srv, `{"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"dns-ui://status"}}`)
	if rrb, _ := json.Marshal(rrr.Result); !strings.Contains(string(rrb), "true") {
		t.Fatalf("unexpected resource read: %s", rrb)
	}

	// Prompts
	_, pgr := postRPC(t, srv, `{"jsonrpc":"2.0","id":10,"method":"prompts/get","params":{"name":"check","arguments":{"domain":"example.com"}}}`)
	if pgb, _ := json.Marshal(pgr.Result); !strings.Contains(string(pgb), "Check example.com") {
		t.Fatalf("unexpected prompt result: %s", pgb)
	}

	// tools/list while ro=true hides mutating tools
	_, roList := postRPC(t, srv, `{"jsonrpc":"2.0","id":11,"method":"tools/list"}`)
	if rb, _ := json.Marshal(roList.Result); strings.Contains(string(rb), `"mutate"`) {
		t.Fatalf("expected mutating tool hidden in read-only mode, got %s", rb)
	}

	// Context WithReadOnly hides mutating tools and blocks calls even when global ro=false
	ro = false
	roReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":12,"method":"tools/list"}`))
	roReq = roReq.WithContext(WithReadOnly(roReq.Context()))
	roRW := httptest.NewRecorder()
	srv.ServeHTTP(roRW, roReq)
	if strings.Contains(roRW.Body.String(), `"mutate"`) {
		t.Fatalf("expected context WithReadOnly to hide mutating tool: %s", roRW.Body.String())
	}
	roCall := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"mutate"}}`))
	roCall = roCall.WithContext(WithReadOnly(roCall.Context()))
	roCallRW := httptest.NewRecorder()
	srv.ServeHTTP(roCallRW, roCall)
	var roCallResp Response
	_ = json.Unmarshal(roCallRW.Body.Bytes(), &roCallResp)
	var roTr ToolResult
	rmb, _ := json.Marshal(roCallResp.Result)
	_ = json.Unmarshal(rmb, &roTr)
	if !roTr.IsError {
		t.Fatalf("expected context WithReadOnly to block mutating call: %s", roCallRW.Body.String())
	}

	// Oversized request body returns 413
	bigBody := `{"jsonrpc":"2.0","id":14,"method":"ping","params":"` + strings.Repeat("x", MaxRequestBodyBytes+100) + `"}`
	bigRW, _ := postRPC(t, srv, bigBody)
	if bigRW.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized MCP body, got %d", bigRW.Code)
	}

	// DELETE closes session
	drw := httptest.NewRecorder()
	dreq := httptest.NewRequest(http.MethodDelete, "/mcp", nil)
	dreq.Header.Set("Mcp-Session-Id", sid)
	srv.ServeHTTP(drw, dreq)
	if drw.Code != http.StatusNoContent {
		t.Fatalf("expected 204 for DELETE, got %d", drw.Code)
	}

	// Stdio bridge round-trip
	ts := httptest.NewServer(srv)
	defer ts.Close()
	var out bytes.Buffer
	in := strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n")
	if err := RunStdioBridge(context.Background(), ts.URL, "tok", false, in, &out); err != nil {
		t.Fatalf("stdio bridge failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC responses from stdio bridge, got %d: %q", len(lines), out.String())
	}
}
