package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testServer() *Server {
	s := NewServer("dns-ui", "v-test", "test instructions")
	s.Add(
		Tool{
			Name: "echo", Description: "gives its arguments back",
			InputSchema: map[string]any{"type": "object", "properties": map[string]any{"text": map[string]any{"type": "string"}}},
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				return map[string]any{"got": a["text"]}, nil
			},
		},
		Tool{
			Name: "fail", Description: "always fails",
			InputSchema: map[string]any{"type": "object"},
			Call:        func(ctx context.Context, a map[string]any) (any, error) { return nil, errors.New("it broke") },
		},
	)
	return s
}

func post(t *testing.T, s *Server, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/api/v1/mcp", strings.NewReader(body))
	rw := httptest.NewRecorder()
	s.ServeHTTP(rw, r)
	return rw
}

func decode(t *testing.T, rw *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(rw.Body.Bytes(), &v); err != nil {
		t.Fatalf("answer is not JSON: %v: %s", err, rw.Body.String())
	}
	return v
}

func TestInitialize(t *testing.T) {
	rw := post(t, testServer(), `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`)
	if rw.Code != http.StatusOK {
		t.Fatalf("status %d", rw.Code)
	}
	v := decode(t, rw)
	res := v["result"].(map[string]any)
	if res["protocolVersion"] != protocolVersion {
		t.Fatalf("protocolVersion %v", res["protocolVersion"])
	}
	info := res["serverInfo"].(map[string]any)
	if info["name"] != "dns-ui" || info["version"] != "v-test" {
		t.Fatalf("serverInfo %v", info)
	}
	caps := res["capabilities"].(map[string]any)
	if _, ok := caps["tools"]; !ok {
		t.Fatal("no tools capability")
	}
}

func TestNotificationGetsNoAnswer(t *testing.T) {
	rw := post(t, testServer(), `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	if rw.Code != http.StatusAccepted || rw.Body.Len() != 0 {
		t.Fatalf("notification: %d, body %q", rw.Code, rw.Body.String())
	}
}

func TestToolsListLeavesTheCallOut(t *testing.T) {
	rw := post(t, testServer(), `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	v := decode(t, rw)
	tools := v["result"].(map[string]any)["tools"].([]any)
	if len(tools) != 2 {
		t.Fatalf("%d tools", len(tools))
	}
	first := tools[0].(map[string]any)
	if first["name"] != "echo" || first["description"] == "" || first["inputSchema"] == nil {
		t.Fatalf("tool %v", first)
	}
	if _, ok := first["Call"]; ok {
		t.Fatal("the tool handler is in the answer")
	}
}

func TestToolCall(t *testing.T) {
	rw := post(t, testServer(), `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello"}}}`)
	v := decode(t, rw)
	res := v["result"].(map[string]any)
	if res["isError"] != false {
		t.Fatalf("isError %v", res["isError"])
	}
	content := res["content"].([]any)[0].(map[string]any)
	if content["type"] != "text" || content["text"] != "{\n  \"got\": \"hello\"\n}" {
		t.Fatalf("content %v", content)
	}
}

func TestToolFailureIsAnAnswer(t *testing.T) {
	rw := post(t, testServer(), `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fail"}}`)
	if rw.Code != http.StatusOK {
		t.Fatalf("status %d", rw.Code)
	}
	v := decode(t, rw)
	res := v["result"].(map[string]any)
	if res["isError"] != true {
		t.Fatalf("isError %v", res["isError"])
	}
	if text := res["content"].([]any)[0].(map[string]any)["text"]; text != "it broke" {
		t.Fatalf("text %v", text)
	}
}

func TestErrors(t *testing.T) {
	cases := []struct {
		name, body string
		code       float64
	}{
		{"bad JSON", `{"jsonrpc":`, -32700},
		{"bad method", `{"jsonrpc":"2.0","id":5,"method":"nope"}`, -32601},
		{"bad tool", `{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nope"}}`, -32602},
		{"no name", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{}}`, -32602},
		{"bad arguments", `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"echo","arguments":[1]}}`, -32602},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := decode(t, post(t, testServer(), c.body))
			errv, ok := v["error"].(map[string]any)
			if !ok {
				t.Fatalf("no error: %v", v)
			}
			if errv["code"] != c.code {
				t.Fatalf("code %v, want %v", errv["code"], c.code)
			}
		})
	}
}

func TestOnlyPOST(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/api/v1/mcp", nil)
	rw := httptest.NewRecorder()
	testServer().ServeHTTP(rw, r)
	if rw.Code != http.StatusMethodNotAllowed || rw.Header().Get("Allow") != "POST" {
		t.Fatalf("GET: %d, Allow %q", rw.Code, rw.Header().Get("Allow"))
	}
}

func TestPing(t *testing.T) {
	v := decode(t, post(t, testServer(), `{"jsonrpc":"2.0","id":9,"method":"ping"}`))
	if _, ok := v["result"]; !ok {
		t.Fatalf("ping: %v", v)
	}
}
