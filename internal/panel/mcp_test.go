package panel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func postMCP(h http.Handler, token, body string) (*httptest.ResponseRecorder, mcp.Response) {
	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, req)
	var resp mcp.Response
	_ = json.Unmarshal(rw.Body.Bytes(), &resp)
	return rw, resp
}

func TestPanelMCPIntegration(t *testing.T) {
	p, w := newTestPanelWeb(t)
	_, tok, err := p.DB.NewToken("mcp-test", 0)
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	local, err := p.DB.LocalNode()
	if err != nil {
		t.Fatalf("LocalNode: %v", err)
	}

	app := w.app()

	// Unauthenticated /mcp returns 401
	rw, _ := postMCP(app, "", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if rw.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without token, got %d", rw.Code)
	}

	// Initialize succeeds with bearer token
	rw, resp := postMCP(app, tok, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if rw.Code != 200 || resp.Error != nil {
		t.Fatalf("initialize failed: %d %+v", rw.Code, resp.Error)
	}

	// tools/list returns panel tools
	_, listResp := postMCP(app, tok, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	lb, _ := json.Marshal(listResp.Result)
	for _, want := range []string{"get_status", "create_group", "create_client", "generate_client_auth_token", "get_xray_status"} {
		if !bytes.Contains(lb, []byte(want)) {
			t.Fatalf("missing tool %q in tools/list", want)
		}
	}

	// get_status works
	_, stResp := postMCP(app, tok, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_status","arguments":{}}}`)
	if stResp.Error != nil {
		t.Fatalf("get_status error: %+v", stResp.Error)
	}

	// create_group mutates DB
	createGroupReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      4,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "create_group",
			"arguments": map[string]any{
				"name":    "Spotify",
				"layer":   "L7",
				"node_id": local.ID,
				"domains": []string{"open.spotify.com"},
			},
		},
	})
	_, cgResp := postMCP(app, tok, string(createGroupReq))
	cgb, _ := json.Marshal(cgResp.Result)
	if !strings.Contains(string(cgb), "Spotify") {
		t.Fatalf("create_group unexpected result: %s", cgb)
	}

	// create_client + generate_client_auth_token
	createClientReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "create_client",
			"arguments": map[string]any{
				"name":         "Phone",
				"auth_enabled": true,
				"auth_max_ips": 2,
			},
		},
	})
	_, ccResp := postMCP(app, tok, string(createClientReq))
	if ccResp.Error != nil {
		t.Fatalf("create_client error: %+v", ccResp.Error)
	}
	cs, _ := p.DB.Clients()
	if len(cs) != 1 || cs[0].Name != "Phone" {
		t.Fatalf("expected Phone client in DB, got %+v", cs)
	}

	genTokReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "generate_client_auth_token",
			"arguments": map[string]any{"id": cs[0].ID},
		},
	})
	_, gtResp := postMCP(app, tok, string(genTokReq))
	gtb, _ := json.Marshal(gtResp.Result)
	if !strings.Contains(string(gtb), store.ClientAuthPrefix) {
		t.Fatalf("expected generated client auth token in result: %s", gtb)
	}

	// Read-only mode blocks mutating tools
	_ = p.DB.PutJSON(config.KeyMCP, config.MCP{Enabled: true, ReadOnly: true})
	_, roResp := postMCP(app, tok, string(createGroupReq))
	var tr mcp.ToolResult
	rob, _ := json.Marshal(roResp.Result)
	_ = json.Unmarshal(rob, &tr)
	if !tr.IsError {
		t.Fatalf("expected read-only error, got %s", rob)
	}

	// Cross-origin POST /mcp is blocked (403)
	xoReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":8,"method":"ping"}`))
	xoReq.Header.Set("Content-Type", "application/json")
	xoReq.Header.Set("Authorization", "Bearer "+tok)
	xoReq.Header.Set("Sec-Fetch-Site", "cross-site")
	xoRW := httptest.NewRecorder()
	app.ServeHTTP(xoRW, xoReq)
	if xoRW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin /mcp request, got %d", xoRW.Code)
	}

	// MCP-scoped token succeeds on /mcp, rejected on REST /api/v1/clients
	_ = p.DB.PutJSON(config.KeyMCP, config.MCP{Enabled: true, ReadOnly: false})
	_, mcpTok, err := p.DB.NewTokenScoped("mcp-only", store.TokenScopeMCP, 0)
	if err != nil {
		t.Fatalf("NewTokenScoped: %v", err)
	}
	mrw, mresp := postMCP(app, mcpTok, `{"jsonrpc":"2.0","id":9,"method":"ping"}`)
	if mrw.Code != http.StatusOK || mresp.Error != nil {
		t.Fatalf("mcp-scoped token failed on /mcp: %d %+v", mrw.Code, mresp.Error)
	}
	restReq := httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil)
	restReq.Header.Set("Authorization", "Bearer "+mcpTok)
	restRW := httptest.NewRecorder()
	app.ServeHTTP(restRW, restReq)
	if restRW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when using MCP-scoped token on REST API, got %d", restRW.Code)
	}

	// Disabled MCP returns 403
	_ = p.DB.PutJSON(config.KeyMCP, config.MCP{Enabled: false, ReadOnly: false})
	drw, _ := postMCP(app, tok, `{"jsonrpc":"2.0","id":7,"method":"ping"}`)
	if drw.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when MCP disabled, got %d", drw.Code)
	}
}
