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
	req.RemoteAddr = "198.51.100.77:4321"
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
	local, err := p.DB.LocalNode()
	if err != nil {
		t.Fatalf("LocalNode: %v", err)
	}

	// Seed secret panel path, whitelist mode, and an Xray node with a secret outbound URI.
	_ = p.DB.PutJSON(config.KeyGeneral, config.General{
		Port:      2053,
		Path:      "/super-secret-admin/",
		Whitelist: true,
	})
	_ = p.DB.SaveNode(&store.Node{
		Name:    "xray-secret",
		Type:    "xray",
		Enabled: true,
		L7:      true,
		Xray: &store.XrayConf{
			Mode:        "managed",
			Iface:       "xray9",
			OutboundURI: "vless://SECRET-UUID-1234@vpn.example.com:443?security=tls#secret",
		},
	})

	_, restTok, err := p.DB.NewToken("rest-only", 0)
	if err != nil {
		t.Fatalf("NewToken: %v", err)
	}
	_, roTok, err := p.DB.NewTokenScoped("mcp-ro", store.TokenScopeMCPRo, 0)
	if err != nil {
		t.Fatalf("NewTokenScoped ro: %v", err)
	}
	_, rwTok, err := p.DB.NewTokenScoped("mcp-rw", store.TokenScopeMCP, 0)
	if err != nil {
		t.Fatalf("NewTokenScoped rw: %v", err)
	}

	app := w.app()

	// 1. MCP is disabled by default (secure-by-default -> 403)
	defRW, _ := postMCP(app, rwTok, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if defRW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when MCP disabled by default, got %d", defRW.Code)
	}

	// Turn MCP on with global ReadOnly=false so per-token mcp_ro enforcement is exercised directly
	_ = p.DB.PutJSON(config.KeyMCP, config.MCP{Enabled: true, ReadOnly: false})

	// 2. Unauthenticated /mcp returns 401 + WWW-Authenticate
	unauthRW, _ := postMCP(app, "", `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if unauthRW.Code != http.StatusUnauthorized || unauthRW.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("expected 401 + WWW-Authenticate without token, got %d", unauthRW.Code)
	}

	// 3. REST-only token is rejected (401) on /mcp
	restOnMCP, _ := postMCP(app, restTok, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`)
	if restOnMCP.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when using REST token on /mcp, got %d", restOnMCP.Code)
	}

	// 4. Both mcp_ro and mcp tokens are rejected (401) on REST /api/v1/clients
	for _, tok := range []string{roTok, rwTok} {
		restReq := httptest.NewRequest(http.MethodGet, "/api/v1/clients", nil)
		restReq.Header.Set("Authorization", "Bearer "+tok)
		restRW := httptest.NewRecorder()
		app.ServeHTTP(restRW, restReq)
		if restRW.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 when using MCP token on REST API, got %d", restRW.Code)
		}
	}

	// 5. mcp_ro token: can inspect, hides mutating tools, blocks mutations, and redacts secrets
	_, roInit := postMCP(app, roTok, `{"jsonrpc":"2.0","id":2,"method":"initialize"}`)
	if roInit.Error != nil {
		t.Fatalf("mcp_ro initialize failed: %+v", roInit.Error)
	}
	_, roTools := postMCP(app, roTok, `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	roToolsBytes, _ := json.Marshal(roTools.Result)
	if !bytes.Contains(roToolsBytes, []byte("get_status")) || bytes.Contains(roToolsBytes, []byte("create_group")) {
		t.Fatalf("expected mcp_ro tools/list to expose read-only tools only, got: %s", roToolsBytes)
	}

	// Mutating call blocked even though global ReadOnly is false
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
	_, roMutResp := postMCP(app, roTok, string(createGroupReq))
	var roMutResult mcp.ToolResult
	rmb, _ := json.Marshal(roMutResp.Result)
	_ = json.Unmarshal(rmb, &roMutResult)
	if !roMutResult.IsError {
		t.Fatalf("expected mcp_ro token to be blocked on mutating tool, got %s", rmb)
	}

	// Secret redaction check across tools and resources
	for _, body := range []string{
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"list_nodes","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_xray_status","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_settings","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":8,"method":"resources/read","params":{"uri":"dns-ui://nodes"}}`,
		`{"jsonrpc":"2.0","id":9,"method":"resources/read","params":{"uri":"dns-ui://settings"}}`,
	} {
		rw, _ := postMCP(app, roTok, body)
		out := rw.Body.String()
		if strings.Contains(out, "SECRET-UUID-1234") || strings.Contains(out, "super-secret-admin") {
			t.Fatalf("secret leaked in MCP response %s: %s", body, out)
		}
	}

	// 6. mcp (RW) token: succeeds on create_group, create_client, generate_client_auth_token
	_, cgResp := postMCP(app, rwTok, string(createGroupReq))
	cgb, _ := json.Marshal(cgResp.Result)
	if !strings.Contains(string(cgb), "Spotify") {
		t.Fatalf("create_group unexpected result: %s", cgb)
	}

	createClientReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      10,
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
	_, ccResp := postMCP(app, rwTok, string(createClientReq))
	if ccResp.Error != nil {
		t.Fatalf("create_client error: %+v", ccResp.Error)
	}
	cs, _ := p.DB.Clients()
	if len(cs) != 1 || cs[0].Name != "Phone" {
		t.Fatalf("expected Phone client in DB, got %+v", cs)
	}

	genTokReq, _ := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      11,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "generate_client_auth_token",
			"arguments": map[string]any{"id": cs[0].ID},
		},
	})
	_, gtResp := postMCP(app, rwTok, string(genTokReq))
	gtb, _ := json.Marshal(gtResp.Result)
	if !strings.Contains(string(gtb), store.ClientAuthPrefix) {
		t.Fatalf("expected generated client auth token in result: %s", gtb)
	}

	// 7. Global Read-only mode blocks mutating tools even for rwTok
	_ = p.DB.PutJSON(config.KeyMCP, config.MCP{Enabled: true, ReadOnly: true})
	_, roResp := postMCP(app, rwTok, string(createGroupReq))
	var tr mcp.ToolResult
	rob, _ := json.Marshal(roResp.Result)
	_ = json.Unmarshal(rob, &tr)
	if !tr.IsError {
		t.Fatalf("expected read-only error, got %s", rob)
	}

	// 8. Cross-origin POST /mcp is blocked (403)
	xoReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":12,"method":"ping"}`))
	xoReq.Header.Set("Content-Type", "application/json")
	xoReq.Header.Set("Authorization", "Bearer "+rwTok)
	xoReq.Header.Set("Sec-Fetch-Site", "cross-site")
	xoRW := httptest.NewRecorder()
	app.ServeHTTP(xoRW, xoReq)
	if xoRW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin /mcp request, got %d", xoRW.Code)
	}

	// 9. Brute-force invalid tokens trigger 429 rate limit
	for i := 0; i < maxTries+2; i++ {
		bfReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":13,"method":"ping"}`))
		bfReq.RemoteAddr = "203.0.113.88:9999"
		bfReq.Header.Set("Content-Type", "application/json")
		bfReq.Header.Set("Authorization", "Bearer dns-ui_invalidinvalidinvalidinvalid")
		bfRW := httptest.NewRecorder()
		app.ServeHTTP(bfRW, bfReq)
		if i == maxTries+1 && bfRW.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 after repeated bad MCP tokens, got %d", bfRW.Code)
		}
	}
}
