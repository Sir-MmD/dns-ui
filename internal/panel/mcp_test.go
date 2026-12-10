package panel

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestMCP(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "dns-ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	p := &Panel{DB: db, DNS: &dnssrv.Server{}}
	p.nodes = newNodeManager(p)
	node := &store.Node{Name: "Forwarder", Enabled: true}
	if err := db.SaveNode(node); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"First", "Second"} {
		group := &store.Group{Name: name, Enabled: true, Layer: "L7", NodeID: node.ID, Domains: []string{"example.com"}}
		if err := db.SaveGroup(group); err != nil {
			t.Fatal(err)
		}
	}
	w := &webServer{p: p, base: "/ops/"}
	app := http.StripPrefix("/ops", w.app())
	credential, secret, err := db.NewToken("mcp", store.TokenScopeMCP, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, restSecret, err := db.NewToken("rest", store.TokenScopeREST, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, expired, err := db.NewToken("expired", store.TokenScopeMCP, time.Now().Add(-time.Hour).Unix())
	if err != nil {
		t.Fatal(err)
	}
	const init = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
	for _, tc := range []struct {
		name, path, token, origin string
		status                    int
	}{
		{"missing token", "/ops/mcp", "", "", http.StatusUnauthorized},
		{"REST token", "/ops/mcp", restSecret, "", http.StatusUnauthorized},
		{"expired token", "/ops/mcp", expired, "", http.StatusUnauthorized},
		{"MCP token on REST", "/ops/api/v1/groups", secret, "", http.StatusUnauthorized},
		{"cross origin", "/ops/mcp", secret, "https://example.net", http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			method := http.MethodPost
			if strings.Contains(tc.path, "/api/") {
				method = http.MethodGet
			}
			r := httptest.NewRequest(method, tc.path, strings.NewReader(init))
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Accept", "application/json, text/event-stream")
			if tc.token != "" {
				r.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if tc.origin != "" {
				r.Header.Set("Origin", tc.origin)
			}
			out := httptest.NewRecorder()
			app.ServeHTTP(out, r)
			if out.Code != tc.status {
				t.Fatalf("got %d, want %d: %s", out.Code, tc.status, out.Body)
			}
		})
	}

	httpServer := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			t.Error("MCP client omitted Authorization")
		}
		app.ServeHTTP(rw, r)
	}))
	t.Cleanup(httpServer.Close)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             httpServer.URL + "/ops/mcp",
		HTTPClient:           &http.Client{Transport: mcpTestTransport(secret)},
		DisableStandaloneSSE: true,
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "dns-ui-test", Version: "1"}, nil)
	session, err := client.Connect(t.Context(), transport, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	tools, err := session.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 3 {
		t.Fatalf("unexpected MCP tools: %+v", tools.Tools)
	}
	for _, tool := range tools.Tools {
		if tool.Annotations == nil || !tool.Annotations.ReadOnlyHint {
			t.Errorf("%s is missing its read-only annotation", tool.Name)
		}
	}
	call := func(name string, in any, output any) {
		t.Helper()
		result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: in})
		if err != nil {
			t.Fatal(err)
		}
		if result.IsError {
			t.Fatalf("%s failed: %+v", name, result.Content)
		}
		b, err := json.Marshal(result.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(b, output); err != nil {
			t.Fatal(err)
		}
	}
	var status mcpDNSStatus
	call("dns_status", struct{}{}, &status)
	if status.Running || status.Version == "" {
		t.Fatalf("unexpected DNS status: %+v", status)
	}
	var groups mcpPage[mcpGroup]
	call("dns_groups", mcpPageInput{Limit: 1}, &groups)
	if len(groups.Items) != 1 || groups.Items[0].Name != "First" || groups.Items[0].Domains != 1 || groups.NextOffset != 1 {
		t.Fatalf("unexpected first groups page: %+v", groups)
	}
	var more mcpPage[mcpGroup]
	call("dns_groups", mcpPageInput{Offset: groups.NextOffset}, &more)
	if len(more.Items) != 1 || more.Items[0].Name != "Second" || more.NextOffset != 0 {
		t.Fatalf("unexpected final groups page: %+v", more)
	}
	var nodes mcpPage[mcpNode]
	call("dns_nodes", mcpPageInput{}, &nodes)
	if len(nodes.Items) != 1 || nodes.Items[0].Status != "pending" {
		t.Fatalf("unexpected nodes page: %+v", nodes)
	}
	result, err := session.CallTool(t.Context(), &mcp.CallToolParams{Name: "dns_groups", Arguments: mcpPageInput{Limit: 51}})
	if err != nil || !result.IsError {
		t.Fatalf("expected a tool error for an excessive limit, got %+v, %v", result, err)
	}

	assertMCPStatus := func(status int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/ops/mcp", strings.NewReader(init))
		r.Header.Set("Authorization", "Bearer "+secret)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Accept", "application/json, text/event-stream")
		out := httptest.NewRecorder()
		app.ServeHTTP(out, r)
		if out.Code != status {
			t.Fatalf("got %d, want %d: %s", out.Code, status, out.Body)
		}
	}
	if err := db.PutJSON(config.KeyAPI, config.API{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	assertMCPStatus(http.StatusForbidden)
	if err := db.PutJSON(config.KeyAPI, config.API{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := db.DeleteToken(credential.ID); err != nil {
		t.Fatal(err)
	}
	assertMCPStatus(http.StatusUnauthorized)
}

type mcpTestTransport string

func (token mcpTestTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+string(token))
	return http.DefaultTransport.RoundTrip(r)
}
