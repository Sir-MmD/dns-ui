package panel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

// mcpHTTP serves the Model Context Protocol endpoint. It needs the API on and a token, and the
// tools call the panel's own API handlers in process: no address is dialled and no session is
// needed.
func (w *webServer) mcpHTTP(rw http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, "Bearer ") || !config.LoadAPI(w.p.DB).Enabled || !w.p.DB.CheckToken(strings.TrimPrefix(auth, "Bearer ")) {
		writeErr(rw, 401, "MCP needs a valid API token (Authorization: Bearer)")
		return
	}
	a, err := w.p.DB.FirstAdmin()
	if err != nil {
		writeErr(rw, 500, "no admin")
		return
	}
	r = r.WithContext(context.WithValue(r.Context(), adminKey, a.ID))
	w.mcpServer().ServeHTTP(rw, r)
}

func (w *webServer) mcpServer() *mcp.Server {
	s := mcp.NewServer("dns-ui", version.Version,
		"DNS-UI is a DNS resolver with per-server routing. These tools read and change its real state: "+
			"status, nodes, DNS groups, clients, DNS server control, logs and settings. Find ids with list_nodes and "+
			"list_groups first. Deleting a group or a client takes effect immediately.")
	s.Add(
		mcp.Tool{
			Name: "status", Title: "Status",
			Description: "Version, update state, whitelist mode, node health and DNS server state.",
			InputSchema: schema(nil),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				return w.mcpCall(ctx, w.status, "GET", "/status", nil, nil, nil)
			},
		},
		mcp.Tool{
			Name: "list_nodes", Title: "List nodes",
			Description: "Every server, the panel itself included (local), with live state, 24 h traffic and how its pool addresses are used.",
			InputSchema: schema(nil),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				return w.mcpCall(ctx, w.listNodes, "GET", "/nodes", nil, nil, nil)
			},
		},
		mcp.Tool{
			Name: "restart_node", Title: "Restart a node",
			Description: "Restarts DNS-UI on a node, or the forwarding engine when the id is the panel's own node.",
			InputSchema: schema(map[string]any{"id": num("the node id from list_nodes")}, "id"),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				id := strconv.FormatInt(argInt64(a, "id"), 10)
				return w.mcpCall(ctx, w.restartNode, "POST", "/nodes/{id}/restart", map[string]string{"id": id}, nil, nil)
			},
		},
		mcp.Tool{
			Name: "list_groups", Title: "List DNS groups",
			Description: "The DNS groups in order: the first one that matches a name forwards it. A group is Layer 7 (SNI on 80/443) or Layer 4 (ports through nftables).",
			InputSchema: schema(nil),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				return w.mcpCall(ctx, w.listGroups, "GET", "/groups", nil, nil, nil)
			},
		},
		mcp.Tool{
			Name: "add_group", Title: "Add a DNS group",
			Description: "Adds a DNS group. Use list_nodes for node_id. Domain rules: example.com, *.example.com, domain:example.com, full:, keyword:, regexp:, or geosite:category. Layer 4 needs ports and gets a free pool address of the node, or pool_ip.",
			InputSchema: schema(map[string]any{
				"name": str("the group name"), "enabled": boolean("on by default"),
				"layer": enum("L7 or L4", "L7", "L4"), "node_id": num("the server that forwards it"),
				"domains": strList("domain rules"), "geosite": strList("geosite.dat categories"),
				"ports": map[string]any{"type": "array", "description": "Layer 4 only", "items": map[string]any{"type": "object",
					"properties": map[string]any{"proto": enum("tcp, udp or both", "tcp", "udp", "both"), "from": num("first port"), "to": num("last port, 0 for one")}}},
				"pool_auto": boolean("let the panel pick a free pool address"), "pool_ip": str("a pool address when pool_auto is false"),
			}, "name", "layer", "node_id"),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				body := copyArgs(a, "name", "enabled", "layer", "node_id", "domains", "geosite", "ports", "pool_auto", "pool_ip")
				return w.mcpCall(ctx, w.saveGroup, "POST", "/groups", nil, nil, body)
			},
		},
		mcp.Tool{
			Name: "delete_group", Title: "Delete a DNS group",
			Description: "Deletes a DNS group; its names go back to normal answers from the upstream servers.",
			InputSchema: schema(map[string]any{"id": num("the group id from list_groups")}, "id"),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				id := strconv.FormatInt(argInt64(a, "id"), 10)
				return w.mcpCall(ctx, w.deleteGroup, "DELETE", "/groups/{id}", map[string]string{"id": id}, nil, nil)
			},
		},
		mcp.Tool{
			Name: "list_clients", Title: "List clients",
			Description: "The whitelisted clients, each with its addresses, groups, data limit and usage. They apply in whitelist mode.",
			InputSchema: schema(nil),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				return w.mcpCall(ctx, w.listClients, "GET", "/clients", nil, nil, nil)
			},
		},
		mcp.Tool{
			Name: "add_client", Title: "Add a client",
			Description: "Adds a whitelisted client. An IP belongs to one client. limit_gb is data per reset period; speed_mbps is the speed after that limit, 0 to stop there.",
			InputSchema: schema(map[string]any{
				"name": str("the client name"), "enabled": boolean("on by default"),
				"ips":        strList("IP addresses or ranges, like 198.51.100.7 or 198.51.100.0/24"),
				"all_groups": boolean("use every DNS group"), "groups": intList("the DNS group ids it may use"),
				"limit_gb": number("data per period, 0 for no limit"), "speed_mbps": number("speed after the limit, 0 to block"),
				"reset": enum("when usage starts again", "never", "month", "week", "day"), "expires": str("last day, like 2027-03-01"),
			}, "name", "ips"),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				body := copyArgs(a, "name", "enabled", "ips", "all_groups", "groups", "limit_gb", "speed_mbps", "reset", "expires")
				return w.mcpCall(ctx, w.saveClient, "POST", "/clients", nil, nil, body)
			},
		},
		mcp.Tool{
			Name: "delete_client", Title: "Delete a client",
			Description: "Deletes a client; its addresses can no longer use the resolver.",
			InputSchema: schema(map[string]any{"id": num("the client id from list_clients")}, "id"),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				id := strconv.FormatInt(argInt64(a, "id"), 10)
				return w.mcpCall(ctx, w.deleteClient, "DELETE", "/clients/{id}", map[string]string{"id": id}, nil, nil)
			},
		},
		mcp.Tool{
			Name: "dns_control", Title: "Control the DNS server",
			Description: "Starts, stops or restarts the panel's DNS server. Stopping leaves every client without DNS until it starts again.",
			InputSchema: schema(map[string]any{"action": enum("what to do", "start", "stop", "restart")}, "action"),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				action := argStr(a, "action")
				return w.mcpCall(ctx, w.dnsAction, "POST", "/dns/{action}", map[string]string{"action": action}, nil, nil)
			},
		},
		mcp.Tool{
			Name: "search_logs", Title: "Search logs",
			Description: "Newest DNS queries or connections first. text matches the query name or the destination, client matches an address, before is the next value of the previous answer.",
			InputSchema: schema(map[string]any{
				"kind": enum("dns queries or connections", "dns", "conn"), "text": str("text in the name or destination"),
				"client": str("a client address"), "limit": num("rows, 1 to 200 (default 50)"), "before": num("next from the previous answer"),
			}),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				kind := argStr(a, "kind")
				if kind != "conn" {
					kind = "dns"
				}
				filter := map[string]any{"text": argStr(a, "text")}
				if c := argStr(a, "client"); c != "" {
					filter["f"] = []any{map[string]any{"k": "client", "vals": []string{c}}}
				}
				limit := argInt(a, "limit")
				if limit <= 0 || limit > 200 {
					limit = 50
				}
				body := map[string]any{"filter": filter, "limit": limit}
				if b := argInt64(a, "before"); b > 0 {
					body["before"] = b
				}
				return w.mcpCall(ctx, w.logList, "POST", "/logs/{kind}/list", map[string]string{"kind": kind}, nil, body)
			},
		},
		mcp.Tool{
			Name: "get_settings", Title: "Get settings",
			Description: "Every settings section, the certificate and the account. Secrets come back masked.",
			InputSchema: schema(nil),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				return w.mcpCall(ctx, w.getSettings, "GET", "/settings", nil, nil, nil)
			},
		},
		mcp.Tool{
			Name: "set_whitelist_mode", Title: "Switch whitelist mode",
			Description: "Turns whitelist mode on or off. On: only clients can use the resolver. Off: public mode, where everyone can. This changes who can use the service at once.",
			InputSchema: schema(map[string]any{"enabled": boolean("true for whitelist mode, false for public mode")}, "enabled"),
			Call: func(ctx context.Context, a map[string]any) (any, error) {
				return w.mcpCall(ctx, w.putSettings, "PUT", "/settings/{section}", map[string]string{"section": config.KeyGeneral}, nil,
					map[string]any{"whitelist": argBool(a, "enabled")})
			},
		},
	)
	return s
}

// mcpCall runs one panel handler for a tool and gives back its JSON answer.
func (w *webServer) mcpCall(ctx context.Context, h http.HandlerFunc, method, path string, vars map[string]string, query url.Values, body any) (any, error) {
	var rd io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rd = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, "/api/v1"+path, rd)
	if err != nil {
		return nil, err
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	r.Header.Set("Authorization", "Bearer mcp") // the audit log marks these changes as a program
	r.RemoteAddr = "127.0.0.1:0"
	if query != nil {
		r.URL.RawQuery = query.Encode()
	}
	for k, v := range vars {
		r.SetPathValue(k, v)
	}
	rw := &recorder{h: make(http.Header)}
	h(rw, r)
	code := rw.code
	if code == 0 {
		code = http.StatusOK
	}
	if code >= 400 {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(rw.b.Bytes(), &e) == nil && e.Error != "" {
			return nil, errors.New(e.Error)
		}
		return nil, errors.New(strings.TrimSpace(rw.b.String()))
	}
	if rw.b.Len() == 0 {
		return map[string]any{"ok": true}, nil
	}
	var v any
	if err := json.Unmarshal(rw.b.Bytes(), &v); err != nil {
		return nil, err
	}
	return v, nil
}

// recorder is the small ResponseWriter the tool handlers write to.
type recorder struct {
	h    http.Header
	code int
	b    bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.h }

func (r *recorder) WriteHeader(code int) {
	if r.code == 0 {
		r.code = code
	}
}

func (r *recorder) Write(p []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.b.Write(p)
}

func schema(props map[string]any, required ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	m := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}

func str(desc string) map[string]any    { return map[string]any{"type": "string", "description": desc} }
func num(desc string) map[string]any    { return map[string]any{"type": "integer", "description": desc} }
func number(desc string) map[string]any { return map[string]any{"type": "number", "description": desc} }
func boolean(desc string) map[string]any {
	return map[string]any{"type": "boolean", "description": desc}
}
func enum(desc string, values ...string) map[string]any {
	return map[string]any{"type": "string", "description": desc, "enum": values}
}
func strList(desc string) map[string]any {
	return map[string]any{"type": "array", "description": desc, "items": map[string]any{"type": "string"}}
}
func intList(desc string) map[string]any {
	return map[string]any{"type": "array", "description": desc, "items": map[string]any{"type": "integer"}}
}

func argStr(a map[string]any, k string) string {
	s, _ := a[k].(string)
	return strings.TrimSpace(s)
}

func argBool(a map[string]any, k string) bool {
	b, _ := a[k].(bool)
	return b
}

func argInt(a map[string]any, k string) int {
	switch v := a[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	}
	return 0
}

func argInt64(a map[string]any, k string) int64 {
	switch v := a[k].(type) {
	case float64:
		return int64(v)
	case int:
		return int64(v)
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

// copyArgs passes the tool arguments on under their own names.
func copyArgs(a map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := a[k]; ok {
			out[k] = v
		}
	}
	return out
}
