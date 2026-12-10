package panel

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

func (w *webServer) mcpHandler() http.Handler {
	server := mcp.NewServer(&mcp.Implementation{Name: "dns-ui", Version: version.Version}, nil)
	annotations := &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: new(bool)}
	mcp.AddTool(server, &mcp.Tool{
		Name: "dns_status", Description: "Check whether the panel DNS server is running and whether client whitelisting is enabled.",
		Annotations: annotations,
	}, w.mcpStatus)
	mcp.AddTool(server, &mcp.Tool{
		Name: "dns_groups", Description: "List DNS routing groups in matching order with their forwarding mode and rule counts.",
		Annotations: annotations,
	}, w.mcpGroups)
	mcp.AddTool(server, &mcp.Tool{
		Name: "dns_nodes", Description: "List forwarding nodes and their current health.",
		Annotations: annotations,
	}, w.mcpNodes)

	stream := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, &mcp.StreamableHTTPOptions{
		Stateless:           true,
		JSONResponse:        true,
		MaxRequestBodyBytes: 32 << 10,
	})
	return http.NewCrossOriginProtection().Handler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "no-store")
		if !config.LoadAPI(w.p.DB).Enabled {
			writeErr(rw, http.StatusForbidden, "the API is turned off in Settings > API")
			return
		}
		scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "Bearer") || !w.p.DB.CheckToken(token, store.TokenScopeMCP) {
			rw.Header().Set("WWW-Authenticate", "Bearer")
			writeErr(rw, http.StatusUnauthorized, "an MCP token is required")
			return
		}
		stream.ServeHTTP(rw, r)
	}))
}

type mcpDNSStatus struct {
	Version   string `json:"version"`
	Running   bool   `json:"running"`
	StartedAt int64  `json:"started_at,omitempty"`
	Queries   int64  `json:"queries"`
	Whitelist bool   `json:"whitelist"`
}

func (w *webServer) mcpStatus(_ context.Context, _ *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, mcpDNSStatus, error) {
	running, since, _ := w.p.DNS.Running()
	status := mcpDNSStatus{
		Version: version.Version, Running: running, Queries: w.p.DNS.Total(),
		Whitelist: config.LoadGeneral(w.p.DB).Whitelist,
	}
	if running {
		status.StartedAt = since.Unix()
	}
	return nil, status, nil
}

type mcpPageInput struct {
	Offset int `json:"offset,omitempty" jsonschema:"Zero-based offset, starting at 0"`
	Limit  int `json:"limit,omitempty" jsonschema:"Items to return (1 through 50, default 20)"`
}

type mcpPage[T any] struct {
	Items      []T `json:"items"`
	NextOffset int `json:"next_offset,omitempty"`
}

func (in mcpPageInput) bounds(count int) (start, end int, err error) {
	if in.Offset < 0 || in.Limit < 0 || in.Limit > 50 {
		return 0, 0, errors.New("offset must be non-negative and limit must be between 1 and 50")
	}
	if in.Limit == 0 {
		in.Limit = 20
	}
	start = min(in.Offset, count)
	return start, start + min(in.Limit, count-start), nil
}

type mcpGroup struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Layer   string `json:"layer"`
	NodeID  int64  `json:"node_id"`
	Domains int    `json:"domain_count"`
	Geosite int    `json:"geosite_count"`
}

func (w *webServer) mcpGroups(_ context.Context, _ *mcp.CallToolRequest, in mcpPageInput) (*mcp.CallToolResult, mcpPage[mcpGroup], error) {
	var out mcpPage[mcpGroup]
	groups, err := w.p.DB.Groups()
	if err != nil {
		return nil, out, errors.New("could not load DNS groups")
	}
	start, end, err := in.bounds(len(groups))
	if err != nil {
		return nil, out, err
	}
	out.Items = make([]mcpGroup, 0, end-start)
	for _, g := range groups[start:end] {
		out.Items = append(out.Items, mcpGroup{
			ID: g.ID, Name: g.Name, Enabled: g.Enabled, Layer: g.Layer, NodeID: g.NodeID,
			Domains: len(g.Domains), Geosite: len(g.Geosite),
		})
	}
	if end < len(groups) {
		out.NextOffset = end
	}
	return nil, out, nil
}

type mcpNode struct {
	ID      int64  `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Local   bool   `json:"local"`
	Status  string `json:"status"`
}

func (w *webServer) mcpNodes(_ context.Context, _ *mcp.CallToolRequest, in mcpPageInput) (*mcp.CallToolResult, mcpPage[mcpNode], error) {
	var out mcpPage[mcpNode]
	nodes, err := w.p.DB.Nodes()
	if err != nil {
		return nil, out, errors.New("could not load forwarding nodes")
	}
	start, end, err := in.bounds(len(nodes))
	if err != nil {
		return nil, out, err
	}
	out.Items = make([]mcpNode, 0, end-start)
	for _, n := range nodes[start:end] {
		out.Items = append(out.Items, mcpNode{
			ID: n.ID, Name: n.Name, Enabled: n.Enabled, Local: n.Local, Status: w.p.nodes.live(n).Status,
		})
	}
	if end < len(nodes) {
		out.NextOffset = end
	}
	return nil, out, nil
}
