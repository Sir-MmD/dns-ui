package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/match"
	"github.com/Sir-MmD/dns-ui/internal/mcp"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

const mcpIPKey ctxKey = 2

func (w *webServer) mcpAudit(ctx context.Context, kind, event, details, result string) {
	ip, _ := ctx.Value(mcpIPKey).(netip.Addr)
	from := ""
	if ip.IsValid() {
		from = ip.String()
	}
	w.p.DB.Audit(store.AuditEntry{Kind: kind, Event: event, Details: details, IP: from, CC: w.p.Country(ip), Result: result})
}

func redactXray(xc *store.XrayConf) map[string]any {
	if xc == nil {
		return nil
	}
	return map[string]any{
		"mode":         xc.Mode,
		"iface":        xc.Iface,
		"address":      xc.Address,
		"mtu":          xc.MTU,
		"table":        xc.Table,
		"mark":         xc.Mark,
		"sniffing":     xc.Sniffing,
		"has_outbound": xc.OutboundURI != "" || xc.OutboundJSON != "",
	}
}

func redactNode(n *store.Node) *store.Node {
	if n == nil {
		return nil
	}
	cp := *n
	if n.Xray != nil {
		xc := *n.Xray
		xc.Binary = ""
		xc.OutboundURI = ""
		xc.OutboundJSON = ""
		cp.Xray = &xc
	}
	return &cp
}

func redactGeneral(g config.General) config.General {
	if g.Path != "" && g.Path != "/" {
		g.Path = "[redacted]"
	}
	return g
}

func redactSSL(s config.SSL) config.SSL {
	s.CFToken = mask(s.CFToken)
	s.CertPath = ""
	s.KeyPath = ""
	return s
}

func slicePage[T any](items []T, raw json.RawMessage) ([]T, int, error) {
	var in struct {
		Offset int `json:"offset"`
		Limit  int `json:"limit"`
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, 0, err
		}
	}
	if in.Offset < 0 || in.Limit < 0 || in.Limit > 200 {
		return nil, 0, errors.New("offset must be >= 0 and limit must be between 1 and 200")
	}
	limit := in.Limit
	if limit == 0 {
		limit = 200
	}
	start := min(in.Offset, len(items))
	end := min(start+limit, len(items))
	next := 0
	if end < len(items) {
		next = end
	}
	return items[start:end], next, nil
}

func (w *webServer) mcpHandler() http.HandlerFunc {
	srv := w.mcpServer()
	cop := http.NewCrossOriginProtection()
	h := cop.Handler(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Cache-Control", "no-store")
		if !config.LoadMCP(w.p.DB).Enabled {
			writeErr(rw, http.StatusForbidden, "the MCP server is turned off in Settings > API")
			return
		}
		ip := clientIP(r)
		if auth := r.Header.Get("Authorization"); strings.HasPrefix(auth, "Bearer ") {
			if !config.LoadAPI(w.p.DB).Enabled {
				writeErr(rw, http.StatusForbidden, "the API is turned off in Settings > API")
				return
			}
			key := "mcp|" + tryKey(ip)
			attempt, allowed := w.try(key)
			if !allowed {
				writeErr(rw, http.StatusTooManyRequests, "too many failed MCP token attempts; try again later")
				return
			}
			tok := strings.TrimPrefix(auth, "Bearer ")
			scope, ok := w.p.DB.CheckTokenMCP(tok)
			if !ok {
				w.tryFailed(key, attempt)
				w.p.DB.Audit(store.AuditEntry{Kind: "login", Event: "MCP token refused", IP: ip.String(), CC: w.p.Country(ip), Result: "failed"})
				rw.Header().Set("WWW-Authenticate", "Bearer")
				writeErr(rw, http.StatusUnauthorized, "invalid or insufficient token (use an MCP-scoped token)")
				return
			}
			w.tryOK(key)
			a, err := w.p.DB.FirstAdmin()
			if err != nil {
				writeErr(rw, http.StatusInternalServerError, "no admin")
				return
			}
			ctx := context.WithValue(r.Context(), adminKey, a.ID)
			ctx = context.WithValue(ctx, mcpIPKey, ip)
			if scope == store.TokenScopeMCPRo {
				ctx = mcp.WithReadOnly(ctx)
			}
			srv.ServeHTTP(rw, r.WithContext(ctx))
			return
		}
		id, ok := w.session(r)
		if !ok {
			rw.Header().Set("WWW-Authenticate", "Bearer")
			writeErr(rw, http.StatusUnauthorized, "sign in first or send an MCP bearer token")
			return
		}
		if r.Method != http.MethodGet && r.Header.Get("X-DNS-UI") != "1" {
			writeErr(rw, http.StatusForbidden, "missing request header")
			return
		}
		ctx := context.WithValue(r.Context(), adminKey, id)
		ctx = context.WithValue(ctx, mcpIPKey, ip)
		srv.ServeHTTP(rw, r.WithContext(ctx))
	}))
	return h.ServeHTTP
}

func (w *webServer) mcpServer() *mcp.Server {
	w.mcpOnce.Do(func() {
		s := mcp.NewServer("dns-ui", version.Version)
		s.SetReadOnlyCheck(func() bool {
			return config.LoadMCP(w.p.DB).ReadOnly
		})
		w.registerMCPTools(s)
		w.registerMCPResources(s)
		w.registerMCPPrompts(s)
		w.mcpSrv = s
	})
	return w.mcpSrv
}

func objSchema(props map[string]any, req ...string) map[string]any {
	if props == nil {
		props = map[string]any{}
	}
	s := map[string]any{"type": "object", "properties": props}
	if len(req) > 0 {
		s["required"] = req
	}
	return s
}

func (w *webServer) registerMCPTools(s *mcp.Server) {
	// ---- read-only tools ----
	s.RegisterTool(mcp.Tool{
		Name:        "get_status",
		Description: "Get panel version, whitelist mode, node health counts, and DNS server running state.",
		InputSchema: objSchema(nil),
	}, true, func(ctx context.Context, _ json.RawMessage) (any, error) {
		gen := config.LoadGeneral(w.p.DB)
		nodes, _ := w.p.DB.Nodes()
		var total, okCount, warnCount, downCount int
		for _, n := range nodes {
			if !n.Enabled {
				continue
			}
			total++
			if w.p.nodes == nil {
				if n.Local || n.Joined {
					okCount++
				} else {
					downCount++
				}
				continue
			}
			switch w.p.nodes.live(n).Status {
			case "ok":
				okCount++
			case "warn":
				warnCount++
			default:
				downCount++
			}
		}
		var running bool
		var since int64
		if w.p.DNS != nil {
			var ts time.Time
			running, ts, _ = w.p.DNS.Running()
			since = ts.Unix()
		}
		host, _ := os.Hostname()
		return map[string]any{
			"version":   version.Version,
			"host":      host,
			"arch":      runtime.GOARCH,
			"whitelist": gen.Whitelist,
			"nodes":     map[string]int{"total": total, "ok": okCount, "warn": warnCount, "down": downCount},
			"dns":       map[string]any{"running": running, "since": since},
			"time":      time.Now().Unix(),
		}, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "get_overview",
		Description: "Get server summaries, traffic counts, and recent DNS query mix.",
		InputSchema: objSchema(nil),
	}, true, func(ctx context.Context, _ json.RawMessage) (any, error) {
		nodes, _ := w.p.DB.Nodes()
		groups, _ := w.p.DB.Groups()
		clients, _ := w.p.DB.Clients()
		tr := w.traffic24h()
		var servers []map[string]any
		for _, n := range nodes {
			item := map[string]any{
				"id":          n.ID,
				"name":        n.Name,
				"local":       n.Local,
				"type":        n.Type,
				"enabled":     n.Enabled,
				"traffic_24h": tr[n.ID],
			}
			if w.p.nodes != nil {
				lv := w.p.nodes.live(n)
				item["status"] = lv.Status
				item["latency_ms"] = lv.Latency
			}
			servers = append(servers, item)
		}
		return map[string]any{
			"servers":      servers,
			"groups_count": len(groups),
			"clients_count": len(clients),
			"whitelist":    config.LoadGeneral(w.p.DB).Whitelist,
			"mcp":          config.LoadMCP(w.p.DB),
			"client_auth":  config.LoadClientAuth(w.p.DB),
		}, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "list_groups",
		Description: "List DNS routing groups in evaluation order (optional offset/limit, max 200).",
		InputSchema: objSchema(map[string]any{
			"offset": map[string]any{"type": "integer", "description": "Zero-based offset"},
			"limit":  map[string]any{"type": "integer", "description": "Max groups to return (1-200, default 200)"},
		}),
	}, true, func(ctx context.Context, raw json.RawMessage) (any, error) {
		gs, err := w.p.DB.Groups()
		if err != nil {
			return nil, err
		}
		page, _, err := slicePage(gs, raw)
		return page, err
	})

	s.RegisterTool(mcp.Tool{
		Name:        "test_domain",
		Description: "Check which DNS group, layer (L7/L4/DIRECT), and node matches a domain name.",
		InputSchema: objSchema(map[string]any{
			"domain": map[string]any{"type": "string", "description": "Domain name to test, e.g. open.spotify.com"},
		}, "domain"),
	}, true, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in struct {
			Domain string `json:"domain"`
		}
		if err := json.Unmarshal(raw, &in); err != nil || strings.TrimSpace(in.Domain) == "" {
			return nil, errors.New("domain is required")
		}
		dom := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(in.Domain)), ".")
		gs, _ := w.p.DB.Groups()
		nodes, _ := w.p.DB.Nodes()
		nodeMap := map[int64]*store.Node{}
		for _, n := range nodes {
			nodeMap[n.ID] = n
		}
		var mg []match.Group
		gMap := map[int64]*store.Group{}
		for _, g := range gs {
			n := nodeMap[g.NodeID]
			if !g.Enabled || n == nil || !n.Enabled {
				continue
			}
			gMap[g.ID] = g
			mg = append(mg, match.Group{ID: g.ID, Domains: g.Domains, Geosite: g.Geosite})
		}
		var site *geo.Site
		if w.p.Geo != nil {
			site = w.p.Geo.Get().Site
		}
		matcher := match.Build(mg, site)
		gid := matcher.Match(dom)
		if gid == 0 {
			return map[string]any{"domain": dom, "matched": false, "mode": "DIRECT"}, nil
		}
		g := gMap[gid]
		n := nodeMap[g.NodeID]
		return map[string]any{
			"domain":    dom,
			"matched":   true,
			"mode":      g.Layer,
			"group_id":  g.ID,
			"group":     g.Name,
			"node_id":   g.NodeID,
			"node":      n.Name,
			"node_type": n.Type,
			"pool_ip":   g.PoolIP,
		}, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "list_nodes",
		Description: "List forwarding nodes and Xray-Core TUN tunnels with live status (outbound credentials redacted).",
		InputSchema: objSchema(map[string]any{
			"offset": map[string]any{"type": "integer", "description": "Zero-based offset"},
			"limit":  map[string]any{"type": "integer", "description": "Max nodes to return (1-200, default 200)"},
		}),
	}, true, func(ctx context.Context, raw json.RawMessage) (any, error) {
		nodes, err := w.p.DB.Nodes()
		if err != nil {
			return nil, err
		}
		nodes, _, err = slicePage(nodes, raw)
		if err != nil {
			return nil, err
		}
		groups, _ := w.p.DB.Groups()
		tr := w.traffic24h()
		out := make([]nodeOut, 0, len(nodes))
		for _, n := range nodes {
			rn := redactNode(n)
			if w.p.nodes != nil {
				out = append(out, w.nodeView(rn, groups, tr))
			} else {
				out = append(out, nodeOut{Node: rn, Traffic: tr[n.ID], PoolUse: map[string][]poolUse{}, Detected: []string{}})
			}
		}
		return out, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "get_xray_status",
		Description: "Check installed Xray-Core binary and status of configured Xray TUN tunnel nodes (secrets redacted).",
		InputSchema: objSchema(nil),
	}, true, func(ctx context.Context, _ json.RawMessage) (any, error) {
		_, ver, berr := xray.FindBinary("")
		nodes, _ := w.p.DB.Nodes()
		tunnels := []map[string]any{}
		for _, n := range nodes {
			if !n.IsXray() {
				continue
			}
			item := map[string]any{"id": n.ID, "name": n.Name, "enabled": n.Enabled, "xray": redactXray(n.Xray)}
			if w.p.xray != nil {
				item["status"] = w.p.xray.Status(n.ID)
			}
			tunnels = append(tunnels, item)
		}
		res := map[string]any{"installed": berr == nil, "version": ver, "tunnels": tunnels}
		if berr != nil {
			res["error"] = berr.Error()
		}
		return res, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "list_clients",
		Description: "List whitelisted clients with their authorized IPs, usage, limits, and self-auth status (optional offset/limit).",
		InputSchema: objSchema(map[string]any{
			"offset": map[string]any{"type": "integer", "description": "Zero-based offset"},
			"limit":  map[string]any{"type": "integer", "description": "Max clients to return (1-200, default 200)"},
		}),
	}, true, func(ctx context.Context, raw json.RawMessage) (any, error) {
		cs, err := w.p.DB.Clients()
		if err != nil {
			return nil, err
		}
		cs, _, err = slicePage(cs, raw)
		if err != nil {
			return nil, err
		}
		out := make([]clientOut, 0, len(cs))
		for _, c := range cs {
			out = append(out, w.clientView(c))
		}
		return out, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "query_logs",
		Description: "Query recent DNS query logs or connection logs.",
		InputSchema: objSchema(map[string]any{
			"kind":  map[string]any{"type": "string", "enum": []string{"dns", "conn"}, "description": "Log kind (dns or conn)"},
			"text":  map[string]any{"type": "string", "description": "Free-text filter"},
			"limit": map[string]any{"type": "integer", "description": "Max rows (default 50, max 200)"},
		}),
	}, true, func(ctx context.Context, raw json.RawMessage) (any, error) {
		if w.p.Logs == nil {
			return map[string]any{"rows": []any{}}, nil
		}
		var in struct {
			Kind  string `json:"kind"`
			Text  string `json:"text"`
			Limit int    `json:"limit"`
		}
		_ = json.Unmarshal(raw, &in)
		if in.Kind == "" {
			in.Kind = "dns"
		}
		if in.Limit <= 0 || in.Limit > 200 {
			in.Limit = 50
		}
		f := logs.Filter{Text: strings.TrimSpace(in.Text)}
		switch in.Kind {
		case "dns":
			rows, next, err := w.p.Logs.ListDNS(f, 0, 0, in.Limit)
			if err != nil {
				return nil, err
			}
			return map[string]any{"rows": rows, "next": next}, nil
		case "conn":
			rows, next, err := w.p.Logs.ListConns(f, 0, 0, in.Limit)
			if err != nil {
				return nil, err
			}
			return map[string]any{"rows": rows, "next": next}, nil
		default:
			return nil, errors.New("kind must be dns or conn")
		}
	})

	s.RegisterTool(mcp.Tool{
		Name:        "get_settings",
		Description: "Read current panel settings (secrets and secret panel path redacted).",
		InputSchema: objSchema(nil),
	}, true, func(ctx context.Context, _ json.RawMessage) (any, error) {
		ssl := redactSSL(config.LoadSSL(w.p.DB))
		tg := config.LoadTelegram(w.p.DB)
		tg.Token = mask(tg.Token)
		tg.BackupPassword = mask(tg.BackupPassword)
		return map[string]any{
			"general":     redactGeneral(config.LoadGeneral(w.p.DB)),
			"ssl":         ssl,
			"dns":         config.LoadDNS(w.p.DB),
			"geo":         config.LoadGeo(w.p.DB),
			"telegram":    tg,
			"api":         config.LoadAPI(w.p.DB),
			"mcp":         config.LoadMCP(w.p.DB),
			"client_auth": config.LoadClientAuth(w.p.DB),
		}, nil
	})

	// ---- mutating tools ----
	s.RegisterTool(mcp.Tool{
		Name:        "create_group",
		Description: "Create a new DNS routing group (L7 or L4).",
		InputSchema: objSchema(map[string]any{
			"name":      map[string]any{"type": "string"},
			"enabled":   map[string]any{"type": "boolean"},
			"layer":     map[string]any{"type": "string", "enum": []string{"L7", "L4"}},
			"node_id":   map[string]any{"type": "integer"},
			"domains":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"geosite":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"pool_auto": map[string]any{"type": "boolean"},
			"pool_ip":   map[string]any{"type": "string"},
			"ports":     map[string]any{"type": "array"},
		}, "name", "layer", "node_id"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		g := store.Group{Enabled: true, PoolAuto: true}
		if err := json.Unmarshal(raw, &g); err != nil {
			return nil, err
		}
		g.ID = 0
		if err := w.p.validateGroup(&g); err != nil {
			return nil, err
		}
		if err := w.p.DB.SaveGroup(&g); err != nil {
			return nil, err
		}
		w.p.Rebuild()
		w.mcpAudit(ctx, "change", "DNS group added (MCP)", g.Name+", "+g.Layer, "saved")
		return g, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "update_group",
		Description: "Update an existing DNS routing group by id.",
		InputSchema: objSchema(map[string]any{
			"id":        map[string]any{"type": "integer"},
			"name":      map[string]any{"type": "string"},
			"enabled":   map[string]any{"type": "boolean"},
			"layer":     map[string]any{"type": "string", "enum": []string{"L7", "L4"}},
			"node_id":   map[string]any{"type": "integer"},
			"domains":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"geosite":   map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"pool_auto": map[string]any{"type": "boolean"},
			"pool_ip":   map[string]any{"type": "string"},
			"ports":     map[string]any{"type": "array"},
		}, "id"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var patchMap map[string]json.RawMessage
		if err := json.Unmarshal(raw, &patchMap); err != nil {
			return nil, err
		}
		var id struct {
			ID int64 `json:"id"`
		}
		_ = json.Unmarshal(raw, &id)
		g, err := w.p.DB.Group(id.ID)
		if err != nil {
			return nil, errors.New("no such group")
		}
		if err := json.Unmarshal(raw, g); err != nil {
			return nil, err
		}
		g.ID = id.ID
		if err := w.p.validateGroup(g); err != nil {
			return nil, err
		}
		if err := w.p.DB.SaveGroup(g); err != nil {
			return nil, err
		}
		w.p.Rebuild()
		w.mcpAudit(ctx, "change", "DNS group changed (MCP)", g.Name, "saved")
		return g, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "toggle_group",
		Description: "Enable or disable a DNS group.",
		InputSchema: objSchema(map[string]any{
			"id":      map[string]any{"type": "integer"},
			"enabled": map[string]any{"type": "boolean"},
		}, "id", "enabled"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in struct {
			ID      int64 `json:"id"`
			Enabled bool  `json:"enabled"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		g, err := w.p.DB.Group(in.ID)
		if err != nil {
			return nil, errors.New("no such group")
		}
		g.Enabled = in.Enabled
		if err := w.p.DB.SaveGroup(g); err != nil {
			return nil, err
		}
		w.p.Rebuild()
		w.mcpAudit(ctx, "change", "DNS group toggled (MCP)", fmt.Sprintf("%s: %v", g.Name, in.Enabled), "saved")
		return g, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "delete_group",
		Description: "Delete a DNS group by id.",
		InputSchema: objSchema(map[string]any{"id": map[string]any{"type": "integer"}}, "id"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		g, err := w.p.DB.Group(in.ID)
		if err != nil {
			return nil, errors.New("no such group")
		}
		if err := w.p.DB.DeleteGroup(g.ID); err != nil {
			return nil, err
		}
		w.p.Rebuild()
		w.mcpAudit(ctx, "change", "DNS group deleted (MCP)", g.Name, "saved")
		return map[string]bool{"ok": true}, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "toggle_node",
		Description: "Enable or disable a remote or Xray TUN node.",
		InputSchema: objSchema(map[string]any{
			"id":      map[string]any{"type": "integer"},
			"enabled": map[string]any{"type": "boolean"},
		}, "id", "enabled"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in struct {
			ID      int64 `json:"id"`
			Enabled bool  `json:"enabled"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		n, err := w.p.DB.Node(in.ID)
		if err != nil || n.Local {
			return nil, errors.New("no such non-local node")
		}
		n.Enabled = in.Enabled
		if err := w.p.DB.SaveNode(n); err != nil {
			return nil, err
		}
		w.p.Rebuild()
		w.mcpAudit(ctx, "node", "Node toggled (MCP)", fmt.Sprintf("%s: %v", n.Name, in.Enabled), "saved")
		return map[string]bool{"ok": true}, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "create_client",
		Description: "Create a whitelisted client with optional IPs and Self-Auth PWA settings.",
		InputSchema: objSchema(map[string]any{
			"name":         map[string]any{"type": "string"},
			"enabled":      map[string]any{"type": "boolean"},
			"ips":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"all_groups":   map[string]any{"type": "boolean"},
			"groups":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"limit_gb":     map[string]any{"type": "number"},
			"speed_mbps":   map[string]any{"type": "number"},
			"reset":        map[string]any{"type": "string", "enum": []string{"never", "month", "week", "day"}},
			"expires":      map[string]any{"type": "string"},
			"auth_enabled": map[string]any{"type": "boolean"},
			"auth_max_ips": map[string]any{"type": "integer"},
		}, "name"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		c := store.Client{Enabled: true, AllGroups: true, Reset: "month", AuthMaxIPs: 1}
		if err := json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		c.ID = 0
		c.Name = strings.TrimSpace(c.Name)
		if c.Name == "" {
			return nil, errors.New("name is required")
		}
		if len(c.IPs) == 0 && !c.AuthEnabled {
			return nil, errors.New("provide at least one IP or enable auth_enabled")
		}
		var cleanIPs []string
		for _, ip := range c.IPs {
			v, ok := validIPOrPrefix(ip)
			if !ok {
				return nil, fmt.Errorf("invalid IP or prefix: %s", ip)
			}
			cleanIPs = append(cleanIPs, v)
		}
		c.IPs = cleanIPs
		if err := w.p.DB.SaveClient(&c); err != nil {
			return nil, err
		}
		w.p.Rebuild()
		w.mcpAudit(ctx, "change", "Client added (MCP)", c.Name, "saved")
		return w.clientView(&c), nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "update_client",
		Description: "Update a whitelisted client by id.",
		InputSchema: objSchema(map[string]any{
			"id":           map[string]any{"type": "integer"},
			"name":         map[string]any{"type": "string"},
			"enabled":      map[string]any{"type": "boolean"},
			"ips":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"all_groups":   map[string]any{"type": "boolean"},
			"groups":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"limit_gb":     map[string]any{"type": "number"},
			"speed_mbps":   map[string]any{"type": "number"},
			"reset":        map[string]any{"type": "string"},
			"expires":      map[string]any{"type": "string"},
			"auth_enabled": map[string]any{"type": "boolean"},
			"auth_max_ips": map[string]any{"type": "integer"},
		}, "id"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var id struct {
			ID int64 `json:"id"`
		}
		_ = json.Unmarshal(raw, &id)
		c, err := w.p.DB.Client(id.ID)
		if err != nil {
			return nil, errors.New("no such client")
		}
		if err := json.Unmarshal(raw, c); err != nil {
			return nil, err
		}
		c.ID = id.ID
		var cleanIPs []string
		for _, ip := range c.IPs {
			v, ok := validIPOrPrefix(ip)
			if !ok {
				return nil, fmt.Errorf("invalid IP or prefix: %s", ip)
			}
			cleanIPs = append(cleanIPs, v)
		}
		c.IPs = cleanIPs
		if err := w.p.DB.SaveClient(c); err != nil {
			return nil, err
		}
		w.p.Rebuild()
		w.mcpAudit(ctx, "change", "Client changed (MCP)", c.Name, "saved")
		return w.clientView(c), nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "toggle_client",
		Description: "Enable or disable a client.",
		InputSchema: objSchema(map[string]any{
			"id":      map[string]any{"type": "integer"},
			"enabled": map[string]any{"type": "boolean"},
		}, "id", "enabled"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in struct {
			ID      int64 `json:"id"`
			Enabled bool  `json:"enabled"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		c, err := w.p.DB.Client(in.ID)
		if err != nil {
			return nil, errors.New("no such client")
		}
		c.Enabled = in.Enabled
		if err := w.p.DB.SaveClient(c); err != nil {
			return nil, err
		}
		w.p.Rebuild()
		return w.clientView(c), nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "delete_client",
		Description: "Delete a whitelisted client by id.",
		InputSchema: objSchema(map[string]any{"id": map[string]any{"type": "integer"}}, "id"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		c, err := w.p.DB.Client(in.ID)
		if err != nil {
			return nil, errors.New("no such client")
		}
		if err := w.p.DB.DeleteClient(c.ID); err != nil {
			return nil, err
		}
		w.p.Rebuild()
		w.mcpAudit(ctx, "change", "Client deleted (MCP)", c.Name, "saved")
		return map[string]bool{"ok": true}, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "reset_client_usage",
		Description: "Reset a client's data usage counter to zero.",
		InputSchema: objSchema(map[string]any{"id": map[string]any{"type": "integer"}}, "id"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if err := w.p.DB.ResetClientUsage(in.ID); err != nil {
			return nil, err
		}
		w.p.Rebuild()
		c, err := w.p.DB.Client(in.ID)
		if err != nil {
			return nil, errors.New("no such client")
		}
		return w.clientView(c), nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "generate_client_auth_token",
		Description: "Generate a one-time 30-minute Self-Auth PWA invite link and token for a client.",
		InputSchema: objSchema(map[string]any{"id": map[string]any{"type": "integer"}}, "id"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var in struct {
			ID int64 `json:"id"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		if !config.LoadGeneral(w.p.DB).Whitelist {
			return nil, errors.New("turn on whitelist mode first")
		}
		c, err := w.p.DB.Client(in.ID)
		if err != nil {
			return nil, errors.New("no such client")
		}
		if !c.Enabled || clientBlocked(c) {
			return nil, errors.New("enable this client and check its expiry date first")
		}
		secret, last4, exp, err := w.p.DB.SetClientAuthToken(c.ID)
		if err != nil {
			return nil, err
		}
		w.mcpAudit(ctx, "change", "Client auth invite created (MCP)", c.Name, "saved")
		return map[string]any{
			"client":  c.Name,
			"token":   secret,
			"last4":   last4,
			"expires": exp,
			"url":     w.clientAuthURL(nil, secret),
		}, nil
	})

	s.RegisterTool(mcp.Tool{
		Name:        "control_dns",
		Description: "Start, stop, or restart the DNS server.",
		InputSchema: objSchema(map[string]any{
			"action": map[string]any{"type": "string", "enum": []string{"start", "stop", "restart"}},
		}, "action"),
	}, false, func(ctx context.Context, raw json.RawMessage) (any, error) {
		if w.p.DNS == nil {
			return nil, errors.New("DNS server not initialized")
		}
		var in struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(raw, &in); err != nil {
			return nil, err
		}
		cfg := config.LoadDNS(w.p.DB)
		switch in.Action {
		case "stop":
			w.p.DNS.Stop()
			cfg.Stopped = true
		case "start", "restart":
			if err := w.p.DNS.Start(cfg); err != nil {
				return nil, err
			}
			cfg.Stopped = false
		default:
			return nil, errors.New("action must be start, stop, or restart")
		}
		_ = w.p.DB.PutJSON(config.KeyDNS, cfg)
		w.mcpAudit(ctx, "change", "DNS server "+in.Action+" (MCP)", "", "ok")
		running, since, _ := w.p.DNS.Running()
		return map[string]any{"running": running, "since": since.Unix(), "stopped": cfg.Stopped}, nil
	})
}

func (w *webServer) registerMCPResources(s *mcp.Server) {
	jsonRes := func(uri, name, desc string, fn func() (any, error)) {
		s.RegisterResource(mcp.Resource{URI: uri, Name: name, Description: desc, MimeType: "application/json"}, func(ctx context.Context) (string, string, error) {
			v, err := fn()
			if err != nil {
				return "", "", err
			}
			b, err := json.MarshalIndent(v, "", "  ")
			return string(b), "application/json", err
		})
	}
	jsonRes("dns-ui://status", "Panel Status", "Current panel version, whitelist state, and server summary", func() (any, error) {
		return map[string]any{"version": version.Version, "whitelist": config.LoadGeneral(w.p.DB).Whitelist, "time": time.Now().Unix()}, nil
	})
	jsonRes("dns-ui://groups", "DNS Groups", "Configured DNS routing groups (up to 200)", func() (any, error) {
		gs, err := w.p.DB.Groups()
		if err != nil || len(gs) <= 200 {
			return gs, err
		}
		return gs[:200], nil
	})
	jsonRes("dns-ui://nodes", "Nodes", "Configured forwarding nodes and Xray TUN tunnels (outbound secrets redacted)", func() (any, error) {
		nodes, err := w.p.DB.Nodes()
		if err != nil {
			return nil, err
		}
		if len(nodes) > 200 {
			nodes = nodes[:200]
		}
		out := make([]*store.Node, 0, len(nodes))
		for _, n := range nodes {
			out = append(out, redactNode(n))
		}
		return out, nil
	})
	jsonRes("dns-ui://clients", "Clients", "Whitelisted clients (up to 200)", func() (any, error) {
		cs, err := w.p.DB.Clients()
		if err != nil {
			return nil, err
		}
		if len(cs) > 200 {
			cs = cs[:200]
		}
		out := make([]clientOut, 0, len(cs))
		for _, c := range cs {
			out = append(out, w.clientView(c))
		}
		return out, nil
	})
	jsonRes("dns-ui://settings", "Settings", "Panel settings (secrets and admin path redacted)", func() (any, error) {
		return map[string]any{
			"general":     redactGeneral(config.LoadGeneral(w.p.DB)),
			"dns":         config.LoadDNS(w.p.DB),
			"api":         config.LoadAPI(w.p.DB),
			"mcp":         config.LoadMCP(w.p.DB),
			"client_auth": config.LoadClientAuth(w.p.DB),
		}, nil
	})
}

func (w *webServer) registerMCPPrompts(s *mcp.Server) {
	s.RegisterPrompt(mcp.Prompt{
		Name:        "diagnose_domain",
		Description: "Diagnose how a domain is routed and whether its target node or Xray tunnel is healthy.",
		Arguments:   []mcp.PromptArgument{{Name: "domain", Description: "Domain name to inspect", Required: true}},
	}, func(ctx context.Context, args map[string]string) (mcp.PromptResult, error) {
		dom := args["domain"]
		return mcp.PromptResult{
			Description: "Diagnose routing for " + dom,
			Messages: []mcp.PromptMessage{{
				Role: "user",
				Content: mcp.ContentBlock{
					Type: "text",
					Text: fmt.Sprintf("Use test_domain(domain=%q), list_nodes(), get_xray_status(), and query_logs(kind=\"dns\", text=%q) to diagnose how %s is currently routed and whether any node or tunnel issues affect it.", dom, dom, dom),
				},
			}},
		}, nil
	})
	s.RegisterPrompt(mcp.Prompt{
		Name:        "onboard_client",
		Description: "Create a new whitelisted client and generate their Self-Auth PWA registration link.",
		Arguments: []mcp.PromptArgument{
			{Name: "name", Description: "Client name", Required: true},
			{Name: "limit_gb", Description: "Monthly traffic limit in GB (0 for unlimited)"},
		},
	}, func(ctx context.Context, args map[string]string) (mcp.PromptResult, error) {
		return mcp.PromptResult{
			Description: "Onboard client " + args["name"],
			Messages: []mcp.PromptMessage{{
				Role: "user",
				Content: mcp.ContentBlock{
					Type: "text",
					Text: fmt.Sprintf("Create client %q (limit_gb=%s, auth_enabled=true) with create_client, then call generate_client_auth_token to produce their personal IP self-registration PWA link.", args["name"], args["limit_gb"]),
				},
			}},
		}, nil
	})
}
