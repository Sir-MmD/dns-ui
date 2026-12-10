package store

import (
	"database/sql"
	"errors"
	"strings"
)

// Port is one Layer 4 port row: protocol tcp, udp or both, a port and an optional last port.
type Port struct {
	Proto string `json:"proto"`
	From  int    `json:"from"`
	To    int    `json:"to,omitempty"`
}

// Last is the last port of the row.
func (p Port) Last() int {
	if p.To >= p.From {
		return p.To
	}
	return p.From
}

// Overlaps reports whether two rows share a protocol and a port.
func (p Port) Overlaps(q Port) bool {
	proto := p.Proto == "both" || q.Proto == "both" || p.Proto == q.Proto
	return proto && p.From <= q.Last() && q.From <= p.Last()
}

// Group is a DNS group.
type Group struct {
	ID       int64    `json:"id"`
	Name     string   `json:"name"`
	Enabled  bool     `json:"enabled"`
	Position int      `json:"position"`
	Domains  []string `json:"domains"`
	Geosite  []string `json:"geosite"`
	Layer    string   `json:"layer"` // L7 or L4
	NodeID   int64    `json:"node_id"`
	PoolIP   string   `json:"pool_ip"`
	PoolAuto bool     `json:"pool_auto"`
	Ports    []Port   `json:"ports"`
	Created  int64    `json:"created"`
	Updated  int64    `json:"updated"`
}

// NodeInfo is what a node last reported about itself.
type NodeInfo struct {
	Version  string   `json:"version,omitempty"`
	Arch     string   `json:"arch,omitempty"`
	Addrs    []string `json:"addrs,omitempty"` // addresses found on its interfaces
	CC       string   `json:"cc,omitempty"`
	Started  int64    `json:"started,omitempty"`
	LastSeen int64    `json:"last_seen,omitempty"`
	Error    string   `json:"error,omitempty"`
	Docker   bool     `json:"docker,omitempty"` // runs in the Docker image
}

// XrayConf configures an Xray-Core TUN tunnel node running locally on the panel server.
type XrayConf struct {
	Mode         string `json:"mode"`                    // "managed" or "external"
	Binary       string `json:"binary,omitempty"`        // path to xray binary (empty = auto-detect)
	Iface        string `json:"iface"`                   // Linux TUN interface name (e.g. "xray0")
	Address      string `json:"address,omitempty"`       // IPv4 CIDR for TUN iface (e.g. "172.19.1.1/30")
	MTU          int    `json:"mtu,omitempty"`           // default 1500
	Table        int    `json:"table,omitempty"`         // Linux routing table ID (default 200+id)
	Mark         uint32 `json:"mark,omitempty"`          // fwmark (default 0x0d5f0000|(id&0xffff))
	OutboundURI  string `json:"outbound_uri,omitempty"`  // vless://, vmess://, trojan://, ss://, socks://
	OutboundJSON string `json:"outbound_json,omitempty"` // raw Xray outbound JSON object (overrides URI)
	Sniffing     bool   `json:"sniffing"`                // enable TLS/HTTP/QUIC sniffing on TUN inbound
}

// Node is a forwarding server. The panel server itself is the node with Local=true.
// Nodes with Type=="xray" tunnel matched traffic into a local Xray-Core TUN interface instead of a remote node.
type Node struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Local       bool      `json:"local"`
	Type        string    `json:"type,omitempty"` // "" / "remote" (default) or "xray"
	Enabled     bool      `json:"enabled"`
	Addr        string    `json:"addr"`
	Addr6       string    `json:"addr6"`
	APIPort     int       `json:"api_port"`
	L7          bool      `json:"l7"`
	L4          bool      `json:"l4"`
	Pool        []string  `json:"pool"`
	Xray        *XrayConf `json:"xray,omitempty"`
	CertSerial  string    `json:"-"`
	CertExpires int64     `json:"cert_expires"`
	JoinHash    string    `json:"-"`
	JoinExpires int64     `json:"join_expires"`
	Joined      bool      `json:"joined"`
	Info        NodeInfo  `json:"info"`
	Created     int64     `json:"created"`
}

// IsXray reports whether this node forwards via a local Xray-Core TUN tunnel.
func (n *Node) IsXray() bool { return n != nil && n.Type == "xray" }

// Client is a whitelisted user (used only when the whitelist is on).
type Client struct {
	ID            int64    `json:"id"`
	Name          string   `json:"name"`
	Enabled       bool     `json:"enabled"`
	IPs           []string `json:"ips"`
	AllGroups     bool     `json:"all_groups"`
	Groups        []int64  `json:"groups"`
	LimitGB       float64  `json:"limit_gb"`
	SpeedMbps     float64  `json:"speed_mbps"`
	Reset         string   `json:"reset"` // never, month, week, day
	Expires       string   `json:"expires"`
	UsedBytes     int64    `json:"used_bytes"`
	PeriodStart   int64    `json:"period_start"`
	AuthEnabled   bool     `json:"auth_enabled"`
	AuthTokenHash string   `json:"-"`
	AuthLast4     string   `json:"auth_last4,omitempty"`
	AuthMaxIPs    int      `json:"auth_max_ips"`
	AuthLastSeen  int64    `json:"auth_last_seen,omitempty"`
	AuthIPs       []string `json:"auth_ips,omitempty"`
	Created       int64    `json:"created"`
}

// ---- nodes ----

const nodeCols = `id,name,local,kind,enabled,addr,addr6,api_port,l7,l4,pool,xray,cert_serial,cert_expires,join_hash,join_expires,joined,info,created`

func scanNode(sc interface{ Scan(...any) error }) (*Node, error) {
	var n Node
	var local, en, l7, l4, joined int
	var pool, xrayRaw, info string
	if err := sc.Scan(&n.ID, &n.Name, &local, &n.Type, &en, &n.Addr, &n.Addr6, &n.APIPort, &l7, &l4, &pool, &xrayRaw, &n.CertSerial, &n.CertExpires, &n.JoinHash, &n.JoinExpires, &joined, &info, &n.Created); err != nil {
		return nil, err
	}
	n.Local, n.Enabled, n.L7, n.L4, n.Joined = local == 1, en == 1, l7 == 1, l4 == 1, joined == 1
	unjs(pool, &n.Pool)
	if xrayRaw != "" {
		var xc XrayConf
		unjs(xrayRaw, &xc)
		n.Xray = &xc
	}
	unjs(info, &n.Info)
	if n.Pool == nil {
		n.Pool = []string{}
	}
	return &n, nil
}

func (d *DB) Nodes() ([]*Node, error) {
	rows, err := d.R.Query(`SELECT ` + nodeCols + ` FROM nodes ORDER BY local DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Node
	for rows.Next() {
		n, err := scanNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (d *DB) Node(id int64) (*Node, error) {
	n, err := scanNode(d.R.QueryRow(`SELECT `+nodeCols+` FROM nodes WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func (d *DB) LocalNode() (*Node, error) {
	n, err := scanNode(d.R.QueryRow(`SELECT ` + nodeCols + ` FROM nodes WHERE local=1`))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return n, err
}

func (d *DB) SaveNode(n *Node) error {
	if n.Pool == nil {
		n.Pool = []string{}
	}
	xrayRaw := ""
	if n.Xray != nil {
		xrayRaw = js(n.Xray)
	}
	if n.ID == 0 {
		n.Created = now()
		res, err := d.W.Exec(`INSERT INTO nodes(name,local,kind,enabled,addr,addr6,api_port,l7,l4,pool,xray,cert_serial,cert_expires,join_hash,join_expires,joined,info,created)
			VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`, n.Name, b2i(n.Local), n.Type, b2i(n.Enabled), n.Addr, n.Addr6, n.APIPort, b2i(n.L7), b2i(n.L4), js(n.Pool), xrayRaw,
			n.CertSerial, n.CertExpires, n.JoinHash, n.JoinExpires, b2i(n.Joined), js(n.Info), n.Created)
		if err != nil {
			return uniq(err, "a node with this name exists")
		}
		n.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := d.W.Exec(`UPDATE nodes SET name=?,kind=?,enabled=?,addr=?,addr6=?,api_port=?,l7=?,l4=?,pool=?,xray=?,join_hash=?,join_expires=?,joined=?,info=? WHERE id=?`,
		n.Name, n.Type, b2i(n.Enabled), n.Addr, n.Addr6, n.APIPort, b2i(n.L7), b2i(n.L4), js(n.Pool), xrayRaw, n.JoinHash, n.JoinExpires, b2i(n.Joined), js(n.Info), n.ID)
	return uniq(err, "a node with this name exists")
}

// SetNodeCert records a node's new certificate. SaveNode leaves these columns alone, so a
// renewal is never undone by a save of an older copy of the node.
func (d *DB) SetNodeCert(id int64, serial string, expires int64) error {
	_, err := d.W.Exec(`UPDATE nodes SET cert_serial=?, cert_expires=? WHERE id=?`, serial, expires, id)
	return err
}

// SetNodeInfo stores what a node reported without touching its settings.
func (d *DB) SetNodeInfo(id int64, info NodeInfo) error {
	_, err := d.W.Exec(`UPDATE nodes SET info=? WHERE id=?`, js(info), id)
	return err
}

func (d *DB) DeleteNode(id int64) error {
	var n int
	d.R.QueryRow(`SELECT COUNT(*) FROM groups WHERE node_id=?`, id).Scan(&n)
	if n > 0 {
		return errors.New("move or delete the DNS groups that forward to this node first")
	}
	_, err := d.W.Exec(`DELETE FROM nodes WHERE id=? AND local=0`, id)
	return err
}

// ---- groups ----

const groupCols = `id,name,enabled,position,domains,geosite,layer,node_id,pool_ip,pool_auto,ports,created,updated`

func scanGroup(sc interface{ Scan(...any) error }) (*Group, error) {
	var g Group
	var en, auto int
	var doms, geo, ports string
	if err := sc.Scan(&g.ID, &g.Name, &en, &g.Position, &doms, &geo, &g.Layer, &g.NodeID, &g.PoolIP, &auto, &ports, &g.Created, &g.Updated); err != nil {
		return nil, err
	}
	g.Enabled, g.PoolAuto = en == 1, auto == 1
	unjs(doms, &g.Domains)
	unjs(geo, &g.Geosite)
	unjs(ports, &g.Ports)
	if g.Domains == nil {
		g.Domains = []string{}
	}
	if g.Geosite == nil {
		g.Geosite = []string{}
	}
	if g.Ports == nil {
		g.Ports = []Port{}
	}
	return &g, nil
}

func (d *DB) Groups() ([]*Group, error) {
	rows, err := d.R.Query(`SELECT ` + groupCols + ` FROM groups ORDER BY position, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Group
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (d *DB) Group(id int64) (*Group, error) {
	g, err := scanGroup(d.R.QueryRow(`SELECT `+groupCols+` FROM groups WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return g, err
}

func (d *DB) SaveGroup(g *Group) error {
	g.Updated = now()
	if g.ID == 0 {
		g.Created = g.Updated
		if g.Position == 0 {
			d.R.QueryRow(`SELECT COALESCE(MAX(position),0)+1 FROM groups`).Scan(&g.Position)
		}
		res, err := d.W.Exec(`INSERT INTO groups(name,enabled,position,domains,geosite,layer,node_id,pool_ip,pool_auto,ports,created,updated) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
			g.Name, b2i(g.Enabled), g.Position, js(g.Domains), js(g.Geosite), g.Layer, g.NodeID, g.PoolIP, b2i(g.PoolAuto), js(g.Ports), g.Created, g.Updated)
		if err != nil {
			return err
		}
		g.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := d.W.Exec(`UPDATE groups SET name=?,enabled=?,position=?,domains=?,geosite=?,layer=?,node_id=?,pool_ip=?,pool_auto=?,ports=?,updated=? WHERE id=?`,
		g.Name, b2i(g.Enabled), g.Position, js(g.Domains), js(g.Geosite), g.Layer, g.NodeID, g.PoolIP, b2i(g.PoolAuto), js(g.Ports), g.Updated, g.ID)
	return err
}

func (d *DB) DeleteGroup(id int64) error {
	_, err := d.W.Exec(`DELETE FROM groups WHERE id=?`, id)
	return err
}

// ---- clients ----

const clientCols = `id,name,enabled,ips,all_groups,group_ids,limit_gb,speed_mbps,reset,expires,used_bytes,period_start,auth_enabled,auth_token_hash,auth_last4,auth_max_ips,auth_last_seen,auth_ips,created`

func scanClient(sc interface{ Scan(...any) error }) (*Client, error) {
	var c Client
	var en, all, authEn int
	var ips, grp, authIPs string
	if err := sc.Scan(&c.ID, &c.Name, &en, &ips, &all, &grp, &c.LimitGB, &c.SpeedMbps, &c.Reset, &c.Expires, &c.UsedBytes, &c.PeriodStart,
		&authEn, &c.AuthTokenHash, &c.AuthLast4, &c.AuthMaxIPs, &c.AuthLastSeen, &authIPs, &c.Created); err != nil {
		return nil, err
	}
	c.Enabled, c.AllGroups, c.AuthEnabled = en == 1, all == 1, authEn == 1
	if c.AuthMaxIPs <= 0 {
		c.AuthMaxIPs = 1
	}
	unjs(ips, &c.IPs)
	unjs(grp, &c.Groups)
	unjs(authIPs, &c.AuthIPs)
	if c.IPs == nil {
		c.IPs = []string{}
	}
	if c.Groups == nil {
		c.Groups = []int64{}
	}
	if c.AuthIPs == nil {
		c.AuthIPs = []string{}
	}
	return &c, nil
}

func (d *DB) Clients() ([]*Client, error) {
	rows, err := d.R.Query(`SELECT ` + clientCols + ` FROM clients ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (d *DB) Client(id int64) (*Client, error) {
	c, err := scanClient(d.R.QueryRow(`SELECT `+clientCols+` FROM clients WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

func (d *DB) SaveClient(c *Client) error {
	if c.IPs == nil {
		c.IPs = []string{}
	}
	if c.AuthIPs == nil {
		c.AuthIPs = []string{}
	}
	ipSet := map[string]bool{}
	for _, ip := range c.IPs {
		ipSet[ip] = true
	}
	var keptAuth []string
	for _, ip := range c.AuthIPs {
		if ipSet[ip] {
			keptAuth = append(keptAuth, ip)
		}
	}
	if keptAuth == nil {
		keptAuth = []string{}
	}
	c.AuthIPs = keptAuth
	if c.AuthMaxIPs <= 0 {
		c.AuthMaxIPs = 1
	}
	if c.ID == 0 {
		c.Created = now()
		if c.PeriodStart == 0 {
			c.PeriodStart = c.Created
		}
		res, err := d.W.Exec(`INSERT INTO clients(name,enabled,ips,all_groups,group_ids,limit_gb,speed_mbps,reset,expires,used_bytes,period_start,auth_enabled,auth_token_hash,auth_last4,auth_max_ips,auth_last_seen,auth_ips,created) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			c.Name, b2i(c.Enabled), js(c.IPs), b2i(c.AllGroups), js(c.Groups), c.LimitGB, c.SpeedMbps, c.Reset, c.Expires, c.UsedBytes, c.PeriodStart,
			b2i(c.AuthEnabled), c.AuthTokenHash, c.AuthLast4, c.AuthMaxIPs, c.AuthLastSeen, js(c.AuthIPs), c.Created)
		if err != nil {
			return err
		}
		c.ID, _ = res.LastInsertId()
		return nil
	}
	_, err := d.W.Exec(`UPDATE clients SET name=?,enabled=?,ips=?,all_groups=?,group_ids=?,limit_gb=?,speed_mbps=?,reset=?,expires=?,auth_enabled=?,auth_max_ips=?,auth_ips=? WHERE id=?`,
		c.Name, b2i(c.Enabled), js(c.IPs), b2i(c.AllGroups), js(c.Groups), c.LimitGB, c.SpeedMbps, c.Reset, c.Expires, b2i(c.AuthEnabled), c.AuthMaxIPs, js(c.AuthIPs), c.ID)
	return err
}

// ClientAuthPrefix is the prefix of per-client self-registration tokens.
const ClientAuthPrefix = "dauth_"

// SetClientAuthToken generates a new self-registration token for a client, storing only its hash
// and invalidating any previously enrolled browser sessions for that client.
func (d *DB) SetClientAuthToken(id int64) (secret, last4 string, err error) {
	secret = ClientAuthPrefix + RandomAlnum(32)
	last4 = secret[len(secret)-4:]
	res, err := d.W.Exec(`UPDATE clients SET auth_enabled=1, auth_token_hash=?, auth_last4=? WHERE id=?`, Hash(secret), last4, id)
	if err != nil {
		return "", "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", "", ErrNotFound
	}
	d.DeleteClientAuthSessions(id)
	return secret, last4, nil
}

// RevokeClientAuthToken disables self-registration, deletes the client's token hash, and
// invalidates all browser sessions enrolled with it.
func (d *DB) RevokeClientAuthToken(id int64) error {
	res, err := d.W.Exec(`UPDATE clients SET auth_enabled=0, auth_token_hash='', auth_last4='' WHERE id=?`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	d.DeleteClientAuthSessions(id)
	return nil
}

// ClientByAuthToken looks up a client with self-auth enabled by its secret token.
func (d *DB) ClientByAuthToken(secret string) (*Client, error) {
	if !strings.HasPrefix(secret, ClientAuthPrefix) {
		return nil, ErrNotFound
	}
	c, err := scanClient(d.R.QueryRow(`SELECT `+clientCols+` FROM clients WHERE auth_token_hash=? AND auth_enabled=1`, Hash(secret)))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	return c, err
}

// NewClientAuthSession stores a long-lived HttpOnly browser session for a client's PWA portal.
func (d *DB) NewClientAuthSession(clientID, ttl int64) (string, error) {
	tok := RandomString(32)
	t := now()
	_, err := d.W.Exec(`INSERT INTO client_auth_sessions(token_hash,client_id,created,expires) VALUES(?,?,?,?)`, Hash(tok), clientID, t, t+ttl)
	d.W.Exec(`DELETE FROM client_auth_sessions WHERE expires<?`, t)
	return tok, err
}

// ClientByAuthSession resolves an enrolled PWA session cookie to its client.
func (d *DB) ClientByAuthSession(tok string) (*Client, error) {
	if tok == "" {
		return nil, ErrNotFound
	}
	var cid, exp int64
	err := d.R.QueryRow(`SELECT client_id, expires FROM client_auth_sessions WHERE token_hash=?`, Hash(tok)).Scan(&cid, &exp)
	if err != nil || exp < now() {
		return nil, ErrNotFound
	}
	c, err := d.Client(cid)
	if err != nil || !c.AuthEnabled {
		return nil, ErrNotFound
	}
	return c, nil
}

func (d *DB) DeleteClientAuthSession(tok string) {
	if tok != "" {
		d.W.Exec(`DELETE FROM client_auth_sessions WHERE token_hash=?`, Hash(tok))
	}
}

func (d *DB) DeleteClientAuthSessions(clientID int64) {
	d.W.Exec(`DELETE FROM client_auth_sessions WHERE client_id=?`, clientID)
}

// UpdateClientAuthIPs saves a client's combined IPs and self-registered auth_ips, updating auth_last_seen.
func (d *DB) UpdateClientAuthIPs(id int64, ips, authIPs []string) error {
	if ips == nil {
		ips = []string{}
	}
	if authIPs == nil {
		authIPs = []string{}
	}
	_, err := d.W.Exec(`UPDATE clients SET ips=?, auth_ips=?, auth_last_seen=? WHERE id=?`, js(ips), js(authIPs), now(), id)
	return err
}

// AddClientUsage adds bytes to clients' usage counters.
func (d *DB) AddClientUsage(add map[int64]int64) error {
	if len(add) == 0 {
		return nil
	}
	tx, err := d.W.Begin()
	if err != nil {
		return err
	}
	for id, b := range add {
		if _, err := tx.Exec(`UPDATE clients SET used_bytes=used_bytes+? WHERE id=?`, b, id); err != nil {
			tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// ResetClientUsage zeroes a client's counter and starts a new period.
func (d *DB) ResetClientUsage(id int64) error {
	_, err := d.W.Exec(`UPDATE clients SET used_bytes=0, period_start=? WHERE id=?`, now(), id)
	return err
}

func (d *DB) DeleteClient(id int64) error {
	_, err := d.W.Exec(`DELETE FROM clients WHERE id=?`, id)
	return err
}

func uniq(err error, msg string) error {
	if err != nil && strings.Contains(err.Error(), "UNIQUE") {
		return errors.New(msg)
	}
	return err
}
