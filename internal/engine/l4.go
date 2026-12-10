package engine

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"
)

// Layer 4 runs in nftables, table "ip dns-ui":
//
//	map g<ID>  client IP -> real IP, one per Layer 4 group, entries time out after 30 min idle
//	chain l4_pre   pool IP + group ports -> mark the flow and DNAT to the client's entry in g<ID>
//	chain l4_post  marked flows are masqueraded out of this server
//	chain l4_count speed limits of clients over their data limit (dropping above the rate),
//	               then byte counters in total and per client (sets acct_up / acct_down)
//
// The panel adds a map entry each time a client looks up a name of the group.

const (
	nftTable    = "dns-ui"
	markBase    = 0x0d5e0000
	tunMarkBase = 0x0d5f0000
	markMask    = 0xffff0000
	allMarkMask = 0xfffe0000
	mapTTL      = 30 * time.Minute
)

type mapping struct {
	real    netip.Addr
	expires time.Time
}

type nftL4 struct {
	log     *slog.Logger
	fwdWarn bool // warned that IP forwarding is off
	mu      sync.Mutex
	active  bool
	hadTun  bool
	groups  map[int64]bool
	maps    map[int64]map[netip.Addr]mapping
	last    map[string][2]int64 // counters at the previous read: "up"/"down" and per client
	lastAcc map[string]int64
	usageAc map[string]int64
}

func newL4(log *slog.Logger) *nftL4 {
	return &nftL4{log: log, groups: map[int64]bool{}, maps: map[int64]map[netip.Addr]mapping{}, last: map[string][2]int64{}, lastAcc: map[string]int64{}, usageAc: map[string]int64{}}
}

func nft(script string) error {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(script)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("nft: %s", msg)
	}
	return nil
}

type tunRuleSpec struct {
	mark  uint32
	iface string
}

// ruleset builds the nftables script for the Layer 4 groups of cfg.
func ruleset(cfg Config) (string, map[int64]bool) {
	groups := map[int64]bool{}
	var b strings.Builder
	fmt.Fprintf(&b, "table ip %s\ndelete table ip %s\ntable ip %s {\n", nftTable, nftTable, nftTable)
	b.WriteString("\tcounter up {}\n\tcounter down {}\n")
	b.WriteString("\tset acct_up { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2h; }\n")
	b.WriteString("\tset acct_down { type ipv4_addr; size 65535; flags dynamic,timeout; timeout 2h; }\n")
	var rules []string
	tunSeen := map[uint32]string{}
	var tunGroupIDs []int64
	hasDirect := false
	ids := make([]int, 0)
	for _, g := range cfg.Groups {
		if g.Layer != "L4" || g.Pool == "" || len(g.Ports) == 0 {
			continue
		}
		pool, err := netip.ParseAddr(g.Pool)
		if err != nil || !pool.Is4() {
			continue
		}
		groups[g.ID] = true
		ids = append(ids, int(g.ID))
		fmt.Fprintf(&b, "\tmap g%d { type ipv4_addr : ipv4_addr; size 262144; flags timeout; timeout %dm; }\n", g.ID, int(mapTTL.Minutes()))
		mark := uint32(markBase | (g.ID & 0xffff))
		if g.Tunnel != nil && g.Tunnel.Mark != 0 && ValidTUNName(g.Tunnel.Iface) {
			mark = g.Tunnel.Mark
			tunSeen[mark] = g.Tunnel.Iface
			tunGroupIDs = append(tunGroupIDs, g.ID)
		} else {
			hasDirect = true
		}
		byProto := map[string][]string{}
		for _, p := range g.Ports {
			r := fmt.Sprint(p.From)
			if p.To > p.From {
				r = fmt.Sprintf("%d-%d", p.From, p.To)
			}
			for _, proto := range []string{"tcp", "udp"} {
				if p.Proto == proto || p.Proto == "both" {
					byProto[proto] = append(byProto[proto], r)
				}
			}
		}
		for _, proto := range []string{"tcp", "udp"} {
			if len(byProto[proto]) == 0 {
				continue
			}
			rules = append(rules, fmt.Sprintf("\t\tip daddr %s %s dport { %s } ct mark set 0x%08x dnat ip to ip saddr map @g%d",
				pool, proto, strings.Join(byProto[proto], ", "), mark, g.ID))
		}
	}
	sort.Ints(ids)
	sort.Slice(tunGroupIDs, func(i, j int) bool { return tunGroupIDs[i] < tunGroupIDs[j] })
	var tunSpecs []tunRuleSpec
	for m, iface := range tunSeen {
		tunSpecs = append(tunSpecs, tunRuleSpec{mark: m, iface: iface})
	}
	sort.Slice(tunSpecs, func(i, j int) bool { return tunSpecs[i].mark < tunSpecs[j].mark })
	hasTun := len(tunSpecs) > 0

	b.WriteString("\tchain l4_pre {\n\t\ttype nat hook prerouting priority dstnat; policy accept;\n")
	for _, r := range rules {
		b.WriteString(r + "\n")
	}
	b.WriteString("\t}\n")
	if hasTun {
		// Propagate ct mark to meta mark only after DNAT in the original direction.
		fmt.Fprintf(&b, "\tchain tun_mark {\n\t\ttype filter hook prerouting priority dstnat + 5; policy accept;\n"+
			"\t\tct direction original ct status dnat ct mark & 0x%08x == 0x%08x meta mark set ct mark\n\t}\n",
			markMask, tunMarkBase)
		// Verify packets strictly enter/exit a Linux TUN device so losing policy routing never leaks direct.
		b.WriteString("\tchain l4_tun {\n")
		for _, ts := range tunSpecs {
			fmt.Fprintf(&b, "\t\tct mark 0x%08x ct direction original oifname %q meta oifkind \"tun\" return\n", ts.mark, ts.iface)
			fmt.Fprintf(&b, "\t\tct mark 0x%08x ct direction reply iifname %q meta iifkind \"tun\" return\n", ts.mark, ts.iface)
		}
		b.WriteString("\t\tdrop\n\t}\n")
	}
	// DNAT must never deliver a tunneled client packet to a local service on the host.
	fmt.Fprintf(&b, "\tchain l4_input {\n\t\ttype filter hook input priority filter; policy accept;\n"+
		"\t\tct mark & 0x%08x == 0x%08x ct direction original ct status dnat drop\n\t}\n", markMask, tunMarkBase)
	fmt.Fprintf(&b, "\tchain l4_post {\n\t\ttype nat hook postrouting priority srcnat; policy accept;\n")
	if hasDirect {
		fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x masquerade\n", markMask, markBase)
	}
	if hasTun {
		fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x meta oifkind \"tun\" masquerade\n", markMask, tunMarkBase)
	}
	b.WriteString("\t}\n")
	fmt.Fprintf(&b, "\tchain l4_count {\n\t\ttype filter hook forward priority filter; policy accept;\n")
	if hasTun {
		fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x jump l4_tun\n", markMask, tunMarkBase)
		if !hasDirect {
			// Drop stale direct conntrack flows when only TUN forwarding is active.
			fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x drop\n", markMask, markBase)
		} else {
			for _, gid := range tunGroupIDs {
				fmt.Fprintf(&b, "\t\tct mark 0x%08x drop\n", uint32(markBase|(gid&0xffff)))
			}
		}
	} else {
		// Drop stale conntrack flows from previously active TUN groups instead of leaking them direct.
		fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x drop\n", markMask, tunMarkBase)
	}
	for _, t := range cfg.Throttle {
		p, err := netip.ParsePrefix(t.CIDR)
		if err != nil {
			a, err2 := netip.ParseAddr(t.CIDR)
			if err2 != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !p.Addr().Is4() || t.Bps <= 0 {
			continue
		}
		for _, d := range [][2]string{{"original", "saddr"}, {"reply", "daddr"}} {
			fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x ct direction %s ip %s %s limit rate over %d bytes/second burst %d bytes drop\n",
				allMarkMask, markBase, d[0], d[1], p.Masked(), t.Bps, t.Bps)
		}
	}
	fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x ct direction original counter name up update @acct_up { ip saddr counter } accept\n", allMarkMask, markBase)
	fmt.Fprintf(&b, "\t\tct mark & 0x%08x == 0x%08x ct direction reply counter name down update @acct_down { ip daddr counter } accept\n", allMarkMask, markBase)
	b.WriteString("\t}\n}\n")
	return b.String(), groups
}

func (l *nftL4) apply(cfg Config, allowed func(client netip.Addr, gid int64) bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	script, groups := ruleset(cfg)
	if !cfg.L4 || len(groups) == 0 {
		if l.active {
			if err := l.removeRules(l.hadTun); err != nil {
				return err
			}
			l.active = false
			l.hadTun = false
		}
		l.groups = map[int64]bool{}
		return nil
	}
	if _, err := exec.LookPath("nft"); err != nil {
		return fmt.Errorf("the nft command is missing (apt install nftables)")
	}
	// a container cannot change this (its /proc/sys is read-only): the host must have it on
	os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644)
	if b, _ := os.ReadFile("/proc/sys/net/ipv4/ip_forward"); strings.TrimSpace(string(b)) != "1" {
		if !l.fwdWarn {
			l.fwdWarn = true
			l.log.Warn("IP forwarding is off, so Layer 4 cannot forward: turn on net.ipv4.ip_forward on the server (sysctl -w net.ipv4.ip_forward=1)", "comp", "l4")
		}
	} else {
		l.fwdWarn = false
	}
	ensurePool(cfg, l.log)
	// keep the live mappings of groups that still exist
	var keep strings.Builder
	now := time.Now()
	for gid, m := range l.maps {
		if !groups[gid] {
			delete(l.maps, gid)
			continue
		}
		for c, mp := range m {
			left := mp.expires.Sub(now)
			if left <= time.Second || !allowed(c, gid) {
				delete(m, c)
				continue
			}
			fmt.Fprintf(&keep, "add element ip %s g%d { %s timeout %ds : %s }\n", nftTable, gid, c, int(left.Seconds()), mp.real)
		}
	}
	hasTunNow := false
	for _, g := range cfg.Groups {
		if g.Layer == "L4" && g.Tunnel != nil && g.Tunnel.Mark != 0 {
			hasTunNow = true
			break
		}
	}
	if err := nft(script + keep.String()); err != nil {
		if l.active && l.hadTun && !hasTunNow {
			if guardErr := l.removeRules(true); guardErr == nil {
				l.active = false
				l.hadTun = false
				l.groups = map[int64]bool{}
			}
		}
		return err
	}
	l.active = true
	l.hadTun = hasTunNow
	l.groups = groups
	l.last = map[string][2]int64{}
	return nil
}

func (l *nftL4) mapClient(gid int64, client, real netip.Addr) error {
	if !client.Is4() || !real.Is4() {
		return fmt.Errorf("Layer 4 needs IPv4 (client %s, destination %s)", client, real)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.active || !l.groups[gid] {
		return fmt.Errorf("group %d has no Layer 4 rules on this server", gid)
	}
	cur, ok := l.maps[gid][client]
	if ok && cur.real == real && time.Until(cur.expires) > mapTTL-2*time.Minute {
		return nil
	}
	add := fmt.Sprintf("add element ip %s g%d { %s timeout %ds : %s }\n", nftTable, gid, client, int(mapTTL.Seconds()), real)
	del := fmt.Sprintf("delete element ip %s g%d { %s }\n", nftTable, gid, client)
	var err error
	if ok {
		if err = nft(del + add); err != nil {
			err = nft(add)
		}
	} else if err = nft(add); err != nil {
		err = nft(del + add)
	}
	if err != nil {
		return err
	}
	if l.maps[gid] == nil {
		l.maps[gid] = map[netip.Addr]mapping{}
	}
	l.maps[gid][client] = mapping{real: real, expires: time.Now().Add(mapTTL)}
	return nil
}

func (l *nftL4) mappings() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	now := time.Now()
	for _, m := range l.maps {
		for c, mp := range m {
			if mp.expires.Before(now) {
				delete(m, c)
				continue
			}
			n++
		}
	}
	return n
}

type nftJSON struct {
	Nftables []map[string]json.RawMessage `json:"nftables"`
}

// counters returns the bytes moved since the previous call, and new flows (0: not tracked).
func (l *nftL4) counters() (up, down, conns int64) {
	l.mu.Lock()
	active := l.active
	l.mu.Unlock()
	if !active {
		return 0, 0, 0
	}
	out, err := exec.Command("nft", "-j", "list", "counters", "table", "ip", nftTable).Output()
	if err != nil {
		return 0, 0, 0
	}
	var doc nftJSON
	if json.Unmarshal(out, &doc) != nil {
		return 0, 0, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, obj := range doc.Nftables {
		raw, ok := obj["counter"]
		if !ok {
			continue
		}
		var c struct {
			Name    string `json:"name"`
			Bytes   int64  `json:"bytes"`
			Packets int64  `json:"packets"`
		}
		json.Unmarshal(raw, &c)
		prev := l.last[c.Name]
		d := c.Bytes - prev[0]
		if d < 0 {
			d = c.Bytes
		}
		l.last[c.Name] = [2]int64{c.Bytes, c.Packets}
		switch c.Name {
		case "up":
			up = d
		case "down":
			down = d
		}
	}
	return up, down, 0
}

// usage returns bytes per client since the previous call (from the acct sets).
func (l *nftL4) usage() map[string]int64 {
	out := map[string]int64{}
	l.mu.Lock()
	active := l.active
	l.mu.Unlock()
	if !active {
		return out
	}
	for _, set := range []string{"acct_up", "acct_down"} {
		raw, err := exec.Command("nft", "-j", "list", "set", "ip", nftTable, set).Output()
		if err != nil {
			continue
		}
		var doc nftJSON
		if json.Unmarshal(raw, &doc) != nil {
			continue
		}
		for _, obj := range doc.Nftables {
			sraw, ok := obj["set"]
			if !ok {
				continue
			}
			var s struct {
				Elem []struct {
					Elem struct {
						Val     string `json:"val"`
						Counter struct {
							Bytes int64 `json:"bytes"`
						} `json:"counter"`
					} `json:"elem"`
				} `json:"elem"`
			}
			json.Unmarshal(sraw, &s)
			l.mu.Lock()
			for _, e := range s.Elem {
				key := set + "|" + e.Elem.Val
				prev := l.lastAcc[key]
				d := e.Elem.Counter.Bytes - prev
				if d < 0 {
					d = e.Elem.Counter.Bytes
				}
				l.lastAcc[key] = e.Elem.Counter.Bytes
				if d > 0 {
					out[e.Elem.Val] += d
				}
			}
			l.mu.Unlock()
		}
	}
	return out
}

func (l *nftL4) close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.active {
		if err := l.removeRules(l.hadTun); err != nil {
			l.log.Warn("could not stop Layer 4 forwarding", "err", err)
		}
		l.active = false
		l.hadTun = false
	}
}

func (l *nftL4) removeRules(guard bool) error {
	script := fmt.Sprintf("table ip %s\ndelete table ip %s\n", nftTable, nftTable)
	if guard {
		// Conntrack keeps active NAT flows even if the nat table is deleted; block stale
		// tunneled connections from ever escaping directly.
		script += fmt.Sprintf("table ip %s {\n\tchain l4_guard {\n\t\ttype filter hook forward priority filter; policy accept;\n"+
			"\t\tct mark & 0x%08x == 0x%08x drop\n\t}\n\tchain l4_input {\n\t\ttype filter hook input priority filter; policy accept;\n"+
			"\t\tct mark & 0x%08x == 0x%08x ct status dnat drop\n\t}\n}\n", nftTable, markMask, tunMarkBase, markMask, tunMarkBase)
	}
	return nft(script)
}

// ensurePool adds pool IPs that are missing from this server to the interface of the default
// route, so the server answers for them.
func ensurePool(cfg Config, log *slog.Logger) {
	have := map[netip.Addr]bool{}
	for _, a := range LocalAddrs() {
		have[a] = true
	}
	dev := defaultDev()
	for _, s := range cfg.Pool {
		a, err := netip.ParseAddr(s)
		if err != nil || have[a] || dev == "" {
			continue
		}
		if out, err := exec.Command("ip", "addr", "add", a.String()+"/32", "dev", dev).CombinedOutput(); err != nil {
			log.Warn("could not add pool IP", "ip", a, "dev", dev, "err", strings.TrimSpace(string(out)))
		} else {
			log.Info("pool IP added to interface", "ip", a, "dev", dev)
		}
	}
}

func defaultDev() string {
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		return ""
	}
	f := strings.Fields(string(out))
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "dev" {
			return f[i+1]
		}
	}
	return ""
}
