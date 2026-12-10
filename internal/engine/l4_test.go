package engine

import (
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestRulesetDirectAndTunnel(t *testing.T) {
	directCfg := Config{
		Groups: []GroupConf{
			{
				ID:    1,
				Name:  "DirectL4",
				Layer: "L4",
				Pool:  "203.0.113.10",
				Ports: []store.Port{{Proto: "udp", From: 27015}},
			},
		},
	}
	s, groups := ruleset(directCfg)
	if !groups[1] {
		t.Fatal("expected group 1 in ruleset")
	}
	if strings.Contains(s, "chain tun_mark") || strings.Contains(s, "chain l4_tun") {
		t.Fatal("did not expect tun_mark/l4_tun chains for direct-only L4 config")
	}
	if !strings.Contains(s, "ct mark set 0x0d5e0001") {
		t.Fatalf("expected direct ct mark in ruleset:\n%s", s)
	}
	if !strings.Contains(s, "ct mark & 0xffff0000 == 0x0d5f0000 drop") {
		t.Fatalf("expected stale TUN flow drop guard in direct-only ruleset:\n%s", s)
	}

	mixedCfg := Config{
		Groups: []GroupConf{
			directCfg.Groups[0],
			{
				ID:     2,
				Name:   "XrayL4",
				Layer:  "L4",
				Pool:   "203.0.113.11",
				Ports:  []store.Port{{Proto: "both", From: 3478, To: 3480}},
				Tunnel: &TunnelTarget{NodeID: 5, Iface: "xray5", Mark: 0x0d5f0005, Table: 205},
			},
		},
	}
	ms, mgroups := ruleset(mixedCfg)
	if !mgroups[1] || !mgroups[2] {
		t.Fatalf("expected both groups active, got %v", mgroups)
	}
	for _, want := range []string{
		"chain tun_mark",
		"chain l4_tun",
		"chain l4_input",
		"ct mark set 0x0d5f0005",
		`ct mark 0x0d5f0005 ct direction original oifname "xray5" meta oifkind "tun" return`,
		`ct mark 0x0d5f0005 ct direction reply iifname "xray5" meta iifkind "tun" return`,
		`ct mark & 0xffff0000 == 0x0d5f0000 meta oifkind "tun" masquerade`,
		`ct direction original ct status dnat ct mark & 0xffff0000 == 0x0d5f0000 meta mark set ct mark`,
		`ct mark 0x0d5e0002 drop`,
	} {
		if !strings.Contains(ms, want) {
			t.Fatalf("missing %q in mixed ruleset:\n%s", want, ms)
		}
	}

	// TUN-only config must omit direct masquerade and drop stale 0x0d5e0000 flows.
	tunOnlyCfg := Config{Groups: []GroupConf{mixedCfg.Groups[1]}}
	ts, _ := ruleset(tunOnlyCfg)
	if strings.Contains(ts, "ct mark & 0xffff0000 == 0x0d5e0000 masquerade") {
		t.Fatalf("TUN-only ruleset should not include direct masquerade:\n%s", ts)
	}
	if !strings.Contains(ts, "ct mark & 0xffff0000 == 0x0d5e0000 drop") {
		t.Fatalf("TUN-only ruleset must drop stale direct flows:\n%s", ts)
	}
}

func TestValidTUNName(t *testing.T) {
	for _, good := range []string{"xray0", "tun-us_1", "dnsui.tun2"} {
		if !ValidTUNName(good) {
			t.Errorf("expected %q valid", good)
		}
	}
	for _, bad := range []string{"", "-xray", "waytoolonginterfacename", "xray 0", "xray;rm"} {
		if ValidTUNName(bad) {
			t.Errorf("expected %q invalid", bad)
		}
	}
	if err := VerifyTUN("nonexistent_tun99"); err == nil {
		t.Fatal("expected VerifyTUN error for missing interface")
	}
	// tunnelSocketControl must fail closed even if iface is empty
	if err := tunnelSocketControl("", 0x0d5f0001)("tcp4", "1.1.1.1:443", nil); err == nil {
		t.Fatal("expected tunnelSocketControl to fail closed when iface is empty")
	}
}
