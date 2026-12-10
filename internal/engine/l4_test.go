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
	if strings.Contains(s, "chain tun_mark") {
		t.Fatal("did not expect tun_mark chain for direct-only L4 config")
	}
	if !strings.Contains(s, "ct mark set 0x0d5e0001") {
		t.Fatalf("expected direct ct mark in ruleset:\n%s", s)
	}
	if !strings.Contains(s, "ct mark & 0xfffe0000 == 0x0d5e0000 masquerade") {
		t.Fatalf("expected combined mask in l4_post:\n%s", s)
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
	if !strings.Contains(ms, "chain tun_mark") {
		t.Fatalf("expected tun_mark chain in mixed ruleset:\n%s", ms)
	}
	if !strings.Contains(ms, "ct mark set 0x0d5f0005") {
		t.Fatalf("expected xray ct mark in mixed ruleset:\n%s", ms)
	}
	if !strings.Contains(ms, "ct direction original ct mark & 0xffff0000 == 0x0d5f0000 meta mark set ct mark") {
		t.Fatalf("expected meta mark propagation in tun_mark:\n%s", ms)
	}
}
