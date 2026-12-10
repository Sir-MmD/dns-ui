package engine

import (
	"strings"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestValidXrayTUN(t *testing.T) {
	for _, name := range []string{"xray0", "tun-dns.1", "123456789012345"} {
		if !ValidXrayTUN(name) {
			t.Errorf("rejected interface name %q", name)
		}
	}
	for _, name := range []string{"", "-tun0", "..", "ip/tun", "xray 0", "tun\"0", "1234567890123456", "xray\n0"} {
		if ValidXrayTUN(name) {
			t.Errorf("accepted interface name %q", name)
		}
	}
}

func TestLayer4XrayRules(t *testing.T) {
	cfg := Config{L4: true, Groups: []GroupConf{{ID: 7, Layer: "L4", Pool: "192.0.2.1",
		Ports: []store.Port{{Proto: "both", From: 4123}}}}}
	direct, _ := ruleset(cfg)
	if !strings.Contains(direct, "ct mark set 0x0d5e0007") || !strings.Contains(direct, "masquerade") ||
		!strings.Contains(direct, "ct mark & 0xffff0000 == 0x0d5f0000 drop") || strings.Contains(direct, "meta mark set") {
		t.Errorf("direct rules do not keep direct NAT and exclude retired tunnel flows:\n%s", direct)
	}
	cfg.XrayTUN = "xray0"
	tunnel, groups := ruleset(cfg)
	for _, rule := range []string{
		"tcp dport { 4123 } ct mark set 0x0d5f0007 dnat",
		"udp dport { 4123 } ct mark set 0x0d5f0007 dnat",
		"ct direction original ct status dnat meta mark set meta mark & 0x0000ffff | 0x0d5f0000",
		"ct mark & 0xffff0000 == 0x0d5e0000 drop",
		"ct mark & 0xffff0000 == 0x0d5f0000 jump l4_tun",
		"ct direction original oifname \"xray0\" meta oifkind \"tun\" return",
		"ct direction reply iifname \"xray0\" meta iifkind \"tun\" return\n\t\tdrop",
		"ct direction original counter name up",
		"ct direction reply counter name down",
	} {
		if !strings.Contains(tunnel, rule) {
			t.Errorf("tunnel rules are missing %q", rule)
		}
	}
	if !groups[7] || strings.Contains(tunnel, "masquerade") {
		t.Errorf("group must DNAT into Xray without source NAT:\n%s", tunnel)
	}
}
