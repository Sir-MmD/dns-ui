package config

import (
	"path/filepath"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestTunDefaults(t *testing.T) {
	d, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer d.Close()
	v := LoadTun(d)
	if v.Enabled || v.Binary != "xray" || v.Interface != "xray0" || v.MTU != 1500 || !v.AutoRoute {
		t.Fatalf("defaults %+v", v)
	}
	if len(v.Gateway) != 1 || v.Gateway[0] != "10.66.66.1/24" {
		t.Fatalf("gateway %v", v.Gateway)
	}
	want := Tun{Enabled: true, Binary: "/usr/local/bin/xray", Interface: "tun9", MTU: 1400,
		Gateway: []string{"10.10.0.1/16", "fd00::1/64"}, DNS: []string{"1.1.1.1"}, Outbounds: `[{"protocol":"freedom"}]`}
	if err := d.PutJSON(KeyTun, want); err != nil {
		t.Fatalf("save: %v", err)
	}
	got := LoadTun(d)
	if got.Binary != want.Binary || got.Interface != want.Interface || got.MTU != want.MTU || got.AutoRoute ||
		len(got.Gateway) != 2 || len(got.DNS) != 1 || got.Outbounds != want.Outbounds {
		t.Fatalf("loaded %+v", got)
	}
}
