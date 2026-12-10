package xray

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestParseOutboundURISchemes(t *testing.T) {
	t.Run("vless reality", func(t *testing.T) {
		uri := "vless://11111111-1111-1111-1111-111111111111@vpn.example.com:443?security=reality&encryption=none&pbk=PUBKEY123&fp=chrome&type=tcp&sni=www.google.com&sid=abcd&flow=xtls-rprx-vision#my-node"
		ob, sum, err := ParseOutboundURI(uri)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if ob["protocol"] != "vless" || ob["tag"] != "proxy" {
			t.Fatalf("unexpected outbound header: %#v", ob)
		}
		ss := ob["streamSettings"].(map[string]any)
		if ss["security"] != "reality" {
			t.Fatalf("expected reality security, got %v", ss["security"])
		}
		if ss["sockopt"].(map[string]any)["mark"] != BypassMark {
			t.Fatalf("expected bypass mark %d", BypassMark)
		}
		if sum == "" {
			t.Fatal("expected non-empty summary")
		}
	})

	t.Run("vless ws tls", func(t *testing.T) {
		uri := "vless://11111111-1111-1111-1111-111111111111@cdn.example.com:443?security=tls&type=ws&host=ws.example.com&path=/ws&sni=ws.example.com&alpn=h2,http/1.1"
		ob, _, err := ParseOutboundURI(uri)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		ss := ob["streamSettings"].(map[string]any)
		if ss["network"] != "ws" || ss["security"] != "tls" {
			t.Fatalf("unexpected network/security: %#v", ss)
		}
	})

	t.Run("vmess", func(t *testing.T) {
		raw := `{"v":"2","ps":"test","add":"vm.example.com","port":"443","id":"22222222-2222-2222-2222-222222222222","aid":"0","net":"ws","host":"vm.example.com","path":"/v","tls":"tls"}`
		uri := "vmess://" + base64.StdEncoding.EncodeToString([]byte(raw))
		ob, _, err := ParseOutboundURI(uri)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if ob["protocol"] != "vmess" {
			t.Fatalf("expected vmess, got %v", ob["protocol"])
		}
	})

	t.Run("trojan grpc", func(t *testing.T) {
		uri := "trojan://secretpass@tr.example.com:443?type=grpc&serviceName=tun&sni=tr.example.com"
		ob, _, err := ParseOutboundURI(uri)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if ob["protocol"] != "trojan" {
			t.Fatalf("expected trojan, got %v", ob["protocol"])
		}
		ss := ob["streamSettings"].(map[string]any)
		if ss["security"] != "tls" || ss["network"] != "grpc" {
			t.Fatalf("unexpected trojan stream: %#v", ss)
		}
	})

	t.Run("shadowsocks sip002", func(t *testing.T) {
		cred := base64.RawURLEncoding.EncodeToString([]byte("aes-256-gcm:pass123"))
		uri := "ss://" + cred + "@ss.example.com:8388#ss-node"
		ob, _, err := ParseOutboundURI(uri)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if ob["protocol"] != "shadowsocks" {
			t.Fatalf("expected shadowsocks, got %v", ob["protocol"])
		}
	})

	t.Run("shadowsocks legacy", func(t *testing.T) {
		cred := base64.StdEncoding.EncodeToString([]byte("chacha20-ietf-poly1305:secret@1.2.3.4:9000"))
		uri := "ss://" + cred + "#legacy"
		ob, _, err := ParseOutboundURI(uri)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if ob["protocol"] != "shadowsocks" {
			t.Fatalf("expected shadowsocks, got %v", ob["protocol"])
		}
	})

	t.Run("socks5", func(t *testing.T) {
		uri := "socks5://user1:pass1@127.0.0.1:10808"
		ob, _, err := ParseOutboundURI(uri)
		if err != nil {
			t.Fatalf("unexpected err: %v", err)
		}
		if ob["protocol"] != "socks" {
			t.Fatalf("expected socks, got %v", ob["protocol"])
		}
	})
}

func TestParseOutboundJSONAndBuildConfig(t *testing.T) {
	ob, err := ParseOutboundJSON(`{"protocol":"vless","settings":{"vnext":[]}}`)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	if ob["tag"] != "proxy" {
		t.Fatalf("expected tag proxy, got %v", ob["tag"])
	}
	if ob["streamSettings"].(map[string]any)["sockopt"].(map[string]any)["mark"] != BypassMark {
		t.Fatalf("expected bypass mark injected")
	}

	xc := store.XrayConf{
		Mode:        "managed",
		OutboundURI: "socks5://127.0.0.1:10808",
		Sniffing:    true,
	}
	if err := Normalize(&xc, 2); err != nil {
		t.Fatalf("normalize failed: %v", err)
	}
	if xc.Iface != "xray2" || xc.Table != 202 || xc.Mark != (TunMarkBase|2) {
		t.Fatalf("unexpected defaults: %+v", xc)
	}
	raw, err := BuildConfig(xc, 2)
	if err != nil {
		t.Fatalf("BuildConfig failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("generated invalid JSON: %v", err)
	}
	inbounds := parsed["inbounds"].([]any)
	tun := inbounds[0].(map[string]any)
	if tun["protocol"] != "tun" {
		t.Fatalf("expected tun inbound, got %v", tun["protocol"])
	}
	settings := tun["settings"].(map[string]any)
	if _, hasAuto := settings["autoSystemRoutingTable"]; hasAuto {
		t.Fatal("must not set autoSystemRoutingTable")
	}

	// Security checks: reject arbitrary binary path override, reject disallowed outbound protocols,
	// and fail closed on non-TUN / invalid interface checks.
	xcBadBin := xc
	xcBadBin.Binary = "/tmp/evil"
	if err := Normalize(&xcBadBin, 2); err == nil {
		t.Fatal("expected Normalize to reject custom Binary override")
	}
	for _, proto := range []string{"freedom", "blackhole", "dns", "loopback"} {
		if _, err := ParseOutboundJSON(`{"protocol":"` + proto + `"}`); err == nil {
			t.Fatalf("expected ParseOutboundJSON to reject protocol %q", proto)
		}
	}
	for _, nonTun := range []string{"", "lo", "../etc", "eth0"} {
		if ifaceExistsAndUp(nonTun) {
			t.Fatalf("expected ifaceExistsAndUp(%q) == false", nonTun)
		}
	}
}
