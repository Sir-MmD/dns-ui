package engine

import (
	"encoding/json"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"testing"
)

func TestTunStopWaitsForTheProcess(t *testing.T) {
	tun := newTun(slog.New(slog.NewTextHandler(io.Discard, nil)), t.TempDir())
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	done := make(chan struct{})
	tun.cmd, tun.done, tun.key = cmd, done, "test"
	go tun.watch(cmd, done, &tailWriter{max: 64})
	tun.close()
	select {
	case <-done:
	default:
		t.Fatal("stop returned while the process was still running")
	}
	if st := tun.status(); st.Running {
		t.Fatal("a process is reported after stop")
	}
}

func TestTunJSONDefaults(t *testing.T) {
	b, err := tunJSON(&TunConf{})
	if err != nil {
		t.Fatalf("tunJSON: %v", err)
	}
	var doc struct {
		Inbounds []struct {
			Tag      string         `json:"tag"`
			Protocol string         `json:"protocol"`
			Settings map[string]any `json:"settings"`
		} `json:"inbounds"`
		Outbounds []map[string]any `json:"outbounds"`
		Routing   map[string]any   `json:"routing"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	if len(doc.Inbounds) != 1 || doc.Inbounds[0].Protocol != "tun" || doc.Inbounds[0].Tag != "dns-ui-tun" {
		t.Fatalf("inbounds %+v", doc.Inbounds)
	}
	s := doc.Inbounds[0].Settings
	if s["name"] != "xray0" || s["mtu"] != float64(1500) {
		t.Fatalf("settings %v", s)
	}
	if _, ok := s["gateway"]; ok {
		t.Fatal("empty gateway is sent")
	}
	if _, ok := s["autoSystemRoutingTable"]; ok {
		t.Fatal("routes are added without auto_route")
	}
	if len(doc.Outbounds) != 1 || doc.Outbounds[0]["protocol"] != "freedom" {
		t.Fatalf("outbounds %v", doc.Outbounds)
	}
	if doc.Routing != nil {
		t.Fatalf("routing %v", doc.Routing)
	}
}

func TestTunJSONFull(t *testing.T) {
	b, err := tunJSON(&TunConf{
		Interface: "tun9", MTU: 1400, Gateway: []string{"10.10.0.1/16", " "}, DNS: []string{"1.1.1.1"},
		AutoRoute: true, Outbounds: `[{"tag":"proxy","protocol":"vless"}]`, Routing: `{"rules":[{"outboundTag":"proxy"}]}`,
	})
	if err != nil {
		t.Fatalf("tunJSON: %v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("not JSON: %v", err)
	}
	s := doc["inbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)
	if s["name"] != "tun9" || s["mtu"] != float64(1400) {
		t.Fatalf("settings %v", s)
	}
	gw := s["gateway"].([]any)
	if len(gw) != 1 || gw[0] != "10.10.0.1/16" {
		t.Fatalf("gateway %v", gw)
	}
	if s["autoOutboundsInterface"] != nil {
		t.Fatal("autoOutboundsInterface is set for xray versions that do not know it")
	}
	routes := s["autoSystemRoutingTable"].([]any)
	if len(routes) != 2 || routes[0] != "0.0.0.0/0" {
		t.Fatalf("routes %v", routes)
	}
	if out := doc["outbounds"].([]any); len(out) != 1 || out[0].(map[string]any)["tag"] != "proxy" {
		t.Fatalf("outbounds %v", out)
	}
	if r := doc["routing"].(map[string]any); r["rules"] == nil {
		t.Fatalf("routing %v", r)
	}
}

func TestTunJSONRejectsBrokenJSON(t *testing.T) {
	for _, c := range []*TunConf{{Outbounds: `{"not":"an array"}`}, {Routing: `[]`}, {Outbounds: `[`}} {
		if _, err := tunJSON(c); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
}

func TestCheckTun(t *testing.T) {
	ok := []*TunConf{{}, {Interface: "xray0", MTU: 576}, {Interface: "a_b.c-d", MTU: 65535}}
	for _, c := range ok {
		if err := checkTun(c); err != nil {
			t.Errorf("%+v: %v", c, err)
		}
	}
	bad := []*TunConf{{Interface: strings.Repeat("a", 16)}, {Interface: "tun 0"}, {Interface: "tun/0"}, {MTU: 100}, {MTU: -1}, {MTU: 70000}}
	for _, c := range bad {
		if err := checkTun(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}
