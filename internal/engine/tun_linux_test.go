//go:build linux

package engine

import (
	"bufio"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestTunLinuxRuntime runs a real xray-core TUN beside the Layer 7 listeners. It needs root,
// /dev/net/tun, the xray binary and a container whose network namespace may be changed, so it
// only runs when asked: DNS_UI_TUN_TEST=1 go test ./internal/engine -run TestTunLinuxRuntime
func TestTunLinuxRuntime(t *testing.T) {
	if os.Getenv("DNS_UI_TUN_TEST") != "1" {
		t.Skip("set DNS_UI_TUN_TEST=1 to run the xray-core TUN test")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for the TUN interface")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skipf("no /dev/net/tun: %v", err)
	}
	xray, err := exec.LookPath("xray")
	if err != nil {
		t.Skip("xray is not on PATH")
	}
	raisePhysicalMetric(t)

	proxy := &connectProxy{seen: map[string]int{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("proxy: %v", err)
	}
	defer ln.Close()
	go proxy.serve(ln)
	proxyPort := ln.Addr().(*net.TCPAddr).Port

	e := New(Options{Log: slog.New(slog.NewTextHandler(os.Stderr, nil)), Dir: t.TempDir(), HTTPSPort: 18443, HTTPPort: 18080})
	defer e.Close()

	cfg := Config{L7: true, Tun: &TunConf{
		Binary: xray, Interface: "dnsuitun0", MTU: 1500,
		Gateway:   []string{"10.66.66.1/24"},
		AutoRoute: true,
		Outbounds: fmt.Sprintf(`[{"tag":"proxy","protocol":"http","settings":{"servers":[{"address":"127.0.0.1","port":%d}]}}]`, proxyPort),
	}}
	if err := e.Apply(cfg); err != nil {
		t.Fatalf("apply: %v", err)
	}
	if st := e.TunStatus(); !st.Running || st.Error != "" {
		t.Fatalf("xray did not start: %+v", st)
	}
	waitInterface(t, "dnsuitun0", true)
	if !dialL7(t) {
		t.Fatal("layer 7 did not start")
	}

	// The request goes to a public address with no service of its own: the only way it can
	// come back is through the TUN and the HTTP outbound that points at the test proxy.
	body := fetchThroughTun(t)
	if !strings.Contains(body, "DNS-UI-TUN-OK") {
		t.Fatalf("answer through the TUN: %q", body)
	}
	if proxy.hits("1.1.1.1:80") == 0 {
		t.Fatalf("the proxy did not see the destination: %v", proxy.destinations())
	}

	// A changed config restarts only xray-core, and traffic flows again on the same interface.
	cfg.Tun.MTU = 1400
	if err := e.Apply(cfg); err != nil {
		t.Fatalf("apply a new MTU: %v", err)
	}
	if !e.TunStatus().Running {
		t.Fatal("xray is not running after the restart")
	}
	waitInterface(t, "dnsuitun0", true)
	if body := fetchThroughTun(t); !strings.Contains(body, "DNS-UI-TUN-OK") {
		t.Fatalf("answer after the restart: %q", body)
	}
	if !dialL7(t) {
		t.Fatal("layer 7 stopped with the TUN restart")
	}

	// A broken TUN config is reported, and the rest of the engine keeps its listeners.
	broken := cfg
	broken.Tun = &TunConf{Outbounds: "not json"}
	if err := e.Apply(broken); err == nil || !strings.Contains(err.Error(), "tun:") {
		t.Fatalf("a broken TUN config: %v", err)
	}
	if e.TunStatus().Running {
		t.Fatal("xray runs after a config it cannot load")
	}
	if !dialL7(t) {
		t.Fatal("layer 7 stopped with a broken TUN config")
	}

	// Switching the TUN off stops xray, removes the interface and leaves layer 7 alone.
	cfg.Tun = nil
	if err := e.Apply(cfg); err != nil {
		t.Fatalf("turn the TUN off: %v", err)
	}
	waitInterface(t, "dnsuitun0", false)
	if e.TunStatus().Running {
		t.Fatal("xray still runs after it was turned off")
	}
	if !dialL7(t) {
		t.Fatal("layer 7 stopped with the TUN")
	}
}

// raisePhysicalMetric moves the existing physical default route above the metric 1 default that
// xray adds for its TUN. DHCP and NetworkManager often leave it first, and then no packet would
// enter the TUN. The original route comes back after the test.
func raisePhysicalMetric(t *testing.T) {
	t.Helper()
	out, err := exec.Command("ip", "-4", "route", "show", "default").Output()
	if err != nil {
		t.Skipf("ip route: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) != 1 {
		return
	}
	line := strings.TrimSpace(lines[0])
	if line == "" || strings.Contains(line, " metric ") || strings.Contains(line, "tun") {
		return
	}
	f := strings.Fields(line)
	var gw, dev string
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "via":
			gw = f[i+1]
		case "dev":
			dev = f[i+1]
		}
	}
	if gw == "" || dev == "" {
		return
	}
	exec.Command("ip", "route", "del", "default").Run()
	if err := exec.Command("ip", "route", "add", "default", "via", gw, "dev", dev, "metric", "100").Run(); err != nil {
		t.Fatalf("raise the default route metric: %v", err)
	}
	t.Cleanup(func() {
		exec.Command("ip", "route", "del", "default", "via", gw, "dev", dev, "metric", "100").Run()
		exec.Command("ip", "route", "add", "default", "via", gw, "dev", dev).Run()
	})
}

func waitInterface(t *testing.T, name string, want bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		_, err := net.InterfaceByName(name)
		if (err == nil) == want {
			return
		}
	}
	t.Fatalf("interface %s: present=%v, wanted %v", name, !want, want)
}

func dialL7(t *testing.T) bool {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:18443", time.Second)
		if err == nil {
			c.Close()
			return true
		}
	}
	return false
}

func fetchThroughTun(t *testing.T) string {
	t.Helper()
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	var last error
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		res, err := client.Get("http://1.1.1.1/through-the-tun")
		if err != nil {
			last = err
			continue
		}
		b, err := io.ReadAll(res.Body)
		res.Body.Close()
		if err == nil {
			return string(b)
		}
		last = err
	}
	t.Fatalf("no answer through the TUN: %v", last)
	return ""
}

// connectProxy answers an HTTP proxy CONNECT by serving a fixed plain HTTP answer itself. It
// never dials the destination, so a successful answer proves the packet came through the TUN.
type connectProxy struct {
	mu   sync.Mutex
	seen map[string]int
}

func (p *connectProxy) serve(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go p.handle(c)
	}
}

func (p *connectProxy) handle(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.HasPrefix(line, "CONNECT ") {
		return
	}
	f := strings.Fields(line)
	if len(f) < 2 {
		return
	}
	p.mu.Lock()
	p.seen[f[1]]++
	p.mu.Unlock()
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if l == "\r\n" {
			break
		}
	}
	io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
	for {
		l, err := br.ReadString('\n')
		if err != nil {
			return
		}
		if l == "\r\n" {
			break
		}
	}
	const body = "DNS-UI-TUN-OK"
	fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
}

func (p *connectProxy) hits(dest string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen[dest]
}

func (p *connectProxy) destinations() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]string, 0, len(p.seen))
	for d := range p.seen {
		out = append(out, d)
	}
	return out
}
