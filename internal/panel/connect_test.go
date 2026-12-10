package panel

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestConnectPageIsPublic(t *testing.T) {
	w := testWeb(t)
	w.static = fstest.MapFS{"connect.html": &fstest.MapFile{Data: []byte("registration page")}}
	rw := httptest.NewRecorder()
	w.app().ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/connect", nil))
	if rw.Code != http.StatusOK || rw.Body.String() != "registration page" {
		t.Fatalf("the page: %d %q", rw.Code, rw.Body.String())
	}
	rw = httptest.NewRecorder()
	w.app().ServeHTTP(rw, httptest.NewRequest(http.MethodGet, "/clients", nil))
	if rw.Code != http.StatusFound {
		t.Fatalf("a panel page without a session: %d", rw.Code)
	}
}

func TestConnectAPIIsPublic(t *testing.T) {
	w := testWeb(t)
	r := httptest.NewRequest(http.MethodGet, "/api/v1/connect", nil)
	r.RemoteAddr = "203.0.113.5:1234"
	rw := httptest.NewRecorder()
	w.api().ServeHTTP(rw, r)
	if rw.Code != http.StatusOK {
		t.Fatalf("without a session: %d %s", rw.Code, rw.Body.String())
	}
	r = httptest.NewRequest(http.MethodPost, "/api/v1/connect", strings.NewReader(`{"key":"wrong"}`))
	r.Header.Set("X-DNS-UI", "1")
	r.RemoteAddr = "203.0.113.5:1234"
	rw = httptest.NewRecorder()
	w.api().ServeHTTP(rw, r)
	if rw.Code != http.StatusNotFound {
		t.Fatalf("with the page off: %d %s", rw.Code, rw.Body.String())
	}
}

func TestRegisterAddressReplacesTheLinkAddress(t *testing.T) {
	w := testWeb(t)
	c := &store.Client{Name: "Office", Enabled: true, IPs: []string{"192.0.2.10"}, Reset: "month"}
	if err := w.p.DB.SaveClient(c); err != nil {
		t.Fatalf("save: %v", err)
	}
	if err := w.registerAddress(c, netip.MustParseAddr("203.0.113.5")); err != nil {
		t.Fatalf("first: %v", err)
	}
	if len(c.IPs) != 2 || c.IPs[1] != "203.0.113.5" || c.ConnectIP != "203.0.113.5" {
		t.Fatalf("after first %+v", c)
	}
	if err := w.registerAddress(c, netip.MustParseAddr("198.51.100.9")); err != nil {
		t.Fatalf("second: %v", err)
	}
	if len(c.IPs) != 2 || c.IPs[0] != "192.0.2.10" || c.IPs[1] != "198.51.100.9" || c.ConnectIP != "198.51.100.9" {
		t.Fatalf("the old link address was not replaced: %+v", c)
	}
	// registering the same address again changes nothing
	if err := w.registerAddress(c, netip.MustParseAddr("198.51.100.9")); err != nil {
		t.Fatalf("again: %v", err)
	}
	if len(c.IPs) != 2 || c.ConnectIP != "198.51.100.9" {
		t.Fatalf("repeat %+v", c)
	}
}

func TestRegisterAddressRefusesAnAddressOfAnotherClient(t *testing.T) {
	w := testWeb(t)
	a := &store.Client{Name: "A", Enabled: true, IPs: []string{"192.0.2.10"}, Reset: "month"}
	b := &store.Client{Name: "B", Enabled: true, IPs: []string{"192.0.2.20"}, ConnectIP: "198.51.100.9", Reset: "month"}
	for _, c := range []*store.Client{a, b} {
		if err := w.p.DB.SaveClient(c); err != nil {
			t.Fatalf("save: %v", err)
		}
	}
	if err := w.registerAddress(b, netip.MustParseAddr("198.51.100.9")); err != nil {
		t.Fatalf("own address: %v", err)
	}
	if err := w.p.DB.SaveClient(b); err != nil {
		t.Fatalf("save b: %v", err)
	}
	if err := w.registerAddress(a, netip.MustParseAddr("198.51.100.9")); !errors.Is(err, errAddressTaken) {
		t.Fatalf("a took an address of b: %v", err)
	}
	if len(a.IPs) != 1 || a.ConnectIP != "" {
		t.Fatalf("a changed after a refused registration: %+v", a)
	}
}

func TestConnectEnabled(t *testing.T) {
	w := testWeb(t)
	g := config.DefaultGeneral()
	g.Whitelist, g.Connect = true, true
	if err := w.p.DB.PutJSON(config.KeyGeneral, g); err != nil {
		t.Fatalf("save: %v", err)
	}
	if !connectEnabled(w.p.DB) {
		t.Fatal("whitelist and the page are on, but it is off")
	}
	g.Connect = false
	_ = w.p.DB.PutJSON(config.KeyGeneral, g)
	if connectEnabled(w.p.DB) {
		t.Fatal("the page is on while its switch is off")
	}
	g.Connect = true
	g.Whitelist = false
	_ = w.p.DB.PutJSON(config.KeyGeneral, g)
	if connectEnabled(w.p.DB) {
		t.Fatal("the page is on in public mode, where clients do not apply")
	}
}

func TestConnectRegisterNeedsThePanelHeader(t *testing.T) {
	w := testWeb(t)
	g := config.DefaultGeneral()
	g.Whitelist, g.Connect = true, true
	if err := w.p.DB.PutJSON(config.KeyGeneral, g); err != nil {
		t.Fatalf("save: %v", err)
	}
	r := httptest.NewRequest(http.MethodPost, "/api/v1/connect", strings.NewReader(`{"key":"wrong"}`))
	r.RemoteAddr = "203.0.113.5:1234"
	rw := httptest.NewRecorder()
	w.connectRegister(rw, r)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("a cross-site call: %d %s", rw.Code, rw.Body.String())
	}
}

func TestConnectRegisterRefusesAnAddressOfThePanel(t *testing.T) {
	w := testWeb(t)
	g := config.DefaultGeneral()
	g.Whitelist, g.Connect = true, true
	if err := w.p.DB.PutJSON(config.KeyGeneral, g); err != nil {
		t.Fatalf("save: %v", err)
	}
	for _, addr := range []string{"127.0.0.1:1234", "[::1]:1234", "169.254.10.20:1234", "[fe80::1]:1234", "0.0.0.0:1234", "224.0.0.1:1234"} {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/connect", strings.NewReader(`{"key":"wrong"}`))
		r.Header.Set("X-DNS-UI", "1")
		r.RemoteAddr = addr
		rw := httptest.NewRecorder()
		w.connectRegister(rw, r)
		if rw.Code != http.StatusBadRequest || !strings.Contains(rw.Body.String(), "usable address") {
			t.Fatalf("%s: %d %s", addr, rw.Code, rw.Body.String())
		}
	}
	for _, a := range []string{"203.0.113.5", "192.168.1.20", "2001:db8::5"} {
		if !registrable(netip.MustParseAddr(a)) {
			t.Fatalf("%s is a client address but was refused", a)
		}
	}
}

func TestConnectInfoHidesTheClientWhileOff(t *testing.T) {
	w := testWeb(t)
	key := store.RandomAlnum(24)
	c := &store.Client{Name: "Office", Enabled: true, IPs: []string{"198.51.100.7"}, ConnectKey: key, Reset: "month"}
	if err := w.p.DB.SaveClient(c); err != nil {
		t.Fatalf("save: %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/connect?key="+key, nil)
	r.RemoteAddr = "203.0.113.5:1234"
	rw := httptest.NewRecorder()
	w.connectInfo(rw, r)
	var out struct {
		Enabled bool           `json:"enabled"`
		Client  map[string]any `json:"client"`
	}
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatalf("answer: %v", err)
	}
	if out.Enabled || out.Client != nil {
		t.Fatalf("client data came back while the page is off: %s", rw.Body.String())
	}

	g := config.DefaultGeneral()
	g.Whitelist, g.Connect = true, true
	if err := w.p.DB.PutJSON(config.KeyGeneral, g); err != nil {
		t.Fatalf("save: %v", err)
	}
	out.Enabled, out.Client = false, nil
	rw = httptest.NewRecorder()
	w.connectInfo(rw, r)
	if err := json.Unmarshal(rw.Body.Bytes(), &out); err != nil {
		t.Fatalf("answer: %v", err)
	}
	if !out.Enabled || out.Client["name"] != "Office" {
		t.Fatalf("the client is missing with the page on: %s", rw.Body.String())
	}
	if body := rw.Body.String(); strings.Contains(body, `"ips"`) || strings.Contains(body, "connect_key") {
		t.Fatalf("the answer carries admin fields: %s", body)
	}
}

func TestConnectRegisterGivesOneClientPerAddress(t *testing.T) {
	w := testWeb(t)
	g := config.DefaultGeneral()
	g.Whitelist, g.Connect = true, true
	if err := w.p.DB.PutJSON(config.KeyGeneral, g); err != nil {
		t.Fatalf("save: %v", err)
	}
	keys := make([]string, 8)
	for i := range keys {
		keys[i] = store.RandomAlnum(24)
		c := &store.Client{Name: "Client " + string(rune('A'+i)), Enabled: true, ConnectKey: keys[i], Reset: "month"}
		if err := w.p.DB.SaveClient(c); err != nil {
			t.Fatalf("client: %v", err)
		}
	}
	start := make(chan struct{})
	errs := make(chan error, len(keys))
	for _, key := range keys {
		go func(key string) {
			c, err := w.p.DB.ClientByConnectKey(key)
			if err != nil {
				errs <- err
				return
			}
			<-start
			errs <- w.register(c, netip.MustParseAddr("203.0.113.30"))
		}(key)
	}
	close(start)
	var won, lost int
	for i := 0; i < len(keys); i++ {
		switch err := <-errs; {
		case err == nil:
			won++
		case errors.Is(err, errAddressTaken):
			lost++
		default:
			t.Fatalf("unexpected answer: %v", err)
		}
	}
	if won != 1 || lost != len(keys)-1 {
		t.Fatalf("%d registrations won, %d were refused", won, lost)
	}
	clients, err := w.p.DB.Clients()
	if err != nil {
		t.Fatalf("clients: %v", err)
	}
	owners := 0
	for _, c := range clients {
		if c.ConnectIP == "203.0.113.30" {
			owners++
		}
	}
	if owners != 1 {
		t.Fatalf("%d clients hold the address", owners)
	}
}

func TestConnectRegisterLimitsWrongKeys(t *testing.T) {
	w := testWeb(t)
	call := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/connect", strings.NewReader(`{"key":"wrong"}`))
		r.Header.Set("X-DNS-UI", "1")
		r.RemoteAddr = "203.0.113.9:1234"
		rw := httptest.NewRecorder()
		w.connectRegister(rw, r)
		return rw
	}
	if rw := call(); rw.Code != http.StatusNotFound {
		t.Fatalf("with the page off: %d %s", rw.Code, rw.Body.String())
	}
	g := config.DefaultGeneral()
	g.Whitelist, g.Connect = true, true
	if err := w.p.DB.PutJSON(config.KeyGeneral, g); err != nil {
		t.Fatalf("save: %v", err)
	}
	for i := 0; i < maxTries; i++ {
		if rw := call(); rw.Code != http.StatusBadRequest {
			t.Fatalf("wrong key %d: %d %s", i+1, rw.Code, rw.Body.String())
		}
	}
	if rw := call(); rw.Code != http.StatusTooManyRequests {
		t.Fatalf("after the tries: %d %s", rw.Code, rw.Body.String())
	}
}
