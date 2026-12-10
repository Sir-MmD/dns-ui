package panel

import (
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

func TestConnectRegisterLimitsWrongKeys(t *testing.T) {
	w := testWeb(t)
	call := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/connect", strings.NewReader(`{"key":"wrong"}`))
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
