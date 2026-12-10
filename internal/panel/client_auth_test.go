package panel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func newTestPanelWeb(t *testing.T) (*Panel, *webServer) {
	t.Helper()
	p, err := Open(t.TempDir())
	if err != nil {
		t.Fatalf("Open panel: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	if err := p.DB.SetAdmin("admin", "password123"); err != nil {
		t.Fatalf("SetAdmin: %v", err)
	}
	if err := p.DB.SaveNode(&store.Node{Name: "This server", Local: true, Enabled: true, Addr: "198.51.100.1", L7: true, L4: true, Joined: true}); err != nil {
		t.Fatalf("SaveNode: %v", err)
	}
	p.usage = newUsageTracker(p)
	w := newWebServer(p)
	return p, w
}

func doReq(h http.Handler, method, target, remoteAddr string, body any) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, target, &buf)
	r.RemoteAddr = remoteAddr
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	return rw
}

func TestClientAuthLifecycleAndRotation(t *testing.T) {
	p, w := newTestPanelWeb(t)
	c := &store.Client{Name: "Alice", Enabled: true, AllGroups: true, AuthMaxIPs: 2, Reset: "month"}
	if err := p.DB.SaveClient(c); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	c2 := &store.Client{Name: "Bob", Enabled: true, IPs: []string{"203.0.113.99"}, AllGroups: true, Reset: "month"}
	if err := p.DB.SaveClient(c2); err != nil {
		t.Fatalf("SaveClient 2: %v", err)
	}

	tok, last4, err := p.DB.SetClientAuthToken(c.ID)
	if err != nil || len(last4) != 4 {
		t.Fatalf("SetClientAuthToken failed: %v", err)
	}

	h := w.clientAuthHandler()

	// 1. Portal page & manifest & SW render cleanly
	if rw := doReq(h, "GET", "/", "198.51.100.10:1234", nil); rw.Code != 200 {
		t.Fatalf("GET /: got %d", rw.Code)
	}
	if rw := doReq(h, "GET", "/manifest.webmanifest", "198.51.100.10:1234", nil); rw.Code != 200 {
		t.Fatalf("GET /manifest.webmanifest: got %d", rw.Code)
	}
	if rw := doReq(h, "GET", "/sw.js", "198.51.100.10:1234", nil); rw.Code != 200 {
		t.Fatalf("GET /sw.js: got %d", rw.Code)
	}

	// 2. Status before registration
	rw := doReq(h, "POST", "/api/status", "198.51.100.10:1234", map[string]string{"token": tok})
	if rw.Code != 200 {
		t.Fatalf("status got %d: %s", rw.Code, rw.Body.String())
	}
	var st map[string]any
	_ = json.Unmarshal(rw.Body.Bytes(), &st)
	if st["authorized"] != false || st["detected_ip"] != "198.51.100.10" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// 3. Disable cooldown for rapid test rotation, register 3 IPs and verify FIFO eviction at max=2
	ca := config.LoadClientAuth(p.DB)
	ca.CooldownSec = 0
	_ = p.DB.PutJSON(config.KeyClientAuth, ca)

	for _, ip := range []string{"198.51.100.10:1111", "198.51.100.11:1111", "198.51.100.12:1111"} {
		rw = doReq(h, "POST", "/api/register", ip, map[string]string{"token": tok})
		if rw.Code != 200 {
			t.Fatalf("register %s got %d: %s", ip, rw.Code, rw.Body.String())
		}
	}
	got, _ := p.DB.Client(c.ID)
	if len(got.IPs) != 2 || got.IPs[0] != "198.51.100.11" || got.IPs[1] != "198.51.100.12" {
		t.Fatalf("expected FIFO rotation [198.51.100.11 198.51.100.12], got %v", got.IPs)
	}

	// 4. Conflict with another client's IP
	rw = doReq(h, "POST", "/api/register", "203.0.113.99:1111", map[string]string{"token": tok})
	if rw.Code != 409 {
		t.Fatalf("expected 409 conflict on Bob's IP, got %d: %s", rw.Code, rw.Body.String())
	}

	// 5. Cooldown enforcement
	ca.CooldownSec = 60
	_ = p.DB.PutJSON(config.KeyClientAuth, ca)
	rw = doReq(h, "POST", "/api/register", "198.51.100.55:1111", map[string]string{"token": tok})
	if rw.Code != 429 {
		t.Fatalf("expected 429 cooldown, got %d: %s", rw.Code, rw.Body.String())
	}

	// 6. Remove IP
	rw = doReq(h, "POST", "/api/remove", "198.51.100.12:1111", map[string]string{"token": tok, "ip": "198.51.100.11"})
	if rw.Code != 200 {
		t.Fatalf("remove got %d: %s", rw.Code, rw.Body.String())
	}
	got, _ = p.DB.Client(c.ID)
	if len(got.IPs) != 1 || got.IPs[0] != "198.51.100.12" {
		t.Fatalf("expected [198.51.100.12], got %v", got.IPs)
	}

	// 7. Expired client is refused
	got.Expires = time.Now().Add(-48 * time.Hour).Format("2006-01-02")
	_ = p.DB.SaveClient(got)
	rw = doReq(h, "POST", "/api/register", "198.51.100.13:1111", map[string]string{"token": tok})
	if rw.Code != 403 {
		t.Fatalf("expected 403 for expired client, got %d", rw.Code)
	}

	// 8. Revoke token & brute-force rate limit
	if err := p.DB.RevokeClientAuthToken(c.ID); err != nil {
		t.Fatalf("RevokeClientAuthToken: %v", err)
	}
	for i := 0; i < maxTries+2; i++ {
		rw = doReq(h, "POST", "/api/status", "203.0.113.50:2222", map[string]string{"token": tok})
	}
	if rw.Code != 429 {
		t.Fatalf("expected 429 after repeated bad tokens, got %d", rw.Code)
	}
}
