package panel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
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

func doReq(h http.Handler, method, target, remoteAddr string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, target, &buf)
	r.RemoteAddr = remoteAddr
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	return rw
}

func TestClientAuthLifecycleCookieAndStaticPreservation(t *testing.T) {
	p, w := newTestPanelWeb(t)
	// Alice starts with an admin-assigned static CIDR that self-registration must never overwrite.
	c := &store.Client{Name: "Alice", Enabled: true, IPs: []string{"10.20.30.0/24"}, AllGroups: true, AuthMaxIPs: 2, Reset: "month"}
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
	if u := w.clientAuthURL(nil, tok); !strings.Contains(u, "#t="+tok) {
		t.Fatalf("expected fragment URL (#t=...), got %q", u)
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

	// 2. Enroll with token once -> receives HttpOnly session cookie
	rw := doReq(h, "POST", "/api/status", "198.51.100.10:1234", map[string]string{"token": tok})
	if rw.Code != 200 {
		t.Fatalf("status got %d: %s", rw.Code, rw.Body.String())
	}
	var sessCookie *http.Cookie
	for _, ck := range rw.Result().Cookies() {
		if ck.Name == clientAuthCookie {
			sessCookie = ck
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly {
		t.Fatalf("expected HttpOnly %s cookie on enrollment", clientAuthCookie)
	}
	var st map[string]any
	_ = json.Unmarshal(rw.Body.Bytes(), &st)
	if st["authorized"] != false || st["detected_ip"] != "198.51.100.10" {
		t.Fatalf("unexpected status: %+v", st)
	}

	// 3. Subsequent calls work with cookie alone (no token in body) and preserve static CIDR during FIFO rotation
	ca := config.LoadClientAuth(p.DB)
	ca.CooldownSec = 0
	_ = p.DB.PutJSON(config.KeyClientAuth, ca)

	for _, ip := range []string{"198.51.100.10:1111", "198.51.100.11:1111", "198.51.100.12:1111"} {
		rw = doReq(h, "POST", "/api/register", ip, map[string]string{}, sessCookie)
		if rw.Code != 200 {
			t.Fatalf("register %s with cookie got %d: %s", ip, rw.Code, rw.Body.String())
		}
	}
	got, _ := p.DB.Client(c.ID)
	wantIPs := []string{"10.20.30.0/24", "198.51.100.11", "198.51.100.12"}
	if len(got.IPs) != len(wantIPs) || got.IPs[0] != wantIPs[0] || got.IPs[1] != wantIPs[1] || got.IPs[2] != wantIPs[2] {
		t.Fatalf("expected static CIDR preserved + FIFO dynamic IPs %v, got %v", wantIPs, got.IPs)
	}

	// 4. Cannot remove admin-assigned static IP via self-service portal
	rw = doReq(h, "POST", "/api/remove", "198.51.100.12:1111", map[string]string{"ip": "10.20.30.0/24"}, sessCookie)
	if rw.Code != 403 {
		t.Fatalf("expected 403 removing static IP, got %d: %s", rw.Code, rw.Body.String())
	}

	// 5. Conflict with another client's IP
	rw = doReq(h, "POST", "/api/register", "203.0.113.99:1111", map[string]string{}, sessCookie)
	if rw.Code != 409 {
		t.Fatalf("expected 409 conflict on Bob's IP, got %d: %s", rw.Code, rw.Body.String())
	}

	// 6. Cooldown enforcement
	ca.CooldownSec = 60
	_ = p.DB.PutJSON(config.KeyClientAuth, ca)
	rw = doReq(h, "POST", "/api/register", "198.51.100.55:1111", map[string]string{}, sessCookie)
	if rw.Code != 429 {
		t.Fatalf("expected 429 cooldown, got %d: %s", rw.Code, rw.Body.String())
	}

	// 7. Remove dynamic IP works
	rw = doReq(h, "POST", "/api/remove", "198.51.100.12:1111", map[string]string{"ip": "198.51.100.11"}, sessCookie)
	if rw.Code != 200 {
		t.Fatalf("remove got %d: %s", rw.Code, rw.Body.String())
	}
	got, _ = p.DB.Client(c.ID)
	if len(got.IPs) != 2 || got.IPs[0] != "10.20.30.0/24" || got.IPs[1] != "198.51.100.12" {
		t.Fatalf("expected [10.20.30.0/24 198.51.100.12], got %v", got.IPs)
	}

	// 8. Expired client is refused
	got.Expires = time.Now().Add(-48 * time.Hour).Format("2006-01-02")
	_ = p.DB.SaveClient(got)
	rw = doReq(h, "POST", "/api/register", "198.51.100.13:1111", map[string]string{}, sessCookie)
	if rw.Code != 403 {
		t.Fatalf("expected 403 for expired client, got %d", rw.Code)
	}

	// 9. Revoking token immediately invalidates the enrolled browser cookie too
	if err := p.DB.RevokeClientAuthToken(c.ID); err != nil {
		t.Fatalf("RevokeClientAuthToken: %v", err)
	}
	rw = doReq(h, "POST", "/api/status", "198.51.100.12:1111", map[string]string{}, sessCookie)
	if rw.Code != 401 {
		t.Fatalf("expected 401 after token revoke, got %d", rw.Code)
	}

	// 10. Brute-force token rate limit
	for i := 0; i < maxTries+2; i++ {
		rw = doReq(h, "POST", "/api/status", "203.0.113.50:2222", map[string]string{"token": tok})
	}
	if rw.Code != 429 {
		t.Fatalf("expected 429 after repeated bad tokens, got %d", rw.Code)
	}
}
