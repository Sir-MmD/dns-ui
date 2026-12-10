package panel

import (
	"bytes"
	"crypto/tls"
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

func doReq(h http.Handler, method, target, remoteAddr string, tlsOn, withCSRFHeader bool, headers map[string]string, body any, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	r := httptest.NewRequest(method, target, &buf)
	r.RemoteAddr = remoteAddr
	if tlsOn {
		r.TLS = &tls.ConnectionState{}
	}
	if withCSRFHeader {
		r.Header.Set("X-DNS-UI", "1")
	}
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	for _, c := range cookies {
		r.AddCookie(c)
	}
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, r)
	return rw
}

func TestClientAuthSecurityAndLifecycle(t *testing.T) {
	p, w := newTestPanelWeb(t)
	w.tls = true
	// Alice starts with an admin-assigned static CIDR that self-registration must never overwrite.
	c := &store.Client{Name: "Alice", Enabled: true, IPs: []string{"10.20.30.0/24"}, AllGroups: true, AuthMaxIPs: 2, Reset: "month"}
	if err := p.DB.SaveClient(c); err != nil {
		t.Fatalf("SaveClient: %v", err)
	}
	// Bob owns a /24 CIDR so registering any IP inside 203.0.113.0/24 by Alice must conflict (409).
	c2 := &store.Client{Name: "Bob", Enabled: true, IPs: []string{"203.0.113.0/24"}, AllGroups: true, Reset: "month"}
	if err := p.DB.SaveClient(c2); err != nil {
		t.Fatalf("SaveClient 2: %v", err)
	}

	tok, last4, exp, err := p.DB.SetClientAuthToken(c.ID)
	if err != nil || len(last4) != 4 || exp <= time.Now().Unix() {
		t.Fatalf("SetClientAuthToken failed: err=%v last4=%q exp=%d", err, last4, exp)
	}
	if u := w.clientAuthURL(nil, tok); !strings.Contains(u, "#t="+tok) || !strings.HasPrefix(u, "https://") {
		t.Fatalf("expected HTTPS fragment URL (#t=...), got %q", u)
	}

	h := w.clientAuthHandler()

	// 1. Whitelist off -> 403
	if rw := doReq(h, "POST", "/api/status", "198.51.100.10:1234", true, true, nil, map[string]string{"token": tok}); rw.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when whitelist is off, got %d", rw.Code)
	}
	gen := config.LoadGeneral(p.DB)
	gen.Whitelist = true
	_ = p.DB.PutJSON(config.KeyGeneral, gen)

	// 2. Plain HTTP rejected (403) when RequireHTTPS is true (default)
	if rw := doReq(h, "POST", "/api/status", "198.51.100.10:1234", false, true, nil, map[string]string{"token": tok}); rw.Code != http.StatusForbidden {
		t.Fatalf("expected 403 over plain HTTP, got %d", rw.Code)
	}

	// 3. Missing X-DNS-UI: 1 header rejected (403)
	if rw := doReq(h, "POST", "/api/status", "198.51.100.10:1234", true, false, nil, map[string]string{"token": tok}); rw.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without X-DNS-UI header, got %d", rw.Code)
	}

	// 4. Cross-site POST rejected by CrossOriginProtection (403)
	if rw := doReq(h, "POST", "/api/status", "198.51.100.10:1234", true, true, map[string]string{"Sec-Fetch-Site": "cross-site"}, map[string]string{"token": tok}); rw.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site POST, got %d", rw.Code)
	}

	// 5. Portal page + CSP/security headers, manifest, and SW work
	if rw := doReq(h, "GET", "/", "198.51.100.10:1234", true, false, nil, nil); rw.Code != 200 || rw.Header().Get("Content-Security-Policy") == "" {
		t.Fatalf("GET /: got %d", rw.Code)
	}
	if rw := doReq(h, "GET", "/manifest.webmanifest", "198.51.100.10:1234", true, false, nil, nil); rw.Code != 200 {
		t.Fatalf("GET /manifest.webmanifest: got %d", rw.Code)
	}
	if rw := doReq(h, "GET", "/sw.js", "198.51.100.10:1234", true, false, nil, nil); rw.Code != 200 {
		t.Fatalf("GET /sw.js: got %d", rw.Code)
	}

	// 6. Redeem one-time invite once -> receives HttpOnly, SameSite=Strict, Secure session cookie
	rw := doReq(h, "POST", "/api/status", "198.51.100.10:1234", true, true, nil, map[string]string{"token": tok})
	if rw.Code != 200 {
		t.Fatalf("invite redeem got %d: %s", rw.Code, rw.Body.String())
	}
	var sessCookie *http.Cookie
	for _, ck := range rw.Result().Cookies() {
		if ck.Name == clientAuthCookie {
			sessCookie = ck
		}
	}
	if sessCookie == nil || !sessCookie.HttpOnly || !sessCookie.Secure || sessCookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("expected HttpOnly Secure SameSite=Strict cookie, got %+v", sessCookie)
	}

	// 7. Reusing the same one-time invite token MUST fail (401)
	if reuseRW := doReq(h, "POST", "/api/status", "198.51.100.10:1234", true, true, nil, map[string]string{"token": tok}); reuseRW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on reused one-time invite token, got %d", reuseRW.Code)
	}

	// 8. Expired invite is refused (401)
	tok2, _, _, _ := p.DB.SetClientAuthToken(c.ID)
	_, _ = p.DB.W.Exec(`UPDATE clients SET auth_token_expires=1 WHERE id=?`, c.ID)
	if expRW := doReq(h, "POST", "/api/status", "198.51.100.10:1234", true, true, nil, map[string]string{"token": tok2}); expRW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on expired invite token, got %d", expRW.Code)
	}

	// 9. Loopback / private peer is refused (400) for auto-detected registration
	if privRW := doReq(h, "POST", "/api/register", "127.0.0.1:4444", true, true, nil, map[string]string{}, sessCookie); privRW.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when peer IP is loopback, got %d: %s", privRW.Code, privRW.Body.String())
	}

	// 10. TrustProxy security: untrusted public peer spoofing X-Forwarded-For is ignored;
	// loopback proxy peer uses rightmost public IP in X-Forwarded-For + X-Forwarded-Proto: https
	ca := config.LoadClientAuth(p.DB)
	ca.CooldownSec = 0
	ca.TrustProxy = true
	_ = p.DB.PutJSON(config.KeyClientAuth, ca)

	spoofRW := doReq(h, "POST", "/api/register", "198.51.100.25:1234", true, true,
		map[string]string{"X-Forwarded-For": "8.8.8.8"}, map[string]string{}, sessCookie)
	if spoofRW.Code != 200 {
		t.Fatalf("register from public peer got %d: %s", spoofRW.Code, spoofRW.Body.String())
	}
	got, _ := p.DB.Client(c.ID)
	if len(got.IPs) != 2 || got.IPs[1] != "198.51.100.25" {
		t.Fatalf("expected spoofed XFF ignored and 198.51.100.25 registered, got %v", got.IPs)
	}

	proxyRW := doReq(h, "POST", "/api/register", "127.0.0.1:8080", false, true,
		map[string]string{"X-Forwarded-Proto": "https", "X-Forwarded-For": "1.1.1.1, 198.51.100.26, 10.0.0.2"},
		map[string]string{}, sessCookie)
	if proxyRW.Code != 200 {
		t.Fatalf("proxied register from loopback got %d: %s", proxyRW.Code, proxyRW.Body.String())
	}

	// 11. FIFO rotation preserves static CIDR
	if rotRW := doReq(h, "POST", "/api/register", "198.51.100.27:1111", true, true, nil, map[string]string{}, sessCookie); rotRW.Code != 200 {
		t.Fatalf("rotation register got %d: %s", rotRW.Code, rotRW.Body.String())
	}
	got, _ = p.DB.Client(c.ID)
	wantIPs := []string{"10.20.30.0/24", "198.51.100.26", "198.51.100.27"}
	if len(got.IPs) != len(wantIPs) || got.IPs[0] != wantIPs[0] || got.IPs[1] != wantIPs[1] || got.IPs[2] != wantIPs[2] {
		t.Fatalf("expected static CIDR preserved + FIFO dynamic IPs %v, got %v", wantIPs, got.IPs)
	}

	// 12. Cannot remove admin-assigned static CIDR (403)
	if rmStat := doReq(h, "POST", "/api/remove", "198.51.100.27:1111", true, true, nil, map[string]string{"ip": "10.20.30.0/24"}, sessCookie); rmStat.Code != http.StatusForbidden {
		t.Fatalf("expected 403 removing static CIDR, got %d: %s", rmStat.Code, rmStat.Body.String())
	}

	// 13. CIDR overlap conflict with Bob's 203.0.113.0/24 -> 409 Conflict
	if confRW := doReq(h, "POST", "/api/register", "203.0.113.50:1111", true, true, nil, map[string]string{}, sessCookie); confRW.Code != http.StatusConflict {
		t.Fatalf("expected 409 CIDR overlap conflict with Bob, got %d: %s", confRW.Code, confRW.Body.String())
	}

	// 14. Cooldown enforcement (429)
	ca.CooldownSec = 60
	_ = p.DB.PutJSON(config.KeyClientAuth, ca)
	if coolRW := doReq(h, "POST", "/api/register", "198.51.100.55:1111", true, true, nil, map[string]string{}, sessCookie); coolRW.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 cooldown, got %d: %s", coolRW.Code, coolRW.Body.String())
	}

	// 15. Expired client refused (403)
	got.Expires = time.Now().Add(-48 * time.Hour).Format("2006-01-02")
	_ = p.DB.SaveClient(got)
	if expCliRW := doReq(h, "POST", "/api/register", "198.51.100.56:1111", true, true, nil, map[string]string{}, sessCookie); expCliRW.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for expired client, got %d", expCliRW.Code)
	}

	// 16. Revoke invalidates cookie session AND strips dynamic auth_ips while keeping static CIDR
	if err := p.DB.RevokeClientAuthToken(c.ID); err != nil {
		t.Fatalf("RevokeClientAuthToken: %v", err)
	}
	if revRW := doReq(h, "POST", "/api/status", "198.51.100.27:1111", true, true, nil, map[string]string{}, sessCookie); revRW.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoke, got %d", revRW.Code)
	}
	got, _ = p.DB.Client(c.ID)
	if len(got.IPs) != 1 || got.IPs[0] != "10.20.30.0/24" || len(got.AuthIPs) != 0 {
		t.Fatalf("expected revoke to clear auth_ips and preserve static CIDR, got ips=%v auth_ips=%v", got.IPs, got.AuthIPs)
	}

	// 17. Brute-force invite rate limit -> 429
	var bfRW *httptest.ResponseRecorder
	for i := 0; i < maxTries+2; i++ {
		bfRW = doReq(h, "POST", "/api/status", "203.0.113.50:2222", true, true, nil, map[string]string{"token": tok})
	}
	if bfRW.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after repeated bad tokens, got %d", bfRW.Code)
	}
}
