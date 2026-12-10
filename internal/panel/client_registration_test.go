package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/dnssrv"
	"github.com/Sir-MmD/dns-ui/internal/geo"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestClientRegistration(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "dns-ui.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	gen := config.DefaultGeneral()
	gen.Whitelist = true
	if err := db.PutJSON("general", gen); err != nil {
		t.Fatal(err)
	}

	// Provide a minimal geosite category so rebuilding the policy needs no bundled data.
	geoDir := t.TempDir()
	entry := protowire.AppendString(protowire.AppendTag(nil, 1, protowire.BytesType), "test")
	site := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), entry)
	if err := os.WriteFile(filepath.Join(geoDir, "geosite.dat"), site, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(geoDir, "version.txt"), []byte(geo.BundledVersion()), 0o600); err != nil {
		t.Fatal(err)
	}
	geoStore, err := geo.Open(geoDir, false)
	if err != nil {
		t.Fatal(err)
	}
	p := &Panel{DB: db, Log: slog.New(slog.DiscardHandler), Geo: geoStore}
	p.DNS = dnssrv.New(p.Log, nil, nil, nil, nil)
	p.usage = newUsageTracker(p)
	p.nodes = newNodeManager(p)
	w := &webServer{p: p, base: "/admin/", registrationEnabled: true}
	mux := http.NewServeMux()
	mux.Handle(w.base, http.StripPrefix("/admin", w.app()))
	mux.Handle(registrationPath, http.StripPrefix(strings.TrimSuffix(registrationPath, "/"), w.registration()))

	const manualIP = "198.51.100.11"
	const oldPeer = "203.0.113.12"
	const newPeer = "2001:db8::1"
	client := &store.Client{Name: "Invite recipient", Enabled: true, IPs: []string{manualIP}, Groups: []int64{7}, LimitGB: 1, SpeedMbps: 2, UsedBytes: 1e9}
	reserved := &store.Client{Name: "Existing client", Enabled: true, IPs: []string{"192.0.2.0/24"}}
	for _, c := range []*store.Client{client, reserved} {
		if err := db.SaveClient(c); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.SetAdmin("admin", "registration test password"); err != nil {
		t.Fatal(err)
	}
	admin, err := db.FirstAdmin()
	if err != nil {
		t.Fatal(err)
	}
	session, err := db.NewSession(admin.ID, "203.0.113.1", 3600)
	if err != nil {
		t.Fatal(err)
	}
	adminCookie := &http.Cookie{Name: sessionCookie, Value: session}
	const host = "panel.example.test:2053"
	adminURL := fmt.Sprintf("https://%s/admin/api/v1/clients/%d/registration", host, client.ID)
	publicURL := "https://" + host + registrationPath + "registration"
	request := func(method, path, peer, body string, csrf bool, cookie *http.Cookie, status int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = peer
		r.Header.Set("X-Forwarded-For", "198.51.100.99")
		r.Header.Set("Forwarded", "for=198.51.100.99")
		if csrf {
			r.Header.Set("X-DNS-UI", "1")
		}
		if cookie != nil {
			r.AddCookie(cookie)
		}
		out := httptest.NewRecorder()
		mux.ServeHTTP(out, r)
		if out.Code != status {
			t.Fatalf("%s %s: got status %d, want %d: %s", method, path, out.Code, status, out.Body)
		}
		return out
	}

	request(http.MethodPost, adminURL, "203.0.113.1:1234", "", true, nil, http.StatusUnauthorized)
	w.registrationEnabled = false
	request(http.MethodPost, adminURL, "203.0.113.1:1234", "", true, adminCookie, http.StatusConflict)
	w.registrationEnabled = true
	out := request(http.MethodPost, adminURL, "203.0.113.1:1234", "", true, adminCookie, http.StatusOK)
	var issued struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(out.Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	link, err := url.Parse(issued.URL)
	if err != nil || link.Scheme != "https" || link.Host != host || link.Path != registrationPath || !validRegistrationSecret(link.Fragment) || link.RawQuery != "" {
		t.Fatalf("unexpected registration link %q: %v", issued.URL, err)
	}
	var inviteHash string
	if err := db.R.QueryRow(`SELECT registration_invite_hash FROM clients WHERE id=?`, client.ID).Scan(&inviteHash); err != nil || inviteHash != store.Hash(link.Fragment) {
		t.Fatalf("invite must be stored as its digest: %v", err)
	}
	inviteBody := fmt.Sprintf(`{"invite":%q}`, link.Fragment)

	request(http.MethodPost, strings.Replace(publicURL, "https:", "http:", 1), oldPeer+":1234", inviteBody, true, nil, http.StatusForbidden)
	request(http.MethodPost, publicURL, "10.0.0.1:1234", inviteBody, true, nil, http.StatusBadRequest)
	request(http.MethodPost, publicURL, oldPeer+":1234", inviteBody, false, nil, http.StatusForbidden)
	request(http.MethodPost, publicURL, oldPeer+":1234", `{"ip":"198.51.100.99"}`, true, nil, http.StatusBadRequest)
	request(http.MethodPost, publicURL, oldPeer+":1234", `{}`, true, nil, http.StatusUnauthorized)
	request(http.MethodPost, publicURL, "192.0.2.90:1234", inviteBody, true, nil, http.StatusConflict)
	otherInvite := store.RandomString(32)
	otherInviteBody := fmt.Sprintf(`{"invite":%q}`, otherInvite)
	if err := p.DB.SetClientInvite(reserved.ID, otherInvite, time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	request(http.MethodPost, publicURL, oldPeer+":1234", otherInviteBody, true, nil, http.StatusUnauthorized)
	if err := p.DB.SetClientInvite(reserved.ID, otherInvite, time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	reserved.Enabled = false
	if err := db.SaveClient(reserved); err != nil {
		t.Fatal(err)
	}
	request(http.MethodPost, publicURL, oldPeer+":1234", otherInviteBody, true, nil, http.StatusUnauthorized)
	reserved.Enabled, reserved.Expires = true, "2000-01-01"
	if err := db.SaveClient(reserved); err != nil {
		t.Fatal(err)
	}
	request(http.MethodPost, publicURL, oldPeer+":1234", otherInviteBody, true, nil, http.StatusUnauthorized)

	out = request(http.MethodPost, publicURL, oldPeer+":1234", inviteBody, true, nil, http.StatusOK)
	cookies := out.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != registrationCookie || cookies[0].Path != registrationPath || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected registration cookie: %v", cookies)
	}
	if out.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("registration response must be non-cacheable")
	}
	var keyHash string
	if err := db.R.QueryRow(`SELECT registration_key_hash FROM clients WHERE id=?`, client.ID).Scan(&keyHash); err != nil || keyHash != store.Hash(cookies[0].Value) {
		t.Fatalf("browser key must be stored as its digest: %v", err)
	}
	assertPolicy := func(ip string, allowed bool) {
		t.Helper()
		rule, ok := p.DNS.Policy().Client(netip.MustParseAddr(ip))
		if ok != allowed || (allowed && (rule == nil || rule.ID != client.ID || !rule.Allows(7) || rule.Allows(8))) {
			t.Fatalf("unexpected DNS policy for %s: %+v, allowed %t", ip, rule, ok)
		}
	}
	assertPolicy(oldPeer, true)
	assertPolicy("198.51.100.99", false)
	request(http.MethodPost, publicURL, oldPeer+":1234", inviteBody, true, nil, http.StatusUnauthorized)
	p.usage.add(map[string]int64{oldPeer: 79})

	request(http.MethodPost, publicURL, "["+newPeer+"]:1234", `{}`, true, cookies[0], http.StatusOK)
	assertPolicy(oldPeer, false)
	assertPolicy(newPeer, true)
	assertPolicy(manualIP, true)
	reserved.IPs = []string{"2001:db8::/32"}
	var conflict *store.ClientIPConflict
	if err := db.SaveClient(reserved); !errors.As(err, &conflict) {
		t.Fatalf("administrative edits must not overlap a registered address: %v", err)
	}
	p.usage.add(map[string]int64{newPeer: 123})
	p.usage.flush()
	updated, err := db.Client(client.ID)
	if err != nil || updated.UsedBytes != client.UsedBytes+79+123 {
		t.Fatalf("registered IP usage did not follow the client across the address change: %+v, %v", updated, err)
	}
	s, err := p.snapshot()
	if err != nil {
		t.Fatal(err)
	}
	throttled := false
	for _, throttle := range p.usage.compute(s) {
		throttled = throttled || throttle.CIDR == newPeer && throttle.Bps == 250000
	}
	if !throttled {
		t.Fatal("registered IP did not inherit the client's speed limit")
	}

	request(http.MethodDelete, adminURL, "203.0.113.1:1234", "", true, adminCookie, http.StatusOK)
	assertPolicy(newPeer, false)
	assertPolicy(manualIP, true)
	request(http.MethodPost, publicURL, "["+newPeer+"]:1234", `{}`, true, cookies[0], http.StatusUnauthorized)
}
