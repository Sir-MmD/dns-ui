package panel

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	clientAuthCookie     = "dns-ui-cauth"
	clientAuthSessionTTL = 180 * 24 * 3600
)

func authPath(ca config.ClientAuth) string {
	p := strings.TrimSpace(ca.Path)
	if p == "" {
		p = "/auth"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func isTrustedProxyPeer(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsPrivate()
}

func isTrustedHTTPS(r *http.Request, ca config.ClientAuth) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	return ca.TrustProxy && isTrustedProxyPeer(clientIP(r)) && strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func authClientIP(r *http.Request, ca config.ClientAuth) netip.Addr {
	peer := clientIP(r)
	if ca.TrustProxy && isTrustedProxyPeer(peer) {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if a, err := netip.ParseAddr(cf); err == nil {
				return a.Unmap()
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			parts := strings.Split(xff, ",")
			// Walk right-to-left so spoofed leftmost entries added by untrusted callers are ignored.
			for i := len(parts) - 1; i >= 0; i-- {
				a, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
				if err != nil {
					continue
				}
				a = a.Unmap()
				if !a.IsLoopback() && !a.IsPrivate() {
					return a
				}
			}
		}
	}
	return peer
}

func isRegistrableIP(a netip.Addr, allowPrivate bool) bool {
	if !a.IsValid() {
		return false
	}
	a = a.Unmap()
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() {
		return false
	}
	if allowPrivate {
		return true
	}
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

func (w *webServer) clientAuthURL(r *http.Request, token string) string {
	gen := config.LoadGeneral(w.p.DB)
	ca := config.LoadClientAuth(w.p.DB)
	scheme := "http"
	if w.tls || ca.RequireHTTPS || isTrustedHTTPS(r, ca) {
		scheme = "https"
	}
	host := gen.Domain
	if host == "" {
		if r != nil {
			host, _, _ = net.SplitHostPort(r.Host)
			if host == "" {
				host = r.Host
			}
		}
		if host == "" {
			host, _ = PublicAddrs()
		}
	}
	base := fmt.Sprintf("%s://%s%s", scheme, net.JoinHostPort(host, strconv.Itoa(gen.Port)), authPath(ca))
	if token != "" {
		// Use a URL fragment so the enrollment secret is never sent in HTTP requests or proxy logs.
		return base + "#t=" + token
	}
	return base
}

func (w *webServer) clientAuthHandler() http.Handler {
	h := http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if p == "" {
			http.Redirect(rw, r, authPath(config.LoadClientAuth(w.p.DB)), http.StatusFound)
			return
		}
		switch {
		case p == "/" || p == "/index.html":
			w.authPage(rw)
		case p == "/manifest.webmanifest":
			w.authManifest(rw)
		case p == "/sw.js":
			w.authSW(rw)
		case p == "/api/info" && r.Method == http.MethodGet:
			w.clientAuthInfo(rw, r)
		case p == "/api/status" && r.Method == http.MethodPost:
			w.clientAuthStatus(rw, r)
		case p == "/api/register" && r.Method == http.MethodPost:
			w.clientAuthRegister(rw, r)
		case p == "/api/remove" && r.Method == http.MethodPost:
			w.clientAuthRemove(rw, r)
		case p == "/api/logout" && r.Method == http.MethodPost:
			w.clientAuthLogout(rw, r)
		case strings.HasPrefix(p, "/assets/"):
			name := strings.TrimPrefix(p, "/")
			if !allowedAuthAsset(name) {
				http.NotFound(rw, r)
				return
			}
			w.asset(rw, r, name)
		default:
			http.NotFound(rw, r)
		}
	})
	return http.NewCrossOriginProtection().Handler(h)
}

func allowedAuthAsset(name string) bool {
	switch name {
	case "assets/base.css", "assets/app.css", "assets/js/auth.js", "assets/logo.svg", "assets/icon-192.png", "assets/icon-512.png":
		return true
	}
	return strings.HasPrefix(name, "assets/flags/") && !strings.Contains(name, "..")
}

func (w *webServer) authPage(rw http.ResponseWriter) {
	b, err := fs.ReadFile(w.static, "auth.html")
	if err != nil {
		http.Error(rw, "the web panel was not built into this binary (run build.sh)", 500)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; frame-ancestors 'none'")
	rw.Write(b)
}

func (w *webServer) authManifest(rw http.ResponseWriter) {
	ca := config.LoadClientAuth(w.p.DB)
	m := map[string]any{
		"name":             ca.Title,
		"short_name":       "DNS-UI",
		"description":      "Authorize your current IP address for Smart DNS access.",
		"start_url":        "./",
		"scope":            "./",
		"display":          "standalone",
		"background_color": "#0b0e14",
		"theme_color":      "#0b0e14",
		"icons": []map[string]any{
			{"src": "assets/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any maskable"},
			{"src": "assets/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any maskable"},
			{"src": "assets/logo.svg", "sizes": "any", "type": "image/svg+xml"},
		},
	}
	rw.Header().Set("Content-Type", "application/manifest+json; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-cache")
	json.NewEncoder(rw).Encode(m)
}

func (w *webServer) authSW(rw http.ResponseWriter) {
	rw.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-cache")
	rw.Write([]byte(authServiceWorkerJS))
}

const authServiceWorkerJS = `const CACHE = 'dns-ui-auth-v2';
const SHELL = ['./', 'assets/base.css', 'assets/app.css', 'assets/js/auth.js', 'assets/logo.svg', 'assets/icon-192.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.keys().then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (e.request.method !== 'GET' || url.pathname.includes('/api/')) return;
  e.respondWith(
    fetch(e.request).then(res => {
      if (res.ok) {
        const copy = res.clone();
        caches.open(CACHE).then(c => c.put(e.request, copy));
      }
      return res;
    }).catch(() => caches.match(e.request))
  );
});
`

func (w *webServer) requirePortalGuards(rw http.ResponseWriter, r *http.Request, ca config.ClientAuth) bool {
	rw.Header().Set("Cache-Control", "no-store")
	if !ca.Enabled {
		writeErr(rw, http.StatusForbidden, "client self-registration is disabled")
		return false
	}
	if !config.LoadGeneral(w.p.DB).Whitelist {
		writeErr(rw, http.StatusForbidden, "IP registration is unavailable while whitelist mode is off")
		return false
	}
	if ca.RequireHTTPS && !isTrustedHTTPS(r, ca) {
		writeErr(rw, http.StatusForbidden, "HTTPS is required for client IP registration")
		return false
	}
	if r.Method != http.MethodGet && r.Header.Get("X-DNS-UI") != "1" {
		writeErr(rw, http.StatusForbidden, "missing request header")
		return false
	}
	return true
}

func (w *webServer) setClientAuthCookie(rw http.ResponseWriter, r *http.Request, ca config.ClientAuth, sess string) {
	http.SetCookie(rw, &http.Cookie{
		Name:     clientAuthCookie,
		Value:    sess,
		Path:     authPath(ca),
		HttpOnly: true,
		Secure:   w.tls || isTrustedHTTPS(r, ca),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   clientAuthSessionTTL,
	})
}

func (w *webServer) resolveAuthClient(rw http.ResponseWriter, r *http.Request, token string) (*store.Client, netip.Addr, config.ClientAuth, bool) {
	ca := config.LoadClientAuth(w.p.DB)
	ip := authClientIP(r, ca)
	if !w.requirePortalGuards(rw, r, ca) {
		return nil, ip, ca, false
	}
	token = strings.TrimSpace(token)
	if token != "" {
		key := "cauth|" + tryKey(ip)
		attempt, allowed := w.try(key)
		if !allowed {
			writeErr(rw, http.StatusTooManyRequests, "too many attempts, try again in 15 minutes")
			return nil, ip, ca, false
		}
		c, sess, err := w.p.DB.RedeemClientAuthInvite(r.Context(), token, clientAuthSessionTTL)
		if err != nil {
			w.tryFailed(key, attempt)
			writeErr(rw, http.StatusUnauthorized, "invalid, used, or expired invite link")
			return nil, ip, ca, false
		}
		w.tryOK(key)
		w.setClientAuthCookie(rw, r, ca, sess)
		return c, ip, ca, true
	}

	cookie, err := r.Cookie(clientAuthCookie)
	if err != nil || cookie.Value == "" {
		writeErr(rw, http.StatusUnauthorized, "sign in with your access link")
		return nil, ip, ca, false
	}
	c, err := w.p.DB.ClientByAuthSession(cookie.Value)
	if err != nil {
		http.SetCookie(rw, &http.Cookie{Name: clientAuthCookie, Value: "", Path: authPath(ca), MaxAge: -1, HttpOnly: true, Secure: w.tls || isTrustedHTTPS(r, ca), SameSite: http.SameSiteStrictMode})
		writeErr(rw, http.StatusUnauthorized, "session expired or revoked")
		return nil, ip, ca, false
	}
	return c, ip, ca, true
}

func (w *webServer) buildAuthStatus(c *store.Client, ip netip.Addr, ca config.ClientAuth, changed bool) map[string]any {
	cv := w.clientView(c)
	_, authIPs := store.SplitClientIPs(c)
	authorized := false
	if ip.IsValid() {
		for _, s := range c.IPs {
			if p, err := netip.ParsePrefix(s); err == nil {
				if p.Contains(ip) {
					authorized = true
					break
				}
			} else if a, err := netip.ParseAddr(s); err == nil && a.Unmap() == ip {
				authorized = true
				break
			}
		}
	}

	gen := config.LoadGeneral(w.p.DB)
	dcfg := config.LoadDNS(w.p.DB)
	dnsIP := strings.TrimSpace(ca.DNSServerIP)
	var ipv6 string
	if local, err := w.p.DB.LocalNode(); err == nil {
		if dnsIP == "" {
			dnsIP = local.Addr
		}
		ipv6 = local.Addr6
	}
	if dnsIP == "" {
		dnsIP, _ = PublicAddrs()
	}
	var dohURL, dotHost string
	host := gen.Domain
	if host == "" {
		host = dnsIP
	}
	if host != "" {
		for _, l := range dcfg.Listeners {
			if !l.Enabled {
				continue
			}
			if l.Proto == "doh" && w.tls {
				port := l.Port
				if port == 0 {
					port = gen.Port
				}
				if port == 443 {
					dohURL = "https://" + host + dohPath(&l)
				} else {
					dohURL = fmt.Sprintf("https://%s:%d%s", host, port, dohPath(&l))
				}
			}
			if l.Proto == "dot" && w.tls {
				if l.Port == 853 {
					dotHost = host
				} else {
					dotHost = fmt.Sprintf("%s:%d", host, l.Port)
				}
			}
		}
	}

	return map[string]any{
		"name":            c.Name,
		"enabled":         c.Enabled,
		"blocked":         cv.Blocked,
		"throttled":       cv.Throttled,
		"ips":             c.IPs,
		"auth_ips":        authIPs,
		"ccs":             cv.CCs,
		"max_ips":         c.AuthMaxIPs,
		"authorized":      authorized,
		"changed":         changed,
		"detected_ip":     ip.String(),
		"detected_cc":     w.p.Country(ip),
		"used_bytes":      c.UsedBytes,
		"limit_gb":        c.LimitGB,
		"expires":         c.Expires,
		"reset":           c.Reset,
		"allow_manual_ip": ca.AllowManualIP,
		"whitelist":       gen.Whitelist,
		"dns": map[string]any{
			"ipv4": dnsIP,
			"ipv6": ipv6,
			"doh":  dohURL,
			"dot":  dotHost,
		},
	}
}

func (w *webServer) clientAuthInfo(rw http.ResponseWriter, r *http.Request) {
	ca := config.LoadClientAuth(w.p.DB)
	rw.Header().Set("Cache-Control", "no-store")
	if !ca.Enabled {
		writeJSON(rw, map[string]any{"enabled": false})
		return
	}
	ip := authClientIP(r, ca)
	gen := config.LoadGeneral(w.p.DB)
	writeJSON(rw, map[string]any{
		"enabled":         true,
		"title":           ca.Title,
		"detected_ip":     ip.String(),
		"detected_cc":     w.p.Country(ip),
		"allow_manual_ip": ca.AllowManualIP,
		"whitelist":       gen.Whitelist,
		"require_https":   ca.RequireHTTPS,
	})
}

func (w *webServer) clientAuthStatus(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	c, ip, ca, ok := w.resolveAuthClient(rw, r, in.Token)
	if !ok {
		return
	}
	writeJSON(rw, w.buildAuthStatus(c, ip, ca, false))
}

func (w *webServer) clientAuthLogout(rw http.ResponseWriter, r *http.Request) {
	ca := config.LoadClientAuth(w.p.DB)
	if !w.requirePortalGuards(rw, r, ca) {
		return
	}
	if cookie, err := r.Cookie(clientAuthCookie); err == nil {
		w.p.DB.DeleteClientAuthSession(cookie.Value)
	}
	http.SetCookie(rw, &http.Cookie{Name: clientAuthCookie, Value: "", Path: authPath(ca), MaxAge: -1, HttpOnly: true, Secure: w.tls || isTrustedHTTPS(r, ca), SameSite: http.SameSiteStrictMode})
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) clientAuthRegister(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
		IP    string `json:"ip"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	c, detectedIP, ca, ok := w.resolveAuthClient(rw, r, in.Token)
	if !ok {
		return
	}
	if !c.Enabled || clientBlocked(c) {
		writeErr(rw, http.StatusForbidden, "this client account is disabled, expired, or over its data limit")
		return
	}
	target := detectedIP
	manualEntered := false
	if manual := strings.TrimSpace(in.IP); manual != "" {
		if !ca.AllowManualIP {
			writeErr(rw, http.StatusForbidden, "manual IP entry is disabled")
			return
		}
		a, err := netip.ParseAddr(manual)
		if err != nil {
			writeErr(rw, http.StatusBadRequest, "enter a valid IP address")
			return
		}
		target = a.Unmap()
		manualEntered = true
	}
	if !isRegistrableIP(target, manualEntered) {
		writeErr(rw, http.StatusBadRequest, "connect directly from a valid public IP address to register")
		return
	}

	updated, changed, err := w.p.DB.RegisterClientAuthIP(r.Context(), c.ID, target, ca.CooldownSec, clientBlocked)
	if err != nil {
		var conflict *store.ClientIPConflict
		switch {
		case errors.Is(err, store.ErrClientBlocked):
			writeErr(rw, http.StatusForbidden, "this client account is disabled, expired, or over its data limit")
		case errors.Is(err, store.ErrClientAuthCooldown):
			writeErr(rw, http.StatusTooManyRequests, fmt.Sprintf("wait %d seconds before updating your IP again", ca.CooldownSec))
		case errors.As(err, &conflict):
			writeErr(rw, http.StatusConflict, "this IP address is already assigned to another client")
		default:
			writeErr(rw, http.StatusInternalServerError, err.Error())
		}
		return
	}
	if changed {
		w.p.Rebuild()
		w.audit(r, "change", "Client IP authorized", updated.Name+": "+target.String(), "ok")
	}
	writeJSON(rw, w.buildAuthStatus(updated, detectedIP, ca, changed))
}

func (w *webServer) clientAuthRemove(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
		IP    string `json:"ip"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	c, detectedIP, ca, ok := w.resolveAuthClient(rw, r, in.Token)
	if !ok {
		return
	}
	target := strings.TrimSpace(in.IP)
	if target == "" {
		writeErr(rw, http.StatusBadRequest, "enter an IP to remove")
		return
	}
	updated, err := w.p.DB.RemoveClientAuthIP(r.Context(), c.ID, target)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrStaticIPProtected):
			writeErr(rw, http.StatusForbidden, "administrator-assigned IPs cannot be removed here")
		case errors.Is(err, store.ErrNotFound):
			writeErr(rw, http.StatusNotFound, "IP not found on this client")
		default:
			writeErr(rw, http.StatusInternalServerError, err.Error())
		}
		return
	}
	w.p.Rebuild()
	w.audit(r, "change", "Client IP removed", updated.Name+": "+target, "ok")
	writeJSON(rw, w.buildAuthStatus(updated, detectedIP, ca, true))
}
