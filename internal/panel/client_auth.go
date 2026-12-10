package panel

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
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

func authClientIP(r *http.Request, ca config.ClientAuth) netip.Addr {
	if ca.TrustProxy {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if a, err := netip.ParseAddr(cf); err == nil {
				return a.Unmap()
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			for _, part := range strings.Split(xff, ",") {
				if a, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
					return a.Unmap()
				}
			}
		}
	}
	return clientIP(r)
}

func (w *webServer) clientAuthURL(r *http.Request, token string) string {
	gen := config.LoadGeneral(w.p.DB)
	ca := config.LoadClientAuth(w.p.DB)
	scheme := "http"
	if w.tls {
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
		return base + "?t=" + token
	}
	return base
}

func (w *webServer) clientAuthHandler() http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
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

const authServiceWorkerJS = `const CACHE = 'dns-ui-auth-v1';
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

func (w *webServer) resolveAuthClient(rw http.ResponseWriter, r *http.Request, token string) (*store.Client, netip.Addr, config.ClientAuth, bool) {
	ca := config.LoadClientAuth(w.p.DB)
	ip := authClientIP(r, ca)
	if !ca.Enabled {
		writeErr(rw, 403, "client self-registration is disabled")
		return nil, ip, ca, false
	}
	key := "cauth|" + tryKey(ip)
	attempt, allowed := w.try(key)
	if !allowed {
		writeErr(rw, 429, "too many attempts, try again in 15 minutes")
		return nil, ip, ca, false
	}
	c, err := w.p.DB.ClientByAuthToken(strings.TrimSpace(token))
	if err != nil {
		w.tryFailed(key, attempt)
		writeErr(rw, 401, "invalid or revoked access token")
		return nil, ip, ca, false
	}
	w.tryOK(key)
	return c, ip, ca, true
}

func (w *webServer) buildAuthStatus(c *store.Client, ip netip.Addr, ca config.ClientAuth, changed bool) map[string]any {
	cv := w.clientView(c)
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
	ip := authClientIP(r, ca)
	gen := config.LoadGeneral(w.p.DB)
	writeJSON(rw, map[string]any{
		"enabled":         ca.Enabled,
		"title":           ca.Title,
		"detected_ip":     ip.String(),
		"detected_cc":     w.p.Country(ip),
		"allow_manual_ip": ca.AllowManualIP,
		"whitelist":       gen.Whitelist,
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
		writeErr(rw, 403, "this client account is disabled, expired, or over its data limit")
		return
	}
	target := detectedIP
	if manual := strings.TrimSpace(in.IP); manual != "" {
		if !ca.AllowManualIP {
			writeErr(rw, 403, "manual IP entry is disabled")
			return
		}
		a, err := netip.ParseAddr(manual)
		if err != nil {
			writeErr(rw, 400, "enter a valid IP address")
			return
		}
		target = a.Unmap()
	}
	if !target.IsValid() {
		writeErr(rw, 400, "could not detect a valid IP address")
		return
	}
	targetStr := target.String()

	already := false
	for _, existing := range c.IPs {
		if existing == targetStr {
			already = true
			break
		}
	}
	if already {
		_ = w.p.DB.UpdateClientAuthIPs(c.ID, c.IPs)
		writeJSON(rw, w.buildAuthStatus(c, detectedIP, ca, false))
		return
	}

	if ca.CooldownSec > 0 && c.AuthLastSeen > 0 && time.Now().Unix()-c.AuthLastSeen < int64(ca.CooldownSec) {
		writeErr(rw, 429, fmt.Sprintf("wait %d seconds before updating your IP again", ca.CooldownSec))
		return
	}

	// Ensure another client does not own this IP.
	others, _ := w.p.DB.Clients()
	for _, o := range others {
		if o.ID == c.ID {
			continue
		}
		for _, ip := range o.IPs {
			if ip == targetStr {
				writeErr(rw, 409, "this IP address is already assigned to another client")
				return
			}
		}
	}

	maxIPs := c.AuthMaxIPs
	if maxIPs <= 0 {
		maxIPs = 1
	}
	ips := append(append([]string{}, c.IPs...), targetStr)
	if len(ips) > maxIPs {
		ips = ips[len(ips)-maxIPs:]
	}
	if err := w.p.DB.UpdateClientAuthIPs(c.ID, ips); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	c.IPs = ips
	w.p.Rebuild()
	w.audit(r, "change", "Client IP authorized", c.Name+": "+targetStr, "ok")
	writeJSON(rw, w.buildAuthStatus(c, detectedIP, ca, true))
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
		writeErr(rw, 400, "enter an IP to remove")
		return
	}
	next := make([]string, 0, len(c.IPs))
	removed := false
	for _, s := range c.IPs {
		if s == target {
			removed = true
			continue
		}
		next = append(next, s)
	}
	if !removed {
		writeErr(rw, 404, "IP not found on this client")
		return
	}
	if err := w.p.DB.UpdateClientAuthIPs(c.ID, next); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	c.IPs = next
	w.p.Rebuild()
	w.audit(r, "change", "Client IP removed", c.Name+": "+target, "ok")
	writeJSON(rw, w.buildAuthStatus(c, detectedIP, ca, true))
}
