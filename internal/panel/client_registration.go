package panel

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	registrationPath       = "/.well-known/dns-ui-register/"
	registrationCookie     = "dns-ui-registration"
	registrationInviteLife = 30 * time.Minute
	registrationKeyLife    = 180 * 24 * time.Hour
)

func reservesRegistrationPath(p string) bool {
	return p == strings.TrimSuffix(registrationPath, "/") || strings.HasPrefix(p, registrationPath)
}

// registration lives outside the panel's path so invite links do not reveal that path.
func (w *webServer) registration() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /{$}", func(rw http.ResponseWriter, r *http.Request) { w.page(rw, r, "register-ip.html") })
	for public, file := range map[string]string{
		"/assets/base.css": "base.css", "/assets/app.css": "app.css",
		"/assets/registration.css": "registration.css", "/assets/logo.svg": "logo.svg", "/assets/js/register-ip.js": "js/register-ip.js",
		"/manifest.webmanifest": "registration.webmanifest", "/service-worker.js": "registration-sw.js",
		"/icons/192.png": "registration-192.png", "/icons/512.png": "registration-512.png",
	} {
		m.HandleFunc("GET "+public, func(rw http.ResponseWriter, r *http.Request) { w.asset(rw, r, "assets/"+file) })
	}
	m.HandleFunc("GET /registration", w.registrationStatus)
	m.HandleFunc("POST /registration", w.registerIP)
	return m
}

func (w *webServer) createClientInvite(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	online := w.registrationEnabled
	w.mu.Unlock()
	if !online {
		writeErr(rw, http.StatusConflict, "the panel or DoH service already uses the IP registration path")
		return
	}
	if r.TLS == nil {
		writeErr(rw, http.StatusForbidden, "open the HTTPS panel to create registration links")
		return
	}
	if !config.LoadGeneral(w.p.DB).Whitelist {
		writeErr(rw, http.StatusForbidden, "turn on whitelist mode first")
		return
	}
	id := pathID(r)
	c, err := w.p.DB.Client(id)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(rw, http.StatusNotFound, "no such client")
		} else {
			w.registrationError(rw, err)
		}
		return
	}
	if !c.Enabled || c.Expired() {
		writeErr(rw, http.StatusConflict, "enable this client and check its expiry date first")
		return
	}
	secret := store.RandomString(32)
	expiry := time.Now().Add(registrationInviteLife)
	if err := w.p.DB.SetClientInvite(id, secret, expiry); err != nil {
		w.registrationError(rw, err)
		return
	}
	u := url.URL{Scheme: "https", Host: r.Host, Path: registrationPath, Fragment: secret}
	w.audit(r, "change", "IP registration link created", c.Name, "ok")
	writeJSON(rw, map[string]any{"url": u.String(), "expires": expiry.Unix()})
}

func (w *webServer) revokeClientInvite(rw http.ResponseWriter, r *http.Request) {
	id := pathID(r)
	if err := w.p.DB.RevokeClientRegistration(id); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			writeErr(rw, http.StatusNotFound, "no such client")
			return
		}
		w.registrationError(rw, err)
		return
	}
	w.p.Rebuild()
	w.audit(r, "change", "IP registration revoked", r.PathValue("id"), "ok")
	writeJSON(rw, map[string]bool{"ok": true})
}

type registrationState struct {
	IP           string `json:"ip"`
	Ready        bool   `json:"ready"`
	RegisteredIP string `json:"registered_ip,omitempty"`
	Blocked      bool   `json:"blocked,omitempty"`
}

func (w *webServer) registrationPeer(rw http.ResponseWriter, r *http.Request) (netip.Addr, bool) {
	rw.Header().Set("Cache-Control", "no-store")
	if r.TLS == nil {
		writeErr(rw, http.StatusForbidden, "use HTTPS to register your IP address")
		return netip.Addr{}, false
	}
	if !config.LoadGeneral(w.p.DB).Whitelist {
		writeErr(rw, http.StatusForbidden, "IP registration is unavailable while whitelist mode is off")
		return netip.Addr{}, false
	}
	// Like DoH, registration uses the socket peer. Only public-facing direct connections
	// are supported, and client-controlled forwarding headers never supply an address.
	ip := clientIP(r)
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		writeErr(rw, http.StatusBadRequest, "connect directly to this server from the public network you want to register")
		return netip.Addr{}, false
	}
	return ip, true
}

func validRegistrationSecret(secret string) bool {
	if len(secret) != base64.RawURLEncoding.EncodedLen(32) {
		return false
	}
	_, err := base64.RawURLEncoding.Strict().DecodeString(secret)
	return err == nil
}

func browserRegistrationKey(r *http.Request) string {
	c, err := r.Cookie(registrationCookie)
	if err == nil && validRegistrationSecret(c.Value) {
		return c.Value
	}
	return ""
}

func (w *webServer) registrationStatus(rw http.ResponseWriter, r *http.Request) {
	ip, ok := w.registrationPeer(rw, r)
	if !ok {
		return
	}
	state := registrationState{IP: ip.String()}
	if key := browserRegistrationKey(r); key != "" {
		c, err := w.p.DB.ClientRegistration(key)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			w.registrationError(rw, err)
			return
		}
		if err == nil {
			state.Ready, state.RegisteredIP, state.Blocked = true, c.RegisteredIP, clientBlocked(c)
		}
	}
	writeJSON(rw, state)
}

func (w *webServer) registerIP(rw http.ResponseWriter, r *http.Request) {
	ip, ok := w.registrationPeer(rw, r)
	if !ok {
		return
	}
	if r.Header.Get("X-DNS-UI") != "1" {
		writeErr(rw, http.StatusForbidden, "missing request header")
		return
	}
	var in struct {
		Invite string `json:"invite"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 1024))
	dec.DisallowUnknownFields()
	var extra any
	if dec.Decode(&in) != nil || dec.Decode(&extra) != io.EOF {
		writeErr(rw, http.StatusBadRequest, "invalid registration request")
		return
	}
	in.Invite = strings.TrimSpace(in.Invite)
	key, expiry := browserRegistrationKey(r), time.Time{}
	if in.Invite != "" && validRegistrationSecret(in.Invite) {
		key, expiry = store.RandomString(32), time.Now().Add(registrationKeyLife)
	} else if in.Invite != "" || key == "" {
		writeErr(rw, http.StatusUnauthorized, "ask your administrator for a current registration link")
		return
	}
	c, changed, err := w.p.DB.RegisterClientIP(r.Context(), in.Invite, key, expiry, ip)
	if err != nil {
		var conflict *store.ClientIPConflict
		switch {
		case errors.Is(err, store.ErrNotFound):
			writeErr(rw, http.StatusUnauthorized, "registration expired or is unavailable. Ask your administrator for a new link")
		case errors.As(err, &conflict):
			writeErr(rw, http.StatusConflict, "this IP address already belongs to another client")
		default:
			w.registrationError(rw, err)
		}
		return
	}
	if in.Invite != "" {
		http.SetCookie(rw, &http.Cookie{Name: registrationCookie, Value: key, Path: registrationPath,
			HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode, MaxAge: int(registrationKeyLife.Seconds())})
	}
	if changed {
		w.p.Rebuild()
		w.audit(r, "change", "Client IP registered", c.Name, "ok")
	}
	writeJSON(rw, registrationState{IP: ip.String(), Ready: true, RegisteredIP: c.RegisteredIP, Blocked: clientBlocked(c)})
}

func (w *webServer) registrationError(rw http.ResponseWriter, err error) {
	w.p.Log.Error("client registration", "err", err)
	writeErr(rw, http.StatusInternalServerError, "could not process IP registration")
}
