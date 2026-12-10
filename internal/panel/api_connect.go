package panel

import (
	"errors"
	"net/http"
	"net/netip"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

var errAddressTaken = errors.New("this address is already registered to another client")

// connectOut is a client as its registration page shows it. The key and the admin fields stay
// out of it.
type connectOut struct {
	Name      string  `json:"name"`
	Enabled   bool    `json:"enabled"`
	Blocked   bool    `json:"blocked"`
	LimitGB   float64 `json:"limit_gb"`
	SpeedMbps float64 `json:"speed_mbps"`
	UsedBytes int64   `json:"used_bytes"`
}

func connectView(c *store.Client) connectOut {
	return connectOut{Name: c.Name, Enabled: c.Enabled, Blocked: clientBlocked(c), LimitGB: c.LimitGB,
		SpeedMbps: c.SpeedMbps, UsedBytes: c.UsedBytes}
}

// connectEnabled reports whether the registration page may be used: it needs whitelist mode,
// since clients only apply there, and its own switch.
func connectEnabled(db *store.DB) bool {
	g := config.LoadGeneral(db)
	return g.Connect && g.Whitelist
}

func ipInList(list []string, a netip.Addr) bool {
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil && p.Contains(a) {
			return true
		}
		if b, err := netip.ParseAddr(s); err == nil && b.Unmap() == a {
			return true
		}
	}
	return false
}

func (w *webServer) connectInfo(rw http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	on := connectEnabled(w.p.DB)
	out := map[string]any{"enabled": on, "ip": ip.String(), "registered": false, "client": nil}
	key := strings.TrimSpace(r.URL.Query().Get("key"))
	if key == "" || !on {
		writeJSON(rw, out)
		return
	}
	c, err := w.p.DB.ClientByConnectKey(key)
	if err != nil {
		writeJSON(rw, out)
		return
	}
	out["client"] = connectView(c)
	out["registered"] = c.ConnectIP != "" && c.ConnectIP == ip.String()
	writeJSON(rw, out)
}

func (w *webServer) connectRegister(rw http.ResponseWriter, r *http.Request) {
	// A form or a cross-site fetch cannot set this header without a preflight, which the
	// panel does not answer: the page can only be used from its own origin.
	if r.Header.Get("X-DNS-UI") != "1" {
		writeErr(rw, 403, "missing request header")
		return
	}
	if !connectEnabled(w.p.DB) {
		writeErr(rw, 404, "the registration page is not on")
		return
	}
	var in struct {
		Key string `json:"key"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	key := strings.TrimSpace(in.Key)
	if key == "" {
		writeErr(rw, 400, "enter the registration key")
		return
	}
	ip := clientIP(r)
	if !registrable(ip) {
		writeErr(rw, 400, "this connection has no usable address")
		return
	}
	tk := tryKey(ip)
	attempt, ok := w.try(tk)
	if !ok {
		writeErr(rw, 429, "too many wrong keys, try again in 15 minutes")
		return
	}
	c, err := w.p.DB.ClientByConnectKey(key)
	if err != nil {
		w.tryFailed(tk, attempt)
		w.audit(r, "change", "Registration failed", "wrong key, "+ip.String(), "failed")
		writeErr(rw, 400, "that registration key is not valid")
		return
	}
	if clientBlocked(c) {
		w.tryOK(tk)
		writeErr(rw, 403, "this client is disabled or expired")
		return
	}
	err = w.register(c, ip)
	if err != nil {
		w.tryOK(tk)
		if errors.Is(err, errAddressTaken) {
			writeErr(rw, http.StatusConflict, err.Error())
		} else {
			writeErr(rw, 500, err.Error())
		}
		return
	}
	w.tryOK(tk)
	w.p.Rebuild()
	w.audit(r, "change", "Client registered", c.Name+", "+ip.String(), "saved")
	writeJSON(rw, map[string]any{"ok": true, "ip": ip.String(), "client": connectView(c)})
}

// registrable reports whether a peer address may be written to a client. Loopback, link-local
// and multicast addresses are not a real remote client: behind a proxy on the same host every
// request would register the same local address.
func registrable(a netip.Addr) bool {
	return a.IsValid() && !a.IsUnspecified() && !a.IsLoopback() && !a.IsMulticast() && !a.IsLinkLocalUnicast()
}

// register writes ip to the client. The address check and the save are one step: two requests
// that arrive together must not both find the address free.
func (w *webServer) register(c *store.Client, ip netip.Addr) error {
	w.p.regMu.Lock()
	defer w.p.regMu.Unlock()
	if err := w.registerAddress(c, ip); err != nil {
		return err
	}
	return w.p.DB.SaveClient(c)
}

// registerAddress adds ip to the client and drops the address its link registered before. One
// address may belong to one client only.
func (w *webServer) registerAddress(c *store.Client, ip netip.Addr) error {
	others, _ := w.p.DB.Clients()
	for _, o := range others {
		if o.ID != c.ID && ipInList(o.IPs, ip) {
			return errAddressTaken
		}
	}
	ips := c.IPs[:0]
	for _, s := range c.IPs {
		if c.ConnectIP != "" && s == c.ConnectIP && c.ConnectIP != ip.String() {
			continue
		}
		ips = append(ips, s)
	}
	c.IPs = ips
	if !ipInList(c.IPs, ip) {
		c.IPs = append(c.IPs, ip.String())
	}
	c.ConnectIP = ip.String()
	return nil
}

// rotateConnect gives a client a new registration key. The addresses it registered stay.
func (w *webServer) rotateConnect(rw http.ResponseWriter, r *http.Request) {
	c, err := w.p.DB.Client(pathID(r))
	if err != nil {
		writeErr(rw, 404, "no such client")
		return
	}
	c.ConnectKey = store.RandomAlnum(24)
	if err := w.p.DB.SaveClient(c); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	w.audit(r, "change", "Client changed", c.Name+": new registration link", "saved")
	writeJSON(rw, map[string]string{"connect_key": c.ConnectKey})
}
