package panel

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/xray"
)

func (w *webServer) xrayState(rw http.ResponseWriter, r *http.Request) {
	cfg := config.LoadXray(w.p.DB)
	writeJSON(rw, map[string]any{
		"status":   w.p.Xray.Status(),
		"settings": cfg,
	})
}

func (w *webServer) xrayPutSettings(rw http.ResponseWriter, r *http.Request) {
	cur := config.LoadXray(w.p.DB)
	var patch struct {
		Enabled             *bool   `json:"enabled"`
		MirrorURL           *string `json:"mirror_url"`
		TUNName             *string `json:"tun_name"`
		TUNAddr             *string `json:"tun_addr"`
		TUNMTU              *int    `json:"tun_mtu"`
		SocksPort           *int    `json:"socks_port"`
		ActiveTag           *string `json:"active_tag"`
		Failover            *bool   `json:"failover"`
		FailoverIntervalSec *int    `json:"failover_interval_sec"`
		FailoverTestURL     *string `json:"failover_test_url"`
		KillSwitch          *bool   `json:"kill_switch"`
		LogLevel            *string `json:"log_level"`
	}
	if err := readJSON(r, &patch); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if patch.Enabled != nil {
		cur.Enabled = *patch.Enabled
	}
	if patch.MirrorURL != nil {
		cur.MirrorURL = strings.TrimSpace(*patch.MirrorURL)
	}
	if patch.TUNName != nil {
		cur.TUNName = strings.TrimSpace(*patch.TUNName)
	}
	if patch.TUNAddr != nil {
		cur.TUNAddr = strings.TrimSpace(*patch.TUNAddr)
	}
	if patch.TUNMTU != nil {
		cur.TUNMTU = *patch.TUNMTU
	}
	if patch.SocksPort != nil {
		cur.SocksPort = *patch.SocksPort
	}
	if patch.ActiveTag != nil {
		cur.ActiveTag = strings.TrimSpace(*patch.ActiveTag)
	}
	if patch.Failover != nil {
		cur.Failover = *patch.Failover
	}
	if patch.FailoverIntervalSec != nil {
		cur.FailoverIntervalSec = *patch.FailoverIntervalSec
	}
	if patch.FailoverTestURL != nil {
		cur.FailoverTestURL = strings.TrimSpace(*patch.FailoverTestURL)
	}
	if patch.KillSwitch != nil {
		cur.KillSwitch = *patch.KillSwitch
	}
	if patch.LogLevel != nil {
		cur.LogLevel = strings.TrimSpace(*patch.LogLevel)
	}
	cur.Normalize()
	if cur.Enabled && len(cur.Outbounds) > 0 {
		if err := w.p.Xray.ValidateConfig(cur); err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
	}
	if err := w.p.DB.PutJSON(config.KeyXray, cur); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if err := w.p.Xray.Apply(cur); err != nil && cur.Enabled {
		w.p.Log.Warn("xray apply", "comp", "xray", "err", err)
	}
	w.p.Rebuild()
	w.audit(r, "change", "Xray settings changed", "", "saved")
	writeJSON(rw, map[string]any{"status": w.p.Xray.Status(), "settings": cur})
}

func (w *webServer) xrayAction(rw http.ResponseWriter, r *http.Request) {
	act := r.PathValue("action")
	cfg := config.LoadXray(w.p.DB)
	var err error
	switch act {
	case "start":
		cfg.Enabled = true
		w.p.DB.PutJSON(config.KeyXray, cfg)
		err = w.p.Xray.Apply(cfg)
	case "stop":
		cfg.Enabled = false
		w.p.DB.PutJSON(config.KeyXray, cfg)
		w.p.Xray.Stop()
	case "restart":
		err = w.p.Xray.Apply(cfg)
	default:
		writeErr(rw, 404, "unknown action")
		return
	}
	w.p.Rebuild()
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	w.audit(r, "system", "Xray "+act, "", "ok")
	writeJSON(rw, w.p.Xray.Status())
}

func (w *webServer) xrayLogs(rw http.ResponseWriter, r *http.Request) {
	n := 200
	if q := r.URL.Query().Get("n"); q != "" {
		if v, err := strconv.Atoi(q); err == nil && v > 0 && v <= 500 {
			n = v
		}
	}
	writeJSON(rw, map[string]any{"lines": w.p.Xray.Logs(n)})
}

func (w *webServer) xrayVersions(rw http.ResponseWriter, r *http.Request) {
	cfg := config.LoadXray(w.p.DB)
	mirror := r.URL.Query().Get("mirror")
	if mirror == "" {
		mirror = cfg.MirrorURL
	}
	rels, err := xray.ListReleases(r.Context(), mirror)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	cur, installed := w.p.Xray.InstalledVersion()
	writeJSON(rw, map[string]any{"installed": installed, "current": cur, "releases": rels})
}

func (w *webServer) xrayInstallVersion(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Version string `json:"version"`
		Mirror  string `json:"mirror"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	cfg := config.LoadXray(w.p.DB)
	mirror := strings.TrimSpace(in.Mirror)
	if mirror == "" {
		mirror = cfg.MirrorURL
	}
	ver, err := w.p.Xray.InstallVersion(r.Context(), in.Version, mirror)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	w.audit(r, "system", "Xray-core installed", ver, "ok")
	writeJSON(rw, map[string]any{"ok": true, "version": ver, "status": w.p.Xray.Status()})
}

func (w *webServer) xrayUploadBinary(rw http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(128 << 20); err != nil {
		writeErr(rw, 400, "invalid upload: "+err.Error())
		return
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(rw, 400, "file field is required")
		return
	}
	defer f.Close()
	ver, err := w.p.Xray.InstallUploaded(f, hdr.Filename)
	if err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	w.audit(r, "system", "Xray-core uploaded", ver+" ("+hdr.Filename+")", "ok")
	writeJSON(rw, map[string]any{"ok": true, "version": ver, "status": w.p.Xray.Status()})
}

func (w *webServer) xrayAddOutbound(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string          `json:"name"`
		Tag      string          `json:"tag"`
		URI      string          `json:"uri"`
		RawJSON  json.RawMessage `json:"raw_json"`
		Enabled  *bool           `json:"enabled"`
		Priority int             `json:"priority"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	cfg := config.LoadXray(w.p.DB)
	var ob *xray.Outbound
	var err error
	if strings.TrimSpace(in.URI) != "" {
		ob, err = xray.ParseURI(in.URI)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		if strings.TrimSpace(in.Name) != "" {
			ob.Name = strings.TrimSpace(in.Name)
		}
		if strings.TrimSpace(in.Tag) != "" {
			ob.Tag = in.Tag
		}
	} else if len(in.RawJSON) > 0 {
		ob, err = xray.ParseRawJSON(in.RawJSON, in.Tag, in.Name)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
	} else {
		writeErr(rw, 400, "provide a share link (uri) or raw_json")
		return
	}
	ob.Tag = xray.UniqueTag(ob.Tag, cfg.Outbounds, "")
	if in.Enabled != nil {
		ob.Enabled = *in.Enabled
	}
	if in.Priority > 0 {
		ob.Priority = in.Priority
	} else {
		ob.Priority = len(cfg.Outbounds) + 1
	}
	// Keep tag synchronized inside RawJSON.
	var rawMap map[string]any
	if json.Unmarshal(ob.RawJSON, &rawMap) == nil {
		rawMap["tag"] = ob.Tag
		if b, err := json.Marshal(rawMap); err == nil {
			ob.RawJSON = b
		}
	}

	next := cfg
	next.Outbounds = append(append([]xray.Outbound{}, cfg.Outbounds...), *ob)
	if err := w.p.Xray.ValidateConfig(next); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	if err := w.p.DB.PutJSON(config.KeyXray, next); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if next.Enabled {
		_ = w.p.Xray.Apply(next)
	}
	w.audit(r, "change", "Xray outbound added", ob.Tag+" ("+ob.Protocol+")", "saved")
	writeJSON(rw, ob)
}

func (w *webServer) xrayUpdateOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Name     string          `json:"name"`
		Tag      string          `json:"tag"`
		URI      string          `json:"uri"`
		RawJSON  json.RawMessage `json:"raw_json"`
		Enabled  *bool           `json:"enabled"`
		Priority *int            `json:"priority"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	cfg := config.LoadXray(w.p.DB)
	idx := -1
	for i := range cfg.Outbounds {
		if cfg.Outbounds[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeErr(rw, 404, "outbound not found")
		return
	}
	cur := cfg.Outbounds[idx]
	if strings.TrimSpace(in.URI) != "" && in.URI != cur.URI {
		parsed, err := xray.ParseURI(in.URI)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		cur.URI = parsed.URI
		cur.RawJSON = parsed.RawJSON
		cur.Protocol = parsed.Protocol
		cur.Address = parsed.Address
		cur.Port = parsed.Port
		cur.Source = "uri"
	} else if len(in.RawJSON) > 0 {
		parsed, err := xray.ParseRawJSON(in.RawJSON, in.Tag, in.Name)
		if err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
		cur.RawJSON = parsed.RawJSON
		cur.Protocol = parsed.Protocol
		cur.Address = parsed.Address
		cur.Port = parsed.Port
	}
	if strings.TrimSpace(in.Name) != "" {
		cur.Name = strings.TrimSpace(in.Name)
	}
	if strings.TrimSpace(in.Tag) != "" && in.Tag != cur.Tag {
		cur.Tag = xray.UniqueTag(in.Tag, cfg.Outbounds, cur.ID)
	}
	if in.Enabled != nil {
		cur.Enabled = *in.Enabled
	}
	if in.Priority != nil {
		cur.Priority = *in.Priority
	}
	var rawMap map[string]any
	if json.Unmarshal(cur.RawJSON, &rawMap) == nil {
		rawMap["tag"] = cur.Tag
		if b, err := json.Marshal(rawMap); err == nil {
			cur.RawJSON = b
		}
	}
	next := cfg
	next.Outbounds = append([]xray.Outbound{}, cfg.Outbounds...)
	next.Outbounds[idx] = cur
	if next.Enabled {
		if err := w.p.Xray.ValidateConfig(next); err != nil {
			writeErr(rw, 400, err.Error())
			return
		}
	}
	if err := w.p.DB.PutJSON(config.KeyXray, next); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if next.Enabled {
		_ = w.p.Xray.Apply(next)
	}
	w.audit(r, "change", "Xray outbound updated", cur.Tag, "saved")
	writeJSON(rw, cur)
}

func (w *webServer) xrayDeleteOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := config.LoadXray(w.p.DB)
	var removed *xray.Outbound
	kept := make([]xray.Outbound, 0, len(cfg.Outbounds))
	for _, o := range cfg.Outbounds {
		if o.ID == id {
			cp := o
			removed = &cp
			continue
		}
		kept = append(kept, o)
	}
	if removed == nil {
		writeErr(rw, 404, "outbound not found")
		return
	}
	cfg.Outbounds = kept
	if cfg.ActiveTag == removed.Tag {
		cfg.ActiveTag = "auto"
	}
	if err := w.p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if cfg.Enabled {
		_ = w.p.Xray.Apply(cfg)
	}
	w.audit(r, "change", "Xray outbound deleted", removed.Tag, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) xrayActivateOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := config.LoadXray(w.p.DB)
	var tag string
	for _, o := range cfg.Outbounds {
		if o.ID == id {
			tag = o.Tag
			break
		}
	}
	if tag == "" {
		writeErr(rw, 404, "outbound not found")
		return
	}
	cfg.ActiveTag = tag
	if err := w.p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if cfg.Enabled {
		if err := w.p.Xray.Apply(cfg); err != nil {
			writeErr(rw, 500, err.Error())
			return
		}
	}
	w.audit(r, "change", "Xray active outbound changed", tag, "saved")
	writeJSON(rw, map[string]any{"ok": true, "active_tag": tag, "status": w.p.Xray.Status()})
}

func (w *webServer) xrayTestOutbound(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := config.LoadXray(w.p.DB)
	idx := -1
	for i := range cfg.Outbounds {
		if cfg.Outbounds[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeErr(rw, 404, "outbound not found")
		return
	}
	res := w.p.Xray.TestOutbound(r.Context(), cfg.Outbounds[idx].Tag)
	res.ID = id
	cfg.Outbounds[idx].DelayMS = res.DelayMS
	cfg.Outbounds[idx].LastCheck = time.Now().Unix()
	cfg.Outbounds[idx].LastError = res.Error
	w.p.DB.PutJSON(config.KeyXray, cfg)
	writeJSON(rw, res)
}

func (w *webServer) xrayTestAll(rw http.ResponseWriter, r *http.Request) {
	results := w.p.Xray.TestAll(r.Context())
	writeJSON(rw, map[string]any{"results": results})
}

func (w *webServer) xrayAddSub(rw http.ResponseWriter, r *http.Request) {
	var in struct {
		Name      string `json:"name"`
		URL       string `json:"url"`
		Enabled   *bool  `json:"enabled"`
		IntervalH int    `json:"interval_h"`
		SyncNow   bool   `json:"sync_now"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.URL = strings.TrimSpace(in.URL)
	if in.Name == "" || in.URL == "" {
		writeErr(rw, 400, "name and url are required")
		return
	}
	en := true
	if in.Enabled != nil {
		en = *in.Enabled
	}
	sub := xray.Subscription{
		ID:        store.RandomAlnum(10),
		Name:      in.Name,
		URL:       in.URL,
		Enabled:   en,
		IntervalH: in.IntervalH,
	}
	cfg := config.LoadXray(w.p.DB)
	cfg.Subscriptions = append(cfg.Subscriptions, sub)
	if err := w.p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if in.SyncNow {
		if updated, err := w.p.syncXraySub(r.Context(), sub.ID); err == nil {
			sub = updated
		}
	}
	w.audit(r, "change", "Xray subscription added", sub.Name, "saved")
	writeJSON(rw, sub)
}

func (w *webServer) xrayUpdateSub(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Name      string `json:"name"`
		URL       string `json:"url"`
		Enabled   *bool  `json:"enabled"`
		IntervalH *int   `json:"interval_h"`
	}
	if err := readJSON(r, &in); err != nil {
		writeErr(rw, 400, err.Error())
		return
	}
	cfg := config.LoadXray(w.p.DB)
	idx := -1
	for i := range cfg.Subscriptions {
		if cfg.Subscriptions[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeErr(rw, 404, "subscription not found")
		return
	}
	if strings.TrimSpace(in.Name) != "" {
		cfg.Subscriptions[idx].Name = strings.TrimSpace(in.Name)
	}
	if strings.TrimSpace(in.URL) != "" {
		cfg.Subscriptions[idx].URL = strings.TrimSpace(in.URL)
	}
	if in.Enabled != nil {
		cfg.Subscriptions[idx].Enabled = *in.Enabled
	}
	if in.IntervalH != nil {
		cfg.Subscriptions[idx].IntervalH = *in.IntervalH
	}
	if err := w.p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	writeJSON(rw, cfg.Subscriptions[idx])
}

func (w *webServer) xrayDeleteSub(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cfg := config.LoadXray(w.p.DB)
	var found bool
	subs := make([]xray.Subscription, 0, len(cfg.Subscriptions))
	for _, s := range cfg.Subscriptions {
		if s.ID == id {
			found = true
			continue
		}
		subs = append(subs, s)
	}
	if !found {
		writeErr(rw, 404, "subscription not found")
		return
	}
	source := "sub:" + id
	kept := make([]xray.Outbound, 0, len(cfg.Outbounds))
	for _, o := range cfg.Outbounds {
		if o.Source != source {
			kept = append(kept, o)
		}
	}
	cfg.Subscriptions = subs
	cfg.Outbounds = kept
	if err := w.p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		writeErr(rw, 500, err.Error())
		return
	}
	if cfg.Enabled {
		_ = w.p.Xray.Apply(cfg)
	}
	w.audit(r, "change", "Xray subscription deleted", id, "saved")
	writeJSON(rw, map[string]bool{"ok": true})
}

func (w *webServer) xraySyncSub(rw http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sub, err := w.p.syncXraySub(r.Context(), id)
	if err != nil {
		writeErr(rw, 502, err.Error())
		return
	}
	w.audit(r, "system", "Xray subscription synced", sub.Name, "ok")
	writeJSON(rw, sub)
}

func (p *Panel) syncXraySub(ctx context.Context, id string) (xray.Subscription, error) {
	cfg := config.LoadXray(p.DB)
	idx := -1
	for i := range cfg.Subscriptions {
		if cfg.Subscriptions[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return xray.Subscription{}, store.ErrNotFound
	}
	sub := cfg.Subscriptions[idx]
	obs, err := xray.FetchSubscription(ctx, sub, cfg.MirrorURL, cfg.Outbounds)
	sub.LastSync = time.Now().Unix()
	if err != nil {
		sub.LastError = err.Error()
		cfg.Subscriptions[idx] = sub
		p.DB.PutJSON(config.KeyXray, cfg)
		return sub, err
	}
	sub.LastError = ""
	sub.LastCount = len(obs)
	cfg.Subscriptions[idx] = sub
	source := "sub:" + id
	kept := make([]xray.Outbound, 0, len(cfg.Outbounds)+len(obs))
	for _, o := range cfg.Outbounds {
		if o.Source != source {
			kept = append(kept, o)
		}
	}
	cfg.Outbounds = append(kept, obs...)
	if err := p.DB.PutJSON(config.KeyXray, cfg); err != nil {
		return sub, err
	}
	if cfg.Enabled {
		_ = p.Xray.Apply(cfg)
	}
	return sub, nil
}
