// Package xray manages local Xray-Core TUN tunnels and Linux policy routing.
package xray

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

const (
	// TunMarkBase is the fwmark prefix reserved for Xray TUN policy routing.
	TunMarkBase uint32 = 0x0d5f0000
	// TunMarkMask masks the 16-bit prefix of TunMarkBase.
	TunMarkMask uint32 = 0xffff0000
	// BypassMark is set on Xray's own outbound sockets to avoid routing loops.
	BypassMark = 255
)

var ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,15}$`)

// DefaultMark returns the deterministic fwmark for nodeID.
func DefaultMark(nodeID int64) uint32 {
	if nodeID <= 0 {
		return TunMarkBase | 1
	}
	return TunMarkBase | uint32(nodeID&0xffff)
}

// DefaultTable returns the Linux policy routing table ID for nodeID.
func DefaultTable(nodeID int64) int {
	if nodeID <= 0 {
		return 201
	}
	t := 200 + int(nodeID%1000)
	if t == 253 || t == 254 || t == 255 {
		t += 100
	}
	return t
}

// DefaultIface returns the default TUN interface name for nodeID.
func DefaultIface(nodeID int64) string {
	if nodeID <= 0 {
		return "xray0"
	}
	return fmt.Sprintf("xray%d", nodeID)
}

// DefaultAddress returns the default point-to-point IPv4 CIDR for nodeID's TUN interface.
func DefaultAddress(nodeID int64) string {
	id := int(nodeID % 250)
	if id <= 0 {
		id = 1
	}
	return fmt.Sprintf("172.19.%d.1/30", id)
}

// Normalize fills defaults and validates XrayConf for a node.
func Normalize(c *store.XrayConf, nodeID int64) error {
	if c == nil {
		return errors.New("xray configuration is required")
	}
	c.Mode = strings.TrimSpace(strings.ToLower(c.Mode))
	if c.Mode == "" {
		c.Mode = "managed"
	}
	if c.Mode != "managed" && c.Mode != "external" {
		return errors.New("xray mode must be managed or external")
	}
	c.Binary = strings.TrimSpace(c.Binary)
	if c.Binary != "" {
		return errors.New("custom xray binary path cannot be set via API; configure DNS_UI_XRAY_BIN on the host instead")
	}
	c.Iface = strings.TrimSpace(c.Iface)
	if c.Iface == "" {
		c.Iface = DefaultIface(nodeID)
	}
	if !ifaceRe.MatchString(c.Iface) {
		return errors.New("TUN interface name must be 1-15 characters (letters, digits, ., _, -)")
	}
	c.Address = strings.TrimSpace(c.Address)
	if c.Address == "" {
		c.Address = DefaultAddress(nodeID)
	}
	pfx, err := netip.ParsePrefix(c.Address)
	if err != nil || !pfx.Addr().Is4() {
		return errors.New("TUN address must be a valid IPv4 CIDR (for example 172.19.1.1/30)")
	}
	c.Address = pfx.String()
	if c.MTU == 0 {
		c.MTU = 1500
	}
	if c.MTU < 576 || c.MTU > 65535 {
		return errors.New("MTU must be between 576 and 65535")
	}
	if c.Table == 0 {
		c.Table = DefaultTable(nodeID)
	}
	if c.Table < 1 || c.Table > 32766 || c.Table == 253 || c.Table == 254 || c.Table == 255 {
		return errors.New("routing table must be between 1 and 32766 (excluding 253-255)")
	}
	if c.Mark == 0 {
		c.Mark = DefaultMark(nodeID)
	}
	if c.Mark&TunMarkMask != TunMarkBase {
		return fmt.Errorf("fwmark 0x%x must be within 0x%08x/16", c.Mark, TunMarkBase)
	}
	c.OutboundURI = strings.TrimSpace(c.OutboundURI)
	c.OutboundJSON = strings.TrimSpace(c.OutboundJSON)
	if c.Mode == "managed" {
		if c.OutboundJSON != "" {
			if _, err := ParseOutboundJSON(c.OutboundJSON); err != nil {
				return err
			}
		} else if c.OutboundURI != "" {
			if _, _, err := ParseOutboundURI(c.OutboundURI); err != nil {
				return err
			}
		} else {
			return errors.New("enter an Xray outbound link or outbound JSON")
		}
	}
	return nil
}

// ValidateOutbound parses either an outbound JSON object or share URI and returns a summary.
func ValidateOutbound(uri, rawJSON string) (map[string]any, string, error) {
	if s := strings.TrimSpace(rawJSON); s != "" {
		ob, err := ParseOutboundJSON(s)
		if err != nil {
			return nil, "", err
		}
		proto, _ := ob["protocol"].(string)
		return ob, proto + " (custom JSON)", nil
	}
	return ParseOutboundURI(uri)
}

// ParseOutboundJSON parses a raw Xray outbound JSON object and injects anti-loop sockopt.mark.
func ParseOutboundJSON(raw string) (map[string]any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("outbound JSON is empty")
	}
	var ob map[string]any
	if err := json.Unmarshal([]byte(raw), &ob); err != nil {
		return nil, fmt.Errorf("invalid outbound JSON: %w", err)
	}
	proto, _ := ob["protocol"].(string)
	proto = strings.ToLower(strings.TrimSpace(proto))
	if proto == "" {
		return nil, errors.New("outbound JSON must have a \"protocol\" field")
	}
	switch proto {
	case "vless", "vmess", "trojan", "shadowsocks", "socks", "http", "wireguard":
	default:
		return nil, fmt.Errorf("outbound protocol %q is not allowed (use vless, vmess, trojan, shadowsocks, socks, http, or wireguard)", proto)
	}
	ob["protocol"] = proto
	ob["tag"] = "proxy"
	ensureBypassMark(ob)
	return ob, nil
}

// ParseOutboundURI converts a vless://, vmess://, trojan://, ss://, or socks:// URI into an Xray outbound map.
func ParseOutboundURI(raw string) (map[string]any, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, "", errors.New("outbound link is empty")
	}
	scheme, _, ok := strings.Cut(raw, "://")
	if !ok {
		return nil, "", errors.New("invalid link: missing scheme (expected vless://, vmess://, trojan://, ss://, or socks5://)")
	}
	switch strings.ToLower(scheme) {
	case "vless":
		return parseVLESS(raw)
	case "vmess":
		return parseVMess(raw)
	case "trojan":
		return parseTrojan(raw)
	case "ss":
		return parseShadowsocks(raw)
	case "socks", "socks5":
		return parseSocks(raw)
	default:
		return nil, "", fmt.Errorf("unsupported scheme %q (use vless://, vmess://, trojan://, ss://, or socks5://)", scheme)
	}
}

// BuildConfig builds a complete Xray-Core JSON configuration for a managed TUN node.
func BuildConfig(c store.XrayConf, nodeID int64) ([]byte, error) {
	if err := Normalize(&c, nodeID); err != nil {
		return nil, err
	}
	var proxy map[string]any
	var err error
	if c.OutboundJSON != "" {
		proxy, err = ParseOutboundJSON(c.OutboundJSON)
	} else {
		proxy, _, err = ParseOutboundURI(c.OutboundURI)
	}
	if err != nil {
		return nil, err
	}

	tunIn := map[string]any{
		"tag":      "tun-in",
		"protocol": "tun",
		"settings": map[string]any{
			"name":      c.Iface,
			"mtu":       c.MTU,
			"userLevel": 0,
		},
	}
	if c.Sniffing {
		tunIn["sniffing"] = map[string]any{
			"enabled":      true,
			"destOverride": []string{"http", "tls", "quic"},
			"routeOnly":    true,
		}
	}

	cfg := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"inbounds": []any{tunIn},
		"outbounds": []any{
			proxy,
			map[string]any{
				"tag":      "direct",
				"protocol": "freedom",
				"streamSettings": map[string]any{
					"sockopt": map[string]any{
						"mark": BypassMark,
					},
				},
			},
			map[string]any{
				"tag":      "block",
				"protocol": "blackhole",
			},
		},
		"routing": map[string]any{
			"domainStrategy": "AsIs",
			"rules": []any{
				map[string]any{
					"type":        "field",
					"inboundTag":  []string{"tun-in"},
					"outboundTag": "proxy",
				},
			},
		},
	}
	return json.MarshalIndent(cfg, "", "  ")
}

func ensureBypassMark(ob map[string]any) {
	ss, _ := ob["streamSettings"].(map[string]any)
	if ss == nil {
		ss = map[string]any{}
		ob["streamSettings"] = ss
	}
	so, _ := ss["sockopt"].(map[string]any)
	if so == nil {
		so = map[string]any{}
		ss["sockopt"] = so
	}
	if _, exists := so["mark"]; !exists {
		so["mark"] = BypassMark
	}
}

func parsePort(s string, def int) (int, error) {
	if s == "" {
		if def > 0 {
			return def, nil
		}
		return 0, errors.New("missing port")
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return p, nil
}

func parseVLESS(raw string) (map[string]any, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", fmt.Errorf("invalid vless link: %w", err)
	}
	id := u.User.Username()
	host := u.Hostname()
	if id == "" || host == "" {
		return nil, "", errors.New("vless link requires UUID and server host")
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, "", err
	}
	q := u.Query()
	enc := firstNonEmpty(q.Get("encryption"), "none")
	user := map[string]any{
		"id":         id,
		"encryption": enc,
	}
	if flow := q.Get("flow"); flow != "" {
		user["flow"] = flow
	}
	ss, secDesc, netDesc := buildStreamSettings(q, host)
	ob := map[string]any{
		"tag":      "proxy",
		"protocol": "vless",
		"settings": map[string]any{
			"vnext": []any{
				map[string]any{
					"address": host,
					"port":    port,
					"users":   []any{user},
				},
			},
		},
		"streamSettings": ss,
	}
	return ob, fmt.Sprintf("vless · %s:%d (%s, %s)", host, port, secDesc, netDesc), nil
}

func parseTrojan(raw string) (map[string]any, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", fmt.Errorf("invalid trojan link: %w", err)
	}
	pass := u.User.Username()
	host := u.Hostname()
	if pass == "" || host == "" {
		return nil, "", errors.New("trojan link requires password and server host")
	}
	port, err := parsePort(u.Port(), 443)
	if err != nil {
		return nil, "", err
	}
	q := u.Query()
	if !q.Has("security") {
		q.Set("security", "tls")
	}
	ss, secDesc, netDesc := buildStreamSettings(q, host)
	ob := map[string]any{
		"tag":      "proxy",
		"protocol": "trojan",
		"settings": map[string]any{
			"servers": []any{
				map[string]any{
					"address":  host,
					"port":     port,
					"password": pass,
				},
			},
		},
		"streamSettings": ss,
	}
	return ob, fmt.Sprintf("trojan · %s:%d (%s, %s)", host, port, secDesc, netDesc), nil
}

func parseVMess(raw string) (map[string]any, string, error) {
	payload := strings.TrimPrefix(raw, "vmess://")
	if i := strings.IndexByte(payload, '#'); i >= 0 {
		payload = payload[:i]
	}
	decoded, err := decodeBase64Flexible(strings.TrimSpace(payload))
	if err != nil {
		return nil, "", fmt.Errorf("invalid vmess link: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(decoded, &m); err != nil {
		return nil, "", fmt.Errorf("invalid vmess JSON: %w", err)
	}
	host := asString(m["add"])
	id := asString(m["id"])
	if host == "" || id == "" {
		return nil, "", errors.New("vmess link requires add and id")
	}
	port, err := parsePort(asString(m["port"]), 0)
	if err != nil {
		return nil, "", err
	}
	aid, _ := strconv.Atoi(asString(m["aid"]))
	sec := firstNonEmpty(asString(m["scy"]), "auto")

	q := url.Values{}
	netType := firstNonEmpty(asString(m["net"]), "tcp")
	q.Set("type", netType)
	if tls := asString(m["tls"]); tls != "" && tls != "none" {
		q.Set("security", tls)
	}
	if sni := asString(m["sni"]); sni != "" {
		q.Set("sni", sni)
	}
	if h := asString(m["host"]); h != "" {
		q.Set("host", h)
	}
	if p := asString(m["path"]); p != "" {
		q.Set("path", p)
	}
	if alpn := asString(m["alpn"]); alpn != "" {
		q.Set("alpn", alpn)
	}
	if fp := asString(m["fp"]); fp != "" {
		q.Set("fp", fp)
	}
	ss, secDesc, netDesc := buildStreamSettings(q, host)
	ob := map[string]any{
		"tag":      "proxy",
		"protocol": "vmess",
		"settings": map[string]any{
			"vnext": []any{
				map[string]any{
					"address": host,
					"port":    port,
					"users": []any{
						map[string]any{
							"id":       id,
							"alterId":  aid,
							"security": sec,
						},
					},
				},
			},
		},
		"streamSettings": ss,
	}
	return ob, fmt.Sprintf("vmess · %s:%d (%s, %s)", host, port, secDesc, netDesc), nil
}

func parseShadowsocks(raw string) (map[string]any, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", fmt.Errorf("invalid ss link: %w", err)
	}
	var method, password, host string
	var port int

	if u.User != nil && u.Hostname() != "" {
		user := u.User.Username()
		if pass, hasPass := u.User.Password(); hasPass {
			method, password = user, pass
		} else {
			dec, err := decodeBase64Flexible(user)
			if err != nil {
				return nil, "", errors.New("invalid ss credentials")
			}
			m, p, ok := strings.Cut(string(dec), ":")
			if !ok {
				return nil, "", errors.New("invalid ss method:password")
			}
			method, password = m, p
		}
		host = u.Hostname()
		port, err = parsePort(u.Port(), 0)
		if err != nil {
			return nil, "", err
		}
	} else {
		// Legacy ss://BASE64(method:password@host:port)#name
		body := strings.TrimPrefix(raw, "ss://")
		if i := strings.IndexByte(body, '#'); i >= 0 {
			body = body[:i]
		}
		dec, err := decodeBase64Flexible(strings.TrimSpace(body))
		if err != nil {
			return nil, "", errors.New("invalid ss link")
		}
		creds, addr, ok := strings.Cut(string(dec), "@")
		if !ok {
			return nil, "", errors.New("invalid ss link format")
		}
		m, p, ok := strings.Cut(creds, ":")
		if !ok {
			return nil, "", errors.New("invalid ss method:password")
		}
		method, password = m, p
		lu, err := url.Parse("ss://" + addr)
		if err != nil || lu.Hostname() == "" {
			return nil, "", errors.New("invalid ss server address")
		}
		host = lu.Hostname()
		port, err = parsePort(lu.Port(), 0)
		if err != nil {
			return nil, "", err
		}
	}
	if method == "" || password == "" || host == "" {
		return nil, "", errors.New("ss link requires method, password, host, and port")
	}
	ob := map[string]any{
		"tag":      "proxy",
		"protocol": "shadowsocks",
		"settings": map[string]any{
			"servers": []any{
				map[string]any{
					"address":  host,
					"port":     port,
					"method":   method,
					"password": password,
				},
			},
		},
		"streamSettings": map[string]any{
			"network": "tcp",
			"sockopt": map[string]any{"mark": BypassMark},
		},
	}
	return ob, fmt.Sprintf("shadowsocks · %s:%d (%s)", host, port, method), nil
}

func parseSocks(raw string) (map[string]any, string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", fmt.Errorf("invalid socks link: %w", err)
	}
	host := u.Hostname()
	if host == "" {
		return nil, "", errors.New("socks link requires server host")
	}
	port, err := parsePort(u.Port(), 1080)
	if err != nil {
		return nil, "", err
	}
	srv := map[string]any{
		"address": host,
		"port":    port,
	}
	if u.User != nil {
		user := u.User.Username()
		pass, _ := u.User.Password()
		if user != "" || pass != "" {
			srv["users"] = []any{map[string]any{"user": user, "pass": pass}}
		}
	}
	ob := map[string]any{
		"tag":      "proxy",
		"protocol": "socks",
		"settings": map[string]any{
			"servers": []any{srv},
		},
		"streamSettings": map[string]any{
			"network": "tcp",
			"sockopt": map[string]any{"mark": BypassMark},
		},
	}
	return ob, fmt.Sprintf("socks · %s:%d", host, port), nil
}

func buildStreamSettings(q url.Values, serverHost string) (map[string]any, string, string) {
	netType := strings.ToLower(firstNonEmpty(q.Get("type"), "tcp"))
	secType := strings.ToLower(firstNonEmpty(q.Get("security"), "none"))
	ss := map[string]any{
		"network":  netType,
		"security": secType,
		"sockopt":  map[string]any{"mark": BypassMark},
	}

	host := q.Get("host")
	path := q.Get("path")
	switch netType {
	case "ws":
		ws := map[string]any{"path": firstNonEmpty(path, "/")}
		if host != "" {
			ws["headers"] = map[string]any{"Host": host}
		}
		ss["wsSettings"] = ws
	case "grpc":
		gs := map[string]any{
			"serviceName": firstNonEmpty(q.Get("serviceName"), path),
		}
		if q.Get("mode") == "multi" {
			gs["multiMode"] = true
		}
		ss["grpcSettings"] = gs
	case "httpupgrade":
		hs := map[string]any{"path": firstNonEmpty(path, "/")}
		if host != "" {
			hs["host"] = host
		}
		ss["httpupgradeSettings"] = hs
	case "xhttp", "splithttp":
		ss["network"] = "xhttp"
		netType = "xhttp"
		xs := map[string]any{"path": firstNonEmpty(path, "/")}
		if host != "" {
			xs["host"] = host
		}
		if m := q.Get("mode"); m != "" {
			xs["mode"] = m
		}
		ss["xhttpSettings"] = xs
	case "http", "h2":
		ss["network"] = "http"
		netType = "http"
		hs := map[string]any{"path": firstNonEmpty(path, "/")}
		if host != "" {
			hs["host"] = splitComma(host)
		}
		ss["httpSettings"] = hs
	}

	sni := firstNonEmpty(q.Get("sni"), host, serverHost)
	switch secType {
	case "tls":
		tls := map[string]any{
			"serverName": sni,
		}
		if alpn := q.Get("alpn"); alpn != "" {
			tls["alpn"] = splitComma(alpn)
		}
		if fp := q.Get("fp"); fp != "" {
			tls["fingerprint"] = fp
		}
		if q.Get("allowInsecure") == "1" || strings.EqualFold(q.Get("allowInsecure"), "true") || q.Get("insecure") == "1" {
			tls["allowInsecure"] = true
		}
		ss["tlsSettings"] = tls
	case "reality":
		rs := map[string]any{
			"serverName":  sni,
			"fingerprint": firstNonEmpty(q.Get("fp"), "chrome"),
			"publicKey":   q.Get("pbk"),
			"shortId":     q.Get("sid"),
		}
		if spx := q.Get("spx"); spx != "" {
			rs["spiderX"] = spx
		}
		ss["realitySettings"] = rs
	}
	return ss, secType, netType
}

func decodeBase64Flexible(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("base64 decode failed")
}

func splitComma(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func asString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatInt(int64(x), 10)
	case int:
		return strconv.Itoa(x)
	default:
		return ""
	}
}
