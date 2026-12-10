# Xray-Core TUN Outbound Tunneling

DNS-UI supports tunneling selected L7 (HTTP/HTTPS) and L4 (TCP/UDP) service groups through an **Xray-Core TUN interface** (`Node.Type == "xray"`) managed locally by `dns-ui`.

## How It Works

1. **Managed Xray Service (`internal/xray`)**:
   - Runs `xray` locally (`xray.Manager`) using a generated JSON configuration with an `inbounds` `tun` interface and an allowlisted outbound protocol (`vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http`, or `wireguard` — `freedom`, `blackhole`, `dns`, and `loopback` outbounds are rejected).
   - **No arbitrary binary execution via API**: custom `binary` paths from API/DB payloads are rejected. `FindBinary` only resolves `xray` from standard system paths (`/usr/local/bin/xray`, `/usr/bin/xray`, `/opt/xray/xray`, or `xray` beside the `dns-ui` binary) unless the host operator explicitly sets `DNS_UI_XRAY_BIN` in the server environment, and verifies regular non-world-writable executable permissions plus a minimal sanitized subprocess `Env`.
   - **Auto-routing (`autoRoute: false`)**: Xray does **not** install global default routes, keeping the host's own network untouched.
   - **Fail-closed TUN verification**: `ifaceExistsAndUp` and `VerifyTUN` require the link to be up AND `/sys/class/net/<iface>/tun_flags` to be readable with `IFF_TUN` (`0x0001`).

2. **L7 Proxy Tunneling (`internal/engine/l7.go`, `internal/engine/tun.go`)**:
   - L7 connections assigned to an Xray node filter resolved IPs to IPv4 (`tcp4`) and bind the outbound socket directly to the TUN device using `SO_BINDTODEVICE` + `SO_MARK` (`tunnelSocketControl`), failing closed whenever the TUN device is missing, empty, down, or not an `IFF_TUN` device.

3. **L4 Proxy Tunneling (`internal/engine/l4.go`)**:
   - Manages nftables rules (`ip dns-ui`) plus Linux policy routing (`ip rule` / `ip route`) using `fwmark` (`0x0d5f0000`) -> dedicated routing table -> TUN interface.
   - **Strict Anti-Leak Guards**:
     - `tun_mark`: propagates mark across `ct status dnat`.
     - `l4_input`: drops DNAT-marked TUN packets attempting to reach local services on the host.
     - `l4_tun` (forward hook): requires `oifname`/`iifname` to match the configured TUN device **and** `meta oifkind/iifkind "tun"`; drops packets otherwise.
     - `l4_post`: masquerades direct flows only when direct L4 groups exist, and TUN flows out via `meta oifkind "tun"`.
     - `l4_count`: drops stale `0x0d5f0000` flows when TUN is off and stale direct `0x0d5e...` flows for groups switched to TUN.
