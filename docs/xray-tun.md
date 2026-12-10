# Xray-Core TUN Outbound Tunneling

DNS-UI supports tunneling selected L7 (HTTP/HTTPS) and L4 (TCP/UDP) service groups through an **Xray-Core TUN interface** (`Node.Type == "xray"`) managed locally by `dns-ui`.

## How It Works

1. **Managed Xray Service (`internal/xray`)**:
   - Downloads or runs `xray` locally (`xray.Manager`) using a generated JSON configuration with an `inbounds` `tun` interface (default interface `dnsui0`, MTU `1500`, `10.99.0.1/30` point-to-point subnet) and your configured outbound protocol (`vless`, `vmess`, `trojan`, `shadowsocks`, `socks`, `http`, or raw outbound JSON).
   - **Auto-routing (`autoRoute: false`)**: Xray intentionally does **not** install global default routes, keeping the host's own network traffic untouched. Only groups explicitly assigned to an Xray node are routed into the TUN device.
   - `Manager.Running()` verifies that the process is alive **and** `/sys/class/net/<iface>/tun_flags` reports `IFF_TUN` (`0x0001`) with `IFF_UP`.

2. **L7 Proxy Tunneling (`internal/engine/l7.go`)**:
   - L7 connections assigned to an Xray node resolve destination IPs cleanly (filtered to IPv4 when dialing through the TUN interface) and bind the outbound socket directly to the TUN device using `SO_BINDTODEVICE` + `SO_MARK` (`tunnelSocketControl`), failing closed if the TUN interface is not up and verified as `IFF_TUN`.

3. **L4 Proxy Tunneling (`internal/engine/l4.go`)**:
   - Manages nftables rules (`inet dnsui_l4`) plus Linux policy routing (`ip rule` / `ip route`) using `fwmark` (`0x0d5f0000`) -> dedicated routing table (`1050`) -> TUN interface.
   - **Strict Anti-Leak Guards**:
     - `tun_mark`: preserves mark across `ct status dnat`.
     - `l4_input`: drops DNAT-marked TUN packets attempting to hit the local host.
     - `l4_tun` (forward hook): enforces `oifname`/`iifname` matches the configured TUN interface **and** `meta oifkind "tun"` / `meta iifkind "tun"`; drops packets otherwise.
     - `l4_post`: masquerades forwarded traffic out via `meta oifkind "tun"`.
     - `l4_count`: drops stale `0x0d5f0000`-marked packets if TUN forwarding is inactive.

## API & Node Configuration

Create or manage Xray nodes via **Nodes > Add Xray Outbound** in the web panel, via `POST /api/v1/xray/nodes`, or via MCP (`create_xray_node`, `start_xray`, `stop_xray`, `restart_xray`, `get_xray_status`).
