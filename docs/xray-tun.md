# Forwarding through Xray-core TUN

Run Xray-core and the DNS-UI panel in the same Linux network namespace. A
host-network DNS-UI container can use a TUN created by Xray on the host. DNS-UI
needs permission to set socket marks and, for Layer 4, to manage nftables.
Xray needs access to `/dev/net/tun` and permission to configure its interface.
Use Xray-core v26.11.9 or a newer release with native Linux TUN support.

## Configure Xray

Add a native TUN inbound to your Xray configuration and route its inbound tag to
your existing outbound. The example uses an outbound tagged `proxy`; change the
tag to match your configuration. For Layer 4 UDP, configure an outbound that
supports UDP. Keep the TUN's automatic system routes and DNS settings disabled
so regular host traffic and Xray's outbound connection use the host's normal
routes.

```json
{
  "inbounds": [
    {
      "tag": "dns-ui-tun",
      "port": 0,
      "protocol": "tun",
      "settings": {
        "name": "xray0",
        "mtu": 1500,
        "gateway": ["198.18.0.1/30"]
      }
    }
  ],
  "routing": {
    "rules": [
      {
        "type": "field",
        "inboundTag": ["dns-ui-tun"],
        "outboundTag": "proxy"
      }
    ]
  }
}
```

Use an unused IPv4 subnet for the TUN. Validate the complete configuration
with `xray run -test -config /path/to/config.json`, then start Xray.

## Configure Linux routing

With Xray running, install the following as root. This example uses a dedicated
routing table and rule priority. If either is already taken on your host,
choose unused numbers. Keep the mask and mark as shown.

```sh
ip -4 route replace unreachable default metric 32767 table 30260
ip -4 rule add priority 11000 fwmark 0x0d5f0000/0xffff0000 lookup 30260
ip -4 route replace default dev xray0 src 198.18.0.1 metric 10 table 30260
sysctl -w net.ipv4.conf.xray0.rp_filter=2
```

Install the policy rule and unreachable route once through your host network
configuration. Restore the device route and the per-interface sysctl whenever
Xray recreates the interface, for example with an Xray service post-start
script. Loose reverse-path filtering lets Linux receive the reverse Layer 4
packets that Xray injects on the TUN. Layer 4 also needs IPv4 forwarding and
your host firewall must allow its forwarded traffic on `xray0`.

Confirm that the first lookup selects `xray0` with source `198.18.0.1` and the
unmarked lookup selects the normal device.

```sh
ip -4 route get 192.0.2.1 mark 0x0d5f0000
ip -4 route get 192.0.2.1
```

## Enable it in DNS-UI

Open **Nodes**, edit **This server**, and enter `xray0` in **Xray TUN
interface**. Set the DNS groups you want to tunnel to forward to **This
server**. For Layer 4, keep the same pool IP and protocol/port setup used by
direct forwarding. The TUN handles outbound IPv4 destinations. IPv6 clients
can still connect to the panel's IPv6 address for Layer 7 forwarding.

Test a configured Layer 7 host and any configured Layer 4 TCP or UDP services
from an authorized client. With Xray stopped, new tunneled connections should
fail until it and the device route are back. DNS-UI's resolver, panel and remote
nodes continue to use their existing paths. Clear the interface on **This
server** to restore direct forwarding there.
