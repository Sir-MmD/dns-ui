# Model Context Protocol

Open **Settings > API**, enable the API, and create a token with **MCP (read
only)** scope. Copy the secret when it appears and keep it in your MCP client's
secret store. You can set an expiry and revoke the token from the same page.

Configure the client to use **Streamable HTTP** with the MCP endpoint shown in
settings. It is the panel URL with `mcp` appended to the panel path, for example
`https://panel.example.com:2053/secret/mcp`. Send an
`Authorization: Bearer <MCP token>` header on each request. Use HTTPS for a
remote panel.

The MCP scope provides these tools:

| Tool | Output |
| --- | --- |
| `dns_status` | DNS availability, query count, version, and whitelist mode |
| `dns_groups` | Routing groups in matching order, with forwarding mode, node ID, and rule counts |
| `dns_nodes` | Forwarding nodes and their current health |

Both list tools accept `offset` and `limit`. The first page starts at offset 0
and returns up to 20 items by default. Request up to 50 at a time and pass the
returned `next_offset` to continue.

To check the connection, put your token in the `DNS_UI_MCP_TOKEN` environment
variable and send an initialization request:

```sh
curl -fsS 'https://panel.example.com:2053/secret/mcp' \
  -H "Authorization: Bearer ${DNS_UI_MCP_TOKEN}" \
  -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"connectivity-check","version":"1"}}}'
```
