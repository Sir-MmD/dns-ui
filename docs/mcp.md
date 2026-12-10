# MCP Server (Model Context Protocol)

DNS-UI includes a built-in **MCP server** (Streamable HTTP over `/mcp` and a local `stdio` bridge subcommand) so AI assistants (Claude Desktop, Cursor, Windsurf, etc.) can inspect and manage DNS groups, nodes, Xray TUN tunnels, clients, client auth invites, logs, and settings.

## Security Model

- **Secure by default**: `MCP` ships **disabled** (`enabled: false`, `read_only: true`) until explicitly turned on in **Settings > API**.
- **Strict token scope isolation**:
  - `REST API only` (`scope: ""`): works only on `/api/v1/*`; **rejected (`401`) on `/mcp`**.
  - `MCP (Read-Only)` (`scope: "mcp_ro"`): works **only** on `/mcp` (rejected with `401` on REST `/api/v1/*`), hides mutating tools from `tools/list`, and blocks all mutating calls even if global `Read-only mode` is turned off.
  - `MCP (Read & Write)` (`scope: "mcp"`): works **only** on `/mcp` (rejected with `401` on REST `/api/v1/*`) and respects the global `Read-only mode` switch.
- **Origin, body-size & brute-force guards**:
  - Protected by Go stdlib `http.NewCrossOriginProtection()` (`403 Forbidden` on cross-origin browser requests).
  - JSON-RPC POST request bodies are capped at `64 KiB` (`413 Payload Too Large`), and session tables are bounded.
  - Repeated invalid bearer tokens trigger `429 Too Many Requests` brute-force lockout and audit logging.
- **Secret redaction**: MCP responses and resources redact outbound Xray credentials (`outbound_uri` / `outbound_json` / host binary paths), Cloudflare/Telegram tokens, SSL key paths, and the secret panel admin path.

## Transports

1. **Streamable HTTP (`/mcp`)**:
   - Mounted inside the panel HTTP mux at `<panel_base>/mcp`.
   - Authenticated with `Authorization: Bearer <mcp_token>` (or an admin session cookie with `X-DNS-UI: 1`).

2. **Stdio CLI Bridge (`dns-ui mcp`)**:
   ```bash
   dns-ui mcp --url https://panel.example.com/<secret>/mcp --token dns-ui_...
   ```
   Flags:
   - `--url` (or `DNS_UI_MCP_URL`): panel `/mcp` endpoint URL
   - `--token` (or `DNS_UI_MCP_TOKEN`): dedicated MCP bearer token (`mcp_ro` or `mcp`)
