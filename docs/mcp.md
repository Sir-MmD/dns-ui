# MCP Server (Model Context Protocol)

DNS-UI includes a built-in **MCP server** (Streamable HTTP over `/mcp` and a local `stdio` bridge subcommand) so AI assistants (Claude Desktop, Cursor, Windsurf, etc.) can inspect and manage DNS groups, nodes, Xray TUN tunnels, clients, client auth tokens, logs, and settings.

## Transports

1. **Streamable HTTP (`/mcp`)**:
   - Mounted inside the panel HTTP mux at `<panel_base>/mcp`.
   - Protected by `http.NewCrossOriginProtection()` against cross-origin browser requests (`403 Forbidden`).
   - Authenticated with `Authorization: Bearer <token>` (or an admin session cookie with `X-DNS-UI: 1` for mutations).

2. **Stdio CLI Bridge (`dns-ui mcp`)**:
   ```bash
   dns-ui mcp --url https://panel.example.com/<secret>/mcp --token dns-ui_...
   ```
   Flags:
   - `--url` (or `DNS_UI_MCP_URL`): panel `/mcp` endpoint URL
   - `--token` (or `DNS_UI_MCP_TOKEN`): bearer API/MCP token

## Token Scopes & Settings

Configure MCP under **Settings > API**:
- **Enabled**: turns `/mcp` on or off (`403` when disabled).
- **Read-only mode**: allows inspection tools (`get_status`, `list_groups`, `list_nodes`, `list_clients`, `query_logs`, `get_xray_status`, etc.) while blocking mutating tools.
- **Scoped Tokens**: under **Settings > API > Tokens**, create tokens with:
  - `Full (API + MCP)` (`scope: ""`): works for both REST `/api/v1/*` and `/mcp`.
  - `MCP only` (`scope: "mcp"`): works **only** on `/mcp` and is rejected (`401 Unauthorized`) on REST API endpoints.
