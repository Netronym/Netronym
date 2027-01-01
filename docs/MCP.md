# Connecting an AI assistant (MCP)

Netronym is an [MCP](https://modelcontextprotocol.io) server, so AI assistants (VS Code
Copilot, Claude, Cursor and others) can answer questions about your DNS and make changes:
"why is my TV's app blocked?", "what did the kids' tablet look up tonight?", "block
tracker.example for the IoT group", "add an A record for nas.home.arpa".

The server is at `<web address>[base_path]/api/v1/mcp` (Streamable HTTP, answers as JSON). It
needs an API token, sent as `Authorization: Bearer <token>`.

## The token decides what the assistant may do

The assistant works with the permissions of the token's user. Tools the user's roles cannot
use are not offered, and the API checks every call again, exactly as for the web UI:
per-zone access lists, `[http] read_only` and `[http] acl` all apply. On a cluster secondary,
changes go to the primary as usual.

For an assistant that should only look, create a user in a role with View access (for example
Dashboard, Logs and Filtering), then an API token for it: *Administration → Users → API
token*. To let it change filtering too, give the role Modify on Filtering.

## Tools

| Tool | Needs | What it does |
| --- | --- | --- |
| `server_status` | Dashboard View | Version, uptime, listeners, lifetime query counters, protection state, alerts (`node`: another node's status; `cluster`: this node's status with every node's alerts). |
| `get_statistics` | Dashboard View | Counters, series and top lists (`span`, `limit`, `node`). |
| `get_upstream_health` | Dashboard View | Per-upstream latency percentiles, error and timeout rates, circuit breaker state and share of traffic over the last 10 minutes, with DNSSEC verdicts, EDE codes and answer checks (`node`). |
| `get_operations_status` | Settings View | This node's probes of its own listeners, its certificates with expiry and the watchdog (checks, restarts, newest dump). |
| `search_query_log` | Logs View | Recent queries (`name`, `client`, `group`, `kind`, `qtype`, `rcode`, `minutes`, `limit`, `node`). |
| `list_anomalies` | Logs View | Unusual activity per device with its evidence (`state`, `kind`, `node`); never changes anything. |
| `list_changes` | Administration View | The change history, newest first, with the difference (`actor`, `action`, `target`, `since`, `limit`, `node`). Secrets are never shown. |
| `check_domain` | Filtering View | Why a name is blocked or allowed for a client. |
| `resolve` | DNS client View | Asks this server, or another name server, and shows the answer. |
| `list_zones`, `get_records` | Zones View | Hosted zones and their records. |
| `list_clients`, `list_groups`, `get_filtering` | Filtering View | Clients and devices seen, groups, rules, lists, rewrites. |
| `get_cache` | Cache View | Cache entries for a name, and cache size advice. |
| `block_domain`, `unblock_domain` | Filtering Modify | Everywhere, for a `group`, or for a `client`. |
| `pause_protection`, `set_protection` | Filtering Modify | Pause blocking for some minutes, for everyone or one group or client (`client`/`group`), or switch it off and on. |
| `add_rewrite`, `delete_rewrite` | Filtering Modify | DNS rewrites. |
| `refresh_filter_lists` | Filtering Modify | Download the filter lists now. |
| `add_record`, `delete_record` | Modify on the zone | Records in primary zones. |
| `flush_cache` | Cache Delete | One name and below, or everything. |

Tools carry MCP annotations (`readOnlyHint`, `destructiveHint`), so assistants can ask before
deleting.

## VS Code

`.vscode/mcp.json` (or the user-level MCP configuration):

```json
{
  "inputs": [
    { "id": "netronym-token", "type": "promptString", "description": "Netronym API token", "password": true }
  ],
  "servers": {
    "netronym": {
      "type": "http",
      "url": "https://dns.example.com:8453/api/v1/mcp",
      "headers": { "Authorization": "Bearer ${input:netronym-token}" }
    }
  }
}
```

## Other assistants

Any client that speaks MCP over Streamable HTTP and can send a header works; give it the URL
and the `Authorization` header. For clients that only start local programs, a bridge such as
`npx mcp-remote https://dns.example.com:8453/api/v1/mcp --header "Authorization: Bearer
<token>"` connects them.

## Notes

- Requests that carry a browser `Origin` from another site are refused (DNS rebinding).
- Each tool call is logged with the user and the tool's name.
- Outputs are capped at 100,000 characters; narrow the request (a `limit`, a `name`) for more.
- Tested with the official MCP Inspector (`scripts/mcp-interop.sh`).
