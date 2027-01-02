# OpenBadger MCP Server

OpenBadger ships with a native, pure-Go **Model Context Protocol (MCP)** server built directly into the single binary — zero external dependencies, zero extra containers. It lets **Claude Code**, **Claude Desktop**, **OpenAI Codex**, and **Antigravity** inspect network inventory, compliance posture, L2/L3 topology, IPAM utilization, alerts, and scan jobs, and (with admin scope) trigger scans and manage asset governance.

---

## Transports

1. **Streamable HTTP (`/mcp`)** — Built into `openbadger server`. Uses the existing API Bearer token / `X-API-Key` / admin session cookie authentication with scope-based access control:
   - `read` token → Read-only tools, resources, and prompts. Admin/write tools are hidden and blocked.
   - `admin` token (or admin session cookie) → Full read + write access (trigger scans, update asset metadata/tags, archive/merge assets, acknowledge events, create sites/target ranges, toggle schedules).
   - `metrics` token → Rejected with HTTP `403 Forbidden`.
2. **CLI stdio (`openbadger mcp`)** — Two modes:
   - **Remote bridge mode** (`--url` / `OPENBADGER_MCP_URL` + `--token` / `OPENBADGER_MCP_TOKEN`): proxies stdio JSON-RPC to any running local, Docker, or LAN OpenBadger `/mcp` endpoint.
   - **Direct local SQLite mode** (`--database` / `OPENBADGER_DATABASE_PATH`, optional `--read-only` / `OPENBADGER_MCP_READ_ONLY`): reads/writes the SQLite database directly using WAL mode. Pass `OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY` if you want `list_credential_profiles` or credentialed `start_scan` in direct mode.

> **Security**: Credential secrets (SNMP communities, SSH/WinRM/AD passwords, private keys) and raw scan job payloads are **never** returned by any MCP tool or resource.

---

## 1. Create an API Token

1. Open OpenBadger in your browser → **Settings → Security & Integrations → API Bearer Tokens**.
2. Create a token:
   - Choose **Read-only API + Metrics** (`read`) for safe read-only AI inspection.
   - Choose **Admin** (`admin`) if you want the assistant to launch scans and update asset governance.
3. Copy the token (`ob_live_...`) and export it or place it in your MCP client config:
   ```bash
   export OPENBADGER_TOKEN="ob_live_..."
   ```

---

## 2. Client Setup

### Claude Code

**Streamable HTTP (recommended when `openbadger server` is running):**
```bash
claude mcp add --transport http openbadger http://127.0.0.1:8080/mcp \
  --header "Authorization: Bearer $OPENBADGER_TOKEN"
```

**Local stdio (direct SQLite, read-only):**
```bash
claude mcp add openbadger -- /path/to/openbadger mcp \
  --database /path/to/openbadger.db --read-only
```

### Claude Desktop

Edit `claude_desktop_config.json` (on macOS `~/Library/Application Support/Claude/claude_desktop_config.json`, on Windows `%APPDATA%\Claude\claude_desktop_config.json`):

**Remote bridge (works with Docker or local server):**
```json
{
  "mcpServers": {
    "openbadger": {
      "command": "openbadger",
      "args": ["mcp", "--url", "http://127.0.0.1:8080"],
      "env": {
        "OPENBADGER_MCP_TOKEN": "ob_live_..."
      }
    }
  }
}
```

**Direct local SQLite:**
```json
{
  "mcpServers": {
    "openbadger": {
      "command": "openbadger",
      "args": ["mcp", "--database", "/path/to/openbadger.db", "--read-only"]
    }
  }
}
```

### OpenAI Codex

Add to `~/.codex/config.toml`:

**Streamable HTTP (recommended):**
```toml
[mcp_servers.openbadger]
url = "http://127.0.0.1:8080/mcp"
bearer_token_env_var = "OPENBADGER_TOKEN"
```

**Stdio bridge:**
```toml
[mcp_servers.openbadger]
command = "openbadger"
args = ["mcp", "--url", "http://127.0.0.1:8080"]
env = { OPENBADGER_MCP_TOKEN = "ob_live_..." }
```

### Antigravity

Add to `mcp_config.json`:

**Streamable HTTP:**
```json
{
  "mcpServers": {
    "openbadger": {
      "serverUrl": "http://127.0.0.1:8080/mcp",
      "headers": {
        "Authorization": "Bearer ob_live_..."
      }
    }
  }
}
```

**Stdio bridge / local SQLite:**
```json
{
  "mcpServers": {
    "openbadger": {
      "command": "openbadger",
      "args": ["mcp", "--url", "http://127.0.0.1:8080"],
      "env": {
        "OPENBADGER_MCP_TOKEN": "ob_live_..."
      }
    }
  }
}
```

---

## 3. CLI Flags & Environment Variables

| Flag | Environment Variable | Description |
| --- | --- | --- |
| `--url` | `OPENBADGER_MCP_URL` | Remote OpenBadger base URL or `/mcp` endpoint (enables bridge mode) |
| `--token` | `OPENBADGER_MCP_TOKEN` | Bearer API token for remote `/mcp` authentication |
| `--database` | `OPENBADGER_DATABASE_PATH` | Local SQLite DB path for direct stdio mode |
| `--read-only` | `OPENBADGER_MCP_READ_ONLY` | Disable admin/write tools in direct stdio mode |
| `--insecure-tls` | `OPENBADGER_MCP_INSECURE_TLS` | Skip TLS verification for self-signed HTTPS endpoints |

All diagnostic logs in `openbadger mcp` are written strictly to `stderr`; `stdout` carries only JSON-RPC frames.

---

## 4. Tools Catalog

### Read-Only Tools (`read` or `admin` scope)

| Tool | Description |
| --- | --- |
| `get_network_summary` | Aggregate counts and breakdowns for assets, jobs, events, observations, and schedules |
| `list_assets` | Search and filter assets by site, keyword query, device type, lifecycle, criticality, tag, provisional, archived, and staleness |
| `get_asset` | Detailed lookup by `asset_id`, `ip`, `mac`, or `hostname` (includes identifiers, addresses, sightings, events, and switch ports) |
| `get_compliance_report` | Inventory completeness grade, verified/owner/reviewed/seen percentages, unreviewed and stale assets |
| `get_topology` | L2/L3 topology graph (LLDP/CDP/FDB/ARP edges, switch port bindings, optional subnet fallback) |
| `get_ipam` | IPv4 subnet utilization grid (active/offline/reserved/free counts and occupied cells) |
| `list_events` | Alert and change events (`new_device`, `mac_ip_drift`, `ssh_host_key_changed`, `critical_asset_offline`) |
| `list_jobs` | Recent discovery jobs with status, targets, and discovery counts (raw payloads redacted) |
| `get_job` | Detailed discovery job results, assets, and findings (raw payloads redacted) |
| `list_sites` | Configured logical sites |
| `list_target_ranges` | Saved CIDR target ranges and exclusions |
| `list_schedules` | Recurring cron discovery schedules |
| `list_scan_profiles` | Reusable scan profiles |
| `list_credential_profiles` | Saved credential profile metadata (all secrets redacted) |
| `lookup_oui` | Offline IEEE OUI MAC vendor lookup |
| `detect_local_subnets` | Detect local IPv4 subnets attached to the OpenBadger host |
| `export_inventory` | Export inventory as `ansible`, `csv`, or `netbox_csv` |

### Admin / Write Tools (`admin` scope only)

| Tool | Description |
| --- | --- |
| `start_scan` | Queue a discovery scan (`auto`, `icmp`, `arp`, `fingerprint`, `snmp`, `ssh`, `winrm`, `smb`, `ad`) |
| `update_asset_metadata` | Partially update lifecycle status, criticality, owner, department, location, tags, or notes |
| `update_asset_tag` | Add or remove a single tag on an asset |
| `archive_asset` | Archive or unarchive an asset |
| `merge_assets` | Merge a duplicate source asset into a target asset |
| `acknowledge_events` | Acknowledge one event or all unacknowledged events |
| `create_site` | Create a logical site/group |
| `create_target_range` | Save a reusable target CIDR range and exclusions |
| `set_schedule_enabled` | Enable or disable a recurring scan schedule |

---

## 5. Resources & Prompts

**Static resources:**
- `openbadger://summary`
- `openbadger://assets`
- `openbadger://compliance`
- `openbadger://topology`
- `openbadger://events`
- `openbadger://sites`
- `openbadger://jobs`
- `openbadger://exports/ansible`

**Resource templates:**
- `openbadger://assets/{asset_id}`
- `openbadger://jobs/{job_id}`
- `openbadger://ipam/{cidr}` (e.g. `openbadger://ipam/192.168.1.0%2F24`)

**Prompts:**
- `network_overview` (optional `site_id`)
- `compliance_audit` (optional `site_id`, `stale_days`)
- `investigate_alerts` (optional `site_id`)
- `investigate_asset` (required `query`)
