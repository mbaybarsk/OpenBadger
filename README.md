<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/openbadger-logo-dark.jpg">
    <source media="(prefers-color-scheme: light)" srcset="assets/openbadger-logo-light.jpg">
    <img src="assets/openbadger-logo-light.jpg" alt="OpenBadger" width="320"/>
  </picture>
</p>

# OpenBadger

OpenBadger is a free, open-source, single-binary, agentless local network scanner that helps IT and security teams discover devices, build hardware inventories, map topology, track IPAM utilization, and stay audit-ready.

## Highlights

- **Single-binary monolith**: Web UI, HTTP API, cron scheduler, active scan worker pool, correlation engine, and MCP server run in one static Go binary (`CGO_ENABLED=0`).
- **Zero external database**: Backed by embedded SQLite (`modernc.org/sqlite`) in WAL mode with automatic embedded schema migrations and consistent online backups (`VACUUM INTO`).
- **Active agentless discovery**: Discovers and inventories devices via **Auto-Badger**, **ICMP**, **ARP & DNS**, **TCP/HTTP/TLS Fingerprinting**, **SNMP (v2c/v3 + LLDP/CDP/ARP/FDB)**, **SSH**, **WinRM**, **SMB**, and **Active Directory (LDAP/LDAPS)**.
- **Inventory, IPAM, Topology, Alerts & Compliance**: Evidence-based asset correlation, subnet IPAM grid, L2/L3 network topology map, change/alert notifications (Webhook, Slack, Discord, Teams, SMTP), compliance reports, and CSV / Ansible / NetBox exports.
- **Enterprise SSO, MFA & Hardened Security**: Local accounts with **TOTP MFA**, **OIDC/SSO** (Microsoft Entra ID, Google Workspace, Okta, Keycloak, Auth0, Authentik, GitHub, generic OIDC) with PKCE and `admin`/`viewer` RBAC, AES-GCM credential encryption at rest, and scoped API Bearer tokens (`read`, `metrics`, `admin`).
- **Native MCP server**: Built-in Streamable HTTP (`/mcp`) and CLI stdio (`openbadger mcp`) server for **Claude Code**, **Claude Desktop**, **Codex**, and **Antigravity** — see [docs/mcp.md](docs/mcp.md).

## Quick Start

```bash
cd openbadger
cp deploy/compose/openbadger.env.example deploy/compose/openbadger.env
# Edit openbadger.env with your own admin password, session secret, and encryption key
make docker-up
```

Or run locally:

```bash
cd openbadger
export OPENBADGER_DATABASE_PATH=./data/openbadger.db
export OPENBADGER_SERVER_ADMIN_USERNAME=admin
export OPENBADGER_SERVER_ADMIN_PASSWORD=change-me
export OPENBADGER_SERVER_ADMIN_SESSION_SECRET=$(openssl rand -hex 32)
export OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY=$(openssl rand -base64 32)
make run
```

## Documentation

- [Install & First Run](docs/install-and-first-run.md) — Docker Compose, standalone binary, reverse proxy setup, backup/restore, and CLI modes
- [Architecture](docs/architecture.md) & [Diagrams](docs/diagrams/README.md) — Monolith design, protocols, security, and observability
- [MCP Server Guide](docs/mcp.md) — Connecting Claude, Codex, and Antigravity via `/mcp` or `openbadger mcp`
- [v0.1 Scope](docs/scope.md) & [Vision](docs/vision.md) — Release scope, constraints, and product direction
- [Changelog](CHANGELOG.md) — Release notes (`v0.1.0`)
- [Security Policy](SECURITY.md) — Vulnerability reporting and deployment security practices
