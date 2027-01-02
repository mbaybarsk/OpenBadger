# OpenBadger Architecture

## 1. Overview

OpenBadger is a **single-binary, zero-CGO (`CGO_ENABLED=0`) Go monolith** designed for agentless active network discovery, hardware inventory, IPAM, topology mapping, and compliance tracking on local networks.

All subsystems run in one process backed by an embedded **SQLite** database (`modernc.org/sqlite`) in WAL mode with automatic embedded schema migrations (`migrations/0001` through `0009`):

- **Web UI & HTTP API**: Server-rendered HTML UI and JSON/CSV API covering the dashboard, assets and asset detail, discovery jobs, recurring schedules, IPAM subnet grid (`/ipam`), L2/L3 network topology (`/topology`), change/alert events (`/events`), compliance reports (`/reports`), settings, and inventory exports.
- **Cron Scheduler & Retention**: Evaluates recurring cron schedules, enqueues scan jobs, detects offline critical assets, and enforces observation retention (`OPENBADGER_SERVER_OBSERVATION_RETENTION`, default `720h`).
- **In-Process Scan Worker Pool**: Claims queued jobs and executes active agentless protocol scans directly (**Auto-Badger**, **ICMP**, **ARP & DNS**, **TCP/HTTP/TLS Fingerprinting**, **SNMP v2c/v3**, **SSH**, **WinRM**, **SMB**, and **Active Directory LDAP/LDAPS**).
- **Observation & Correlation Engine**: Stores immutable normalized observations, correlates them into durable assets and sightings using tiered identifier strength, and records change/alert events for notification dispatch.
- **Native MCP Server**: Exposes read and admin inventory/discovery capabilities over Streamable HTTP (`/mcp`) and CLI stdio (`openbadger mcp`).
- **Embedded SQLite Storage**: Single-file SQLite database running with `PRAGMA journal_mode = WAL`, `PRAGMA foreign_keys = ON`, `PRAGMA busy_timeout = 5000`, and `PRAGMA synchronous = NORMAL`, serialized through a single writer connection pool for predictable concurrency.

> **Architecture note for v0.1**: OpenBadger v0.1 intentionally ships with no separate collector or sensor binaries, no external PostgreSQL dependency, and no passive packet capture (PCAP) or NetFlow/IPFIX ingestion.

## 2. High-Level Flow

```text
+-------------------------------------------------------------------------+
|                    OpenBadger Single-Binary Monolith                    |
|-------------------------------------------------------------------------|
|  Web UI & HTTP API  |  Native MCP Server   |  Cron Scheduler & Alerts   |
|  (/api/v1/*, /ui)   |  (/mcp, stdio CLI)   |  (cron, retention, notify) |
|-------------------------------------------------------------------------|
|                In-Process Scan Worker Pool (CGO_ENABLED=0)              |
|    Auto-Badger | ICMP | ARP/DNS | Fingerprint | SNMP | SSH | WinRM      |
|                        | SMB | Active Directory (LDAP/LDAPS)            |
|-------------------------------------------------------------------------|
|                   Observation & Correlation Engine                      |
|      Strong / Medium / Weak Identifiers -> Assets, Sightings, Events    |
|-------------------------------------------------------------------------|
|        Embedded SQLite (modernc.org/sqlite, WAL mode, 1 DB file)        |
+-------------------------------------------------------------------------+
```

See also [docs/diagrams/openbadger-architecture.md](diagrams/openbadger-architecture.md) and [docs/diagrams/openbadger-observation-flow.md](diagrams/openbadger-observation-flow.md).

## 3. Core Concepts

- **Site (Logical Group)**: Lightweight organizational scope (pre-seeded with `default`) used to group local subnets, VLANs, floors, or buildings and isolate overlapping private IP space.
- **Target Range**: Saved CIDR block, IP range, or single IP with optional exclusion lists, assisted by automatic local host subnet detection.
- **Credential Profile**: Encrypted-at-rest protocol credentials for SNMPv2c/v3, SSH (password or private key), WinRM, SMB, and Active Directory LDAP/LDAPS, with optional participation in Auto-Badger scans.
- **Scan Profile**: Reusable protocol configuration specifying capability (`auto`, `icmp`, `arp`, `fingerprint`, `snmp`, `ssh`, `winrm`, `smb`, `ad`), timeout, retries, concurrency, rate limit, and optional credential profile.
- **Schedule**: Recurring cron rule binding a target range and a scan profile.
- **Job**: Queued unit of active discovery work claimed and executed in-process by the worker pool, with status tracking, discovered asset summaries, and findings.
- **Observation**: Immutable normalized evidence emitted by an active protocol scanner.
- **Asset & Sightings**: Correlated representation of a device with lifecycle status, criticality, owner/department/location/tags/notes, hardware details, and merge/archive/delete workflows:
  - **Strong identifiers**: Serial number, BIOS/system UUID, SNMP engine ID, SSH host key fingerprint, Linux machine ID, Active Directory object GUID.
  - **Medium identifiers**: MAC address, normalized hostname / FQDN.
  - **Weak identifiers**: IP address (creates provisional assets until corroborated by stronger evidence).

## 4. Supported Active Discovery Protocols

| Capability | Protocol / Method | What It Collects |
| --- | --- | --- |
| `auto` | Auto-Badger orchestrated scan | Runs fast liveness/neighbor discovery, service fingerprinting, and automatic credentialed enrichment (SNMP/SSH/WinRM/SMB) in one workflow |
| `icmp` | Raw IPv4 ICMP echo | Host liveness, RTT, TTL (requires `CAP_NET_RAW` / root on Linux) |
| `arp` | Local L2 ARP & DNS | Local neighbor MAC/IP bindings, reverse DNS, and OUI vendor enrichment (benefits from `network_mode: host` in Docker on Linux) |
| `fingerprint` | TCP / HTTP / TLS probing | Open service ports, HTTP titles/headers, TLS certificate metadata, and device-type classification |
| `snmp` | SNMP v2c / v3 | System metadata (`sysName`, `sysDescr`, `sysObjectID`, uptime), interfaces, ARP tables, bridge/FDB tables, and LLDP/CDP neighbor links |
| `ssh` | SSH (password or private key) | Linux/Unix OS, kernel, architecture, host key fingerprint, machine ID, plus deep hardware, disk, and security inventory |
| `winrm` | WinRM (HTTPS preferred, optional HTTP) | Windows CIM/PowerShell OS, domain/workgroup, hardware, serial/BIOS UUID, BitLocker, and TPM security inventory |
| `smb` | SMB | Windows/Samba host metadata, domain/workgroup, OS hints, and SMB signing/dialect details |
| `ad` | Active Directory LDAP / LDAPS | Domain computer accounts, OS/version, DNS hostnames, AD object GUIDs, and last logon metadata |

## 5. Inventory, Topology, IPAM, Alerts & Exports

- **Subnet IPAM Grid** (`/ipam`, `/api/v1/ipam`): Visualizes IPv4 subnet utilization across active, offline, reserved, and free addresses.
- **L2/L3 Network Topology** (`/topology`, `/api/v1/topology`): Builds switch-to-device and switch-to-switch topology maps from LLDP, CDP, FDB, and ARP observations.
- **Change & Alert Events** (`/events`, `/api/v1/events`): Tracks `new_device`, `mac_ip_drift`, `ssh_host_key_changed`, and `critical_asset_offline` events, with notification delivery via `webhook`, `slack`, `discord`, `teams`, and `email` (SMTP).
- **Compliance Reporting** (`/reports`, `/api/v1/reports/compliance`, `/reports/snapshot.csv`): Scores inventory completeness (verified, owned, reviewed, recently seen) and highlights unreviewed or stale devices.
- **Exports & Pagination**:
  - Asset API pagination via `?limit=&offset=` (supporting up to 5,000 assets per query).
  - Standard CSV (`/api/v1/assets.csv`), Ansible dynamic inventory JSON (`/api/v1/exports/ansible`), and NetBox device import CSV (`/api/v1/exports/netbox.csv`).

## 6. Security Architecture

- **Credential & Secret Encryption at Rest**: Credential profiles, SSO client secrets, and notification channel secrets are encrypted with AES-GCM using `OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY` and never returned in plaintext via UI, API, or MCP.
- **Authentication & RBAC**:
  - Local user accounts with bcrypt password hashing, per-user TOTP MFA, and one-time recovery codes.
  - Enterprise SSO/OIDC (Microsoft Entra ID, Google Workspace, Okta, Keycloak, Auth0, Authentik, GitHub, or generic OIDC) with PKCE, group/domain/email restrictions, and `admin`/`viewer` role mapping.
  - Break-glass local login fallback if `OPENBADGER_SERVER_DISABLE_LOCAL_LOGIN=true` is set and no SSO providers remain enabled.
- **Scoped API Bearer Tokens**: Issued tokens (`Authorization: Bearer <token>` or `X-API-Key`) are stored hashed and scoped to `read`, `metrics`, or `admin`.
- **Web & HTTP Hardening**:
  - Cross-origin CSRF protection via Go's `http.CrossOriginProtection` (with optional `OPENBADGER_SERVER_PUBLIC_URL` trusted origin).
  - Sliding-window rate limiting on login and MFA verification attempts.
  - Security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Strict-Transport-Security` over HTTPS).
  - Optional trusted reverse proxy header handling (`OPENBADGER_SERVER_TRUST_PROXY_HEADERS=true`) disabled by default.
  - Structured JSON logging with automatic redaction of sensitive fields.
- **Container Hardening**: Ships as a minimal Alpine image running as the non-root `openbadger` user with only `cap_net_raw+ep` applied to the binary for ICMP echo probes.

## 7. Observability, Operations & MCP

- **Health & Readiness Probes**:
  - `GET /healthz`: Liveness probe returning HTTP `200 OK`.
  - `GET /readyz`: Readiness probe that verifies live SQLite connectivity via `PingContext` (used by the container `HEALTHCHECK`).
- **Metrics**: Prometheus exposition at `GET /metrics` (protected by `metrics`/`read`/`admin` token by default, or optionally public via `OPENBADGER_SERVER_METRICS_PUBLIC=true`).
- **Optional Debug Endpoints**: Disabled by default; enabled with `OPENBADGER_SERVER_DEBUG_ENDPOINTS=true` and gated to `admin` scope (`/debug/vars`, `/debug/jobs`, `/debug/observations`, etc.).
- **Consistent Online Backups**: Atomic SQLite snapshot downloads via `VACUUM INTO` from **Settings → Security & Integrations** (`/settings/backup/download`) or `GET /api/v1/admin/backup` (`admin` scope).
- **Native MCP Server**:
  - **Streamable HTTP** at `/mcp` with Origin validation and API token scope enforcement (`read` vs `admin`; `metrics` tokens are rejected).
  - **CLI stdio** via `openbadger mcp` supporting both remote `/mcp` bridge mode and direct local SQLite mode (with optional `--read-only`). See [docs/mcp.md](mcp.md).
