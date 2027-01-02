# Changelog

All notable changes to OpenBadger are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0]

Initial public release of OpenBadger as a single-binary, zero-CGO (`CGO_ENABLED=0`) Go monolith backed by embedded SQLite.

### Added

- **Single-Binary Monolith & Embedded Storage**:
  - Unified Go binary (`openbadger`) with CLI modes: `server` (default), `migrate`, `mcp`, and `--version`.
  - Embedded pure-Go SQLite (`modernc.org/sqlite`) in WAL mode with automatic embedded migrations (`0001`–`0009`).
  - Consistent online SQLite backups (`VACUUM INTO`) via Web UI (**Settings → Security & Integrations**) and `GET /api/v1/admin/backup`.
- **Active Agentless Discovery Engine**:
  - In-process worker pool and cron scheduler with saved target ranges (CIDR, ranges, exclusions, automatic local subnet detection), scan profiles, recurring schedules, and job detail/finding history.
  - Supported active protocols: **Auto-Badger** (`auto`), raw IPv4 **ICMP** (`icmp`), **ARP & DNS** (`arp`), **TCP/HTTP/TLS fingerprinting** (`fingerprint`), **SNMP v2c/v3** (`snmp` — system, interfaces, ARP, FDB, LLDP/CDP), **SSH** (`ssh` — Linux/Unix OS plus deep hardware, disk, and security inventory), **WinRM** (`winrm` — Windows CIM/PowerShell OS plus hardware, BitLocker, and TPM inventory), **SMB** (`smb`), and **Active Directory LDAP/LDAPS** (`ad`).
- **Evidence-Based Correlation & Asset Governance**:
  - Normalized observation pipeline correlating strong (serial number, BIOS/system UUID, SNMP engine ID, SSH host key fingerprint, machine ID, AD object GUID), medium (MAC, hostname/FQDN), and weak (IP) identifiers into provisional and verified assets.
  - Logical sites/groups (`default` pre-seeded) for isolating overlapping private IP ranges.
  - Asset governance workflows: lifecycle status, criticality, owner, department, location, tags, notes, hardware details, merge, archive/unarchive, bulk updates, and delete.
- **IPAM, Topology, Alerts & Compliance**:
  - IPv4 subnet IPAM grid (`/ipam`, `/api/v1/ipam`).
  - L2/L3 network topology visualization (`/topology`, `/api/v1/topology`) from LLDP, CDP, FDB, and ARP data.
  - Change and alert events (`new_device`, `mac_ip_drift`, `ssh_host_key_changed`, `critical_asset_offline`) with notification channels for `webhook`, `slack`, `discord`, `teams`, and `email` (SMTP).
  - Compliance completeness reporting (`/reports`, `/api/v1/reports/compliance`, `/reports/snapshot.csv`).
- **Exports, Observability & Native MCP Server**:
  - Exports: paginated JSON API (`/api/v1/assets?limit=&offset=`, up to 5,000 assets), CSV (`/api/v1/assets.csv`), Ansible dynamic inventory (`/api/v1/exports/ansible`), and NetBox device import CSV (`/api/v1/exports/netbox.csv`).
  - Health and readiness probes (`/healthz`, `/readyz` verifying live SQLite connectivity), Prometheus `/metrics`, optional admin-gated `/debug/*` endpoints, and configurable observation retention.
  - Native pure-Go **Model Context Protocol (MCP)** server via Streamable HTTP (`/mcp`) and CLI stdio (`openbadger mcp` in remote bridge or direct local SQLite mode).
- **Container & Deployment Packaging**:
  - Multi-stage Alpine container running as non-root `openbadger` user with `setcap cap_net_raw+ep`, built-in `HEALTHCHECK` against `/readyz`, Docker Compose setup with `cap_add: [NET_RAW]`, and optional Linux `network_mode: host` guidance for L2 ARP discovery.

### Security

- **Encryption at Rest**: AES-GCM encryption (`OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY`) for scan credential profiles, SSO client secrets, and notification channel secrets, with redaction across UI, API, MCP, and structured logs.
- **Authentication, MFA & Enterprise SSO**:
  - Local user management with bcrypt password hashing, per-user TOTP MFA, one-time recovery codes, and one-time initial admin bootstrap when `local_users` is empty.
  - Enterprise OIDC/SSO support (Microsoft Entra ID, Google Workspace, Okta, Keycloak, Auth0, Authentik, GitHub, generic OIDC) with PKCE, `admin`/`viewer` RBAC, domain/email/group allowlists, and break-glass local login fallback.
  - Scoped API Bearer tokens (`read`, `metrics`, `admin`) with expiration and revocation.
- **HTTP & Runtime Hardening**:
  - Cross-origin CSRF protection (`http.CrossOriginProtection`) with optional `OPENBADGER_SERVER_PUBLIC_URL` trusted origin.
  - Sliding-window rate limiting on login and MFA verification attempts.
  - Strict HTTP security headers (`Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Strict-Transport-Security` over HTTPS).
  - Opt-in trusted reverse proxy header handling (`OPENBADGER_SERVER_TRUST_PROXY_HEADERS=true`, disabled by default).
  - MCP Streamable HTTP Origin validation and token scope enforcement (`metrics` tokens rejected; admin tools hidden/blocked for `read` tokens).
  - Startup warnings when placeholder encryption keys, session secrets, or admin passwords are detected.
