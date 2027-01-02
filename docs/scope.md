# OpenBadger v0.1 Scope

## Release Intent

OpenBadger v0.1 (`v0.1.0`) is the first usable release of OpenBadger as a **single-binary, zero-CGO Go monolith backed by embedded SQLite**.

Its goal is to give small and mid-sized IT teams a self-hosted, agentless network discovery, hardware inventory, IPAM, topology, and compliance tool that is:

- easy to install in minutes (single container or single static binary)
- zero external database overhead (embedded SQLite in WAL mode)
- practical across mixed Windows, Linux/Unix, and network environments
- secure by default and ready for automation and AI tooling

## v0.1 Target Environment

- single organization
- logical sites/groups (`default` pre-seeded, supporting multi-VLAN / multi-subnet organization)
- up to 5,000 devices per query/export window
- mixed environments:
  - Windows servers and workstations
  - Linux and Unix hosts
  - switches, routers, firewalls, access points, printers, UPSes, and appliances
- Docker Compose or standalone single-binary deployment

## In Scope for v0.1

### 1. Platform & Deployment

- **Single static binary** (`CGO_ENABLED=0`) with CLI modes:
  - `server` (default)
  - `migrate`
  - `mcp` (remote `/mcp` stdio bridge or direct local SQLite stdio)
  - `--version`
- **Storage**: Embedded SQLite (`modernc.org/sqlite`) in WAL mode with automatic embedded migrations (`migrations/0001`–`0009`) and online `VACUUM INTO` backups.
- **Deployment**: Non-root Docker image + Docker Compose (`cap_add: [NET_RAW]`, built-in `/readyz` healthcheck, optional Linux `network_mode: host` for L2 ARP) or standalone Linux/Windows/macOS binary.

### 2. Logical Organization, Targeting & Scheduling

- **Logical sites/groups**: Pre-seeded `default` site plus optional custom sites to isolate overlapping private IP space.
- **Target ranges**: CIDRs, IP ranges, single IPs, exclusions, and automatic local subnet detection.
- **Scan profiles**: Protocol capability, timeout, retry count, concurrency, rate limit, and optional credential profile.
- **Recurring schedules**: Cron-based schedules evaluated in-process by the built-in scheduler.
- **Job tracking**: Queued, running, completed, and failed jobs with timestamps, discovered assets, protocol breakdown, findings, and error summaries.

### 3. Credential Handling & Security

- **Credential profiles**: Encrypted at rest (AES-GCM via `OPENBADGER_SERVER_CREDENTIAL_ENCRYPTION_KEY`) for SNMPv2c, SNMPv3, SSH (password or private key), WinRM, SMB, and Active Directory LDAP/LDAPS, with in-UI connection testing and optional Auto-Badger opt-in.
- **Secret hygiene**: Credentials and raw scan payloads are never returned in plaintext in UI, API, MCP responses, or structured logs.
- **Authentication & RBAC**:
  - Local user accounts with bcrypt password hashes, TOTP MFA, and recovery codes.
  - Enterprise SSO/OIDC (Entra ID, Google, Okta, Keycloak, Auth0, Authentik, GitHub, generic OIDC) with PKCE, group/domain/email policies, `admin`/`viewer` role mapping, and break-glass local login fallback.
  - Scoped API Bearer tokens (`read`, `metrics`, `admin`).
- **Web hardening**: Cross-origin CSRF protection, login/MFA rate limiting, strict security headers (CSP, HSTS over HTTPS, `X-Frame-Options: DENY`), and optional trusted reverse proxy header support.

### 4. Active Discovery & Inventory Protocols

- **Auto-Badger (`auto`)**: Multi-stage discovery combining liveness/ARP, service fingerprinting, and credentialed enrichment.
- **ICMP (`icmp`)**: Raw IPv4 echo liveness checks with RTT and TTL collection.
- **ARP & DNS (`arp`)**: Local L2 neighbor discovery, MAC/IP correlation, reverse DNS, and offline IEEE OUI vendor lookup.
- **TCP/HTTP/TLS Fingerprinting (`fingerprint`)**: Port probes, HTTP headers/titles, TLS certificate inspection, and device classification.
- **SNMP v2c/v3 (`snmp`)**: System metadata, interfaces, ARP tables, bridge/FDB tables, and LLDP/CDP neighbor discovery.
- **SSH (`ssh`)**: Linux/Unix OS, kernel, architecture, host key fingerprint, machine ID, plus deep hardware, disk, and security posture inventory.
- **WinRM (`winrm`)**: Windows CIM/PowerShell OS, domain/workgroup, manufacturer/model/serial/BIOS UUID, network interfaces, and deep hardware/BitLocker/TPM inventory (HTTPS preferred, HTTP opt-in).
- **SMB (`smb`)**: Windows/Samba host identification and OS/domain hints.
- **Active Directory LDAP/LDAPS (`ad`)**: Domain computer inventory, OS metadata, and AD object GUID correlation.

### 5. Inventory, Correlation, IPAM, Topology, Alerts & Compliance

- **Evidence-based correlation**: Strong (serial, BIOS/system UUID, SNMP engine ID, SSH host key fingerprint, machine ID, AD object GUID), medium (MAC, hostname/FQDN), and weak (IP) identifiers; provisional vs verified assets; merge, archive/unarchive, delete, and bulk governance actions.
- **Asset metadata**: Lifecycle status, criticality, owner, department, location, tags, notes, and hardware details.
- **IPAM grid** (`/ipam`, `/api/v1/ipam`): IPv4 subnet occupancy visualization.
- **L2/L3 Topology** (`/topology`, `/api/v1/topology`): Interactive neighbor/port map built from LLDP, CDP, FDB, and ARP data.
- **Change & alert events** (`/events`, `/api/v1/events`): `new_device`, `mac_ip_drift`, `ssh_host_key_changed`, `critical_asset_offline`, with notifications via `webhook`, `slack`, `discord`, `teams`, and `email` (SMTP).
- **Compliance reports** (`/reports`, `/api/v1/reports/compliance`, `/reports/snapshot.csv`): Inventory completeness scoring and stale/unreviewed asset tracking.

### 6. Exports, Operations & AI Integration

- **Exports**: CSV (`/api/v1/assets.csv`), Ansible dynamic inventory (`/api/v1/exports/ansible`), NetBox CSV (`/api/v1/exports/netbox.csv`), plus paginated asset JSON API (`?limit=&offset=`, up to 5,000 assets).
- **Observability**: Structured JSON logs, `/healthz`, `/readyz` (SQLite connectivity check), Prometheus `/metrics`, optional admin-gated `/debug/*`, observation retention, and online SQLite backup downloads (`/api/v1/admin/backup`).
- **Native MCP Server**: Streamable HTTP (`/mcp`) and CLI stdio (`openbadger mcp`) for AI assistants with scope enforcement.

## Out of Scope for v0.1

The following are explicitly out of scope for v0.1:

- separate distributed collector or sensor binaries
- external PostgreSQL database support
- passive packet capture (PCAP / SPAN / TAP)
- NetFlow / IPFIX flow ingestion and traffic analytics
- software package inventory and license management
- patch management and vulnerability scanning
- endpoint agents
- IDS / IPS / NDR / SIEM features
- MSP multi-tenancy
- full CMDB change-management workflows
- Kubernetes-first deployment charts/operators
- third-party plugin marketplace

## Known Constraints

- ICMP liveness checks require `CAP_NET_RAW` (or elevated privileges) on Linux.
- Local L2 ARP discovery and automatic host subnet detection inside Docker require `network_mode: host` on Linux; bridged containers only see the bridge subnet at Layer 2 (use SNMP router/switch ARP tables for remote VLANs).
- Active discovery only reaches subnets routable from the OpenBadger host.
- Devices that drop probes and do not appear in router/switch SNMP ARP/FDB tables may not be discovered in v0.1.
- Embedded SQLite is optimized for single-instance deployments rather than multi-node active-active clustering.

## Definition of Done for v0.1.0

OpenBadger v0.1.0 is ready when a user can:

1. deploy the single-binary monolith via Docker Compose or standalone binary with embedded SQLite
2. sign in with the bootstrapped local admin account (and optionally enable TOTP MFA or Enterprise OIDC/SSO)
3. define target ranges and encrypted credential profiles
4. run on-demand and scheduled active discovery scans (Auto-Badger, ICMP, ARP, Fingerprint, SNMP, SSH, WinRM, SMB, AD)
5. inspect correlated assets, hardware details, IPAM utilization, L2/L3 topology, alert events, and compliance posture
6. export inventory via CSV, Ansible, NetBox, or inspect/operate via MCP
7. verify health/readiness (`/healthz`, `/readyz`), Prometheus `/metrics`, and consistent SQLite backup/restore
