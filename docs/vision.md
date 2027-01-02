# OpenBadger Vision

## Mission

OpenBadger is a free, open-source, agentless asset discovery and hardware inventory platform for internal IT and security teams.

Its purpose is to give organizations a clear, evidence-based view of devices on their networks — without endpoint agents, heavy infrastructure, or paid per-asset licensing.

## Problem Statement

IT teams need accurate, up-to-date inventory across mixed environments that include:

- Windows servers and workstations
- Linux and Unix systems
- switches, routers, firewalls, access points, printers, UPSes, and other SNMP-capable devices
- unmanaged or lightly managed appliances and IoT devices

Many existing inventory tools are expensive, closed-source, agent-heavy, or burdened with distributed database and collector infrastructure that small and mid-sized teams do not want to maintain. OpenBadger focuses on delivering core discovery, inventory, topology, IPAM, and compliance visibility in a single, dependable binary.

## Product Statement

OpenBadger discovers, identifies, and inventories devices using:

- a **single-binary, zero-CGO Go monolith** backed by embedded **SQLite** in WAL mode
- **agentless active discovery** via Auto-Badger, ICMP, ARP/DNS, TCP/HTTP/TLS fingerprinting, SNMP (v2c/v3), SSH, WinRM, SMB, and Active Directory (LDAP/LDAPS)
- **scheduled and on-demand scans** with encrypted-at-rest credentials
- **evidence-based correlation** of immutable observations into durable assets, L2/L3 topology, IPAM grids, alerts, and compliance reports
- **open integrations** including CSV, Ansible, NetBox, Prometheus metrics, and a native **Model Context Protocol (MCP)** server

OpenBadger is not intended to be a bloated all-in-one IT management suite. It is intended to be a fast, trustworthy, self-hosted inventory and discovery core.

## Target Users

OpenBadger is built for:

- internal IT, systems, and network administrators
- security and compliance teams in small and mid-sized organizations
- single organizations rather than multi-tenant MSPs
- mixed Windows, Linux/Unix, and network-infrastructure environments (from small offices up to thousands of devices)

## Core Goals

1. **Agentless by default**
   - No software agents to deploy or maintain on endpoints.
   - Discovery relies on standard network and management protocols.

2. **Boring, single-binary operations**
   - One static Go binary, one embedded SQLite database file, one container volume.
   - Automatic schema migrations, built-in health/readiness endpoints, and one-click online backups.

3. **Mixed-environment depth**
   - Windows hardware, OS, BitLocker, and TPM inventory via WinRM/CIM and SMB.
   - Linux/Unix OS, hardware, disk, and security inventory via SSH.
   - Network infrastructure, interfaces, ARP, FDB, and LLDP/CDP topology via SNMP v2c/v3.
   - Domain computer reconciliation via Active Directory LDAP/LDAPS.
   - Fast reachability, MAC/OUI, and service classification via ICMP, ARP/DNS, and TCP/HTTP/TLS fingerprinting.

4. **Evidence-based identity**
   - Scanners emit immutable observations; the correlation engine resolves them into assets.
   - IP address alone is never treated as a permanent device identity.
   - Logical sites isolate overlapping private RFC1918 address space.

5. **Secure by default**
   - AES-GCM encryption at rest for credentials, SSO secrets, and notification secrets.
   - Local accounts with TOTP MFA and Enterprise OIDC/SSO with RBAC (`admin`/`viewer`).
   - Scoped API tokens, CSRF protection, rate limiting, strict security headers, and secret log redaction.

6. **Automation & AI ready**
   - First-class API, Ansible dynamic inventory, NetBox CSV export, Prometheus metrics, and native MCP support (Streamable HTTP and stdio).

## Design Principles

### Observation-first
Protocol scanners produce immutable normalized observations. The correlation engine decides how observations map to assets, sightings, topology links, and change events.

### Site-aware identity
The same private IP range may exist across multiple VLANs, offices, or labs. Logical sites keep correlation accurate even when IP space overlaps.

### Simple first, scale deliberately
Shipping a rock-solid, zero-dependency monolith delivers immediate value without distributed-systems overhead. Any future multi-site remote collection model must preserve the simplicity of single-instance deployments.

### Secure by default
Credentials and network inventories are high-value targets. Minimize attack surface, run non-root, encrypt secrets at rest, and never expose secret material in UI, API, MCP, or logs.

## Non-Goals

OpenBadger is **not** trying to be:

- a vulnerability scanner or exploit framework
- a patch management or software deployment platform
- a software license management suite
- an endpoint management / MDM product
- a deep packet inspection platform
- a SIEM, IDS, or NDR product
- a multi-tenant MSP platform in v0.1
- a full ITIL/CMDB ticketing system

## Long-Term Direction

After v0.1 stabilizes in real-world networks, OpenBadger can grow carefully through:

- broader protocol and hardware vendor enrichment
- optional distributed remote collectors/probes for segmented multi-site deployments
- optional passive visibility (DHCP/ARP/flow evidence) where appropriate
- richer compliance frameworks, scheduled reports, and external CMDB syncs

The core promise remains unchanged:

> OpenBadger provides free, open-source, agentless asset discovery and inventory for real-world IT environments — with zero operational bloat.
